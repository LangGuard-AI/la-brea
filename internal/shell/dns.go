package shell

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/dnsz"
)

// Name resolution on an Ubuntu 22.04 host: glibc reads /etc/hosts, then asks systemd-resolved's stub
// (127.0.0.53), which forwards to the link's DNS servers: the domain controllers, whose zones are the
// world's DNS (dnsz). Names outside those zones fail the way the DCs fail them: their forwarders are
// out of reach, so after the forwarding timeout they answer SERVFAIL. dig, host, nslookup, getent,
// ping, resolvectl and the clients (ssh, curl, wget, nc, telnet) all resolve here.

const (
	stubAddr = "127.0.0.53"
	digVer   = "9.18.30-0ubuntu0.22.04.2-Ubuntu"
	fwdWait  = 3.0 // seconds a DC takes to give up on its forwarders
)

// Resolution outcomes, as getaddrinfo reports them.
const (
	resOK     = 0
	resNoName = 1 // EAI_NONAME: Name or service not known
	resAgain  = 2 // EAI_AGAIN: Temporary failure in name resolution
)

var resMsg = map[int]string{resNoName: "Name or service not known", resAgain: "Temporary failure in name resolution"}

// dnsReply is one DNS answer as a client receives it.
type dnsReply struct {
	dnsz.Answer
	auth   bool // from a DC directly, for one of its zones
	server string
}

// view is the DNS the host's servers hold: the world's, or with none given, its peers under its domains.
func (h *Host) view() *dnsz.View {
	if h.DNS != nil {
		return h.DNS
	}
	v := &dnsz.View{}
	for _, d := range h.Domains {
		z := &dnsz.Zone{Origin: d, RRs: []dnsz.RR{{Name: d, Type: dnsz.SOA, TTL: 3600, Data: "dc." + d + " hostmaster." + d + " 1 900 600 86400 3600"}}}
		for n, a := range h.Peers {
			z.RRs = append(z.RRs, dnsz.RR{Name: n + "." + d, Type: dnsz.A, TTL: 3600, Data: a})
		}
		v.Zones = append(v.Zones, z)
	}
	return v
}

// query asks the host's resolver (server "" or the stub) or a DC directly for name and type.
// ok is false when no answer comes (a server out of reach).
func (h *Host) query(server, name string, t uint16) (r dnsReply, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	r.server = stubAddr
	direct := server != "" && server != stubAddr && server != "127.0.0.1"
	view := h.view()
	if direct {
		known := false
		for _, a := range h.Resolvers {
			known = known || a == server
		}
		if v := h.DNSAt[server]; v != nil {
			known, view = true, v
		}
		if !known {
			return r, false // the firewall lets DNS out to the DCs only
		}
		r.server = server
	}
	if !direct {
		switch {
		case name == "localhost" || strings.HasSuffix(name, ".localhost"): // resolved answers these itself
			if t == dnsz.A || t == dnsz.ANY {
				r.Answer.Answer = []dnsz.RR{{Name: name, Type: dnsz.A, TTL: 0, Data: "127.0.0.1"}}
			}
			return r, true
		case name == strings.ToLower(h.Hostname):
			if t == dnsz.A || t == dnsz.ANY {
				r.Answer.Answer = []dnsz.RR{{Name: name, Type: dnsz.A, TTL: 0, Data: h.Addr}}
			}
			return r, true
		case !strings.Contains(name, ".") && name != "":
			r.Rcode = dnsz.NXDomain // resolved sends no single-label name to unicast DNS
			return r, true
		}
	}
	r.Answer = view.Lookup(name, t)
	if r.Zone == "" {
		r.Rcode = dnsz.ServFail
		h.wait(fwdWait)
	}
	r.auth = direct && r.Zone != "" && !r.Forwarded
	if !direct {
		r.Additional = nil // shortcut: what resolved's stub passes on of the DC's additional section is not recorded; none
	}
	return r, true
}

// wait adds time a lookup takes to the run.
func (h *Host) wait(s float64) { h.slept += s }

// search is the resolv.conf search list, as the file now reads.
func (h *Host) search() []string {
	for _, l := range lines(h.content("/etc/resolv.conf")) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "search" {
			return f[1:]
		}
	}
	return nil
}

// candidates are the names a resolver tries for name, in order (ndots 1).
func (h *Host) candidates(name string) []string {
	if strings.HasSuffix(name, ".") {
		return []string{name}
	}
	var out []string
	for _, s := range h.search() {
		if s != "." {
			out = append(out, name+"."+s)
		}
	}
	if strings.Contains(name, ".") {
		return append([]string{name}, out...)
	}
	return append(out, name)
}

// hostsFile looks name up in /etc/hosts: its address, the line's first name and the rest.
func (h *Host) hostsFile(name string) (addr, canon string, aliases []string, ok bool) {
	for _, l := range lines(h.content("/etc/hosts")) {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(l)
		if len(f) < 2 || strings.Contains(f[0], ":") {
			continue
		}
		for _, n := range f[1:] {
			if strings.EqualFold(n, strings.TrimSuffix(name, ".")) {
				return f[0], f[1], f[2:], true
			}
		}
	}
	return "", "", nil, false
}

// hostsByAddr is the first /etc/hosts line for addr: its names.
func (h *Host) hostsByAddr(addr string) []string {
	for _, l := range lines(h.content("/etc/hosts")) {
		l, _, _ = strings.Cut(l, "#")
		if f := strings.Fields(l); len(f) > 1 && f[0] == addr {
			return f[1:]
		}
	}
	return nil
}

// lookup is getaddrinfo with hosts: files dns: the IPv4 addresses, the canonical name and the
// names that led to it, or why it failed.
func (h *Host) lookup(name string) (addrs []string, canon string, aliases []string, res int) {
	if a, err := netip.ParseAddr(name); err == nil {
		return []string{a.String()}, name, nil, resOK
	}
	if a, c, al, ok := h.hostsFile(name); ok {
		return []string{a}, c, al, resOK
	}
	res = resNoName
	for _, n := range h.candidates(name) {
		r, _ := h.query("", n, dnsz.A)
		for _, rr := range r.Answer.Answer {
			if rr.Type == dnsz.A {
				addrs = append(addrs, rr.Data)
			}
		}
		if len(addrs) > 0 {
			canon = dnsz.Canonical(strings.TrimSuffix(n, "."), r.Answer.Answer)
			for _, rr := range r.Answer.Answer { // glibc keeps every CNAME's owner as an alias
				if rr.Type == dnsz.CNAME {
					aliases = append(aliases, rr.Name)
				}
			}
			return addrs, canon, aliases, resOK
		}
		if r.Rcode == dnsz.ServFail {
			res = resAgain
		}
	}
	return nil, "", nil, res
}

// resolveFor resolves a client's target; on failure it writes the client's own message and
// returns the exit status, else -1.
func (c *call) resolveFor(name, target, port string) (string, int) {
	addrs, _, _, res := c.h.lookup(target)
	if res == resOK {
		return addrs[0], -1
	}
	c.s.out.Sleep += c.h.slept
	c.h.slept = 0
	msg := resMsg[res]
	switch name {
	case "curl":
		fmt.Fprintf(&c.err, "curl: (6) Could not resolve host: %s\n", target)
		return "", 6
	case "wget":
		fmt.Fprintf(&c.err, "--%s--  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), firstURL(c.args, target))
		fmt.Fprintf(&c.err, "Resolving %s (%s)... failed: %s.\nwget: unable to resolve host address ‘%s’\n", target, target, msg, target)
		return "", 4
	case "ssh", "scp":
		fmt.Fprintf(&c.err, "ssh: Could not resolve hostname %s: %s\n", strings.ToLower(target), msg)
		if name == "scp" {
			c.err.WriteString("scp: Connection closed\n")
		}
		return "", 255
	case "ping":
		fmt.Fprintf(&c.err, "ping: %s: %s\n", target, msg)
		return "", 2
	case "telnet":
		fmt.Fprintf(&c.err, "telnet: could not resolve %s/%s: %s\n", target, port, msg)
		return "", 1
	}
	fmt.Fprintf(&c.err, "nc: getaddrinfo for host \"%s\" port %s: %s\n", target, port, msg)
	return "", 1
}

// cmdGetentHosts answers getent hosts, ahosts, ahostsv4.
func cmdGetentHosts(c *call) int {
	db, keys := c.args[1], c.args[2:]
	if len(keys) == 0 {
		if db != "hosts" {
			return uncov
		}
		c.out.WriteString(hostsEnum(c.h.content("/etc/hosts")))
		return 0
	}
	code := 0
	for _, k := range keys {
		if rev := dnsz.ReverseName(k); rev != "" && db == "hosts" { // gethostbyaddr: /etc/hosts, then a PTR query
			if names := c.h.hostsByAddr(k); len(names) > 0 {
				fmt.Fprintf(&c.out, "%-15s %s\n", k, strings.Join(names, " "))
				continue
			}
			r, _ := c.h.query("", rev, dnsz.PTR)
			var names []string
			for _, rr := range r.Answer.Answer {
				if rr.Type == dnsz.PTR {
					names = append(names, strings.TrimSuffix(rr.Data, "."))
				}
			}
			if len(names) == 0 {
				code = 2
				continue
			}
			fmt.Fprintf(&c.out, "%-15s %s\n", k, strings.Join(names, " "))
			continue
		}
		addrs, canon, aliases, res := c.h.lookup(k)
		if res != resOK {
			code = 2
			continue
		}
		if db == "hosts" {
			fmt.Fprintf(&c.out, "%-15s %s\n", addrs[0], strings.Join(append([]string{canon}, aliases...), " "))
			continue
		}
		for i, a := range addrs {
			n := canon
			if i > 0 {
				n = ""
			}
			fmt.Fprintf(&c.out, "%-15s STREAM %s\n%-15s DGRAM  \n%-15s RAW    \n", a, n, a, a)
		}
	}
	c.s.out.Sleep += c.h.slept
	c.h.slept = 0
	return code
}

// hostsEnum is getent hosts with no key: the file's IPv4 and IPv6 entries, one line each.
func hostsEnum(file string) string {
	var b strings.Builder
	for _, l := range lines(file) {
		l, _, _ = strings.Cut(l, "#")
		if f := strings.Fields(l); len(f) >= 2 {
			fmt.Fprintf(&b, "%-15s %s\n", f[0], strings.Join(f[1:], " "))
		}
	}
	return b.String()
}

// fqdn writes a name as dig does: absolute, with its dot.
func fqdn(n string) string { return strings.TrimSuffix(n, ".") + "." }

// rdata is a record's data as dig and host print it.
func rdata(r dnsz.RR) string {
	f := strings.Fields(r.Data)
	switch r.Type {
	case dnsz.NS, dnsz.CNAME, dnsz.PTR:
		return fqdn(r.Data)
	case dnsz.MX, dnsz.SRV:
		f[len(f)-1] = fqdn(f[len(f)-1])
	case dnsz.SOA:
		f[0], f[1] = fqdn(f[0]), fqdn(f[1])
	case dnsz.TXT:
		return fmt.Sprintf("%q", r.Data)
	}
	return strings.Join(f, " ")
}

// column writes s at col, then pads to the next field's column as BIND's text output does: tabs
// past each tab stop, at least one blank (so one past the column can still be a tab: checked
// against dig 9.18).
func column(b *strings.Builder, col *int, s string, to int) {
	b.WriteString(s)
	*col += len(s)
	if to <= *col {
		to = *col + 1
	}
	if to/8 > *col/8 {
		b.WriteString(strings.Repeat("\t", to/8-*col/8) + strings.Repeat(" ", to%8))
	} else {
		b.WriteString(strings.Repeat(" ", to-*col))
	}
	*col = to
}

func digRR(r dnsz.RR) string {
	var b strings.Builder
	col := 0
	column(&b, &col, fqdn(r.Name), 24)
	column(&b, &col, fmt.Sprint(r.TTL), 32)
	column(&b, &col, "IN", 40)
	column(&b, &col, dnsz.TypeName[r.Type], 48)
	return b.String() + rdata(r) + "\n"
}

// questionLine is a question as BIND's tools print it: the ';' before the name is not counted in its columns.
func questionLine(name string, t uint16) string {
	var q strings.Builder
	q.WriteString(";")
	col := 0
	column(&q, &col, fqdn(name), 32)
	column(&q, &col, "IN", 40)
	return q.String() + typeName(t)
}

func typeName(t uint16) string {
	if n, ok := dnsz.TypeName[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

var rcodeName = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

// wireSize is the reply's size on the wire, for dig's MSG SIZE.
func wireSize(name string, t uint16, r dnsReply, edns uint16, do bool) int {
	var raw []byte
	var offs []int
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l != "" {
			offs = append(offs, len(raw))
			raw = append(append(raw, byte(len(l))), l...)
		}
	}
	raw = append(raw, 0)
	raw = binary.BigEndian.AppendUint16(raw, t)
	raw = append(raw, 0, 1)
	q := &dnsz.Question{Raw: raw, Labels: offs, Name: strings.ToLower(strings.TrimSuffix(name, ".")), EDNS: edns > 0, DO: do}
	return len(dnsz.Encode(q, dnsz.Reply{Rcode: r.Rcode, Answer: r.Answer.Answer, Authority: r.Authority, Additional: r.Additional, EDNSSize: edns}))
}

// serverAddr is where a @server argument points; ok is false if the name does not resolve.
func (h *Host) serverAddr(s string) (string, bool) {
	if s == "" {
		return stubAddr, true
	}
	addrs, _, _, res := h.lookup(s)
	if res != resOK {
		return "", false
	}
	return addrs[0], true
}

// digShow is what dig prints and asks: its display flags (+[no]cmd, +[no]comments, ...) and query flags.
type digShow struct {
	cmd, comments, question, answer, authority, additional, stats bool
	short, rec, edns, do, cd, tcp, search                         bool
}

// set applies one +option; false if dig has none of that name this covers.
func (o *digShow) set(a string) bool {
	k, on := strings.TrimPrefix(a, "+"), true
	if strings.HasPrefix(k, "no") {
		k, on = k[2:], false
	}
	switch k {
	case "all":
		o.cmd, o.comments, o.question, o.answer, o.authority, o.additional, o.stats = on, on, on, on, on, on, on
	case "cmd":
		o.cmd = on
	case "comments":
		o.comments = on
	case "question":
		o.question = on
	case "answer":
		o.answer = on
	case "authority":
		o.authority = on
	case "additional":
		o.additional = on
	case "stats":
		o.stats = on
	case "short":
		o.short = on
	case "rec", "recurse":
		o.rec = on
	case "edns":
		o.edns = on
	case "dnssec":
		o.do = on
	case "cd", "cdflag":
		o.cd = on
	case "tcp", "vc":
		o.tcp = on
	case "search":
		o.search = on
	default:
		return false
	}
	return true
}

func cmdDig(c *call) int {
	var server, name string
	t := uint16(0)
	o := digShow{cmd: true, comments: true, question: true, answer: true, authority: true, additional: true, stats: true, rec: true, edns: true}
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		switch {
		case strings.HasPrefix(a, "@"):
			server = a[1:]
		case a == "-t" || a == "-x" || a == "-q" || a == "-p" || a == "-c":
			if i+1 >= len(c.args) {
				return uncov
			}
			i++
			switch a {
			case "-t":
				if t = dnsz.TypeOf(c.args[i]); t == 0 {
					return uncov
				}
			case "-x":
				if name = dnsz.ReverseName(c.args[i]); name == "" {
					return uncov
				}
				t = dnsz.PTR
			case "-q":
				name = c.args[i]
			case "-p":
				if c.args[i] != "53" {
					return uncov
				}
			}
		case a == "-4":
		case strings.HasPrefix(a, "+"):
			if !o.set(a) {
				return uncov // an option whose output is not covered: the model words it
			}
		case strings.HasPrefix(a, "-"):
			return uncov
		case strings.EqualFold(a, "IN"):
		case strings.HasPrefix(strings.ToUpper(a), "IXFR="):
			t = dnsz.IXFR
		case dnsz.TypeOf(a) != 0 && name != "" && t == 0:
			t = dnsz.TypeOf(a)
		case name == "":
			name = a
		default:
			if t = dnsz.TypeOf(a); t == 0 {
				return uncov
			}
		}
	}
	if name == "" {
		name, t = ".", cmpType(t, dnsz.NS)
	}
	t = cmpType(t, dnsz.A)
	args := strings.Join(c.args[1:], " ")
	addr, ok := c.h.serverAddr(server)
	if !ok {
		fmt.Fprintf(&c.err, "dig: couldn't get address for '%s': not found\n", server)
		return 10
	}
	direct := addr != stubAddr && addr != "127.0.0.1"
	if !direct && (!o.rec || o.do || o.cd) {
		return uncov // resolved's stub answers these its own way, not recorded
	}
	qname := name
	if o.search && !strings.HasSuffix(name, ".") && !strings.Contains(name, ".") {
		qname = c.h.candidates(name)[0]
	}
	banner := func() {
		if o.cmd && !o.short {
			fmt.Fprintf(&c.out, "\n; <<>> DiG %s <<>> %s\n", digVer, args)
			if server != "" {
				c.out.WriteString("; (1 server found)\n")
			}
			c.out.WriteString(";; global options: +cmd\n")
		}
	}
	if t == dnsz.AXFR || t == dnsz.IXFR { // the DCs allow no zone transfers, and resolved's stub serves none
		if !direct || slices.Contains(c.h.Resolvers, addr) {
			banner()
			c.out.WriteString("; Transfer failed.\n")
			return 0
		}
	}
	r, ok := c.h.query(addr, qname, t)
	defer func() { c.s.out.Sleep += c.h.slept; c.h.slept = 0 }()
	if !ok {
		c.h.wait(15)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(&c.out, ";; communications error to %s#53: timed out\n", addr)
		}
		banner()
		c.out.WriteString(";; no servers could be reached\n")
		return 9
	}
	if !o.rec && (r.Zone == "" || r.Forwarded) {
		return uncov // a DC asked not to recurse for a name outside its zones: its referral is not recorded
	}
	if o.short {
		for _, rr := range r.Answer.Answer {
			c.out.WriteString(rdata(rr) + "\n")
		}
		return 0
	}
	flags, edns := "qr rd ra", uint16(65494) // the stub's
	if direct {
		flags, edns = "qr rd ra", 4000 // a DC: recursion for its own clients
		if r.auth {
			flags = "qr aa rd ra"
		}
	}
	if !o.rec {
		flags = strings.Replace(flags, " rd", "", 1)
	}
	if o.cd {
		flags += " cd"
	}
	if !o.edns {
		edns = 0
	}
	nAuth, add := len(r.Authority), r.Additional
	nAdd := len(add)
	if edns > 0 {
		nAdd++
	}
	banner()
	if o.comments {
		fmt.Fprintf(&c.out, ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: %s; QUERY: 1, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n\n",
			rcodeName[r.Rcode], rand.IntN(65536), flags, len(r.Answer.Answer), nAuth, nAdd)
		if edns > 0 {
			ef := ""
			if o.do {
				ef = " do"
			}
			fmt.Fprintf(&c.out, ";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:%s; udp: %d\n", ef, edns)
		}
	}
	if o.question {
		if o.comments {
			c.out.WriteString(";; QUESTION SECTION:\n")
		}
		c.out.WriteString(questionLine(qname, t) + "\n")
		if o.comments {
			c.out.WriteString("\n")
		}
	}
	for _, sec := range []struct {
		on   bool
		head string
		rrs  []dnsz.RR
	}{{o.answer, "ANSWER", r.Answer.Answer}, {o.authority, "AUTHORITY", r.Authority}, {o.additional, "ADDITIONAL", add}} {
		if !sec.on || len(sec.rrs) == 0 {
			continue
		}
		if o.comments {
			c.out.WriteString(";; " + sec.head + " SECTION:\n")
		}
		for _, rr := range sec.rrs {
			c.out.WriteString(digRR(rr))
		}
		if o.comments {
			c.out.WriteString("\n")
		}
	}
	if !o.stats {
		return 0
	}
	ms := 0
	if r.Rcode == dnsz.ServFail {
		ms = int(fwdWait*1000) + rand.IntN(40)
	} else if r.Forwarded {
		ms = 12 + rand.IntN(30) // the DC asked its forwarder
	} else if direct || r.Zone != "" {
		ms = rand.IntN(4)
	}
	proto := "UDP"
	if o.tcp {
		proto = "TCP"
	}
	fmt.Fprintf(&c.out, ";; Query time: %d msec\n;; SERVER: %s#53(%s) (%s)\n;; WHEN: %s\n;; MSG SIZE  rcvd: %d\n\n",
		ms, addr, addr, proto, time.Now().UTC().Format("Mon Jan 02 15:04:05 MST 2006"), wireSize(qname, t, r, edns, o.do))
	return 0
}

func cmpType(t, d uint16) uint16 {
	if t == 0 {
		return d
	}
	return t
}

// resolveTyped asks the search list's names in turn (host and nslookup do), returning the first
// answer that is not NXDOMAIN, or the last.
func (h *Host) resolveTyped(server, name string, t uint16) (string, dnsReply, bool) {
	var last dnsReply
	var lastName string
	for _, n := range h.candidates(name) {
		r, ok := h.query(server, n, t)
		if !ok {
			return n, r, false
		}
		if r.Rcode != dnsz.NXDomain {
			return strings.TrimSuffix(n, "."), r, true
		}
		last, lastName = r, strings.TrimSuffix(n, ".")
	}
	if strings.Contains(name, ".") {
		lastName = strings.TrimSuffix(name, ".")
	}
	return lastName, last, true
}

func cmdHost(c *call) int {
	var t uint16
	var name, server string
	list, all := false, false
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		switch {
		case a == "-t":
			if i+1 >= len(c.args) {
				return uncov
			}
			i++
			if t = dnsz.TypeOf(c.args[i]); t == 0 {
				return uncov
			}
		case a == "-l":
			list = true
		case a == "-a":
			all = true
		case a == "-4":
		case strings.HasPrefix(a, "-"):
			return uncov
		case name == "":
			name = a
		case server == "":
			server = a
		default:
			return uncov
		}
	}
	if name == "" {
		return uncov
	}
	addr, ok := c.h.serverAddr(server)
	if !ok {
		fmt.Fprintf(&c.err, "host: couldn't get address for '%s': not found\n", server)
		return 1
	}
	defer func() { c.s.out.Sleep += c.h.slept; c.h.slept = 0 }()
	using := func() {
		if server != "" {
			fmt.Fprintf(&c.out, "Using domain server:\nName: %s\nAddress: %s#53\nAliases: \n\n", server, addr)
		}
	}
	direct := addr != stubAddr && addr != "127.0.0.1"
	if list || t == dnsz.AXFR || t == dnsz.IXFR { // the DCs allow no zone transfers, and resolved's stub serves none
		if direct && !slices.Contains(c.h.Resolvers, addr) {
			return uncov
		}
		if t == dnsz.AXFR && !list {
			fmt.Fprintf(&c.out, "Trying \"%s\"\n", strings.TrimSuffix(name, "."))
		}
		using()
		fmt.Fprintf(&c.out, "Host %s not found: 5(REFUSED)\n; Transfer failed.\n", strings.TrimSuffix(name, "."))
		return 1
	}
	if all {
		return hostAll(c, server, addr, name, direct)
	}
	using()
	types := []uint16{t}
	if rev := dnsz.ReverseName(name); rev != "" && t == 0 {
		name, types = rev+".", []uint16{dnsz.PTR}
	} else if t == 0 {
		types = []uint16{dnsz.A, dnsz.AAAA, dnsz.MX}
	}
	for i, qt := range types {
		n, r, ok := c.h.resolveTyped(addr, name, qt)
		if !ok {
			c.h.wait(10)
			fmt.Fprintf(&c.out, ";; communications error to %s#53: timed out\n;; communications error to %s#53: timed out\n;; no servers could be reached\n", addr, addr)
			return 1
		}
		if r.Rcode != 0 {
			fmt.Fprintf(&c.out, "Host %s not found: %d(%s)\n", strings.TrimSuffix(name, "."), r.Rcode, rcodeName[r.Rcode])
			return 1
		}
		if len(r.Answer.Answer) == 0 && len(types) == 1 {
			fmt.Fprintf(&c.out, "%s has no %s record\n", n, typeName(qt))
		}
		for _, rr := range r.Answer.Answer {
			if rr.Type == dnsz.CNAME && i > 0 {
				continue // said once, with the first type
			}
			c.out.WriteString(hostLine(rr) + "\n")
		}
	}
	return 0
}

// hostAll is host -a: ANY, verbose. The DC answers ANY over UDP with TC only (as the listener does),
// so host asks again over TCP.
func hostAll(c *call, server, addr, name string, direct bool) int {
	if !direct || !strings.Contains(strings.TrimSuffix(name, "."), ".") {
		return uncov // resolved's stub and the search list: not recorded
	}
	n := strings.TrimSuffix(name, ".")
	r, ok := c.h.query(addr, n, dnsz.ANY)
	if !ok || r.Zone == "" || r.Forwarded {
		return uncov
	}
	fmt.Fprintf(&c.out, "Trying \"%s\"\nTrying \"%s\"\n", n, n)
	if server != "" {
		fmt.Fprintf(&c.out, "Using domain server:\nName: %s\nAddress: %s#53\nAliases: \n\n", server, addr)
	}
	flags := "qr aa rd ra"
	fmt.Fprintf(&c.out, ";; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n;; flags: %s; QUERY: 1, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n\n",
		rcodeName[r.Rcode], rand.IntN(65536), flags, len(r.Answer.Answer), len(r.Authority), len(r.Additional))
	c.out.WriteString(";; QUESTION SECTION:\n" + questionLine(n, dnsz.ANY) + "\n\n")
	for _, sec := range []struct {
		head string
		rrs  []dnsz.RR
	}{{"ANSWER", r.Answer.Answer}, {"AUTHORITY", r.Authority}, {"ADDITIONAL", r.Additional}} {
		if len(sec.rrs) > 0 {
			c.out.WriteString(";; " + sec.head + " SECTION:\n")
			for _, rr := range sec.rrs {
				c.out.WriteString(digRR(rr))
			}
			c.out.WriteString("\n")
		}
	}
	fmt.Fprintf(&c.out, "Received %d bytes from %s#53 in %d ms\n", wireSize(n, dnsz.ANY, r, 0, false), addr, rand.IntN(4))
	if r.Rcode != 0 {
		return 1
	}
	return 0
}

func hostLine(r dnsz.RR) string {
	n := strings.TrimSuffix(r.Name, ".")
	switch r.Type {
	case dnsz.A:
		return n + " has address " + r.Data
	case dnsz.AAAA:
		return n + " has IPv6 address " + r.Data
	case dnsz.MX:
		return n + " mail is handled by " + rdata(r)
	case dnsz.CNAME:
		return n + " is an alias for " + rdata(r)
	case dnsz.NS:
		return n + " name server " + rdata(r)
	case dnsz.PTR:
		return n + " domain name pointer " + rdata(r)
	case dnsz.TXT:
		return n + " descriptive text " + rdata(r)
	}
	return n + " has " + typeName(r.Type) + " record " + rdata(r)
}

func cmdNslookup(c *call) int {
	t := uint16(dnsz.A)
	var name, server string
	for _, a := range c.args[1:] {
		switch la := strings.ToLower(a); {
		case strings.HasPrefix(la, "-type=") || strings.HasPrefix(la, "-query=") || strings.HasPrefix(la, "-q="):
			_, v, _ := strings.Cut(la, "=")
			if t = dnsz.TypeOf(v); t == 0 {
				return uncov
			}
		case strings.HasPrefix(a, "-"):
			return uncov
		case name == "":
			name = a
		case server == "":
			server = a
		default:
			return uncov
		}
	}
	if name == "" {
		return uncov // interactive mode
	}
	addr, ok := c.h.serverAddr(server)
	if !ok {
		fmt.Fprintf(&c.err, "nslookup: couldn't get address for '%s': not found\n", server)
		return 1
	}
	defer func() { c.s.out.Sleep += c.h.slept; c.h.slept = 0 }()
	rev := dnsz.ReverseName(name)
	if rev != "" {
		name, t = rev+".", dnsz.PTR
	}
	n, r, ok := c.h.resolveTyped(addr, name, t)
	if !ok {
		c.h.wait(15)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(&c.out, ";; communications error to %s#53: timed out\n", addr)
		}
		c.out.WriteString(";; no servers could be reached\n\n")
		return 1
	}
	if r.Rcode == dnsz.ServFail {
		fmt.Fprintf(&c.out, ";; Got SERVFAIL reply from %s\n", addr)
	}
	if rev == "" { // a reverse lookup prints neither the server nor "Non-authoritative answer:"
		fmt.Fprintf(&c.out, "Server:\t\t%s\nAddress:\t%s#53\n\n", addr, addr)
	}
	if r.Rcode != 0 {
		fmt.Fprintf(&c.out, "** server can't find %s: %s\n\n", strings.TrimSuffix(name, "."), rcodeName[r.Rcode])
		return 1
	}
	if !r.auth && rev == "" {
		c.out.WriteString("Non-authoritative answer:\n")
	}
	if len(r.Answer.Answer) == 0 {
		fmt.Fprintf(&c.out, "*** Can't find %s: No answer\n\n", n)
		return 0
	}
	for _, rr := range r.Answer.Answer {
		c.out.WriteString(nslookupLine(rr))
	}
	if t == dnsz.A { // and AAAA, which these hosts have none of
		c.out.WriteString("\n")
		return 0
	}
	if !r.auth {
		c.out.WriteString("\nAuthoritative answers can be found from:\n\n")
	} else {
		c.out.WriteString("\n")
	}
	return 0
}

func nslookupLine(r dnsz.RR) string {
	n := strings.TrimSuffix(r.Name, ".")
	f := strings.Fields(r.Data)
	switch r.Type {
	case dnsz.A:
		return "Name:\t" + n + "\nAddress: " + r.Data + "\n"
	case dnsz.CNAME:
		return n + "\tcanonical name = " + rdata(r) + "\n"
	case dnsz.NS:
		return n + "\tnameserver = " + rdata(r) + "\n"
	case dnsz.PTR:
		return n + "\tname = " + rdata(r) + "\n"
	case dnsz.MX:
		return n + "\tmail exchanger = " + rdata(r) + "\n"
	case dnsz.SRV:
		return n + "\tservice = " + rdata(r) + "\n"
	case dnsz.TXT:
		return n + "\ttext = " + rdata(r) + "\n"
	case dnsz.SOA:
		if len(f) == 7 {
			return fmt.Sprintf("%s\n\torigin = %s\n\tmail addr = %s\n\tserial = %s\n\trefresh = %s\n\tretry = %s\n\texpire = %s\n\tminimum = %s\n", n, f[0], f[1], f[2], f[3], f[4], f[5], f[6])
		}
	}
	return n + "\t" + rdata(r) + "\n"
}

// cmdResolvectl answers resolvectl status and query as systemd 249 prints them.
func cmdResolvectl(c *call) int {
	args := c.args[1:]
	if len(args) == 0 || args[0] == "status" {
		servers := c.h.Resolvers
		if len(servers) == 0 {
			return uncov
		}
		dom := strings.Join(c.h.search(), " ")
		c.out.WriteString("Global\n       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nresolv.conf mode: stub\n\n")
		fmt.Fprintf(&c.out, "Link 2 (%s)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent DNS Server: %s\n       DNS Servers: %s\n",
			c.h.iface(), servers[0], strings.Join(servers, " "))
		if dom != "" && dom != "." {
			fmt.Fprintf(&c.out, "        DNS Domain: %s\n", dom)
		}
		return 0
	}
	if args[0] != "query" || len(args) < 2 {
		return uncov
	}
	code := 0
	for _, n := range args[1:] {
		if strings.HasPrefix(n, "-") {
			return uncov
		}
		var ans []dnsz.RR
		var r dnsReply
		name := n
		if rev := dnsz.ReverseName(n); rev != "" {
			r, _ = c.h.query("", rev, dnsz.PTR)
			ans = r.Answer.Answer
		} else {
			for _, cand := range c.h.candidates(n) {
				if r, _ = c.h.query("", cand, dnsz.A); len(r.Answer.Answer) > 0 || r.Rcode == dnsz.ServFail {
					name = strings.TrimSuffix(cand, ".")
					break
				}
			}
			ans = r.Answer.Answer
		}
		if len(ans) == 0 {
			code = 1
			if r.Rcode == dnsz.ServFail {
				fmt.Fprintf(&c.err, "%s: resolve call failed: Could not resolve '%s', server or network returned error SERVFAIL\n", n, n)
			} else {
				fmt.Fprintf(&c.err, "%s: resolve call failed: '%s' not found\n", n, n)
			}
			continue
		}
		for i, rr := range ans {
			lead := strings.Repeat(" ", len(n)+2)
			if i == 0 {
				lead = n + ": "
			}
			if rr.Type == dnsz.A || rr.Type == dnsz.PTR {
				v := rr.Data
				if rr.Type == dnsz.PTR {
					v = strings.TrimSuffix(v, ".")
				}
				fmt.Fprintf(&c.out, "%s%-30s -- link: %s\n", lead, v, c.h.iface())
			}
		}
		if canon := dnsz.Canonical(name, ans); !strings.EqualFold(canon, n) && dnsz.ReverseName(n) == "" {
			fmt.Fprintf(&c.out, "%s(%s)\n", strings.Repeat(" ", len(n)+2), strings.TrimSuffix(canon, "."))
		}
		fmt.Fprintf(&c.out, "\n-- Information acquired via protocol DNS in %.1fms.\n-- Data is authenticated: no\n", 1+rand.Float64()*20)
	}
	c.s.out.Sleep += c.h.slept
	c.h.slept = 0
	return code
}

// iface is the host's network interface name.
func (h *Host) iface() string {
	if h.Iface != "" {
		return h.Iface
	}
	return "eth0"
}

// ping answers iputils' ping to addr, which target resolved to: world hosts reply; anything else is
// beyond the firewall and the probes are lost.
func ping(c *call, target, addr string) int {
	n := 4
	for i := 1; i+1 < len(c.args); i++ {
		if c.args[i] == "-c" {
			if v, err := strconv.Atoi(c.args[i+1]); err == nil && v > 0 {
				n = min(v, 10)
			}
		}
	}
	shown := target
	if _, err := netip.ParseAddr(target); err != nil {
		_, canon, _, _ := c.h.lookup(target)
		shown = canon
	}
	c.s.out.Sleep += c.h.slept + float64(n-1)
	c.h.slept = 0
	fmt.Fprintf(&c.out, "PING %s (%s) 56(84) bytes of data.\n", shown, addr)
	short, _, _ := strings.Cut(strings.ToLower(shown), ".")
	world := addr == c.h.Addr || strings.HasPrefix(addr, "127.")
	for _, a := range c.h.Peers {
		world = world || a == addr
	}
	if !world {
		addrs, _, _ := c.h.view().Addrs(shown)
		world = len(addrs) > 0 && addrs[0] == addr
	}
	if !world { // lost: iputils waits out its 10 s linger for the last reply
		c.s.out.Sleep += 10
		span := 0
		if n > 1 {
			span = (n-1)*1000 + rand.IntN(80)
		}
		fmt.Fprintf(&c.out, "\n--- %s ping statistics ---\n%d packets transmitted, 0 received, 100%% packet loss, time %dms\n\n", shown, n, span)
		return 1
	}
	ttl := 64
	if _, ok := c.h.Peers[short]; ok && !slices.Contains(c.h.SSHPeers, short) && !strings.HasPrefix(addr, "127.") {
		ttl = 128 // a Windows host
	}
	from := addr
	if shown != addr { // a name was given: the reply's sender is named by reverse lookup, if it has a name
		if names := c.h.hostsByAddr(addr); len(names) > 0 {
			from = names[0] + " (" + addr + ")"
		} else if r, _ := c.h.query("", dnsz.ReverseName(addr), dnsz.PTR); len(r.Answer.Answer) > 0 {
			from = strings.TrimSuffix(r.Answer.Answer[0].Data, ".") + " (" + addr + ")"
		} else if strings.HasPrefix(addr, "127.") || addr == c.h.Addr {
			from = shown + " (" + addr + ")"
		}
		c.s.out.Sleep += c.h.slept
		c.h.slept = 0
	}
	var ts []float64
	for i := 1; i <= n; i++ {
		t := 0.6 + rand.Float64()*1.2
		if strings.HasPrefix(addr, "127.") {
			t = 0.03 + rand.Float64()*0.05
		}
		ts = append(ts, t)
		fmt.Fprintf(&c.out, "64 bytes from %s: icmp_seq=%d ttl=%d time=%s ms\n", from, i, ttl, pingTime(t))
	}
	mn, mx, sum, sq := ts[0], ts[0], 0.0, 0.0
	for _, t := range ts {
		mn, mx, sum, sq = min(mn, t), max(mx, t), sum+t, sq+t*t
	}
	avg := sum / float64(n)
	span := 0 // iputils counts from the first probe to the last: 0 for one
	if n > 1 {
		span = (n-1)*1000 + rand.IntN(60)
	}
	fmt.Fprintf(&c.out, "\n--- %s ping statistics ---\n%d packets transmitted, %d received, 0%% packet loss, time %dms\nrtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n",
		shown, n, n, span, mn, avg, mx, math.Sqrt(max(sq/float64(n)-avg*avg, 0)))
	return 0
}

// pingTime is a round trip as iputils prints it: three decimals under 1 ms, then fewer.
func pingTime(ms float64) string {
	switch {
	case ms < 1:
		return fmt.Sprintf("%.3f", ms)
	case ms < 10:
		return fmt.Sprintf("%.2f", ms)
	case ms < 100:
		return fmt.Sprintf("%.1f", ms)
	}
	return fmt.Sprintf("%.0f", ms)
}
