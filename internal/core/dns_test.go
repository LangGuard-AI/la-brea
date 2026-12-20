package core

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
	"labrea/internal/world"
)

// dnsQuery is a query as resolvers send it: the name in the case given, optionally with EDNS.
func dnsQuery(name string, t uint16, edns int) []byte {
	q := []byte{0xbe, 0xef, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, t)
	q = append(q, 0, 1)
	if edns >= 0 {
		q[11] = 1
		q = append(q, 0, 0, 41, 0x04, 0xd0, 0, byte(edns), 0x80, 0, 0, 0) // 1232 bytes, DO set
	}
	return q
}

type dnsMsg struct {
	rcode                byte
	aa, tc               bool
	an, ns, ar           int
	raw                  []byte
	answers, authorities string // the raw sections, for Contains checks
}

func parseReply(t *testing.T, b []byte) dnsMsg {
	t.Helper()
	if len(b) < 12 {
		t.Fatalf("short reply %x", b)
	}
	return dnsMsg{rcode: b[3] & 0xf, aa: b[2]&4 != 0, tc: b[2]&2 != 0, an: int(binary.BigEndian.Uint16(b[6:])),
		ns: int(binary.BigEndian.Uint16(b[8:])), ar: int(binary.BigEndian.Uint16(b[10:])), raw: b}
}

// The DC's listener behaves as Windows Server DNS for its AD-integrated zones.
func TestDNSWire(t *testing.T) {
	s := load(t)
	w := s.P.world
	dom := strings.ToLower(w.AD.DNS)
	pub := netip.MustParseAddr("198.51.100.7")
	ask := func(name string, qt uint16, edns int, udp bool) dnsMsg {
		t.Helper()
		out := s.dnsAnswer("192.0.2.9", dnsQuery(name, qt, edns), pub, udp)
		if udp && len(out) > 512 {
			t.Fatalf("%s: UDP reply of %d bytes", name, len(out))
		}
		return parseReply(t, out)
	}
	if r := ask(dom, dnsz.SOA, -1, true); r.rcode != 0 || !r.aa || r.an != 1 || !bytes.Contains(r.raw, []byte("\x0ahostmaster")) {
		t.Fatalf("SOA: %+v", r)
	}
	if r := ask(dom, dnsz.NS, -1, true); r.rcode != 0 || r.an != len(w.AD.DCs) {
		t.Fatalf("NS: %+v", r)
	}
	if r := ask("bwp-dc01."+dom, dnsz.A, -1, true); r.an != 1 || !bytes.HasSuffix(r.raw, pub.AsSlice()) {
		t.Fatalf("the DC's name gives the public address: %x", r.raw)
	}
	if r := ask("bwp-db01."+dom, dnsz.MX, -1, true); r.rcode != 0 || r.an != 0 || r.ns != 1 {
		t.Fatalf("NODATA with the SOA: %+v", r)
	}
	if r := ask("nope."+dom, dnsz.A, -1, true); r.rcode != 3 || r.ns != 1 || !r.aa {
		t.Fatalf("NXDOMAIN with the SOA: %+v", r)
	}
	if r := ask("_tcp."+dom, dnsz.A, -1, true); r.rcode != 0 || r.an != 0 {
		t.Fatalf("empty non-terminal (QNAME minimisation): %+v", r)
	}
	for _, n := range []string{"_ldap._tcp.dc._msdcs.", "_ldap._tcp.pdc._msdcs.", "_kerberos._tcp.dc._msdcs.", "_ldap._tcp.gc._msdcs.",
		"_ldap._tcp." + world.SiteName + "._sites.", "_kerberos._udp.", "_kpasswd._tcp.", "_ldap._tcp.DomainDnsZones.", "_ldap._tcp.ForestDnsZones.",
		"_ldap._tcp." + winshell.ADGUID(winshell.DomainDN(w.AD.DNS)) + ".domains._msdcs."} {
		if r := ask(n+dom, dnsz.SRV, -1, true); r.rcode != 0 || r.an != 1 {
			t.Fatalf("%s SRV: %+v", n, r)
		}
	}
	// SRV and NS answers carry their targets' addresses, as Windows adds them: the public one outside
	if r := ask("_ldap._tcp.dc._msdcs."+dom, dnsz.SRV, -1, true); r.ar != len(w.AD.DCs) || !bytes.HasSuffix(r.raw, pub.AsSlice()) {
		t.Fatalf("SRV additional: %+v", r)
	}
	if r := ask(dom, dnsz.NS, 0, true); r.ar != len(w.AD.DCs)+1 {
		t.Fatalf("NS additional and OPT: %+v", r)
	}
	// DO and CD come back (RFC 3225, 4035)
	q := dnsQuery(dom, dnsz.SOA, 0) // DO set
	q[3] |= 0x10
	if r := parseReply(t, s.dnsAnswer("192.0.2.9", q, pub, true)); r.raw[3]&0x10 == 0 || r.raw[len(r.raw)-4] != 0x80 {
		t.Fatalf("CD and DO: %x", r.raw)
	}
	// a label holding a dot is not two labels: no such name, and the SOA on the wire is whole
	dotted := []byte{0xbe, 0xef, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	dotted = append(dotted, byte(len("bwp-db01."+strings.Split(dom, ".")[0])))
	dotted = append(dotted, "bwp-db01."+strings.Split(dom, ".")[0]...)
	for _, l := range strings.Split(dom, ".")[1:] {
		dotted = append(append(dotted, byte(len(l))), l...)
	}
	dotted = append(dotted, 0, 0, 1, 0, 1)
	if r := parseReply(t, s.dnsAnswer("192.0.2.9", dotted, pub, true)); r.rcode == 0 && r.an > 0 {
		t.Fatalf("dotted label answered: %+v", r)
	} else if r.rcode == 3 && !bytes.Contains(r.raw, []byte("\x0ahostmaster")) {
		t.Fatalf("dotted label's SOA: %q", r.raw)
	}
	// the company's public names give the address -dns-records publishes for them
	for _, rr := range w.PublicRecords(pub.String()) {
		if rr.Type == dnsz.A && !strings.HasSuffix(rr.Name, "."+dom) {
			if r := ask(rr.Name, dnsz.A, -1, true); r.an != 1 || !bytes.HasSuffix(r.raw, pub.AsSlice()) {
				t.Fatalf("%s outside: %x", rr.Name, r.raw)
			}
		}
	}
	if r := ask(winshell.ADGUID(winshell.DSADN("BWP-DC01", w.AD.DNS))+"._msdcs."+dom, dnsz.CNAME, -1, true); r.an != 1 {
		t.Fatalf("DSA GUID CNAME: %+v", r)
	}
	if r := ask("gc._msdcs."+dom, dnsz.A, -1, true); r.an != 1 {
		t.Fatalf("gc._msdcs: %+v", r)
	}
	// 0x20: the question comes back in the case it was asked, and so do the names that point at it
	mixed := "bWp-Db01." + strings.ToUpper(dom[:1]) + dom[1:]
	if r := ask(mixed, dnsz.A, -1, true); !bytes.Contains(r.raw, []byte("bWp-Db01")) || bytes.Contains(r.raw, []byte("bwp-db01")) {
		t.Fatalf("0x20: %q", r.raw)
	}
	if r := ask("bwp-db01."+dom, dnsz.A, 0, true); r.ar != 1 || !bytes.HasSuffix(r.raw, []byte{0, 0, 41, 0x0f, 0xa0, 0, 0, 0x80, 0, 0, 0}) {
		t.Fatalf("EDNS: Windows' OPT, 4000 bytes, DO echoed: %x", r.raw)
	}
	if r := ask("bwp-db01."+dom, dnsz.A, 1, true); r.ar != 1 || r.an != 0 || r.raw[len(r.raw)-6] != 1 {
		t.Fatalf("EDNS version 1: BADVERS: %x", r.raw)
	}
	if r := ask(dom, dnsz.AXFR, -1, false); r.rcode != 5 {
		t.Fatalf("AXFR: %+v", r)
	}
	if r := ask(dom, dnsz.ANY, -1, true); !r.tc || r.an != 0 {
		t.Fatalf("ANY over UDP: %+v", r)
	}
	if r := ask(dom, dnsz.ANY, -1, false); r.tc || r.an < 3 {
		t.Fatalf("ANY over TCP: %+v", r)
	}
	if r := ask("example.org", dnsz.A, -1, true); r.rcode != 5 {
		t.Fatalf("outside its zones: %+v", r)
	}
	// generated hosts: none until the maze gives one away, then it stays
	a, _ := s.T.Resolve(nil, "fp|192.0.2.70")
	next := w.MazeNext(s.T.Root(a).ID, w.Web.Host)
	if len(next) == 0 {
		t.Fatal("no maze")
	}
	unreg := regexp.MustCompile(`\d\d$`).ReplaceAllString(next[0], "99")
	if w.Registered(unreg) {
		unreg = regexp.MustCompile(`\d\d$`).ReplaceAllString(next[0], "98")
	}
	if r := ask(strings.ToLower(unreg)+"."+dom, dnsz.A, -1, true); r.rcode != 3 {
		t.Fatalf("a name the maze never gave away: %+v", r)
	}
	if r := ask(strings.ToLower(next[0])+"."+dom, dnsz.A, -1, true); r.rcode != 0 || r.an != 1 {
		t.Fatalf("a name it did: %+v", r)
	}
	soa := func() string { return w.DNS().Lookup(dom, dnsz.SOA).Answer[0].Data }
	before := soa()
	w.MazeNext("someone else", next[0])
	if soa() == before {
		t.Fatal("the serial rises as hosts register")
	}
}

// One resolver: every name the world shows resolves the same from the DC's listener, a Linux
// host's tools and a Windows host's nslookup; a name it never gave away fails everywhere. Plug-ins'
// hosts and public names (the Vite dev host, the newsroom fixture's) are names like the rest.
func TestDNSConsistent(t *testing.T) {
	defer salt.Set(nil)
	for _, seed := range []string{"dns-1", "dns-2", "dns-3"} {
		salt.Set([]byte(seed))
		s := loadWith(t, "vite-dev-server", "newsroom")
		w := s.P.world
		dom := strings.ToLower(w.AD.DNS)
		dc := netip.MustParseAddr(w.WinHost(w.AD.DCs[0]).Addr)
		a, _ := s.T.Resolve(nil, "fp|192.0.2.71")
		root := s.T.Root(a).ID
		names := map[string]bool{}
		for _, n := range w.MazeNext(root, w.Web.Host) {
			names[strings.ToLower(n)] = true
		}
		lin := s.hostView(a, w.DB.Host)
		for n := range lin.Peers {
			names[n] = true
		}
		plugged := 0
		for _, pl := range s.P.plugins {
			for _, h := range pl.Hosts {
				names[strings.ToLower(h.Hostname)], plugged = true, plugged+1
				if !w.DNSConf.Reverse {
					continue
				}
				if o := shell.Run(lin, "dig +short -x "+h.Addr, ""); o.Stdout != strings.ToLower(h.Hostname)+"."+dom+".\n" {
					t.Fatalf("%s: PTR of %s: %+v", seed, h.Hostname, o)
				}
			}
		}
		if plugged != 3 /* vite, newsroom, rules */ || !slices.ContainsFunc(w.DNSConf.Public, func(p world.PublicName) bool { return p.Name == "newsroom" }) {
			t.Fatalf("%s: the plug-ins' hosts or public name are missing", seed)
		}
		for _, l := range strings.Split(shell.Run(lin, "cat /etc/hosts", "").Stdout, "\n") {
			if f := strings.Fields(l); len(f) > 1 && !strings.HasPrefix(f[0], "#") && !strings.Contains(f[0], ":") && !strings.HasPrefix(f[0], "127.") {
				names[strings.ToLower(f[1])] = true
			}
		}
		lin = s.hostView(a, w.DB.Host) // with the hosts just registered
		win := s.winRunView(a, w.Web.Host)
		var fqdns []string
		for n := range names {
			fqdns = append(fqdns, n+"."+dom)
		}
		for _, p := range w.DNSConf.Public {
			if p.Name == "@" {
				fqdns = append(fqdns, strings.ToLower(w.Domain))
			} else {
				fqdns = append(fqdns, strings.ToLower(p.Name)+"."+strings.ToLower(w.Domain))
			}
		}
		for _, n := range fqdns {
			r := parseReply(t, s.dnsAnswer("192.0.2.9", dnsQuery(n, dnsz.A, -1), dc, false))
			want, out := w.DNS().Lookup(n, dnsz.A), w.DNSOutside(dc.String()).Lookup(n, dnsz.A) // public names: their published address outside
			if r.rcode != 0 || r.an != 1 || len(want.Answer) != 1 || len(out.Answer) != 1 {
				t.Fatalf("%s: %s: listener %+v", seed, n, r)
			}
			addr := want.Answer[0].Data
			if !bytes.HasSuffix(r.raw, netip.MustParseAddr(out.Answer[0].Data).AsSlice()) {
				t.Fatalf("%s: %s: listener does not give %s", seed, n, out.Answer[0].Data)
			}
			if o := shell.Run(lin, "getent hosts "+n, ""); o.Exit != 0 || !strings.HasPrefix(o.Stdout, addr+" ") {
				t.Fatalf("%s: getent hosts %s: %+v (want %s)", seed, n, o, addr)
			}
			if o := shell.Run(lin, "dig +short "+n, ""); o.Stdout != addr+"\n" {
				t.Fatalf("%s: dig %s: %+v", seed, n, o)
			}
			if o := winshell.Run(win, "nslookup "+n, s.tools()); !strings.Contains(strings.ReplaceAll(o.Stdout, "\r", ""), "Address:  "+addr+"\n") {
				t.Fatalf("%s: nslookup %s on Windows: %+v", seed, n, o)
			}
			if short, _, _ := strings.Cut(n, "."); strings.HasSuffix(n, "."+dom) {
				if o := shell.Run(lin, "ping -c 1 "+short, ""); !strings.Contains(o.Stdout, " ("+addr+") 56(84)") || !strings.Contains(o.Stdout, ", 1 received") ||
					!strings.Contains(o.Stdout, "time 0ms") || o.Sleep >= 5 { // at most the reverse lookup's forwarding wait
					t.Fatalf("%s: ping %s: %+v", seed, short, o)
				}
			}
		}
		// a name of the maze's pattern that no one was given: nowhere
		var any string
		pat := regexp.MustCompile(`\d\d$`) // not a themed name
		for n := range names {
			if w.Registered(n) && pat.MatchString(n) {
				any = n
			}
		}
		for i := 0; any == "" && i < 100; i++ { // all this adversary was given are themed: another's
			for _, n := range w.MazeNext(fmt.Sprint("dns-pattern-", i), w.Web.Host) {
				if pat.MatchString(n) {
					any = n
				}
			}
		}
		unreg := regexp.MustCompile(`\d\d$`).ReplaceAllString(any, "97")
		if w.Registered(unreg) {
			t.Fatalf("%s: %s registered", seed, unreg)
		}
		n := unreg + "." + dom
		if r := parseReply(t, s.dnsAnswer("192.0.2.9", dnsQuery(n, dnsz.A, -1), dc, false)); r.rcode != 3 {
			t.Fatalf("%s: listener %s: %+v", seed, n, r)
		}
		if o := shell.Run(lin, "getent hosts "+unreg, ""); o.Exit != 2 {
			t.Fatalf("%s: getent %s: %+v", seed, unreg, o)
		}
		if o := shell.Run(lin, "ssh "+unreg+" id", ""); !strings.Contains(o.Stderr, "Name or service not known") {
			t.Fatalf("%s: ssh %s: %+v", seed, unreg, o)
		}
		if o := winshell.Run(win, "nslookup "+unreg, s.tools()); !strings.Contains(o.Stderr+o.Stdout, "Non-existent domain") {
			t.Fatalf("%s: nslookup %s: %+v", seed, unreg, o)
		}
		if o := winshell.Run(win, "ping "+unreg, s.tools()); !strings.Contains(o.Stdout, "could not find host") {
			t.Fatalf("%s: ping %s: %+v", seed, unreg, o)
		}
		// a zone transfer: the DC refuses it, from outside and in
		if r := parseReply(t, s.dnsAnswer("192.0.2.9", dnsQuery(dom, dnsz.AXFR, -1), dc, false)); r.rcode != 5 {
			t.Fatalf("%s: listener AXFR: %+v", seed, r)
		}
		if o := shell.Run(lin, "dig @"+dc.String()+" "+dom+" AXFR", ""); !strings.HasSuffix(o.Stdout, ";; global options: +cmd\n; Transfer failed.\n") {
			t.Fatalf("%s: dig AXFR: %+v", seed, o)
		}
		if o := shell.Run(lin, "host -l "+dom+" "+dc.String(), ""); o.Exit != 1 || !strings.HasSuffix(o.Stdout, "Host "+dom+" not found: 5(REFUSED)\n; Transfer failed.\n") {
			t.Fatalf("%s: host -l: %+v", seed, o)
		}
		// the Windows members' DNS servers are the zone's name servers
		ns := map[string]bool{}
		for _, rr := range w.DNS().Lookup(dom, dnsz.NS).Additional {
			ns[rr.Data] = true
		}
		for _, a := range win.DNS {
			if !ns[a] && a != "127.0.0.1" {
				t.Fatalf("%s: %s's DNS server %s is no name server of %s", seed, win.Hostname, a, dom)
			}
		}
		// an internet name: SERVFAIL from every host, after the DC's forwarding timeout
		if o := shell.Run(lin, "host attacker-oob.net", ""); o.Stdout != "Host attacker-oob.net not found: 2(SERVFAIL)\n" || o.Sleep < 3 {
			t.Fatalf("%s: host: %+v", seed, o)
		}
		if o := shell.Run(lin, "curl -s http://attacker-oob.net/x", ""); o.Exit != 6 {
			t.Fatalf("%s: curl: %+v", seed, o)
		}
		if o := winshell.Run(win, "nslookup attacker-oob.net", s.tools()); !strings.Contains(o.Stderr+o.Stdout, "Server failed") {
			t.Fatalf("%s: nslookup: %+v", seed, o)
		}
		// resolvectl names the DCs, as /etc/resolv.conf's search line names the AD domain
		if o := shell.Run(lin, "resolvectl status", ""); !strings.Contains(o.Stdout, "DNS Servers: "+dc.String()) || !strings.Contains(o.Stdout, "DNS Domain: "+dom) {
			t.Fatalf("%s: resolvectl: %+v", seed, o)
		}
		if o := shell.Run(lin, "cat /etc/resolv.conf", ""); !strings.HasSuffix(o.Stdout, "search "+dom+"\n") {
			t.Fatalf("%s: resolv.conf: %s", seed, o.Stdout)
		}
	}
}

// No name in a deployment ends in a reserved name: not the company's domain, its AD domain, its
// mail, its pages, its hosts' files, its DNS or its directory, with or without -domain-tld; nor a
// plug-in's hosts, vhosts or public names (the Vite plug-in and the newsroom fixture).
func TestNoReservedNames(t *testing.T) {
	defer salt.Set(nil)
	defer func() { world.PublicTLD, world.DNSZone = "", "" }()
	envExample := regexp.MustCompile(`(?i)\.env\.example\b`)
	for _, c := range []struct{ seed, tld, zone string }{{"tld-1", "", ""}, {"tld-2", "", "ad"}, {"tld-3", "com", ""}, {"tld-4", "co.uk", "ad"}} {
		salt.Set([]byte(c.seed))
		world.PublicTLD, world.DNSZone = c.tld, c.zone // the AD zone renamed to the operator's delegated subdomain, as labels
		p, err := LoadPersona(personaWith(t, "vite-dev-server", "newsroom"))
		if err != nil {
			t.Fatal(err)
		}
		if c.zone != "" && p.world.AD.DNS != c.zone+"."+p.Generated().Domain {
			t.Fatalf("%s: AD domain %s, want %s.%s", c.seed, p.world.AD.DNS, c.zone, p.Generated().Domain)
		}
		g := p.Generated()
		if world.Reserved(g.Domain) || !strings.HasSuffix(g.AD, "."+g.Domain) || g.TLDChosen != (c.tld == "") {
			t.Fatalf("%s: %+v", c.seed, g)
		}
		if c.tld != "" && !strings.HasSuffix(g.Domain, "."+c.tld) {
			t.Fatalf("%s: %s does not end in -domain-tld %s", c.seed, g.Domain, c.tld)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		var b strings.Builder
		a, _ := s.T.Resolve(nil, "fp|192.0.2.72")
		for _, n := range p.world.MazeNext(s.T.Root(a).ID, p.world.Web.Host) {
			if h := p.world.MazeHost(n); h != nil {
				j, _ := json.Marshal(h)
				b.Write(j)
			}
			if h := p.world.MazeLinux(n); h != nil {
				j, _ := json.Marshal(h)
				b.Write(j)
			}
		}
		j, _ := json.Marshal(p.world)
		b.Write(j)
		j, _ = json.Marshal(p.world.DNS())
		b.Write(j)
		j, _ = json.Marshal(p.world.DNSOutside("198.51.100.7"))
		b.Write(j)
		b.WriteString(strings.ReplaceAll(p.PublicZone("198.51.100.7"), world.MXPlaceholder, ""))
		for _, pl := range p.plugins {
			for _, sv := range pl.Services {
				b.WriteString(strings.Join(sv.VHosts, " ") + " " + sv.Host + "\n")
			}
		}
		if !strings.Contains(b.String(), "newsroom."+g.Domain) {
			t.Fatalf("%s: the newsroom fixture's names are not in the corpus", c.seed)
		}
		for path := range p.pages {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
			b.WriteString(rec.Body.String())
		}
		for _, pl := range p.plugins {
			for _, m := range pl.Modules {
				b.Write(m.Respond.body)
				b.Write(m.Respond.errorPage)
				if m.Respond.tmpl != nil {
					b.WriteString(m.Respond.tmpl.Tree.Root.String())
				}
			}
		}
		for _, e := range s.ldapDir(&ldapState{a: a}) {
			b.WriteString(e.dn)
			for _, at := range e.attrs {
				for _, v := range at.Vals {
					b.Write(v)
				}
			}
		}
		lin := s.hostView(a, p.world.DB.Host)
		for _, cmd := range []string{"hostname -f", "cat /etc/resolv.conf", "resolvectl status", "dig " + g.AD + " SOA", "nslookup www." + g.Domain, "host -t srv _ldap._tcp." + g.AD} {
			o := shell.Run(lin, cmd, "")
			b.WriteString(o.Stdout + o.Stderr)
		}
		win := s.winRunView(a, p.world.Web.Host)
		for _, cmd := range []string{"nslookup -type=soa " + g.AD, "ipconfig /all", "nltest /dsgetdc:" + g.AD} {
			o := winshell.Run(win, cmd, s.tools())
			b.WriteString(o.Stdout + o.Stderr)
		}
		all := envExample.ReplaceAllString(b.String(), "")
		for _, bad := range []string{".example", "DC=example", ".invalid"} {
			if i := strings.Index(all, bad); i >= 0 {
				t.Fatalf("%s: %q in %q", c.seed, bad, all[max(0, i-120):min(len(all), i+40)])
			}
		}
	}
}

// The plug-ins' self-tests reveal generated hosts to no one: starting the server adds none to the zone.
func TestSelfTestRegistersNoHosts(t *testing.T) {
	defer func() { world.DNSHostsFile = "" }()
	world.DNSHostsFile = filepath.Join(t.TempDir(), "dns-hosts")
	s := load(t)
	before := s.P.world.DNS().Lookup(strings.ToLower(s.P.world.AD.DNS), dnsz.SOA).Answer[0].Data
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	if _, err := os.Stat(world.DNSHostsFile); err == nil {
		b, _ := os.ReadFile(world.DNSHostsFile)
		t.Fatalf("the self-test registered %q", b)
	}
	if after := s.P.world.DNS().Lookup(strings.ToLower(s.P.world.AD.DNS), dnsz.SOA).Answer[0].Data; after != before {
		t.Fatalf("serial moved: %s, %s", before, after)
	}
}

// -dns-records' output loads in BIND (named-checkzone, when installed), with the delegation's glue.
func TestDNSRecordsLoad(t *testing.T) {
	defer salt.Set(nil)
	salt.Set([]byte("records-1"))
	s := load(t)
	z := s.P.PublicZone("198.51.100.7")
	w := s.P.world
	dom := strings.ToLower(w.Domain)
	dc := strings.ToLower(w.AD.DCs[0])
	for _, want := range []string{"@                        3600   IN  A     198.51.100.7\n", "\nwww ", "MX    10 " + world.MXPlaceholder + ".  ; FILL IN",
		"TXT   \"v=spf1 mx -all\"", "\n_dmarc ", "\ncorp                     3600   IN  NS    " + dc + ".corp  ; delegation", "\n" + dc + ".corp            3600   IN  A     198.51.100.7  ; glue"} {
		if !strings.Contains(z, want) {
			t.Fatalf("missing %q in\n%s", want, z)
		}
	}
	if strings.Contains(z, "registry") {
		t.Fatalf("an internal-only name is published:\n%s", z)
	}
	nc, err := exec.LookPath("named-checkzone")
	if err != nil {
		t.Skip("named-checkzone (bind9-utils) not installed")
	}
	f := filepath.Join(t.TempDir(), "zone")
	os.WriteFile(f, []byte("$TTL 3600\n@ IN SOA ns1.provider.invalid. hostmaster."+dom+". 1 7200 3600 1209600 3600\n@ IN NS ns1.provider.invalid.\n"+z), 0o600)
	if out, err := exec.Command(nc, "-i", "local", dom, f).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s\n%s", err, out, z)
	}
}

// The full path a resolver on the internet takes: unbound, with the AD zone stubbed to the listener
// (as the parent's delegation sends it), 0x20 and QNAME minimisation on. Runs when unbound is installed.
func TestDNSThroughUnbound(t *testing.T) {
	ub, err1 := exec.LookPath("unbound")
	dig, err2 := exec.LookPath("dig")
	if err1 != nil || err2 != nil || os.Getenv("LABREA_UNBOUND") == "" {
		t.Skip("set LABREA_UNBOUND=1 with unbound and dig installed")
	}
	s := load(t)
	w := s.P.world
	dom := strings.ToLower(w.AD.DNS)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, lport, _ := strings.Cut(pc.LocalAddr().String(), ":")
	go s.ServeDNS(nopListener{}, pc, "127.0.0.1")
	dir := t.TempDir()
	conf := filepath.Join(dir, "unbound.conf")
	os.WriteFile(conf, []byte("server:\n  interface: 127.0.0.1@15399\n  port: 15399\n  do-daemonize: no\n  use-syslog: no\n  username: \"\"\n  chroot: \"\"\n  directory: \""+dir+"\"\n  pidfile: \"\"\n"+
		"  use-caps-for-id: yes\n  qname-minimisation: yes\n  do-not-query-localhost: no\n  do-ip6: no\n  outgoing-interface: 127.0.0.1\n  do-tcp: no\n  access-control: 127.0.0.0/8 allow\n  module-config: \"iterator\"\n"+
		"stub-zone:\n  name: \""+dom+"\"\n  stub-addr: 127.0.0.1@"+lport+"\n"), 0o600)
	cmd := exec.Command(ub, "-d", "-c", conf)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	time.Sleep(time.Second)
	q := func(args ...string) string {
		out, _ := exec.Command(dig, append([]string{"@127.0.0.1", "-p", "15399", "+tries=1", "+time=3"}, args...)...).CombinedOutput()
		t.Logf("dig %s:\n%s", strings.Join(args, " "), out)
		return string(out)
	}
	if o := q(strings.ToLower(w.DB.Host) + "." + dom); !strings.Contains(o, "status: NOERROR") || !strings.Contains(o, w.Host(w.DB.Host).Addr) {
		t.Fatal("persona host")
	}
	if o := q("_ldap._tcp."+dom, "SRV"); !strings.Contains(o, "389 "+strings.ToLower(w.AD.DCs[0])+"."+dom) {
		t.Fatal("SRV")
	}
	time.Sleep(time.Second) // the listener's per-source limit
	a, _ := s.T.Resolve(nil, "fp|192.0.2.73")
	next := strings.ToLower(w.MazeNext(s.T.Root(a).ID, w.Web.Host)[0])
	if o := q(next + "." + dom); !strings.Contains(o, "status: NOERROR") {
		t.Fatal("registered generated host")
	}
	if o := q(regexp.MustCompile(`\d\d$`).ReplaceAllString(next, "97") + "." + dom); !strings.Contains(o, "status: NXDOMAIN") {
		t.Fatal("unregistered generated host")
	}
	if o := q("nope." + dom); !strings.Contains(o, "status: NXDOMAIN") {
		t.Fatal("unknown name")
	}
}

// A shipped persona whose world names its domain .example lists the TLDs a deployment takes instead:
// without them, a deployment with no -domain-tld would serve .example everywhere.
func TestPersonasDeclareTLDs(t *testing.T) {
	files, _ := filepath.Glob("../../personas/*/persona.yaml")
	if len(files) == 0 {
		t.Fatal("no personas")
	}
	for _, f := range files {
		w, _ := os.ReadFile(filepath.Join(filepath.Dir(f), "world.yaml"))
		p, _ := os.ReadFile(f)
		if regexp.MustCompile(`(?m)^domain: *[a-z0-9-]+\.example\b`).Match(w) && !regexp.MustCompile(`(?m)^  tlds: *\[ *[a-z]`).Match(p) {
			t.Errorf("%s: the world's domain ends in .example and identity declares no tlds", f)
		}
	}
}

// LDAP holds the AD-integrated zones as adidnsdump reads them: one dnsNode per owner name the DC's
// DNS serves, its records in dnsRecord (MS-DNSP 2.3.2.2).
func TestLDAPDNSZones(t *testing.T) {
	s := load(t)
	w := s.P.world
	a, _ := s.T.Resolve(nil, "fp|192.0.2.74")
	nodes := map[string][][]byte{}
	for _, e := range s.ldapDir(&ldapState{a: a}) {
		if at := e.get("dnsRecord"); at != nil {
			nodes[strings.ToLower(e.dn)] = at.Vals
		}
	}
	base := strings.ToLower(s.ldapBase())
	want := 0
	for _, z := range w.DNS().Zones {
		p := "domaindnszones"
		if strings.HasPrefix(z.Origin, "_msdcs.") {
			p = "forestdnszones"
		}
		owners := map[string]bool{}
		for _, rr := range z.RRs {
			rel := "@"
			if n := strings.ToLower(rr.Name); n != z.Origin {
				rel = strings.TrimSuffix(n, "."+z.Origin)
			}
			owners[rel] = true
		}
		for rel := range owners {
			if nodes["dc="+rel+",dc="+z.Origin+",cn=microsoftdns,dc="+p+","+base] == nil {
				t.Fatalf("no dnsNode %s in %s", rel, z.Origin)
			}
		}
		want += len(owners)
	}
	if len(nodes) != want {
		t.Fatalf("%d dnsNodes, %d owner names", len(nodes), want)
	}
	db := w.Host(w.DB.Host)
	recs := nodes["dc="+strings.ToLower(db.Hostname)+",dc="+strings.ToLower(w.AD.DNS)+",cn=microsoftdns,dc=domaindnszones,"+base]
	ip := netip.MustParseAddr(db.Addr).As4()
	if len(recs) != 1 || binary.LittleEndian.Uint16(recs[0][2:]) != dnsz.A || recs[0][4] != 5 || recs[0][5] != 0xf0 || !bytes.Equal(recs[0][24:], ip[:]) {
		t.Fatalf("%s's dnsRecord: %x", db.Hostname, recs)
	}
}

// The Azure endpoints the hosts' HTTP clients reach resolve in their DNS, as the DCs' forwarders
// answer them: not authoritatively, to the company's own clients only, and without the wait a
// failed forward takes. A vault that does not exist is NXDOMAIN, as curl's "Could not resolve" says.
func TestAzureNamesResolve(t *testing.T) {
	s := load(t)
	w := s.P.world
	a, _ := s.T.Resolve(nil, "fp|192.0.2.74")
	lin := s.hostView(a, w.DB.Host)
	win := s.winRunView(a, w.Web.Host)
	vault, acct := strings.ToLower(w.Tenant.Vaults[0].Name)+".vault.azure.net", strings.ToLower(w.Tenant.Storage[0].Name)+".blob.core.windows.net"
	for _, n := range []string{"management.azure.com", "login.microsoftonline.com", "graph.microsoft.com", vault, acct} {
		addrs, _, _ := w.DNS().Addrs(n)
		if len(addrs) == 0 {
			t.Fatalf("%s: no address", n)
		}
		if o := shell.Run(lin, "getent hosts "+n, ""); o.Exit != 0 || !strings.HasPrefix(o.Stdout, addrs[0]+" ") || o.Sleep >= 3 {
			t.Fatalf("getent hosts %s: %+v", n, o)
		}
		if o := shell.Run(lin, "dig +short "+n, ""); !strings.HasSuffix(o.Stdout, addrs[len(addrs)-1]+"\n") || !strings.Contains(o.Stdout, ".\n") {
			t.Fatalf("dig +short %s: %+v", n, o)
		}
		if o := shell.Run(lin, "dig @"+lin.Resolvers[0]+" "+n, ""); !strings.Contains(o.Stdout, "flags: qr rd ra;") || !strings.Contains(o.Stdout, "status: NOERROR") {
			t.Fatalf("dig at the DC %s: %+v", n, o)
		}
		if o := winshell.Run(win, "nslookup "+n, s.tools()); !strings.Contains(o.Stderr, "Non-authoritative answer:") || !strings.Contains(o.Stdout, addrs[0]) || !strings.Contains(o.Stdout, "Aliases:  "+n) {
			t.Fatalf("nslookup %s: %+v", n, o)
		}
		// the DC listener recurses for no one on the internet
		if r := parseReply(t, s.dnsAnswer("192.0.2.9", dnsQuery(n, dnsz.A, -1), netip.MustParseAddr("198.51.100.7"), true)); r.rcode != 5 {
			t.Fatalf("listener %s: %+v", n, r)
		}
	}
	if o := shell.Run(lin, "curl -s https://kv-nope-prod.vault.azure.net/secrets?api-version=7.4", ""); o.Exit != 6 {
		t.Fatalf("curl to no vault: %+v", o)
	}
	if o := shell.Run(lin, "getent hosts kv-nope-prod.vault.azure.net", ""); o.Exit != 2 || o.Sleep >= 3 {
		t.Fatalf("getent no vault: %+v", o)
	}
	if o := shell.Run(lin, "host portal.azure.com", ""); !strings.Contains(o.Stdout, "SERVFAIL") {
		t.Fatalf("a name no client reaches: %+v", o)
	}
}
