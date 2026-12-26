package world

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"labrea/internal/dnsz"
	"labrea/internal/winshell"
)

// The world's DNS: the zones the domain controllers hold, built from the world's hosts, the
// generated hosts that exist, and what the persona says about its names. One view answers the DNS
// listener and every shell, so a name resolves the same from wherever it is asked.

// DNSConf is what a persona says about its DNS beyond its hosts.
type DNSConf struct {
	// Reverse: the DCs hold reverse lookup zones (one per /16 the hosts use), with PTR records.
	Reverse bool `yaml:"reverse"`
	// Records are static records in the AD zone an admin added: name -> address (A) or host name (CNAME).
	Records map[string]string `yaml:"records"`
	// Public are names in the company's own domain ("@" its apex) and the world host that serves
	// each. Inside, the DCs hold a copy of the domain (split-brain) giving the host's address; outside,
	// the operator publishes them at the public address (labrea -dns-records).
	Public []PublicName `yaml:"public"`
	TXT    []string     `yaml:"txt"`   // the domain apex's TXT records (SPF)
	DMARC  string       `yaml:"dmarc"` // _dmarc's TXT record
}

// PublicName is a name in the company's own domain.
type PublicName struct {
	Name     string `yaml:"name"`
	Host     string `yaml:"host"`
	Internal bool   `yaml:"internal"` // only the inside resolves it: the operator publishes nothing for it
}

// DNSHostsFile keeps the generated hosts the root world has given away and their addresses, a
// "name address" line each, so the zone keeps them over restarts; empty keeps them in memory only.
// A world inside the maze has a file of its own (Opts.HostsFile).
var DNSHostsFile string

// dnsHostsMax bounds the registry. shortcut: past it new generated hosts still work but do not
// resolve; raise it (or expire hosts no adversary reached) if a long deployment fills it.
const dnsHostsMax = 4096

// dnsReg is the generated hosts that exist: given away to some adversary, so in the zone.
type dnsReg struct {
	mu     sync.Mutex
	names  map[string]string // lower case name -> its address
	taken  map[string]bool   // the addresses in names
	loaded bool
	view   *dnsz.View
	gen    int // changes to names; serial is gen when view was built
	serial int
	out    *dnsz.View
	outOf  *dnsz.View // the view out was made from, at outPub
	outPub string
	hold   atomic.Int32 // above 0: no adversary is asking (the plug-ins' self-tests)
	temp   []string     // names registered while held: in the zone until the hold ends, never saved
}

// HoldRegistry makes what the world gives away until release is called temporary: the plug-ins'
// self-tests and replays reveal hosts to no one, and must not grow the zone at every start. They
// still resolve while the hold lasts, so the tests can reach them.
func (w *World) HoldRegistry() (release func()) {
	r := &w.dns
	r.hold.Add(1)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.hold.Add(-1) == 0 && len(r.temp) > 0 {
			for _, n := range r.temp {
				delete(r.taken, r.names[n])
				delete(r.names, n)
			}
			r.temp, r.gen = nil, r.gen+1
		}
	}
}

// SiteName is the AD site the DCs are in: dcpromo's default, which small companies keep.
const SiteName = "Default-First-Site-Name"

// registerHosts adds generated hosts to the zone, as their dynamic updates would.
func (w *World) registerHosts(names []string) {
	r := &w.dns
	r.mu.Lock()
	defer r.mu.Unlock()
	w.loadHosts()
	var added, lines []string
	for _, n := range names {
		k := strings.ToLower(n)
		if r.names[k] == "" && len(r.names) < dnsHostsMax {
			if a := w.mazeAlloc(k); a != "" {
				r.names[k], r.taken[a] = a, true
				added, lines = append(added, k), append(lines, k+" "+a)
			}
		}
	}
	if len(added) > 0 {
		r.gen++
	}
	if r.hold.Load() > 0 {
		r.temp = append(r.temp, added...)
	} else if len(added) > 0 && w.hostsFile != "" {
		if f, err := os.OpenFile(w.hostsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			f.WriteString(strings.Join(lines, "\n") + "\n")
			f.Close()
		}
	}
}

// loadHosts reads the registry once; r.mu is held. Saved addresses stand where they still fit the
// world; hosts without one (an older file, or a persona that changed) get one, and the file is
// rewritten so they keep it. Lines of hosts this world does not know (a plug-in's kind, off this
// run) are written back as they were.
func (w *World) loadHosts() {
	r := &w.dns
	if r.loaded {
		return
	}
	r.loaded, r.names, r.taken = true, map[string]string{}, map[string]bool{}
	defer func() { // pinned hosts stand where another world's files name them, given away from the start
		for n, p := range w.pins {
			if old := r.names[n]; old != p.Addr {
				delete(r.taken, old)
				r.names[n], r.taken[p.Addr] = p.Addr, true
			}
		}
	}()
	if w.hostsFile == "" {
		return
	}
	f, err := os.Open(w.hostsFile)
	if err != nil {
		return
	}
	var order, missing, foreign []string
	seen, whole := map[string]bool{}, true
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// shortcut: a file past these bounds (or with a line too long to scan) is read only so far
		// and never rewritten, so its hosts without an address get one again at each start; raise
		// dnsHostsMax first if a long deployment reaches it.
		if len(order) >= dnsHostsMax || len(foreign) >= dnsHostsMax {
			whole = false
			break
		}
		l := append(strings.Fields(sc.Text()), "", "")
		n := strings.ToLower(l[0])
		key, p, gw, ok := w.mazeSubnet(n)
		if !ok || key != n {
			if l[0] != "" {
				foreign = append(foreign, sc.Text())
			}
			continue
		}
		if seen[n] { // the first line stands
			continue
		}
		seen[n], order = true, append(order, n)
		a, _ := netip.ParseAddr(l[1])
		size, off := uint32(1)<<(32-p.Bits()), uint32(0)
		if a.Is4() {
			off = v4u(a) & (size - 1)
		}
		// where mazeAlloc could have put it: the template's /16, clear of each subnet's ends and of every other host
		if s := a.String(); netip.PrefixFrom(p.Addr(), 16).Contains(a) && off >= 20 && off <= size-11 && !r.taken[s] && !w.mazeUsed(gw)[s] {
			r.names[n], r.taken[s] = s, true
		} else {
			missing = append(missing, n)
		}
	}
	f.Close()
	if sc.Err() != nil {
		whole = false
	}
	for _, n := range missing {
		a := w.mazeAlloc(n)
		r.names[n], r.taken[a] = a, true
	}
	if len(missing) == 0 || !whole {
		return
	}
	var b strings.Builder
	for _, n := range order {
		b.WriteString(n + " " + r.names[n] + "\n")
	}
	for _, l := range foreign {
		b.WriteString(l + "\n")
	}
	if os.WriteFile(w.hostsFile+".tmp", []byte(b.String()), 0o600) == nil {
		os.Rename(w.hostsFile+".tmp", w.hostsFile)
	}
}

// Registered reports whether a generated host is in the zone.
func (w *World) Registered(name string) bool {
	w.dns.mu.Lock()
	defer w.dns.mu.Unlock()
	w.loadHosts()
	n, _, _ := strings.Cut(strings.ToLower(name), ".")
	return w.dns.names[n] != ""
}

// DNS is the zones the world's DCs serve, as the inside sees them. The caller must not change it.
func (w *World) DNS() *dnsz.View {
	r := &w.dns
	r.mu.Lock()
	defer r.mu.Unlock()
	w.loadHosts()
	if r.view == nil || r.serial != r.gen {
		r.view, r.serial = w.buildDNS(), r.gen
	}
	return r.view
}

// DNSOutside is the same zones as a resolver on the internet sees them from the DNS listener: the
// DCs' names, and the company's public names (as -dns-records publishes them), give pub, the address
// La Brea serves them on, so resolvers that follow the delegation keep reaching it. Every other name
// gives its world address, as a leaked internal zone does.
func (w *World) DNSOutside(pub string) *dnsz.View {
	v := w.DNS()
	if pub == "" || w.AD == nil {
		return v
	}
	dc := map[string]bool{}
	for _, n := range w.AD.DCs {
		if h := w.WinHost(n); h != nil {
			dc[h.Addr] = true
		}
	}
	public := map[string]bool{}
	for _, rr := range w.PublicRecords(pub) {
		if rr.Type == dnsz.A {
			public[rr.Name] = true
		}
	}
	r := &w.dns
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outOf == v && r.outPub == pub {
		return r.out
	}
	out := &dnsz.View{}
	for _, z := range v.Zones {
		nz := &dnsz.Zone{Origin: z.Origin, Forwarded: z.Forwarded}
		for _, rr := range z.RRs {
			if rr.Type == dnsz.A && (dc[rr.Data] || public[strings.ToLower(rr.Name)]) {
				rr.Data = pub
			}
			nz.RRs = append(nz.RRs, rr)
		}
		out.Zones = append(out.Zones, nz)
	}
	r.out, r.outOf, r.outPub = out, v, pub
	return out
}

// dnsBase is a zone's SOA serial before the dynamic updates generated hosts make: AD-integrated
// zones count every update a DC has taken, so a few years' worth.
func (w *World) dnsBase(zone string) int {
	return 1000 + int(w.mazeHash("dns serial", zone)%9000)
}

func (w *World) buildDNS() *dnsz.View {
	v := &dnsz.View{}
	if w.AD == nil {
		return v
	}
	ad := strings.ToLower(w.AD.DNS)
	var dcs []string
	for _, n := range w.AD.DCs {
		dcs = append(dcs, strings.ToLower(n)+"."+ad)
	}
	newZone := func(origin string, serial int) *dnsz.Zone {
		// Windows' defaults: the DC that answers is the primary, hostmaster the contact; refresh 15
		// min, retry 10 min, expire 1 day, minimum (negative) TTL 1 hour.
		z := &dnsz.Zone{Origin: origin, RRs: []dnsz.RR{{Name: origin, Type: dnsz.SOA, TTL: 3600,
			Data: fmt.Sprintf("%s hostmaster.%s %d 900 600 86400 3600", dcs[0], origin, serial)}}}
		for _, d := range dcs {
			z.RRs = append(z.RRs, dnsz.RR{Name: origin, Type: dnsz.NS, TTL: 3600, Data: d})
		}
		v.Zones = append(v.Zones, z)
		return z
	}
	main := newZone(ad, w.dnsBase(ad)+len(w.dns.names))
	msdcs := newZone("_msdcs."+ad, w.dnsBase("_msdcs."+ad))
	add := func(z *dnsz.Zone, name string, t uint16, ttl uint32, data string) {
		z.RRs = append(z.RRs, dnsz.RR{Name: name, Type: t, TTL: ttl, Data: data})
	}
	srv := func(z *dnsz.Zone, name string, port int, only ...string) {
		if only == nil {
			only = dcs
		}
		for _, d := range only {
			add(z, name, dnsz.SRV, 600, fmt.Sprintf("0 100 %d %s", port, d))
		}
	}
	site := SiteName + "._sites."
	// What Netlogon registers for each DC (its netlogon.dns): TTL 600.
	for i, n := range w.AD.DCs {
		if h := w.WinHost(n); h != nil {
			add(main, ad, dnsz.A, 600, h.Addr)
			add(main, "DomainDnsZones."+ad, dnsz.A, 600, h.Addr)
			add(main, "ForestDnsZones."+ad, dnsz.A, 600, h.Addr)
			add(msdcs, "gc._msdcs."+ad, dnsz.A, 600, h.Addr)
			add(msdcs, winshell.ADGUID(winshell.DSADN(n, w.AD.DNS))+"._msdcs."+ad, dnsz.CNAME, 600, dcs[i])
		}
	}
	for _, p := range []string{"", site} {
		srv(main, "_ldap._tcp."+p+ad, 389)
		srv(main, "_kerberos._tcp."+p+ad, 88)
		srv(main, "_gc._tcp."+p+ad, 3268)
		srv(main, "_ldap._tcp."+p+"DomainDnsZones."+ad, 389)
		srv(main, "_ldap._tcp."+p+"ForestDnsZones."+ad, 389)
		srv(msdcs, "_ldap._tcp."+p+"dc._msdcs."+ad, 389)
		srv(msdcs, "_kerberos._tcp."+p+"dc._msdcs."+ad, 88)
		srv(msdcs, "_ldap._tcp."+p+"gc._msdcs."+ad, 3268)
	}
	srv(main, "_kerberos._udp."+ad, 88)
	srv(main, "_kpasswd._tcp."+ad, 464)
	srv(main, "_kpasswd._udp."+ad, 464)
	srv(msdcs, "_ldap._tcp.pdc._msdcs."+ad, 389, dcs[0])
	srv(msdcs, "_ldap._tcp."+winshell.ADGUID(winshell.DomainDN(w.AD.DNS))+".domains._msdcs."+ad, 389)

	// Hosts: Windows members register their own A records (TTL 20 min); an admin added the Linux
	// servers' by hand (the zone's default, 1 hour).
	type host struct {
		name, addr string
		ttl        uint32
	}
	var hosts []host
	for _, h := range w.WinHosts {
		if strings.EqualFold(h.DNSDomain, ad) {
			hosts = append(hosts, host{strings.ToLower(h.Hostname) + "." + ad, h.Addr, 1200})
		}
	}
	pods := map[string]bool{}
	if c := w.Cluster; c != nil {
		for _, p := range c.Pods {
			pods[p.Host] = true
		}
		for _, n := range c.Nodes {
			hosts = append(hosts, host{strings.ToLower(n.Name) + "." + ad, n.Addr, 3600})
		}
	}
	for _, h := range w.Hosts {
		if !pods[h.Hostname] {
			hosts = append(hosts, host{strings.ToLower(h.Hostname) + "." + ad, h.Addr, 3600})
		}
	}
	for n, a := range w.dns.names {
		ttl := uint32(3600)
		if _, _, win := w.mazeParse(n); win {
			ttl = 1200
		}
		hosts = append(hosts, host{n + "." + w.mazeDNS(n), a, ttl})
	}
	for _, h := range hosts {
		add(main, h.name, dnsz.A, h.ttl, h.addr)
	}
	for n, to := range w.DNSConf.Records {
		n = strings.ToLower(n) + "." + ad
		if a, err := netip.ParseAddr(to); err == nil {
			add(main, n, dnsz.A, 3600, a.String())
		} else if strings.Contains(to, ".") {
			add(main, n, dnsz.CNAME, 3600, strings.ToLower(to))
		} else {
			add(main, n, dnsz.CNAME, 3600, strings.ToLower(to)+"."+ad)
		}
	}
	if w.DNSConf.Reverse {
		zones := map[string]*dnsz.Zone{}
		for _, h := range hosts {
			r := dnsz.ReverseName(h.addr)
			if r == "" {
				continue
			}
			l := strings.Split(r, ".")
			o := strings.Join(l[2:], ".") // the /16
			if zones[o] == nil {
				zones[o] = newZone(o, w.dnsBase(o)+len(w.dns.names))
			}
			add(zones[o], r, dnsz.PTR, h.ttl, h.name)
		}
	}
	if dom := strings.ToLower(w.Domain); dom != "" && len(w.DNSConf.Public) > 0 { // the company's own domain, as the inside has it
		z := newZone(dom, w.dnsBase(dom))
		for _, p := range w.DNSConf.Public {
			n := dom
			if p.Name != "@" {
				n = strings.ToLower(p.Name) + "." + dom
			}
			if a := w.hostAddr(p.Host); a != "" {
				add(z, n, dnsz.A, 3600, a)
			}
		}
		for _, t := range w.DNSConf.TXT {
			add(z, dom, dnsz.TXT, 3600, t)
		}
		if w.DNSConf.DMARC != "" {
			add(z, "_dmarc."+dom, dnsz.TXT, 3600, w.DNSConf.DMARC)
		}
	}
	if w.Tenant != nil { // what the DCs' forwarders answer: the Azure endpoints the hosts reach
		v.Zones = append(v.Zones, w.Tenant.Zones()...)
	}
	for _, z := range v.Zones {
		z.Sort()
	}
	slices.SortFunc(v.Zones, func(a, b *dnsz.Zone) int { return strings.Compare(a.Origin, b.Origin) })
	return v
}

// hostAddr is a world host's address by name, "" if there is none.
func (w *World) hostAddr(name string) string {
	if h := w.WinHost(name); h != nil {
		return h.Addr
	}
	if h := w.Host(name); h != nil {
		return h.Addr
	}
	if c := w.Cluster; c != nil {
		for _, n := range c.Nodes {
			if strings.EqualFold(n.Name, name) {
				return n.Addr
			}
		}
	}
	return ""
}

// PublicRecords are the records the operator publishes for the company's domain: its public
// names at pub, and the AD zone's delegation to the DCs, with their glue at pub.
func (w *World) PublicRecords(pub string) []dnsz.RR { return w.PublicRecordsWith(pub, true) }

// PublicRecordsWith is PublicRecords, with the AD zone's delegation only when delegate says La
// Brea's DNS listener serves at pub: a delegation to an address that does not answer DNS reads
// as a broken setup.
func (w *World) PublicRecordsWith(pub string, delegate bool) []dnsz.RR {
	dom := strings.ToLower(w.Domain)
	var out []dnsz.RR
	for _, p := range w.DNSConf.Public {
		if p.Internal {
			continue
		}
		n := dom
		if p.Name != "@" {
			n = strings.ToLower(p.Name) + "." + dom
		}
		out = append(out, dnsz.RR{Name: n, Type: dnsz.A, TTL: 3600, Data: pub})
	}
	for _, t := range w.DNSConf.TXT {
		out = append(out, dnsz.RR{Name: dom, Type: dnsz.TXT, TTL: 3600, Data: t})
	}
	if w.DNSConf.DMARC != "" {
		out = append(out, dnsz.RR{Name: "_dmarc." + dom, Type: dnsz.TXT, TTL: 3600, Data: w.DNSConf.DMARC})
	}
	if w.AD != nil && delegate {
		ad := strings.ToLower(w.AD.DNS)
		for _, n := range w.AD.DCs {
			out = append(out, dnsz.RR{Name: ad, Type: dnsz.NS, TTL: 3600, Data: strings.ToLower(n) + "." + ad})
		}
		for _, n := range w.AD.DCs {
			out = append(out, dnsz.RR{Name: strings.ToLower(n) + "." + ad, Type: dnsz.A, TTL: 3600, Data: pub})
		}
	}
	return out
}

// MXPlaceholder stands for the operator's mail host in labrea -dns-records' output: theirs to fill in.
const MXPlaceholder = "FILL-IN-YOUR-MAIL-HOST.invalid"

// PublicZone is what the operator publishes for the company's domain at their DNS provider, in
// zone-file syntax: PublicRecords, an MX record to fill in, and comments saying what each part is.
func (w *World) PublicZone(pub string) string { return w.PublicZoneWith(pub, true) }

// PublicZoneWith is PublicZone from PublicRecordsWith(pub, delegate), with notes as comment lines
// after the heading.
func (w *World) PublicZoneWith(pub string, delegate bool, notes ...string) string {
	dom := strings.ToLower(w.Domain)
	rrs := w.PublicRecordsWith(pub, delegate)
	note := map[int]string{}
	var out []dnsz.RR
	for _, r := range rrs {
		if r.Type == dnsz.TXT && len(out) > 0 && out[len(out)-1].Type != dnsz.TXT && strings.EqualFold(r.Name, dom) {
			note[len(out)] = "FILL IN: your mail provider's MX host, and its preference if it gives one"
			out = append(out, dnsz.RR{Name: dom, Type: dnsz.MX, TTL: 3600, Data: "10 " + MXPlaceholder})
		}
		if r.Type == dnsz.NS && (len(out) == 0 || out[len(out)-1].Type != dnsz.NS) {
			note[len(out)] = "delegation of the AD zone to La Brea's DNS listener (-dns-listen); unsigned: publish no DS record for it"
		}
		if r.Type == dnsz.A && w.AD != nil && strings.HasSuffix(strings.ToLower(r.Name), "."+strings.ToLower(w.AD.DNS)) {
			note[len(out)] = "glue"
		}
		out = append(out, r)
	}
	head := "; Records for " + dom + " at your DNS provider (labrea -dns-records). Your provider's own SOA and\n" +
		"; NS records for the domain stay as they are; add these beside them.\n"
	for _, n := range notes {
		head += "; " + n + "\n"
	}
	return head + dnsz.ZoneFile(dom, out, note)
}
