package core

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The public plan: which of the services a company commonly leaves open this deployment serves on
// the tarpit address, and on which common port. The deployment seed decides, so the open-port set
// differs from one deployment to the next and stays the same over restarts. labrea -public-plan
// prints it as listener flags and install.sh writes them; install.sh also drops the pool's other
// ports on the tarpit address (labrea -public-ports), so they look filtered, as every port the
// security group does not open does. Listener flags written by hand are used as written.

// PublicPlanKey is the seed purpose the plan is drawn from (salt.Key).
const PublicPlanKey = "public plan"

// publicEntry is one service of the pool.
type publicEntry struct {
	name  string  // site, rdp, vcenter, dns, ssh, rules, vite
	ports []int   // the ports it commonly runs on: its default first
	on    float64 // the chance it is on; the site is always on
	dflt  float64 // the chance of its default port, when it has two
	udp   bool    // it answers UDP on its port too
}

// publicPool is every service the plan can serve, in the order it decides them: the site, then
// the services an attacker most often finds open. Each port is one a company commonly runs the
// service on; tcp 8080 is the only port no fixed install opened before.
var publicPool = []publicEntry{
	{name: "site", ports: []int{80}, on: 1},
	{name: "rdp", ports: []int{3389}, on: 0.7},
	{name: "vcenter", ports: []int{443}, on: 0.5},
	{name: "dns", ports: []int{53}, on: 0.65, udp: true},
	{name: "ssh", ports: []int{22}, on: 0.7},
	{name: "rules", ports: []int{3000, 8080}, on: 0.55, dflt: 0.65},
	{name: "vite", ports: []int{5173, 3000}, on: 0.55, dflt: 0.65},
}

// publicMinOn is how many services besides the site a plan serves, when that many are offered.
const publicMinOn = 2

// PublicSvc is one service on the tarpit address: a pool service, or another listener by its name.
type PublicSvc struct {
	Name string `json:"name"`
	Port int    `json:"port"`
	UDP  bool   `json:"udp,omitempty"` // UDP on the same port too
}

func (v PublicSvc) String() string {
	proto := "tcp"
	if v.UDP {
		proto = "tcp+udp"
	}
	return v.Name + " " + proto + "/" + strconv.Itoa(v.Port)
}

// PublicLine is svcs for a log line: "site tcp/80, rdp tcp/3389".
func PublicLine(svcs []PublicSvc) string {
	if len(svcs) == 0 {
		return "none"
	}
	out := make([]string, len(svcs))
	for i, v := range svcs {
		out[i] = v.String()
	}
	return strings.Join(out, ", ")
}

// PlanPublic draws a plan from key (the deployment seed's PublicPlanKey): each service offers says
// it can serve is on by its chance, at least publicMinOn of them besides the site, each on its
// default port by its chance and never on a port another took. The same key gives the same plan.
//
// Every draw is made whether its service is offered or not, and the services that make up the
// minimum come in one order the seed draws. So a service offered but left out changes nothing:
// the plan without it on offer is the same. labrea reads what was on offer from the listener
// flags (-ssh-listen, -dns-listen) and gets the plan install.sh wrote.
func PlanPublic(key [32]byte, offers func(name string) bool) []PublicSvc {
	r := rand.New(rand.NewChaCha8(key))
	type draw struct{ on, port float64 }
	d := make([]draw, len(publicPool))
	for i := range d {
		d[i] = draw{r.Float64(), r.Float64()}
	}
	fill := r.Perm(len(publicPool))
	on := make([]bool, len(publicPool))
	n, avail := 0, 0 // on, and offered, besides the site
	for i, e := range publicPool {
		if !offers(e.name) {
			continue
		}
		on[i] = d[i].on < e.on
		if e.name != "site" {
			avail++
			if on[i] {
				n++
			}
		}
	}
	want := min(publicMinOn, avail)
	for _, i := range fill {
		if n >= want {
			break
		}
		if e := publicPool[i]; e.name != "site" && !on[i] && offers(e.name) {
			on[i] = true
			n++
		}
	}
	used := map[int]bool{}
	var plan []PublicSvc
	for i, e := range publicPool {
		if !on[i] {
			continue
		}
		ports := e.ports
		if len(ports) > 1 && d[i].port >= e.dflt {
			ports = []int{ports[1], ports[0]}
		}
		for _, pt := range ports {
			if !used[pt] {
				used[pt] = true
				plan = append(plan, PublicSvc{Name: e.name, Port: pt, UDP: e.udp})
				break
			}
		}
	}
	return plan
}

// publicHost is the world host that runs pool service name and its own port there (a public port
// that differs is a port forward to it); "" when this persona does not offer the service: its
// plug-in is not loaded, or its host is not in the world.
func (p *Persona) publicHost(name string) (string, int) {
	w := p.world
	ad := w.AD != nil && slices.ContainsFunc(p.plugins, func(pl *Plugin) bool { return pl.Name == "active-directory" })
	h, port := "", 0
	switch name {
	case "site":
		h, port = w.Web.Host, 80
	case "rdp": // the RDP listener poses as the web server (RDPTLS)
		if ad {
			h, port = w.Web.Host, 3389
		}
	case "dns":
		if ad && len(w.AD.DCs) > 0 {
			h, port = w.AD.DCs[0], 53
		}
	case "ssh": // the SSH listener's default host (-ssh-host)
		h, port = w.DB.Host, 22
	default:
		for _, pl := range p.plugins {
			for _, sv := range pl.Services {
				if sv.Name == name && slices.ContainsFunc(publicPool, func(e publicEntry) bool { return e.name == name }) {
					h, port = sv.Host, sv.Ports[0]
				}
			}
		}
	}
	if h == "" || (w.Host(h) == nil && w.WinHost(h) == nil) {
		return "", 0
	}
	return h, port
}

// PublicPlan is this persona's plan from key: ssh says the SSH listener may serve (install.sh's
// LABREA_SSH=1), dns that the DNS listener may (its address is public), siteTLS that the site serves
// HTTPS on tcp 443 (-tls-listen, install.sh's LABREA_SITE_TLS=1). With siteTLS vCenter is not on
// offer: 443 is its only public port, and a vCenter web client on another port looks unusual. It
// stays inside the world.
func (p *Persona) PublicPlan(key [32]byte, ssh, dns, siteTLS bool) []PublicSvc {
	return PlanPublic(key, func(name string) bool {
		if (name == "ssh" && !ssh) || (name == "dns" && !dns) || (name == "vcenter" && siteTLS) {
			return false
		}
		h, _ := p.publicHost(name)
		return h != ""
	})
}

// PublicPlanLines describe plan for labrea -identity: each service, its port and the host behind it.
func (p *Persona) PublicPlanLines(plan []PublicSvc) []string {
	var out []string
	for _, v := range plan {
		l := fmt.Sprintf("%-8s %s", v.Name, strings.TrimPrefix(v.String(), v.Name+" "))
		if h, port := p.publicHost(v.Name); h != "" {
			if port != v.Port {
				l += fmt.Sprintf(" (forwarded to %s:%d)", h, port)
			} else {
				l += " (" + h + ")"
			}
		}
		out = append(out, l)
	}
	return out
}

// PublicDNSOK reports whether addr can be the DC's address on the internet (-dns-dc-addr): an IP
// address that is not private, shared (CGNAT), loopback, link-local or unspecified. Resolvers on
// the internet cannot follow a delegation to any other.
func PublicDNSOK(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a))
}

// ListenFlags are the tarpit listeners' addresses as their flags give them.
type ListenFlags struct {
	Web, RDP, SSH, DNS string            // -listen, -rdp-listen, -ssh-listen, -dns-listen
	TLSWeb             string            // -tls-listen: the site over HTTPS, a second web listener
	DNSAddr            string            // -dns-dc-addr
	Plugins            map[string]string // -plugin-listen
	Others             map[string]string // the other listeners by name: smb, kerberos, ldap, gc, winrm, k8s-api, kubelet
}

// SiteTLS is the name Served gives the site's HTTPS listener (-tls-listen). It is not a pool service,
// so PublicDiffers does not count it.
const SiteTLS = "site-tls"

// PublicListen is the listener flags that serve plan on addr; dnsAddr is what DNS gives for the DC.
func PublicListen(plan []PublicSvc, addr, dnsAddr string) ListenFlags {
	lf := ListenFlags{Plugins: map[string]string{}}
	for _, v := range plan {
		a := net.JoinHostPort(addr, strconv.Itoa(v.Port))
		switch v.Name {
		case "site":
			lf.Web = a
		case "rdp":
			lf.RDP = a
		case "ssh":
			lf.SSH = a
		case "dns":
			lf.DNS, lf.DNSAddr = a, dnsAddr
		default:
			lf.Plugins[v.Name] = a
		}
	}
	return lf
}

// pluginOrder is lf's -plugin-listen names: the pool's in pool order, then the rest by name.
func (lf ListenFlags) pluginOrder() []string {
	var out []string
	for _, e := range publicPool {
		if lf.Plugins[e.name] != "" {
			out = append(out, e.name)
		}
	}
	for _, n := range slices.Sorted(func(yield func(string) bool) {
		for n := range lf.Plugins {
			if !yield(n) {
				return
			}
		}
	}) {
		if !slices.Contains(out, n) && lf.Plugins[n] != "" {
			out = append(out, n)
		}
	}
	return out
}

// Args are lf as install.sh writes them into LABREA_FLAGS. Others are not written: a plan never
// has them.
func (lf ListenFlags) Args() []string {
	var out []string
	add := func(name, v string) {
		if v != "" {
			out = append(out, "-"+name+"="+v)
		}
	}
	add("listen", lf.Web)
	add("rdp-listen", lf.RDP)
	var pl []string
	for _, n := range lf.pluginOrder() {
		pl = append(pl, n+"="+lf.Plugins[n])
	}
	add("plugin-listen", strings.Join(pl, ","))
	add("ssh-listen", lf.SSH)
	add("dns-listen", lf.DNS)
	if lf.DNS != "" {
		add("dns-dc-addr", lf.DNSAddr)
	}
	return out
}

// Served is what lf serves on addr ("" for every address): the pool's services by their names, the
// other listeners by theirs, in port order. A listener on every address serves addr too.
func (lf ListenFlags) Served(addr string) []PublicSvc {
	var out []PublicSvc
	add := func(name, a string, udp bool) {
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			return
		}
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return
		}
		if ip := net.ParseIP(h); addr != "" && h != "" && (ip == nil || !ip.IsUnspecified()) && !sameAddr(h, addr) {
			return
		}
		out = append(out, PublicSvc{Name: name, Port: port, UDP: udp})
	}
	add("site", lf.Web, false)
	add(SiteTLS, lf.TLSWeb, false)
	add("rdp", lf.RDP, false)
	add("ssh", lf.SSH, false)
	add("dns", lf.DNS, true)
	for _, n := range lf.pluginOrder() {
		add(n, lf.Plugins[n], false)
	}
	for _, n := range slices.Sorted(func(yield func(string) bool) {
		for n := range lf.Others {
			if !yield(n) {
				return
			}
		}
	}) {
		add(n, lf.Others[n], n == "kerberos")
	}
	slices.SortStableFunc(out, func(x, y PublicSvc) int { return x.Port - y.Port })
	return out
}

// sameAddr compares two IP addresses as addresses (an IPv4 address and its IPv6 mapped form agree).
func sameAddr(a, b string) bool {
	x, err1 := netip.ParseAddr(strings.Trim(a, "[]"))
	y, err2 := netip.ParseAddr(strings.Trim(b, "[]"))
	return err1 == nil && err2 == nil && x.Unmap() == y.Unmap()
}

// Conflict is an error when two of lf's TCP listeners take the same port on the same address. A
// listener on every address takes its port on each address. Port 0 (a free port) takes none. labrea
// checks it before any listener starts, so the start fails with one clear line, not with the second
// listener's "address already in use".
func (lf ListenFlags) Conflict() error {
	type tcpL struct {
		name, host string
		port       int
	}
	var ls []tcpL
	add := func(flag, a, shown string) {
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			return
		}
		if port, err := strconv.Atoi(p); err == nil && port > 0 {
			ls = append(ls, tcpL{flag + " " + shown, h, port})
		}
	}
	add("-listen", lf.Web, lf.Web)
	add("-tls-listen", lf.TLSWeb, lf.TLSWeb)
	add("-rdp-listen", lf.RDP, lf.RDP)
	add("-ssh-listen", lf.SSH, lf.SSH)
	add("-dns-listen", lf.DNS, lf.DNS)
	for _, n := range lf.pluginOrder() {
		add("-plugin-listen", lf.Plugins[n], n+"="+lf.Plugins[n])
	}
	for _, n := range slices.Sorted(maps.Keys(lf.Others)) {
		add("-"+n+"-listen", lf.Others[n], lf.Others[n])
	}
	every := func(h string) bool { ip := net.ParseIP(h); return h == "" || ip != nil && ip.IsUnspecified() }
	for i, x := range ls {
		for _, y := range ls[:i] {
			if x.port == y.port && (every(x.host) || every(y.host) || x.host == y.host || sameAddr(x.host, y.host)) {
				return fmt.Errorf("%s and %s take the same port on the same address: remove one, or give it another port", y.name, x.name)
			}
		}
	}
	return nil
}

// PublicPoolPorts are the ports of the pool: tcp, and udp (DNS). tcp 22 is the pool's only when the
// SSH listener may serve (ssh): without it the host's own sshd may be on that address.
func PublicPoolPorts(ssh bool) (tcp, udp []int) {
	for _, e := range publicPool {
		for _, p := range e.ports {
			if (e.name != "ssh" || ssh) && !slices.Contains(tcp, p) {
				tcp = append(tcp, p)
			}
			if e.udp && !slices.Contains(udp, p) {
				udp = append(udp, p)
			}
		}
	}
	slices.Sort(tcp)
	slices.Sort(udp)
	return tcp, udp
}

// PublicPorts are the ports lf serves on addr (tcp and udp, every listener's, -tls-listen's too), and
// the pool ports it does not serve there, which install.sh drops: tcp 22 only when ssh says the SSH
// listener may serve or lf serves SSH.
func PublicPorts(lf ListenFlags, addr string, ssh bool) (tcp, udp, dropTCP, dropUDP []int) {
	for _, v := range lf.Served(addr) {
		if !slices.Contains(tcp, v.Port) {
			tcp = append(tcp, v.Port)
		}
		if v.UDP && !slices.Contains(udp, v.Port) {
			udp = append(udp, v.Port)
		}
	}
	slices.Sort(tcp)
	slices.Sort(udp)
	poolTCP, poolUDP := PublicPoolPorts(ssh || lf.SSH != "")
	for _, p := range poolTCP {
		if !slices.Contains(tcp, p) {
			dropTCP = append(dropTCP, p)
		}
	}
	for _, p := range poolUDP {
		if !slices.Contains(udp, p) {
			dropUDP = append(dropUDP, p)
		}
	}
	return tcp, udp, dropTCP, dropUDP
}

// listenHost is the world host the listener name (a Served name) poses as: a pool service's host
// (publicHost), the web server for the site's HTTPS (-tls-listen), SMB and WinRM, the first DC for
// Kerberos, LDAP and the global catalog, and a plug-in service's host for the other -plugin-listen
// names. "" for a listener that poses as no world host: the Kubernetes API and kubelet answer as the
// cluster's Linux nodes.
func (p *Persona) listenHost(name string) string {
	if h, _ := p.publicHost(name); h != "" {
		return h
	}
	w := p.world
	switch name {
	case SiteTLS, "smb", "winrm":
		return w.Web.Host
	case "kerberos", "ldap", "gc":
		if w.AD != nil && len(w.AD.DCs) > 0 {
			return w.AD.DCs[0]
		}
		return ""
	}
	for _, pl := range p.plugins {
		for _, sv := range pl.Services {
			if sv.Name == name {
				return sv.Host
			}
		}
	}
	return ""
}

// PublicWindows are the ports lf serves on addr (tcp, and udp) whose listener poses as a Windows
// host of the world: install.sh gives the replies from them Windows' TTL, 128, where the host's own
// stack sends Linux's 64. The other ports pose as Linux hosts and keep 64.
func (p *Persona) PublicWindows(lf ListenFlags, addr string) (tcp, udp []int) {
	for _, v := range lf.Served(addr) {
		if h := p.listenHost(v.Name); h == "" || p.world.WinHost(h) == nil {
			continue
		}
		if !slices.Contains(tcp, v.Port) {
			tcp = append(tcp, v.Port)
		}
		if v.UDP && !slices.Contains(udp, v.Port) {
			udp = append(udp, v.Port)
		}
	}
	return tcp, udp
}

// PortList is ports as install.sh reads them: space separated.
func PortList(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, " ")
}

// PublicDiffers reports whether served (Served's) serves another set of the pool's services, or on
// other ports, than plan.
func PublicDiffers(plan, served []PublicSvc) bool {
	pool := func(svcs []PublicSvc) []string {
		var out []string
		for _, v := range svcs {
			if slices.ContainsFunc(publicPool, func(e publicEntry) bool { return e.name == v.Name }) {
				out = append(out, v.String())
			}
		}
		slices.Sort(out)
		return out
	}
	return !slices.Equal(pool(plan), pool(served))
}

// SetPublicPorts tells the services in listen (-plugin-listen) the port clients reach them on: a
// Vite dev server whose public port is not its own port names that port as its HMR client port
// (server.hmr.clientPort, as a developer sets it behind a port forward). Call it before any
// session starts.
func (p *Persona) SetPublicPorts(listen map[string]string) error {
	for name, addr := range listen {
		_, ps, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("-plugin-listen %s: %v", name, err)
		}
		port, err := strconv.Atoi(ps)
		if err != nil {
			return fmt.Errorf("-plugin-listen %s: port %q", name, ps)
		}
		for _, pl := range p.plugins {
			for _, sv := range pl.Services {
				if m := sv.module("vite"); sv.Name == name && m != nil && m.Respond.Vite != nil {
					if err := m.Respond.Vite.setClientPort(port); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// LureURLs are the public base URLs of the services in listen (-plugin-listen) as host serves
// them: http, or https for those in tlsFor (-plugin-tls), with the port when it is not the scheme's.
func LureURLs(listen, tlsFor map[string]string, host string) (map[string]string, error) {
	urls := map[string]string{}
	for name, addr := range listen {
		_, sp, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("-plugin-listen %s: %v", name, err)
		}
		scheme, std := "http", "80"
		if tlsFor[name] != "" {
			scheme, std = "https", "443"
		}
		if urls[name] = scheme + "://" + host; sp != std {
			urls[name] += ":" + sp
		}
	}
	return urls, nil
}

// PublicZoneFor is the records to publish for the company's domain (labrea -dns-records) when La
// Brea serves served at pub: the site's names and mail always, the AD zone's delegation only when
// the DNS listener serves, and a comment that lists the services and their ports.
func (p *Persona) PublicZoneFor(pub string, served []PublicSvc) string {
	dns := slices.ContainsFunc(served, func(v PublicSvc) bool { return v.Name == "dns" })
	notes := []string{"La Brea serves at " + pub + ": " + PublicLine(served) + "."}
	if !dns {
		notes = append(notes, "No DNS listener (-dns-listen) serves there, so the AD zone is not delegated.")
	}
	return p.world.PublicZoneWith(pub, dns, notes...)
}
