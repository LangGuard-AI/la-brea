package core

import (
	"net/netip"
	"slices"
	"strings"

	"labrea/internal/world"
)

// The status page's map of La Brea's own world: the company as an attacker meets it, from the
// internet inward. GET /api/world gives its places (worldMap); /api/status places each adversary
// on it (place).

// Place is where an adversary is, or was, on the map.
type Place struct {
	Node string `json:"node"`           // a map node's ID, or a host the map does not list
	Zone string `json:"zone"`           // edge, net, maze or world
	Role string `json:"role,omitempty"` // maze only
	Tier int    `json:"tier,omitempty"` // maze only, 1-4
}

// mapNode is one place the map lists: a service (edge) or one of the company's own servers (net).
type mapNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Zone  string `json:"zone"`
	Group string `json:"group"` // services; a /24; cluster, pods or cloud
	Addr  string `json:"addr,omitempty"`
	OS    string `json:"os,omitempty"` // windows or linux
	// Exposed: a service a tarpit listener serves, so open to the internet. A service without one is
	// reached only from inside (the SSH listener's tunnels, the shells' tools).
	Exposed bool `json:"exposed"`
}

// mapWorld is another company inside the maze, as its descriptor gives it before it loads.
type mapWorld struct {
	ID     string    `json:"id"`
	Parent string    `json:"parent"`
	Role   string    `json:"role"`
	Story  string    `json:"story"`
	Depth  int       `json:"depth"`
	Brand  string    `json:"brand"`
	Domain string    `json:"domain"`
	Nets   []string  `json:"nets"`
	Hosts  []mapNode `json:"hosts"`
}

type mapData struct {
	Brand  string               `json:"brand"`
	Domain string               `json:"domain"`
	Nodes  []mapNode            `json:"nodes"`
	Roles  []world.MazeRoleInfo `json:"roles"`
	Worlds []mapWorld           `json:"worlds"`
}

// pathHop is a hop of an adversary's path with its place on the map.
type pathHop struct {
	Hop
	At Place `json:"at"`
}

// svcName is a listener's or service's map name: its first word in lower case ("ssh as bwp-db01" is ssh).
func svcName(name string) string {
	if f := strings.Fields(strings.ToLower(name)); len(f) > 0 {
		return f[0]
	}
	return ""
}

// net24 is the /24 an IPv4 address is in; "" for anything else.
func net24(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return ""
	}
	return netip.PrefixFrom(a, 24).Masked().String()
}

// hostNode is a company server as the map lists it, grouped by its /24, with the ID a path's hop has.
func hostNode(name, addr, os string) mapNode {
	g := net24(addr)
	if g == "" {
		g = "other"
	}
	return mapNode{ID: hopNode("host", name), Label: name, Zone: "net", Group: g, Addr: addr, OS: os}
}

// insideServices are the company's services La Brea answers inside its world (the SSH listener's
// tunnels, the shells' tools), by their map names: the core's (the site, SSH, Postgres on the
// database host, and the domain's and the cluster's while their plug-in serves), then the serving
// plug-ins' own.
func (s *Server) insideServices() []string {
	w := s.P.world
	out := []string{"web"}
	if len(w.Hosts) > 0 {
		out = append(out, "ssh")
	}
	if w.DB.Host != "" {
		out = append(out, "postgres")
	}
	if s.adPlugin() != nil {
		out = append(out, "smb", "kerberos", "ldap", "gc", "dns", "rdp", "winrm")
	}
	if w.Cluster != nil && slices.Contains(s.Enabled(), "kubernetes") {
		out = append(out, "k8s-api", "kubelet")
	}
	return append(out, s.Services()...)
}

// worldMap is the map's places: the listeners ls (open to the internet), the company's other services
// (reached only from inside), this world's own servers, its maze roles and the worlds inside the maze
// described so far. It is built on each request; it is a few dozen places.
func (s *Server) worldMap(ls []Listening) mapData {
	w := s.P.world
	m := mapData{Domain: w.Domain, Nodes: []mapNode{}, Roles: w.MazeRoles(), Worlds: []mapWorld{}}
	if m.Roles == nil {
		m.Roles = []world.MazeRoleInfo{}
	}
	if s.worlds != nil {
		m.Brand = s.worlds.self(s).Brand
	}
	seen := map[string]bool{}
	add := func(n mapNode) {
		if n.ID != "" && !seen[n.ID] {
			seen[n.ID] = true
			m.Nodes = append(m.Nodes, n)
		}
	}
	var web *Listening
	for i, l := range ls {
		add(mapNode{ID: "svc:" + svcName(l.Name), Label: l.Name, Zone: "edge", Group: "services", Addr: l.Addr, Exposed: true})
		if web == nil && svcName(l.Name) == "web" {
			web = &ls[i]
		}
	}
	for _, l := range ls { // the global catalog is LDAP: its listener's events are ldap's
		if svcName(l.Name) == "gc" {
			add(mapNode{ID: "svc:ldap", Label: "ldap", Zone: "edge", Group: "services", Addr: l.Addr, Exposed: true})
		}
	}
	if web != nil { // the web listener serves a plug-in's vhosts by their names, on its address
		for _, pl := range s.enabled {
			for _, sv := range pl.Services {
				if len(sv.VHosts) > 0 {
					add(mapNode{ID: "svc:" + svcName(sv.Name), Label: sv.Name, Zone: "edge", Group: "services", Addr: web.Addr, Exposed: true})
				}
			}
		}
	}
	for _, name := range s.insideServices() { // the rest: no listener, reached only from inside
		add(mapNode{ID: "svc:" + svcName(name), Label: name, Zone: "edge", Group: "services"})
	}
	pods := map[string]bool{} // a pod's shell is a host of the world, but the map shows the pod
	if cl := w.Cluster; cl != nil {
		for _, p := range cl.Pods {
			pods[hopNode("host", p.Host)] = true
		}
	}
	for _, h := range w.WinHosts {
		add(hostNode(h.Hostname, h.Addr, "windows"))
	}
	for _, h := range w.Hosts {
		if !pods[hopNode("host", h.Hostname)] {
			add(hostNode(h.Hostname, h.Addr, "linux"))
		}
	}
	if cl := w.Cluster; cl != nil {
		for _, n := range cl.Nodes {
			add(mapNode{ID: hopNode("host", n.Name), Label: n.Name, Zone: "net", Group: "cluster", Addr: n.Addr, OS: "linux"})
		}
		for _, p := range cl.Pods {
			add(mapNode{ID: "pod:" + strings.ToLower(p.Namespace+"/"+p.Name), Label: p.Name, Zone: "net", Group: "pods", Addr: p.IP})
		}
	}
	if t := w.Tenant; t != nil { // no event puts an adversary here yet: it is on the map for the picture
		add(mapNode{ID: "cloud:tenant", Label: t.Domain, Zone: "net", Group: "cloud"})
	}
	if s.worlds == nil {
		return m
	}
	for _, d := range s.worlds.Known() {
		mw := mapWorld{ID: d.ID, Parent: d.Parent, Role: d.Role, Story: d.Story, Depth: d.Depth, Brand: d.Brand, Domain: d.Domain,
			Nets: append([]string{}, d.Nets...), Hosts: []mapNode{}}
		for _, h := range [][3]string{{d.DC, d.DCAddr, "windows"}, {d.FS, d.FSAddr, "windows"}, {d.Web, d.WebAddr, "windows"},
			{d.DB, d.DBAddr, "linux"}, {d.Relay, d.RelayAddr, "linux"}} {
			if h[0] != "" && !slices.ContainsFunc(mw.Hosts, func(n mapNode) bool { return n.ID == hopNode("host", h[0]) }) {
				mw.Hosts = append(mw.Hosts, hostNode(h[0], h[1], h[2]))
			}
		}
		m.Worlds = append(m.Worlds, mw)
	}
	return m
}

// place is where a place an event named (Activity.Where and its kind, or a hop) is on the map, in
// world wid ("" the root). Read at request time, never in Telemetry.Log: it takes the worlds' lock.
func (s *Server) place(wid, kind, node string) Place {
	switch kind {
	case "world":
		return Place{Node: "world:" + node, Zone: "world"}
	case "site": // the web site of the world the event was in
		if wid != "" && s.worlds != nil {
			if d := s.worlds.Desc(wid); d != nil && d.Web != "" {
				return Place{Node: strings.ToLower(d.Web), Zone: "net"}
			}
		}
		return Place{Node: "svc:web", Zone: "edge"}
	case "service", "listener":
		return Place{Node: "svc:" + svcName(node), Zone: "edge"}
	case "vhost": // the plug-in service that serves it; a request event's vhost is the Host header, port and all
		node = bareHost(node)
		for _, pl := range s.enabled {
			for _, sv := range pl.Services {
				if slices.Contains(sv.VHosts, node) {
					return Place{Node: "svc:" + svcName(sv.Name), Zone: "edge"}
				}
			}
		}
		return Place{Node: "svc:" + node, Zone: "edge"}
	case "pod":
		return Place{Node: "pod:" + strings.ToLower(node), Zone: "net"}
	}
	name := hopNode("host", node)
	w := s.P.world
	if wid != w.ID {
		w = nil
		if s.worlds != nil {
			if c := s.worlds.peek(wid); c != nil {
				w = c.P.world
			}
		}
	}
	if w == nil { // a world not loaded now: its servers and maze are not known here
		return Place{Node: name, Zone: "net"}
	}
	if cl := w.Cluster; cl != nil {
		for _, p := range cl.Pods {
			if p.Host != "" && hopNode("host", p.Host) == name {
				return Place{Node: "pod:" + strings.ToLower(p.Namespace+"/"+p.Name), Zone: "net"}
			}
		}
	}
	if role, tier, ok := w.MazePlace(name); ok { // never true for a named server
		return Place{Node: name, Zone: "maze", Role: role, Tier: tier}
	}
	return Place{Node: name, Zone: "net"} // a named server, or a host the map does not list
}
