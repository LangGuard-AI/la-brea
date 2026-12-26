package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"labrea/internal/dnsz"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
	"labrea/internal/world"
)

// Worlds inside the maze. A gateway host (world.Gateway) leads into another company: the same
// persona loaded again under a seed of its own, served by a Server of its own that shares the
// root's tracker state, sandbox, model and limits. Worlds load lazily on one goroutine and at most
// max stay loaded; a reply never waits for a load: a crossing to a world not loaded is a far side
// that does not answer, and the retry finds it loaded.

// worldDesc is what a world's crumbs and load need before it loads: from its rewrite alone.
type worldDesc struct {
	ID, Parent, Role, Story string
	Depth                   int
	Opts                    world.Opts

	Brand, Initials, Label, Domain, AD, NetBIOS, Tenant string
	Nets                                                []string // e.g. 10.57.0.0/16
	DC, DCAddr, FS, FSAddr, DB, DBAddr, Web, WebAddr    string
	Login                                               string // the DB host's ssh login
	Relay, RelayAddr                                    string // the far side's host of the gateway's own role (an ssh: account's)
	Account                                             string // the parent company's account here
	ADAccount                                           bool   // a domain account; else the relay's login

	own    world.Avoid // its own brand, initials and nets
	parent *worldDesc
}

// Entry is the host the gateway's crumbs log on to: the relay of a partner the parent pushes to,
// else the DB host.
func (d *worldDesc) Entry() (host, user string) {
	if !d.ADAccount && d.Relay != "" {
		return d.Relay, d.Account
	}
	return strings.ToLower(d.DB), d.Login
}

const descMax = 1024

type Worlds struct {
	root *Server
	max  int // loaded worlds, pinned or not

	mu      sync.Mutex
	rootD   *worldDesc
	descs   map[string]*worldDesc
	descUse map[string]int64
	loaded  map[string]*loadedWorld
	loading string // the world being loaded, "" none
	queue   chan queued
	start   sync.Once
	tick    int64
	loadFn  func(d *worldDesc) (*Server, error) // tests stand in for the load
}

type loadedWorld struct {
	srv  *Server
	pins int
	used int64
}

type queued struct {
	d  *worldDesc
	at time.Time
}

func newWorlds(root *Server) *Worlds {
	w := &Worlds{root: root, max: 16, descs: map[string]*worldDesc{}, descUse: map[string]int64{}, loaded: map[string]*loadedWorld{}, queue: make(chan queued, 8)}
	w.loadFn = w.load
	return w
}

// SetWorldsMax bounds the worlds inside the maze kept loaded (labrea -worlds-max); 0 loads none.
func (s *Server) SetWorldsMax(n int) { s.worlds.max = n }

// childTLD is what every world's own children end their domains in: the operator's -domain-tld,
// else the root company's own domain. "" if neither can be used.
func childTLD(p *Persona) string {
	if world.PublicTLD != "" {
		return strings.ToLower(strings.Trim(world.PublicTLD, "."))
	}
	if p.gen != nil && !world.Reserved(p.gen.Domain) {
		return p.gen.Domain
	}
	return ""
}

// worldID is a child's: fixed length at any depth, the deployment's own, and keyed by the gateway
// role rather than any host's name, so themed renames and maze numbers never move it.
func worldID(parent, role string) string {
	k := salt.Key("world id")
	h := sha256.Sum256(slices.Concat(k[:], []byte(parent+"\x00"+role)))
	return hex.EncodeToString(h[:])[:12]
}

// gate is a gateway host's far side, nil for any other host, and in a self-test's or replay's
// server, which crosses into no world.
func (s *Server) gate(host string) *worldDesc {
	g := s.P.world.MazeGate(host)
	if g == nil || s.worlds == nil {
		return nil
	}
	d, err := s.worlds.desc(s.worlds.self(s), g)
	if err != nil {
		s.Tel.Log("world_error", map[string]any{"role": g.Role, "err": err.Error()})
		return nil
	}
	return d
}

// self is the descriptor of s's own world.
func (w *Worlds) self(s *Server) *worldDesc {
	if s.desc != nil {
		return s.desc
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.rootD == nil {
		p := s.P
		d := &worldDesc{Opts: world.RootOpts()}
		if g := p.gen; g != nil {
			d.Brand, d.Initials = g.Brand, g.Initials
			for _, n := range g.Nets {
				d.own.Nets = append(d.own.Nets, n)
			}
		} else if id := p.Identity; id != nil {
			d.Brand, d.Initials, d.own.Nets = id.Brand, id.Initials, id.Nets
		}
		d.own.Brands, d.own.Initials = []string{d.Brand}, []string{strings.ToLower(d.Initials)}
		w.rootD = d
	}
	return w.rootD
}

// desc is the far side of gateway role g in world pd, computed once and kept while recently used.
// Every world is the one persona with the root's plug-ins, so every world has the root's roles.
func (w *Worlds) desc(pd *worldDesc, g *world.Gateway) (*worldDesc, error) {
	id := worldID(pd.ID, g.Role)
	w.mu.Lock()
	if d := w.descs[id]; d != nil {
		w.tick++
		w.descUse[id] = w.tick
		w.mu.Unlock()
		return d, nil
	}
	w.mu.Unlock()
	avoid := pd.own
	for _, o := range []*worldDesc{w.rootD, pd.parent} {
		if o != nil {
			avoid = joinAvoid(avoid, o.own)
		}
	}
	for _, sib := range w.root.P.world.Gateways() { // the siblings before it: theirs never depend on its
		if sib.Role >= g.Role {
			break
		}
		sd, err := w.desc(pd, sib)
		if err != nil {
			return nil, err
		}
		avoid = joinAvoid(avoid, sd.own)
	}
	d, err := describe(w.root.P, pd, g, id, avoid)
	if err != nil {
		return nil, err
	}
	// the child's names, which its crumbs show before it loads: never the attackers' (its load adds
	// the rest, serve)
	for _, n := range []string{d.Tenant, d.Domain, d.AD, d.DC, d.FS, d.DB, d.Web, d.Relay} {
		w.root.T.IOC.AddOwn(n)
	}
	for _, u := range []string{d.NetBIOS, d.Login, d.Account} {
		w.root.T.IOC.AddOwnUser(u)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if o := w.descs[id]; o != nil {
		return o, nil
	}
	if len(w.descs) >= descMax {
		old := ""
		for k, u := range w.descUse {
			if old == "" || u < w.descUse[old] {
				old = k
			}
		}
		delete(w.descs, old)
		delete(w.descUse, old)
	}
	w.tick++
	w.descs[id], w.descUse[id] = d, w.tick
	return d, nil
}

func joinAvoid(a, b world.Avoid) world.Avoid {
	return world.Avoid{Brands: slices.Concat(a.Brands, b.Brands), Initials: slices.Concat(a.Initials, b.Initials), Nets: slices.Concat(a.Nets, b.Nets)}
}

// describe makes a child's descriptor from its rewrite: the persona's choices and identity under
// the child's seed, and its world file's few names, rewritten one by one.
func describe(root *Persona, pd *worldDesc, g *world.Gateway, id string, avoid world.Avoid) (*worldDesc, error) {
	tld := childTLD(root)
	if tld == "" {
		return nil, fmt.Errorf("no domain for worlds inside the maze: give -domain-tld")
	}
	k := salt.For(id).Key("world shape")
	o := world.Opts{ID: id, TLD: tld, ChildTLD: tld, Avoid: avoid, ADLocal: g.AD == "local" || (g.AD == "" || g.AD == "either") && k[0]%2 == 0}
	// shortcut: without -seed-file (no registry file) an evicted world's registry is lost, and its
	// hosts come back at their hashed addresses except where a collision moved one; keep registries
	// in a temporary folder if that shows.
	if world.DNSHostsFile != "" {
		o.HostsFile = filepath.Join(filepath.Dir(world.DNSHostsFile), "worlds", id+".hosts")
	}
	ch, err := world.LoadChoices(root.dir, o)
	if err != nil {
		return nil, err
	}
	q := &Persona{dir: root.dir, ch: ch}
	if err := q.decode(root.path, q); err != nil {
		return nil, err
	}
	wraw, err := q.read(filepath.Join(q.dir, q.World))
	if err != nil {
		return nil, err
	}
	praw, err := q.read(root.path)
	if err != nil {
		return nil, err
	}
	rw, gen, err := q.Identity.Rewriter(slices.Concat(wraw, praw), o)
	if err != nil || gen == nil {
		return nil, fmt.Errorf("world %s: %v", id, err)
	}
	var raw struct {
		DB    struct{ Host string }
		Web   struct{ Host string }
		Win   []struct{ Hostname, Addr string } `yaml:"windows_hosts"`
		Hosts []struct {
			Hostname, Addr string
			SSHLogin       map[string]string `yaml:"ssh_login"`
		}
		AD struct {
			DNS, NetBIOS string
			DCs          []string
			CA           *struct{ Host string }
		} `yaml:"active_directory"`
		Tenant *struct{ Domain string }
	}
	if err := yaml.Unmarshal(wraw, &raw); err != nil {
		return nil, err
	}
	r := func(s string) string { return string(rw([]byte(s))) }
	d := &worldDesc{ID: id, Parent: pd.ID, Role: g.Role, Story: g.Story, Depth: pd.Depth + 1, Opts: o, parent: pd,
		Brand: gen.Brand, Initials: gen.Initials, Label: strings.ToLower(gen.Brand), Domain: gen.Domain, AD: gen.AD, NetBIOS: strings.ToUpper(r(raw.AD.NetBIOS))}
	if raw.Tenant != nil {
		d.Tenant = strings.ToLower(r(raw.Tenant.Domain))
	}
	for _, n := range gen.Nets {
		d.own.Nets = append(d.own.Nets, n)
		f := strings.Split(strings.TrimSuffix(n, "."), ".")
		bits := 8 * len(f)
		for len(f) < 4 {
			f = append(f, "0")
		}
		d.Nets = append(d.Nets, fmt.Sprintf("%s/%d", strings.Join(f, "."), bits))
	}
	slices.Sort(d.Nets)
	d.own.Brands, d.own.Initials = []string{d.Brand}, []string{strings.ToLower(d.Initials)}
	skip := map[string]bool{strings.ToLower(raw.Web.Host): true}
	for _, dc := range raw.AD.DCs {
		skip[strings.ToLower(dc)] = true
	}
	if raw.AD.CA != nil {
		skip[strings.ToLower(raw.AD.CA.Host)] = true
	}
	for _, h := range raw.Win {
		switch {
		case len(raw.AD.DCs) > 0 && strings.EqualFold(h.Hostname, raw.AD.DCs[0]):
			d.DC, d.DCAddr = r(h.Hostname), r(h.Addr)
		case strings.EqualFold(h.Hostname, raw.Web.Host):
			d.Web, d.WebAddr = r(h.Hostname), r(h.Addr)
		case d.FS == "" && !skip[strings.ToLower(h.Hostname)]: // the first member server: the file server
			d.FS, d.FSAddr = r(h.Hostname), r(h.Addr)
		}
	}
	for _, h := range raw.Hosts {
		if strings.EqualFold(h.Hostname, raw.DB.Host) {
			d.DB, d.DBAddr = r(h.Hostname), r(h.Addr)
			for u := range h.SSHLogin {
				d.Login = r(u)
			}
			// the far side's relay sits at the top of the DB host's /24, pinned there at load: no
			// generated host is placed past offset 245
			if a, err := netip.ParseAddr(d.DBAddr); err == nil && a.Is4() && len(g.Kinds) > 0 {
				b := a.As4()
				d.RelayAddr = netip.AddrFrom4([4]byte{b[0], b[1], b[2], 254}).String()
				d.Relay = fmt.Sprintf("%s%02d", strings.ToLower(g.Kinds[0]), 2+binary.BigEndian.Uint16(k[2:])%38)
			}
		}
	}
	// the hosts the gateway's crumbs and story name stay in the far side, whatever its seed rolls
	d.Opts.Keep = slices.DeleteFunc([]string{d.DC, d.Web, d.FS, d.DB}, func(n string) bool { return n == "" })
	kind, acct, _ := strings.Cut(g.Account, ":")
	d.Account = strings.ReplaceAll(acct, "{parent}", strings.ToLower(pd.Initials))
	d.ADAccount = kind == "ad"
	if d.ADAccount {
		d.Opts.AddUsers = []winshell.DomainUser{{Name: d.Account, RID: 1600 + int(k[1]), Full: pd.Brand + " migration",
			Groups: []string{"Domain Users"}, Password: "${issued:ad:" + d.Account + "}"}}
	} else if d.Relay != "" {
		d.Opts.Pins = map[string]world.Pin{d.Relay: {Addr: d.RelayAddr, User: d.Account}}
	}
	if d.DB == "" || d.DC == "" || d.Web == "" || world.Reserved(d.Domain) {
		return nil, fmt.Errorf("world %s: the persona has no DB host, DC or web host, or its domain %s is reserved", id, d.Domain)
	}
	return d, nil
}

// acquire pins and returns the loaded world d; release unpins it. A world not loaded is queued
// for loading and ok is false: the caller answers as a far side that does not answer.
func (w *Worlds) acquire(d *worldDesc) (srv *Server, release func(), ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if l := w.loaded[d.ID]; l != nil {
		l.pins++
		w.tick++
		l.used = w.tick
		var once sync.Once
		return l.srv, func() {
			once.Do(func() {
				w.mu.Lock()
				l.pins--
				w.mu.Unlock()
			})
		}, true
	}
	w.enqueue(d, false)
	return nil, nil, false
}

// prefetch queues d's load when nothing else waits: demand loads never queue behind a prefetch.
func (w *Worlds) prefetch(d *worldDesc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.loaded[d.ID] == nil {
		w.enqueue(d, true)
	}
}

// enqueue queues d's load unless it is loading, or the queue is full; w.mu is held.
func (w *Worlds) enqueue(d *worldDesc, idleOnly bool) {
	if w.max <= 0 || w.loading == d.ID || idleOnly && (w.loading != "" || len(w.queue) > 0) {
		return
	}
	w.start.Do(func() { go w.loader() })
	select {
	case w.queue <- queued{d, time.Now()}:
	default: // the far side times out until the queue has room
	}
}

func (w *Worlds) loader() {
	for q := range w.queue {
		d := q.d
		w.mu.Lock()
		if w.loaded[d.ID] != nil || !w.evict() {
			w.mu.Unlock()
			continue
		}
		w.loading = d.ID
		w.mu.Unlock()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		t0 := time.Now()
		srv, err := w.loadFn(d)
		ev := map[string]any{"world": d.ID, "parent": d.Parent, "story": d.Story, "depth": d.Depth,
			"queued_ms": t0.Sub(q.at).Milliseconds(), "load_ms": time.Since(t0).Milliseconds()}
		w.mu.Lock()
		w.loading = ""
		if err == nil {
			w.tick++
			w.loaded[d.ID] = &loadedWorld{srv: srv, used: w.tick}
		}
		w.mu.Unlock()
		if err != nil {
			ev["err"] = err.Error()
		} else {
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			ev["heap_bytes"] = int64(after.HeapAlloc) - int64(before.HeapAlloc)
		}
		w.root.Tel.Log("world_load", ev)
	}
}

// evict makes room for one more world: the least recently used unpinned one goes. false if every
// slot is pinned. w.mu is held.
func (w *Worlds) evict() bool {
	for len(w.loaded) >= w.max {
		old := ""
		for id, l := range w.loaded {
			if l.pins == 0 && (old == "" || l.used < w.loaded[old].used) {
				old = id
			}
		}
		if old == "" {
			return false
		}
		go w.loaded[old].srv.releaseVite() // its dev servers' global data leaves the budget; not under w.mu
		delete(w.loaded, old)
		w.root.Tel.Log("world_evict", map[string]any{"world": old})
	}
	return true
}

// load reads the persona again as world d and makes its server.
func (w *Worlds) load(d *worldDesc) (*Server, error) {
	root := w.root
	if d.Opts.HostsFile != "" {
		if err := os.MkdirAll(filepath.Dir(d.Opts.HostsFile), 0o700); err != nil {
			return nil, err
		}
	}
	p, err := LoadPersonaWith(root.P.path, root.P.pluginDir, d.Opts)
	if err != nil {
		return nil, err
	}
	return w.serve(p, d), nil
}

// serve makes world d's server for its persona p.
func (w *Worlds) serve(p *Persona, d *worldDesc) *Server {
	root := w.root
	s := &Server{P: p, Tel: root.Tel.With("world", d.ID), Lim: root.Lim, NoDelay: root.NoDelay, Pool: root.Pool, Model: root.Model, top: root, worlds: w, desc: d}
	s.T = root.T.For(d.ID, p.world.Cluster, s.Tel)
	root.T.IOC.AddOwnWorld(p.world) // its hosts' and accounts' names: never the attackers'
	on := root.Enabled()
	for _, pl := range p.plugins { // the plug-ins the root company serves, by name
		if slices.Contains(on, pl.Name) {
			s.enabled = append(s.enabled, pl)
		}
	}
	return s
}

// Loaded lists the loaded worlds and their pins, for the status page.
func (w *Worlds) Loaded() map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]int{}
	for id, l := range w.loaded {
		out[id] = l.pins
	}
	return out
}

// Known lists the worlds inside the maze described so far (those whose gateways a session's view or
// a DNS name has needed), shallowest first, for the status page's map. Nothing is loaded.
func (w *Worlds) Known() []*worldDesc {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*worldDesc, 0, len(w.descs))
	for _, d := range w.descs {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b *worldDesc) int {
		if a.Depth != b.Depth {
			return a.Depth - b.Depth
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Desc is world id's descriptor if it is described; nil otherwise.
func (w *Worlds) Desc(id string) *worldDesc {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.descs[id]
}

// pin pins the loaded world id; nil if it is not loaded.
func (w *Worlds) pin(id string) (*Server, func()) {
	w.mu.Lock()
	l := w.loaded[id]
	w.mu.Unlock()
	if l == nil {
		return nil, nil
	}
	srv, release, ok := w.acquire(l.srv.desc)
	if !ok {
		return nil, nil
	}
	return srv, release
}

// peek is the loaded world id, unpinned: for what a view shows of it (its site, its DNS).
func (w *Worlds) peek(id string) *Server {
	w.mu.Lock()
	defer w.mu.Unlock()
	if l := w.loaded[id]; l != nil {
		return l.srv
	}
	return nil
}

func nop() {}

// worldOf is the server of the world a reported host is in (<world id>|<host>, or a root host's
// name), the host, and the release of its pin; nil if that world is not loaded.
func (s *Server) worldOf(key string) (*Server, string, func()) {
	id, host, ok := strings.Cut(key, "|")
	if !ok {
		id, host = "", key
	}
	switch id {
	case s.P.world.ID:
		return s, host, nop
	case "":
		return s.root(), host, nop
	}
	t, release := s.worlds.pin(id)
	return t, host, release
}

// enter records the session's first logon or request in s's world, a world inside the maze: the
// crossing is lateral movement (the worlds plug-in's stage_map world.enter).
func (s *Server) enter(a *Adversary, via string) {
	d := s.desc
	if d == nil || !s.T.Enter(a, d.ID, d.Depth) {
		return
	}
	a = s.T.Root(a)
	var pl *Plugin
	for _, x := range s.root().enabled {
		if _, ok := x.StageMap["world.enter"]; ok && pl == nil {
			pl = x
		}
	}
	ev := map[string]any{"adversary": a.ID, "parent": d.Parent, "story": d.Story, "depth": d.Depth, "via": via}
	st, tech := 0, []string(nil)
	if pl != nil {
		st, tech = s.trigger(a, pl, "world.enter", via)
	}
	if len(tech) > 0 {
		ev["attack"] = tech
	}
	s.Tel.Log("world_enter", ev)
	if pl != nil {
		s.T.Advance(a, st)
	}
}

// worldRef is a ${world:KEY} placeholder in a gateway's files: its far side's names, addresses and
// the session's secrets there, filled before the world loads.
var worldRef = regexp.MustCompile(`\$\{world:([a-z_]+)(?::([\w.@-]+))?\}`)

// worldKeys are the keys a placeholder may name; pass names an AD account of the far side. parent
// is the gateway's own company (its initials), admin and home its login and home on the gateway.
var worldKeys = map[string]bool{"brand": true, "label": true, "domain": true, "ad": true, "netbios": true, "net": true, "via": true, "dc": true,
	"dc_addr": true, "fs": true, "fs_addr": true, "db": true, "db_addr": true, "web": true, "web_addr": true, "relay": true, "relay_addr": true,
	"it_user": true, "it_pass": true, "login": true, "pass": true, "ssh_pass": true, "known_host": true, "parent": true, "admin": true, "home": true}

// checkWorldRefs refuses a placeholder no gateway fills, at load.
func checkWorldRefs(file string, d string) error {
	for _, m := range worldRef.FindAllStringSubmatch(d, -1) {
		if !worldKeys[m[1]] || (m[1] == "pass") != (m[2] != "") {
			return fmt.Errorf("%s: unknown placeholder %s", file, m[0])
		}
	}
	return nil
}

// gateView shows a gateway host's way to its far side d: the route via the VPN appliance, its DCs'
// DNS once it is loaded, and the crumbs' placeholders filled (its /etc/hosts lines among them).
func (s *Server) gateView(a *Adversary, h *shell.Host, d *worldDesc) {
	via := s.P.world.MazeAppliance(h.Hostname)
	for _, n := range d.Nets {
		h.Routes = append(h.Routes, shell.Route{Dst: n, Via: via})
	}
	entry, login := d.Entry()
	far := s.T.For(d.ID, nil, nil) // its realms, before it loads: only ad and ssh secrets are named
	admin, _, _ := s.P.world.MazeLogin(h.Hostname)
	home := "/home/" + admin
	if u := h.Account(admin); u != nil {
		home = u.Home
	}
	val := func(k, arg string) string {
		switch k {
		case "brand":
			return d.Brand
		case "label":
			return d.Label
		case "domain":
			return d.Domain
		case "ad":
			return d.AD
		case "netbios":
			return d.NetBIOS
		case "net":
			return d.Nets[0]
		case "via":
			return via
		case "dc", "fs", "db", "web", "relay":
			return map[string]string{"dc": d.DC, "fs": d.FS, "db": strings.ToLower(d.DB), "web": d.Web, "relay": d.Relay}[k]
		case "dc_addr":
			return d.DCAddr
		case "fs_addr":
			return d.FSAddr
		case "db_addr":
			return d.DBAddr
		case "web_addr":
			return d.WebAddr
		case "relay_addr":
			return d.RelayAddr
		case "it_user":
			return d.Account
		case "it_pass":
			if d.ADAccount {
				return far.Peek(a, "ad", d.Account)
			}
			return far.Peek(a, "ssh", login+"@"+entry)
		case "parent":
			return strings.ToUpper(s.worlds.self(s).Initials)
		case "admin":
			return admin
		case "home":
			return home
		case "login":
			return login
		case "pass":
			return far.Peek(a, "ad", arg)
		case "ssh_pass":
			return far.Peek(a, "ssh", login+"@"+entry)
		case "known_host":
			addr := d.DBAddr
			if entry == d.Relay {
				addr = d.RelayAddr
			}
			return strings.Replace(shell.HostKeyLine(d.ID, entry, nil), " ", ","+addr+" ", 1)
		}
		return ""
	}
	expand := func(t string) string {
		if !strings.Contains(t, "${world:") {
			return t
		}
		return worldRef.ReplaceAllStringFunc(t, func(m string) string { g := worldRef.FindStringSubmatch(m); return val(g[1], g[2]) })
	}
	files, meta := make(map[string]string, len(h.Files)), make(map[string]string, len(h.Meta))
	for p, f := range h.Files {
		files[expand(p)] = shell.RenderKeys(expand(f)) // a key file holding a far side's secret
	}
	for p, m := range h.Meta {
		meta[expand(p)] = expand(m)
	}
	for i, p := range h.Dirs {
		h.Dirs[i] = expand(p)
	}
	h.Files, h.Meta = files, meta
	if admin != "" { // the admin has logged on there before
		kh := home + "/.ssh/known_hosts"
		if !slices.Contains(h.Dirs, home+"/.ssh") {
			h.Dirs = append(h.Dirs, home+"/.ssh")
			h.Meta[home+"/.ssh"] = "0700 " + admin + " " + admin
		}
		if _, ok := h.Meta[kh]; !ok {
			h.Meta[kh] = "0644 " + admin + " " + admin
		}
		h.Files[kh] += val("known_host", "")
	}
	if c := s.worlds.peek(d.ID); c != nil && c.P.world.AD != nil {
		h.DNSAt = map[string]*dnsz.View{d.DCAddr: c.P.world.DNS()}
	}
}

// farHosts are the far side's hosts ssh logs on to from gateway d: the one its crumbs name, where
// that host leads, and the hosts the session reached there and where they lead. nil until loaded:
// a session on the gateway queues the load.
func (s *Server) farHosts(a *Adversary, d *worldDesc) map[string]*shell.Host {
	c, release, ok := s.worlds.acquire(d)
	if !ok {
		return nil
	}
	defer release()
	entry, login := d.Entry()
	out := c.sshHosts(a, entry)
	if v := c.baseView(a, entry); v != nil {
		if v.SSHLogin == nil {
			v.SSHLogin = map[string]string{}
		}
		v.SSHLogin[login] = c.issueIn(a, "${issued:ssh:"+login+"@"+entry+"}")
		out[entry] = v
	}
	return out
}

// farSite is the pinned world whose web host target names, from gateway host; nil for any other.
func (s *Server) farSite(host, target string) (*Server, func()) {
	d := s.gate(host)
	if d == nil {
		return nil, nil
	}
	t, web := strings.ToLower(strings.TrimSuffix(target, ".")), strings.ToLower(d.Web)
	if t != web && t != web+"."+strings.ToLower(d.AD) && t != d.WebAddr {
		return nil, nil
	}
	return s.worlds.pin(d.ID)
}

// behind reports whether a forward's target is on the far side: an address in its networks, or a
// name in its AD domain or of a host the gateway's crumbs name.
func (d *worldDesc) behind(target string) bool {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	if a, err := netip.ParseAddr(t); err == nil {
		return slices.ContainsFunc(d.Nets, func(n string) bool { p, err := netip.ParsePrefix(n); return err == nil && p.Contains(a) })
	}
	return strings.HasSuffix(t, "."+strings.ToLower(d.AD)) || slices.ContainsFunc([]string{d.DC, d.FS, d.DB, d.Web, d.Relay}, func(n string) bool { return n != "" && strings.EqualFold(n, t) })
}

// named reports whether name is in a world inside the maze: under its domain or AD domain.
// shortcut: a deeper world's names count once this run has described it (crumbs naming it were
// shown); describe the whole tree here if a scanner asking first shows.
func (w *Worlds) named(name string) bool {
	if w == nil {
		return false
	}
	for _, g := range w.root.P.world.Gateways() { // the root's own far sides, described up front
		if _, err := w.desc(w.self(w.root), g); err != nil {
			return false
		}
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.descs {
		for _, z := range []string{strings.ToLower(d.Domain), strings.ToLower(d.AD)} {
			if n == z || strings.HasSuffix(n, "."+z) {
				return true
			}
		}
	}
	return false
}

// WorldList describes the companies inside the maze down to depth levels, one line each, indented
// by depth (labrea -identity -worlds N). Nothing is loaded.
func (s *Server) WorldList(depth int) ([]string, error) {
	var out []string
	var walk func(pd *worldDesc, level int) error
	walk = func(pd *worldDesc, level int) error {
		if level > depth {
			return nil
		}
		for _, g := range s.P.world.Gateways() {
			d, err := s.worlds.desc(pd, g)
			if err != nil {
				return err
			}
			out = append(out, fmt.Sprintf("%s%s %s (%s, AD %s, %s), via %s", strings.Repeat("  ", level-1), d.Story, d.Brand, d.Domain, d.AD, strings.Join(d.Nets, " "), g.Role))
			if err := walk(d, level+1); err != nil {
				return err
			}
		}
		return nil
	}
	err := walk(s.worlds.self(s), 1)
	return out, err
}
