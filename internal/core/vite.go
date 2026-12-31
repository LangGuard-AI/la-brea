package core

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/shell"
	"labrea/internal/vite"
)

// ViteSpec is a vite respond's dev server: what the plug-in recorded of it. Its service says where it runs.
type ViteSpec struct {
	Host  string            `yaml:"-"`              // the service's host, one of the plug-in's hosts
	Port  int               `yaml:"-"`              // the service's port
	User  string            `yaml:"user"`           // who ran npm run dev
	Root  string            `yaml:"root"`           // the project, where it ran
	Node  string            `yaml:"node"`           // process.version
	Token string            `yaml:"recorded_token"` // the HMR token in the recordings; each start makes a new one
	Deps  map[string]string `yaml:"deps"`           // bare specifier -> the optimized dependency's URL
	// Site is what the core answers from recordings: URL -> recording (the .resp file);
	// "/index.html" is the app page, "URL#direct" a CSS module's text/css answer.
	Site map[string]string `yaml:"site"`
	// Identity names the source of URLs whose recorded source map is an identity map, which the
	// core regenerates when their code changes (the token, the persona's names).
	Identity map[string]string `yaml:"identity"`

	site   map[string]*vite.Recorded
	config vite.Config
	pid    int
	states sync.Map // adversary root ID -> *viteState
}

// viteState is one session's dev server: what it keeps between requests, and whether it is down.
type viteState struct {
	sync.Mutex
	spec  *ViteSpec // the dev server this is a session of
	st    vite.State
	token string
	site  map[string]*vite.Recorded
	down  time.Time             // the process died: nothing listens until then, when the developer starts it again
	hmr   map[net.Conn]struct{} // the connected HMR clients: errors are pushed to them, a restart drops them
	held  int                   // the memory of st's global data (vite.GlobalCost), counted in viteGlobals
	chunk map[string]bool       // the hashes of the chunk texts logged (chunkTexts), viteChunkLogs at most

	downLogged time.Time // the down window whose down event is logged
}

// globalBudget bounds the memory of the global data (vite.State.Globals, as vite.GlobalCost
// counts it) that the dev servers of all sessions hold together. A session gives its share back
// when its dev server starts again, and when its world is evicted (releaseVite). The states
// entries stay (see state), and a session that the tracker forgot or merged, or that an attacker
// left, sends no more requests: when a request needs room that the budget does not have, reclaim
// starts the longest idle sessions again until it has the room. So no share is held for ever.
type globalBudget struct {
	mu        sync.Mutex
	max, used int
	holders   map[*viteState]time.Time // the sessions that hold a share, and when their last request ended
}

// viteGlobals is the process's budget: 16 MiB, against vite.MaxGlobalCost (about 776 KiB) for one
// session.
var viteGlobals = &globalBudget{max: 16 << 20}

// viteIdle is how long a session sends no request before reclaim can take its share: a bot that
// uploads its chunks one after another keeps them.
const viteIdle = 5 * time.Minute

// reserve takes room for one request of session vs, which holds held: up to its session bound,
// reclaimed from idle sessions when the budget has less. It answers the cap for vite.Request and
// what it took. viteServe calls it only once the request has a sandbox worker, so a request that
// waits in the queue holds no room.
func (b *globalBudget) reserve(vs *viteState, held int) (int, int) {
	want := max(0, vite.MaxGlobalCost-held)
	if b.free() < want {
		b.reclaim(vs, want)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	took := max(0, min(want, b.max-b.used))
	b.used += took
	if held+took == 0 {
		return -1, 0 // no room: 0 would mean no budget
	}
	return held + took, took
}

// free is the room the budget has left.
func (b *globalBudget) free() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.max - b.used
}

// reclaim starts the dev servers of idle sessions again, the longest idle first, until the budget
// has need free: their developers restarted them. A session is idle when it is not self, sent no
// request for viteIdle, is not in a request now and has no HMR client.
// shortcut: a real dev server keeps its globals while it runs; this one loses them only when the
// budget is full.
func (b *globalBudget) reclaim(self *viteState, need int) {
	idle := func(vs *viteState) bool { // b.mu is held
		last, ok := b.holders[vs]
		return ok && vs != self && time.Since(last) >= viteIdle
	}
	b.mu.Lock()
	var old []*viteState
	for vs := range b.holders {
		if idle(vs) {
			old = append(old, vs)
		}
	}
	slices.SortFunc(old, func(x, y *viteState) int { return b.holders[x].Compare(b.holders[y]) })
	b.mu.Unlock()
	for _, vs := range old {
		if b.free() >= need {
			return
		}
		if !vs.TryLock() { // in a request: not idle
			continue
		}
		b.mu.Lock()
		still := idle(vs)
		b.mu.Unlock()
		if still && len(vs.hmr) == 0 && vs.spec != nil {
			vs.spec.start(vs)
		}
		vs.Unlock()
	}
}

// settle ends a request of session vs (locked): it held held bytes and now holds now; what it
// took and did not use goes back. It answers now.
func (b *globalBudget) settle(vs *viteState, held, took, now int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used += now - held - took
	if now == 0 {
		delete(b.holders, vs)
		return now
	}
	if b.holders == nil {
		b.holders = map[*viteState]time.Time{}
	}
	b.holders[vs] = time.Now()
	return now
}

// lateRequest is a sandbox request (sandbox.Late) that is made only once Pool.Call has a free
// worker, so what the function takes (budget room) is not held while the request waits in the
// queue. Call sizes the value before it builds the line, as for any request.
type lateRequest func() any

func (f lateRequest) Value() any { return f() }

// viteDown is how long a crashed dev server stays down before its developer notices and restarts it.
// shortcut: a fixed time, while a real one waits for a person; make it a working-hours clock if that shows.
const viteDown = 25 * time.Minute

// plant copies the plug-in's trees onto its hosts.
func (pl *Plugin) plant(p *Persona) error {
	for _, t := range pl.Trees {
		var h *shell.Host
		for _, x := range pl.Hosts {
			if x.Hostname == t.Host {
				h = x
			}
		}
		if h == nil || t.From == "" || !path.IsAbs(t.To) || t.Owner == "" {
			return fmt.Errorf("%s: tree %s needs from, a host of the plug-in, an absolute to and owner", filepath.Join(pl.dir, "plugin.yaml"), t.From)
		}
		if h.Files == nil {
			h.Files = map[string]string{}
		}
		if h.Meta == nil {
			h.Meta = map[string]string{}
		}
		src := filepath.Join(pl.dir, t.From)
		err := filepath.WalkDir(src, func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(src, f)
			to := path.Join(t.To, filepath.ToSlash(rel))
			mode := func(m string) { // a mode the host's meta names wins (a locked-down folder, a script)
				if _, ok := h.Meta[to]; !ok {
					h.Meta[to] = m + " " + t.Owner + " " + t.Owner
				}
			}
			if d.IsDir() {
				h.Dirs = append(h.Dirs, to)
				mode(map[bool]string{false: "0775", true: "0755"}[t.System])
				return nil
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			// not p.read: a project's files are not persona templates ({% may be code)
			if rw := p.rwFor(f); rw != nil && !slices.Contains(t.Verbatim, filepath.ToSlash(rel)) {
				b = rw(b)
			}
			h.Files[to] = string(b)
			mode(map[bool]string{false: "0664", true: "0644"}[t.System])
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (v *ViteSpec) prepare(p *Persona, pl *Plugin, sv *Service) error {
	v.Host, v.Port = sv.Host, sv.Ports[0]
	h := p.world.Host(v.Host)
	if h == nil || !slices.ContainsFunc(pl.Hosts, func(x *shell.Host) bool { return x.Hostname == v.Host }) {
		return fmt.Errorf("vite host %q is not one of the plug-in's hosts", v.Host)
	}
	if h.Account(v.User) == nil || !path.IsAbs(v.Root) || v.Port <= 0 || v.Node == "" || len(v.Token) != 12 {
		return fmt.Errorf("vite needs a user on %s, an absolute root, port, node and the 12-character recorded_token", v.Host)
	}
	for _, sk := range h.Listen {
		if strings.HasSuffix(sk.Local, ":"+strconv.Itoa(v.Port)) {
			v.pid = sk.PID
		}
	}
	if v.pid == 0 {
		return fmt.Errorf("vite: %s has no listen entry on port %d (the dev server's node process)", v.Host, v.Port)
	}
	if v.Site["/index.html"] == "" {
		return fmt.Errorf("vite site needs /index.html")
	}
	v.site = map[string]*vite.Recorded{}
	for u, f := range v.Site {
		b, err := os.ReadFile(filepath.Join(pl.dir, f))
		if err != nil {
			return err
		}
		r, err := vite.ParseRecorded(b)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		// the app page names the company; Vite's own code and the deps never do, and must not change
		if p.rw != nil && !strings.HasPrefix(u, "/@") && !strings.HasPrefix(u, "/node_modules/") {
			if nb := p.rw(r.Body); !bytes.Equal(nb, r.Body) {
				r.Body = nb
				r.Refit(v.Identity[u])
			}
		}
		v.site[u] = r
		if !strings.Contains(u, "#") {
			v.config.Site = append(v.config.Site, u)
		}
	}
	slices.Sort(v.config.Site)
	v.config.Root, v.config.Deps = v.Root, v.Deps
	return nil
}

// viteHMRPort is the line of Vite's client code that names the HMR client port: null when the
// browser reaches the dev server on its own port.
const viteHMRPort = "const hmrPort = null;"

// setClientPort makes the dev server's client code name port as its HMR port, as Vite does with
// server.hmr.clientPort set: the developer forwards the router's port to the dev server's own,
// and the browser must open the HMR WebSocket on the forwarded port. port is v.Port: no change.
// shortcut: vite.config.js does not show the hmr.clientPort setting; add it to the recording
// (and its source map) if that shows.
func (v *ViteSpec) setClientPort(port int) error {
	if port == v.Port || port <= 0 {
		return nil
	}
	const u = "/@vite/client"
	r := v.site[u]
	if r == nil || !bytes.Contains(r.Body, []byte(viteHMRPort)) {
		return fmt.Errorf("vite: %s does not name the HMR port (%q)", u, viteHMRPort)
	}
	c := &vite.Recorded{Status: r.Status, Head: slices.Clone(r.Head),
		Body: bytes.Replace(r.Body, []byte(viteHMRPort), []byte("const hmrPort = "+strconv.Itoa(port)+";"), 1)}
	c.Refit(v.Identity[u])
	v.site[u] = c
	return nil
}

// state is a's dev server, started on first contact.
// shortcut: states live as long as the process (each a bounded cache; their global data is under
// one budget, viteGlobals, which reclaims it from idle sessions); drop them with the tracker's
// adversaries if memory shows.
func (v *ViteSpec) state(a *Adversary) *viteState {
	if x, ok := v.states.Load(a.ID); ok {
		return x.(*viteState)
	}
	x, _ := v.states.LoadOrStore(a.ID, v.start(&viteState{spec: v}))
	return x.(*viteState)
}

// start is the dev server's start: a new HMR token, nothing allowed, cached or set in its globals.
// vs is locked, or new.
func (v *ViteSpec) start(vs *viteState) *viteState {
	vs.held = viteGlobals.settle(vs, vs.held, 0, 0)
	var k [9]byte
	rand.Read(k[:])
	vs.st, vs.token, vs.chunk = vite.State{}, base64.RawURLEncoding.EncodeToString(k[:]), nil
	vs.site = vite.Retoken(v.site, v.Token, vs.token, v.Identity)
	return vs
}

// release gives back the budget share of every session of v: its world was evicted, and no
// request reaches its dev server again.
func (v *ViteSpec) release() {
	v.states.Range(func(_, x any) bool {
		vs := x.(*viteState)
		vs.Lock()
		vs.st.Globals = nil
		vs.held = viteGlobals.settle(vs, vs.held, 0, 0)
		vs.Unlock()
		return true
	})
}

// releaseVite gives back the budget share of the sessions of every dev server of s (release).
func (s *Server) releaseVite() {
	if s == nil || s.P == nil {
		return
	}
	for _, pl := range s.P.plugins {
		for _, m := range pl.Modules {
			if v := m.Respond.Vite; v != nil {
				v.release()
			}
		}
	}
}

// dropHMR takes the HMR clients off vs (locked): the caller closes them, as a stopping server does.
func (vs *viteState) dropHMR() []net.Conn {
	cs := slices.Collect(maps.Keys(vs.hmr))
	vs.hmr = nil
	return cs
}

// viteConn serves one connection to the dev server as Node's HTTP server does: keep-alive,
// WebSocket upgrades, and a reset when the process dies.
// ip is where it came from: the client, or the host a tunnel leaves from; from is the client's
// address for the feed, "" through a tunnel.
func (s *Server) viteConn(c net.Conn, a *Adversary, ip, from string, m *Module) {
	v := m.Respond.Vite
	a = s.T.Root(a)
	vs := v.state(a)
	if v.isDown(c, vs, func(until time.Time) { s.downLog(a, ip, m.Match.Listener, until) }) {
		return
	}
	br := bufio.NewReaderSize(c, 4096)
	for served := 0; ; served++ {
		idle := 5 * time.Second // keepAliveTimeout
		if served == 0 {
			idle = 60 * time.Second // headersTimeout
		}
		c.SetReadDeadline(time.Now().Add(idle))
		r, err := vite.ReadRequest(br)
		switch {
		case errors.Is(err, vite.ErrTooLarge):
			c.Write([]byte(vite.TooLarge))
			return
		case errors.Is(err, vite.ErrBad):
			c.Write([]byte(vite.BadRequest))
			return
		case err != nil:
			return
		}
		// the process died since this keep-alive connection opened (another connection's crash
		// or exit): Node reset every socket it had, so this one is reset too
		if v.isDown(c, vs, func(until time.Time) { s.downLog(a, ip, m.Match.Listener, until) }) {
			return
		}
		c.SetReadDeadline(time.Time{})
		a = s.T.Root(a)
		ua, _ := r.Get("User-Agent")
		s.T.See("ua", ua, m.Match.Listener, a.ID, from, "", "")
		s.hdrSignal(a, ip, from, m.Match.Listener, viteHdr(r))
		var out vite.ShellResult
		failed := false
		vs.Lock()
		took := 0
		f := &vite.Front{Token: vs.token, Site: vs.site, Config: v.config, Serve: func(req vite.Request) vite.Response {
			out, failed = s.viteServe(a, v, req, func() int {
				room, n := viteGlobals.reserve(vs, vs.held+took)
				took += n
				return room
			})
			return out.Res
		}}
		old := vs.st
		rep := f.Handle(r, &vs.st, time.Now())
		if failed { // the engine did not run the request: the process keeps its state (the uploaded chunks)
			vs.st = old
		}
		vs.held = viteGlobals.settle(vs, vs.held, took, vite.GlobalCost(vs.st))
		var chunks []string
		if rep.Res != nil && !failed {
			chunks = vs.chunkTexts(rep.Res.Calls)
		}
		var push, drop []net.Conn
		if rep.Res != nil && rep.Res.Error != "" && len(vs.hmr) > 0 { // sent live, so not kept for the next client
			push = slices.Collect(maps.Keys(vs.hmr))
			vs.st.Err = ""
		}
		switch {
		case rep.Crash, rep.Exit:
			vs.down = time.Now().Add(viteDown)
			drop = vs.dropHMR()
		case rep.Restart:
			v.start(vs)
			drop = vs.dropHMR()
		case rep.WS == "hmr":
			if vs.hmr == nil {
				vs.hmr = map[net.Conn]struct{}{}
			}
			vs.hmr[c] = struct{}{}
		}
		vs.Unlock()
		if rep.WS == "hmr" {
			defer func() { vs.Lock(); delete(vs.hmr, c); vs.Unlock() }()
		}
		if failed {
			return // the engine failed: the request hangs up, as a wedged dev server's would
		}
		trigger := "vite.probe"
		ua, fp := s.viteFP(r, c.RemoteAddr().String())
		sink := &cloudSink{} // the cloud events wait for the hold, as an HTTP request's do
		if rep.Res != nil {
			trigger = "vite." + s.viteResults(a, v, rep.Res, out, cloudOut{sink, map[string]any{"ua": ua, "fp": fp}})
		}
		implant := trigger == "vite.probe" && implantPost(r)
		if implant {
			trigger = "vite.exploit"
		}
		stage, tech := s.trigger(a, m.plugin, trigger, m.Match.Listener)
		if implant {
			s.recordAttack(a, m.plugin, trigger, m.Match.Listener, []string{"T1505.003"})
			tech = mergeIDs(tech, []string{"T1505.003"})
		}
		tpl := s.tplSignal(a, ip, r.Method, r.Target, r.Body, stage)
		if rep.Res != nil {
			tech = mergeIDs(tech, s.payloadIntel(a, m.plugin, trigger, m.Match.Listener, rep.Res.Calls))
			s.inflatedIntel(a, m.Match.Listener, rep.Res.Calls)
		}
		if stage >= 1 {
			var calls []vite.Call
			if rep.Res != nil {
				calls = rep.Res.Calls
			}
			s.uriIntel(a, m.Match.Listener, r.Target, calls)
		}
		for _, text := range chunks {
			_, layers := s.layerIntel(a, m.Match.Listener, text, "", nil)
			s.logDecoded(a, m.Match.Listener, "chunks", append([]string{text}, layers...), nil)
		}
		sleep := 0.0
		for _, o := range out.Outs {
			sleep += o.Sleep
		}
		t0 := time.Now()
		held := s.hold(a, m.plugin.Delay, stage, shell.SleepHold(sleep), 0)
		d := time.Since(t0)
		s.viteLog(a, ip, m.Match.Listener, r, rep, trigger, tech, out, tpl, viteTiming{d, c.RemoteAddr().String(), s.cveShown(a, m, tech), held})
		sink.done(d)
		if !held {
			closeAll(drop)
			return
		}
		if len(push) > 0 {
			frame := vite.Frame(`{"type":"error","err":` + rep.Res.Error + `}`)
			for _, h := range push {
				h.SetWriteDeadline(time.Now().Add(5 * time.Second))
				h.Write(frame)
			}
		}
		if rep.Crash { // the process died mid-request: its sockets are reset
			for _, x := range append(drop, c) {
				reset(x)
			}
			closeAll(drop)
			return
		}
		_, err = c.Write(rep.Out)
		closeAll(drop) // an exit or a restart closes the server's sockets once the answer is out
		if err != nil || rep.Close || rep.Restart {
			return
		}
		switch rep.WS {
		case "hold", "hmr", "ping":
			// an upgraded (or unanswered) socket: the server keeps it until the client goes; frames are not read.
			c.SetReadDeadline(time.Now().Add(10 * time.Minute))
			buf := make([]byte, 4096)
			for {
				if _, err := br.Read(buf); err != nil {
					return
				}
			}
		}
	}
}

func closeAll(cs []net.Conn) {
	for _, c := range cs {
		c.Close()
	}
}

// isDown drops c with a TCP reset while the dev server is down, and calls first (nil for none)
// for the session's first connection of the window; after the window it starts afresh.
func (v *ViteSpec) isDown(c net.Conn, vs *viteState, first func(until time.Time)) bool {
	vs.Lock()
	until, note := vs.down, false
	switch {
	case until.IsZero():
	case time.Now().After(until):
		vs.down, until = time.Time{}, time.Time{}
		v.start(vs)
	default:
		note = !vs.downLogged.Equal(until)
		vs.downLogged = until
	}
	vs.Unlock()
	if until.IsZero() {
		return false
	}
	reset(c)
	if note && first != nil {
		first(until)
	}
	return true
}

// reset ends c with a TCP reset, as a port with no process behind it does. On a floored listener
// the reset waits for the floor (floorConn.SetLinger), so it holds no lock.
func reset(c net.Conn) {
	if tc, ok := c.(linger); ok {
		tc.SetLinger(0)
	}
}

// downLog logs a connection reset because its process is down (vite, node): once per session and
// down window, until it starts again.
func (s *Server) downLog(a *Adversary, ip, service string, until time.Time) {
	s.Tel.Log("down", map[string]any{"adversary": s.T.Root(a).ID, "ip": ip, "service": service, "until": until.UTC().Format(time.RFC3339)})
}

// viteServe runs the emulation in the parser sandbox, on the dev host as this session sees it.
// globalCap gives req's GlobalCap once a sandbox worker is free.
func (s *Server) viteServe(a *Adversary, v *ViteSpec, req vite.Request, globalCap func() int) (vite.ShellResult, bool) {
	var res vite.ShellResult
	if s.Pool == nil {
		return res, true
	}
	h := s.hostView(a, v.Host)
	h.User, h.Cwd = v.User, v.Root
	sr := vite.ShellRequest{Host: h, Node: v.Node, PID: v.pid, Req: req}
	late := lateRequest(func() any {
		sr.Req.GlobalCap = globalCap()
		return sr
	})
	if err := s.Pool.Call("vite", late, &res); err != nil {
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "vite", "err": err.Error()})
		return res, true
	}
	return res, false
}

// viteResults keeps what the request's commands did, as an ssh command's are kept, and says how far
// it went. The cloud events go through co.
func (s *Server) viteResults(a *Adversary, v *ViteSpec, res *vite.Response, out vite.ShellResult, co cloudOut) string {
	s.T.Reveal(a, []byte(res.Body), []byte(res.Error)) // a payload's reply: process.env or a file it read
	class := res.Class
	if class == "" {
		class = "probe"
	}
	return s.shellResults(a, v.Host, out.Files, out.Outs, class, co)
}

// shellResults keeps what an engine's commands did on host (its files, databases, cloud and ssh
// writes), and says how far they went: class, or discover or lateral. The cloud events go through co.
func (s *Server) shellResults(a *Adversary, host string, files map[string]shell.Change, outs []shell.Out, class string, co cloudOut) string {
	s.ov(a).PutFiles(host, files)
	s.persistWrites(a, host, files)
	for _, o := range outs {
		for _, w := range o.PGWrites {
			if strings.EqualFold(w.Host, s.P.world.DB.Host) {
				r := s.pgRun(s.snapshot(a), w.SQL)
				s.applySQLTo(co, a, &r)
			}
		}
		s.cloudTo(co, a, o.Cloud, o.Azure)
		s.linuxResults(a, host, o.Remote, o.Reached)
		s.T.Reveal(a, []byte(o.Stdout), []byte(o.Stderr))
		switch {
		case len(o.Reached) > 0 || len(o.Remote) > 0 || len(o.PGWrites) > 0:
			class = "lateral"
		case class != "lateral" && (len(o.Targets) > 0 || len(o.Cloud) > 0):
			class = "discover"
		}
		for _, c := range o.Cloud {
			if c.Class == "lateral" || c.Class == "deep" {
				class = "lateral"
			}
		}
	}
	return class
}

// inflatedIntel reads the texts a payload inflated with zlib (vite.IsDecoded), which payloadIntel
// does not read: the next stage, JavaScript a dev server would run. Each is logged (payload_decoded)
// with the layers it carries, and its addresses go to the IOC feed. A text that a Function body
// of the same request holds is read there, once; the bot's stub runs each body twice. The texts
// left are ones nothing ran, so they record no ATT&CK technique, as a target's layers record none.
func (s *Server) inflatedIntel(a *Adversary, service string, calls []vite.Call) {
	read := map[string]bool{}
	for _, c := range calls {
		if vite.IsCode(c.API) {
			read[callSum(c)] = true
		}
	}
	for _, c := range calls {
		if !vite.IsDecoded(c.API) || c.Arg == "" {
			continue
		}
		sum := callSum(c)
		if read[sum] {
			continue
		}
		read[sum] = true
		text := keptArg(c)
		_, layers := s.layerIntel(a, service, text, sum, nil)
		s.logDecoded(a, service, c.API, append([]string{text}, layers...), []string{sum})
	}
}

// implantPost reports whether r is a POST with a body to a path that ends in /_sw_rpc: the hook a
// payload's implant installs in the dev server (a web shell, T1505.003). Vite still answers 404:
// the implant's protocol is not known, so it is not emulated.
func implantPost(r *vite.HTTPRequest) bool {
	p, _, _ := strings.Cut(r.Target, "?")
	return r.Method == "POST" && len(r.Body) > 0 && strings.HasSuffix(p, "/_sw_rpc")
}

// viteChunkLogs bounds the chunk texts one session logs until its dev server starts again.
const viteChunkLogs = 16

// chunkTexts are the new texts of vs's (locked) uploads in chunks: a global array of strings that,
// joined, is the base64 or base64url of a whole deflate, zlib or gzip stream of text (64 KiB at
// most). Nothing runs it, and the implant protocol it may speak is never answered (/_sw_rpc stays
// 404). Core logs each one (payload_decoded, api chunks) with its IOCs, once a session; one a call
// of the request has as its argument (zlib inflated it, a Function ran it), whole or as the start
// of a longer one (the text is cut at 64 KiB), was read there. shortcut: a text logged at the last
// upload and run by a later request is logged again then, as that request's call.
func (vs *viteState) chunkTexts(calls []vite.Call) []string {
	var out []string
	for _, j := range vite.Chunks(vs.st) {
		if len(vs.chunk) >= viteChunkLogs {
			break
		}
		b, ok := unbase64(j)
		if !ok {
			continue
		}
		text, ok := shell.InflatedText(b, true)
		sum := Hash(text)
		if !ok || vs.chunk[sum] {
			continue
		}
		if vs.chunk == nil {
			vs.chunk = map[string]bool{}
		}
		vs.chunk[sum] = true
		if !slices.ContainsFunc(calls, func(c vite.Call) bool {
			return c.Arg != "" && (callSum(c) == sum || len(text) >= 1<<10 && strings.HasPrefix(c.Arg, text))
		}) {
			out = append(out, text)
		}
	}
	return out
}

// unbase64 decodes s, all base64 or base64url with optional padding and 16 characters at least.
func unbase64(s string) ([]byte, bool) {
	body := strings.TrimRight(s, "=")
	if len(body) < 16 || strings.Trim(body, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_") != "" {
		return nil, false
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(body, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(body)
	return b, err == nil
}

// uriLayers bounds the layers uriIntel logs for one request.
const uriLayers = 16

// uriIntel reads the target of a request that went as far as an exploit, percent-decoded as Vite
// reads it (a malformed escape stays): its addresses, and those of the layers it carries encoded,
// go to the IOC feed. A layer that a call of the request has as its argument (a Function body, an
// inflated text) was read there with its own layers; the others are logged (payload_decoded, api
// "uri"): what the payload carries but did not run. Nothing cuts a target, so a deflate stream cut
// short in it is a chunk of an upload not yet whole: it gives no layer and no IOCs (a URL cut at the
// chunk's end would be a false one), as chunkTexts reads only whole streams.
func (s *Server) uriIntel(a *Adversary, service, target string, calls []vite.Call) {
	text := formEscape.ReplaceAllStringFunc(target, func(e string) string {
		b, _ := hex.DecodeString(e[1:])
		return string(b)
	})
	s.textIOCs(a, service, text)
	sums := make([]string, len(calls))
	for i, c := range calls {
		sums[i] = callSum(c)
	}
	read := func(l string) bool {
		sum := Hash(l)
		for i, c := range calls {
			switch {
			case c.Arg == "":
			case sums[i] == sum,
				len(l) >= 1<<10 && strings.HasPrefix(c.Arg, l), // the layer is cut (at 64 KiB)
				c.Sum != "" && strings.HasPrefix(l, c.Arg):     // the call's argument is cut
				return true
			}
		}
		return false
	}
	var fresh []string
	budget := shell.NewLayerBudget() // one for the request's every layer
	for _, l := range shell.DecodeLayersIn(text, 1, budget, true) {
		if read(l) {
			continue
		}
		for _, x := range append([]string{l}, shell.DecodeLayersIn(l, 2, budget, true)...) {
			if len(fresh) < uriLayers && !slices.Contains(fresh, x) {
				fresh = append(fresh, x)
				s.textIOCs(a, service, x)
			}
		}
	}
	s.logDecoded(a, service, "uri", fresh, nil)
}

// viteURILog is the most of a target a vite event logs: all of it, as Node reads 16 KiB of head
// at most.
const viteURILog = 16 << 10

// viteTiming is what viteLog adds of the connection: the hold the request got, the client's
// address (its TLS fingerprint, if a front stored one), the CVE ids it exploited (cveShown), and
// held false when the hold gave up and nothing is written.
type viteTiming struct {
	delay time.Duration
	addr  string
	cve   []string
	held  bool
}

// viteFP is the client's ua (cut at 512 bytes) and fp, as request events write them, for a request
// from addr (its TLS fingerprint, if a front stored one).
func (s *Server) viteFP(r *vite.HTTPRequest, addr string) (ua, fp string) {
	ua, _ = r.Get("User-Agent")
	ua = truncate(ua, 512)
	fp = "ua:" + ua
	if v, ok := s.fps.Load(addr); ok {
		fp = "tls:" + v.(string) + "|" + fp
	}
	return ua, fp
}

// viteErrLog is the most of a 500 reply's error message a vite event logs, in characters.
const viteErrLog = 200

// viteLog is the request's telemetry: what was asked, what the payload called, never file contents.
// A request no middleware answered (Vite's 404) adds its body (unmatched). tpl is its payload
// template (tplSignal), "" for none. It is logged after the hold, as request events are: delay_ms
// is the hold, bytes the request body's length, ua and fp the client's (fp as request events
// write it), hdr_fp, hdr_order and ua_mismatch its header order (hdrfp.go), and a 500 reply adds
// err, the start of its error's message.
func (s *Server) viteLog(a *Adversary, ip, service string, r *vite.HTTPRequest, rep vite.Reply, trigger string, tech []string, out vite.ShellResult, tpl string, tm viteTiming) {
	ua, fp := s.viteFP(r, tm.addr)
	ev := map[string]any{"adversary": a.ID, "ip": ip, "method": r.Method, "uri": truncate(r.Target, viteURILog), "trigger": trigger,
		"ua": ua, "fp": fp, "bytes": len(r.Body), "delay_ms": tm.delay.Milliseconds()}
	viteHdr(r).fields(ev)
	if len(tech) > 0 {
		ev["attack"] = tech
	}
	cveField(ev, tm.cve)
	if tpl != "" {
		ev["tpl"] = tpl
	}
	if rep.WS != "" {
		ev["ws"] = rep.WS
	}
	if res := rep.Res; res != nil {
		ev["status"] = res.Status
		if res.Site != "" {
			ev["status"], ev["recorded"] = 200, res.Site
		}
		if res.Crash {
			ev["crash"] = true
		}
		if res.Status == 500 && res.Error != "" {
			var e struct{ Message string }
			msg := res.Error
			if json.Unmarshal([]byte(res.Error), &e) == nil && e.Message != "" {
				msg = e.Message
			}
			n := 0
			for i := range msg {
				if n == viteErrLog {
					msg = msg[:i]
					break
				}
				n++
			}
			ev["err"] = msg
		}
		if len(res.Allowed) > 0 {
			ev["allowed"] = res.Allowed
		}
		var calls []map[string]any
		for _, c := range res.Calls {
			m := map[string]any{"sink": c.Sink, "api": c.API, "arg": truncate(c.Arg, 1024), "exit": c.Exit}
			if c.Sum != "" { // the engine cut the argument: the hash of the whole one
				m["sha256"] = c.Sum
			}
			if c.Store { // a Function body that only stores a chunk of an upload
				m["store"] = true
			}
			calls = append(calls, m)
		}
		if calls != nil {
			ev["calls"] = calls
		}
	}
	var targets, uncovered []string
	for _, o := range out.Outs {
		targets, uncovered = append(targets, o.Targets...), append(uncovered, o.Uncovered...)
	}
	if len(targets) > 0 {
		ev["targets"] = targets
	}
	if len(uncovered) > 0 {
		ev["uncovered"] = logUnits(uncovered)
	}
	if res := rep.Res; res != nil && res.Status == 404 && res.Site == "" && res.Class == "probe" {
		s.unmatchedRaw(a, service, r, ev)
	}
	switch {
	case !tm.held:
		ev[replyKey] = "connection closed"
	case rep.Crash:
		ev[replyKey] = "connection reset"
	default:
		ev[replyKey] = rawReply(rep.Out, r.Method)
	}
	s.Tel.Log("vite", ev)
}
