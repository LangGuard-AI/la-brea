package core

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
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
	st    vite.State
	token string
	site  map[string]*vite.Recorded
	down  time.Time             // the process died: nothing listens until then, when the developer starts it again
	hmr   map[net.Conn]struct{} // the connected HMR clients: errors are pushed to them, a restart drops them
}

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

// state is a's dev server, started on first contact.
// shortcut: states live as long as the process (each a bounded cache); drop them with the tracker's
// adversaries if memory shows.
func (v *ViteSpec) state(a *Adversary) *viteState {
	if x, ok := v.states.Load(a.ID); ok {
		return x.(*viteState)
	}
	x, _ := v.states.LoadOrStore(a.ID, v.start(&viteState{}))
	return x.(*viteState)
}

// start is the dev server's start: a new HMR token, nothing allowed or cached.
func (v *ViteSpec) start(vs *viteState) *viteState {
	var k [9]byte
	rand.Read(k[:])
	vs.st, vs.token = vite.State{}, base64.RawURLEncoding.EncodeToString(k[:])
	vs.site = vite.Retoken(v.site, v.Token, vs.token, v.Identity)
	return vs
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
	if v.isDown(c, vs) {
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
		c.SetReadDeadline(time.Time{})
		a = s.T.Root(a)
		ua, _ := r.Get("User-Agent")
		s.T.See("ua", ua, m.Match.Listener, a.ID, from, "", "")
		var out vite.ShellResult
		failed := false
		vs.Lock()
		f := &vite.Front{Token: vs.token, Site: vs.site, Config: v.config, Serve: func(req vite.Request) vite.Response {
			out, failed = s.viteServe(a, v, req)
			return out.Res
		}}
		rep := f.Handle(r, &vs.st, time.Now())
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
		if rep.Res != nil {
			trigger = "vite." + s.viteResults(a, v, rep.Res, out)
		}
		stage, tech := s.trigger(a, m.plugin, trigger, m.Match.Listener)
		tpl := s.tplSignal(a, ip, r.Method, r.Target, r.Body, stage)
		if rep.Res != nil {
			tech = mergeIDs(tech, s.payloadIntel(a, m.plugin, trigger, m.Match.Listener, rep.Res.Calls))
		}
		s.viteLog(a, ip, m.Match.Listener, r, rep, trigger, tech, out, tpl)
		sleep := 0.0
		for _, o := range out.Outs {
			sleep += o.Sleep
		}
		if !s.hold(a, m.plugin.Delay, stage, time.Duration(sleep*float64(time.Second)), 0) {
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
				if tc, ok := x.(linger); ok {
					tc.SetLinger(0)
				}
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

// isDown drops c with a TCP reset while the dev server is down; after that it starts afresh.
func (v *ViteSpec) isDown(c net.Conn, vs *viteState) bool {
	vs.Lock()
	defer vs.Unlock()
	if vs.down.IsZero() {
		return false
	}
	if time.Now().After(vs.down) {
		vs.down = time.Time{}
		v.start(vs)
		return false
	}
	if tc, ok := c.(linger); ok {
		tc.SetLinger(0)
	}
	return true
}

// viteServe runs the emulation in the parser sandbox, on the dev host as this session sees it.
func (s *Server) viteServe(a *Adversary, v *ViteSpec, req vite.Request) (vite.ShellResult, bool) {
	var res vite.ShellResult
	if s.Pool == nil {
		return res, true
	}
	h := s.hostView(a, v.Host)
	h.User, h.Cwd = v.User, v.Root
	if err := s.Pool.Call("vite", vite.ShellRequest{Host: h, Node: v.Node, PID: v.pid, Req: req}, &res); err != nil {
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "vite", "err": err.Error()})
		return res, true
	}
	return res, false
}

// viteResults keeps what the request's commands did, as an ssh command's are kept, and says how far it went.
func (s *Server) viteResults(a *Adversary, v *ViteSpec, res *vite.Response, out vite.ShellResult) string {
	s.T.Reveal(a, []byte(res.Body), []byte(res.Error)) // a payload's reply: process.env or a file it read
	class := res.Class
	if class == "" {
		class = "probe"
	}
	return s.shellResults(a, v.Host, out.Files, out.Outs, class)
}

// shellResults keeps what an engine's commands did on host (its files, databases, cloud and ssh
// writes), and says how far they went: class, or discover or lateral.
func (s *Server) shellResults(a *Adversary, host string, files map[string]shell.Change, outs []shell.Out, class string) string {
	s.ov(a).PutFiles(host, files)
	for _, o := range outs {
		for _, w := range o.PGWrites {
			if strings.EqualFold(w.Host, s.P.world.DB.Host) {
				r := s.pgRun(s.snapshot(a), w.SQL)
				s.applySQL(a, &r)
			}
		}
		s.cloudResults(a, o.Cloud, o.Azure)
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

// viteLog is the request's telemetry: what was asked, what the payload called, never file contents.
// A request no middleware answered (Vite's 404) adds its body (unmatched). tpl is its payload
// template (tplSignal), "" for none.
func (s *Server) viteLog(a *Adversary, ip, service string, r *vite.HTTPRequest, rep vite.Reply, trigger string, tech []string, out vite.ShellResult, tpl string) {
	ev := map[string]any{"adversary": a.ID, "ip": ip, "method": r.Method, "uri": truncate(r.Target, 4096), "trigger": trigger}
	if len(tech) > 0 {
		ev["attack"] = tech
	}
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
		if len(res.Allowed) > 0 {
			ev["allowed"] = res.Allowed
		}
		var calls []map[string]any
		for _, c := range res.Calls {
			calls = append(calls, map[string]any{"sink": c.Sink, "api": c.API, "arg": truncate(c.Arg, 1024), "exit": c.Exit})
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
		ev["uncovered"] = uncovered
	}
	if res := rep.Res; res != nil && res.Status == 404 && res.Site == "" && res.Class == "probe" {
		s.unmatchedRaw(a, service, r, ev)
	}
	s.Tel.Log("vite", ev)
}
