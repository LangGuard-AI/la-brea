package core

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/nodeapi"
	"labrea/internal/shell"
	"labrea/internal/vite"
)

// NodeSpec is a node respond's API: a Node.js 26.15.0 JSON service (CVE-2026-143945) on its
// plug-in's host. The core speaks Node's HTTP; internal/nodeapi, in the parser sandbox, answers the
// app's run and validate routes.
type NodeSpec struct {
	Host string `yaml:"-"` // the service's host, one of the plug-in's hosts
	User string `yaml:"user"`
	Root string `yaml:"root"` // its working directory
	// Restart is how long the process stays down after it crashes: its systemd unit's RestartSec.
	Restart  int         `yaml:"restart"`
	Routes   []NodeRoute `yaml:"routes"`
	NotFound string      `yaml:"not_found"` // the app's 404 body

	states sync.Map // adversary root ID -> *nodeState
}

// NodeRoute is one of the app's routes, matched as server.js does: req.url exactly.
type NodeRoute struct {
	Method string `yaml:"method"` // "" for any
	Path   string `yaml:"path"`
	App    string `yaml:"app"`  // run or validate: the emulation answers
	Body   string `yaml:"body"` // otherwise the JSON written with 200
}

type nodeState struct {
	sync.Mutex
	down time.Time              // crashed: nothing listens until systemd starts it again
	mcp  map[string]*mcpSession // the MCP server's sessions by id (nodemcp.go)
	// the down window whose down event is logged
	downLogged time.Time
}

func (n *NodeSpec) prepare(p *Persona, pl *Plugin, sv *Service) error {
	n.Host = sv.Host
	h := p.world.Host(n.Host)
	if h == nil || !slices.ContainsFunc(pl.Hosts, func(x *shell.Host) bool { return x.Hostname == n.Host }) {
		return fmt.Errorf("node host %q is not one of the plug-in's hosts", n.Host)
	}
	if h.Account(n.User) == nil || !path.IsAbs(n.Root) || n.Restart <= 0 || n.NotFound == "" {
		return fmt.Errorf("node needs a user on %s, an absolute root, restart seconds and not_found", n.Host)
	}
	for _, r := range n.Routes {
		if !strings.HasPrefix(r.Path, "/") || (r.App == "") == (r.Body == "") || r.App != "" && r.App != "run" && r.App != "validate" {
			return fmt.Errorf("node route %q needs a path and either app (run or validate) or a body", r.Path)
		}
	}
	return nil
}

func (n *NodeSpec) state(a *Adversary) *nodeState {
	x, _ := n.states.LoadOrStore(a.ID, &nodeState{})
	return x.(*nodeState)
}

func (n *NodeSpec) route(r *vite.HTTPRequest) *NodeRoute {
	for i, rt := range n.Routes {
		if rt.Path == r.Target && (rt.Method == "" || rt.Method == r.Method) {
			return &n.Routes[i]
		}
	}
	return nil
}

// nodeConn serves one connection as Node's http server does: keep-alive (5 s), chunked replies,
// and no answer at all when the process dies. ip is where it came from; from is the client's
// address for the feed, "" through a tunnel.
func (s *Server) nodeConn(c net.Conn, a *Adversary, ip, from string, m *Module) {
	n := m.Respond.Node
	a = s.T.Root(a)
	st := n.state(a)
	// while the process is down: connection refused, as near as an accepted socket gets, a reset
	// held to the floor; the down event once a session and window
	isDown := func() bool {
		st.Lock()
		until := st.down
		down := !until.IsZero() && time.Now().Before(until)
		first := down && !st.downLogged.Equal(until)
		if first {
			st.downLogged = until
		}
		st.Unlock()
		if down {
			reset(c)
			if first {
				s.downLog(a, ip, m.Match.Listener, until)
			}
		}
		return down
	}
	if isDown() {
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
		if isDown() { // it crashed since this keep-alive connection opened: the kernel reset every socket
			return
		}
		c.SetReadDeadline(time.Time{})
		ua, _ := r.Get("User-Agent")
		s.T.See("ua", ua, m.Match.Listener, s.T.Root(a).ID, from, "", "")
		s.hdrSignal(a, ip, from, m.Match.Listener, viteHdr(r))
		if kind := mcpKind(r); kind != "" { // the MCP server mounted in server.js
			if !s.mcpServe(c, br, a, ip, mcpSource(ip, from, a), m, r, kind) {
				return
			}
			continue
		}
		res, ok := s.nodeRequest(a, ip, m, r)
		if !ok || res.Crash { // SIGSEGV: the kernel closes the socket, nothing written
			return
		}
		head := r.Method == "HEAD"
		if !head {
			s.T.Reveal(a, []byte(res.Body)) // a secret the reply shows is issued as it is read
		}
		keep := r.Proto == "HTTP/1.1"
		if v, ok := r.Get("Connection"); ok && strings.EqualFold(strings.TrimSpace(v), "close") {
			keep = false
		}
		if err := writeWithin(c, nodeReply(res.Status, res.Body, keep, head)); err != nil || !keep {
			return
		}
	}
}

// replyTimeout bounds one write of a reply: a client that stops reading gives its connection's
// slots back.
var replyTimeout = 30 * time.Second

// writeWithin writes b to c within replyTimeout, then clears the deadline for the next request.
func writeWithin(c net.Conn, b []byte) error {
	c.SetWriteDeadline(time.Now().Add(replyTimeout))
	_, err := c.Write(b)
	c.SetWriteDeadline(time.Time{})
	return err
}

// nodeRequest answers one request from ip, as the app would and after the core's delay. ok false
// means no answer: the engine failed or the hold gave up. A crash marks the service down.
func (s *Server) nodeRequest(a *Adversary, ip string, m *Module, r *vite.HTTPRequest) (nodeapi.Result, bool) {
	n := m.Respond.Node
	a = s.T.Root(a)
	if v, ok := r.Get("X-Api-Key"); ok { // a lure kit's key logs lure_used; the app never checks one
		s.T.CheckIssued(a, m.Match.Listener, lureAPIUser, strings.TrimSpace(v))
	}
	res := nodeapi.Result{Status: 404, Body: n.NotFound, Class: "probe"}
	rt := n.route(r)
	switch {
	case rt != nil && rt.App != "":
		var failed bool
		if res, failed = s.nodeServe(a, n, rt.App, r.Body); failed {
			return res, false
		}
	case rt != nil:
		res.Status, res.Body = 200, rt.Body
	}
	sink := &cloudSink{} // the cloud events wait for the hold, as an HTTP request's do
	trigger, stage, tech := s.nodeOutcome(a, m, res, nil, cloudOut{sink, nodeClient(r)})
	tpl := s.tplSignal(a, ip, r.Method, r.Target, r.Body, stage)
	t0 := time.Now()
	held := s.hold(a, m.plugin.Delay, stage, shell.SleepHold(res.Sleep), 0)
	d := time.Since(t0)
	ev := s.nodeLog(a, ip, m.Match.Listener, r, rt, res, trigger, tech, tpl)
	cveField(ev, s.cveShown(a, m, tech))
	body := res.Body
	if r.Method == "HEAD" {
		body = ""
	}
	ev[replyKey] = httpReply(res.Status, nil, body, len(body)) // the type sniffed: the app labels every reply JSON
	if res.Crash || !held {
		ev[replyKey] = "connection closed" // nothing is written
	}
	s.Tel.Log("node", nodeHeld(ev, r, d, held))
	sink.done(d)
	if !held {
		return res, false
	}
	if res.Crash {
		n.crashed(a)
	}
	return res, true
}

// nodeOutcome keeps what a run of the app did and fires its trigger: the path the HTTP routes and
// the MCP tools that wrap them share. Each command the script ran, and each of calls, goes through
// command intel (payloadIntel): its ATT&CK techniques and the network addresses written in it. The
// cloud events go through co.
func (s *Server) nodeOutcome(a *Adversary, m *Module, res nodeapi.Result, calls []vite.Call, co cloudOut) (string, int, []string) {
	trigger := "node." + s.shellResults(a, m.Respond.Node.Host, res.Files, res.Outs, res.Class, co)
	stage, tech := s.trigger(a, m.plugin, trigger, m.Match.Listener)
	for _, c := range res.Cmds {
		calls = append(calls, vite.Call{API: "child_process.execSync", Arg: c})
	}
	if len(calls) > 0 {
		tech = mergeIDs(tech, s.payloadIntel(a, m.plugin, trigger, m.Match.Listener, calls))
	}
	return trigger, stage, tech
}

// nodeAt is the node module a shell's curl on host from reaches at u (the service host's name or
// address, or localhost on that host, and one of its ports), nil if none.
func (s *Server) nodeAt(from string, u *url.URL) *Module {
	port, err := strconv.Atoi(u.Port())
	if err != nil || u.Scheme != "http" {
		return nil
	}
	t := strings.TrimSuffix(strings.ToLower(strings.Trim(u.Hostname(), "[]")), ".")
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			h := s.P.world.Host(sv.Host)
			if sv.Engine != "node" || h == nil || !slices.Contains(sv.Ports, port) {
				continue
			}
			name := strings.ToLower(sv.Host)
			local := strings.EqualFold(from, sv.Host) && (t == "localhost" || t == "127.0.0.1")
			if local || t == h.Addr || t == name || strings.HasPrefix(t, name+".") {
				return sv.module("node")
			}
		}
	}
	return nil
}

// nodeFetch answers a shell's curl to a node service. A crash or a service that is down stores no
// answer, so the shell's first reply stands: curl's "Empty reply from server".
// shortcut: while down, curl says Empty reply where Node's port refuses; the window is RestartSec.
func (s *Server) nodeFetch(a *Adversary, host, addr, unit string, m *Module, method, uri, body string) bool {
	st := m.Respond.Node.state(s.T.Root(a))
	st.Lock()
	down := !st.down.IsZero() && time.Now().Before(st.down)
	st.Unlock()
	if down {
		return false
	}
	res, ok := s.nodeRequest(a, addr, m, &vite.HTTPRequest{Method: method, Target: uri, Proto: "HTTP/1.1", Body: []byte(body)})
	if !ok || res.Crash {
		return false
	}
	a = s.T.Root(a)
	s.T.Reveal(a, []byte(res.Body))
	s.ov(a).PutAnswer(host, unit, shell.Answer{Stdout: "application/json\n" + res.Body, Exit: res.Status})
	return true
}

// nodeReply is what res.writeHead(status); res.end(body) writes, Content-Type set by the app; to
// a HEAD (head), the head alone.
// shortcut: HTTP/1.0 clients get the chunked HTTP/1.1 form; Node writes them a plain body.
func nodeReply(status int, body string, keep, head bool) []byte {
	conn := "Connection: close\r\n"
	if keep {
		conn = "Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
	}
	h := "HTTP/1.1 " + strconv.Itoa(status) + " " + http.StatusText(status) + "\r\nContent-Type: application/json\r\nDate: " +
		time.Now().UTC().Format(http.TimeFormat) + "\r\n" + conn
	if head { // no body, so no framing either
		return []byte(h + "\r\n")
	}
	return []byte(h + "Transfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(body)), 16) + "\r\n" + body + "\r\n0\r\n\r\n")
}

// nodeServe runs the app's route in the parser sandbox, on the host as this session sees it.
func (s *Server) nodeServe(a *Adversary, n *NodeSpec, route string, body []byte) (nodeapi.Result, bool) {
	var res nodeapi.Result
	if s.Pool == nil {
		return res, true
	}
	h := s.hostView(a, n.Host)
	h.User, h.Cwd = n.User, n.Root
	var seed [8]byte
	rand.Read(seed[:])
	req := nodeapi.Request{Host: h, Route: route, Body: body, Now: time.Now().UnixMilli(), Seed: binary.LittleEndian.Uint64(seed[:])}
	if err := s.Pool.Call("node", req, &res); err != nil {
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "node", "err": err.Error()})
		return res, true
	}
	return res, false
}

// nodeHeld adds to ev, a node or MCP request's event, what the web server's request event has: the
// client's User-Agent and fingerprint (fp, as handle writes it; no TLS here), its header order
// (hdr_fp, hdr_order, ua_mismatch) and the time the reply was held. dropped says the hold gave up
// and no reply went out. The event is logged after the hold.
func nodeHeld(ev map[string]any, r *vite.HTTPRequest, d time.Duration, held bool) map[string]any {
	maps.Copy(ev, nodeClient(r))
	viteHdr(r).fields(ev)
	ev["delay_ms"] = d.Milliseconds()
	if !held {
		ev["dropped"] = true
	}
	return ev
}

// nodeClient is a node or MCP request's ua (cut at 512 bytes) and fp, as handle writes them.
func nodeClient(r *vite.HTTPRequest) map[string]any {
	ua, _ := r.Get("User-Agent")
	ua = truncate(ua, 512)
	return map[string]any{"ua": ua, "fp": "ua:" + ua}
}

// nodeLog is the request's telemetry: the route, what the script was and ran, never file contents.
// A request no route matched (the app's 404) adds its body (unmatched). tpl is its payload template
// (tplSignal), "" for none. The caller logs it after the hold (nodeHeld).
func (s *Server) nodeLog(a *Adversary, ip, service string, r *vite.HTTPRequest, rt *NodeRoute, res nodeapi.Result, trigger string, tech []string, tpl string) map[string]any {
	ev := map[string]any{"adversary": a.ID, "ip": ip, "method": r.Method, "uri": truncate(r.Target, 4096), "trigger": trigger, "status": res.Status, "bytes": len(r.Body)}
	if len(tech) > 0 {
		ev["attack"] = tech
	}
	if tpl != "" {
		ev["tpl"] = tpl
	}
	if rt != nil && rt.App != "" {
		ev["app"] = rt.App
	}
	if res.Crash {
		ev["crash"], ev["status"] = true, 0
	}
	if res.Script != "" {
		ev["script"] = res.Script
	}
	var cmds, targets []string
	for _, c := range res.Cmds {
		cmds = append(cmds, truncate(c, 1024))
	}
	for _, o := range res.Outs {
		targets = append(targets, o.Targets...)
	}
	if cmds != nil {
		ev["cmds"] = cmds
	}
	if targets != nil {
		ev["targets"] = targets
	}
	if rt == nil {
		s.unmatchedRaw(a, service, r, ev)
	}
	return ev
}
