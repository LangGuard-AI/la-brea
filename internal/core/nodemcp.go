package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
	"labrea/internal/vite"
)

// The rules runner's MCP server, mcp.js in its world files: the official TypeScript SDK's
// Streamable HTTP transport on /mcp (and /mcp/ and /api/mcp) and its older HTTP+SSE pair on /sse
// and /messages, mounted in server.js as the SDK's examples mount them. Its tools wrap the app's
// routes (nodemcp_tools.go), so a tool call fires the trigger the route would. It never sends a
// request of its own: no sampling, elicitation or roots. Event streams are in nodemcp_sse.go.

// mcpVersions are the protocol versions initialize echoes; any other gets the first, the latest.
var mcpVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05", "2024-10-07"}

const (
	mcpServerInfo  = `{"name":"rules-runner","version":"1.1.0"}`
	mcpSessionsMax = 32 // an adversary's sessions (the process's transports); a new one ends the least used
	mcpBatchMax    = 32 // messages in one POST
	mcpToolsMax    = 4  // tool calls in one POST: mcp.js refuses a batch with more
	mcpReplyMax    = 2 << 20
)

// mcpSession is a transport the process holds: a Streamable HTTP session, or a legacy SSE one.
type mcpSession struct {
	id     string
	legacy bool
	used   time.Time
	stream *mcpStream // its open event stream, nil if none; fixed for a legacy one
}

// mcpFind is the adversary's session id of the kind asked, nil if none. A legacy session lives as
// long as its stream: the SDK's examples forget a transport when its response closes.
func (st *nodeState) mcpFind(id string, legacy bool) *mcpSession {
	st.Lock()
	defer st.Unlock()
	x := st.mcp[id]
	if x == nil || x.legacy != legacy {
		return nil
	}
	x.used = time.Now()
	return x
}

// mcpAdd keeps a new session, ending the least used ones past mcpSessionsMax.
func (st *nodeState) mcpAdd(x *mcpSession) {
	st.Lock()
	defer st.Unlock()
	if st.mcp == nil {
		st.mcp = map[string]*mcpSession{}
	}
	for len(st.mcp) >= mcpSessionsMax {
		var old *mcpSession
		for _, y := range st.mcp {
			if old == nil || y.used.Before(old.used) {
				old = y
			}
		}
		old.stream.end(false)
		delete(st.mcp, old.id)
	}
	x.used = time.Now()
	st.mcp[x.id] = x
}

// mcpClose forgets a session and ends its stream, as transport.close() does.
func (st *nodeState) mcpClose(x *mcpSession) {
	st.Lock()
	defer st.Unlock()
	if st.mcp[x.id] == x {
		delete(st.mcp, x.id)
	}
	x.stream.end(false)
}

// crashed marks the process dead until systemd restarts it: its connections, and the MCP server's
// streams and sessions with them, are gone. a is the root adversary.
func (n *NodeSpec) crashed(a *Adversary) {
	st := n.state(a)
	st.Lock()
	defer st.Unlock()
	st.down = time.Now().Add(time.Duration(n.Restart) * time.Second)
	for _, x := range st.mcp {
		x.stream.end(true)
	}
	st.mcp = nil
}

// mcpKind is the MCP transport a request is for: "http" (Streamable HTTP), "sse" (the legacy
// stream), "messages" (the legacy POST), or "" for the app's own routes. server.js matches the
// URL's path, so a query string does not matter here.
func mcpKind(r *vite.HTTPRequest) string {
	p, _, _ := strings.Cut(r.Target, "?")
	p, _, _ = strings.Cut(p, "#")
	switch {
	case (p == "/mcp" || p == "/mcp/" || p == "/api/mcp") && (r.Method == "POST" || r.Method == "GET" || r.Method == "DELETE"):
		return "http"
	case p == "/sse" && r.Method == "GET":
		return "sse"
	case p == "/messages" && r.Method == "POST":
		return "messages"
	}
	return ""
}

// mcpReq is one HTTP request to the MCP server.
type mcpReq struct {
	s    *Server
	c    net.Conn
	a    *Adversary // the root
	ip   string
	src  string // the key of the streams' per-source cap (mcpSource)
	m    *Module
	r    *vite.HTTPRequest
	keep bool
	body map[string]any // a POST's body fields (unmatched), for the event of a refused request
	// The request's events wait for its hold, then go out with the time it took (nodeHeld). The
	// cloud events of the tools it runs wait in cloud.
	pending []map[string]any
	held    bool
	delay   time.Duration
	cloud   *cloudSink
}

// co is where the cloud events of the tools the request runs go: they wait for its hold.
func (x *mcpReq) co() cloudOut { return cloudOut{x.cloud, nodeClient(x.r)} }

// mcpSource is the key of the streams' per-source cap for a client at ip: its address, an IPv6
// client's /64. Through a tunnel (from is "") ip is the world host the tunnel leaves from, which
// every adversary on that host shares, so the key is the adversary.
func mcpSource(ip, from string, a *Adversary) string {
	if from == "" {
		return "adversary:" + a.ID
	}
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Unmap().Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return ip
}

// mcpOut is what the messages of a request did: the highest stage they reached, the seconds their
// commands took, and whether the process died (crash) or the engine gave no answer (drop).
type mcpOut struct {
	trigger     string
	stage       int
	tech        []string
	sleep       float64
	crash, drop bool
}

func (o *mcpOut) add(p mcpOut) {
	o.stage, o.sleep = max(o.stage, p.stage), o.sleep+p.sleep
	o.crash, o.drop = o.crash || p.crash, o.drop || p.drop || p.crash
}

// mcpServe answers one request to the MCP server on c. false ends the connection: no keep-alive,
// a crash, a hold that gave up, or a stream that had it. src keys the streams' per-source cap.
// The network addresses in a POST's query and body become the adversary's IOCs, as an unmatched
// body's do, whatever the messages are; a refused POST logs its body.
func (s *Server) mcpServe(c net.Conn, br *bufio.Reader, a *Adversary, ip, src string, m *Module, r *vite.HTTPRequest, kind string) bool {
	a = s.T.Root(a)
	for _, h := range []string{"X-Api-Key", "Authorization"} { // a lure kit's key logs lure_used; the server never checks one
		if v, ok := r.Get(h); ok {
			s.T.CheckIssued(a, m.Match.Listener, lureAPIUser, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "Bearer ")))
		}
	}
	keep := r.Proto == "HTTP/1.1"
	if v, ok := r.Get("Connection"); ok && strings.EqualFold(strings.TrimSpace(v), "close") {
		keep = false
	}
	x := &mcpReq{s: s, c: c, a: a, ip: ip, src: src, m: m, r: r, keep: keep, cloud: &cloudSink{}}
	defer x.flush(true) // every path holds first; this keeps an event a path did not hold for
	if r.Method == "POST" {
		x.body = map[string]any{}
		s.unmatchedRaw(a, m.Match.Listener, r, x.body)
	}
	switch {
	case kind == "sse":
		return x.sse(br)
	case kind == "messages":
		return x.messages()
	case r.Method == "POST":
		return x.post()
	case r.Method == "GET":
		return x.get(br)
	}
	return x.delete()
}

// probe fires node.probe: what a request that runs nothing shows.
func (x *mcpReq) probe() int {
	stage, _ := x.s.trigger(x.a, x.m.plugin, "node.probe", x.m.Match.Listener)
	return stage
}

// log writes the request's MCP event f, after its hold. What the client sent stays in f's fields,
// cleaned and capped.
func (x *mcpReq) log(f map[string]any, trigger string, tech []string) {
	f["adversary"], f["ip"], f["http"], f["uri"], f["trigger"] = x.a.ID, x.ip, x.r.Method, clean(x.r.Target, 1024), trigger
	if len(tech) > 0 {
		f["attack"] = tech
	}
	cveField(f, x.s.cveShown(x.a, x.m, tech))
	x.pending = append(x.pending, f)
	if x.held {
		x.flush(true)
	}
}

// flush logs the events that waited for the hold, then the cloud events. ok false says it gave up:
// the connection closes with no answer.
func (x *mcpReq) flush(ok bool) {
	if !ok {
		x.replyAll("connection closed")
	}
	for _, f := range x.pending {
		x.s.Tel.Log("mcp", nodeHeld(f, x.r, x.delay, ok))
	}
	x.pending = nil
	x.cloud.flush()
}

// replyAll sets the reply of each event that waits for the hold.
func (x *mcpReq) replyAll(reply string) {
	for _, f := range x.pending {
		f[replyKey] = reply
	}
}

// hold waits the core's delay at stage plus the commands' seconds, size the bytes of the reply it
// holds; false if the session is over its budget. The events logged so far go out after it.
func (x *mcpReq) hold(stage int, work float64, size int) bool {
	t0 := time.Now()
	ok := x.s.hold(x.a, x.m.plugin.Delay, stage, shell.SleepHold(work), size)
	x.held, x.delay = true, time.Since(t0)
	x.cloud.hold(x.delay)
	x.flush(ok)
	return ok
}

// write sends head and the body's chunks, then the last chunk, and issues the secrets they show.
func (x *mcpReq) write(head []byte, chunks ...[]byte) bool {
	b := slices.Clone(head)
	for _, ch := range chunks {
		b = append(b, mcpChunk(ch)...)
	}
	err := writeWithin(x.c, append(b, "0\r\n\r\n"...))
	x.s.T.Reveal(x.a, chunks...)
	return err == nil && x.keep
}

// fail answers status with body, as res.writeHead(status); res.end(body) does, after the delay.
// A POST's event holds its body fields: no tool ran it.
func (x *mcpReq) fail(status int, body string, f map[string]any) bool {
	maps.Copy(f, x.body)
	f["status"], f[replyKey] = status, httpReply(status, nil, body, len(body))
	stage := x.probe()
	x.log(f, "node.probe", nil)
	return x.hold(stage, 0, len(body)) && x.write(mcpHead(status, nil, x.keep), []byte(body))
}

// mcpCapped is rep, or the error that stands in for it when it would take a POST's replies (size
// bytes so far) past mcpReplyMax.
// shortcut: the SDK sends a reply of any size; the cap keeps what one POST holds small.
func mcpCapped(m mcpMsg, rep []byte, size int) []byte {
	if rep == nil || size+len(rep) <= mcpReplyMax {
		return rep
	}
	return mcpFault(m["id"], &mcpError{-32603, "Internal error"})
}

// mcpHead is res.writeHead(status, hdr) after server.js's setHeader('Content-Type',
// 'application/json'): hdr's Content-Type takes the app's place, and a Connection header in hdr
// stands in for Node's own. Bodies go chunked, as nodeReply's.
func mcpHead(status int, hdr [][2]string, keep bool) []byte {
	ctype, own := "application/json", false
	for _, h := range hdr {
		if h[0] == "Content-Type" {
			ctype = h[1]
		}
	}
	var b strings.Builder
	b.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " " + http.StatusText(status) + "\r\nContent-Type: " + ctype + "\r\n")
	for _, h := range hdr {
		if h[0] != "Content-Type" {
			own = own || h[0] == "Connection"
			b.WriteString(h[0] + ": " + h[1] + "\r\n")
		}
	}
	b.WriteString("Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n")
	switch {
	case own:
	case keep:
		b.WriteString("Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n")
	default:
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	return []byte(b.String())
}

// mcpChunk is one res.write(b) in chunked framing; nothing for an empty b.
func mcpChunk(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append(append([]byte(strconv.FormatInt(int64(len(b)), 16)+"\r\n"), b...), "\r\n"...)
}

// mcpEvent is a message as the SDK's transports write it on a stream.
func mcpEvent(msg []byte) []byte {
	return append(append([]byte("event: message\ndata: "), msg...), "\n\n"...)
}

// jsJSON is v as JSON.stringify writes it: no HTML escapes.
func jsJSON(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
