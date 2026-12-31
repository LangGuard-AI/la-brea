package core

import (
	"bufio"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// mediaType is the type and subtype the content-type package takes.
var mediaType = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9a-z-]+/[!#$%&'*+.^_`|~0-9a-z-]+$")

// sse is the legacy transport's GET /sse: an event stream whose first event names where the
// session's messages go. Past the streams' caps the stream ends after that event.
func (x *mcpReq) sse(br *bufio.Reader) bool {
	id := randUUID()
	f := map[string]any{"transport": "sse", "session": id, "sse": "open", "status": 200}
	if !x.hold(x.probe(), 0, 0) {
		return false
	}
	head := mcpHead(200, [][2]string{{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache"}, {"Connection", "keep-alive"}}, true)
	ev := "event: endpoint\ndata: /messages?sessionId=" + id + "\n\n"
	f[replyKey] = httpReply(200, http.Header{"Content-Type": {"text/event-stream"}}, ev, len(ev))
	first := mcpChunk([]byte(ev))
	if !mcpTake(x.src) {
		f["sse"] = "capped"
		x.log(f, "node.probe", nil)
		writeWithin(x.c, append(append(head, first...), "0\r\n\r\n"...))
		return false
	}
	defer mcpGive(x.src)
	x.log(f, "node.probe", nil)
	st := x.m.Respond.Node.state(x.a)
	sess := &mcpSession{id: id, legacy: true, stream: newMCPStream()}
	st.mcpAdd(sess)
	defer st.mcpClose(sess)
	if writeWithin(x.c, append(head, first...)) != nil {
		return false
	}
	x.stream(br, sess.stream, id)
	return false
}

// messages is the legacy transport's POST /messages: the message goes to the session the query's
// sessionId names, as handlePostMessage takes it. The reply is 202 Accepted; the response goes
// out on the session's stream.
func (x *mcpReq) messages() bool {
	f := map[string]any{"transport": "sse"}
	_, q, _ := strings.Cut(x.r.Target, "?")
	q, _, _ = strings.Cut(q, "#")
	vals, _ := url.ParseQuery(q)
	sid := vals.Get("sessionId")
	f["session"] = clean(sid, 64)
	sess := x.m.Respond.Node.state(x.a).mcpFind(sid, true)
	if sess == nil { // mcp.js, before the transport
		return x.fail(400, "No transport found for sessionId", f)
	}
	ctype, _ := x.r.Get("Content-Type")
	mt, _, _ := strings.Cut(ctype, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch { // the content-type package's parse, then the transport's own check
	case ctype == "":
		return x.fail(400, "TypeError: argument string is required", f)
	case !mediaType.MatchString(mt):
		return x.fail(400, "TypeError: invalid media type", f)
	case mt != "application/json":
		return x.fail(400, "Error: Unsupported content-type: "+mt, f)
	}
	msgs, batch, ok := mcpParse(x.r.Body)
	if !ok || batch || mcpCheck(msgs[0]) == "" {
		f["error"] = "invalid" // fail adds the body
		return x.fail(400, "Invalid message: "+strings.ToValidUTF8(string(x.r.Body), "\uFFFD"), f)
	}
	sess.stream.touch()
	rep, o := x.handle(sess, msgs[0], "sse", 0)
	switch {
	case o.drop && !o.crash:
		x.replyAll("connection closed")
	case o.crash || rep == nil: // a crash: the 202 goes, the response never does
		x.replyAll("202 · Accepted")
	default:
		x.replyAll(replyText("202 · Accepted; on the stream: "+string(rep[:min(len(rep), replyRead)]), replyMax))
	}
	if !x.hold(o.stage, o.sleep, len(rep)) || o.drop && !o.crash {
		return false
	}
	keep := x.write(mcpHead(202, nil, x.keep), []byte("Accepted"))
	switch {
	case o.crash: // the tool's fetch was still out when the 202 went
		x.m.Respond.Node.crashed(x.a)
		return false
	case rep != nil: // its secrets are issued as the stream writes it (loop): a dropped reply shows none
		sess.stream.send(mcpEvent(rep))
	}
	return keep
}

// get is a GET on the Streamable HTTP endpoint: the session's own stream, for messages the server
// starts. It starts none, so only keep-alive comments go out on it.
func (x *mcpReq) get(br *bufio.Reader) bool {
	f := map[string]any{"transport": "streamable"}
	sess := x.session(f)
	accept, _ := x.r.Get("Accept")
	switch {
	case sess == nil: // mcp.js, before the transport
		return x.fail(400, "Invalid or missing session ID", f)
	case !strings.Contains(accept, "text/event-stream"):
		return x.fail(406, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Not Acceptable: Client must accept text/event-stream"},"id":null}`, f)
	case !x.version():
		return x.fail(400, mcpBadVersion, f)
	}
	if !x.hold(x.probe(), 0, 0) {
		return false
	}
	st := x.m.Respond.Node.state(x.a)
	stream := newMCPStream()
	st.Lock()
	busy := sess.stream != nil
	if !busy {
		sess.stream = stream
	}
	st.Unlock()
	if busy {
		body := `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Conflict: Only one SSE stream is allowed per session"},"id":null}`
		f["status"], f[replyKey] = 409, httpReply(409, nil, body, len(body))
		x.log(f, "node.probe", nil)
		return x.write(mcpHead(409, nil, x.keep), []byte(body))
	}
	defer func() {
		st.Lock()
		if sess.stream == stream {
			sess.stream = nil
		}
		st.Unlock()
	}()
	head := mcpHead(200, [][2]string{{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache, no-transform"}, {"Connection", "keep-alive"}, {"mcp-session-id", sess.id}}, true)
	f["status"], f["sse"], f[replyKey] = 200, "open", "200 · event stream, open"
	if !mcpTake(x.src) {
		f["sse"], f[replyKey] = "capped", "200 · empty"
		x.log(f, "node.probe", nil)
		writeWithin(x.c, append(head, "0\r\n\r\n"...))
		return false
	}
	defer mcpGive(x.src)
	x.log(f, "node.probe", nil)
	if writeWithin(x.c, head) != nil { // flushHeaders: the head alone
		return false
	}
	x.stream(br, stream, sess.id)
	return false
}

// delete is a DELETE on the Streamable HTTP endpoint: the session ends, and its stream with it.
func (x *mcpReq) delete() bool {
	f := map[string]any{"transport": "streamable"}
	sess := x.session(f)
	switch {
	case sess == nil:
		return x.fail(400, "Invalid or missing session ID", f)
	case !x.version():
		return x.fail(400, mcpBadVersion, f)
	}
	f["status"], f["closed"], f[replyKey] = 200, true, "200 · empty"
	stage := x.probe()
	x.log(f, "node.probe", nil)
	if !x.hold(stage, 0, 0) {
		return false
	}
	x.m.Respond.Node.state(x.a).mcpClose(sess)
	return x.write(mcpHead(200, nil, x.keep))
}

// session is the Streamable HTTP session the request's Mcp-Session-Id names, nil if none.
func (x *mcpReq) session(f map[string]any) *mcpSession {
	sid, ok := x.r.Get("Mcp-Session-Id")
	if !ok {
		return nil
	}
	f["session"] = clean(sid, 64)
	return x.m.Respond.Node.state(x.a).mcpFind(sid, false)
}

// stream serves an open stream until its session ends, the client leaves, or the session has had
// no message for mcpIdle; a comment goes out every 15 to 30 seconds meanwhile. The end is logged.
func (x *mcpReq) stream(br *bufio.Reader, st *mcpStream, id string) {
	t0 := time.Now()
	why := x.loop(br, st)
	x.s.Tel.Log("mcp", map[string]any{"adversary": x.a.ID, "ip": x.ip, "session": id, "sse": "close", "why": why, "secs": time.Since(t0).Seconds()})
}

func (x *mcpReq) loop(br *bufio.Reader, st *mcpStream) string {
	gone := make(chan struct{})
	go func() { // the client sends nothing more on a stream: EOF is it leaving
		io.Copy(io.Discard, br)
		close(gone)
	}()
	x.c.SetReadDeadline(time.Time{})
	write := func(b []byte) bool { return writeWithin(x.c, b) == nil }
	for {
		idle := time.Until(time.Unix(0, st.last.Load()).Add(mcpIdle))
		if idle <= 0 {
			write([]byte("0\r\n\r\n"))
			return "idle"
		}
		wait := mcpKeepAlive[0] + mrand.N(mcpKeepAlive[1]-mcpKeepAlive[0]+1)
		t := time.NewTimer(min(wait, idle))
		select {
		case b := <-st.events:
			t.Stop()
			st.queued.Add(-int64(len(b)))
			x.s.T.Reveal(x.a, b) // the secrets a reply shows are issued as it goes out, never when the queue dropped it
			if !write(mcpChunk(b)) {
				return "gone"
			}
		case <-t.C:
			if wait <= idle && !write(mcpChunk([]byte(": keep-alive\n\n"))) {
				return "gone"
			}
		case <-st.kill:
			t.Stop()
			if !st.crash.Load() {
				write([]byte("0\r\n\r\n"))
			}
			return "closed"
		case <-gone:
			t.Stop()
			return "gone"
		}
	}
}
