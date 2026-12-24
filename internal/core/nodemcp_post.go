package core

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
)

// post is a POST to the Streamable HTTP endpoint as mcp.js hands it to the SDK: JSON.parse, the
// session (a new one for an initialize without one), mcp.js's cap on tool calls, then the
// transport's own checks. The reply is JSON, or an event stream when the client's Accept names one.
// shortcut: the SDK answers 406 to an Accept without both types and always streams; the spec here
// wants JSON for a client that does not ask for a stream.
func (x *mcpReq) post() bool {
	f := map[string]any{"transport": "streamable"}
	msgs, batch, ok := mcpParse(x.r.Body)
	if !ok {
		f["error"], f["bytes"], f["body"] = "parse", len(x.r.Body), clean(string(x.r.Body), 1024)
		return x.fail(400, `{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}`, f)
	}
	st := x.m.Respond.Node.state(x.a)
	sid, hasSID := x.r.Get("Mcp-Session-Id")
	var sess *mcpSession
	if hasSID {
		f["session"] = clean(sid, 64)
		sess = st.mcpFind(sid, false)
	}
	isInit := func(m mcpMsg) bool { return mcpMethod(m) == "initialize" && m["id"] != nil }
	fresh := sess == nil && !hasSID && !batch && isInit(msgs[0])
	if sess == nil && !fresh {
		f["error"] = "session"
		return x.fail(400, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid session ID provided"},"id":null}`, f)
	}
	tools := 0
	for _, m := range msgs {
		if mcpMethod(m) == "tools/call" {
			tools++
		}
	}
	if tools > mcpToolsMax { // mcp.js, before the transport
		f["error"], f["tools"] = "batch", tools
		return x.fail(400, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid Request: at most `+strconv.Itoa(mcpToolsMax)+` tool calls in one batch"},"id":null}`, f)
	}
	if ct, _ := x.r.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		f["error"] = "content-type"
		return x.fail(415, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Unsupported Media Type: Content-Type must be application/json"},"id":null}`, f)
	}
	for _, m := range msgs {
		if mcpCheck(m) == "" {
			f["error"], f["body"] = "invalid", clean(string(x.r.Body), 1024)
			return x.fail(400, `{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error","data":"Invalid JSON-RPC message"},"id":null}`, f)
		}
	}
	switch {
	case sess != nil && slices.ContainsFunc(msgs, isInit):
		return x.fail(400, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid Request: Server already initialized"},"id":null}`, f)
	case fresh:
		sess = &mcpSession{id: randUUID()}
		st.mcpAdd(sess)
	case !x.version():
		return x.fail(400, mcpBadVersion, f)
	}
	st.Lock()
	if sess.stream != nil { // a message is the session's activity: its open stream stays
		sess.stream.touch()
	}
	st.Unlock()
	var replies [][]byte
	var out mcpOut
	size := 0
	for _, m := range msgs {
		rep, o := x.handle(sess, m, "streamable")
		if rep = mcpCapped(m, rep, size); rep != nil {
			replies = append(replies, rep)
			size += len(rep)
		}
		if out.add(o); out.drop {
			break
		}
	}
	if !x.hold(out.stage, out.sleep, size) {
		return false
	}
	if out.crash {
		x.m.Respond.Node.crashed(x.a)
	}
	switch {
	case out.drop:
		return false
	case len(replies) == 0: // notifications and responses only: res.writeHead(202).end()
		return x.write(mcpHead(202, nil, x.keep))
	}
	if accept, _ := x.r.Get("Accept"); strings.Contains(accept, "text/event-stream") {
		events := make([][]byte, len(replies))
		for i, r := range replies {
			events[i] = mcpEvent(r)
		}
		return x.write(mcpHead(200, [][2]string{{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache"}, {"Connection", "keep-alive"}, {"mcp-session-id", sess.id}}, x.keep), events...)
	}
	body := replies[0]
	if len(replies) > 1 {
		body = append(append([]byte("["), bytes.Join(replies, []byte(","))...), ']')
	}
	return x.write(mcpHead(200, [][2]string{{"Content-Type", "application/json"}, {"mcp-session-id", sess.id}}, x.keep), body)
}
