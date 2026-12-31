package core

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"

	"labrea/internal/nodeapi"
)

// mcpMsg is one JSON-RPC message, by key as JSON.parse reads it (exact, case kept).
type mcpMsg = map[string]json.RawMessage

// mcpError is a JSON-RPC error a request is answered with.
type mcpError struct {
	code int
	msg  string
}

var mcpBadVersion = `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: Unsupported protocol version (supported versions: ` +
	strings.Join(mcpVersions, ", ") + `)"},"id":null}`

// mcpParse reads a POST body as mcp.js's JSON.parse does: its messages, whether it was a batch,
// and false when it is not JSON (or a batch past mcpBatchMax). A message that is no object is nil.
func mcpParse(body []byte) ([]mcpMsg, bool, bool) {
	if !json.Valid(body) {
		return nil, false, false
	}
	raws := []json.RawMessage{body}
	batch := bytes.HasPrefix(bytes.TrimLeft(body, " \t\r\n"), []byte("["))
	if batch {
		raws = nil
		if json.Unmarshal(body, &raws) != nil || len(raws) > mcpBatchMax {
			return nil, true, false
		}
	}
	msgs := make([]mcpMsg, len(raws))
	for i, r := range raws {
		json.Unmarshal(r, &msgs[i]) // anything but an object leaves it nil
	}
	return msgs, batch, true
}

// mcpCheck is what the SDK's JSONRPCMessageSchema makes of m: "request", "notification",
// "response", or "" for none of them. Its schemas are strict: no other keys.
func mcpCheck(m mcpMsg) string {
	if m == nil || string(m["jsonrpc"]) != `"2.0"` {
		return ""
	}
	only := func(keys ...string) bool {
		for k := range m {
			if !slices.Contains(keys, k) {
				return false
			}
		}
		return true
	}
	id, hasID := m["id"]
	if raw, ok := m["method"]; ok {
		if len(raw) == 0 || raw[0] != '"' {
			return ""
		}
		if p, ok := m["params"]; ok && !bytes.HasPrefix(p, []byte("{")) {
			return ""
		}
		switch {
		case hasID && mcpID(id) && only("jsonrpc", "id", "method", "params"):
			return "request"
		case !hasID && only("jsonrpc", "method", "params"):
			return "notification"
		}
		return ""
	}
	_, res := m["result"]
	_, fault := m["error"]
	if hasID && mcpID(id) && (res && only("jsonrpc", "id", "result") || fault && only("jsonrpc", "id", "error")) {
		return "response"
	}
	return ""
}

// mcpID reports whether raw is a request id the SDK takes: a string, or an integer.
func mcpID(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	if raw[0] == '"' {
		return true
	}
	var f float64
	return (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9') && json.Unmarshal(raw, &f) == nil && f == math.Trunc(f)
}

// mcpIDText is a request id as JSON.stringify writes it back.
func mcpIDText(raw json.RawMessage) string {
	if raw[0] == '"' {
		var s string
		json.Unmarshal(raw, &s)
		return string(jsJSON(s))
	}
	var f float64
	json.Unmarshal(raw, &f)
	return nodeapi.NumberString(f)
}

// mcpIsInit reports whether m is an initialize request as mcp.js's isInitializeRequest takes it
// (the SDK's InitializeRequestSchema): params with a string protocolVersion, a capabilities object,
// and a clientInfo object with a string name and version.
func mcpIsInit(m mcpMsg) bool {
	if mcpMethod(m) != "initialize" || m["id"] == nil {
		return false
	}
	var p, ci mcpMsg
	if json.Unmarshal(m["params"], &p) != nil || p == nil || json.Unmarshal(p["clientInfo"], &ci) != nil || ci == nil {
		return false
	}
	str := func(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '"' }
	return str(p["protocolVersion"]) && bytes.HasPrefix(p["capabilities"], []byte("{")) && str(ci["name"]) && str(ci["version"])
}

// mcpMethod is m's method, "" if it has none.
func mcpMethod(m mcpMsg) string {
	var s string
	if raw := m["method"]; len(raw) > 0 && raw[0] == '"' {
		json.Unmarshal(raw, &s)
	}
	return s
}

// mcpResult and mcpFault are the Protocol's replies, keys in its order.
func mcpResult(id json.RawMessage, result string) []byte {
	return []byte(`{"result":` + result + `,"jsonrpc":"2.0","id":` + mcpIDText(id) + `}`)
}

func mcpFault(id json.RawMessage, e *mcpError) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + mcpIDText(id) + `,"error":{"code":` + strconv.Itoa(e.code) + `,"message":` + string(jsJSON(e.msg)) + `}}`)
}

// version reports whether the request's MCP-Protocol-Version header, if any, is one the SDK knows.
func (x *mcpReq) version() bool {
	v, ok := x.r.Get("Mcp-Protocol-Version")
	return !ok || slices.Contains(mcpVersions, v)
}

// handle answers one JSON-RPC message as the SDK's Server does, and logs it: the response (nil
// for a notification, a client's response, or a run that gave no answer; capped by mcpCapped, size
// the bytes of the replies before it) and what it did. A Streamable HTTP response is the event's
// reply; the caller gives the others theirs (replyAll).
func (x *mcpReq) handle(sess *mcpSession, m mcpMsg, transport string, size int) ([]byte, mcpOut) {
	method := mcpMethod(m)
	id := m["id"]
	request := method != "" && id != nil
	f := map[string]any{"transport": transport, "session": sess.id}
	if method != "" {
		f["method"] = clean(method, 128)
	}
	if request {
		f["id"] = clean(string(id), 64)
	}
	var o mcpOut
	var result string
	var fault *mcpError
	switch {
	case !request:
	case method == "initialize":
		result = x.initialize(m["params"], f)
	case method == "ping":
		result = "{}"
	case method == "tools/list":
		result = mcpTools
	case method == "tools/call":
		result, fault, o = x.call(m["params"], f)
	default:
		fault = &mcpError{-32601, "Method not found"}
	}
	if o.trigger == "" {
		o.trigger, o.stage = "node.probe", x.probe()
	}
	if fault != nil {
		f["error"] = fault.code
	}
	var rep []byte
	switch {
	case !request || o.drop:
	case fault != nil:
		rep = mcpFault(id, fault)
	default:
		rep = mcpResult(id, result)
	}
	rep = mcpCapped(m, rep, size)
	if rep != nil && transport == "streamable" {
		f[replyKey] = httpReply(200, nil, replyHead(rep), len(rep))
	}
	x.log(f, o.trigger, o.tech)
	return rep, o
}

// initialize is the Server's answer to initialize: the client's version if it is one it knows,
// else the latest. The client's name and version, and the version it asked for, are logged.
func (x *mcpReq) initialize(params json.RawMessage, f map[string]any) string {
	var p, ci mcpMsg
	var ver, name, version string
	json.Unmarshal(params, &p)
	json.Unmarshal(p["protocolVersion"], &ver)
	json.Unmarshal(p["clientInfo"], &ci)
	json.Unmarshal(ci["name"], &name)
	json.Unmarshal(ci["version"], &version)
	f["protocol"] = clean(ver, 64)
	f["client"] = map[string]string{"name": clean(name, 128), "version": clean(version, 128)}
	v := mcpVersions[0]
	if slices.Contains(mcpVersions, ver) {
		v = ver
	}
	return `{"protocolVersion":"` + v + `","capabilities":{"tools":{"listChanged":false}},"serverInfo":` + mcpServerInfo + `}`
}
