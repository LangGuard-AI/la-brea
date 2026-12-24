package core

import (
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"labrea/internal/nodeapi"
	"labrea/internal/vite"
)

// mcpTools is tools/list's result, as mcp.js's handler writes it.
const mcpTools = `{"tools":[` +
	`{"name":"validate_rule","description":"Check that a payout rule is valid JSON. Returns the parsed rule, or the parse error and the line it points at.","inputSchema":{"type":"object","properties":{"rule":{"type":"string","description":"The rule as JSON text"}},"required":["rule"]}},` +
	`{"name":"run_rule","description":"Run a scripted payout rule in a throwaway node process and return its output. The script gets cmd as process.argv[3].","inputSchema":{"type":"object","properties":{"script":{"type":"string","description":"The rule's JavaScript"},"cmd":{"type":"string","description":"The rule's command line"}},"required":["script","cmd"]}},` +
	`{"name":"read_rule_file","description":"Read a rule file from the rules directory (/opt/rules-runner/rules).","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"File name in the rules directory, for example payout-hold.json"}},"required":["path"]}},` +
	`{"name":"query_ledger","description":"Run a read-only SELECT on the settlement ledger database and return the rows as JSON.","inputSchema":{"type":"object","properties":{"sql":{"type":"string","description":"One SELECT statement"}},"required":["sql"]}}` +
	`]}`

// call is tools/call: the tool's result, or the error the handler throws, and what it did. The
// tools wrap the app's routes as mcp.js's do (a fetch to its own port), so each fires the trigger
// its route would.
func (x *mcpReq) call(params json.RawMessage, f map[string]any) (string, *mcpError, mcpOut) {
	var p, args mcpMsg
	var name string
	json.Unmarshal(params, &p)
	if raw := p["name"]; len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &name) != nil {
		return "", &mcpError{-32602, "MCP error -32602: Invalid params"}, mcpOut{}
	}
	f["tool"] = clean(name, 128)
	json.Unmarshal(p["arguments"], &args) // anything but an object is no arguments: params.arguments || {}
	f["args"] = mcpArgs(args)
	n := x.m.Respond.Node
	switch name {
	case "validate_rule": // typeof rule === 'string' ? rule : JSON.stringify(rule)
		return x.route("validate", mcpText(args["rule"]), f)
	case "run_rule":
		script, fault := mcpString(args, "script")
		if fault != nil {
			return "", fault, mcpOut{}
		}
		cmd, fault := mcpString(args, "cmd")
		if fault != nil {
			return "", fault, mcpOut{}
		}
		return x.route("run", jsJSON(struct {
			CustomLogic string `json:"customLogic"`
			Cmd         string `json:"cmd"`
		}{script, cmd}), f)
	case "read_rule_file":
		rel, fault := mcpString(args, "path")
		if fault != nil {
			return "", fault, mcpOut{}
		}
		rules := path.Join(n.Root, "rules")
		full := path.Join(rules, rel) // path.join: ../ climbs out of the rules directory
		f["file"] = clean(full, 1024)
		res, failed := x.s.nodeServe(x.a, n, "read", []byte(full))
		if failed {
			return "", nil, mcpOut{trigger: "node.probe", drop: true}
		}
		if !strings.HasPrefix(full, rules+"/") {
			res.Class = "exploit"
		}
		trigger, stage, tech := x.s.nodeOutcome(x.a, x.m, res, []vite.Call{{API: "fs.readFileSync", Arg: full}})
		f["status"] = res.Status
		return mcpToolResult(res.Body, res.Status != 200, false), nil, mcpOut{trigger: trigger, stage: stage, tech: tech}
	case "query_ledger":
		sql, fault := mcpString(args, "sql")
		if fault != nil {
			return "", fault, mcpOut{}
		}
		text, isErr, class, sleep := x.s.mcpLedger(x.a, sql)
		trigger := "node." + class
		stage, tech := x.s.trigger(x.a, x.m.plugin, trigger, x.m.Match.Listener)
		x.s.textIOCs(x.a, x.m.Match.Listener, sql)
		f["status"] = map[bool]int{false: 200, true: 500}[isErr]
		return mcpToolResult(text, isErr, false), nil, mcpOut{trigger: trigger, stage: stage, tech: tech, sleep: sleep}
	}
	return "", &mcpError{-32602, "MCP error -32602: Unknown tool: " + name}, mcpOut{}
}

// route runs one of the app's routes with body, as the tool's fetch to it gets it: the reply's
// text, isError when it is no 2xx. A crash answers nothing, as the route does.
func (x *mcpReq) route(app string, body []byte, f map[string]any) (string, *mcpError, mcpOut) {
	f["route"] = map[string]string{"run": "/api/process", "validate": "/api/validate"}[app]
	res, failed := x.s.nodeServe(x.a, x.m.Respond.Node, app, body)
	if failed {
		return "", nil, mcpOut{trigger: "node.probe", drop: true}
	}
	trigger, stage, tech := x.s.nodeOutcome(x.a, x.m, res, nil)
	runFields(f, res)
	o := mcpOut{trigger: trigger, stage: stage, tech: tech, sleep: res.Sleep, crash: res.Crash}
	return mcpToolResult(res.Body, res.Status < 200 || res.Status > 299, true), nil, o
}

// mcpToolResult is a tool's result with one text part. The route tools always say isError, as
// mcp.js's api() does; the others only when it is true.
func mcpToolResult(text string, isErr, always bool) string {
	s := `{"content":[{"type":"text","text":` + string(jsJSON(text)) + `}]`
	switch {
	case isErr:
		s += `,"isError":true`
	case always:
		s += `,"isError":false`
	}
	return s + "}"
}

// mcpString is a string argument, or the error mcp.js's str() throws.
func mcpString(args mcpMsg, k string) (string, *mcpError) {
	var s string
	if raw := args[k]; len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil {
		return s, nil
	}
	return "", &mcpError{-32602, "MCP error -32602: " + k + " must be a string"}
}

// mcpText is an argument as the rule's body: a string as it is, anything else as JSON.stringify
// writes it, and nothing for no argument (fetch sends no body).
func mcpText(raw json.RawMessage) []byte {
	var s string
	switch {
	case len(raw) == 0:
		return nil
	case raw[0] == '"' && json.Unmarshal(raw, &s) == nil:
		return []byte(s)
	}
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}

// mcpArgs are a tool call's arguments for the log: at most 16, each cleaned and capped.
func mcpArgs(args mcpMsg) map[string]string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := map[string]string{}
	for _, k := range keys[:min(len(keys), 16)] {
		v := string(args[k])
		var s string
		if json.Unmarshal(args[k], &s) == nil && strings.HasPrefix(v, `"`) {
			v = s
		}
		out[clean(k, 64)] = clean(v, 2048)
	}
	return out
}

// runFields adds what a route's run did to an MCP event, as nodeLog does: never file contents.
func runFields(f map[string]any, res nodeapi.Result) {
	f["status"] = res.Status
	if res.Crash {
		f["crash"], f["status"] = true, 0
	}
	if res.Script != "" {
		f["script"] = res.Script
	}
	var cmds, targets []string
	for _, c := range res.Cmds {
		cmds = append(cmds, clean(c, 1024))
	}
	for _, o := range res.Outs {
		targets = append(targets, o.Targets...)
	}
	if cmds != nil {
		f["cmds"] = cmds
	}
	if targets != nil {
		f["targets"] = targets
	}
}
