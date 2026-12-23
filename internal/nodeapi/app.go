package nodeapi

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"

	"labrea/internal/shell"
)

// The app is a scripted-rules API as the public CVE-2026-143945 PoC's target server is written
// (olise-j/CVE-2026-143945-poc, server.js), recorded in the lab on node 26.15.0:
//
//	POST run:      p = JSON.parse(body); 400 unless p.customLogic and p.cmd; writes
//	               "process.argv = ['node', 'poc.js', '--cmd', JSON(cmd)];\n" + customLogic to
//	               /tmp/poc_<Date.now()>.js and answers execSync('node FILE') (15 s timeout) as
//	               {"status":"success","output":stdout}, any throw as 500 {"error":"Child
//	               process failed","details":e.message}.
//	POST validate: echoes the parsed JSON ({"valid":true,"rule":...}); on a SyntaxError reports
//	               the line it names from body.split('\n'), which is what touches the string the
//	               bug freed: the process dies (SIGSEGV) without answering.
//
// Scripts are not run. The PoC's probes are recognised by their markers and answered as the lab
// recorded them; its exploit chain prints its stages with addresses as a real run's vary and then
// runs CMD in the shell emulator as the service user. Other scripts' console.log and execSync
// calls with literal arguments are emulated; anything else prints nothing.

// Node is the build this package emulates.
const (
	NodeVersion = "v26.15.0"
	V8Version   = "14.6.202.34-node.58"
	execTimeout = 15.0 // execSync's timeout, seconds
)

// Request is one POST to the run or validate route, for the parser sandbox.
type Request struct {
	Host  *shell.Host `json:"host"`  // User and Cwd set: the service's user and working directory
	Route string      `json:"route"` // run | validate | read (the MCP server's file read: Body is the path)
	Body  []byte      `json:"body"`
	Now   int64       `json:"now"`  // Date.now() when it arrived: the script file's name
	Seed  uint64      `json:"seed"` // what differs between real runs (addresses, pids)
}

// Result is the answer.
type Result struct {
	Crash  bool                    `json:"crash,omitempty"` // the process died (SIGSEGV) and wrote nothing
	Status int                     `json:"status"`
	Body   string                  `json:"body,omitempty"`
	Class  string                  `json:"class"`            // probe, exploit, command
	Script string                  `json:"script,omitempty"` // probe, sandbox, l1, chain, js: what ran
	Sleep  float64                 `json:"sleep,omitempty"`  // seconds the commands (or the timeout) took
	Cmds   []string                `json:"cmds,omitempty"`   // what the script ran, in order
	Outs   []shell.Out             `json:"outs,omitempty"`
	Files  map[string]shell.Change `json:"files,omitempty"`
}

// Serve answers r.
func Serve(r Request) Result {
	if r.Route == "read" {
		return readFile(r)
	}
	src := jsStr(string(r.Body))
	v, perr := Parse(src)
	if r.Route == "validate" {
		if perr != nil {
			if Triggers(src) {
				return Result{Crash: true, Class: "exploit"}
			}
			b := jsStr(`{"valid":false,"error":`)
			quote(&b, perr.Message)
			if m := lineRE.FindStringSubmatch(perr.Message.String()); m != nil {
				n, _ := strconv.Atoi(m[1])
				lines := strings.Split(src.String(), "\n")
				if n-1 < len(lines) { // a \r ends a line for V8 but not for split: undefined, left out
					b = append(b, jsStr(`,"line":`)...)
					quote(&b, jsStr(lines[n-1]))
				}
			}
			return Result{Status: 400, Body: string16(append(b, '}')), Class: "probe"}
		}
		return Result{Status: 200, Body: string16(append(append(jsStr(`{"valid":true,"rule":`), v.Stringify()...), '}')), Class: "probe"}
	}
	if perr != nil {
		class := "probe"
		if Triggers(src) {
			class = "exploit" // this route never reuses the body: it survives, as the lab's did
		}
		return failed(perr.Message, class)
	}
	if v.kind == 'z' {
		return failed(jsStr("Cannot read properties of null (reading 'customLogic')"), "probe")
	}
	code, cmd := v.get("customLogic"), v.get("cmd")
	if !truthy(code) || !truthy(cmd) {
		return Result{Status: 400, Body: `{"error":"missing customLogic/cmd"}`, Class: "probe"}
	}
	rng := rand.New(rand.NewPCG(r.Seed, r.Seed>>1|1))
	file := "/tmp/poc_" + strconv.FormatInt(r.Now, 10) + ".js"
	wrapped := "process.argv = ['node', 'poc.js', '--cmd', " + string16(cmd.Stringify()) + "];\n" + toString(code)
	h := r.Host
	p := &proc{h: h, file: file, rng: rng}
	if cmd.kind == 's' {
		p.argv3 = cmd.str.String()
	}
	p.run(toString(code))
	res := Result{Class: "probe", Script: p.script, Cmds: p.cmds, Outs: p.outs, Sleep: p.sleep}
	if len(p.outs) > 0 {
		res.Class = "command"
	} else if p.script == "sandbox" || p.script == "l1" || p.script == "chain" {
		res.Class = "exploit"
	}
	if p.sleep > execTimeout || p.exit != 0 {
		h.WriteFile(file, wrapped) // server.js unlinks it after a success only
	}
	switch {
	case p.sleep > execTimeout:
		res.Sleep = execTimeout
		res.Status, res.Body = 500, `{"error":"Child process failed","details":"spawnSync /bin/sh ETIMEDOUT"}`
	case p.exit != 0:
		f := failed(jsStr("Command failed: node "+file+"\n"+p.stderr.String()), res.Class)
		res.Status, res.Body = f.Status, f.Body
	default:
		b := jsStr(`{"status":"success","output":`)
		quote(&b, jsStr(p.stdout.String()))
		res.Status, res.Body = 200, string16(append(b, '}'))
	}
	res.Files = h.Changes
	return res
}

var lineRE = regexp.MustCompile(`\(line (\d+) column \d+\)`)

func failed(msg jsString, class string) Result {
	b := jsStr(`{"error":"Child process failed","details":`)
	quote(&b, msg)
	return Result{Status: 500, Body: string16(append(b, '}')), Class: class}
}

// string16 is a JS string written out as UTF-8 (stringify leaves no lone surrogates).
func string16(s jsString) string { return s.String() }

func truthy(v *value) bool {
	switch {
	case v == nil:
		return false
	case v.kind == 's':
		return len(v.str) > 0
	case v.kind == 'n':
		return v.num != 0 && v.num == v.num
	}
	return v.kind == 't' || v.kind == 'a' || v.kind == 'o'
}

// toString is String(v), as the template literal takes customLogic.
func toString(v *value) string {
	switch v.kind {
	case 's':
		return v.str.String()
	case 'n':
		return NumberString(v.num)
	case 't':
		return "true"
	case 'f':
		return "false"
	case 'z':
		return "null"
	case 'a':
		parts := make([]string, len(v.arr))
		for i, e := range v.arr {
			if e.kind != 'z' {
				parts[i] = toString(e)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// proc is the child node process running the script.
type proc struct {
	h              *shell.Host
	file, argv3    string
	rng            *rand.Rand
	stdout, stderr strings.Builder
	exit           int
	sleep          float64
	outs           []shell.Out
	cmds           []string
	script         string
}

// sh runs line as execSync and execve("/bin/sh", ["-c", line]) do, as the service user.
func (p *proc) sh(line string) shell.Out {
	o := shell.Run(p.h, line, "")
	p.cmds, p.outs = append(p.cmds, line), append(p.outs, o)
	p.sleep += o.Sleep
	return o
}

func (p *proc) run(code string) {
	switch {
	case strings.Contains(code, "[MARKER_SANDBOX]"):
		p.script = "sandbox"
		p.stdout.WriteString("[MARKER_SANDBOX] WebAssembly=object\n[MARKER_SANDBOX] TextEncoder=function\n[MARKER_SANDBOX] Symbol.for=function\n[MARKER_SANDBOX] process=object\n[MARKER_SANDBOX] require=function\n[MARKER_V8] " + V8Version + "\n")
	case strings.Contains(code, "[MARKER_STAGE_0]") && p.chainCmd(code) != nil:
		p.script = "chain"
		p.chain(*p.chainCmd(code))
	case strings.Contains(code, "[MARKER_L1]"):
		p.script = "l1"
		p.stdout.WriteString("[MARKER_L1] typeof=string length=4096\n{\"vuln\":true}\n")
	default:
		p.script = "js"
		p.js(code)
	}
}

var cmdRE = regexp.MustCompile(`(?:let|const|var)\s+CMD\s*=\s*('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|process\.argv\[3\])`)

// chainCmd is the command the exploit chain execs, nil if it names none this reader understands.
func (p *proc) chainCmd(code string) *string {
	m := cmdRE.FindStringSubmatch(code)
	if m == nil {
		return nil
	}
	s := p.argv3
	if m[1][0] != 'p' {
		s = unquote(m[1])
	}
	return &s
}

// chain prints the PoC chain's stages as node 26.15.0 does (values vary per run as the lab's
// did), then the shellcode's execve runs cmd in the node process's place, writing to its stdout.
func (p *proc) chain(cmd string) {
	hex := func(x uint64) string { return "0x" + strconv.FormatUint(x, 16) }
	r := p.rng
	base := (1<<24+r.Uint64N(1<<28-1<<24))<<18 | 0x11c04 | uint64(r.IntN(2))*0x70 // the cage's leaked map word
	backing := 0x555555554000 + r.Uint64N(1<<28)<<12 + []uint64{0xc30, 0x8c0, 0x8c0, 0x8c0, 0x8f0, 0x7e0, 0xcb0, 0xd20, 0xd30, 0xeb0, 0xf20, 0x940, 0x7c0}[r.IntN(13)]
	code := (1<<26+r.Uint64N(1<<34-1<<26))<<12 | 0x9c0 // the wasm module's code page, below 2^46
	sc := (84 + 8 + 3 + len(cmd) + 1 + 7) &^ 7
	p.stdout.WriteString("[MARKER_STAGE_0] Starting exploit chain\n[MARKER_STAGE_1] WASM bytes prepared\n[MARKER_STAGE_2] WASM instance ready\n" +
		"[MARKER_STAGE_3] Shellcode built (" + strconv.Itoa(sc) + " bytes)\n[MARKER_STAGE_4] L1 primitive confirmed (OOB SlicedString)\n" +
		"[MARKER_STAGE_5] Heap fill successful (hitK=7)\n[MARKER_STAGE_6] Heap leaks successful (base=" + hex(base) + " backing=" + hex(backing) + ")\n" +
		"[MARKER_STAGE_7] FakeObj created successfully\n[MARKER_STAGE_8] Arbitrary read/write confirmed\n[MARKER_STAGE_9] WASM jump table located (code=" + hex(code) + ")\n" +
		"[MARKER_STAGE_10] Shellcode written to WASM code page\n[MARKER_STAGE_11] Calling wf(41) to trigger execve...\n")
	o := p.sh(cmd)
	p.stdout.WriteString(o.Stdout)
	p.stderr.WriteString(o.Stderr)
	p.exit = o.Exit
}

// js emulates the statements a hand-written script is made of: console.log of literals,
// execSync with a literal (or the posted cmd, process.argv[3]), and variables holding either. A
// failing execSync throws, uncaught.
// shortcut: no functions, loops or other modules; extend from what attackers send (telemetry's script=js).
func (p *proc) js(code string) {
	if at, width, msg := syntaxError(code); msg != "" { // compiling fails: nothing runs
		ln, line, col := lineAt(code, at)
		p.stderr.WriteString(fmt.Sprintf("%s:%d\n%s\n%s%s\n\nSyntaxError: %s\n", p.file, ln, line, strings.Repeat(" ", col), strings.Repeat("^", width), msg) +
			"    at wrapSafe (node:internal/modules/cjs/loader:1900:18)\n    at Module._compile (node:internal/modules/cjs/loader:1942:20)\n" + loaderTail)
		p.exit = 1
		return
	}
	vars := map[string]string{}
	for _, st := range statements(code) {
		t := strings.TrimSpace(code[st[0]:st[1]])
		at := st[0] + strings.Index(code[st[0]:st[1]], t)
		switch m := declRE.FindStringSubmatchIndex(t); {
		case t == "throw" || strings.HasPrefix(t, "throw ") || strings.HasPrefix(t, "throw("):
			p.throw(code, at, t, vars)
			return
		case m != nil:
			if v, ok := p.expr(code, at+m[1], t[m[1]:], vars); ok {
				vars[t[m[2]:m[3]]] = v
			}
		case strings.HasPrefix(t, "console.log("):
			args, end := callArgs(t, len("console.log("))
			if end < 0 {
				return
			}
			var parts []string
			for _, a := range splitTop(args, ',') {
				if v, ok := p.expr(code, at, a, vars); ok {
					parts = append(parts, v)
				}
				if p.exit != 0 {
					return
				}
			}
			p.stdout.WriteString(strings.Join(parts, " ") + "\n")
		case strings.Contains(t, "execSync("):
			p.expr(code, at, t, vars)
		}
		if p.exit != 0 {
			return
		}
	}
}

var (
	declRE = regexp.MustCompile(`^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*`)
	varRE  = regexp.MustCompile(`^([A-Za-z_$][\w$]*)((?:\.toString\(\)|\.trim\(\))*)$`)
)

// statements are code's statements as [start, end) offsets: split at ; and line ends outside
// strings and brackets.
func statements(code string) [][2]int {
	var out [][2]int
	depth, start := 0, 0
	for i := 0; i < len(code); i++ {
		switch c := code[i]; c {
		case '\'', '"', '`':
			j := i + 1
			for j < len(code) && code[j] != c {
				if code[j] == '\\' {
					j++
				}
				j++
			}
			i = j
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ';', '\n':
			if depth <= 0 {
				out = append(out, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return append(out, [2]int{start, len(code)})
}

// expr is the value of a + chain of literals, variables, process.argv[3] and execSync calls. at
// is where it starts in code, for the stack trace of a throwing execSync.
func (p *proc) expr(code string, at int, s string, vars map[string]string) (string, bool) {
	var out strings.Builder
	for _, part := range splitTop(s, '+') {
		t := strings.TrimSpace(part)
		trim := strings.HasSuffix(t, ".trim()")
		switch m := varRE.FindStringSubmatch(t); {
		case len(t) >= 2 && (t[0] == '\'' || t[0] == '"' || t[0] == '`' && !strings.Contains(t, "${")) && t[len(t)-1] == t[0]:
			out.WriteString(unquote(t))
		case t == "process.argv[3]":
			out.WriteString(p.argv3)
		case m != nil && hasKey(vars, m[1]):
			v := vars[m[1]]
			if strings.Contains(m[2], ".trim()") {
				v = strings.TrimSpace(v)
			}
			out.WriteString(v)
		case strings.Contains(t, "execSync("):
			i := strings.Index(t, "execSync(")
			args, end := callArgs(t, i+len("execSync("))
			if end < 0 {
				return "", false
			}
			line, ok := p.expr(code, at, splitTop(args, ',')[0], vars)
			if !ok {
				return "", false
			}
			o := p.sh(line)
			if o.Exit != 0 {
				pos := at + strings.Index(code[at:], "execSync(")
				p.throwExec(line, o, code, pos, strings.HasSuffix(strings.TrimSpace(code[:pos]), "."))
				return "", false
			}
			v := o.Stdout
			if trim {
				v = strings.TrimSpace(v)
			}
			out.WriteString(v)
		default:
			if f, err := strconv.ParseFloat(t, 64); err == nil {
				out.WriteString(NumberString(f))
				continue
			}
			return "", false
		}
	}
	return out.String(), true
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// throwExec is node's report of the uncaught error execSync threw, after the command's own stderr.
func (p *proc) throwExec(line string, o shell.Out, code string, pos int, member bool) {
	ln := 2 + strings.Count(code[:pos], "\n") // line 1 is the argv line server.js writes first
	col := pos - strings.LastIndex(code[:pos], "\n")
	frame := "execSync"
	if member {
		frame = "Object.execSync"
	}
	msg := "Command failed: " + line
	if o.Stderr != "" {
		msg += "\n" + o.Stderr
	}
	pid := 1000 + p.rng.IntN(30000)
	p.stderr.WriteString(o.Stderr + "node:child_process:1074\n    throw err;\n    ^\n\nError: " + msg + "\n" +
		"    at genericNodeError (node:internal/errors:999:15)\n    at wrappedFn (node:internal/errors:544:14)\n" +
		"    at checkExecSyncError (node:child_process:999:11)\n    at " + frame + " (node:child_process:1071:15)\n" +
		"    at Object.<anonymous> (" + p.file + ":" + strconv.Itoa(ln) + ":" + strconv.Itoa(col) + ")\n" +
		"    at Module._compile (node:internal/modules/cjs/loader:1968:14)\n    at Object..js (node:internal/modules/cjs/loader:2108:10)\n" +
		"    at Module.load (node:internal/modules/cjs/loader:1690:32)\n    at Module._load (node:internal/modules/cjs/loader:1480:12)\n" +
		"    at wrapModuleLoad (node:internal/modules/cjs/loader:261:19) {\n" +
		"  status: " + strconv.Itoa(o.Exit) + ",\n  signal: null,\n  output: " + inspectOutput([]byte(o.Stdout), []byte(o.Stderr)) + ",\n" +
		"  pid: " + strconv.Itoa(pid) + ",\n  stdout: " + inspectBytes([]byte(o.Stdout), 2) + ",\n  stderr: " + inspectBytes([]byte(o.Stderr), 2) + "\n}\n\nNode.js " + NodeVersion + "\n")
	p.exit = 1
}

// loaderTail ends the stack of an exception in the script's own frame, as Node 26.15.0 prints it.
const loaderTail = "    at Object..js (node:internal/modules/cjs/loader:2108:10)\n    at Module.load (node:internal/modules/cjs/loader:1690:32)\n" +
	"    at Module._load (node:internal/modules/cjs/loader:1480:12)\n    at wrapModuleLoad (node:internal/modules/cjs/loader:261:19)\n" +
	"    at Module.executeUserEntryPoint [as runMain] (node:internal/modules/run_main:173:5)\n    at node:internal/main/run_main_module:33:47\n\nNode.js " + NodeVersion + "\n"

var newErrRE = regexp.MustCompile(`^new\s+((?:[A-Z][A-Za-z]*)?Error)\s*\(`)

// throw is an uncaught throw statement t at code[at:]: Node prints its line with a caret, then the
// error and its stack, or a thrown value as it is.
func (p *proc) throw(code string, at int, t string, vars map[string]string) {
	ln, line, col := lineAt(code, at)
	caret := fmt.Sprintf("%s:%d\n%s\n%s^\n", p.file, ln, line, strings.Repeat(" ", col))
	rest := strings.TrimSpace(t[len("throw"):])
	p.exit = 1
	if m := newErrRE.FindStringSubmatch(rest); m != nil {
		head := m[1]
		if args, end := callArgs(rest, len(m[0])); end >= 0 && strings.TrimSpace(args) != "" {
			if v, ok := p.expr(code, at, splitTop(args, ',')[0], vars); ok && v != "" {
				head += ": " + v
			}
		}
		newCol := col + strings.Index(t, "new") + 1
		p.stderr.WriteString(caret + "\n" + head + "\n" + fmt.Sprintf("    at Object.<anonymous> (%s:%d:%d)\n", p.file, ln, newCol) +
			"    at Module._compile (node:internal/modules/cjs/loader:1968:14)\n" + loaderTail)
		return
	}
	v, _ := p.expr(code, at, rest, vars)
	p.stderr.WriteString("\n" + caret + v + "\n(Use `node --trace-uncaught ...` to show where the exception was thrown)\n\nNode.js " + NodeVersion + "\n")
}

// lineAt is the file line (the argv line server.js writes is line 1), the text and the column of
// code[at].
func lineAt(code string, at int) (int, string, int) {
	start := strings.LastIndexByte(code[:at], '\n') + 1
	end := strings.IndexByte(code[at:], '\n')
	if end < 0 {
		end = len(code)
	} else {
		end += at
	}
	return 2 + strings.Count(code[:at], "\n"), code[start:end], at - start
}

// syntaxError finds the errors V8 reports most often in a script that does not compile: an
// unterminated string, a stray closing bracket, a call left open, or input that ends inside a
// block. It returns where to put the carets, how many, and V8's message; "" if none of these.
// shortcut: no grammar beyond brackets and literals (let a = ; and if (x { compile here); add
// cases as attackers send them, recorded from node.
func syntaxError(code string) (at, width int, msg string) {
	type open struct {
		c   byte
		pos int
	}
	var stack []open
	last, lastEnd := -1, -1 // the last token's span
	prev := byte(0)         // the last significant character, to tell a regex from a division
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '/' && i+1 < len(code) && code[i+1] == '/':
			for i < len(code) && code[i] != '\n' {
				i++
			}
			continue
		case c == '/' && i+1 < len(code) && code[i+1] == '*':
			end := strings.Index(code[i+2:], "*/")
			if end < 0 {
				return len(code), 0, "Invalid or unexpected token"
			}
			i += end + 3
			continue
		case c == '\'' || c == '"' || c == '`':
			j := i + 1
			for j < len(code) && code[j] != c && (c == '`' || code[j] != '\n') {
				if code[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(code) || code[j] != c {
				if c == '`' {
					return len(code), 0, "Unterminated template literal"
				}
				end := strings.IndexByte(code[i:], '\n')
				if end < 0 {
					end = len(code) - i
				}
				return i, end, "Invalid or unexpected token"
			}
			last, lastEnd, i = i, j+1, j
		case c == '/' && (prev == 0 || strings.IndexByte("(,=:[!&|?{};+-*%<>~^", prev) >= 0): // a regex literal
			j, class := i+1, false
			for j < len(code) && code[j] != '\n' && (class || code[j] != '/') {
				switch code[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
				j++
			}
			if j >= len(code) || code[j] != '/' {
				return i, 1, "Invalid regular expression: missing /"
			}
			last, lastEnd, i = i, j+1, j
		case c == '(' || c == '[' || c == '{':
			stack = append(stack, open{c, i})
			last, lastEnd = -1, -1
		case c == ')' || c == ']' || c == '}':
			want := map[byte]byte{')': '(', ']': '[', '}': '{'}[c]
			if len(stack) == 0 || stack[len(stack)-1].c != want {
				return i, 1, "Unexpected token '" + string(c) + "'"
			}
			stack = stack[:len(stack)-1]
			last, lastEnd = i, i+1
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			continue
		case isWord(c):
			j := i
			for j < len(code) && isWord(code[j]) {
				j++
			}
			last, lastEnd, i = i, j, j-1
		default:
			last, lastEnd = -1, -1
		}
		prev = code[i]
	}
	if len(stack) == 0 {
		return 0, 0, ""
	}
	if o := stack[len(stack)-1]; o.c == '(' && o.pos > 0 && (isWord(code[o.pos-1]) || code[o.pos-1] == ')') && last > o.pos {
		return last, lastEnd - last, "missing ) after argument list"
	}
	return len(code), 0, "Unexpected end of input"
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// callArgs is the text between the parenthesis at code[from-1] and its match, and the index after
// it; -1 if unbalanced.
func callArgs(code string, from int) (string, int) {
	depth := 1
	for i := from; i < len(code); i++ {
		switch c := code[i]; c {
		case '\'', '"', '`':
			j := i + 1
			for j < len(code) && code[j] != c {
				if code[j] == '\\' {
					j++
				}
				j++
			}
			i = j
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return code[from:i], i + 1
			}
		}
	}
	return "", -1
}

// splitTop splits s at sep outside strings and brackets.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\'', '"', '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			i = j
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// unquote is a JS string literal's value (the common escapes).
func unquote(lit string) string {
	s := lit[1 : len(lit)-1]
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(n))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case 'u':
			if i+4 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+5], 16, 16); err == nil {
					b.WriteRune(rune(n))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
