package vite

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The transform pipeline of a Vite 7.3.7 dev server for the modules an attacker can reach:
// the browser-external and optional-peer-dep stubs, and files loaded through /@fs/ or the root.
// Each step follows the dev server's own code: the worker-import-meta-url plugin, the
// import-glob plugin and import analysis.

const (
	viteDist   = "/node_modules/vite/dist/node/chunks/config.js"
	rollupDist = "/node_modules/rollup/dist/es/shared/parseAst.js"
)

// viteErr is an error as prepareError reports it.
type viteErr struct {
	Message, Stack, ID, Frame, Plugin, PluginCode string
	Loc                                           bool
	Line, Col                                     int
	sync                                          bool // thrown before any await: wins Promise.all
	noPos                                         bool // not an err() with a pos: no loc or frame
}

func (e *viteErr) json() string {
	var b strings.Builder
	b.WriteString(`{"message":` + jsonStr(stripVT(e.Message)) + `,"stack":` + jsonStr(e.Stack))
	if e.ID != "" {
		b.WriteString(`,"id":` + jsonStr(e.ID))
	}
	b.WriteString(`,"frame":` + jsonStr(stripVT(e.Frame)))
	if e.Plugin != "" {
		b.WriteString(`,"plugin":` + jsonStr(e.Plugin))
	}
	if e.PluginCode != "" {
		b.WriteString(`,"pluginCode":` + jsonStr(e.PluginCode))
	}
	if e.Loc {
		b.WriteString(`,"loc":{"file":` + jsonStr(e.ID) + `,"line":` + strconv.Itoa(e.Line) + `,"column":` + strconv.Itoa(e.Col) + `}`)
	}
	b.WriteString("}")
	return b.String()
}

var vtRE = regexp.MustCompile("[\x1b\u009b][[\\]()#;?]*(?:(?:(?:(?:;[-a-zA-Z\\d/#&.:=?%@~_]+)*|[a-zA-Z\\d]+(?:;[-a-zA-Z\\d/#&.:=?%@~_]*)*)?\x07)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PR-TZcf-nq-uy=><~]))")

func stripVT(s string) string { return vtRE.ReplaceAllString(s, "") }

func frames(root string, lines ...string) string {
	for i, l := range lines {
		l = strings.ReplaceAll(l, "{vite}", "file://"+root+viteDist)
		l = strings.ReplaceAll(l, "{rollup}", "file://"+root+rollupDist)
		lines[i] = "    at " + l
	}
	return strings.Join(lines, "\n")
}

var tail = []string{
	"async parseImportGlob ({vite}:28394:10)",
	"async transformGlobImport ({vite}:28422:20)",
	"async TransformPluginContext.handler ({vite}:28243:20)",
	"async EnvironmentPluginContainer.transform ({vite}:29048:14)",
	"async loadAndTransform ({vite}:22914:26)",
}

func globOptStack(root, at string, index int) string {
	return frames(root, append([]string{"err ({vite}:28289:18)", "parseGlobOptions ({vite}:" + at + ")",
		"{vite}:28374:16", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...)
}

func globSyntaxStack(root string, index int) string {
	return frames(root, append([]string{"err$2 ({vite}:28345:32)", "validateLiteral ({vite}:28367:17)",
		"{vite}:28370:8", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...)
}

func rollupStack(root string, index int) string {
	return frames(root, append([]string{"getRollupError ({rollup}:356:41)", "convertProgram ({rollup}:1181:26)",
		"parseAstAsync ({rollup}:2171:106)", "async {vite}:28351:20", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...)
}

func importStack(root string, sync bool, index int) string {
	l := []string{"TransformPluginContext._formatLog ({vite}:29250:43)", "TransformPluginContext.error ({vite}:29247:14)",
		"normalizeUrl ({vite}:27370:18)"}
	if !sync {
		l = append(l, "process.processTicksAndRejections (node:internal/process/task_queues:103:5)")
	}
	l = append(l, "async {vite}:27428:32", "async Promise.all (index "+strconv.Itoa(index)+")",
		"async TransformPluginContext.transform ({vite}:27396:4)",
		"async EnvironmentPluginContainer.transform ({vite}:29048:14)", "async loadAndTransform ({vite}:22914:26)")
	return frames(root, l...)
}

func workerStack(root string) string {
	return frames(root, "err$1 ({vite}:27778:18)", "parseWorkerOptions ({vite}:27820:9)",
		"async getWorkerType ({vite}:27837:27)", "async TransformPluginContext.handler ({vite}:27870:31)",
		"async EnvironmentPluginContainer.transform ({vite}:29048:14)", "async loadAndTransform ({vite}:22914:26)")
}

// pluginErr fills an error's location from a position in code.
func pluginErr(msg, stack, plugin, id, code string, at int) *viteErr {
	e := &viteErr{Message: msg, Stack: stack, ID: id, Plugin: plugin, PluginCode: code, Loc: true}
	e.Line, e.Col = pos(code, at)
	e.Frame = codeFrame(code, at)
	return e
}

type edit struct {
	s, e int
	text string
}

// applyEdits overwrites spans of code (UTF-16 offsets), as MagicString does.
func applyEdits(code []uint16, edits []edit) []uint16 {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].s < edits[j].s })
	var out []uint16
	at := 0
	for _, e := range edits {
		if e.s < at || e.e > len(code) {
			continue
		}
		out = append(out, code[at:e.s]...)
		out = append(out, u16(e.text)...)
		at = e.e
	}
	return append(out, code[at:]...)
}

// --- the worker-import-meta-url plugin ---

var workerRE = regexp.MustCompile("\\bnew\\s+(?:Worker|SharedWorker)\\s*\\(\\s*(new\\s+URL\\s*\\(\\s*('[^']+'|\"[^\"]+\"|`[^`]+`)\\s*,\\s*import\\.meta\\.url\\s*\\))")
var workerFilterRE = regexp.MustCompile(`(?s)new\s+(?:Worker|SharedWorker)\s*\(\s*new\s+URL.+?import\.meta\.url`)
var viteIgnoreRE = regexp.MustCompile(`/\*\s*@vite-ignore\s*\*/`)

// u16Index maps byte offsets of s (ASCII-safe regexp matches) to UTF-16 offsets.
func u16Index(s string) []int {
	idx := make([]int, len(s)+1)
	n := 0
	for i, r := range s {
		idx[i] = n
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	idx[len(s)] = n
	// continuation bytes map to their rune's start
	for i := 1; i < len(s); i++ {
		if s[i]&0xc0 == 0x80 {
			idx[i] = idx[i-1]
		}
	}
	return idx
}

func (c *run) worker(code, id string) (string, *viteErr) {
	if !workerFilterRE.MatchString(code) {
		return code, nil
	}
	cu := u16(code)
	clean := str16(stripped(cu))
	cl := u16(clean)
	bi := u16Index(clean)
	var edits []edit
	for _, m := range workerRE.FindAllStringSubmatchIndex(clean, -1) {
		end, expS, expE, urlS, urlE := bi[m[1]], bi[m[2]], bi[m[3]], bi[m[4]], bi[m[5]]
		rawURL := str16(cu[urlS:urlE])
		if rawURL[0] == '`' && strings.Contains(rawURL, "${") {
			return "", pluginErr("`new URL(url, import.meta.url)` is not supported in dynamic template string.",
				frames(c.root, "TransformPluginContext._formatLog ({vite}:29250:43)", "TransformPluginContext.error ({vite}:29247:14)",
					"TransformPluginContext.handler ({vite}:27869:79)", "async EnvironmentPluginContainer.transform ({vite}:29048:14)",
					"async loadAndTransform ({vite}:22914:26)"), "vite:worker-import-meta-url", id, code, expS)
		}
		typ, err := c.workerType(cu, cl, end, id)
		if err != nil {
			err.Plugin, err.ID, err.PluginCode, err.Loc = "vite:worker-import-meta-url", id, code, true
			return "", err
		}
		u := rawURL[1 : len(rawURL)-1]
		var file string
		if strings.HasPrefix(u, ".") {
			file = resolvePath(resolvePath(c.root, path.Dir(id)), u)
		} else if f, ok := c.resolveFile(u, id); ok {
			file = f
		} else if strings.HasPrefix(u, "/") {
			file = path.Join(c.root, "public", u)
		} else {
			file = resolvePath(resolvePath(c.root, path.Dir(id)), u)
		}
		built := c.devURL(cleanURL(file))
		built = injectQuery(built, "worker_file&type="+typ)
		edits = append(edits, edit{expS, expE, "new URL(/* @vite-ignore */ " + jsonStr(built) + ", import.meta.url)"})
	}
	return str16(applyEdits(cu, edits)), nil
}

func (c *run) workerType(code, clean []uint16, from int, id string) (string, *viteErr) {
	comma := indexU16(clean, from, ",")
	if comma < 0 {
		return "classic", nil
	}
	end := -1
	for i, n := from, 1; i < len(clean); i++ {
		if clean[i] == '(' {
			n++
		} else if clean[i] == ')' {
			n--
		}
		if n == 0 {
			end = i
			break
		}
	}
	if comma > end {
		return "classic", nil
	}
	raw := str16(code[comma+1 : end])
	if viteIgnoreRE.MatchString(raw) {
		return "ignore", nil
	}
	cleanOpts := str16(clean[comma+1 : end])
	t := strings.TrimSpace(cleanOpts)
	if t == "" {
		return "classic", nil
	}
	if strings.HasSuffix(t, ",") {
		raw = str16(code[comma+1 : comma+1+len(u16(cleanOpts[:strings.LastIndex(cleanOpts, ",")]))])
	}
	ev := &evaluator{h: c.h, sink: "worker", g: c.store()}
	v, err := ev.evalOptions(raw)
	c.calls, c.exit = append(c.calls, ev.calls...), max(c.exit, ev.exit)
	src := str16(code)
	fail := func(msg string) *viteErr {
		e := &viteErr{Message: msg, Stack: workerStack(c.root)}
		e.Line, e.Col = pos(src, comma+1)
		e.Frame = codeFrame(src, comma+1)
		return e
	}
	if err != nil {
		typ, ok := literalType(raw)
		if ok {
			return typ, nil
		}
		return "", fail("Vite is unable to parse the worker options as the value is not static. To ignore this error, please use /* @vite-ignore */ in the worker options.")
	}
	if v.k == vUndef || v.k == vNull {
		return "classic", nil
	}
	if v.k != vObj && v.k != vArr && v.k != vBuf {
		return "", fail("Expected worker options to be an object, got " + v.typeOf())
	}
	if v.k == vObj {
		if t := v.o.m["type"]; t.k == vStr && (t.s == "module" || t.s == "classic") {
			return t.s, nil
		}
	}
	return "classic", nil
}

// literalType is extractWorkerTypeFromAst for options that did not evaluate: an object
// literal's type property, when it is a literal and no spread follows it.
func literalType(raw string) (string, bool) {
	toks, _ := tokens(u16(raw))
	if len(toks) == 0 || toks[0].kind != tPunct || toks[0].text != "{" {
		return "", false
	}
	depth, typ, typeAt, spreadAt, prop := 0, "", -1, -1, 0
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == tPunct {
			switch t.text {
			case "{", "[", "(":
				depth++
				continue
			case "}", "]", ")":
				depth--
				continue
			case ",":
				if depth == 1 {
					prop++
				}
				continue
			case "...":
				if depth == 1 {
					spreadAt = prop
				}
				continue
			}
		}
		if depth == 1 && (t.kind == tIdent && t.text == "type" || t.kind == tStr && t.val == "type") &&
			i+1 < len(toks) && toks[i+1].text == ":" && (i == 1 || toks[i-1].text == ",") {
			typeAt = prop
			typ = ""
			if i+2 < len(toks) {
				v := toks[i+2]
				isLit := v.kind == tStr || v.kind == tNum || v.kind == tRegex || v.kind == tIdent && (v.text == "true" || v.text == "false" || v.text == "null")
				end := i+3 >= len(toks) || toks[i+3].text == "," || toks[i+3].text == "}"
				if isLit && end {
					typ = "classic"
					if v.kind == tStr && v.val == "module" {
						typ = "module"
					}
				} else {
					typ = "!"
				}
			}
		}
	}
	if typeAt == -1 && spreadAt == -1 {
		return "classic", true
	}
	if typeAt < spreadAt || typ == "!" {
		return "", false
	}
	return typ, true
}

// --- the import-glob plugin ---

var globRE = regexp.MustCompile(`\bimport\.meta\.glob(?:<\w+>)?\s*\(`)
var objectKeysRE = regexp.MustCompile(`\bObject\.keys\(\s*$`)
var objectValuesRE = regexp.MustCompile(`\bObject\.values\(\s*$`)

type globMatch struct {
	start, end           int
	globs                []string
	opts                 globOpts
	onlyKeys, onlyValues bool
	err                  *viteErr
}

type globOpts struct {
	query, imp, base  string
	eager, exhaustive bool
}

func closeParen(clean []uint16, open int) int {
	closePos := indexU16(clean, open, ")")
	if closePos < 0 {
		return -1
	}
	if indexU16(clean[:closePos], open, "(") < 0 {
		return closePos
	}
	n := 0
	for p := open; p < len(clean); p++ {
		switch clean[p] {
		case '(':
			n++
		case ')':
			n--
			if n <= 0 {
				return p
			}
		}
	}
	return -1
}

func (c *run) glob(code, id string) (string, *viteErr) {
	if !strings.Contains(code, "import.meta.glob") {
		return code, nil
	}
	cu := u16(code)
	cl := stripped(cu)
	clean := str16(cl)
	bi := u16Index(clean)
	sid := strings.ReplaceAll(id, "\\", "/") // transformGlobImport slash()es the id: a payload's "\\n" adds path segments
	virtual := !strings.Contains(sid, "/")
	var ms []*globMatch
	for i, m := range globRE.FindAllStringIndex(clean, 64) {
		start, open := bi[m[0]], bi[m[1]]
		gm := &globMatch{start: start}
		ms = append(ms, gm)
		end := closeParen(cl, open) + 1
		if end <= 0 {
			gm.err = pluginErr("Invalid glob import syntax: Close parenthesis not found", frames(c.root, append([]string{"err$2 ({vite}:28345:32)", "{vite}:28348:25", "async Promise.all (index " + strconv.Itoa(i) + ")"}, tail...)...), "vite:import-glob", id, code, start)
			continue
		}
		gm.end = end
		c.parseGlob(gm, cu, code, id, i)
	}
	for _, gm := range ms {
		if gm.err != nil {
			gm.err.Plugin, gm.err.ID, gm.err.PluginCode = "vite:import-glob", id, code
			return "", gm.err
		}
	}
	dir := ""
	if !virtual {
		dir = path.Dir(sid)
	}
	var edits []edit
	var statics []string
	for index, gm := range ms {
		var abs []string
		relative := true
		for _, g := range gm.globs {
			if !strings.HasPrefix(g, ".") && !strings.HasPrefix(g, "!") {
				relative = false
			}
			a, ok := c.absGlob(g, sid, gm.opts.base)
			if !ok {
				return "", pluginErr(`Invalid glob: "`+g+`" (resolved: "`+g+`"). It must start with '/' or './'`, frames(c.root, append([]string{"toAbsoluteGlob ({vite}:28546:8)", "async Promise.all (index 0)", "async {vite}:28388:27", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...), "vite:import-glob", id, code, gm.start)
			}
			abs = append(abs, a)
		}
		files := globFiles(c.h, abs, gm.opts.exhaustive)
		var props []string
		for i, f := range files {
			if f == sid {
				continue
			}
			var filePath, importPath string
			if dir == "" {
				if gm.opts.base == "" && relative {
					return "", pluginErr("In virtual modules, all globs must start with '/'", frames(c.root, "resolvePaths ({vite}:28437:51)", "{vite}:28455:18", "Array.forEach (<anonymous>)", "{vite}:28454:9"), "vite:import-glob", id, code, gm.start)
				}
				importPath = "/" + relPath(c.root, f)
				filePath = importPath
				if gm.opts.base != "" {
					filePath = relPath(path.Join(c.root, gm.opts.base), f)
					if !strings.HasPrefix(filePath, "./") && !strings.HasPrefix(filePath, "../") {
						filePath = "./" + filePath
					}
				}
			} else {
				absDir := resolvePath(c.root, dir)
				importPath = relPath(absDir, f)
				if !strings.HasPrefix(importPath, "./") && !strings.HasPrefix(importPath, "../") {
					importPath = "./" + importPath
				}
				switch {
				case gm.opts.base != "":
					b := absDir
					if gm.opts.base[0] == '/' {
						b = c.root
					}
					filePath = relPath(path.Join(b, gm.opts.base), f)
					if !strings.HasPrefix(filePath, "./") && !strings.HasPrefix(filePath, "../") {
						filePath = "./" + filePath
					}
					if gm.opts.base[0] == '/' {
						importPath = "/" + relPath(c.root, f)
					}
				case relative:
					filePath = importPath
				default:
					filePath = relPath(c.root, f)
					if !strings.HasPrefix(filePath, "./") && !strings.HasPrefix(filePath, "../") {
						filePath = "/" + filePath
					}
				}
			}
			if gm.onlyKeys {
				props = append(props, jsonStr(filePath)+": 0")
				continue
			}
			importPath += gm.opts.query
			key := ""
			if gm.opts.imp != "" && gm.opts.imp != "*" {
				key = gm.opts.imp
			}
			if gm.opts.eager {
				name := "__vite_glob_" + strconv.Itoa(index) + "_" + strconv.Itoa(i)
				expr := "* as " + name
				if key != "" {
					expr = "{ " + key + " as " + name + " }"
				}
				statics = append(statics, "import "+expr+" from "+jsonStr(importPath))
				if gm.onlyValues {
					props = append(props, name)
				} else {
					props = append(props, jsonStr(filePath)+": "+name)
				}
			} else {
				st := "import(" + jsonStr(importPath) + ")"
				if key != "" {
					st += ".then(m => m[" + jsonStr(key) + "])"
				}
				if gm.onlyValues {
					props = append(props, "() => "+st)
				} else {
					props = append(props, jsonStr(filePath)+": () => "+st)
				}
			}
		}
		breaks := strings.Repeat("\n", strings.Count(str16(cu[gm.start:gm.end]), "\n"))
		var rep string
		switch {
		case gm.onlyKeys:
			rep = "{" + strings.Join(props, ",") + breaks + "}"
		case gm.onlyValues:
			rep = "[" + strings.Join(props, ",") + breaks + "]"
		default:
			rep = "/* #__PURE__ */ Object.assign({" + strings.Join(props, ",") + breaks + "})"
		}
		edits = append(edits, edit{gm.start, gm.end, rep})
	}
	out := str16(applyEdits(cu, edits))
	if len(statics) > 0 {
		out = strings.Join(statics, ";") + ";" + out
	}
	return out, nil
}

func (c *run) absGlob(g, importer, base string) (string, bool) {
	pre := ""
	if strings.HasPrefix(g, "!") {
		pre, g = "!", g[1:]
	}
	dir := c.root
	if !strings.Contains(importer, "/") {
		importer = ""
	}
	if importer != "" {
		dir = resolvePath(c.root, path.Dir(importer))
	}
	if base != "" {
		if base[0] == '/' {
			dir = path.Join(c.root, base)
		} else {
			dir = resolvePath(dir, base)
		}
	}
	switch {
	case strings.HasPrefix(g, "/"):
		return pre + path.Join(c.root, g[1:]), true
	case strings.HasPrefix(g, "./"):
		return pre + path.Join(dir, g[2:]), true
	case strings.HasPrefix(g, "../"):
		return pre + path.Join(dir, g), true
	case strings.HasPrefix(g, "**"):
		return pre + path.Join(c.root, g), true
	}
	return "", false
}

// parseGlob reads the call's arguments: rollup parses code.slice(start, end), so a call cut
// short by the naive parenthesis count is a parse error positioned in the slice.
func (c *run) parseGlob(gm *globMatch, cu []uint16, code, id string, index int) {
	slice := cu[gm.start:gm.end]
	toks, _ := tokens(slice)
	rollup := func(msg string, at int) {
		gm.err = pluginErr(msg, rollupStack(c.root, index), "", id, code, at)
	}
	i := 0
	for i < len(toks) && !(toks[i].kind == tPunct && toks[i].text == "(") {
		i++
	}
	i++
	type arg struct {
		toks       []token
		start, end int
	}
	var args []arg
	cur := arg{start: -1}
	depth := 0
	closed := false
	for ; i < len(toks); i++ {
		t := toks[i]
		if (t.kind == tStr || t.kind == tTmpl) && !t.ok {
			rollup("Unterminated string constant", t.start)
			return
		}
		if t.kind == tPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 && t.text == ")" {
					if cur.start >= 0 {
						args = append(args, cur)
					}
					closed = true
				}
				depth--
			case ",":
				if depth == 0 {
					if cur.start >= 0 {
						args = append(args, cur)
					}
					cur = arg{start: -1}
					continue
				}
			}
		}
		if closed {
			if i != len(toks)-1 {
				rollup("Expected ';', '}' or <eof>", toks[i+1].start)
				return
			}
			break
		}
		if cur.start < 0 {
			cur.start = t.start
		}
		cur.toks = append(cur.toks, t)
		cur.end = t.end
		if t.kind == tPunct && t.text == "{" && i+2 < len(toks) {
			// an object literal's key must be followed by one of , : ( ? = or }
			k, n := toks[i+1], toks[i+2]
			if k.kind == tIdent && n.kind == tStr {
				rollup("Unexpected token `string literal`. Expected ... , *,  (, [, :, , ?, = or an identifier", n.start)
				return
			}
		}
		if t.kind == tPunct && t.text == "," && i+2 < len(toks) && depth > 0 {
			k, n := toks[i+1], toks[i+2]
			if k.kind == tIdent && n.kind == tStr {
				rollup("Unexpected token `string literal`. Expected ... , *,  (, [, :, , ?, = or an identifier", n.start)
				return
			}
		}
	}
	if !closed {
		rollup("Expected ',', got '<eof>'", len(slice))
		return
	}
	syntax := func(msg string) {
		gm.err = pluginErr("Invalid glob import syntax: "+msg, globSyntaxStack(c.root, index), "", id, code, gm.start)
	}
	if len(args) < 1 || len(args) > 2 {
		gm.err = pluginErr("Invalid glob import syntax: Expected 1-2 arguments, but got "+strconv.Itoa(len(args)), frames(c.root, append([]string{"err$2 ({vite}:28345:32)", "{vite}:28362:72", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...), "", id, code, gm.start)
		return
	}
	lit := func(ts []token) bool {
		if len(ts) != 1 {
			syntax("Could only use literals")
			return false
		}
		t := ts[0]
		switch {
		case t.kind == tStr:
			gm.globs = append(gm.globs, t.val)
		case t.kind == tTmpl && len(t.tmpl.exprs) == 0:
			gm.globs = append(gm.globs, t.tmpl.raws[0])
		case t.kind == tTmpl:
			syntax("Expected glob to be a string, but got dynamic template literal")
			return false
		case t.kind == tNum:
			syntax(`Expected glob to be a string, but got "number"`)
			return false
		case t.kind == tRegex:
			syntax(`Expected glob to be a string, but got "object"`)
			return false
		case t.kind == tIdent && (t.text == "true" || t.text == "false"):
			syntax(`Expected glob to be a string, but got "boolean"`)
			return false
		case t.kind == tIdent && t.text == "null":
			syntax(`Expected glob to be a string, but got "object"`)
			return false
		default:
			syntax("Could only use literals")
			return false
		}
		return true
	}
	a1 := args[0].toks
	if a1[0].kind == tPunct && a1[0].text == "[" && a1[len(a1)-1].text == "]" {
		var el []token
		d := 0
		for _, t := range a1[1 : len(a1)-1] {
			if t.kind == tPunct && (t.text == "[" || t.text == "{" || t.text == "(") {
				d++
			} else if t.kind == tPunct && (t.text == "]" || t.text == "}" || t.text == ")") {
				d--
			}
			if d == 0 && t.kind == tPunct && t.text == "," {
				if len(el) > 0 && !lit(el) {
					return
				}
				el = nil
				continue
			}
			el = append(el, t)
		}
		if len(el) > 0 && !lit(el) {
			return
		}
	} else if !lit(a1) {
		return
	}
	if len(args) == 2 {
		a2 := args[1]
		if !(a2.toks[0].kind == tPunct && a2.toks[0].text == "{" && a2.toks[len(a2.toks)-1].text == "}") {
			syntax(`Expected the second argument to be an object literal, but got "` + estreeType(a2.toks) + `"`)
			return
		}
		at := gm.start + a2.start
		raw := str16(cu[at : gm.start+a2.end])
		gm.opts, gm.err = c.globOptions(raw, at, index)
		if gm.err != nil {
			if !gm.err.noPos {
				gm.err.Loc = true
				gm.err.Line, gm.err.Col = pos(code, at)
				gm.err.Frame = codeFrame(code, at)
			}
			return
		}
	}
	before := str16(stripped(cu)[:gm.start])
	gm.onlyKeys = objectKeysRE.MatchString(before)
	if !gm.onlyKeys {
		gm.onlyValues = objectValuesRE.MatchString(before)
	}
}

func estreeType(ts []token) string {
	t := ts[0]
	if len(ts) == 1 {
		switch t.kind {
		case tIdent:
			return "Identifier"
		case tStr, tNum, tRegex:
			return "Literal"
		case tTmpl:
			return "TemplateLiteral"
		}
	}
	last := ts[len(ts)-1]
	switch {
	case t.kind == tPunct && t.text == "[":
		return "ArrayExpression"
	case last.kind == tPunct && last.text == ")":
		return "CallExpression"
	case len(ts) >= 3 && ts[len(ts)-2].text == ".":
		return "MemberExpression"
	case last.kind == tTmpl:
		return "TaggedTemplateExpression"
	}
	return "BinaryExpression"
}

var knownOptions = map[string][]string{
	"as": {"string"}, "eager": {"boolean"}, "import": {"string"}, "exhaustive": {"boolean"},
	"query": {"object", "string"}, "base": {"string"},
}

// protoNames are Object.prototype's: `key in knownOptions` is true for them, and the type check
// then calls .includes on a function (or on Object.prototype).
var protoNames = map[string]bool{"__proto__": true, "constructor": true, "hasOwnProperty": true, "isPrototypeOf": true,
	"propertyIsEnumerable": true, "toLocaleString": true, "toString": true, "valueOf": true, "__defineGetter__": true,
	"__defineSetter__": true, "__lookupGetter__": true, "__lookupSetter__": true}

// globOptions is parseGlobOptions: the options object is evaluated (emulated) and checked.
func (c *run) globOptions(raw string, at, index int) (globOpts, *viteErr) {
	var o globOpts
	fail := func(line, msg string) *viteErr {
		return &viteErr{Message: msg, Stack: globOptStack(c.root, line, index)}
	}
	ev := &evaluator{h: c.h, sink: "glob", g: c.store()}
	v, err := ev.evalOptions(raw)
	c.calls, c.exit = append(c.calls, ev.calls...), max(c.exit, ev.exit)
	c.sink = true // the options ran, whatever they answer
	if err != nil {
		return o, fail("28298:9", "Vite is unable to parse the glob options as the value is not static")
	}
	if v.k == vUndef || v.k == vNull {
		return o, nil
	}
	keys, get := enumerate(v)
	for _, k := range keys {
		allowed, ok := knownOptions[k]
		if !ok && protoNames[k] {
			return o, &viteErr{Message: "allowedTypes.includes is not a function", noPos: true, Stack: frames(c.root,
				append([]string{"parseGlobOptions ({vite}:28305:21)", "{vite}:28374:16", "async Promise.all (index " + strconv.Itoa(index) + ")"}, tail...)...)}
		}
		if !ok {
			return o, fail("28302:37", `Unknown glob option "`+k+`"`)
		}
		t := get(k).typeOf()
		if t == "function" || t == "object" && get(k).k == vNull {
			t = map[bool]string{true: "function", false: "object"}[t == "function"]
		}
		if !contains(allowed, t) {
			return o, fail("28305:48", `Expected glob option "`+k+`" to be of type `+strings.Join(allowed, " or ")+`, but got `+t)
		}
	}
	str := func(k string) string {
		if e := get(k); e.k == vStr {
			return e.s
		}
		return ""
	}
	o.base, o.imp = str("base"), str("import")
	o.eager, o.exhaustive = get("eager").truthy(), get("exhaustive").truthy()
	if o.base != "" {
		if o.base[0] == '!' {
			return o, fail("28308:35", `Option "base" cannot start with "!"`)
		}
		if o.base[0] != '/' && !strings.HasPrefix(o.base, "./") && !strings.HasPrefix(o.base, "../") {
			return o, fail("28309:103", `Option "base" must start with '/', './' or '../', but got "`+o.base+`"`)
		}
	}
	q := get("query")
	query := ""
	if q.k == vStr {
		query = q.s
	} else if q.k != vUndef && q.k != vNull {
		qk, qget := enumerate(q)
		for _, k := range qk {
			if e := qget(k); e.k != vStr && e.k != vNum && e.k != vBool {
				return o, fail("28318:38", `Expected glob option "query.`+k+`" to be of type string, number, or boolean, but got `+e.typeOf())
			}
		}
		if q.k == vObj {
			qk = q.o.keys // stringifyQuery takes Object.keys: no inherited keys
		}
		var parts []string
		for _, k := range qk {
			parts = append(parts, encodeQueryItem(k, qget(k)))
		}
		query = strings.Join(parts, "&")
	} else if q.k == vNull {
		query = ""
	}
	as := str("as")
	if as == "raw" || as == "url" {
		if o.imp != "" && o.imp != "default" && o.imp != "*" {
			return o, fail("28327:78", `Option "import" can only be "default" or "*" when "as" is "`+as+`", but got "`+o.imp+`"`)
		}
		if o.imp == "" {
			o.imp = "default"
		}
	}
	if as != "" && query != "" {
		return o, fail("28330:35", `Options "as" and "query" cannot be used together`)
	}
	if as != "" {
		query = as
	}
	if query != "" && query[0] != '?' {
		query = "?" + query
	}
	o.query = query
	return o, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// enumerate is for...in over a value: own enumerable keys in order (object.set keeps an object's
// keys in that order), then the prototype's that are not shadowed.
func enumerate(v value) ([]string, func(string) value) {
	switch v.k {
	case vObj:
		keys := v.o.keys
		if v.o.proto != nil {
			keys = slices.Clone(keys)
			for p := v.o.proto; p != nil; p = p.proto {
				for _, k := range p.keys {
					if !slices.Contains(keys, k) {
						keys = append(keys, k)
					}
				}
			}
		}
		return keys, func(k string) value { e, _ := v.o.get(k); return e }
	case vArr:
		var ks []string
		for i := range v.a {
			ks = append(ks, strconv.Itoa(i))
		}
		return ks, func(k string) value {
			i, _ := strconv.Atoi(k)
			if i < len(v.a) {
				return v.a[i]
			}
			return undef
		}
	case vStr:
		var ks []string
		cs := u16(v.s)
		for i := range cs {
			ks = append(ks, strconv.Itoa(i))
		}
		return ks, func(k string) value {
			i, _ := strconv.Atoi(k)
			if i < len(cs) {
				return str(str16(cs[i : i+1]))
			}
			return undef
		}
	case vBuf:
		var ks []string
		for i := range v.buf {
			ks = append(ks, strconv.Itoa(i))
		}
		return ks, func(k string) value {
			i, _ := strconv.Atoi(k)
			if i < len(v.buf) {
				return num(float64(v.buf[i]))
			}
			return undef
		}
	}
	return nil, func(string) value { return undef }
}

// encodeQueryItem is ufo's: key=value with ufo's query encoding.
func encodeQueryItem(k string, v value) string {
	val := v.toStr()
	if val == "" && v.k == vStr {
		return encodeQueryKey(k)
	}
	return encodeQueryKey(k) + "=" + encodeQueryValue(val)
}

func ufoEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(";,/?:@&=+$-_.!~*'()#", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)|0x100, 16)[1:]))
		}
	}
	return strings.ReplaceAll(b.String(), "%7C", "|")
}

func encodeQueryValue(s string) string {
	e := ufoEncode(s)
	e = strings.NewReplacer("+", "%2B", "%20", "+", "#", "%23", "&", "%26", "%60", "`", "^", "%5E", "/", "%2F").Replace(e)
	return e
}

func encodeQueryKey(s string) string {
	return strings.ReplaceAll(encodeQueryValue(s), "=", "%3D")
}

// --- import analysis ---

var builtins = map[string]bool{"assert": true, "buffer": true, "child_process": true, "cluster": true, "crypto": true,
	"dgram": true, "dns": true, "events": true, "fs": true, "fs/promises": true, "http": true, "https": true, "module": true,
	"net": true, "os": true, "path": true, "process": true, "querystring": true, "readline": true, "stream": true,
	"string_decoder": true, "tls": true, "tty": true, "url": true, "util": true, "v8": true, "vm": true, "worker_threads": true, "zlib": true}

const interopHelper = `((m) => m?.__esModule ? m : {	...typeof m === "object" && !Array.isArray(m) || typeof m === "function" ? m : {},	default: m})`

// imports rewrites dynamic imports with literal specifiers and puts what they resolve to on
// the allow list, as import analysis does.
func (c *run) imports(code, id, url string) (string, *viteErr) {
	cu := u16(code)
	var edits []edit
	var first *viteErr
	toks, _ := tokens(cu)
	hot, env, inject := false, false, false
	eachToken(toks, func(ts []token, i int) {
		if ts[i].kind != tIdent || ts[i].text != "import" || i+1 >= len(ts) || i > 0 && (ts[i-1].text == "." || ts[i-1].text == "?.") {
			return
		}
		if i+2 < len(ts) && ts[i+1].text == "." && ts[i+2].text == "meta" {
			switch str16(cu[ts[i+2].end:min(ts[i+2].end+4, len(cu))]) { // es-module-lexer's import.meta, then Vite reads 4 characters
			case ".hot":
				hot = true
			case ".env":
				env = true
			}
			return
		}
		if e, ok := dynamicImport(cu, ts, i); ok {
			edits, inject = append(edits, e), true
		}
	})
	importer := relPath(c.root, resolvePath(c.root, id))
	if !strings.Contains(id, "/") {
		importer = id
	}
	all := append(staticImports(cu), dynImports(cu)...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].start < all[j].start })
	for index, d := range all {
		spec := d.spec
		if isExternal(spec) || spec == "/@vite/client" {
			continue
		}
		u, resolved, interop, sync, ok := c.normalizeURL(spec, id)
		if !ok {
			e := pluginErr(`Failed to resolve import "`+spec+`" from "`+importer+`". Does the file exist?`, importStack(c.root, sync, index), "vite:import-analysis", id, code, d.start)
			e.sync = sync
			if first == nil || sync && !first.sync {
				first = e
			}
			continue
		}
		if resolved != "" {
			c.allow(jsCleanURL(resolved))
		}
		if interop {
			edits = append(edits, edit{d.expStart, d.expEnd, "import('" + u + "').then(m => " + interopHelper + "(m.default))"})
		} else if u != spec {
			edits = append(edits, edit{d.start, d.end, jsonStr(u)})
		}
	}
	if first != nil {
		return "", first
	}
	out := str16(applyEdits(cu, edits))
	if env {
		out = c.importMetaEnv() + out
	}
	if hot {
		out = `import { createHotContext as __vite__createHotContext } from "/@vite/client";import.meta.hot = __vite__createHotContext(` + jsonStr(url) + `);` + out
	}
	if inject {
		out = `import { injectQuery as __vite__injectQuery } from "/@vite/client";` + out
	}
	return out, nil
}

var urlIsStringRE = regexp.MustCompile("^(?:'.*'|\".*\"|`.*`)$")

// dynamicImport is import analysis's rewrite of import(expression) when the argument is not a
// literal es-module-lexer reads: Vite adds ?import at run time unless the URL is a script.
func dynamicImport(cu []uint16, ts []token, i int) (edit, bool) {
	if i+2 >= len(ts) || ts[i+1].kind != tPunct || ts[i+1].text != "(" {
		return edit{}, false
	}
	a := ts[i+2]
	if a.kind == tPunct && a.text == ")" || (a.kind == tStr && a.ok || a.kind == tTmpl && a.ok && len(a.tmpl.exprs) == 0) &&
		i+3 < len(ts) && ts[i+3].kind == tPunct && (ts[i+3].text == ")" || ts[i+3].text == ",") {
		return edit{}, false // none, or a literal: dynImports has it
	}
	end, d := a.end, 0
	for k := i + 2; k < len(ts); k++ {
		t := ts[k]
		if t.kind == tPunct {
			switch t.text {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				d--
			}
			if d < 0 || d == 0 && t.text == "," {
				break
			}
		}
		end = t.end
	}
	raw := str16(cu[a.start:end])
	if urlIsStringRE.MatchString(raw) && !isExplicitImportRequired(raw[1:len(raw)-1]) {
		return edit{}, false
	}
	return edit{a.start, end, "__vite__injectQuery(" + raw + ", 'import')"}, true
}

func isExplicitImportRequired(u string) bool { return !isJSRequest(u) && !isCSSRequest(u) }

// importMetaEnv is the import.meta.env Vite defines in development: its own keys and the VITE_
// variables of the process and the mode's .env files, keys sorted.
func (c *run) importMetaEnv() string {
	env := map[string]string{"BASE_URL": `"/"`, "DEV": "true", "MODE": `"development"`, "PROD": "false", "SSR": "false"}
	for _, f := range []string{".env", ".env.local", ".env.development", ".env.development.local"} { // later wins
		if data, err := c.h.Read(c.root + "/" + f); err == nil {
			for k, v := range dotenv(data) {
				if strings.HasPrefix(k, "VITE_") {
					env[k] = jsonStr(v)
				}
			}
		}
	}
	for k, v := range c.h.Env() {
		if strings.HasPrefix(k, "VITE_") {
			env[k] = jsonStr(v)
		}
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var p []string
	for _, k := range keys {
		p = append(p, jsonStr(k)+": "+env[k])
	}
	return "import.meta.env = {" + strings.Join(p, ", ") + "};"
}

var dotenvRE = regexp.MustCompile("(?m)^\\s*(?:export\\s+)?([\\w.-]+)(?:\\s*=\\s*?|:\\s+?)(\\s*'(?:\\\\'|[^'])*'|\\s*\"(?:\\\\\"|[^\"])*\"|\\s*`(?:\\\\`|[^`])*`|[^#\\r\\n]+)?\\s*(?:#.*)?$")

// dotenv is the dotenv package's parse.
// shortcut: no dotenv-expand (${VAR} stays as written); expand it if a persona's .env uses it.
func dotenv(src string) map[string]string {
	out := map[string]string{}
	for _, m := range dotenvRE.FindAllStringSubmatch(strings.ReplaceAll(src, "\r\n", "\n"), -1) {
		v := strings.TrimSpace(m[2])
		q := byte(0)
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"' || v[0] == '`') && v[len(v)-1] == v[0] {
			q, v = v[0], v[1:len(v)-1]
		}
		if q == '"' {
			v = strings.NewReplacer(`\n`, "\n", `\r`, "\r").Replace(v)
		}
		out[m[1]] = v
	}
	return out
}

func isExternal(s string) bool {
	return regexp.MustCompile(`^([a-z]+:)?//`).MatchString(s) && !strings.HasPrefix(s, "file://") || regexp.MustCompile(`(?i)^\s*data:`).MatchString(s)
}

// normalizeURL resolves an import specifier from importer and turns the result into the URL
// the browser will request.
func (c *run) normalizeURL(spec, importer string) (u, resolved string, interop, sync, ok bool) {
	file, post := splitPostfix(spec)
	fsPrefix := strings.HasPrefix(file, "/@fs/")
	if !fsPrefix && strings.ContainsAny(post, "\n\r\u2028\u2029") { // tryFsResolve's cleanUrl keeps it on the path
		return "", "", false, true, false
	}
	switch {
	case fsPrefix:
		// the resolve plugin takes the path as it is, with no existence check; the query is
		// normalized with it, so its dot segments move the path
		resolved = fsPathFromID(spec)
	case strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || spec == "." || spec == "..":
		f, found := c.resolveFile(file, importer)
		if !found { // a relative miss fails in tryFsResolve before any await; "/" goes on to the async resolvers
			return "", "", false, spec[0] != '/', false
		}
		resolved = f + post
	default:
		if dep, ok := c.cfg.Deps[file]; ok {
			return dep, dep, true, false, true
		}
		name := strings.TrimPrefix(file, "node:")
		if builtins[name] {
			resolved = "__vite-browser-external:" + name
			return "/@id/" + resolved, "", false, false, true
		}
		return "", "", false, false, false
	}
	// normalizeResolvedIdToUrl: an absolute path that does not exist is its own URL, and any other
	// path (C:/x on Linux) goes in /@id/
	switch {
	case strings.HasPrefix(resolved, strings.TrimSuffix(c.root, "/")+"/"):
		u = resolved[len(c.root):]
	case strings.HasPrefix(resolved, "/") && exists(c.h, jsCleanURL(resolved)):
		u = cleanPath("/@fs/" + resolved) // path.posix.join(FS_PREFIX, resolved.id)
	default:
		u = wrapID(resolved)
	}
	if !isJSRequest(u) && !isCSSRequest(u) {
		u = injectQuery(u, "import")
	}
	return u, resolved, false, false, true
}

var volumeRE = regexp.MustCompile(`^[A-Za-z]:`)

// fsPathFromID is Vite's fsPathFromId, then the plug-in container's normalization: /@fs/ off, a
// volume path (C:/x) kept, any other made absolute.
func fsPathFromID(id string) string {
	p := cleanPath(strings.TrimPrefix(id, "/@fs/"))
	if strings.HasPrefix(p, "/") || volumeRE.MatchString(p) {
		return p
	}
	return cleanPath("/" + p)
}

// resolveFile is the resolver's file lookup: root-relative first, then the absolute path, for
// files only; it answers the real path, as tryFsResolve does.
func (c *run) resolveFile(file, importer string) (string, bool) {
	try := func(p string) (string, bool) {
		for _, ext := range []string{"", ".mjs", ".js", ".mts", ".ts", ".jsx", ".tsx", ".json"} { // resolve.extensions
			if info, ok := c.h.Stat(p + ext); ok && !info.Dir && !info.Unreachable { // tryStatSync: EACCES is a miss
				return c.h.Realpath(p + ext), true
			}
		}
		return "", false
	}
	if strings.HasPrefix(file, "/") {
		if f, ok := try(path.Join(c.root, file)); ok {
			return f, true
		}
		return try(path.Clean(file))
	}
	base := c.root
	if strings.Contains(importer, "/") {
		base = resolvePath(c.root, path.Dir(importer))
	}
	return try(resolvePath(base, file))
}

// devURL is a file's URL on the dev server: root-relative inside the root, /@fs/ outside.
func (c *run) devURL(file string) string {
	if strings.HasPrefix(file, c.root+"/") {
		return file[len(c.root):]
	}
	return path.Join("/@fs", file)
}
