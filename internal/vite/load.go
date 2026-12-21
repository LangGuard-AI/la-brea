package vite

import (
	"encoding/base64"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	jsonExtRE  = regexp.MustCompile(`\.json(?:$|\?)`)
	esbuildRE  = regexp.MustCompile(`\.(m?ts|[jt]sx)$`) // the esbuild plug-in's languages
	jsonObjRE  = regexp.MustCompile(`^\s*\{`)
	identRE    = regexp.MustCompile(`[^$_a-zA-Z0-9]`)
	dashWordRE = regexp.MustCompile(`-(\w)`)
)

// loadAs is what Vite's asset, CSS and JSON plug-ins make of a file a query asks for as data: ?raw
// and ?url as a string export (which esbuild reprints for its languages), a ?inline style sheet,
// and JSON. ok false: the module goes through the transform pipeline. mapping is as transformRequest's.
func (c *run) loadAs(src, id string) (code, mapping string, ok bool, err *viteErr) {
	file := cleanURL(id)
	var value string
	switch {
	case rawQueryRE.MatchString(id):
		value = src
	case urlQueryRE.MatchString(id):
		value = c.devURL(file)
	case inlineRE.MatchString(id) && isCSSRequest(id):
		return "export default " + jsonStr(src), "-", true, nil
	case jsonExtRE.MatchString(id) && !specialQueryRE.MatchString(id):
		code, err := c.jsonModule(src, id)
		return code, "-", true, err
	default:
		return "", "", false, nil
	}
	code = "export default " + jsonStr(value)
	if !esbuildRE.MatchString(file) {
		return code, "", true, nil
	}
	q := esbuildQuote(value)
	m := `{"version":3,"mappings":"AAAA,eAAe` + strings.Repeat(";AAAA", strings.Count(q, "\n")) + `","names":[],"ignoreList":[],"sources":[` +
		jsonStr(path.Base(file)) + `],"sourcesContent":[` + jsonStr(code) + `],"file":` + jsonStr(file) + `}`
	return "export default " + q + ";\n", mapPrefix + base64.StdEncoding.EncodeToString([]byte(m)), true, nil
}

// esbuildQuote is esbuild's printing of a string literal (charset utf8): the quote that needs the
// fewest escapes, a template literal keeping its line breaks.
func esbuildQuote(s string) string {
	t := u16(s)
	single, double, back := 0, 0, 0
	for i, ch := range t {
		switch ch {
		case '\'':
			single++
		case '"':
			double++
		case '`':
			back++
		case '$':
			if i+1 < len(t) && t[i+1] == '{' {
				back++
			}
		}
	}
	q := '"'
	if double > single {
		q = '\''
		if single > back {
			q = '`'
		}
	} else if double > back {
		q = '`'
	}
	var b strings.Builder
	b.WriteRune(q)
	r := []rune(s)
	for i, ch := range r {
		switch {
		case ch == 0 && i+1 < len(r) && r[i+1] >= '0' && r[i+1] <= '9':
			b.WriteString(`\x00`)
		case ch == 0:
			b.WriteString(`\0`)
		case ch == '\x07':
			b.WriteString(`\x07`)
		case ch == '\b':
			b.WriteString(`\b`)
		case ch == '\f':
			b.WriteString(`\f`)
		case ch == '\n' && q != '`':
			b.WriteString(`\n`)
		case ch == '\r':
			b.WriteString(`\r`)
		case ch == '\v':
			b.WriteString(`\v`)
		case ch == '\x1b':
			b.WriteString(`\x1B`)
		case ch == '\\':
			b.WriteString(`\\`)
		case ch == '/' && i >= 1 && r[i-1] == '<' && strings.HasPrefix(strings.ToLower(string(r[i+1:min(len(r), i+7)])), "script"):
			b.WriteString(`\/`)
		case ch == q, ch == '$' && q == '`' && i+1 < len(r) && r[i+1] == '{':
			b.WriteString(`\` + string(ch))
		case ch == '\u2028', ch == '\u2029', ch == '\ufeff':
			b.WriteString(`\u` + strings.ToUpper(strconv.FormatInt(int64(ch), 16)))
		default:
			b.WriteRune(ch)
		}
	}
	b.WriteRune(q)
	return b.String()
}

// --- the JSON plug-in (stringify "auto", named exports) ---

// jv is a parsed JSON value; an object keeps JavaScript's property order.
type jv struct {
	kind byte // o object, a array, s string, n number, l literal (true, false, null)
	text string
	num  float64
	keys []string
	vals []*jv
}

func (c *run) jsonModule(src, id string) (string, *viteErr) {
	json := strings.TrimPrefix(src, "\ufeff")
	n := len(u16(json))
	if !jsonObjRE.MatchString(json) && n > 10000 { // parsed in the browser
		return "export default /* #__PURE__ */ JSON.parse(" + jsonStr(json) + ")", nil
	}
	v, at, bad := parseJSON(json)
	if bad {
		msg := "Failed to parse JSON file."
		stack := frames(c.root, "TransformPluginContext._formatLog ({vite}:29250:43)", "TransformPluginContext.error ({vite}:29247:14)",
			"TransformPluginContext.handler ({vite}:8906:11)", "async EnvironmentPluginContainer.transform ({vite}:29048:14)",
			"async loadAndTransform ({vite}:22914:26)")
		if at < 0 {
			return "", &viteErr{Message: msg, Stack: stack, ID: id, Plugin: "vite:json", PluginCode: src}
		}
		at = max(at-1, 0)
		return "", pluginErr("Failed to parse JSON file, invalid JSON syntax found at position "+strconv.Itoa(at), stack, "vite:json", id, src, at)
	}
	if v.kind != 'o' || !jsonObjRE.MatchString(json) {
		return "export default " + v.serialize("") + ";", nil
	}
	code, def := "", "{\n"
	for i, k := range v.keys {
		if k == legalIdent(k) {
			code += "export const " + k + " = " + v.vals[i].value() + ";\n"
			def += "  " + k + ",\n"
		} else {
			def += "  " + jsonStr(k) + ": " + v.vals[i].value() + ",\n"
		}
	}
	return code + "export default " + def + "};\n", nil
}

// value is the JSON plug-in's serializeValue: JSON.stringify, a large object parsed at run time.
func (v *jv) value() string {
	s := v.stringify()
	if (v.kind == 'o' || v.kind == 'a') && len(u16(s)) > 10000 {
		return "/* #__PURE__ */ JSON.parse(" + jsonStr(s) + ")"
	}
	return s
}

// stringify is JSON.stringify.
func (v *jv) stringify() string {
	switch v.kind {
	case 'o':
		var p []string
		for i, k := range v.keys {
			p = append(p, jsonStr(k)+":"+v.vals[i].stringify())
		}
		return "{" + strings.Join(p, ",") + "}"
	case 'a':
		var p []string
		for _, e := range v.vals {
			p = append(p, e.stringify())
		}
		return "[" + strings.Join(p, ",") + "]"
	case 's':
		return jsonStr(v.text)
	case 'n':
		if math.IsInf(v.num, 0) {
			return "null"
		}
		return jsNumber(v.num)
	}
	return v.text
}

// serialize is @rollup/pluginutils dataToEsm's serialize with a tab indent.
func (v *jv) serialize(base string) string {
	in := base + "\t"
	switch v.kind {
	case 'o', 'a':
		var b strings.Builder
		open, end := "[", "]"
		if v.kind == 'o' {
			open, end = "{", "}"
		}
		b.WriteString(open)
		for i, e := range v.vals {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("\n" + in)
			if v.kind == 'o' {
				k := v.keys[i]
				if legalIdent(k) != k {
					k = lineSepEscape(jsonStr(k))
				}
				b.WriteString(k + ": ")
			}
			b.WriteString(e.serialize(in))
		}
		b.WriteString("\n" + base + end)
		return b.String()
	case 'n':
		switch {
		case math.IsInf(v.num, 1):
			return "Infinity"
		case math.IsInf(v.num, -1):
			return "-Infinity"
		case v.num == 0 && math.Signbit(v.num):
			return "-0"
		}
	}
	return lineSepEscape(v.stringify())
}

func lineSepEscape(s string) string {
	return strings.NewReplacer("\u2028", `\u2028`, "\u2029", `\u2029`).Replace(s)
}

// legalIdent is @rollup/pluginutils makeLegalIdentifier.
func legalIdent(s string) string {
	id := identRE.ReplaceAllString(dashWordRE.ReplaceAllStringFunc(s, func(m string) string { return strings.ToUpper(m[1:]) }), "_")
	if id != "" && (id[0] >= '0' && id[0] <= '9' || forbiddenIdent[id]) {
		id = "_" + id
	}
	if id == "" {
		return "_"
	}
	return id
}

var forbiddenIdent = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`break case class catch const continue debugger default delete do else export extends finally for function if import in instanceof let new return super switch this throw try typeof var void while with yield enum await implements package protected static interface private public arguments Infinity NaN undefined null true false eval uneval isFinite isNaN parseFloat parseInt decodeURI decodeURIComponent encodeURI encodeURIComponent escape unescape Object Function Boolean Symbol Error EvalError InternalError RangeError ReferenceError SyntaxError TypeError URIError Number Math Date String RegExp Array Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array Uint32Array Float32Array Float64Array Map Set WeakMap WeakSet SIMD ArrayBuffer DataView JSON Promise Generator GeneratorFunction Reflect Proxy Intl`) {
		m[w] = true
	}
	return m
}()

// jsNumber is Number.prototype.toString.
func jsNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if a := math.Abs(f); a >= 1e21 || a < 1e-6 {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		m, e, _ := strings.Cut(s, "e")
		return m + "e" + e[:1] + strings.TrimLeft(e[1:], "0")
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// parseJSON is JSON.parse. On failure at is where V8 reports the error ("at position N"; the end of
// the input for an unexpected end), or -1 when its message names the token instead.
// shortcut: V8's error kinds are followed for the common mistakes (a trailing comma, a missing quote
// or comma, comments, an unexpected end); lone surrogates in \u escapes become U+FFFD.
func parseJSON(s string) (v *jv, at int, bad bool) {
	p := &jsonParser{s: []rune(s)}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(jsonErr)
			if !ok {
				panic(r)
			}
			v, at, bad = nil, e.at, true
			if at >= 0 { // V8 counts UTF-16 units
				at = len(u16(string(p.s[:min(at, len(p.s))])))
			}
		}
	}()
	v = p.value()
	p.ws()
	if p.i < len(p.s) {
		p.fail(p.i)
	}
	return v, 0, false
}

type jsonErr struct{ at int }

type jsonParser struct {
	s     []rune
	i     int
	depth int
}

func (p *jsonParser) fail(at int) { panic(jsonErr{at}) }

// unexpected is V8's report of a token where a value was due: a position only at the end.
func (p *jsonParser) unexpected() {
	if p.i >= len(p.s) {
		p.fail(len(p.s))
	}
	if c := p.s[p.i]; c == '"' || c == '-' || c >= '0' && c <= '9' {
		p.fail(p.i) // "Unexpected string/number in JSON at position N"
	}
	p.fail(-1)
}

func (p *jsonParser) ws() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n' || p.s[p.i] == '\r') {
		p.i++
	}
}

func (p *jsonParser) peek() rune {
	if p.i >= len(p.s) {
		return 0
	}
	return p.s[p.i]
}

func (p *jsonParser) value() *jv {
	p.ws()
	if p.depth++; p.depth > 512 {
		p.fail(p.i) // shortcut: V8 nests deeper; a bound keeps the sandbox's stack small
	}
	defer func() { p.depth-- }()
	switch c := p.peek(); {
	case c == '{':
		p.i++
		o := &jv{kind: 'o'}
		idx := map[string]int{}
		p.ws()
		if p.peek() == '}' {
			p.i++
			return o.ordered()
		}
		for {
			p.ws()
			if p.peek() != '"' {
				p.fail(p.i) // Expected property name or '}' / Expected double-quoted property name
			}
			k := p.str()
			p.ws()
			if p.peek() != ':' {
				p.fail(p.i)
			}
			p.i++
			e := p.value()
			if j, ok := idx[k]; ok {
				o.vals[j] = e
			} else {
				idx[k] = len(o.keys)
				o.keys, o.vals = append(o.keys, k), append(o.vals, e)
			}
			p.ws()
			switch p.peek() {
			case ',':
				p.i++
			case '}':
				p.i++
				return o.ordered()
			default:
				p.fail(p.i)
			}
		}
	case c == '[':
		p.i++
		a := &jv{kind: 'a'}
		p.ws()
		if p.peek() == ']' {
			p.i++
			return a
		}
		for {
			a.vals = append(a.vals, p.value())
			p.ws()
			switch p.peek() {
			case ',':
				p.i++
			case ']':
				p.i++
				return a
			default:
				p.fail(p.i)
			}
		}
	case c == '"':
		return &jv{kind: 's', text: p.str()}
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	case c == 't' || c == 'f' || c == 'n':
		for _, w := range []string{"true", "false", "null"} {
			if w[0] == byte(c) {
				for k := range w {
					if p.i >= len(p.s) {
						p.fail(len(p.s))
					}
					if p.s[p.i] != rune(w[k]) {
						p.fail(-1)
					}
					p.i++
				}
				return &jv{kind: 'l', text: w}
			}
		}
	}
	p.unexpected()
	return nil
}

func (p *jsonParser) str() string {
	p.i++
	var b strings.Builder
	for {
		if p.i >= len(p.s) {
			p.fail(len(p.s)) // Unterminated string
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String()
		case c < 0x20:
			p.fail(p.i) // Bad control character in string literal
		case c == '\\':
			p.i++
			if p.i >= len(p.s) {
				p.fail(len(p.s))
			}
			switch e := p.s[p.i]; e {
			case '"', '\\', '/':
				b.WriteRune(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if p.i+4 >= len(p.s) {
					p.fail(len(p.s))
				}
				n, err := strconv.ParseUint(string(p.s[p.i+1:p.i+5]), 16, 16)
				if err != nil {
					p.fail(p.i) // Bad Unicode escape
				}
				r := rune(n)
				if r >= 0xd800 && r < 0xdc00 && p.i+10 < len(p.s) && p.s[p.i+5] == '\\' && p.s[p.i+6] == 'u' {
					if lo, err := strconv.ParseUint(string(p.s[p.i+7:p.i+11]), 16, 16); err == nil && lo >= 0xdc00 && lo < 0xe000 {
						r = 0x10000 + (r-0xd800)<<10 + rune(lo-0xdc00)
						p.i += 6
					}
				}
				b.WriteRune(r)
				p.i += 4
			default:
				p.fail(p.i) // Bad escaped character
			}
			p.i++
		default:
			b.WriteRune(c)
			p.i++
		}
	}
}

func (p *jsonParser) number() *jv {
	start := p.i
	digits := func() int {
		n := 0
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.peek() == '-' {
		p.i++
	}
	if p.peek() == '0' {
		p.i++
	} else if digits() == 0 {
		p.fail(p.i) // No number after minus sign
	}
	if p.peek() == '.' {
		p.i++
		if digits() == 0 {
			p.fail(p.i) // Unterminated fractional number
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		p.i++
		if c := p.peek(); c == '+' || c == '-' {
			p.i++
		}
		if digits() == 0 {
			p.fail(p.i) // Exponent part is missing a number
		}
	}
	f, _ := strconv.ParseFloat(string(p.s[start:p.i]), 64) // out of range: ±Inf or 0, as JavaScript has it
	return &jv{kind: 'n', num: f}
}

// ordered puts an object's array-index keys first, ascending, as JavaScript orders properties.
func (o *jv) ordered() *jv {
	type kv struct {
		k string
		v *jv
		n uint64
		i bool
	}
	var l []kv
	for i, k := range o.keys {
		n, err := strconv.ParseUint(k, 10, 32)
		l = append(l, kv{k, o.vals[i], n, err == nil && n < 1<<32-1 && strconv.FormatUint(n, 10) == k})
	}
	sort.SliceStable(l, func(a, b int) bool {
		if l[a].i != l[b].i {
			return l[a].i
		}
		return l[a].i && l[a].n < l[b].n
	})
	for i, e := range l {
		o.keys[i], o.vals[i] = e.k, e.v
	}
	return o
}
