package vite

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"

	"labrea/internal/nodeapi"
)

// A reader for the JavaScript that Vite's evalValue runs: glob and Worker options. It does not
// run JavaScript. It understands literals, objects (computed keys too, and their own toString and
// valueOf where JavaScript calls them), arrays, + and the Node calls exploits make with literal
// arguments (child_process, fs, os, through process.getBuiltinModule and Function tagged
// templates), and emulates their effects on the dev host. The decoders payloads wrap their
// commands in (Buffer.from and toString, atob, btoa, String.fromCharCode) work as in Node, since a
// real dev server runs them. Anything else (computed member names, eval, loops, method bodies) is
// "unsupported": Vite answers it as an options value that threw.

type vkind int

const (
	vUndef vkind = iota
	vNull
	vBool
	vNum
	vStr
	vObj
	vArr
	vFn
	vBuf
)

type value struct {
	k   vkind
	b   bool
	n   float64
	s   string
	o   *object
	a   []value
	f   *fn
	buf []byte
}

type object struct {
	keys  []string
	m     map[string]value
	proto *object // set by a __proto__: property
	tag   string  // String(o) when it is not "[object Object]"
}

// get is o[k], up the prototype chain.
func (o *object) get(k string) (value, bool) {
	for ; o != nil; o = o.proto {
		if v, ok := o.m[k]; ok {
			return v, true
		}
	}
	return undef, false
}

func newObj() *object { return &object{m: map[string]value{}} }

// set adds or changes a property. keys stay in JavaScript's own-key order: array indexes first,
// ascending, then the other names as they were added.
func (o *object) set(k string, v value) {
	if _, ok := o.m[k]; !ok {
		if n, ok := arrayIndex(k); ok {
			i := sort.Search(len(o.keys), func(i int) bool { m, ok := arrayIndex(o.keys[i]); return !ok || m > n })
			o.keys = slices.Insert(o.keys, i, k)
		} else {
			o.keys = append(o.keys, k)
		}
	}
	o.m[k] = v
}

// arrayIndex is k as an array index: the canonical decimal form of an integer below 2^32-1.
func arrayIndex(k string) (uint64, bool) {
	n, err := strconv.ParseUint(k, 10, 32)
	return n, err == nil && n < math.MaxUint32 && strconv.FormatUint(n, 10) == k
}

type fn struct {
	name   string
	body   []token // a Function's body
	src    string  // and its text
	native func(this value, args []value) (value, error)
	props  *object // a native function's own properties: Buffer.from, String.fromCharCode
}

var undef = value{}

func str(s string) value   { return value{k: vStr, s: s} }
func num(n float64) value  { return value{k: vNum, n: n} }
func boolean(b bool) value { return value{k: vBool, b: b} }
func objv(o *object) value { return value{k: vObj, o: o} }
func native(name string, f func(this value, args []value) (value, error)) value {
	return value{k: vFn, f: &fn{name: name, native: f}}
}

// jsErr is a thrown error; unsupported marks a construct the reader will not follow.
type jsErr struct {
	msg         string
	unsupported bool
}

func (e *jsErr) Error() string { return e.msg }

func throwf(msg string) error       { return &jsErr{msg: msg} }
func unsupported(what string) error { return &jsErr{msg: what, unsupported: true} }

func (v value) typeOf() string {
	switch v.k {
	case vUndef:
		return "undefined"
	case vBool:
		return "boolean"
	case vNum:
		return "number"
	case vStr:
		return "string"
	case vFn:
		return "function"
	}
	return "object"
}

// toStr is JavaScript's String(v).
func (v value) toStr() string {
	switch v.k {
	case vUndef:
		return "undefined"
	case vNull:
		return "null"
	case vBool:
		return strconv.FormatBool(v.b)
	case vNum:
		return numStr(v.n)
	case vStr:
		return v.s
	case vArr:
		parts := make([]string, len(v.a))
		for i, e := range v.a {
			if e.k != vUndef && e.k != vNull {
				parts[i] = e.toStr()
			}
		}
		return strings.Join(parts, ",")
	case vBuf:
		return toValid(string(v.buf))
	case vFn:
		if v.f.native == nil { // V8 keeps a Function's source
			return "function anonymous(\n) {\n" + v.f.src + "\n}"
		}
		return "function " + v.f.name + "() { [native code] }"
	case vObj:
		if v.o.m["\x00regex"].b {
			return "/" + v.o.m["source"].s + "/" + v.o.m["flags"].s
		}
		if v.o.tag != "" {
			return v.o.tag
		}
	}
	return "[object Object]"
}

// numStr is JavaScript's String(n): Vite runs on Node.
func numStr(n float64) string { return nodeapi.NumberString(n) }

func (v value) toNum() float64 {
	switch v.k {
	case vNum:
		return v.n
	case vBool:
		if v.b {
			return 1
		}
		return 0
	case vNull:
		return 0
	case vStr:
		s := strings.TrimSpace(v.s)
		if s == "" {
			return 0
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
	}
	return math.NaN()
}

func (v value) truthy() bool {
	switch v.k {
	case vUndef, vNull:
		return false
	case vBool:
		return v.b
	case vNum:
		return v.n != 0 && !math.IsNaN(v.n)
	case vStr:
		return v.s != ""
	}
	return true
}

// Call is one effect a payload had: a command, a file read or write, a connection.
type Call struct {
	Sink string `json:"sink"` // glob | worker
	API  string `json:"api"`  // e.g. child_process.execSync
	Arg  string `json:"arg"`
	Exit int    `json:"exit"`
}

// evaluator reads one options expression.
type evaluator struct {
	h      Host
	sink   string
	calls  []Call
	steps  int
	global bool // inside a Function body: process and the rest are the real globals
	vars   map[string]value
	exit   string // "exit": process.exit() ended the process mid-request; "kill": it signalled itself
}

// errProcessExit stops an evaluation: the process is gone.
var errProcessExit = unsupported("process.exit")

const maxSteps, maxCalls = 4000, 8

func (ev *evaluator) step() error {
	ev.steps++
	if ev.steps > maxSteps {
		return unsupported("too long")
	}
	return nil
}

// parser walks a token list.
type parser struct {
	ts []token
	i  int
	ev *evaluator
}

func (p *parser) peek() token {
	if p.i < len(p.ts) {
		return p.ts[p.i]
	}
	return token{kind: tEOF}
}

func (p *parser) is(text string) bool {
	t := p.peek()
	return (t.kind == tPunct || t.kind == tIdent) && t.text == text
}

func (p *parser) eat(text string) bool {
	if p.is(text) {
		p.i++
		return true
	}
	return false
}

// evalOptions evaluates the text of an options object as evalValue would.
func (ev *evaluator) evalOptions(raw string) (value, error) {
	toks, _ := tokens(u16(raw))
	p := &parser{ts: toks, ev: ev}
	v, err := p.expr()
	if err != nil {
		return undef, err
	}
	if p.peek().kind != tEOF {
		return undef, throwf("SyntaxError")
	}
	return v, nil
}

func (p *parser) expr() (value, error) {
	v, err := p.additive()
	if err != nil {
		return v, err
	}
	for p.is("||") || p.is("&&") || p.is("??") {
		op := p.peek().text
		p.i++
		r, err := p.additive()
		if err != nil {
			return r, err
		}
		switch op {
		case "||":
			if !v.truthy() {
				v = r
			}
		case "&&":
			if v.truthy() {
				v = r
			}
		default:
			if v.k == vUndef || v.k == vNull {
				v = r
			}
		}
	}
	return v, nil
}

func (p *parser) additive() (value, error) {
	v, err := p.multiplicative()
	if err != nil {
		return v, err
	}
	for p.is("+") || p.is("-") {
		op := p.peek().text
		p.i++
		r, err := p.multiplicative()
		if err != nil {
			return r, err
		}
		if op == "+" && (v.k >= vObj || r.k >= vObj) { // ToPrimitive: valueOf, then toString
			if v, err = p.ev.toPrimitive(v, "default"); err != nil {
				return undef, err
			}
			if r, err = p.ev.toPrimitive(r, "default"); err != nil {
				return undef, err
			}
		}
		if op == "+" && (v.k == vStr || r.k == vStr || v.k >= vObj || r.k >= vObj) {
			v = str(v.toStr() + r.toStr())
		} else if op == "+" {
			v = num(v.toNum() + r.toNum())
		} else {
			v = num(v.toNum() - r.toNum())
		}
	}
	return v, nil
}

func (p *parser) multiplicative() (value, error) {
	v, err := p.unary()
	if err != nil {
		return v, err
	}
	for p.is("*") || p.is("/") || p.is("%") {
		op := p.peek().text
		p.i++
		r, err := p.unary()
		if err != nil {
			return r, err
		}
		a, b := v.toNum(), r.toNum()
		switch op {
		case "*":
			v = num(a * b)
		case "/":
			v = num(a / b)
		default:
			v = num(math.Mod(a, b))
		}
	}
	return v, nil
}

func (p *parser) unary() (value, error) {
	if err := p.ev.step(); err != nil {
		return undef, err
	}
	switch {
	case p.eat("!"):
		v, err := p.unary()
		return boolean(!v.truthy()), err
	case p.eat("-"):
		v, err := p.unary()
		return num(-v.toNum()), err
	case p.eat("+"):
		v, err := p.unary()
		return num(v.toNum()), err
	case p.eat("typeof"):
		v, err := p.unary()
		return str(v.typeOf()), err
	case p.eat("void"):
		_, err := p.unary()
		return undef, err
	}
	return p.postfix()
}

func (p *parser) postfix() (value, error) {
	v, err := p.primary()
	if err != nil {
		return v, err
	}
	var this value
	for {
		if err := p.ev.step(); err != nil {
			return undef, err
		}
		t := p.peek()
		switch {
		case t.kind == tPunct && (t.text == "." || t.text == "?."):
			p.i++
			n := p.peek()
			if n.kind != tIdent {
				if t.text == "?." && n.kind == tPunct && (n.text == "(" || n.text == "[") {
					return undef, unsupported("optional call")
				}
				return undef, throwf("SyntaxError")
			}
			p.i++
			if t.text == "?." && (v.k == vUndef || v.k == vNull) {
				continue
			}
			this = v
			if v, err = p.ev.member(v, n.text); err != nil {
				return v, err
			}
		case t.kind == tPunct && t.text == "[":
			return undef, unsupported("computed member") // obj["exec"+"Sync"]: an obfuscation
		case t.kind == tPunct && t.text == "(":
			p.i++
			args, err := p.args(")")
			if err != nil {
				return undef, err
			}
			if v, err = p.ev.call(v, this, args); err != nil {
				return v, err
			}
			this = undef
		case t.kind == tTmpl:
			p.i++
			args, err := p.ev.tmplArgs(t)
			if err != nil {
				return undef, err
			}
			if v, err = p.ev.call(v, this, args); err != nil {
				return v, err
			}
			this = undef
		default:
			return v, nil
		}
	}
}

func (p *parser) args(close string) ([]value, error) {
	var out []value
	for !p.eat(close) {
		if p.peek().kind == tEOF {
			return nil, throwf("SyntaxError")
		}
		if p.eat("...") {
			v, err := p.expr()
			if err != nil {
				return nil, err
			}
			if v.k != vArr {
				return nil, unsupported("spread")
			}
			out = append(out, v.a...)
		} else {
			v, err := p.expr()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if len(out) > 1024 { // String.fromCharCode takes a command's characters
			return nil, unsupported("too many")
		}
		if !p.eat(",") && !p.is(close) {
			return nil, throwf("SyntaxError")
		}
	}
	return out, nil
}

// tmplArgs are a tagged template's arguments: the cooked strings array, then each expression.
func (ev *evaluator) tmplArgs(t token) ([]value, error) {
	strs := value{k: vArr}
	for _, q := range t.tmpl.quasis {
		strs.a = append(strs.a, str(q))
	}
	args := []value{strs}
	for _, ex := range t.tmpl.exprs {
		p := &parser{ts: ex, ev: ev}
		v, err := p.expr()
		if err != nil {
			return nil, err
		}
		args = append(args, v)
	}
	return args, nil
}

func (p *parser) primary() (value, error) {
	t := p.peek()
	p.i++
	switch t.kind {
	case tNum:
		n, ok := numLit(t.text)
		if !ok {
			return undef, throwf("SyntaxError")
		}
		return num(n), nil
	case tStr:
		if !t.ok {
			return undef, throwf("SyntaxError: Invalid or unexpected token")
		}
		return str(t.val), nil
	case tTmpl:
		if !t.ok {
			return undef, throwf("SyntaxError")
		}
		var b strings.Builder
		for i, q := range t.tmpl.quasis {
			b.WriteString(q)
			if i < len(t.tmpl.exprs) {
				ep := &parser{ts: t.tmpl.exprs[i], ev: p.ev}
				v, err := ep.expr()
				if err != nil {
					return undef, err
				}
				s, err := p.ev.toString(v)
				if err != nil {
					return undef, err
				}
				b.WriteString(s)
			}
		}
		return str(b.String()), nil
	case tRegex:
		return value{k: vObj, o: &object{keys: nil, m: map[string]value{"source": str(t.text), "flags": str(t.val), "\x00regex": boolean(true)}}}, nil
	case tIdent:
		return p.ev.ident(t.text)
	case tPunct:
		switch t.text {
		case "(":
			v, err := p.expr()
			for err == nil && p.eat(",") { // the comma operator: the last value
				v, err = p.expr()
			}
			if err != nil {
				return v, err
			}
			if !p.eat(")") {
				return undef, throwf("SyntaxError")
			}
			return v, nil
		case "{":
			return p.object()
		case "[":
			args, err := p.args("]")
			return value{k: vArr, a: args}, err
		}
	}
	return undef, throwf("SyntaxError: Unexpected token")
}

func (p *parser) object() (value, error) {
	o := newObj()
	for !p.eat("}") {
		if p.eat("...") {
			v, err := p.expr()
			if err != nil {
				return undef, err
			}
			if v.k == vObj {
				for _, k := range v.o.keys {
					o.set(k, v.o.m[k])
				}
			}
		} else {
			kt := p.peek()
			p.i++
			var key string
			switch kt.kind {
			case tIdent:
				key = kt.text
			case tStr:
				key = kt.val
			case tNum:
				n, ok := numLit(kt.text)
				if !ok {
					return undef, throwf("SyntaxError")
				}
				key = numStr(n)
			default:
				if kt.kind != tPunct || kt.text != "[" {
					return undef, unsupported("key")
				}
				// a computed key: evaluated like any value, then made a string as ToPropertyKey does
				k, err := p.expr()
				if err != nil {
					return undef, err
				}
				if !p.eat("]") {
					return undef, throwf("SyntaxError")
				}
				if key, err = p.ev.toString(k); err != nil {
					return undef, err
				}
			}
			if p.eat(":") {
				v, err := p.expr()
				if err != nil {
					return undef, err
				}
				if key == "__proto__" && (kt.kind == tIdent || kt.kind == tStr) { // sets the prototype, no own key
					switch v.k {
					case vObj:
						o.proto = v.o
					case vArr: // for...in also yields its indexes
						a := newObj()
						for i, e := range v.a {
							a.set(strconv.Itoa(i), e)
						}
						o.proto = a
					}
				} else {
					o.set(key, v)
				}
			} else if kt.kind == tIdent && (p.is(",") || p.is("}")) {
				v, err := p.ev.ident(key)
				if err != nil {
					return undef, err
				}
				o.set(key, v)
			} else if p.is("(") {
				// a method: a function, its body runs only when it is called
				if !p.skip("(", ")") || !p.skip("{", "}") {
					return undef, throwf("SyntaxError")
				}
				o.set(key, native(key, func(value, []value) (value, error) { return undef, unsupported("method call") }))
			} else {
				return undef, unsupported("method") // get, set, async, *
			}
		}
		if len(o.keys) > 64 {
			return undef, unsupported("too many")
		}
		if !p.eat(",") && !p.is("}") {
			return undef, throwf("SyntaxError")
		}
	}
	return objv(o), nil
}

// skip passes a balanced open ... close group: false when it does not close.
func (p *parser) skip(open, close string) bool {
	if !p.eat(open) {
		return false
	}
	for depth := 1; depth > 0; p.i++ {
		switch t := p.peek(); {
		case t.kind == tEOF:
			return false
		case t.kind == tPunct && t.text == open:
			depth++
		case t.kind == tPunct && t.text == close:
			depth--
		}
	}
	return true
}

// numLit is a numeric literal's value: decimal, 0x, 0o, 0b and legacy octal (017), with separators.
func numLit(text string) (float64, bool) {
	s := strings.ReplaceAll(text, "_", "")
	if len(s) > 1 && s[0] == '0' {
		base, digits := 0, s[2:]
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		default:
			if !strings.ContainsAny(s, "89.eE") { // 08 and 0.5 are decimal
				base, digits = 8, s[1:]
			}
		}
		if base != 0 {
			n, ok := new(big.Int).SetString(digits, base)
			if !ok {
				return 0, false
			}
			f, _ := new(big.Float).SetInt(n).Float64()
			return f, true
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil || errors.Is(err, strconv.ErrRange) // 1e400 is Infinity
}

// toPrimitive is ToPrimitive: an object's own or inherited toString and valueOf run, valueOf
// first unless the hint is "string"; an array is its elements joined.
func (ev *evaluator) toPrimitive(v value, hint string) (value, error) {
	switch v.k {
	case vArr:
		parts := make([]string, len(v.a))
		for i, e := range v.a {
			if e.k != vUndef && e.k != vNull {
				s, err := ev.toString(e)
				if err != nil {
					return undef, err
				}
				parts[i] = s
			}
		}
		return str(strings.Join(parts, ",")), nil
	case vObj:
		order := []string{"valueOf", "toString"}
		if hint == "string" {
			order = []string{"toString", "valueOf"}
		}
		for _, name := range order {
			f, ok := v.o.get(name)
			if !ok { // Object.prototype's: valueOf answers the object itself
				if name == "toString" {
					return str(v.toStr()), nil
				}
				continue
			}
			if f.k != vFn {
				continue
			}
			r, err := ev.call(f, v, nil)
			if err != nil {
				return undef, err
			}
			if r.k < vObj {
				return r, nil
			}
		}
		return undef, throwf("TypeError: Cannot convert object to primitive value")
	}
	return v, nil
}

// toString is String(v) where v's own toString may run.
func (ev *evaluator) toString(v value) (string, error) {
	p, err := ev.toPrimitive(v, "string")
	return p.toStr(), err
}

// ident resolves a name: evalValue shadows process, require and the CommonJS names; a Function's
// body sees the real globals, but require is not one of them in an ES module process.
func (ev *evaluator) ident(n string) (value, error) {
	if v, ok := ev.vars[n]; ok {
		return v, nil
	}
	switch n {
	case "undefined":
		return undef, nil
	case "null":
		return value{k: vNull}, nil
	case "true", "false":
		return boolean(n == "true"), nil
	case "NaN":
		return num(math.NaN()), nil
	case "Infinity":
		return num(math.Inf(1)), nil
	case "console", "exports", "global", "module", "process", "require":
		if !ev.global {
			return undef, nil
		}
		switch n {
		case "process":
			return ev.process(), nil
		case "global":
			return ev.globalThis(), nil
		case "require", "module", "exports":
			return undef, throwf("ReferenceError: " + n + " is not defined")
		}
		return objv(newObj()), nil
	case "globalThis":
		return ev.globalThis(), nil
	case "Function":
		return native("Function", func(_ value, args []value) (value, error) { return ev.makeFn(args) }), nil
	case "Object":
		o := newObj()
		o.tag = "function Object() { [native code] }"
		o.set("fromEntries", native("fromEntries", func(_ value, args []value) (value, error) {
			if len(args) == 0 || args[0].k != vArr {
				return undef, throwf("TypeError: undefined is not iterable")
			}
			r := newObj()
			for _, e := range args[0].a {
				if e.k != vArr || len(e.a) < 2 {
					return undef, throwf("TypeError: Iterator value is not an entry object")
				}
				k, err := ev.toString(e.a[0])
				if err != nil {
					return undef, err
				}
				r.set(k, e.a[1])
			}
			return objv(r), nil
		}))
		o.set("keys", native("keys", func(_ value, args []value) (value, error) {
			r := value{k: vArr}
			if len(args) > 0 && args[0].k == vObj {
				for _, k := range args[0].o.keys {
					r.a = append(r.a, str(k))
				}
			}
			return r, nil
		}))
		return objv(o), nil
	case "Buffer", "atob", "btoa", "String":
		return ev.decoder(n), nil
	case "JSON":
		o := newObj()
		o.tag = "[object JSON]"
		o.set("stringify", native("stringify", func(_ value, args []value) (value, error) {
			if len(args) == 0 {
				return undef, nil
			}
			return str(jsonValue(args[0])), nil
		}))
		return objv(o), nil
	}
	if !ev.global {
		return undef, throwf("ReferenceError: " + n + " is not defined")
	}
	return undef, unsupported("global " + n) // eval, setTimeout, ...: not followed
}

func jsonValue(v value) string {
	switch v.k {
	case vStr:
		return jsonStr(v.s)
	case vNum, vBool, vNull:
		return v.toStr()
	case vArr:
		parts := make([]string, len(v.a))
		for i, e := range v.a {
			parts[i] = jsonValue(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case vObj:
		var parts []string
		for _, k := range v.o.keys {
			if e := v.o.m[k]; e.k != vUndef && e.k != vFn {
				parts = append(parts, jsonStr(k)+":"+jsonValue(e))
			}
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "null"
}

func (ev *evaluator) globalThis() value {
	o := newObj()
	o.tag = "[object global]"
	o.set("process", ev.process())
	for _, n := range []string{"Buffer", "atob", "btoa", "String"} {
		o.set(n, ev.decoder(n))
	}
	return objv(o)
}

// makeFn is the Function constructor: its last argument is the body.
func (ev *evaluator) makeFn(args []value) (value, error) {
	if len(args) != 1 {
		return undef, unsupported("Function with parameters")
	}
	body := args[0]
	if body.k == vArr && len(body.a) == 1 { // Function`...`: the strings array, joined
		body = body.a[0]
	}
	if body.k != vStr {
		return undef, unsupported("Function body")
	}
	toks, _ := tokens(u16(body.s))
	for _, t := range toks {
		if (t.kind == tStr || t.kind == tTmpl) && !t.ok {
			return undef, throwf("SyntaxError: Invalid or unexpected token")
		}
	}
	return value{k: vFn, f: &fn{name: "anonymous", body: toks, src: body.s}}, nil
}

func (ev *evaluator) call(f, this value, args []value) (value, error) {
	if f.k != vFn {
		return undef, throwf("TypeError: not a function")
	}
	if f.f.native != nil {
		return f.f.native(this, args)
	}
	// a Function's body: statements, in the global scope
	saved, savedVars := ev.global, ev.vars
	ev.global, ev.vars = true, map[string]value{}
	defer func() { ev.global, ev.vars = saved, savedVars }()
	p := &parser{ts: f.f.body, ev: ev}
	for p.peek().kind != tEOF {
		if p.eat(";") {
			continue
		}
		if p.eat("return") {
			if p.is(";") || p.peek().kind == tEOF {
				return undef, nil
			}
			return p.expr()
		}
		if p.is("const") || p.is("let") || p.is("var") {
			p.i++
			n := p.peek()
			if n.kind != tIdent {
				return undef, unsupported("destructuring")
			}
			p.i++
			v := undef
			if p.eat("=") {
				var err error
				if v, err = p.expr(); err != nil {
					return undef, err
				}
			}
			ev.vars[n.text] = v
			continue
		}
		if _, err := p.expr(); err != nil {
			return undef, err
		}
		if !p.eat(";") && p.peek().kind != tEOF {
			return undef, unsupported("statement")
		}
	}
	return undef, nil
}

// member is v.name.
func (ev *evaluator) member(v value, name string) (value, error) {
	switch v.k {
	case vUndef, vNull:
		return undef, throwf("TypeError: Cannot read properties of " + v.toStr() + " (reading '" + name + "')")
	case vStr:
		return strMember(v.s, name), nil
	case vBuf:
		return ev.bufMember(v.buf, name), nil
	case vArr:
		switch name {
		case "length":
			return num(float64(len(v.a))), nil
		case "join":
			return native("join", func(_ value, args []value) (value, error) {
				sep := ","
				if len(args) > 0 && args[0].k != vUndef {
					s, err := ev.toString(args[0])
					if err != nil {
						return undef, err
					}
					sep = s
				}
				parts := make([]string, len(v.a))
				for i, e := range v.a {
					if e.k != vUndef && e.k != vNull {
						s, err := ev.toString(e)
						if err != nil {
							return undef, err
						}
						parts[i] = s
					}
				}
				return str(strings.Join(parts, sep)), nil
			}), nil
		case "toString":
			return native("toString", func(value, []value) (value, error) { return ev.toPrimitive(v, "string") }), nil
		}
		return undef, nil
	case vFn:
		if v.f.props != nil {
			if e, ok := v.f.props.get(name); ok {
				return e, nil
			}
		}
		return undef, nil
	case vObj:
		if e, ok := v.o.get(name); ok {
			return e, nil
		}
		if name == "toString" {
			return native("toString", func(value, []value) (value, error) { return str(v.toStr()), nil }), nil
		}
		return undef, nil
	}
	return undef, nil
}

func strMember(s, name string) value {
	one := func(f func(string, []value) value) value {
		return native(name, func(_ value, args []value) (value, error) { return f(s, args), nil })
	}
	arg := func(args []value, i int) string {
		if i < len(args) {
			return args[i].toStr()
		}
		return "undefined"
	}
	switch name {
	case "length":
		return num(float64(len(u16(s))))
	case "toString", "valueOf":
		return one(func(s string, _ []value) value { return str(s) })
	case "trim":
		return one(func(s string, _ []value) value { return str(strings.TrimFunc(s, jsSpace)) })
	case "trimEnd", "trimRight":
		return one(func(s string, _ []value) value { return str(strings.TrimRightFunc(s, jsSpace)) })
	case "trimStart", "trimLeft":
		return one(func(s string, _ []value) value { return str(strings.TrimLeftFunc(s, jsSpace)) })
	case "toUpperCase":
		return one(func(s string, _ []value) value { return str(strings.ToUpper(s)) })
	case "toLowerCase":
		return one(func(s string, _ []value) value { return str(strings.ToLower(s)) })
	case "split":
		return native(name, func(_ value, args []value) (value, error) {
			if len(args) == 0 || args[0].k == vUndef {
				return value{k: vArr, a: []value{str(s)}}, nil
			}
			sep, ok := plainPattern(args[0])
			if !ok {
				return undef, unsupported("split pattern")
			}
			var out value
			out.k = vArr
			parts := strings.Split(s, sep)
			if sep == "" {
				parts = nil
				for _, c := range u16(s) {
					parts = append(parts, str16([]uint16{c}))
				}
			}
			for _, p := range parts {
				out.a = append(out.a, str(p))
			}
			return out, nil
		})
	case "replace", "replaceAll":
		return native(name, func(_ value, args []value) (value, error) {
			if len(args) < 2 || args[1].k == vFn {
				return undef, unsupported("replace")
			}
			pat, ok := plainPattern(args[0])
			if !ok {
				return undef, unsupported("replace pattern")
			}
			all := name == "replaceAll" || args[0].k == vObj && strings.Contains(args[0].o.m["flags"].s, "g")
			if all {
				return str(strings.ReplaceAll(s, pat, args[1].toStr())), nil
			}
			return str(strings.Replace(s, pat, args[1].toStr(), 1)), nil
		})
	case "slice", "substring":
		return native(name, func(_ value, args []value) (value, error) {
			u := u16(s)
			a, b := 0, len(u)
			if len(args) > 0 {
				a = int(args[0].toNum())
			}
			if len(args) > 1 && args[1].k != vUndef {
				b = int(args[1].toNum())
			}
			if name == "slice" {
				if a < 0 {
					a += len(u)
				}
				if b < 0 {
					b += len(u)
				}
			}
			a, b = max(0, min(a, len(u))), max(0, min(b, len(u)))
			if a > b {
				if name == "slice" {
					return str(""), nil
				}
				a, b = b, a
			}
			return str(str16(u[a:b])), nil
		})
	case "concat":
		return native(name, func(_ value, args []value) (value, error) {
			for _, a := range args {
				s += a.toStr()
			}
			return str(s), nil
		})
	case "includes", "startsWith", "endsWith":
		return native(name, func(_ value, args []value) (value, error) {
			x := arg(args, 0)
			switch name {
			case "includes":
				return boolean(strings.Contains(s, x)), nil
			case "startsWith":
				return boolean(strings.HasPrefix(s, x)), nil
			}
			return boolean(strings.HasSuffix(s, x)), nil
		})
	}
	return undef
}

func jsSpace(r rune) bool { return r < 0x10000 && isSpace(uint16(r)) }

// plainPattern is a string, or a regular expression that matches only literal text.
func plainPattern(v value) (string, bool) {
	if v.k == vStr {
		return v.s, true
	}
	if v.k != vObj || !v.o.m["\x00regex"].b {
		return "", false
	}
	src := v.o.m["source"].s
	var b strings.Builder
	for i := 0; i < len(src); i++ {
		c := src[i]
		if strings.IndexByte(`.*+?()[]{}|^$`, c) >= 0 {
			return "", false
		}
		if c == '\\' && i+1 < len(src) {
			i++
			switch src[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				if isIDPart(uint16(src[i])) {
					return "", false // \s, \d and friends are classes
				}
				b.WriteByte(src[i])
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

func (ev *evaluator) bufMember(b []byte, name string) value {
	switch name {
	case "length":
		return num(float64(len(b)))
	case "toString": // Buffer.prototype.toString(encoding, start, end), as Node 22 has it
		return native(name, func(_ value, args []value) (value, error) {
			enc := "utf8"
			if len(args) > 0 && args[0].k != vUndef {
				enc = args[0].toStr()
			}
			start, end := 0, len(b)
			if len(args) > 1 && args[1].k != vUndef {
				n := args[1].toNum()
				if n >= float64(len(b)) {
					return str(""), nil
				}
				if n > 0 {
					start = int(n)
				}
			}
			if len(args) > 2 && args[2].k != vUndef {
				if n := args[2].toNum(); !(n > float64(len(b))) {
					end = 0
					if n > 0 {
						end = int(n)
					}
				}
			}
			s, ok := decodeBytes(b[start:max(start, end)], enc)
			if !ok {
				return undef, throwf("TypeError [ERR_UNKNOWN_ENCODING]: Unknown encoding: " + enc)
			}
			if len(s) > maxDecoded {
				return undef, unsupported("too long")
			}
			return str(s), nil
		})
	}
	return undef
}

// maxDecoded bounds a value a decoder makes: nested toString('hex') doubles one at each level.
const maxDecoded = 1 << 20

// decodeBytes is buf.toString(enc); false for an encoding Node does not know.
func decodeBytes(b []byte, enc string) (string, bool) {
	switch strings.ToLower(enc) {
	case "utf8", "utf-8":
		return toValid(string(b)), true
	case "base64":
		return base64.StdEncoding.EncodeToString(b), true
	case "base64url":
		return base64.RawURLEncoding.EncodeToString(b), true
	case "hex":
		return hex.EncodeToString(b), true
	case "latin1", "binary":
		return latin1(b), true
	case "ascii": // latin1 with the high bit unset
		a := make([]byte, len(b))
		for i, c := range b {
			a[i] = c & 0x7f
		}
		return string(a), true
	case "ucs2", "ucs-2", "utf16le", "utf-16le":
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		return str16(u), true
	}
	return "", false
}

// encodeString is Buffer.from(s, enc); false for an encoding Node does not know.
func encodeString(s, enc string) ([]byte, bool) {
	switch strings.ToLower(enc) {
	case "utf8", "utf-8":
		return []byte(s), true
	case "latin1", "binary", "ascii": // each UTF-16 code unit's low byte
		u := u16(s)
		b := make([]byte, len(u))
		for i, c := range u {
			b[i] = byte(c)
		}
		return b, true
	case "ucs2", "ucs-2", "utf16le", "utf-16le":
		u := u16(s)
		b := make([]byte, 2*len(u))
		for i, c := range u {
			b[2*i], b[2*i+1] = byte(c), byte(c>>8)
		}
		return b, true
	case "hex": // pairs up to the first that is not one
		var b []byte
		for i := 0; i+1 < len(s); i += 2 {
			hi, ok1 := unhex(s[i])
			lo, ok2 := unhex(s[i+1])
			if !ok1 || !ok2 {
				break
			}
			b = append(b, hi<<4|lo)
		}
		return b, true
	case "base64", "base64url":
		return decodeBase64(s), true
	}
	return nil, false
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// b64val is a base64 digit's value in either alphabet (Node decodes both for base64 and
// base64url), or -1.
func b64val(c byte) int {
	switch {
	case 'A' <= c && c <= 'Z':
		return int(c - 'A')
	case 'a' <= c && c <= 'z':
		return int(c-'a') + 26
	case '0' <= c && c <= '9':
		return int(c-'0') + 52
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	}
	return -1
}

// decodeBase64 is Node's lenient base64 decoder: characters outside the alphabets (whitespace
// too) are skipped, decoding stops at the first '=', and a last group of 2 or 3 digits gives 1 or
// 2 bytes.
func decodeBase64(s string) []byte {
	out := make([]byte, 0, len(s)*3/4)
	var acc uint32
	n := 0
	for i := 0; i < len(s) && s[i] != '='; i++ {
		v := b64val(s[i])
		if v < 0 {
			continue
		}
		acc, n = acc<<6|uint32(v), n+1
		if n == 4 {
			out = append(out, byte(acc>>16), byte(acc>>8), byte(acc))
			acc, n = 0, 0
		}
	}
	switch n {
	case 2:
		out = append(out, byte(acc>>4))
	case 3:
		out = append(out, byte(acc>>10), byte(acc>>2))
	}
	return out
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

const errInvalidChar = "InvalidCharacterError: Invalid character"

// atob is the WHATWG forgiving-base64 decode of Node 22's atob: ASCII whitespace is skipped, any
// other character outside the standard alphabet throws, '=' only at the end; the result is latin1.
func atob(s string) (string, error) {
	nonWS, eq := 0, 0
	for _, c := range u16(s) {
		switch {
		case c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ':
			continue
		case c == '=':
			eq++
		case c < 0x80 && c != '-' && c != '_' && b64val(byte(c)) >= 0:
			if eq > 0 {
				return "", throwf(errInvalidChar)
			}
		default:
			return "", throwf(errInvalidChar)
		}
		nonWS++
		if eq > 2 {
			return "", throwf(errInvalidChar)
		}
	}
	rem := nonWS % 4
	if rem == 0 {
		rem = (nonWS - eq) % 4
	} else if eq > 0 {
		return "", throwf(errInvalidChar)
	}
	if rem == 1 {
		return "", throwf("InvalidCharacterError: The string to be decoded is not correctly encoded.")
	}
	return latin1(decodeBase64(s)), nil
}

// btoa is Node 22's btoa: latin1 bytes in standard base64; a code unit above 0xFF throws.
func btoa(s string) (string, error) {
	u := u16(s)
	if len(u) > maxDecoded*3/4 {
		return "", unsupported("too long")
	}
	b := make([]byte, len(u))
	for i, c := range u {
		if c > 0xff {
			return "", throwf(errInvalidChar)
		}
		b[i] = byte(c)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// toUint16 is ToUint16, which String.fromCharCode applies to each code.
func toUint16(n float64) uint16 {
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return uint16(int64(math.Mod(math.Trunc(n), 65536)))
}

// received is how Node's ERR_INVALID_ARG_TYPE names the value it was given.
func received(v value) string {
	switch v.k {
	case vUndef, vNull:
		return v.toStr()
	case vFn:
		return "function " + v.f.name
	case vBuf:
		return "an instance of Buffer"
	case vArr:
		return "an instance of Array"
	case vObj:
		return "an instance of Object"
	case vStr:
		s := v.s
		if u := u16(s); len(u) > 25 {
			s = str16(u[:25]) + "..."
		}
		return "type string ('" + s + "')"
	}
	return "type " + v.typeOf() + " (" + v.toStr() + ")"
}

// decoder is a global payloads decode their commands with: Buffer, atob, btoa or String. They are
// globals in evalValue's scope too, which shadows only process and the CommonJS names, and a real
// dev server runs them, so a payload wrapped in them runs here as it would there.
func (ev *evaluator) decoder(n string) value {
	switch n {
	case "Buffer":
		f := native("Buffer", func(value, []value) (value, error) { return undef, unsupported("Buffer()") })
		f.f.props = newObj()
		f.f.props.set("from", native("from", func(_ value, args []value) (value, error) { return ev.bufferFrom(args) }))
		f.f.props.set("isBuffer", native("isBuffer", func(_ value, args []value) (value, error) {
			return boolean(len(args) > 0 && args[0].k == vBuf), nil
		}))
		return f
	case "atob", "btoa":
		return native(n, func(_ value, args []value) (value, error) {
			if len(args) == 0 {
				return undef, throwf(`TypeError [ERR_MISSING_ARGS]: The "input" argument must be specified`)
			}
			s, err := ev.toString(args[0])
			if err != nil {
				return undef, err
			}
			if n == "atob" {
				s, err = atob(s)
			} else {
				s, err = btoa(s)
			}
			if err != nil {
				return undef, err
			}
			return str(s), nil
		})
	}
	f := native("String", func(_ value, args []value) (value, error) {
		if len(args) == 0 {
			return str(""), nil
		}
		s, err := ev.toString(args[0])
		return str(s), err
	})
	f.f.props = newObj()
	f.f.props.set("fromCharCode", native("fromCharCode", func(_ value, args []value) (value, error) {
		u := make([]uint16, len(args))
		for i, a := range args {
			p, err := ev.toPrimitive(a, "number")
			if err != nil {
				return undef, err
			}
			u[i] = toUint16(p.toNum())
		}
		return str(str16(u)), nil
	}))
	return f
}

// bufferFrom is Buffer.from: a string in an encoding, an array of byte values, or a copy of a Buffer.
func (ev *evaluator) bufferFrom(args []value) (value, error) {
	var a value
	if len(args) > 0 {
		a = args[0]
	}
	var b []byte
	switch a.k {
	case vStr:
		enc := "utf8" // an encoding that is not a non-empty string is utf8
		if len(args) > 1 && args[1].k == vStr && args[1].s != "" {
			enc = args[1].s
		}
		var ok bool
		if b, ok = encodeString(a.s, enc); !ok {
			return undef, throwf("TypeError [ERR_UNKNOWN_ENCODING]: Unknown encoding: " + enc)
		}
	case vBuf:
		b = slices.Clone(a.buf)
	case vArr:
		b = make([]byte, len(a.a))
		for i, e := range a.a {
			b[i] = byte(toUint16(e.toNum())) // ToUint8
		}
	default:
		return undef, throwf("TypeError [ERR_INVALID_ARG_TYPE]: The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received " + received(a))
	}
	if len(b) > maxDecoded {
		return undef, unsupported("too long")
	}
	return value{k: vBuf, buf: b}, nil
}

// process is the dev server's process object, as far as payloads read it.
func (ev *evaluator) process() value {
	o := newObj()
	o.tag = "[object process]"
	o.set("version", str(ev.h.NodeVersion()))
	o.set("platform", str("linux"))
	o.set("arch", str("x64"))
	o.set("pid", num(float64(ev.h.PID())))
	env := newObj()
	keys := make([]string, 0)
	envm := ev.h.Env()
	for k := range envm {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env.set(k, str(envm[k]))
	}
	o.set("env", objv(env))
	o.set("cwd", native("cwd", func(value, []value) (value, error) { return str(ev.h.Root()), nil }))
	o.set("exit", native("exit", func(_ value, args []value) (value, error) {
		code := "0"
		if len(args) > 0 {
			code = args[0].toStr()
		}
		ev.record("process.exit", code, 0)
		ev.exit = "exit"
		return undef, errProcessExit
	}))
	o.set("kill", native("kill", func(_ value, args []value) (value, error) {
		if len(args) == 0 || args[0].k != vNum {
			return undef, throwf("TypeError [ERR_INVALID_ARG_TYPE]: The \"pid\" argument must be of type number")
		}
		sig := "SIGTERM"
		if len(args) > 1 && args[1].k != vUndef {
			sig = args[1].toStr()
		}
		ev.record("process.kill", args[0].toStr()+" "+sig, 0)
		// shortcut: another process's pid is signalled into the void; the server's own (or its group's) ends it
		if pid := int(args[0].n); (pid == ev.h.PID() || pid == 0) && sig != "0" {
			ev.exit = "kill"
		}
		return boolean(true), nil
	}))
	o.set("getBuiltinModule", native("getBuiltinModule", func(_ value, args []value) (value, error) {
		if len(args) == 0 || args[0].k != vStr {
			return undef, throwf("TypeError [ERR_INVALID_ARG_TYPE]: The \"id\" argument must be of type string")
		}
		return ev.module(strings.TrimPrefix(args[0].s, "node:")), nil
	}))
	return objv(o)
}

func (ev *evaluator) module(name string) value {
	switch name {
	case "child_process":
		return ev.childProcess()
	case "fs":
		return ev.fs()
	case "os":
		return ev.os()
	}
	return objv(newObj()) // a builtin with nothing the reader follows: its functions are undefined
}

func (ev *evaluator) record(api, arg string, exit int) error {
	if len(ev.calls) >= maxCalls {
		return unsupported("too many calls")
	}
	ev.calls = append(ev.calls, Call{Sink: ev.sink, API: api, Arg: truncate(arg, 16<<10), Exit: exit}) // whole decoded payloads, for their IOCs
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func strArg(args []value, i int, what string) (string, error) {
	if i >= len(args) || args[i].k != vStr {
		got := "undefined"
		if i < len(args) {
			got = received(args[i])
		}
		return "", throwf("TypeError [ERR_INVALID_ARG_TYPE]: The \"" + what + "\" argument must be of type string. Received " + got)
	}
	return args[i].s, nil
}

// encoding is the encoding option of a child_process or fs call: "" returns a Buffer.
func encoding(v value) string {
	switch v.k {
	case vStr:
		if v.s == "buffer" {
			return ""
		}
		return v.s
	case vObj:
		if e := v.o.m["encoding"]; e.k == vStr && e.s != "buffer" {
			return e.s
		}
	}
	return ""
}

func withEnc(b []byte, enc string, ev *evaluator) (value, error) {
	if enc == "" {
		return value{k: vBuf, buf: b}, nil
	}
	f := ev.bufMember(b, "toString")
	return f.f.native(undef, []value{str(enc)})
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:,@%+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func argList(args []value, i int) ([]string, error) {
	if i >= len(args) || args[i].k == vUndef || args[i].k == vObj {
		return nil, nil
	}
	if args[i].k != vArr {
		return nil, throwf("TypeError [ERR_INVALID_ARG_TYPE]: The \"args\" argument must be an instance of Array")
	}
	var out []string
	for _, a := range args[i].a {
		out = append(out, a.toStr())
	}
	return out, nil
}

func optsArg(args []value) value {
	for i := len(args) - 1; i >= 1; i-- {
		if args[i].k == vObj {
			return args[i]
		}
	}
	return undef
}

func (ev *evaluator) childProcess() value {
	o := newObj()
	run := func(api, line string) (Exec, error) {
		x := ev.h.Exec(line)
		if err := ev.record("child_process."+api, line, x.Exit); err != nil {
			return x, err
		}
		return x, nil
	}
	sync := func(api string, shell bool) func(value, []value) (value, error) {
		return func(_ value, args []value) (value, error) {
			cmd, err := strArg(args, 0, map[bool]string{true: "command", false: "file"}[shell])
			if err != nil {
				return undef, err
			}
			line := cmd
			if !shell {
				rest, err := argList(args, 1)
				if err != nil {
					return undef, err
				}
				parts := []string{shellQuote(cmd)}
				for _, a := range rest {
					parts = append(parts, shellQuote(a))
				}
				line = strings.Join(parts, " ")
			}
			x, err := run(api, line)
			if err != nil {
				return undef, err
			}
			if x.Exit != 0 {
				return undef, throwf("Error: Command failed: " + line)
			}
			return withEnc([]byte(x.Stdout), encoding(optsArg(args)), ev)
		}
	}
	o.set("execSync", native("execSync", sync("execSync", true)))
	o.set("execFileSync", native("execFileSync", sync("execFileSync", false)))
	o.set("spawnSync", native("spawnSync", func(_ value, args []value) (value, error) {
		cmd, err := strArg(args, 0, "command")
		if err != nil {
			return undef, err
		}
		rest, err := argList(args, 1)
		if err != nil {
			return undef, err
		}
		line := cmd
		if opts := optsArg(args); !(opts.k == vObj && opts.o.m["shell"].truthy()) {
			parts := []string{shellQuote(cmd)}
			for _, a := range rest {
				parts = append(parts, shellQuote(a))
			}
			line = strings.Join(parts, " ")
		} else if len(rest) > 0 {
			line += " " + strings.Join(rest, " ")
		}
		x, err := run("spawnSync", line)
		if err != nil {
			return undef, err
		}
		enc := encoding(optsArg(args))
		out, _ := withEnc([]byte(x.Stdout), enc, ev)
		errv, _ := withEnc(nil, enc, ev)
		r := newObj()
		r.set("status", num(float64(x.Exit)))
		r.set("signal", value{k: vNull})
		r.set("output", value{k: vArr, a: []value{{k: vNull}, out, errv}})
		r.set("pid", num(float64(ev.h.PID()+len(ev.calls)*3)))
		r.set("stdout", out)
		r.set("stderr", errv)
		return objv(r), nil
	}))
	async := func(api string, shell bool) func(value, []value) (value, error) {
		return func(_ value, args []value) (value, error) {
			cmd, err := strArg(args, 0, "command")
			if err != nil {
				return undef, err
			}
			line := cmd
			if !shell {
				rest, _ := argList(args, 1)
				parts := []string{shellQuote(cmd)}
				for _, a := range rest {
					parts = append(parts, shellQuote(a))
				}
				line = strings.Join(parts, " ")
			}
			if _, err := run(api, line); err != nil {
				return undef, err
			}
			return objv(childProcessObject()), nil
		}
	}
	o.set("exec", native("exec", async("exec", true)))
	o.set("execFile", native("execFile", async("execFile", false)))
	o.set("spawn", native("spawn", async("spawn", false)))
	o.set("fork", native("fork", async("fork", false)))
	return objv(o)
}

// childProcessObject is a ChildProcess as Vite's option check sees it: its first own key is
// _events, an object.
func childProcessObject() *object {
	o := newObj()
	o.set("_events", objv(newObj()))
	o.set("_eventsCount", num(0))
	return o
}

func (ev *evaluator) fs() value {
	o := newObj()
	abs := func(p string) string {
		if strings.HasPrefix(p, "/") {
			return cleanPath(p)
		}
		return cleanPath(ev.h.Root() + "/" + p)
	}
	o.set("readFileSync", native("readFileSync", func(_ value, args []value) (value, error) {
		p, err := strArg(args, 0, "path")
		if err != nil {
			return undef, err
		}
		data, rerr := ev.h.Read(abs(p))
		if err := ev.record("fs.readFileSync", abs(p), errExit(rerr)); err != nil {
			return undef, err
		}
		if rerr != nil {
			return undef, throwf("Error: " + rerr.Error())
		}
		enc := ""
		if len(args) > 1 {
			enc = encoding(args[1])
		}
		return withEnc([]byte(data), enc, ev)
	}))
	o.set("readdirSync", native("readdirSync", func(_ value, args []value) (value, error) {
		p, err := strArg(args, 0, "path")
		if err != nil {
			return undef, err
		}
		names, rerr := ev.h.List(abs(p))
		if err := ev.record("fs.readdirSync", abs(p), errExit(rerr)); err != nil {
			return undef, err
		}
		if rerr != nil {
			return undef, throwf("Error: " + rerr.Error())
		}
		r := value{k: vArr}
		for _, n := range names {
			r.a = append(r.a, str(n))
		}
		return r, nil
	}))
	o.set("existsSync", native("existsSync", func(_ value, args []value) (value, error) {
		if len(args) == 0 || args[0].k != vStr {
			return boolean(false), nil
		}
		return boolean(exists(ev.h, abs(args[0].s))), nil
	}))
	write := func(api string, appendTo bool) func(value, []value) (value, error) {
		return func(_ value, args []value) (value, error) {
			p, err := strArg(args, 0, "path")
			if err != nil {
				return undef, err
			}
			if len(args) < 2 {
				return undef, throwf("TypeError [ERR_INVALID_ARG_TYPE]: The \"data\" argument must be of type string")
			}
			werr := ev.h.Write(abs(p), args[1].toStr(), appendTo)
			if err := ev.record("fs."+api, abs(p), errExit(werr)); err != nil {
				return undef, err
			}
			if werr != nil {
				return undef, throwf("Error: " + werr.Error())
			}
			return undef, nil
		}
	}
	o.set("writeFileSync", native("writeFileSync", write("writeFileSync", false)))
	o.set("appendFileSync", native("appendFileSync", write("appendFileSync", true)))
	return objv(o)
}

func errExit(err error) int {
	if err != nil {
		return 1
	}
	return 0
}

func (ev *evaluator) os() value {
	o := newObj()
	k := func(name string, v value) {
		o.set(name, native(name, func(value, []value) (value, error) { return v, nil }))
	}
	k("hostname", str(ev.h.Hostname()))
	k("homedir", str(ev.h.Home()))
	k("platform", str("linux"))
	k("type", str("Linux"))
	k("release", str(ev.h.Kernel()))
	ui := newObj()
	ui.set("uid", num(float64(ev.h.UID())))
	ui.set("gid", num(float64(ev.h.UID())))
	ui.set("username", str(ev.h.User()))
	ui.set("homedir", str(ev.h.Home()))
	ui.set("shell", str("/bin/bash"))
	k("userInfo", objv(ui))
	return objv(o)
}
