package vite

import (
	"crypto/sha256"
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
// valueOf where JavaScript calls them), arrays, + == != === !==, && || ?? and ?: (the side that
// does not run is passed as tokens), function expressions and arrow functions (rest parameters,
// spread arguments, arguments, .bind), and the Node calls exploits make (child_process, fs, os,
// zlib, through process.getBuiltinModule and Function tagged templates), and emulates their
// effects on the dev host. The decoders payloads wrap their commands in (Buffer.from and
// toString, atob, btoa, String.fromCharCode, zlib's inflate and gunzip) work as in Node, since a
// real dev server runs them. A function body runs its statements: var, let and const, return,
// blocks, if and else (the branch that does not run is passed as tokens), try, catch and finally,
// throw, assignments (=, +=, ||=, &&=, ??=) to locals and to global properties, which persist for
// the process (globals.go), and delete of a global; a body built at run time (Function or new
// Function) is recorded as a call, and so are the code given to eval and the text zlib inflates.
// An array reads by index and the global object by a computed name. Anything else (other computed
// member names, eval itself, loops, method bodies, this) is "unsupported": Vite answers it as an
// options value that threw.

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
	ref *gref // an array or object read from a global
	// quasi marks the strings array a tagged template gives its tag (Function`...`): the reader
	// cannot tell it from a run-time array by its shape.
	quasi bool
}

type object struct {
	keys  []string
	m     map[string]value
	proto *object // set by a __proto__: property
	tag   string  // String(o) when it is not "[object Object]"
	// host marks an object the reader makes for one of Node's (process, a builtin module): Node's
	// has more than the reader's. node names the functions Node's has; nil means the reader does
	// not know them (a module it does not follow), so a call of any missing one is unsupported.
	host bool
	node map[string]bool
}

// hostObj is a host object with Node's function names node.
func hostObj(node map[string]bool) *object {
	o := newObj()
	o.host, o.node = true, node
	return o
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

// set adds or changes a property.
func (o *object) set(k string, v value) {
	if _, ok := o.m[k]; !ok {
		o.keys = slices.Insert(o.keys, keyPos(o.keys, k), k)
	}
	o.m[k] = v
}

// keyPos is where a new key k goes in keys, in JavaScript's own-key order: array indexes first,
// ascending, then the other names as they were added.
func keyPos(keys []string, k string) int {
	n, ok := arrayIndex(k)
	if !ok {
		return len(keys)
	}
	return sort.Search(len(keys), func(i int) bool { m, ok := arrayIndex(keys[i]); return !ok || m > n })
}

// arrayIndex is k as an array index: the canonical decimal form of an integer below 2^32-1.
func arrayIndex(k string) (uint64, bool) {
	n, err := strconv.ParseUint(k, 10, 32)
	return n, err == nil && n < math.MaxUint32 && strconv.FormatUint(n, 10) == k
}

type fn struct {
	name       string
	body       []token // the token list a function is in: its body is body[start:end]
	start, end int
	match      []int32 // body's brackets (brackets)
	src        string  // a Function's text
	built      bool    // made by the Function constructor
	native     func(this value, args []value) (value, error)
	props      *object // a native function's own properties: Buffer.from, String.fromCharCode
	params     []string
	rest       string // the rest parameter (...r)
	arrow      bool   // no arguments of its own
	expr       bool   // an arrow function whose body is an expression
	global     bool   // made in a Function body: process and the rest are the real globals
	scope      *scope // the variables it closes over
}

// scope is the variables of a running function, and the scope it was made in.
type scope struct {
	vars  map[string]value
	up    *scope
	depth int
}

var undef = value{}

func str(s string) value   { return value{k: vStr, s: s} }
func num(n float64) value  { return value{k: vNum, n: n} }
func boolean(b bool) value { return value{k: vBool, b: b} }
func objv(o *object) value { return value{k: vObj, o: o} }
func native(name string, f func(this value, args []value) (value, error)) value {
	return value{k: vFn, f: &fn{name: name, native: f}}
}

// jsErr is a thrown error; unsupported marks a construct the reader will not follow, parse a
// syntax error the reader's parser found while it ran the code.
type jsErr struct {
	msg         string
	unsupported bool
	parse       bool
	val         *value // what a throw statement threw
}

func (e *jsErr) Error() string { return e.msg }

func throwf(msg string) error       { return &jsErr{msg: msg} }
func unsupported(what string) error { return &jsErr{msg: what, unsupported: true} }

// syntaxErr is a syntax error the parser finds as it runs a body. Node parses a body whole before
// any of it runs, so such an error never reaches a catch there: it is the reader's (a construct it
// does not parse, such as < inside brackets), and a catch does not take it.
func syntaxErr(msg string) error { return &jsErr{msg: msg, parse: true} }

// caught is err as a catch clause takes it: an error thrown in JavaScript, not a construct the
// reader does not follow (nor a syntax error its parser found, nor process.exit, nor a bound).
func caught(err error) (*jsErr, bool) {
	var e *jsErr
	return e, errors.As(err, &e) && !e.unsupported && !e.parse
}

// value is the error a catch binds: what a throw threw, or an Error object whose String is the
// message as Node prints it. Its name and message are not enumerable, as in Node; its code is.
func (e *jsErr) value() value {
	if e.val != nil {
		return *e.val
	}
	o := newObj()
	o.tag = e.msg
	name, text, ok := strings.Cut(e.msg, ": ")
	if !ok {
		name, text = e.msg, ""
	}
	if n, code, ok := strings.Cut(name, " ["); ok {
		name = n
		o.set("code", str(strings.TrimSuffix(code, "]")))
	}
	o.m["name"], o.m["message"] = str(name), str(text)
	return objv(o)
}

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
	case vArr: // shortcut: past maxDecoded the text stops (joinValues); the evaluator's join is the bounded path
		s, _, _ := joinValues(v.a, ",", func(e value) (string, error) { return e.toStr(), nil })
		return s
	case vBuf:
		return toValid(string(v.buf))
	case vFn:
		switch {
		case v.f.built: // V8 keeps a Function's source
			return "function anonymous(\n) {\n" + v.f.src + "\n}"
		case v.f.native == nil: // shortcut: a function expression's text is not kept
			return "function " + v.f.name + "() {}"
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
	API  string `json:"api"`  // e.g. child_process.execSync; Function: a body built at run time; eval: its code
	Arg  string `json:"arg"`
	Exit int    `json:"exit"`
	Sum  string `json:"sha256,omitempty"` // the SHA-256 of the whole argument, when Arg is cut
	// Store marks a Function body that only stores literals in globals (storeOnly): a chunk of
	// an upload. Its text is data until a later body runs it.
	Store bool `json:"store,omitempty"`
}

// evaluator reads one options expression.
type evaluator struct {
	h      Host
	sink   string
	calls  []Call
	steps  int
	funcs  int  // the Function bodies recorded in calls
	nfx    int  // the other calls (effects) recorded in calls
	global bool // inside a Function body: process and the rest are the real globals
	vars   map[string]value
	up     *scope   // the scopes the running function closes over
	depth  int      // the calls running now, one in another
	exit   string   // "exit": process.exit() ended the process mid-request; "kill": it signalled itself
	g      *globals // the process's global properties
}

// local finds the variable n: in the running function, then in the scopes it closes over. It
// answers the map that holds it.
func (ev *evaluator) local(n string) (map[string]value, bool) {
	if _, ok := ev.vars[n]; ok {
		return ev.vars, true
	}
	for s := ev.up; s != nil; s = s.up {
		if _, ok := s.vars[n]; ok {
			return s.vars, true
		}
	}
	return nil, false
}

// store is the process's global properties: an empty set when none was given.
func (ev *evaluator) store() *globals {
	if ev.g == nil {
		ev.g = newGlobals(&State{}, MaxGlobalCost)
	}
	return ev.g
}

// store is the dev server's global properties, with this request's bounds.
func (c *run) store() *globals {
	if c.g == nil {
		c.g = newGlobals(c.st, MaxGlobalCost)
	}
	return c.g
}

// errProcessExit stops an evaluation: the process is gone.
var errProcessExit = unsupported("process.exit")

// maxCalls bounds the effects (commands, file reads) one evaluation records, maxFuncs the
// Function bodies it builds at run time, the code it gives eval and the texts zlib inflates: each
// bound has its own count. maxDepth bounds the calls that run one in another, and the functions
// made one in another: a function that calls itself ends there.
const maxSteps, maxCalls, maxFuncs, maxDepth = 4000, 8, 8, 32

func (ev *evaluator) step() error {
	ev.steps++
	if ev.steps > maxSteps {
		return unsupported("too long")
	}
	return nil
}

// parser walks a token list. A block's parser walks a part of its function's list: ts ends where
// the block does, and indexes stay those of the whole list, so they share match.
type parser struct {
	ts    []token
	i     int
	ev    *evaluator
	match []int32 // brackets(ts), found when first needed
}

// close is the index of the bracket that closes the one at i, or -1 when it does not close in ts.
func (p *parser) close(i int) int {
	p.brackets()
	if i < 0 || i >= len(p.ts) {
		return -1
	}
	if j := int(p.match[i]); j > i && j < len(p.ts) {
		return j
	}
	return -1
}

// brackets finds the matching brackets of p's token list once, a step for each 64 tokens.
func (p *parser) brackets() {
	if p.match == nil {
		p.match = brackets(p.ts)
		if p.ev != nil {
			p.ev.steps += len(p.ts) >> 6
		}
	}
}

// brackets gives each ( [ { in ts the index of the bracket that closes it, and each closer the
// index of its opener; -1 for a bracket that does not match.
func brackets(ts []token) []int32 {
	m := make([]int32, len(ts))
	var open []int32
	for i, t := range ts {
		m[i] = -1
		if t.kind != tPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			open = append(open, int32(i))
		case ")", "]", "}":
			if n := len(open); n > 0 && pairs(ts[open[n-1]].text, t.text) {
				m[open[n-1]], m[i] = int32(i), open[n-1]
				open = open[:n-1]
			}
		}
	}
	return m
}

func pairs(open, close string) bool {
	return open == "(" && close == ")" || open == "[" && close == "]" || open == "{" && close == "}"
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
		return undef, syntaxErr("SyntaxError")
	}
	return v, nil
}

// expr is an expression: an arrow function, an assignment, or a conditional one. An assignment is
// a step, as an operand is, so a chain (a=a=...=1) and a body that runs many times stay in
// maxSteps.
func (p *parser) expr() (value, error) {
	if f, ok, err := p.arrow(); ok || err != nil {
		return f, err
	}
	if at := p.target(); at >= 0 {
		if err := p.ev.step(); err != nil {
			return undef, err
		}
		return p.assign(at)
	}
	return p.conditional()
}

// conditional is c ? a : b; the branch that does not run is passed as tokens.
func (p *parser) conditional() (value, error) {
	c, err := p.logical()
	if err != nil || !p.eat("?") {
		return c, err
	}
	if !c.truthy() {
		if err := p.skipExpr(skipThen); err != nil {
			return undef, err
		}
		if !p.eat(":") {
			return undef, syntaxErr("SyntaxError: Unexpected token")
		}
		return p.expr()
	}
	v, err := p.expr()
	if err != nil {
		return undef, err
	}
	if !p.eat(":") {
		return undef, syntaxErr("SyntaxError: Unexpected token")
	}
	return v, p.skipExpr(skipElse)
}

// sequence is an expression with the comma operator: each part runs, the last is the value.
func (p *parser) sequence() (value, error) {
	v, err := p.expr()
	for err == nil && p.eat(",") {
		v, err = p.expr()
	}
	return v, err
}

// ended passes the end of a statement: a semicolon, the end of the body, or a line break before
// a token that cannot go on with the expression (automatic semicolon insertion). False when other
// code follows: an operator the reader does not know (< in) after a line break goes on with the
// statement, as in JavaScript.
func (p *parser) ended() bool {
	return p.eat(";") || p.peek().kind == tEOF || p.peek().nl && !continues(p.peek())
}

// logical is a || b and a ?? b, then and: the right side runs only when JavaScript runs it.
func (p *parser) logical() (value, error) {
	v, err := p.and()
	for err == nil && (p.is("||") || p.is("??")) {
		take := !v.truthy()
		if p.peek().text == "??" {
			take = v.k == vUndef || v.k == vNull
		}
		p.i++
		if take {
			v, err = p.and()
		} else {
			err = p.skipExpr(skipOr)
		}
	}
	return v, err
}

// and is a && b; the right side runs only when a is truthy.
func (p *parser) and() (value, error) {
	v, err := p.equality()
	for err == nil && p.eat("&&") {
		if v.truthy() {
			v, err = p.equality()
		} else {
			err = p.skipExpr(skipAnd)
		}
	}
	return v, err
}

// equality is == != === !==.
func (p *parser) equality() (value, error) {
	v, err := p.additive()
	for err == nil && (p.is("===") || p.is("!==") || p.is("==") || p.is("!=")) {
		op := p.peek().text
		p.i++
		var r value
		if r, err = p.additive(); err != nil {
			break
		}
		eq := strictEq(v, r)
		if op == "==" || op == "!=" {
			eq, err = p.ev.looseEq(v, r)
		}
		v = boolean(eq == (op == "===" || op == "=="))
	}
	return v, err
}

// strictEq is a === b. An object, a function, an array or a Buffer equals only itself: an array or
// an object read from a global is the same one when the same global holds it (the reader copies
// them; shortcut: two copies of one local array are not equal).
func strictEq(a, b value) bool {
	if a.k != b.k {
		return false
	}
	switch a.k {
	case vUndef, vNull:
		return true
	case vBool:
		return a.b == b.b
	case vNum:
		return a.n == b.n
	case vStr:
		return a.s == b.s
	case vFn:
		return a.f == b.f
	}
	if a.ref != nil || b.ref != nil {
		return a.ref != nil && b.ref != nil && a.ref.g == b.ref.g
	}
	switch a.k {
	case vObj: // the reader makes the global object and process again at each read
		return a.o == b.o || a.o.tag == b.o.tag && (a.o.tag == globalTag || a.o.tag == "[object process]")
	case vArr:
		return len(a.a) > 0 && len(a.a) == len(b.a) && &a.a[0] == &b.a[0]
	case vBuf:
		return len(a.buf) > 0 && len(a.buf) == len(b.buf) && &a.buf[0] == &b.buf[0]
	}
	return false
}

// looseEq is a == b (IsLooselyEqual): null and undefined equal each other and nothing else, a
// boolean is a number, a number and a string compare as numbers, and an object is its primitive
// value.
func (ev *evaluator) looseEq(a, b value) (bool, error) {
	nullish := func(v value) bool { return v.k == vUndef || v.k == vNull }
	prim := func(v value) (value, error) {
		p, err := ev.toPrimitive(v, "default")
		if p.k >= vObj { // a Buffer or a function: its String
			p = str(p.toStr())
		}
		return p, err
	}
	var err error
	for range 6 { // each turn makes one side a primitive or a number
		switch {
		case a.k == b.k:
			return strictEq(a, b), nil
		case nullish(a) || nullish(b):
			return nullish(a) && nullish(b), nil
		case a.k >= vObj && b.k >= vObj:
			return false, nil
		case a.k == vBool:
			a = num(a.toNum())
		case b.k == vBool:
			b = num(b.toNum())
		case a.k >= vObj:
			a, err = prim(a)
		case b.k >= vObj:
			b, err = prim(b)
		default: // a number and a string
			return a.toNum() == b.toNum(), nil
		}
		if err != nil {
			return false, err
		}
	}
	return false, nil
}

// What skipExpr passes: the right side of || or ?? (skipOr) or of && (skipAnd), a ?: branch before
// its : (skipThen) or after it (skipElse, also an arrow function's expression body).
const (
	skipOr = iota
	skipAnd
	skipThen
	skipElse
)

// skipExpr passes an operand that does not run, as JavaScript skips it: up to what ends it outside
// brackets. A bracketed group is passed at once; each other token is a step.
func (p *parser) skipExpr(mode int) error {
	start, nest := p.i, 0
	for ; ; p.i++ {
		if err := p.ev.step(); err != nil {
			return err
		}
		t := p.peek()
		punct := t.kind == tPunct
		end := false
		switch {
		case punct && (t.text == "(" || t.text == "[" || t.text == "{"):
			e := p.close(p.i)
			if e < 0 {
				return syntaxErr("SyntaxError: Unexpected end of input")
			}
			p.i = e
			continue
		case t.kind == tEOF, punct && (t.text == ")" || t.text == "]" || t.text == "}" || t.text == "," || t.text == ";"):
			end = true
		case p.i > start && t.nl && !continues(t):
			end = true
		case punct && t.text == "?":
			if mode == skipOr || mode == skipAnd {
				end = true
			}
			nest++
		case punct && t.text == ":":
			if nest == 0 {
				end = true
			}
			nest--
		case punct && (t.text == "||" || t.text == "??"):
			end = mode == skipOr || mode == skipAnd
		case punct && t.text == "&&":
			end = mode == skipAnd
		}
		if end {
			if p.i == start {
				return syntaxErr("SyntaxError: Unexpected token")
			}
			return nil
		}
	}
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
		if op == "-" {
			v = num(v.toNum() - r.toNum())
		} else if v, err = p.ev.plus(v, r); err != nil {
			return undef, err
		}
	}
	return v, nil
}

// plus is v + r.
func (ev *evaluator) plus(v, r value) (value, error) {
	if v.k >= vObj || r.k >= vObj { // ToPrimitive: valueOf, then toString
		var err error
		if v, err = ev.toPrimitive(v, "default"); err != nil {
			return undef, err
		}
		if r, err = ev.toPrimitive(r, "default"); err != nil {
			return undef, err
		}
	}
	if v.k == vStr || r.k == vStr || v.k >= vObj || r.k >= vObj {
		a, b := v.toStr(), r.toStr()
		if len(a)+len(b) > maxDecoded { // x += x doubles it at each statement
			return undef, unsupported("too long")
		}
		return str(a + b), nil
	}
	return num(v.toNum() + r.toNum()), nil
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
		bare := p.peek().kind == tIdent // a name alone, with no member, index or call after it
		if n := p.i + 1; n < len(p.ts) {
			t := p.ts[n]
			bare = bare && t.kind != tTmpl && !(t.kind == tPunct && (t.text == "." || t.text == "?." || t.text == "[" || t.text == "("))
		}
		v, err := p.unary()
		if e, ok := caught(err); ok && bare && e.val == nil && strings.HasPrefix(e.msg, "ReferenceError: ") {
			return str("undefined"), nil // require, module, exports in a Function body: Node has none there
		}
		return str(v.typeOf()), err
	case p.eat("void"):
		_, err := p.unary()
		return undef, err
	case p.eat("delete"):
		return p.remove()
	}
	return p.postfix()
}

// remove runs a delete of a global property: delete globalThis.x, global.x, globalThis["x"], or
// a bare name (sloppy mode). A payload can delete its chunk array before it runs the joined code.
// The name goes, and gives its room in the session's bounds back; the value is true, also for a
// name that is not set. Other operands (a key of a global's array, a local variable, a host
// object) are not followed.
func (p *parser) remove() (value, error) {
	ev := p.ev
	t := p.peek()
	if t.kind != tIdent || reserved[t.text] {
		return undef, unsupported("delete")
	}
	if _, local := ev.local(t.text); local { // a var is not deleted: delete answers false
		return undef, unsupported("delete")
	}
	p.i++
	name := t.text
	if name == "globalThis" || name == "global" && ev.global {
		switch {
		case p.is(".") && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tIdent:
			name = p.ts[p.i+1].text
			p.i += 2
		case p.eat("["):
			k, err := p.expr()
			if err != nil {
				return undef, err
			}
			if !p.eat("]") {
				return undef, syntaxErr("SyntaxError")
			}
			if name, err = ev.toString(k); err != nil {
				return undef, err
			}
		default:
			return undef, unsupported("delete")
		}
	}
	if n := p.peek(); n.kind == tTmpl || n.kind == tPunct && (n.text == "." || n.text == "?." || n.text == "[" || n.text == "(") {
		return undef, unsupported("delete")
	}
	if builtinNames[name] || protoNames[name] {
		return undef, unsupported("delete")
	}
	ev.store().remove(name)
	return boolean(true), nil
}

func (p *parser) postfix() (value, error) {
	first, start := p.peek(), p.i
	v, err := p.primary()
	if err != nil {
		return v, err
	}
	var this value
	// callee is the expression so far as V8 names it in "x.y is not a function", "" when it is not
	// a plain name, member and call chain; member is the name of the last member read
	callee, member := "", ""
	if first.kind == tIdent && p.i == start+1 {
		callee = first.text
	}
	call := func(args []value) (value, error) {
		if v.k == vFn {
			return p.ev.call(v, this, args)
		}
		if this.k == vObj && this.o.host && member != "" && (this.o.node == nil || this.o.node[member]) {
			return undef, unsupported("host function " + member) // Node's has it: not followed
		}
		if callee == "" {
			return undef, unsupported("call of an expression that is not a function")
		}
		return undef, throwf("TypeError: " + callee + " is not a function")
	}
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
				return undef, syntaxErr("SyntaxError")
			}
			p.i++
			if t.text == "?." && (v.k == vUndef || v.k == vNull) {
				continue
			}
			this, member = v, n.text
			if callee != "" {
				callee += t.text + n.text
			}
			if v, err = p.ev.member(v, n.text); err != nil {
				return v, err
			}
		case t.kind == tPunct && t.text == "[":
			p.i++
			k, err := p.expr()
			if err != nil {
				return undef, err
			}
			if !p.eat("]") {
				return undef, syntaxErr("SyntaxError")
			}
			this, callee, member = v, "", ""
			if k.k == vStr {
				member = k.s
			}
			if v, err = p.ev.index(v, k); err != nil {
				return v, err
			}
		case t.kind == tPunct && t.text == "(":
			p.i++
			args, err := p.args(")")
			if err != nil {
				return undef, err
			}
			if v, err = call(args); err != nil {
				return v, err
			}
			this, member = undef, ""
			if callee != "" {
				callee += "(...)"
			}
		case t.kind == tTmpl:
			p.i++
			args, err := p.ev.tmplArgs(t)
			if err != nil {
				return undef, err
			}
			if v, err = call(args); err != nil {
				return v, err
			}
			this, callee, member = undef, "", ""
		default:
			return v, nil
		}
	}
}

func (p *parser) args(close string) ([]value, error) {
	var out []value
	for !p.eat(close) {
		if p.peek().kind == tEOF {
			return nil, syntaxErr("SyntaxError")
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
			return nil, syntaxErr("SyntaxError")
		}
	}
	return out, nil
}

// tmplArgs are a tagged template's arguments: the cooked strings array, then each expression.
func (ev *evaluator) tmplArgs(t token) ([]value, error) {
	strs := value{k: vArr, quasi: true}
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
			return undef, syntaxErr("SyntaxError")
		}
		return num(n), nil
	case tStr:
		if !t.ok {
			return undef, syntaxErr("SyntaxError: Invalid or unexpected token")
		}
		return str(t.val), nil
	case tTmpl:
		if !t.ok {
			return undef, syntaxErr("SyntaxError")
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
				if b.Len()+len(s) > maxDecoded { // `${s}${s}` doubles it, as += does
					return undef, unsupported("too long")
				}
				b.WriteString(s)
			}
		}
		return str(b.String()), nil
	case tRegex:
		return value{k: vObj, o: &object{keys: nil, m: map[string]value{"source": str(t.text), "flags": str(t.val), "\x00regex": boolean(true)}}}, nil
	case tIdent:
		switch t.text {
		case "new":
			return p.construct()
		case "function":
			return p.function()
		}
		return p.ev.ident(t.text)
	case tPunct:
		switch t.text {
		case "(":
			v, err := p.sequence()
			if err != nil {
				return v, err
			}
			if !p.eat(")") {
				return undef, syntaxErr("SyntaxError")
			}
			return v, nil
		case "{":
			return p.object()
		case "[":
			args, err := p.args("]")
			return value{k: vArr, a: args}, err
		}
	}
	return undef, syntaxErr("SyntaxError: Unexpected token")
}

// function is a function expression, after the function keyword: its name, its parameters and its
// body, which runs when it is called.
func (p *parser) function() (value, error) {
	if p.is("*") {
		return undef, unsupported("generator")
	}
	name := ""
	if t := p.peek(); t.kind == tIdent {
		if reserved[t.text] {
			return undef, syntaxErr("SyntaxError: Unexpected token '" + t.text + "'")
		}
		name = t.text
		p.i++
	}
	params, rest, err := p.params()
	if err != nil {
		return undef, err
	}
	end := p.close(p.i)
	if !p.is("{") || end < 0 {
		return undef, syntaxErr("SyntaxError: Unexpected token")
	}
	f, err := p.closure(name, params, rest, p.i+1, end, false, false)
	p.i = end + 1
	return f, err
}

// arrow makes an arrow function at p (x => ..., (a, ...r) => ..., () => {...}); ok is false when
// none starts at p. Its body runs when it is called.
func (p *parser) arrow() (value, bool, error) {
	t := p.peek()
	var params []string
	rest := ""
	switch {
	case t.kind == tIdent && !reserved[t.text] && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tPunct && p.ts[p.i+1].text == "=>":
		params = []string{t.text}
		p.i += 2
	case t.kind == tPunct && t.text == "(":
		end := p.close(p.i)
		if end < 0 || end+1 >= len(p.ts) || p.ts[end+1].kind != tPunct || p.ts[end+1].text != "=>" {
			return undef, false, nil
		}
		var err error
		if params, rest, err = p.params(); err != nil {
			return undef, true, err
		}
		p.i++ // =>
	default:
		return undef, false, nil
	}
	if p.is("{") {
		end := p.close(p.i)
		if end < 0 {
			return undef, true, syntaxErr("SyntaxError: Unexpected end of input")
		}
		f, err := p.closure("", params, rest, p.i+1, end, true, false)
		p.i = end + 1
		return f, true, err
	}
	start := p.i
	if err := p.skipExpr(skipElse); err != nil {
		return undef, true, err
	}
	f, err := p.closure("", params, rest, start, p.i, true, true)
	return f, true, err
}

// params passes a parameter list: names, the last maybe a rest parameter (...r). Each is a step.
func (p *parser) params() ([]string, string, error) {
	if !p.eat("(") {
		return nil, "", syntaxErr("SyntaxError: Unexpected token")
	}
	var names []string
	rest := ""
	for !p.eat(")") {
		if err := p.ev.step(); err != nil {
			return nil, "", err
		}
		if rest != "" {
			return nil, "", syntaxErr("SyntaxError: Rest parameter must be last formal parameter")
		}
		spread := p.eat("...")
		t := p.peek()
		switch {
		case t.kind == tPunct && (t.text == "{" || t.text == "["):
			return nil, "", unsupported("destructuring")
		case t.kind != tIdent || reserved[t.text]:
			return nil, "", syntaxErr("SyntaxError: Unexpected token")
		}
		p.i++
		if p.is("=") {
			return nil, "", unsupported("default parameter")
		}
		if spread {
			rest = t.text
		} else {
			names = append(names, t.text)
		}
		if !p.eat(",") && !p.is(")") {
			return nil, "", syntaxErr("SyntaxError: Unexpected token")
		}
	}
	return names, rest, nil
}

// closure is a function whose body is p.ts[start:end], closing over the running function's
// variables.
func (p *parser) closure(name string, params []string, rest string, start, end int, arrow, expr bool) (value, error) {
	ev := p.ev
	sc := &scope{vars: ev.vars, up: ev.up}
	if ev.up != nil {
		sc.depth = ev.up.depth + 1
	}
	if sc.depth > maxDepth {
		return undef, unsupported("too deep")
	}
	p.brackets()
	return value{k: vFn, f: &fn{name: name, body: p.ts, start: start, end: end, match: p.match, params: params, rest: rest,
		arrow: arrow, expr: expr, global: ev.global, scope: sc}}, nil
}

// construct is new Function(...), after new: the Function constructor called with new makes the
// same function as without it. The reader constructs no other object.
func (p *parser) construct() (value, error) {
	if !p.is("Function") || p.i+1 >= len(p.ts) || p.ts[p.i+1].kind != tPunct || p.ts[p.i+1].text != "(" {
		return undef, unsupported("new")
	}
	f, err := p.ev.ident("Function")
	if err != nil {
		return undef, err
	}
	if f.k != vFn || f.f.native == nil || f.f.name != "Function" { // a local variable named Function
		return undef, unsupported("new")
	}
	p.i += 2
	args, err := p.args(")")
	if err != nil {
		return undef, err
	}
	return p.ev.call(f, undef, args)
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
					return undef, syntaxErr("SyntaxError")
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
					return undef, syntaxErr("SyntaxError")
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
					return undef, syntaxErr("SyntaxError")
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
			return undef, syntaxErr("SyntaxError")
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
		s, err := ev.join(v.a, ",")
		return str(s), err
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

// joinValues is a's elements joined with sep, undefined and null empty, text making each one's
// text. Past maxDecoded it stops, ok false, at maxDecoded+1 bytes: a join with this one in it
// then stops at once, so arrays that hold one array many times take linear work.
func joinValues(a []value, sep string, text func(value) (string, error)) (s string, ok bool, err error) {
	var b strings.Builder
	add := func(s string) bool {
		if b.Len()+len(s) > maxDecoded {
			b.WriteString(s[:maxDecoded+1-b.Len()])
			return false
		}
		b.WriteString(s)
		return true
	}
	for i, e := range a {
		if i > 0 && !add(sep) {
			return b.String(), false, nil
		}
		if e.k == vUndef || e.k == vNull {
			continue
		}
		t, err := text(e)
		if err != nil {
			return "", false, err
		}
		if !add(t) {
			return b.String(), false, nil
		}
	}
	return b.String(), true, nil
}

// join is a's elements joined with sep (Array.prototype.join, and an array's String): an
// element's own toString may run. A result past maxDecoded is unsupported. Each join is a step,
// and so is each 64 elements and each KiB it makes.
func (ev *evaluator) join(a []value, sep string) (string, error) {
	if err := ev.step(); err != nil {
		return "", err
	}
	s, ok, err := joinValues(a, sep, ev.toString)
	switch {
	case err != nil:
		return "", err
	case !ok:
		return "", unsupported("too long")
	}
	return s, ev.charge(value{k: vArr, a: a}, str(s))
}

// toString is String(v) where v's own toString may run.
func (ev *evaluator) toString(v value) (string, error) {
	p, err := ev.toPrimitive(v, "string")
	return p.toStr(), err
}

// ident resolves a name: evalValue shadows process, require and the CommonJS names; a Function's
// body sees the real globals, but require is not one of them in an ES module process. Both see
// the global properties payloads set.
func (ev *evaluator) ident(n string) (value, error) {
	if m, ok := ev.local(n); ok {
		return ev.fresh(m[n])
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
	case "eval":
		// not followed, but its code is recorded first, as a Function body is: the URLs in a
		// payload that a last step runs with eval reach core
		return native("eval", func(_ value, args []value) (value, error) {
			if len(args) > 0 && args[0].k == vStr {
				toks, _ := tokens(u16(args[0].s))
				if err := ev.recordCode("eval", args[0].s, toks); err != nil {
					return undef, err
				}
			}
			return undef, unsupported("eval")
		}), nil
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
			var b strings.Builder
			if err := ev.json(&b, args[0]); err != nil {
				return undef, err
			}
			return str(b.String()), ev.charge(str(b.String()))
		}))
		return objv(o), nil
	}
	if !reserved[n] { // this is the receiver, not the global named "this"
		if v, ok, err := ev.store().get(n); ok {
			return v, err
		}
	}
	if !ev.global {
		return undef, throwf("ReferenceError: " + n + " is not defined")
	}
	return undef, unsupported("global " + n) // eval, setTimeout, ...: not followed
}

// reserved are the words that sloppy-mode code cannot use as a name.
var reserved = map[string]bool{"break": true, "case": true, "catch": true, "class": true, "const": true, "continue": true,
	"debugger": true, "default": true, "delete": true, "do": true, "else": true, "enum": true, "export": true, "extends": true,
	"false": true, "finally": true, "for": true, "function": true, "if": true, "import": true, "in": true, "instanceof": true,
	"new": true, "null": true, "return": true, "super": true, "switch": true, "this": true, "throw": true, "true": true,
	"try": true, "typeof": true, "var": true, "void": true, "while": true, "with": true}

// builtinNames are the global names the reader answers itself: a payload cannot set them.
var builtinNames = map[string]bool{"undefined": true, "null": true, "true": true, "false": true, "NaN": true,
	"Infinity": true, "console": true, "exports": true, "global": true, "module": true, "process": true,
	"require": true, "globalThis": true, "Function": true, "Object": true, "Buffer": true, "atob": true,
	"btoa": true, "String": true, "JSON": true, "eval": true}

// fresh is v read again from its global, which code may have changed since a local variable
// took it.
func (ev *evaluator) fresh(v value) (value, error) {
	if s := ev.store(); s.attached(v.ref) {
		r, _, err := s.get(v.ref.name)
		return r, err
	}
	return v, nil
}

// json writes JSON.stringify(v) to b. Past maxDecoded it is unsupported, and each array and
// object is a step: arrays that hold one array many times stop at once, not after an exponential
// walk. A KiB of the result is a step too (the caller charges it).
func (ev *evaluator) json(b *strings.Builder, v value) error {
	put := func(s string) error {
		if b.Len()+len(s) > maxDecoded {
			return unsupported("too long")
		}
		b.WriteString(s)
		return nil
	}
	switch v.k {
	case vStr:
		return put(jsonStr(v.s))
	case vNum, vBool, vNull:
		return put(v.toStr())
	case vArr:
		if err := ev.step(); err != nil {
			return err
		}
		if err := put("["); err != nil {
			return err
		}
		for i, e := range v.a {
			if i > 0 {
				if err := put(","); err != nil {
					return err
				}
			}
			if err := ev.json(b, e); err != nil {
				return err
			}
		}
		return put("]")
	case vObj:
		if err := ev.step(); err != nil {
			return err
		}
		if err := put("{"); err != nil {
			return err
		}
		n := 0
		for _, k := range v.o.keys {
			e := v.o.m[k]
			if e.k == vUndef || e.k == vFn {
				continue
			}
			if n > 0 {
				if err := put(","); err != nil {
					return err
				}
			}
			n++
			if err := put(jsonStr(k) + ":"); err != nil {
				return err
			}
			if err := ev.json(b, e); err != nil {
				return err
			}
		}
		return put("}")
	}
	return put("null")
}

// globalTag marks the global object; member and index read the stored globals through it.
const globalTag = "[object global]"

func (ev *evaluator) globalThis() value {
	o := newObj()
	o.tag = globalTag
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
	tmpl := body.k == vArr && body.quasi && len(body.a) == 1
	switch {
	case tmpl: // Function`...`: the strings array, joined
		body = body.a[0]
	case body.k == vArr: // any other array: String(arr), as Node makes the body
		s, err := ev.toString(body)
		if err != nil {
			return undef, err
		}
		body = str(s)
	}
	if body.k != vStr {
		return undef, unsupported("Function body")
	}
	toks, _ := tokens(u16(body.s))
	if !tmpl { // code built at run time (decoded, or joined from uploaded chunks): kept for its IOCs
		if err := ev.recordCode("Function", body.s, toks); err != nil {
			return undef, err
		}
	}
	for _, t := range toks {
		if (t.kind == tStr || t.kind == tTmpl) && !t.ok {
			return undef, throwf("SyntaxError: Invalid or unexpected token")
		}
	}
	p := &parser{ts: toks, ev: ev}
	p.brackets()
	return value{k: vFn, f: &fn{name: "anonymous", body: toks, end: len(toks), match: p.match, src: body.s, built: true, global: true}}, nil
}

// call calls f. A function's body runs its statements in its own scope, which closes over the one
// it was made in; a Function's body is in the global scope (sloppy mode). Its parameters take
// args, and a function that is not an arrow function has arguments: an array (shortcut: not an
// Arguments object).
func (ev *evaluator) call(f, this value, args []value) (value, error) {
	if f.k != vFn {
		return undef, throwf("TypeError: not a function")
	}
	if f.f.native != nil {
		return f.f.native(this, args)
	}
	if ev.depth >= maxDepth {
		return undef, unsupported("too deep")
	}
	vars := map[string]value{}
	if !f.f.arrow {
		vars["arguments"] = value{k: vArr, a: args}
	}
	for i, n := range f.f.params {
		vars[n] = undef
		if i < len(args) {
			vars[n] = args[i]
		}
	}
	if f.f.rest != "" {
		vars[f.f.rest] = value{k: vArr, a: args[min(len(f.f.params), len(args)):]}
	}
	saved, savedVars, savedUp := ev.global, ev.vars, ev.up
	ev.global, ev.vars, ev.up = f.f.global, vars, f.f.scope
	ev.depth++
	defer func() { ev.global, ev.vars, ev.up = saved, savedVars, savedUp; ev.depth-- }()
	p := &parser{ts: f.f.body[:f.f.end], i: f.f.start, ev: ev, match: f.f.match}
	if f.f.expr {
		v, err := p.expr()
		if err == nil && p.peek().kind != tEOF {
			err = syntaxErr("SyntaxError: Unexpected token")
		}
		return v, err
	}
	v, _, err := p.body()
	return v, err
}

// body runs statements to the end of p's tokens: ret says a return ended them, with its value.
func (p *parser) body() (value, bool, error) {
	for p.peek().kind != tEOF {
		if v, ret, err := p.statement(); err != nil || ret {
			return v, ret, err
		}
	}
	return undef, false, nil
}

// statement runs one statement; ret says it was a return, with its value. A line break ends a
// statement where the next token cannot go on with it (automatic semicolon insertion).
func (p *parser) statement() (value, bool, error) {
	if err := p.ev.step(); err != nil { // each statement, an empty one too: a body run many times stays bounded
		return undef, false, err
	}
	switch {
	case p.eat(";"):
		return undef, false, nil
	case p.is("{"):
		return p.block()
	case p.eat("if"):
		return p.ifStatement()
	case p.eat("try"):
		return p.tryStatement()
	case p.eat("throw"):
		if p.peek().nl {
			return undef, false, syntaxErr("SyntaxError: Illegal newline after throw")
		}
		v, err := p.sequence()
		if err != nil {
			return undef, false, err
		}
		if !p.ended() {
			return undef, false, unsupported("statement")
		}
		return undef, false, &jsErr{msg: "Uncaught " + v.toStr(), val: &v}
	case p.eat("return"):
		if p.is(";") || p.peek().kind == tEOF || p.peek().nl {
			return undef, true, nil
		}
		v, err := p.sequence()
		if err != nil {
			return undef, false, err
		}
		if !p.ended() { // return "C0" "x", or an operator the reader does not know (<)
			return undef, false, unsupported("statement")
		}
		return v, true, nil
	case p.is("const") || p.is("let") || p.is("var"):
		p.i++
		return undef, false, p.declare()
	case p.is("function") && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tIdent:
		// shortcut: a function declaration is made where it stands, not hoisted
		name := p.ts[p.i+1].text
		p.i++
		f, err := p.function()
		if err == nil {
			p.ev.vars[name] = f
		}
		return undef, false, err
	}
	if _, err := p.sequence(); err != nil {
		return undef, false, err
	}
	if !p.ended() {
		return undef, false, unsupported("statement")
	}
	return undef, false, nil
}

// block runs { statements } with a parser that ends at the block's }. shortcut: let and const in
// a block are variables of the whole function.
func (p *parser) block() (value, bool, error) {
	end := p.close(p.i)
	if !p.is("{") || end < 0 {
		return undef, false, syntaxErr("SyntaxError: Unexpected end of input")
	}
	q := &parser{ts: p.ts[:end], i: p.i + 1, ev: p.ev, match: p.match}
	v, ret, err := q.body()
	p.i = end + 1
	return v, ret, err
}

// ifStatement runs if (c) a else b, after if: the branch that does not run is passed as tokens.
func (p *parser) ifStatement() (value, bool, error) {
	if !p.eat("(") {
		return undef, false, syntaxErr("SyntaxError: Unexpected token")
	}
	c, err := p.sequence()
	if err != nil {
		return undef, false, err
	}
	if !p.eat(")") {
		return undef, false, syntaxErr("SyntaxError: Unexpected token")
	}
	if c.truthy() {
		v, ret, err := p.statement()
		if err != nil || ret {
			return v, ret, err
		}
		if p.eat("else") {
			return undef, false, p.skipStatement()
		}
		return undef, false, nil
	}
	if err := p.skipStatement(); err != nil {
		return undef, false, err
	}
	if p.eat("else") {
		return p.statement()
	}
	return undef, false, nil
}

// tryStatement runs try {...} catch (e) {...} finally {...}, after try. catch takes an error thrown
// in JavaScript, not a construct the reader does not follow: then the evaluation stops there.
func (p *parser) tryStatement() (value, bool, error) {
	if !p.is("{") {
		return undef, false, syntaxErr("SyntaxError: Unexpected token")
	}
	v, ret, err := p.block()
	je, thrown := caught(err)
	if err != nil && !thrown {
		return undef, false, err
	}
	hasCatch := p.eat("catch")
	if hasCatch {
		name := ""
		if p.is("(") {
			end := p.close(p.i)
			if end != p.i+2 || p.ts[p.i+1].kind != tIdent || reserved[p.ts[p.i+1].text] {
				return undef, false, unsupported("catch binding")
			}
			name, p.i = p.ts[p.i+1].text, end+1
		}
		if !p.is("{") {
			return undef, false, syntaxErr("SyntaxError: Unexpected token")
		}
		if !thrown {
			if err := p.skipGroup(); err != nil {
				return undef, false, err
			}
		} else {
			vars := p.ev.vars
			old, had := vars[name]
			if name != "" {
				vars[name] = je.value()
			}
			v, ret, err = p.block()
			if name != "" { // the binding is the catch block's own
				if had {
					vars[name] = old
				} else {
					delete(vars, name)
				}
			}
			if _, ok := caught(err); err != nil && !ok {
				return undef, false, err
			}
		}
	}
	if p.eat("finally") {
		if fv, fret, ferr := p.block(); ferr != nil || fret {
			return fv, fret, ferr
		}
	} else if !hasCatch {
		return undef, false, syntaxErr("SyntaxError: Missing catch or finally after try")
	}
	return v, ret, err
}

// skipStatement passes a statement that does not run: a bracketed group at once, each other token
// a step.
func (p *parser) skipStatement() error {
	if err := p.ev.step(); err != nil {
		return err
	}
	switch {
	case p.is("{"):
		return p.skipGroup()
	case p.eat("if"):
		if !p.is("(") {
			return syntaxErr("SyntaxError: Unexpected token")
		}
		if err := p.skipGroup(); err != nil {
			return err
		}
		if err := p.skipStatement(); err != nil {
			return err
		}
		if p.eat("else") {
			return p.skipStatement()
		}
		return nil
	case p.eat("try"):
		if err := p.skipGroup(); err != nil {
			return err
		}
		if p.eat("catch") {
			if p.is("(") {
				if err := p.skipGroup(); err != nil {
					return err
				}
			}
			if err := p.skipGroup(); err != nil {
				return err
			}
		}
		if p.eat("finally") {
			return p.skipGroup()
		}
		return nil
	case p.is("function") && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tIdent:
		p.i += 2
		if err := p.skipGroup(); err != nil {
			return err
		}
		return p.skipGroup()
	}
	for start := p.i; ; {
		if err := p.ev.step(); err != nil {
			return err
		}
		t := p.peek()
		switch {
		case t.kind == tPunct && t.text == ";":
			p.i++
			return nil
		case t.kind == tEOF, t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}"), p.i > start && t.nl && !continues(t):
			if p.i == start {
				return syntaxErr("SyntaxError: Unexpected token")
			}
			return nil
		case t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{"):
			if err := p.skipGroup(); err != nil {
				return err
			}
		default:
			p.i++
		}
	}
}

// skipGroup passes the bracketed group that starts at p.
func (p *parser) skipGroup() error {
	t := p.peek()
	end := p.close(p.i)
	if t.kind != tPunct || t.text != "(" && t.text != "[" && t.text != "{" || end < 0 {
		return syntaxErr("SyntaxError: Unexpected token")
	}
	p.i = end + 1
	return nil
}

// declare runs the rest of a var, let or const statement: names, each with an optional value.
// Each name is a step: var a,a,a,... in a body that runs many times stays in maxSteps.
func (p *parser) declare() error {
	for {
		if err := p.ev.step(); err != nil {
			return err
		}
		n := p.peek()
		if n.kind != tIdent {
			return unsupported("destructuring")
		}
		if reserved[n.text] {
			return syntaxErr("SyntaxError: Unexpected token '" + n.text + "'")
		}
		p.i++
		v := undef
		if p.eat("=") {
			var err error
			if v, err = p.expr(); err != nil {
				return err
			}
		}
		p.ev.vars[n.text] = v
		if !p.eat(",") {
			break
		}
	}
	if !p.ended() {
		return unsupported("statement")
	}
	return nil
}

// assignOps are the assignment operators: the reader runs =, +=, ||=, &&= and ??=.
var assignOps = map[string]bool{"=": true, "+=": true, "||=": true, "&&=": true, "??=": true, "-=": true, "*=": true,
	"/=": true, "%=": true, "**=": true, "<<=": true, ">>=": true, ">>>=": true, "&=": true, "|=": true, "^=": true}

// target finds an assignment at p: a name, up to four accessors (.name or [...]), then an
// assignment operator. It answers the operator's index, or -1 when no assignment starts at p.
// It reads tokens only: nothing runs, so a miss costs nothing.
func (p *parser) target() int {
	i := p.i
	if i >= len(p.ts) || p.ts[i].kind != tIdent {
		return -1
	}
	i++
	for n := 0; i < len(p.ts); n++ {
		t := p.ts[i]
		switch {
		case t.kind == tPunct && assignOps[t.text]:
			return i
		case n == 4:
			return -1
		case t.kind == tPunct && t.text == "." && i+1 < len(p.ts) && p.ts[i+1].kind == tIdent:
			i += 2
		case t.kind == tPunct && t.text == "[":
			// the matching ], within 256 tokens: a longer key is not a target the reader takes
			depth, j := 0, i
			for ; j < len(p.ts) && j-i < 256; j++ {
				if p.ts[j].kind == tPunct && p.ts[j].text == "[" {
					depth++
				} else if p.ts[j].kind == tPunct && p.ts[j].text == "]" {
					if depth--; depth == 0 {
						break
					}
				}
			}
			if j >= len(p.ts) || depth != 0 {
				return -1
			}
			i = j + 1
		default:
			return -1
		}
	}
	return -1
}

// assign runs the assignment whose operator is at index at: the target's keys, then (for a
// compound operator) its value, then the right side, then the write. Its value is the value
// assigned, or the old one where ||=, &&= or ??= writes nothing; then the right side does not run.
func (p *parser) assign(at int) (value, error) {
	ev := p.ev
	base := p.ts[p.i].text
	if reserved[base] { // this = 1, new.target = 1
		if base == "this" && at > p.i+1 {
			return undef, unsupported("this") // the receiver: the global object, or another object
		}
		return undef, syntaxErr("SyntaxError: Invalid left-hand side in assignment")
	}
	p.i++
	var keys []string
	for p.i < at {
		if p.eat(".") {
			keys = append(keys, p.peek().text)
			p.i++
			continue
		}
		p.i++ // [
		k, err := p.expr()
		if err != nil {
			return undef, err
		}
		if !p.eat("]") {
			return undef, syntaxErr("SyntaxError")
		}
		s, err := ev.toString(k) // ToPropertyKey
		if err != nil {
			return undef, err
		}
		keys = append(keys, s)
	}
	if p.i != at {
		return undef, syntaxErr("SyntaxError")
	}
	op := p.ts[at].text
	p.i++
	if op != "=" && op != "+=" && op != "||=" && op != "&&=" && op != "??=" {
		return undef, unsupported("assignment " + op)
	}
	t, err := ev.place(base, keys)
	if err != nil {
		return undef, err
	}
	var old value
	if op != "=" {
		if old, err = t.get(ev); err != nil {
			return undef, err
		}
	}
	switch op {
	case "||=", "&&=", "??=":
		set := !old.truthy()
		if op == "&&=" {
			set = !set
		} else if op == "??=" {
			set = old.k == vUndef || old.k == vNull
		}
		if !set {
			return old, p.skipValue()
		}
	}
	r, err := p.expr()
	if err != nil {
		return undef, err
	}
	if op == "+=" {
		if r, err = ev.plus(old, r); err != nil {
			return undef, err
		}
	}
	if err := t.set(ev, r); err != nil {
		return undef, err
	}
	if t.local == "" && !t.keyed && (r.k == vArr || r.k == vObj) {
		// the global's own array or object, as a read gives it: (x = []).push(1) changes x
		v, _, err := ev.store().get(t.name)
		return v, err
	}
	return r, nil
}

// skipValue passes the right side of an assignment that does not run, as ||=, &&= or ??= skips
// it: up to a , ; ) ] or } outside brackets, or up to a line break before a token that cannot go
// on with the expression. Nothing in it runs, but each token it passes is a step.
func (p *parser) skipValue() error {
	start, depth := p.i, 0
	for ; ; p.i++ {
		if err := p.ev.step(); err != nil {
			return err
		}
		t := p.peek()
		open := t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{")
		closer := t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}")
		switch {
		case t.kind == tEOF && depth > 0:
			return syntaxErr("SyntaxError: Unexpected end of input")
		case depth == 0 && (t.kind == tEOF || closer || t.kind == tPunct && (t.text == "," || t.text == ";") ||
			p.i > start && t.nl && !continues(t)):
			if p.i == start {
				return syntaxErr("SyntaxError: Unexpected token")
			}
			return nil
		case open:
			depth++
		case closer:
			depth--
		}
	}
}

// continues says a token after a line break goes on with the expression before it, so no
// semicolon is inserted there: an operator, a call, a member, or a tagged template.
func continues(t token) bool {
	switch t.kind {
	case tTmpl:
		return true
	case tPunct:
		return t.text != "{" && t.text != "!" && t.text != "~" && t.text != "++" && t.text != "--"
	case tIdent:
		return t.text == "in" || t.text == "instanceof"
	}
	return false
}

// place is where an assignment writes: a local variable, or a global and maybe a key of the
// array or object it holds.
type place struct {
	local, name, key string
	keyed            bool
	bare             bool // written as a name alone (x = 1), not as globalThis.x
}

// place resolves base and its keys: a local variable (or a key of the global array or object it
// holds), globalThis.name or global.name, or a bare name, which sloppy mode makes a global.
func (ev *evaluator) place(base string, keys []string) (place, error) {
	if len(keys) > 2 {
		return place{}, unsupported("assignment target")
	}
	if m, ok := ev.local(base); ok {
		v := m[base]
		switch {
		case len(keys) == 0:
			return place{local: base}, nil
		case len(keys) == 1 && ev.store().attached(v.ref):
			return place{name: v.ref.name, key: keys[0], keyed: true}, nil
		}
		return place{}, unsupported("local property") // a local array or object is a copy here
	}
	t := place{name: base, bare: true}
	if base == "globalThis" || base == "global" && ev.global {
		if len(keys) == 0 {
			return place{}, unsupported("assignment to the global object")
		}
		t, keys = place{name: keys[0]}, keys[1:]
	}
	if builtinNames[t.name] || protoNames[t.name] || len(keys) > 1 {
		return place{}, unsupported("assignment target")
	}
	if len(keys) == 1 {
		t.key, t.keyed = keys[0], true
		if _, ok := ev.store().st.Globals[t.name]; !ok && t.bare { // x[0] = 1 reads x first
			return place{}, throwf("ReferenceError: " + t.name + " is not defined")
		}
	}
	return t, nil
}

// get is the value at t, for a compound assignment.
func (t place) get(ev *evaluator) (value, error) {
	if t.local != "" {
		m, _ := ev.local(t.local)
		return ev.fresh(m[t.local])
	}
	v, ok, err := ev.store().get(t.name)
	switch {
	case err != nil:
		return undef, err
	case !ok && t.bare:
		return undef, throwf("ReferenceError: " + t.name + " is not defined")
	case !t.keyed:
		return v, nil
	}
	return ev.index(v, str(t.key))
}

// set writes v at t. A key of a primitive is dropped, as sloppy mode does.
func (t place) set(ev *evaluator, v value) error {
	if t.local != "" {
		if m, ok := ev.local(t.local); ok {
			m[t.local] = v
		}
		return nil
	}
	s := ev.store()
	if !t.keyed {
		return s.set(t.name, v)
	}
	g, ok := s.st.Globals[t.name]
	switch {
	case !ok || g.Kind == "undefined" || g.Kind == "null":
		what := "undefined"
		if ok {
			what = g.Kind
		}
		return throwf("TypeError: Cannot set properties of " + what + " (setting '" + t.key + "')")
	case g.Kind == "array" || g.Kind == "object":
		return s.setKey(&gref{name: t.name, g: g}, t.key, v)
	}
	return nil
}

// index is v[k]: an element or the length of an array, a global by name on the global object, or
// a key of an object read from a global. Other computed names (process["exec"+"Sync"]) are an
// obfuscation: not followed.
func (ev *evaluator) index(v, k value) (value, error) {
	key, err := ev.toString(k) // ToPropertyKey
	if err != nil {
		return undef, err
	}
	switch v.k {
	case vUndef, vNull:
		return undef, throwf("TypeError: Cannot read properties of " + v.toStr() + " (reading '" + key + "')")
	case vArr:
		if n, ok := arrayIndex(key); ok {
			if n < uint64(len(v.a)) {
				return v.a[n], nil
			}
			return undef, nil
		}
		if key == "length" {
			return num(float64(len(v.a))), nil
		}
	case vObj:
		switch {
		case v.o.tag == globalTag && !builtinNames[key] && !protoNames[key]:
			g, _, err := ev.store().get(key) // undefined when no payload set it
			return g, err
		case v.ref != nil && !protoNames[key]:
			e, _ := v.o.get(key)
			return e, nil
		}
	}
	return undef, unsupported("computed member")
}

// member is v.name.
func (ev *evaluator) member(v value, name string) (value, error) {
	switch v.k {
	case vUndef, vNull:
		return undef, throwf("TypeError: Cannot read properties of " + v.toStr() + " (reading '" + name + "')")
	case vStr:
		return ev.strMember(v.s, name), nil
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
				s, err := ev.join(v.a, sep) // a long separator times a big array is past the bound
				return str(s), err
			}), nil
		case "toString":
			return native("toString", func(value, []value) (value, error) { return ev.toPrimitive(v, "string") }), nil
		case "push": // on an array a global holds; a local array is a copy here
			return native("push", func(_ value, args []value) (value, error) {
				if v.ref == nil {
					return undef, unsupported("push to a local array")
				}
				n, err := ev.store().push(v.ref, args)
				return num(float64(n)), err
			}), nil
		}
		return undef, nil
	case vFn:
		if v.f.props != nil {
			if e, ok := v.f.props.get(name); ok {
				return e, nil
			}
		}
		if name == "bind" { // f.bind(this, ...args): a function that calls f with them first
			return native("bind", func(_ value, args []value) (value, error) {
				this, pre := undef, []value(nil)
				if len(args) > 0 {
					this, pre = args[0], args[1:]
				}
				return native("bound "+v.f.name, func(_ value, more []value) (value, error) {
					if len(pre)+len(more) > 1024 {
						return undef, unsupported("too many")
					}
					return ev.call(v, this, append(slices.Clip(pre), more...))
				}), nil
			}), nil
		}
		return undef, nil
	case vObj:
		if e, ok := v.o.get(name); ok {
			return e, nil
		}
		if v.o.tag == globalTag {
			if g, ok, err := ev.store().get(name); ok {
				return g, err
			}
		}
		if name == "toString" {
			return native("toString", func(value, []value) (value, error) { return str(v.toStr()), nil }), nil
		}
		return undef, nil
	}
	return undef, nil
}

// strMember is s.name, where the work of a string method counts against maxSteps (charge): a body
// that runs one on a big string many times stays bounded.
func (ev *evaluator) strMember(s, name string) value {
	v := strMember(s, name)
	if v.k != vFn {
		return v
	}
	f := v.f.native
	return native(name, func(this value, args []value) (value, error) {
		r, err := f(this, args)
		if err != nil {
			return undef, err
		}
		return r, ev.charge(r)
	})
}

// charge counts the work a native call did to make or read rs: a step for each KiB of a string,
// and for each 64 elements of an array.
func (ev *evaluator) charge(rs ...value) error {
	for _, r := range rs {
		switch r.k {
		case vStr:
			ev.steps += len(r.s) >> 10
		case vArr:
			ev.steps += len(r.a) >> 6
		}
	}
	if ev.steps > maxSteps {
		return unsupported("too long")
	}
	return nil
}

// maxSplit bounds the parts of a split: split("") makes one for each character.
const maxSplit = 1 << 16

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
			var parts []string
			if sep == "" {
				u := u16(s)
				if len(u) > maxSplit {
					return undef, unsupported("too long")
				}
				for _, c := range u {
					parts = append(parts, str16([]uint16{c}))
				}
			} else {
				if strings.Count(s, sep) >= maxSplit {
					return undef, unsupported("too long")
				}
				parts = strings.Split(s, sep)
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
			rep, n, hits := args[1].toStr(), -1, strings.Count(s, pat)
			if !all {
				n, hits = 1, min(hits, 1)
			}
			if len(s)+hits*(len(rep)-len(pat)) > maxDecoded { // known before it is made: replaceAll can multiply it
				return undef, unsupported("too long")
			}
			return str(strings.Replace(s, pat, rep, n)), nil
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
			r := s
			for _, a := range args {
				if a := a.toStr(); len(r)+len(a) <= maxDecoded {
					r += a
				} else { // s = s.concat(s) doubles it, as += does
					return undef, unsupported("too long")
				}
			}
			return str(r), nil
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
	o := hostObj(nodeProcess)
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
	case "zlib":
		return ev.zlib()
	}
	return objv(hostObj(nil)) // a builtin with nothing the reader follows: a call of any of its functions is unsupported
}

// nameSet makes a set of names.
func nameSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// The functions Node 22's process and modules have (their own, not Object's or EventEmitter's
// prototype): a call of one the reader does not have is unsupported, of another name a TypeError.
var (
	nodeProcess = nameSet("abort", "addListener", "availableMemory", "binding", "chdir", "constrainedMemory", "cpuUsage", "cwd",
		"disconnect", "dlopen", "emit", "emitWarning", "eventNames", "exit", "getActiveResourcesInfo", "getBuiltinModule",
		"getMaxListeners", "getegid", "geteuid", "getgid", "getgroups", "getuid", "hasUncaughtExceptionCaptureCallback",
		"hrtime", "kill", "listenerCount", "listeners", "loadEnvFile", "memoryUsage", "nextTick", "off", "on", "once",
		"prependListener", "prependOnceListener", "rawListeners", "reallyExit", "removeAllListeners", "removeListener",
		"resourceUsage", "send", "setMaxListeners", "setSourceMapsEnabled", "setUncaughtExceptionCaptureCallback",
		"setegid", "seteuid", "setgid", "setgroups", "setuid", "umask", "uptime")
	nodeChildProcess = nameSet("ChildProcess", "_forkChild", "exec", "execFile", "execFileSync", "execSync", "fork", "spawn", "spawnSync")
	nodeOS           = nameSet("arch", "availableParallelism", "cpus", "endianness", "freemem", "getPriority", "homedir",
		"hostname", "loadavg", "machine", "networkInterfaces", "platform", "release", "setPriority", "tmpdir", "totalmem",
		"type", "uptime", "userInfo", "version")
	nodeZlib = nameSet("brotliCompress", "brotliCompressSync", "brotliDecompress", "brotliDecompressSync", "crc32",
		"createBrotliCompress", "createBrotliDecompress", "createDeflate", "createDeflateRaw", "createGunzip", "createGzip",
		"createInflate", "createInflateRaw", "createUnzip", "deflate", "deflateRaw", "deflateRawSync", "deflateSync",
		"gunzip", "gunzipSync", "gzip", "gzipSync", "inflate", "inflateRaw", "inflateRawSync", "inflateSync", "unzip",
		"unzipSync", "BrotliCompress", "BrotliDecompress", "Deflate", "DeflateRaw", "Gunzip", "Gzip", "Inflate",
		"InflateRaw", "Unzip")
	nodeFS = nameSet("access", "accessSync", "appendFile", "appendFileSync", "chmod", "chmodSync", "chown", "chownSync",
		"close", "closeSync", "copyFile", "copyFileSync", "cp", "cpSync", "createReadStream", "createWriteStream", "exists",
		"existsSync", "fchmod", "fchmodSync", "fchown", "fchownSync", "fdatasync", "fdatasyncSync", "fstat", "fstatSync",
		"fsync", "fsyncSync", "ftruncate", "ftruncateSync", "futimes", "futimesSync", "glob", "globSync", "lchmod",
		"lchmodSync", "lchown", "lchownSync", "link", "linkSync", "lstat", "lstatSync", "lutimes", "lutimesSync", "mkdir",
		"mkdirSync", "mkdtemp", "mkdtempSync", "open", "openAsBlob", "openSync", "opendir", "opendirSync", "read", "readSync",
		"readdir", "readdirSync", "readFile", "readFileSync", "readlink", "readlinkSync", "readv", "readvSync", "realpath",
		"realpathSync", "rename", "renameSync", "rm", "rmSync", "rmdir", "rmdirSync", "stat", "statSync", "statfs",
		"statfsSync", "symlink", "symlinkSync", "truncate", "truncateSync", "unlink", "unlinkSync", "unwatchFile", "utimes",
		"utimesSync", "watch", "watchFile", "write", "writeSync", "writeFile", "writeFileSync", "writev", "writevSync",
		"Dir", "Dirent", "ReadStream", "Stats", "WriteStream")
)

// maxArg bounds a call's argument: whole decoded payloads, for their IOCs. A Function body keeps
// up to MaxGlobalBytes, as much as a session can upload in chunks; the Function bodies of one
// request keep maxFuncArgs together, so the reply stays small. Core reads only what is kept.
const maxArg, maxFuncArgs = 16 << 10, 2 * MaxGlobalBytes

// IsCode says a call's argument is JavaScript a payload built at run time: a Function body, or the
// code given to eval (which the reader records, then does not follow). It ran no command.
func IsCode(api string) bool { return api == "Function" || api == "eval" }

// recordCode records code built at run time, toks its tokens. Store marks code that only stores
// literals in globals (storeOnly): a chunk of an upload.
func (ev *evaluator) recordCode(api, code string, toks []token) error {
	if err := ev.record(api, code, 0); err != nil {
		return err
	}
	ev.calls[len(ev.calls)-1].Store = storeOnly(toks)
	return nil
}

// record adds a call; Sum is the hash of all of arg when Arg keeps less. A text zlib inflated is
// kept as code is: it is the next stage of a payload.
func (ev *evaluator) record(api, arg string, exit int) error {
	n := maxArg
	if IsCode(api) || IsDecoded(api) {
		if ev.funcs >= maxFuncs {
			return unsupported("too many Function bodies")
		}
		s := ev.store()
		n = max(0, min(MaxGlobalBytes, maxFuncArgs-s.args))
		s.args += min(n, len(arg))
		ev.funcs++
	} else {
		if ev.nfx >= maxCalls {
			return unsupported("too many calls")
		}
		ev.nfx++
	}
	c := Call{Sink: ev.sink, API: api, Arg: truncate(arg, n), Exit: exit}
	if len(arg) > n {
		sum := sha256.Sum256([]byte(arg))
		c.Sum = hex.EncodeToString(sum[:])
	}
	ev.calls = append(ev.calls, c)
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
	o := hostObj(nodeChildProcess)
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
		r.set("pid", num(float64(ev.h.PID()+ev.nfx*3)))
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
	o := hostObj(nodeFS)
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
	o := hostObj(nodeOS)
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
