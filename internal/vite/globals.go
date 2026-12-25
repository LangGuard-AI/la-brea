package vite

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Global properties that a payload's code sets (globalThis.x = ..., or x = ... in sloppy mode). A
// real dev server keeps them in its process, so a payload that is uploaded in chunks
// (globalThis._pc[0] = "...", then [1], then Function(globalThis._pc.join(""))()) is whole at its
// last request. They live in State, which core keeps for each session. A session holds at most
// MaxGlobalBytes (the bytes of its strings, names and keys; 8 for a number), maxGlobalNames names
// and maxGlobalElems array elements and object keys, and one request copies at most maxGlobalWork
// elements between globals and values. The caller's cap (Request.GlobalCap) bounds the memory
// the globals take (GlobalCost): their bytes and globalOverhead for each name and element. A
// write past a bound is unsupported (the "not static" error): no value is cut short.

const (
	MaxGlobalBytes = 256 << 10 // the global data of one session
	maxGlobalNames = 64
	maxGlobalElems = 4096    // array elements and object keys, of all globals of the session
	maxGlobalWork  = 1 << 17 // elements one request may copy between globals and values
	// globalOverhead is the memory one name or element takes in addition to its bytes, in core's
	// copy of the State after JSON decoding: a Global is 80 bytes, its slice grows by doubling,
	// and its Kind is a new string.
	globalOverhead = 128
	// MaxGlobalCost is the most memory (GlobalCost) the globals of one session take.
	MaxGlobalCost = MaxGlobalBytes + globalOverhead*(maxGlobalElems+maxGlobalNames)
)

// Global is the value of a global property: a primitive, or an array or plain object of
// primitives. Kind is undefined, null, boolean, number, string, array or object.
type Global struct {
	Kind string   `json:"kind"`
	Val  string   `json:"val,omitempty"`  // a string; a number as strconv's 'g' writes it (NaN, +Inf, -0); "true"
	Elem []Global `json:"elem,omitempty"` // the elements of an array, the values of an object
	Keys []string `json:"keys,omitempty"` // the keys of an object, in JavaScript's order
}

// gref is where an array or object value was read from: the global name, while it holds g.
type gref struct {
	name string
	g    *Global
}

// globals is State.Globals with the bounds of one request.
type globals struct {
	st                 *State
	limit              int // the memory (GlobalCost) the session may take
	bytes, elems, cost int
	work               int              // the elements copied in this request: a write then a read of a big array copies it again
	vals               map[string]value // the globals read as values, until a write changes them
	args               int              // the bytes of Function bodies this request's calls keep (record)
}

func newGlobals(st *State, limit int) *globals {
	s := &globals{st: st, limit: limit}
	for name, g := range st.Globals {
		b, e := g.size()
		s.bytes, s.elems = s.bytes+len(name)+b, s.elems+e
		s.cost += len(name) + b + globalOverhead*(e+1)
	}
	return s
}

// globalLimit is the memory (GlobalCost) a session may take under the caller's cap
// (Request.GlobalCap).
func globalLimit(cap int) int {
	switch {
	case cap == 0:
		return MaxGlobalCost
	case cap < 0:
		return 0
	}
	return min(cap, MaxGlobalCost)
}

// GlobalBytes is what the globals of st count against the byte bound (MaxGlobalBytes).
func GlobalBytes(st State) int { return newGlobals(&st, 0).bytes }

// GlobalCost is the memory the globals of st take: their bytes, and globalOverhead for each name
// and element. The caller's cap and its budget across sessions count this.
func GlobalCost(st State) int { return newGlobals(&st, 0).cost }

// Chunks are the globals of st that are arrays of strings, each joined, in name order: an upload
// in chunks (globalThis._pc[i] = "..."), whole or not yet. An array with a hole is not joined.
func Chunks(st State) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(st.Globals)) {
		g := st.Globals[name]
		if g.Kind != "array" || len(g.Elem) == 0 {
			continue
		}
		var b strings.Builder
		for _, e := range g.Elem {
			if e.Kind != "string" {
				b.Reset()
				break
			}
			b.WriteString(e.Val)
		}
		if b.Len() > 0 {
			out = append(out, b.String())
		}
	}
	return out
}

// size is what g counts: the bytes of its strings (and of an object's keys), 8 for a number, and
// its elements.
func (g *Global) size() (bytes, elems int) {
	switch g.Kind {
	case "string":
		return len(g.Val), 0
	case "number":
		return 8, 0
	}
	for i := range g.Elem {
		b, _ := g.Elem[i].size()
		bytes += b
	}
	for _, k := range g.Keys {
		bytes += len(k)
	}
	return bytes, len(g.Elem)
}

// fit counts a change of db bytes, de elements and dn names; an error past a bound. A change that
// makes the data smaller always fits.
func (s *globals) fit(db, de, dn int) error {
	dc := db + globalOverhead*(de+dn)
	if db > 0 && s.bytes+db > MaxGlobalBytes || de > 0 && s.elems+de > maxGlobalElems || dc > 0 && s.cost+dc > s.limit {
		return unsupported("global data past its bound")
	}
	s.bytes, s.elems, s.cost = s.bytes+db, s.elems+de, s.cost+dc
	return nil
}

// copied counts n elements copied; an error past the request's bound.
func (s *globals) copied(n int) error {
	if s.work += n + 1; s.work > maxGlobalWork {
		return unsupported("too long")
	}
	return nil
}

// get is the global name as a value. An array or object keeps where it came from, so a push or an
// element write through it changes the global. The values share their arrays and objects: the
// reader never changes one in place.
func (s *globals) get(name string) (value, bool, error) {
	if v, ok := s.vals[name]; ok {
		return v, true, nil
	}
	g, ok := s.st.Globals[name]
	if !ok {
		return undef, false, nil
	}
	if err := s.copied(len(g.Elem)); err != nil {
		return undef, true, err
	}
	v := g.value()
	if v.k == vArr || v.k == vObj {
		v.ref = &gref{name: name, g: g}
	}
	if s.vals == nil {
		s.vals = map[string]value{}
	}
	s.vals[name] = v
	return v, true, nil
}

// attached is whether the global of r still holds the array or object r was read from.
func (s *globals) attached(r *gref) bool { return r != nil && s.st.Globals[r.name] == r.g }

// set makes v the value of the global name.
func (s *globals) set(name string, v value) error {
	if v.ref != nil && v.ref.name == name && s.attached(v.ref) {
		return nil // x = x || []: the global keeps its own array or object
	}
	g, ok := storable(v, 0)
	if !ok {
		return unsupported("global value")
	}
	if err := s.copied(len(g.Elem)); err != nil {
		return err
	}
	b, e := g.size()
	n := 0
	if old, had := s.st.Globals[name]; had {
		ob, oe := old.size()
		b, e = b-ob, e-oe
	} else {
		if len(s.st.Globals) >= maxGlobalNames {
			return unsupported("too many globals")
		}
		b, n = b+len(name), 1
	}
	if err := s.fit(b, e, n); err != nil {
		return err
	}
	if s.st.Globals == nil {
		s.st.Globals = map[string]*Global{}
	}
	s.st.Globals[name] = &g // a new value: what was read of the old one no longer changes the global
	delete(s.vals, name)
	return nil
}

// remove deletes the global name, if it is set, and gives its room back.
func (s *globals) remove(name string) {
	g, ok := s.st.Globals[name]
	if !ok {
		return
	}
	b, e := g.size()
	s.fit(-len(name)-b, -e, -1) // smaller: it always fits
	delete(s.st.Globals, name)
	delete(s.vals, name)
}

// setKey is r's array or object [key] = v.
func (s *globals) setKey(r *gref, key string, v value) error {
	e, ok := storable(v, 1)
	if !ok || !s.attached(r) {
		return unsupported("global value")
	}
	delete(s.vals, r.name)
	g := r.g
	eb, _ := e.size()
	i := slices.Index(g.Keys, key)
	if g.Kind == "array" {
		n, ok := arrayIndex(key)
		if !ok || n >= maxGlobalElems { // length and other names; an index past every bound
			return unsupported("array key")
		}
		i = int(n)
		if i >= len(g.Elem) {
			if err := s.fit(eb, i+1-len(g.Elem), 0); err != nil {
				return err
			}
			for len(g.Elem) < i { // a hole reads as undefined
				g.Elem = append(g.Elem, Global{Kind: "undefined"})
			}
			g.Elem = append(g.Elem, e)
			return nil
		}
	} else if i < 0 {
		if key == "__proto__" { // a prototype, not a key
			return unsupported("object key")
		}
		if err := s.fit(len(key)+eb, 1, 0); err != nil {
			return err
		}
		i = keyPos(g.Keys, key)
		g.Keys, g.Elem = slices.Insert(g.Keys, i, key), slices.Insert(g.Elem, i, e)
		return nil
	}
	ob, _ := g.Elem[i].size()
	if err := s.fit(eb-ob, 0, 0); err != nil {
		return err
	}
	g.Elem[i] = e
	return nil
}

// push appends args to r's array; it answers the new length.
func (s *globals) push(r *gref, args []value) (int, error) {
	if !s.attached(r) || r.g.Kind != "array" {
		return 0, unsupported("push")
	}
	b := 0
	es := make([]Global, len(args))
	for i, a := range args {
		e, ok := storable(a, 1)
		if !ok {
			return 0, unsupported("global value")
		}
		eb, _ := e.size()
		b, es[i] = b+eb, e
	}
	if err := s.fit(b, len(es), 0); err != nil {
		return 0, err
	}
	delete(s.vals, r.name)
	r.g.Elem = append(r.g.Elem, es...)
	return len(r.g.Elem), nil
}

// storable is v as a global holds it. False for what a global here cannot hold: a function, a
// Buffer, a host object with functions (process, fs), an array or object in another, or one that a
// global holds (two names would share it).
// shortcut: a host object of strings only (process.env) is stored as a copy, so a later write to
// one does not show in the other.
func storable(v value, depth int) (Global, bool) {
	switch v.k {
	case vUndef:
		return Global{Kind: "undefined"}, true
	case vNull:
		return Global{Kind: "null"}, true
	case vBool:
		g := Global{Kind: "boolean"}
		if v.b {
			g.Val = "true"
		}
		return g, true
	case vNum:
		return Global{Kind: "number", Val: strconv.FormatFloat(v.n, 'g', -1, 64)}, true
	case vStr:
		return Global{Kind: "string", Val: v.s}, true
	}
	if depth > 0 || v.ref != nil {
		return Global{}, false
	}
	var g Global
	switch v.k {
	case vArr:
		g = Global{Kind: "array", Elem: make([]Global, len(v.a))}
		for i, e := range v.a {
			var ok bool
			if g.Elem[i], ok = storable(e, 1); !ok {
				return Global{}, false
			}
		}
	case vObj:
		if v.o.proto != nil || v.o.tag != "" || len(v.o.m) != len(v.o.keys) { // a prototype, a host object, a regular expression
			return Global{}, false
		}
		g = Global{Kind: "object", Keys: slices.Clone(v.o.keys), Elem: make([]Global, len(v.o.keys))}
		for i, k := range v.o.keys {
			var ok bool
			if g.Elem[i], ok = storable(v.o.m[k], 1); !ok {
				return Global{}, false
			}
		}
	default:
		return Global{}, false
	}
	return g, true
}

// value is g as the reader's value.
func (g *Global) value() value {
	switch g.Kind {
	case "null":
		return value{k: vNull}
	case "boolean":
		return boolean(g.Val == "true")
	case "number":
		n, _ := strconv.ParseFloat(g.Val, 64)
		return num(n)
	case "string":
		return str(g.Val)
	case "array":
		a := make([]value, len(g.Elem))
		for i := range g.Elem {
			a[i] = g.Elem[i].value()
		}
		return value{k: vArr, a: a}
	case "object": // the keys are unique and in order already: no o.set, which inserts in order
		o := &object{keys: slices.Clone(g.Keys[:min(len(g.Keys), len(g.Elem))]), m: make(map[string]value, len(g.Keys))}
		for i, k := range o.keys {
			o.m[k] = g.Elem[i].value()
		}
		return objv(o)
	}
	return undef
}

// storeOnly says a Function body only stores literals in globals, and maybe returns a literal at
// its end: a chunk of an upload (globalThis._pc[0] = "..."; return "C0"). Each statement is a
// global's name with up to three keys (.name, ["lit"], [0]), then = += ||= or ??= and a
// literal, [], {} or x || [] (x a global's name); or .push with literals. Such a body's text is
// data until a later body runs it, and a URL cut at a chunk's end would be a false IOC: core
// takes no IOCs from it. The joined payload gives them when it runs.
func storeOnly(ts []token) bool {
	p := &parser{ts: ts}
	stores := 0
	for p.peek().kind != tEOF {
		if p.eat(";") {
			continue
		}
		if p.eat("return") {
			if !p.ended() && (!p.literal() || !p.ended()) {
				return false
			}
			for p.eat(";") {
			}
			return stores > 0 && p.peek().kind == tEOF
		}
		if !p.storeStatement() || !p.ended() {
			return false
		}
		stores++
	}
	return stores > 0
}

// storeStatement passes one statement of a store-only body (storeOnly); false when it is not one.
func (p *parser) storeStatement() bool {
	last, ok := p.storeTarget()
	if !ok {
		return false
	}
	if last == "push" && p.eat("(") { // x.push("a", "b")
		for !p.eat(")") {
			if !p.literal() || !p.eat(",") && !p.is(")") {
				return false
			}
		}
		return true
	}
	t := p.peek()
	if t.kind != tPunct || t.text != "=" && t.text != "+=" && t.text != "||=" && t.text != "??=" {
		return false
	}
	p.i++
	if _, ok := p.storeTarget(); ok && !p.eat("||") { // x = x || []
		return false
	}
	return p.literal() || p.pair("[", "]") || p.pair("{", "}")
}

// storeTarget passes a global's name and up to three keys (.name, ["lit"], [0]); false, with
// nothing passed, for anything else. It answers the last key when it is a .name.
func (p *parser) storeTarget() (string, bool) {
	t := p.peek()
	whole := t.text == "globalThis" || t.text == "global"
	if t.kind != tIdent || reserved[t.text] || builtinNames[t.text] && !whole {
		return "", false
	}
	at, last := p.i, ""
	p.i++
	for n := 0; n < 3; n++ {
		if p.is(".") && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tIdent {
			last = p.ts[p.i+1].text
			p.i += 2
		} else if p.is("[") && p.i+2 < len(p.ts) && (p.ts[p.i+1].kind == tStr || p.ts[p.i+1].kind == tNum) && p.ts[p.i+2].kind == tPunct && p.ts[p.i+2].text == "]" {
			last = ""
			p.i += 3
		} else {
			break
		}
	}
	if whole && p.i == at+1 { // the global object itself
		p.i = at
		return "", false
	}
	return last, true
}

// literal passes a string, a number, or a template with no substitutions.
func (p *parser) literal() bool {
	t := p.peek()
	if t.kind == tStr && t.ok || t.kind == tNum || t.kind == tTmpl && t.ok && t.tmpl != nil && len(t.tmpl.exprs) == 0 {
		p.i++
		return true
	}
	return false
}

// pair passes open and close next to each other ([] or {}); false, with nothing passed, if not.
func (p *parser) pair(open, close string) bool {
	if p.is(open) && p.i+1 < len(p.ts) && p.ts[p.i+1].kind == tPunct && p.ts[p.i+1].text == close {
		p.i += 2
		return true
	}
	return false
}
