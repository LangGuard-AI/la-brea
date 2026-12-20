package shell

import (
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A small awk (mawk, as Ubuntu's awk is): patterns and ranges, BEGIN and END, the whole expression
// grammar, arrays, if/while/do/for/for-in, next, exit, delete, print and printf (also to a file),
// the built-ins, user functions, getline in every form, system(), close() and pipes both ways: the
// commands a program runs go through this engine's own shell, so nothing real is run.

// awkErr is a mawk complaint; errAwkUnc is a program the emulator leaves to the model.
type awkErr string
type errAwkUnc struct{}

// ---- lexing ----

type awkTok struct {
	k string // "num", "str", "re", "name", "func" (builtin), "kw", "op", "nl", "eof"
	s string
	n float64
}

var awkKeywords = map[string]bool{"BEGIN": true, "END": true, "if": true, "else": true, "while": true, "for": true, "do": true, "in": true,
	"break": true, "continue": true, "next": true, "exit": true, "delete": true, "print": true, "printf": true,
	"getline": true, "function": true, "func": true, "return": true, "nextfile": true}

var awkBuiltins = map[string]bool{"length": true, "substr": true, "index": true, "split": true, "sub": true, "gsub": true, "match": true,
	"sprintf": true, "tolower": true, "toupper": true, "int": true, "sqrt": true, "exp": true, "log": true, "sin": true, "cos": true,
	"atan2": true, "rand": true, "srand": true, "system": true, "close": true, "fflush": true}

var awkOps = []string{"&&", "||", "==", "!=", "<=", ">=", "!~", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", ">>", "**",
	"{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^", "!", ">", "<", "|", "?", ":", "~", "$", "="}

func awkLex(src string) ([]awkTok, error) {
	var out []awkTok
	operand := func() bool { // a / here divides; elsewhere it starts a regex
		if len(out) == 0 {
			return false
		}
		t := out[len(out)-1]
		return t.k == "num" || t.k == "str" || t.k == "name" || t.k == "func" && t.s == "length" || t.k == "op" && (t.s == ")" || t.s == "]" || t.s == "$" || t.s == "++" || t.s == "--")
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
		case c == '\n':
			out = append(out, awkTok{k: "nl"})
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"':
			var b strings.Builder
			j := i + 1
			for ; j < len(src) && src[j] != '"'; j++ {
				if src[j] == '\n' {
					return nil, fmt.Errorf("runaway string constant \"%s ...", b.String())
				}
				if src[j] == '\\' && j+1 < len(src) {
					j++
					switch e := src[j]; e {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case '\\', '"', '/':
						b.WriteByte(e)
					case 'a':
						b.WriteByte(7)
					case 'b':
						b.WriteByte(8)
					case 'f':
						b.WriteByte(12)
					case 'v':
						b.WriteByte(11)
					default:
						if e >= '0' && e <= '7' {
							v, k := 0, 0
							for ; k < 3 && j < len(src) && src[j] >= '0' && src[j] <= '7'; k, j = k+1, j+1 {
								v = v*8 + int(src[j]-'0')
							}
							j--
							b.WriteByte(byte(v))
						} else {
							b.WriteByte('\\')
							b.WriteByte(e)
						}
					}
					continue
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, fmt.Errorf("runaway string constant \"%s ...", b.String())
			}
			out = append(out, awkTok{k: "str", s: b.String()})
			i = j + 1
		case c == '/' && !operand():
			var b strings.Builder
			j := i + 1
			for ; j < len(src) && src[j] != '/'; j++ {
				if src[j] == '\n' {
					return nil, fmt.Errorf("runaway regular expression /%s ...", b.String())
				}
				if src[j] == '\\' && j+1 < len(src) && src[j+1] == '/' {
					j++
				} else if src[j] == '\\' && j+1 < len(src) {
					b.WriteByte('\\')
					j++
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, fmt.Errorf("runaway regular expression /%s ...", b.String())
			}
			out = append(out, awkTok{k: "re", s: b.String()})
			i = j + 1
		case c >= '0' && c <= '9' || c == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9':
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.' || src[j] == 'x' || src[j] == 'X' ||
				src[j] >= 'a' && src[j] <= 'f' || src[j] >= 'A' && src[j] <= 'F' || (src[j] == 'e' || src[j] == 'E') ||
				(src[j] == '+' || src[j] == '-') && j > i && (src[j-1] == 'e' || src[j-1] == 'E') && !strings.HasPrefix(src[i:j], "0x")) {
				j++
			}
			n, err := strconv.ParseFloat(src[i:j], 64)
			if err != nil {
				iv, err2 := strconv.ParseInt(src[i:j], 0, 64)
				if err2 != nil {
					return nil, fmt.Errorf("syntax error at or near %s", src[i:j])
				}
				n = float64(iv)
			}
			out = append(out, awkTok{k: "num", n: n, s: src[i:j]})
			i = j
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			w := src[i:j]
			switch {
			case awkKeywords[w]:
				out = append(out, awkTok{k: "kw", s: w})
			case awkBuiltins[w]:
				out = append(out, awkTok{k: "func", s: w})
			default:
				out = append(out, awkTok{k: "name", s: w})
			}
			i = j
		default:
			found := false
			for _, o := range awkOps {
				if strings.HasPrefix(src[i:], o) {
					if o == "**" {
						o = "^"
						i++
					}
					out = append(out, awkTok{k: "op", s: o})
					i += len(o)
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("syntax error at or near %c", c)
			}
		}
	}
	return append(out, awkTok{k: "eof"}), nil
}

// ---- parsing ----

type awkNode struct {
	op   string // the node's kind: "num" "str" "re" "var" "field" "index" "call" "bin" "un" "assign" "cond" "and" "or" "in" "match" "concat" "incdec" "group"
	s    string
	n    float64
	re   *regexp.Regexp
	kids []*awkNode
	post bool // incdec after its operand
}

type awkStmt struct {
	kind  string // "expr" "print" "printf" "if" "while" "do" "for" "forin" "block" "next" "exit" "break" "continue" "delete"
	exprs []*awkNode
	body  []*awkStmt
	els   []*awkStmt
	init  *awkStmt
	step  *awkStmt
	cond  *awkNode
	name  string   // for-in variable, delete array
	redir string   // ">" or ">>" for print to a file
	dest  *awkNode // its file name
}

type awkRule struct {
	begin, end bool
	pat, pat2  *awkNode // pat2: the end of a range pattern
	inRange    bool
	action     []*awkStmt // nil: print $0
}

type awkParser struct {
	t      []awkTok
	i      int
	funcs  map[string]*awkFunc
	inFunc bool
	calls  []awkCall
}

type awkCall struct {
	name       string
	args, line int
}

// awkFunc is a user function: its parameters (extra ones are locals) and which are used as arrays.
type awkFunc struct {
	params     []string
	body       []*awkStmt
	arrayParam map[string]bool
}

// arrayUses records the names a body uses as arrays.
func arrayUses(body []*awkStmt, out map[string]bool) {
	var node func(n *awkNode)
	node = func(n *awkNode) {
		if n == nil {
			return
		}
		switch {
		case n.op == "index" || n.op == "in":
			out[n.s] = true
		case n.op == "call" && n.s == "split" && len(n.kids) > 1 && n.kids[1].op == "var":
			out[n.kids[1].s] = true
		}
		for _, k := range n.kids {
			node(k)
		}
	}
	for _, s := range body {
		if s == nil {
			continue
		}
		if s.kind == "delete" || s.kind == "forin" && len(s.exprs) > 0 {
			name := s.name
			if s.kind == "forin" {
				name = s.exprs[0].s
			}
			out[name] = true
		}
		for _, e := range s.exprs {
			node(e)
		}
		node(s.cond)
		node(s.dest)
		arrayUses(s.body, out)
		arrayUses(s.els, out)
		arrayUses([]*awkStmt{s.init, s.step}, out)
	}
}

func (p *awkParser) peek() awkTok { return p.t[p.i] }
func (p *awkParser) next() awkTok { t := p.t[p.i]; p.i++; return t }
func (p *awkParser) is(k, s string) bool {
	t := p.peek()
	return t.k == k && (s == "" || t.s == s)
}
func (p *awkParser) accept(k, s string) bool {
	if p.is(k, s) {
		p.i++
		return true
	}
	return false
}
func (p *awkParser) fail() {
	t := p.peek()
	near := t.s
	switch t.k {
	case "eof", "nl":
		near = "end of line"
	case "num":
		near = t.s
	case "str":
		near = `"` + t.s + `"`
	}
	if t.k == "eof" { // mawk names the bracket left open
		depth := map[string]int{}
		for _, t := range p.t[:min(p.i, len(p.t))] {
			if t.k == "op" {
				depth[t.s]++
			}
		}
		if depth["("] > depth[")"] {
			panic(awkErr(fmt.Sprintf("line %d: missing ) near end of line", p.line())))
		}
		if depth["{"] > depth["}"] {
			panic(awkErr(fmt.Sprintf("line %d: missing } near end of file", p.line()+1)))
		}
	}
	panic(awkErr(fmt.Sprintf("line %d: syntax error at or near %s", p.line(), near)))
}

// line is the program line of the next token, for mawk's error messages.
func (p *awkParser) line() int {
	n := 1
	for _, t := range p.t[:min(p.i, len(p.t))] {
		if t.k == "nl" {
			n++
		}
	}
	return n
}
func (p *awkParser) expect(k, s string) {
	if !p.accept(k, s) {
		p.fail()
	}
}
func (p *awkParser) nls() {
	for p.accept("nl", "") || p.accept("op", ";") {
	}
}
func (p *awkParser) optNls() {
	for p.accept("nl", "") {
	}
}

func (p *awkParser) program() []*awkRule {
	var rules []*awkRule
	p.nls()
	for !p.is("eof", "") {
		r := &awkRule{}
		switch {
		case p.accept("kw", "function") || p.accept("kw", "func"):
			p.function()
			p.nls()
			continue
		case p.accept("kw", "BEGIN"):
			r.begin = true
		case p.accept("kw", "END"):
			r.end = true
		case !p.is("op", "{"):
			r.pat = p.expr(false)
			if p.accept("op", ",") {
				p.optNls()
				r.pat2 = p.expr(false)
			}
		}
		if p.is("op", "{") {
			r.action = p.block()
		} else if r.begin || r.end {
			p.fail()
		}
		rules = append(rules, r)
		if !p.is("eof", "") && !p.is("nl", "") && !p.is("op", ";") && r.action == nil {
			p.fail()
		}
		p.nls()
	}
	for _, c := range p.calls { // mawk checks calls once the whole program is read
		switch f := p.funcs[c.name]; {
		case f == nil:
			panic(awkErr(fmt.Sprintf("line %d: function %s never defined", p.line()+1, c.name)))
		case c.args > len(f.params):
			panic(awkErr(fmt.Sprintf("line %d: too many arguments in call to %s", c.line, c.name)))
		}
	}
	return rules
}

// function reads `function name(params) { body }` after its keyword.
func (p *awkParser) function() {
	t := p.next()
	if t.k != "name" {
		p.i--
		p.fail()
	}
	if p.funcs == nil {
		p.funcs = map[string]*awkFunc{}
	}
	if p.funcs[t.s] != nil {
		panic(awkErr(fmt.Sprintf("line %d: function %s redefined", p.line(), t.s)))
	}
	f := &awkFunc{arrayParam: map[string]bool{}}
	p.expect("op", "(")
	p.optNls()
	for !p.accept("op", ")") {
		if len(f.params) > 0 {
			p.expect("op", ",")
			p.optNls()
		}
		n := p.next()
		if n.k != "name" {
			p.i--
			p.fail()
		}
		f.params = append(f.params, n.s)
		p.optNls()
	}
	p.funcs[t.s] = f // before the body, so it may call itself
	p.optNls()
	p.inFunc = true
	f.body = p.block()
	p.inFunc = false
	arrayUses(f.body, f.arrayParam)
}

func (p *awkParser) block() []*awkStmt {
	p.expect("op", "{")
	var out []*awkStmt
	p.nls()
	for !p.accept("op", "}") {
		if p.is("eof", "") {
			p.fail()
		}
		out = append(out, p.stmt())
		p.nls()
	}
	return out
}

// body is a statement or block after if/while/for, possibly on the next line.
func (p *awkParser) body() []*awkStmt {
	p.optNls()
	if p.is("op", "{") {
		return p.block()
	}
	if p.accept("op", ";") {
		return nil
	}
	return []*awkStmt{p.stmt()}
}

func (p *awkParser) endSimple() {
	if !p.is("op", ";") && !p.is("nl", "") && !p.is("op", "}") && !p.is("eof", "") {
		p.fail()
	}
	p.accept("op", ";")
}

func (p *awkParser) stmt() *awkStmt {
	switch {
	case p.is("op", "{"):
		return &awkStmt{kind: "block", body: p.block()}
	case p.accept("kw", "if"):
		p.expect("op", "(")
		s := &awkStmt{kind: "if", cond: p.expr(false)}
		p.expect("op", ")")
		s.body = p.body()
		save := p.i
		p.nls()
		if p.accept("kw", "else") {
			s.els = p.body()
		} else {
			p.i = save
		}
		return s
	case p.accept("kw", "while"):
		p.expect("op", "(")
		s := &awkStmt{kind: "while", cond: p.expr(false)}
		p.expect("op", ")")
		s.body = p.body()
		return s
	case p.accept("kw", "do"):
		s := &awkStmt{kind: "do", body: p.body()}
		p.nls()
		p.expect("kw", "while")
		p.expect("op", "(")
		s.cond = p.expr(false)
		p.expect("op", ")")
		p.endSimple()
		return s
	case p.accept("kw", "for"):
		p.expect("op", "(")
		if p.is("name", "") && p.t[p.i+1].k == "kw" && p.t[p.i+1].s == "in" && p.t[p.i+2].k == "name" && p.t[p.i+3].s == ")" {
			s := &awkStmt{kind: "forin", name: p.next().s}
			p.next()
			s.exprs = []*awkNode{{op: "var", s: p.next().s}}
			p.next()
			s.body = p.body()
			return s
		}
		s := &awkStmt{kind: "for"}
		if !p.is("op", ";") {
			s.init = &awkStmt{kind: "expr", exprs: []*awkNode{p.expr(false)}}
		}
		p.expect("op", ";")
		p.optNls()
		if !p.is("op", ";") {
			s.cond = p.expr(false)
		}
		p.expect("op", ";")
		p.optNls()
		if !p.is("op", ")") {
			s.step = &awkStmt{kind: "expr", exprs: []*awkNode{p.expr(false)}}
		}
		p.expect("op", ")")
		s.body = p.body()
		return s
	case p.accept("kw", "next"):
		if p.inFunc { // mawk refuses next in a function
			panic(awkErr(fmt.Sprintf("line %d: improper use of next", p.line())))
		}
		p.endSimple()
		return &awkStmt{kind: "next"}
	case p.accept("kw", "break"):
		p.endSimple()
		return &awkStmt{kind: "break"}
	case p.accept("kw", "continue"):
		p.endSimple()
		return &awkStmt{kind: "continue"}
	case p.accept("kw", "exit"):
		s := &awkStmt{kind: "exit"}
		if !p.is("op", ";") && !p.is("nl", "") && !p.is("op", "}") && !p.is("eof", "") {
			s.exprs = []*awkNode{p.expr(false)}
		}
		p.endSimple()
		return s
	case p.accept("kw", "delete"):
		if !p.is("name", "") {
			p.fail()
		}
		s := &awkStmt{kind: "delete", name: p.next().s}
		if p.accept("op", "[") {
			s.exprs = p.exprList("]")
		}
		p.endSimple()
		return s
	case p.is("kw", "print") || p.is("kw", "printf"):
		s := &awkStmt{kind: p.next().s}
		if p.accept("op", "(") { // print (a, b) > "f" and print (a)(b) both occur
			save := p.i
			list := p.exprList(")")
			if p.is("op", ";") || p.is("nl", "") || p.is("op", "}") || p.is("eof", "") || p.is("op", ">") || p.is("op", ">>") || p.is("op", "|") {
				s.exprs = list
			} else {
				p.i = save - 1
				s.exprs = p.printList()
			}
		} else if !p.is("op", ";") && !p.is("nl", "") && !p.is("op", "}") && !p.is("eof", "") && !p.is("op", "|") && !p.is("op", ">") && !p.is("op", ">>") {
			s.exprs = p.printList()
		}
		switch {
		case p.accept("op", ">"):
			s.redir, s.dest = ">", p.concat(true)
		case p.accept("op", ">>"):
			s.redir, s.dest = ">>", p.concat(true)
		case p.accept("op", "|"):
			s.redir, s.dest = "|", p.concat(true)
		}
		if s.kind == "printf" && len(s.exprs) == 0 {
			p.fail()
		}
		p.endSimple()
		return s
	case p.accept("kw", "nextfile"):
		if p.inFunc {
			panic(awkErr(fmt.Sprintf("line %d: improper use of nextfile", p.line())))
		}
		p.endSimple()
		return &awkStmt{kind: "nextfile"}
	case p.accept("kw", "return"):
		if !p.inFunc {
			p.i--
			panic(awkErr(fmt.Sprintf("line %d: return outside function body", p.line())))
		}
		s := &awkStmt{kind: "return"}
		if !p.is("op", ";") && !p.is("nl", "") && !p.is("op", "}") && !p.is("eof", "") {
			s.exprs = []*awkNode{p.expr(false)}
		}
		p.endSimple()
		return s
	}
	s := &awkStmt{kind: "expr", exprs: []*awkNode{p.expr(false)}}
	p.endSimple()
	return s
}

func (p *awkParser) printList() []*awkNode {
	list := []*awkNode{p.expr(true)}
	for p.accept("op", ",") {
		p.optNls()
		list = append(list, p.expr(true))
	}
	return list
}

func (p *awkParser) exprList(end string) []*awkNode {
	var list []*awkNode
	p.optNls()
	for !p.accept("op", end) {
		if len(list) > 0 {
			p.expect("op", ",")
			p.optNls()
		}
		list = append(list, p.expr(false))
		p.optNls()
	}
	return list
}

// expr is an expression; noGT: in print's list, where > redirects.
func (p *awkParser) expr(noGT bool) *awkNode {
	return p.ternary(noGT)
}

func (p *awkParser) ternary(noGT bool) *awkNode {
	c := p.or(noGT)
	if p.accept("op", "?") {
		p.optNls()
		a := p.ternary(noGT)
		p.optNls()
		p.expect("op", ":")
		p.optNls()
		b := p.ternary(noGT)
		return &awkNode{op: "cond", kids: []*awkNode{c, a, b}}
	}
	if isLvalue(c) {
		for _, o := range []string{"=", "+=", "-=", "*=", "/=", "%=", "^="} {
			if p.accept("op", o) {
				p.optNls()
				return &awkNode{op: "assign", s: o, kids: []*awkNode{c, p.ternary(noGT)}}
			}
		}
	}
	return c
}

func isLvalue(n *awkNode) bool { return n.op == "var" || n.op == "field" || n.op == "index" }

func (p *awkParser) or(noGT bool) *awkNode {
	l := p.and(noGT)
	for p.accept("op", "||") {
		p.optNls()
		l = &awkNode{op: "or", kids: []*awkNode{l, p.and(noGT)}}
	}
	return l
}

func (p *awkParser) and(noGT bool) *awkNode {
	l := p.in(noGT)
	for p.accept("op", "&&") {
		p.optNls()
		l = &awkNode{op: "and", kids: []*awkNode{l, p.in(noGT)}}
	}
	return l
}

func (p *awkParser) in(noGT bool) *awkNode {
	l := p.match(noGT)
	for p.is("kw", "in") {
		p.next()
		if !p.is("name", "") {
			p.fail()
		}
		l = &awkNode{op: "in", s: p.next().s, kids: []*awkNode{l}}
	}
	return l
}

func (p *awkParser) match(noGT bool) *awkNode {
	l := p.compare(noGT)
	for p.is("op", "~") || p.is("op", "!~") {
		o := p.next().s
		l = &awkNode{op: "match", s: o, kids: []*awkNode{l, p.compare(noGT)}}
	}
	return l
}

func (p *awkParser) compare(noGT bool) *awkNode {
	l := p.concat(noGT)
	for p.is("op", "|") && p.i+1 < len(p.t) && p.t[p.i+1].k == "kw" && p.t[p.i+1].s == "getline" { // cmd | getline [var]
		p.i += 2
		l = &awkNode{op: "getline", s: "|", kids: []*awkNode{p.getlineVar(), l}}
	}
	for _, o := range []string{"<=", ">=", "==", "!=", "<", ">"} {
		if o == ">" && noGT {
			continue
		}
		if p.accept("op", o) {
			return &awkNode{op: "bin", s: o, kids: []*awkNode{l, p.concat(noGT)}}
		}
	}
	return l
}

// concat is juxtaposition: an operand followed by another, with no operator between.
func (p *awkParser) concat(noGT bool) *awkNode {
	l := p.additive()
	for {
		t := p.peek()
		starts := t.k == "num" || t.k == "str" || t.k == "re" || t.k == "name" || t.k == "func" ||
			t.k == "op" && (t.s == "$" || t.s == "(" || t.s == "!" || t.s == "-" || t.s == "+" || t.s == "++" || t.s == "--")
		if t.k == "op" && (t.s == "-" || t.s == "+") || !starts || t.k == "kw" {
			return l
		}
		if t.k == "op" && t.s == "!" { // a ! b is not concatenation
			return l
		}
		l = &awkNode{op: "concat", kids: []*awkNode{l, p.additive()}}
	}
}

func (p *awkParser) additive() *awkNode {
	l := p.mult()
	for p.is("op", "+") || p.is("op", "-") {
		o := p.next().s
		l = &awkNode{op: "bin", s: o, kids: []*awkNode{l, p.mult()}}
	}
	return l
}

func (p *awkParser) mult() *awkNode {
	l := p.unary()
	for p.is("op", "*") || p.is("op", "/") || p.is("op", "%") {
		o := p.next().s
		l = &awkNode{op: "bin", s: o, kids: []*awkNode{l, p.unary()}}
	}
	return l
}

func (p *awkParser) unary() *awkNode {
	switch {
	case p.accept("op", "!"):
		return &awkNode{op: "un", s: "!", kids: []*awkNode{p.unary()}}
	case p.accept("op", "-"):
		return &awkNode{op: "un", s: "-", kids: []*awkNode{p.unary()}}
	case p.accept("op", "+"):
		return &awkNode{op: "un", s: "+", kids: []*awkNode{p.unary()}}
	}
	return p.power()
}

func (p *awkParser) power() *awkNode {
	l := p.incdec()
	if p.accept("op", "^") {
		return &awkNode{op: "bin", s: "^", kids: []*awkNode{l, p.unaryPow()}}
	}
	return l
}

// unaryPow is ^'s right side: right-associative, and -2^2 style signs bind looser.
func (p *awkParser) unaryPow() *awkNode {
	if p.accept("op", "-") {
		return &awkNode{op: "un", s: "-", kids: []*awkNode{p.unaryPow()}}
	}
	return p.power()
}

func (p *awkParser) incdec() *awkNode {
	if p.is("op", "++") || p.is("op", "--") {
		o := p.next().s
		v := p.primary()
		if !isLvalue(v) {
			p.fail()
		}
		return &awkNode{op: "incdec", s: o, kids: []*awkNode{v}}
	}
	v := p.primary()
	if isLvalue(v) && (p.is("op", "++") || p.is("op", "--")) {
		return &awkNode{op: "incdec", s: p.next().s, kids: []*awkNode{v}, post: true}
	}
	return v
}

func (p *awkParser) primary() *awkNode {
	t := p.next()
	switch t.k {
	case "num":
		return &awkNode{op: "num", n: t.n}
	case "str":
		return &awkNode{op: "str", s: t.s}
	case "re":
		re, err := awkRegexp(t.s)
		if err != nil {
			panic(awkErr("regular expression compile failed (" + err.Error() + ")\n" + t.s))
		}
		return &awkNode{op: "re", s: t.s, re: re}
	case "name":
		if p.accept("op", "[") {
			return &awkNode{op: "index", s: t.s, kids: p.exprList("]")}
		}
		if p.accept("op", "(") {
			line := p.line()
			n := &awkNode{op: "ucall", s: t.s, kids: p.exprList(")")}
			p.calls = append(p.calls, awkCall{t.s, len(n.kids), line})
			return n
		}
		return &awkNode{op: "var", s: t.s}
	case "func":
		n := &awkNode{op: "call", s: t.s}
		if p.accept("op", "(") {
			n.kids = p.exprList(")")
		} else if t.s != "length" {
			p.i--
			p.fail()
		}
		return n
	case "op":
		switch t.s {
		case "$":
			return &awkNode{op: "field", kids: []*awkNode{p.incdecOrPrimary()}}
		case "(":
			list := p.exprList(")")
			if len(list) == 1 {
				return &awkNode{op: "group", kids: list}
			}
			if p.is("kw", "in") { // (a, b) in arr
				p.next()
				return &awkNode{op: "in", s: p.next().s, kids: list}
			}
			p.fail()
		case "-":
			return &awkNode{op: "un", s: "-", kids: []*awkNode{p.unary()}}
		case "!":
			return &awkNode{op: "un", s: "!", kids: []*awkNode{p.unary()}}
		}
	case "kw":
		if t.s == "getline" { // getline [var] [< file]
			n := &awkNode{op: "getline", kids: []*awkNode{p.getlineVar(), nil}}
			if p.accept("op", "<") {
				n.s, n.kids[1] = "<", p.primary()
			}
			return n
		}
	}
	p.i--
	p.fail()
	return nil
}

// getlineVar is getline's optional variable: a name, an element or a field.
func (p *awkParser) getlineVar() *awkNode {
	if p.is("name", "") || p.is("op", "$") {
		return p.primary()
	}
	return nil
}

// incdecOrPrimary is what $ applies to: $NF, $(i+1), $i++ means ($i)++.
func (p *awkParser) incdecOrPrimary() *awkNode {
	if p.is("op", "++") || p.is("op", "--") {
		return p.incdec()
	}
	if p.accept("op", "-") {
		return &awkNode{op: "un", s: "-", kids: []*awkNode{p.primary()}}
	}
	return p.primary()
}

// awkRegexp is an awk ERE as Go's regexp reads it.
func awkRegexp(s string) (*regexp.Regexp, error) {
	return regexp.Compile(strings.ReplaceAll(s, `\/`, `/`))
}

// ---- running ----

// awkVal is a value: a number, a string, or a string from input that looks like a number (strnum).
type awkVal struct {
	s     string
	n     float64
	isNum bool // number or strnum: compares as a number
	isStr bool // has a string form already
}

func awkNum(n float64) awkVal { return awkVal{n: n, isNum: true} }
func awkStr(s string) awkVal  { return awkVal{s: s, isStr: true} }
func awkInput(s string) awkVal { // a field: strnum when it looks like a number
	v := awkVal{s: s, isStr: true}
	if t := strings.TrimSpace(s); t != "" {
		if n, err := strconv.ParseFloat(t, 64); err == nil && !strings.ContainsAny(t, "xXnN") {
			v.n, v.isNum = n, true
		}
	}
	return v
}

func (v awkVal) str(conv string) string {
	if v.isStr || !v.isNum { // a string, or uninitialized: ""
		return v.s
	}
	return awkFmtNum(v.n, conv)
}

func awkFmtNum(n float64, conv string) string {
	if n == math.Trunc(n) && math.Abs(n) < 1e16 {
		return strconv.FormatInt(int64(n), 10)
	}
	if math.IsNaN(n) {
		return "-nan" // x86 0/0 sets the sign bit, as mawk shows it
	}
	if math.IsInf(n, 0) {
		return map[bool]string{true: "inf", false: "-inf"}[n > 0]
	}
	return fmt.Sprintf(conv, n)
}

func (v awkVal) num() float64 {
	if v.isNum {
		return v.n
	}
	return awkStrNum(v.s)
}

// awkStrNum is the leading number in s, as awk converts "40.5%" to 40.5.
func awkStrNum(s string) float64 {
	n, _ := strconv.ParseFloat(strings.TrimSpace(numPrefix(s)), 64)
	return n
}

func (v awkVal) truth() bool {
	if v.isNum && !v.isStr {
		return v.n != 0
	}
	if v.isNum { // strnum
		return v.n != 0
	}
	return v.s != ""
}

type awkLoop int

const (
	awkNone awkLoop = iota
	awkBreak
	awkContinue
	awkNext
	awkExit
	awkReturn
)

// awkJump carries next or exit out of a function called inside an expression.
type awkJump awkLoop

// awkFrame is a function call's parameters and locals.
type awkFrame struct {
	vars   map[string]awkVal
	arrays map[string]map[string]awkVal
	local  map[string]bool
}

// awkReader is an open getline source: a file or a command's output.
type awkReader struct {
	lines []string
	i     int
	code  int
}

type awkRun struct {
	c         *call
	vars      map[string]awkVal
	arrays    map[string]map[string]awkVal
	fields    []string // $1..$NF
	record    string
	nf        int
	code      int
	steps     int
	read      int // bytes of main input read: each buys two steps
	files     map[string]*strings.Builder
	order     []string
	res       map[string]*regexp.Regexp
	funcs     map[string]*awkFunc
	frames    []*awkFrame
	ret       awkVal
	inputs    []string // main input: files and var=value assignments still to read
	cur       []string // lines of the main input file being read
	li        int
	readers   map[string]*awkReader
	pipes     map[string]*strings.Builder // print | cmd, run when closed
	pipeOrder []string
}

// local is the call frame that holds name, if a running function has it as a parameter.
func (r *awkRun) local(n string) *awkFrame {
	if len(r.frames) > 0 && r.frames[len(r.frames)-1].local[n] {
		return r.frames[len(r.frames)-1]
	}
	return nil
}

func (r *awkRun) isArray(n string) bool {
	if f := r.local(n); f != nil {
		_, ok := f.arrays[n]
		return ok
	}
	_, ok := r.arrays[n]
	return ok
}

func (r *awkRun) isScalar(n string) bool {
	if f := r.local(n); f != nil {
		_, ok := f.vars[n]
		return ok
	}
	_, ok := r.vars[n]
	return ok
}

// shell runs a command line as awk's sh -c would, through this engine's shell.
func (r *awkRun) shell(cmd, stdin string) (string, string, int) {
	r.steps += 1000
	r.tick()
	return r.c.sh(cmd, stdin)
}

// nextMain reads the next record of the main input, counting NR and FNR.
func (r *awkRun) nextMain() (string, bool) {
	for r.li >= len(r.cur) {
		if len(r.inputs) == 0 {
			return "", false
		}
		f := r.inputs[0]
		r.inputs = r.inputs[1:]
		if k, v, ok := strings.Cut(f, "="); strings.HasPrefix(f, "\x00") && ok {
			r.vars[k[1:]] = awkInput(v)
			continue
		}
		data := r.c.in
		if f != "-" && f != "/dev/stdin" {
			d, err := r.c.h.read(r.c.path(f))
			if err != nil {
				fmt.Fprintf(&r.c.err, "mawk: cannot open %s (%s)\n", f, err)
				r.code = 2
				continue
			}
			data = d
		}
		r.vars["FILENAME"], r.vars["FNR"] = awkStr(f), awkNum(0)
		r.cur, r.li, r.read = lines(data), 0, r.read+len(data)
	}
	r.li++
	r.vars["NR"] = awkNum(r.vars["NR"].num() + 1)
	r.vars["FNR"] = awkNum(r.vars["FNR"].num() + 1)
	return r.cur[r.li-1], true
}

// getline reads one line for a getline node: 1, 0 at the end, -1 if the source cannot be read.
func (r *awkRun) getline(n *awkNode) awkVal {
	var line string
	var ok bool
	switch n.s {
	case "":
		line, ok = r.nextMain()
	default:
		name := r.eval(n.kids[1]).str(r.conv())
		rd := r.readers[name]
		if rd == nil {
			rd = &awkReader{}
			if n.s == "|" {
				o, e, code := r.shell(name, "")
				r.c.err.WriteString(e)
				rd.lines, rd.code = lines(o), code
			} else if name == "-" || name == "/dev/stdin" {
				rd.lines = lines(r.c.in)
			} else if d, err := r.c.h.read(r.c.path(name)); err == nil {
				rd.lines = lines(d)
			} else {
				return awkNum(-1)
			}
			if r.readers == nil {
				r.readers = map[string]*awkReader{}
			}
			r.readers[name] = rd
		}
		if ok = rd.i < len(rd.lines); ok {
			line = rd.lines[rd.i]
			rd.i++
		}
	}
	if !ok {
		return awkNum(0)
	}
	if n.kids[0] != nil {
		r.assign(n.kids[0], awkInput(line))
	} else {
		r.setRecord(line)
	}
	return awkNum(1)
}

// closeIO closes a file, pipe or getline source by name, as close() does.
func (r *awkRun) closeIO(name string) awkVal {
	if b, ok := r.pipes[name]; ok {
		delete(r.pipes, name)
		r.pipeOrder = slices.DeleteFunc(r.pipeOrder, func(x string) bool { return x == name })
		o, e, code := r.shell(name, b.String())
		r.c.out.WriteString(o)
		r.c.err.WriteString(e)
		return awkNum(float64(code))
	}
	if rd, ok := r.readers[name]; ok {
		delete(r.readers, name)
		return awkNum(float64(rd.code))
	}
	for i, k := range r.order {
		if n, redir, _ := strings.Cut(k, "\x00"); n == name {
			r.order = slices.Delete(r.order, i, i+1)
			if err := r.c.h.write(r.c.path(name), r.files[name].String(), redir == ">>"); err != nil {
				fmt.Fprintf(&r.c.err, "mawk: cannot open \"%s\" for output\n", name)
			}
			delete(r.files, name)
			return awkNum(0)
		}
	}
	return awkNum(-1)
}

// ucall runs a user function: scalars by value, arrays by reference.
func (r *awkRun) ucall(n *awkNode) awkVal {
	fn := r.funcs[n.s]
	if fn == nil {
		panic(awkErr("function " + n.s + " never defined"))
	}
	if len(n.kids) > len(fn.params) {
		panic(awkErr("too many arguments in call to " + n.s))
	}
	if len(r.frames) >= 1000 {
		panic(awkErr("function call nesting too deep"))
	}
	f := &awkFrame{vars: map[string]awkVal{}, arrays: map[string]map[string]awkVal{}, local: map[string]bool{}}
	for _, p := range fn.params {
		f.local[p] = true
	}
	for i, a := range n.kids {
		p := fn.params[i]
		if a.op == "var" && (r.isArray(a.s) || fn.arrayParam[p] && !r.isScalar(a.s)) {
			f.arrays[p] = r.array(a.s)
		} else {
			f.vars[p] = r.eval(a)
		}
	}
	r.frames = append(r.frames, f)
	l := r.exec(fn.body)
	r.frames = r.frames[:len(r.frames)-1]
	if l == awkNext || l == awkExit {
		panic(awkJump(l))
	}
	ret := r.ret
	r.ret = awkVal{}
	return ret
}

// run executes a rule's action, catching next and exit from inside a function.
func (r *awkRun) run(body []*awkStmt) (l awkLoop) {
	depth := len(r.frames)
	defer func() {
		switch e := recover().(type) {
		case nil:
		case awkJump:
			r.frames, l = r.frames[:depth], awkLoop(e)
		default:
			panic(e)
		}
	}()
	return r.exec(body)
}

func (r *awkRun) get(n string) awkVal {
	if f := r.local(n); f != nil {
		return f.vars[n]
	}
	if n == "NF" {
		return awkNum(float64(r.nf))
	}
	return r.vars[n]
}

func (r *awkRun) conv() string {
	if v, ok := r.vars["CONVFMT"]; ok {
		return v.str("%.6g")
	}
	return "%.6g"
}

func (r *awkRun) ofmt() string {
	if v, ok := r.vars["OFMT"]; ok {
		return v.str("%.6g")
	}
	return "%.6g"
}

func (r *awkRun) setVar(n string, v awkVal) {
	if f := r.local(n); f != nil {
		if _, ok := f.arrays[n]; ok {
			panic(awkErr("can't assign to " + n + "; it's an array name."))
		}
		f.vars[n] = v
		return
	}
	if n == "NF" {
		r.setNF(int(v.num()))
		return
	}
	if _, ok := r.arrays[n]; ok {
		panic(awkErr("can't assign to " + n + "; it's an array name."))
	}
	r.vars[n] = v
}

func (r *awkRun) setRecord(s string) {
	r.record = s
	r.fields = r.split(s, r.vars["FS"].str("%.6g"))
	r.nf = len(r.fields)
}

// split cuts s at fs as awk does: " " is runs of blanks, one other character is itself, longer is a regex.
func (r *awkRun) split(s, fs string) []string {
	switch {
	case fs == " ":
		return strings.Fields(s)
	case s == "":
		return nil
	case len(fs) == 1 && fs != "\\":
		if fs == "\t" || !strings.ContainsAny(fs, `.[]()*+?^$|{}`) {
			return strings.Split(s, fs)
		}
	}
	re := r.regexp(fs)
	return re.Split(s, -1)
}

func (r *awkRun) regexp(s string) *regexp.Regexp {
	if re, ok := r.res[s]; ok {
		return re
	}
	re, err := awkRegexp(s)
	if err != nil {
		panic(awkErr("regular expression compile failed (" + err.Error() + ")\n" + s))
	}
	if len(r.res) < 64 {
		r.res[s] = re
	}
	return re
}

func (r *awkRun) field(i int) awkVal {
	switch {
	case i < 0:
		panic(awkErr(fmt.Sprintf("negative field index $%d", i)))
	case i == 0:
		return awkInput(r.record)
	case i <= r.nf:
		return awkInput(r.fields[i-1])
	}
	return awkStr("")
}

func (r *awkRun) setField(i int, s string) {
	if i < 0 {
		panic(awkErr(fmt.Sprintf("negative field index $%d", i)))
	}
	if i == 0 {
		r.setRecord(s)
		return
	}
	if i > 32767 {
		panic(awkErr(fmt.Sprintf("$%d exceeds maximum field(32767)", i)))
	}
	for r.nf < i {
		r.fields = append(r.fields, "")
		r.nf++
	}
	r.fields[i-1] = s
	r.rebuild()
}

func (r *awkRun) setNF(n int) {
	if n < 0 {
		n = 0
	}
	for len(r.fields) < n {
		r.fields = append(r.fields, "")
	}
	r.fields, r.nf = r.fields[:n], n
	r.rebuild()
}

func (r *awkRun) rebuild() {
	r.record = strings.Join(r.fields[:r.nf], r.vars["OFS"].str("%.6g"))
}

// long stops a program whose strings outgrow what a reply can carry.
func (r *awkRun) long(v awkVal) awkVal {
	if len(v.s) > maxOut {
		panic(awkErr("string too long"))
	}
	return v
}

// tick stops a program past 200k steps plus two for each byte of main input it read (a program over
// a 25k-line file takes millions), the output cap or the run's wall clock (checked every 4096 steps).
func (r *awkRun) tick() {
	if r.steps++; r.steps > 200_000+2*r.read || r.c.out.Len() > maxOut || r.steps%4096 == 0 && r.c.s.late() {
		panic(awkErr("program ran too long"))
	}
}

func (r *awkRun) key(kids []*awkNode) string {
	if len(kids) == 1 {
		return r.eval(kids[0]).str(r.conv())
	}
	parts := make([]string, len(kids))
	for i, k := range kids {
		parts[i] = r.eval(k).str(r.conv())
	}
	return strings.Join(parts, r.vars["SUBSEP"].str("%.6g"))
}

func (r *awkRun) array(n string) map[string]awkVal {
	if f := r.local(n); f != nil {
		if _, scalar := f.vars[n]; scalar {
			panic(awkErr("can't use scalar " + n + " as array"))
		}
		if f.arrays[n] == nil {
			f.arrays[n] = map[string]awkVal{}
		}
		return f.arrays[n]
	}
	if _, scalar := r.vars[n]; scalar {
		panic(awkErr("can't use scalar " + n + " as array"))
	}
	a, ok := r.arrays[n]
	if !ok {
		a = map[string]awkVal{}
		r.arrays[n] = a
	}
	return a
}

func (r *awkRun) assign(lv *awkNode, v awkVal) {
	r.long(v)
	switch lv.op {
	case "var":
		r.setVar(lv.s, v)
	case "field":
		r.setField(int(r.eval(lv.kids[0]).num()), v.str(r.conv()))
	case "index":
		r.array(lv.s)[r.key(lv.kids)] = v
	}
}

func (r *awkRun) eval(n *awkNode) awkVal {
	r.tick()
	switch n.op {
	case "num":
		return awkNum(n.n)
	case "str":
		return awkStr(n.s)
	case "re": // a bare regex matches $0
		return awkBool(n.re.MatchString(r.record))
	case "group":
		return r.eval(n.kids[0])
	case "var":
		if r.isArray(n.s) {
			panic(awkErr("can't use array " + n.s + " in scalar context"))
		}
		return r.get(n.s)
	case "ucall":
		return r.ucall(n)
	case "getline":
		return r.getline(n)
	case "field":
		return r.field(int(r.eval(n.kids[0]).num()))
	case "index":
		a := r.array(n.s)
		k := r.key(n.kids)
		v, ok := a[k]
		if !ok {
			a[k] = awkVal{} // referencing creates the element, as awk does
		}
		return v
	case "in":
		_, ok := r.array(n.s)[r.key(n.kids)]
		return awkBool(ok)
	case "assign":
		v := r.eval(n.kids[1])
		if n.s != "=" {
			v = awkNum(awkArith(n.s[:1], r.eval(n.kids[0]).num(), v.num()))
		} else if v.isNum && !v.isStr {
			v = awkNum(v.n)
		}
		r.assign(n.kids[0], v)
		return v
	case "incdec":
		old := r.eval(n.kids[0]).num()
		nv := old + 1
		if n.s == "--" {
			nv = old - 1
		}
		r.assign(n.kids[0], awkNum(nv))
		if n.post {
			return awkNum(old)
		}
		return awkNum(nv)
	case "cond":
		if r.eval(n.kids[0]).truth() {
			return r.eval(n.kids[1])
		}
		return r.eval(n.kids[2])
	case "and":
		return awkBool(r.eval(n.kids[0]).truth() && r.eval(n.kids[1]).truth())
	case "or":
		return awkBool(r.eval(n.kids[0]).truth() || r.eval(n.kids[1]).truth())
	case "un":
		v := r.eval(n.kids[0])
		switch n.s {
		case "!":
			return awkBool(!v.truth())
		case "-":
			return awkNum(-v.num())
		}
		return awkNum(v.num())
	case "match":
		s := r.eval(n.kids[0]).str(r.conv())
		re := n.kids[1].re
		if re == nil {
			re = r.regexp(r.eval(n.kids[1]).str(r.conv()))
		}
		return awkBool(re.MatchString(s) == (n.s == "~"))
	case "concat":
		return r.long(awkStr(r.eval(n.kids[0]).str(r.conv()) + r.eval(n.kids[1]).str(r.conv())))
	case "bin":
		l, rv := r.eval(n.kids[0]), r.eval(n.kids[1])
		switch n.s {
		case "<", "<=", ">", ">=", "==", "!=":
			if !l.isNum && !l.isStr { // uninitialized compares as "" or 0, whichever the other side is
				l = awkVal{isNum: true, isStr: true}
			}
			if !rv.isNum && !rv.isStr {
				rv = awkVal{isNum: true, isStr: true}
			}
			var c int
			if l.isNum && rv.isNum {
				c = cmpFloat(l.n, rv.n)
			} else {
				c = strings.Compare(l.str(r.conv()), rv.str(r.conv()))
			}
			return awkBool(map[string]bool{"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0, "!=": c != 0}[n.s])
		}
		return awkNum(awkArith(n.s, l.num(), rv.num()))
	case "call":
		return r.call(n)
	}
	panic(awkErr("syntax error"))
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func awkBool(b bool) awkVal {
	if b {
		return awkNum(1)
	}
	return awkNum(0)
}

func awkArith(op string, a, b float64) float64 {
	switch op {
	case "+":
		return a + b
	case "-":
		return a - b
	case "*":
		return a * b
	case "/":
		return a / b // mawk prints inf or -nan, it does not stop
	case "%":
		return math.Mod(a, b)
	case "^":
		return math.Pow(a, b)
	}
	return 0
}

func (r *awkRun) call(n *awkNode) awkVal {
	args := n.kids
	arg := func(i int) awkVal { return r.eval(args[i]) }
	str := func(i int) string { return arg(i).str(r.conv()) }
	need := func(lo, hi int) {
		if len(args) < lo || len(args) > hi {
			panic(awkErr("wrong number of arguments in call to " + n.s))
		}
	}
	re := func(i int) *regexp.Regexp {
		if args[i].op == "re" {
			return args[i].re
		}
		return r.regexp(str(i))
	}
	switch n.s {
	case "length":
		need(0, 1)
		if len(args) == 0 {
			return awkNum(float64(len(r.record))) // mawk counts bytes
		}
		if args[0].op == "var" && r.isArray(args[0].s) {
			return awkNum(float64(len(r.array(args[0].s))))
		}
		return awkNum(float64(len(str(0))))
	case "substr":
		need(2, 3)
		rs := str(0)
		start := math.Round(arg(1).num())
		end := float64(len(rs)) + 1
		if len(args) == 3 {
			end = start + math.Round(arg(2).num())
		}
		start, end = math.Max(start, 1), math.Min(end, float64(len(rs))+1)
		if end <= start {
			return awkStr("")
		}
		return awkStr(rs[int(start)-1 : int(end)-1])
	case "index":
		need(2, 2)
		s := str(0)
		i := strings.Index(s, str(1))
		if i < 0 {
			return awkNum(0)
		}
		return awkNum(float64(i + 1))
	case "split":
		need(2, 3)
		if args[1].op != "var" {
			panic(awkErr("split: second argument must be an array"))
		}
		s := str(0)
		fs := r.vars["FS"].str("%.6g")
		if len(args) == 3 {
			if args[2].op == "re" {
				fs = args[2].s
			} else {
				fs = str(2)
			}
		}
		parts := r.split(s, fs)
		if r.local(args[1].s) == nil {
			delete(r.vars, args[1].s)
		}
		a := r.array(args[1].s) // emptied in place: an array passed to a function stays shared
		clear(a)
		for i, p := range parts {
			a[strconv.Itoa(i+1)] = awkInput(p)
		}
		return awkNum(float64(len(parts)))
	case "sub", "gsub":
		need(2, 3)
		target := &awkNode{op: "field", kids: []*awkNode{{op: "num"}}}
		if len(args) == 3 {
			target = args[2]
			if !isLvalue(target) {
				panic(awkErr(n.s + ": third argument is not a variable"))
			}
		}
		rx, repl := re(0), str(1)
		s := r.eval(target).str(r.conv())
		count := 0
		out := rx.ReplaceAllStringFunc(s, func(m string) string {
			if n.s == "sub" && count > 0 {
				return m
			}
			count++
			var b strings.Builder
			for i := 0; i < len(repl); i++ {
				switch {
				case repl[i] == '\\' && i+1 < len(repl) && (repl[i+1] == '&' || repl[i+1] == '\\'):
					b.WriteByte(repl[i+1])
					i++
				case repl[i] == '&':
					b.WriteString(m)
				default:
					b.WriteByte(repl[i])
				}
			}
			return b.String()
		})
		if count > 0 {
			r.assign(target, awkStr(out))
		}
		return awkNum(float64(count))
	case "match":
		need(2, 2)
		s := str(0)
		loc := re(1).FindStringIndex(s)
		if loc == nil {
			r.vars["RSTART"], r.vars["RLENGTH"] = awkNum(0), awkNum(-1)
			return awkNum(0)
		}
		start := loc[0] + 1
		r.vars["RSTART"], r.vars["RLENGTH"] = awkNum(float64(start)), awkNum(float64(loc[1]-loc[0]))
		return awkNum(float64(start))
	case "sprintf":
		if len(args) == 0 {
			panic(awkErr("wrong number of arguments in call to sprintf"))
		}
		vals := make([]awkVal, len(args)-1)
		for i := range vals {
			vals[i] = arg(i + 1)
		}
		return awkStr(r.printf(str(0), vals))
	case "tolower":
		need(1, 1)
		return awkStr(strings.ToLower(str(0)))
	case "toupper":
		need(1, 1)
		return awkStr(strings.ToUpper(str(0)))
	case "int":
		need(1, 1)
		return awkNum(math.Trunc(arg(0).num()))
	case "sqrt", "exp", "log", "sin", "cos":
		need(1, 1)
		f := map[string]func(float64) float64{"sqrt": math.Sqrt, "exp": math.Exp, "log": math.Log, "sin": math.Sin, "cos": math.Cos}[n.s]
		return awkNum(f(arg(0).num()))
	case "atan2":
		need(2, 2)
		return awkNum(math.Atan2(arg(0).num(), arg(1).num()))
	case "rand":
		return awkNum(rand.Float64())
	case "srand":
		return awkNum(0)
	case "close":
		need(1, 1)
		return r.closeIO(str(0))
	case "fflush":
		return awkNum(0)
	case "system":
		need(1, 1)
		o, e, code := r.shell(str(0), "")
		r.c.out.WriteString(o)
		r.c.err.WriteString(e)
		return awkNum(float64(code))
	}
	panic(errAwkUnc{})
}

// printf formats as awk's printf does: %c %d %i %o %x %X %u %e %E %f %g %G %s %%, with flags, width and precision (also *).
func (r *awkRun) printf(format string, vals []awkVal) string {
	var b strings.Builder
	next := func() awkVal {
		if len(vals) == 0 {
			return awkStr("")
		}
		v := vals[0]
		vals = vals[1:]
		return v
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			b.WriteByte(format[i])
			continue
		}
		j := i + 1
		var spec strings.Builder
		for j < len(format) && strings.IndexByte("-+ #0123456789.*", format[j]) >= 0 {
			if format[j] == '*' {
				spec.WriteString(strconv.Itoa(int(next().num())))
			} else {
				spec.WriteByte(format[j])
			}
			j++
		}
		if j >= len(format) {
			b.WriteString(format[i:])
			break
		}
		verb, pct := format[j], i
		i = j
		sp := spec.String()
		for _, f := range strings.FieldsFunc(sp, func(c rune) bool { return c < '0' || c > '9' }) {
			if n, _ := strconv.Atoi(f); n > 4096 || len(f) > 5 {
				panic(awkErr("printf width or precision too large"))
			}
		}
		switch verb {
		case '%':
			b.WriteByte('%')
		case 'd', 'i':
			fmt.Fprintf(&b, "%"+sp+"d", int64(next().num()))
		case 'o', 'x', 'X':
			fmt.Fprintf(&b, "%"+sp+string(verb), uint64(int64(next().num())))
		case 'u':
			fmt.Fprintf(&b, "%"+sp+"d", uint64(int64(next().num())))
		case 'e', 'E', 'f', 'F', 'g', 'G':
			fmt.Fprintf(&b, "%"+sp+string(verb), next().num())
		case 'c':
			v := next()
			s := v.str(r.conv())
			if v.isNum && !v.isStr {
				s = string(rune(int(v.n)))
			} else if s != "" {
				s = string([]rune(s)[0])
			}
			fmt.Fprintf(&b, "%"+sp+"s", s)
		case 's':
			fmt.Fprintf(&b, "%"+sp+"s", next().str(r.conv()))
		default:
			b.WriteString(format[pct : i+1])
		}
	}
	return b.String()
}

func (r *awkRun) out(s string, redir string, dest *awkNode) {
	if dest == nil {
		r.c.out.WriteString(s)
		return
	}
	name := r.eval(dest).str(r.conv())
	if redir == "|" {
		if r.pipes == nil {
			r.pipes = map[string]*strings.Builder{}
		}
		if r.pipes[name] == nil {
			r.pipes[name] = &strings.Builder{}
			r.pipeOrder = append(r.pipeOrder, name)
		}
		if r.pipes[name].Len() < maxOut {
			r.pipes[name].WriteString(s)
		}
		return
	}
	switch name {
	case "/dev/stdout", "-":
		r.c.out.WriteString(s)
		return
	case "/dev/stderr":
		r.c.err.WriteString(s)
		return
	}
	f, ok := r.files[name]
	if !ok {
		f = &strings.Builder{}
		r.files[name] = f
		r.order = append(r.order, name+"\x00"+redir)
	}
	f.WriteString(s)
}

func (r *awkRun) exec(body []*awkStmt) awkLoop {
	for _, s := range body {
		r.tick()
		switch s.kind {
		case "expr":
			r.eval(s.exprs[0])
		case "print":
			var parts []string
			for _, e := range s.exprs {
				v := r.eval(e)
				if v.isNum && !v.isStr {
					parts = append(parts, awkFmtNum(v.n, r.ofmt()))
				} else {
					parts = append(parts, v.s)
				}
			}
			line := r.record
			if len(s.exprs) > 0 {
				line = strings.Join(parts, r.vars["OFS"].str("%.6g"))
			}
			r.out(line+r.vars["ORS"].str("%.6g"), s.redir, s.dest)
		case "printf":
			vals := make([]awkVal, len(s.exprs)-1)
			for i := range vals {
				vals[i] = r.eval(s.exprs[i+1])
			}
			r.out(r.printf(r.eval(s.exprs[0]).str(r.conv()), vals), s.redir, s.dest)
		case "if":
			body := s.els
			if r.eval(s.cond).truth() {
				body = s.body
			}
			if l := r.exec(body); l != awkNone {
				return l
			}
		case "while", "do", "for":
			if s.init != nil {
				r.exec([]*awkStmt{s.init})
			}
			first := s.kind == "do"
			for first || s.cond == nil || r.eval(s.cond).truth() {
				first = false
				l := r.exec(s.body)
				if l == awkBreak {
					break
				}
				if l >= awkNext {
					return l
				}
				if s.step != nil {
					r.exec([]*awkStmt{s.step})
				}
				r.tick()
			}
		case "forin":
			a := r.array(s.exprs[0].s)
			keys := slices.Collect(maps.Keys(a))
			slices.SortFunc(keys, func(x, y string) int { // keys in a stable order (numbers numerically), not mawk's hash order: a replay prints the same lines
				nx, ex := strconv.ParseFloat(x, 64)
				ny, ey := strconv.ParseFloat(y, 64)
				if ex == nil && ey == nil {
					return cmpFloat(nx, ny)
				}
				return strings.Compare(x, y)
			})
			for _, k := range keys {
				r.setVar(s.name, awkInput(k))
				l := r.exec(s.body)
				if l == awkBreak {
					break
				}
				if l >= awkNext {
					return l
				}
			}
		case "block":
			if l := r.exec(s.body); l != awkNone {
				return l
			}
		case "next":
			return awkNext
		case "nextfile":
			r.cur = nil
			return awkNext
		case "return":
			r.ret = awkVal{}
			if len(s.exprs) > 0 {
				r.ret = r.eval(s.exprs[0])
			}
			return awkReturn
		case "break":
			return awkBreak
		case "continue":
			return awkContinue
		case "exit":
			if len(s.exprs) > 0 {
				r.code = int(r.eval(s.exprs[0]).num())
			}
			return awkExit
		case "delete":
			if s.exprs == nil {
				clear(r.array(s.name))
			} else {
				delete(r.array(s.name), r.key(s.exprs))
			}
		}
	}
	return awkNone
}

func cmdAwk(c *call) (code int) {
	fs := " "
	assigns := map[string]string{}
	var assignOrder []string
	args := c.args[1:]
	var prog string
	haveProg := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		a := args[0]
		args = args[1:]
		val := func(flag string) (string, bool) {
			if v := strings.TrimPrefix(a, flag); v != "" {
				return v, true
			}
			if len(args) == 0 {
				return "", false
			}
			v := args[0]
			args = args[1:]
			return v, true
		}
		var ok bool
		var v string
		switch {
		case a == "--":
			goto done
		case strings.HasPrefix(a, "-F"):
			v, ok = val("-F")
			fs = v
			if fs == "t" {
				fs = "\t"
			}
		case strings.HasPrefix(a, "-v"):
			v, ok = val("-v")
			k, x, found := strings.Cut(v, "=")
			ok = ok && found
			assigns[k] = x
			assignOrder = append(assignOrder, k)
		case strings.HasPrefix(a, "-f"):
			v, ok = val("-f")
			d, err := c.h.read(c.path(v))
			if err != nil {
				fmt.Fprintf(&c.err, "mawk: couldn't open file %s.\n", v)
				return 2
			}
			prog, haveProg = d, true
		default:
			return uncov
		}
		if !ok {
			return uncov
		}
	}
done:
	if !haveProg {
		if len(args) == 0 {
			c.err.WriteString("usage: mawk [-F value] [-v var=value] [--] 'program text' [file ...]\nusage: mawk [-F value] [-v var=value] [-f program-file] [--] [file ...]\n")
			return 2
		}
		prog, args = args[0], args[1:]
	}
	var rules []*awkRule
	var funcs map[string]*awkFunc
	var perr any
	func() {
		defer func() { perr = recover() }()
		toks, err := awkLex(prog)
		if err != nil {
			panic(awkErr(err.Error()))
		}
		ps := &awkParser{t: toks}
		rules = ps.program()
		funcs = ps.funcs
	}()
	switch e := perr.(type) {
	case nil:
	case errAwkUnc:
		return uncov
	case awkErr:
		if !strings.HasPrefix(string(e), "line ") {
			e = "line 1: " + e
		}
		fmt.Fprintf(&c.err, "mawk: %s\n", e)
		return 2
	default:
		panic(e)
	}
	r := &awkRun{c: c, vars: map[string]awkVal{}, arrays: map[string]map[string]awkVal{}, files: map[string]*strings.Builder{}, res: map[string]*regexp.Regexp{}, funcs: funcs}
	unescape := func(s string) string { // -v values and command-line assignments take escapes
		toks, err := awkLex(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`)
		if err != nil || toks[0].k != "str" {
			return s
		}
		return toks[0].s
	}
	r.vars["FS"], r.vars["OFS"], r.vars["ORS"], r.vars["RS"] = awkStr(unescape(fs)), awkStr(" "), awkStr("\n"), awkStr("\n")
	r.vars["SUBSEP"], r.vars["NR"], r.vars["FNR"], r.vars["FILENAME"] = awkStr("\x1c"), awkNum(0), awkNum(0), awkStr("")
	r.vars["RSTART"], r.vars["RLENGTH"] = awkNum(0), awkNum(-1)
	for _, k := range assignOrder {
		r.vars[k] = awkInput(unescape(assigns[k]))
	}
	exited := false
	// the shell counts the steps its input did not pay for: an awk step costs about 1/256 of a shell's
	defer func() { c.s.steps += max(0, r.steps-2*r.read) / 256 }()
	defer func() {
		if e := recover(); e != nil {
			m, ok := e.(awkErr)
			if !ok {
				panic(e)
			}
			fmt.Fprintf(&c.err, "mawk: run time error: %s\n\tFILENAME=\"%s\" FNR=%s NR=%s\n", m, r.vars["FILENAME"].str("%.6g"), r.vars["FNR"].str("%.6g"), r.vars["NR"].str("%.6g"))
			r.code = 2
			r.flush()
			code = 2
		}
	}()
	for _, a := range args { // the main input, which getline in BEGIN may read already
		if k, v, ok := strings.Cut(a, "="); ok && validName(k) {
			r.inputs = append(r.inputs, "\x00"+k+"="+unescape(v))
			continue
		}
		r.inputs = append(r.inputs, a)
	}
	if !slices.ContainsFunc(r.inputs, func(f string) bool { return !strings.HasPrefix(f, "\x00") }) {
		r.inputs = append(r.inputs, "-")
	}
	runRules := func(pick func(*awkRule) bool) bool {
		for _, ru := range rules {
			if pick(ru) && r.run(ru.action) == awkExit {
				return true
			}
		}
		return false
	}
	// record runs the main rules on one record; next and exit may come from inside a function.
	record := func() (res awkLoop) {
		defer func() {
			switch e := recover().(type) {
			case nil:
			case awkJump:
				r.frames, res = nil, awkLoop(e)
			default:
				panic(e)
			}
		}()
		for _, ru := range rules {
			if ru.begin || ru.end {
				continue
			}
			switch {
			case ru.pat2 != nil:
				if !ru.inRange {
					if !r.eval(ru.pat).truth() {
						continue
					}
					ru.inRange = true
				}
				if r.eval(ru.pat2).truth() {
					ru.inRange = false
				}
			case ru.pat != nil && !r.eval(ru.pat).truth():
				continue
			}
			if ru.action == nil {
				r.out(r.record+r.vars["ORS"].str("%.6g"), "", nil)
				continue
			}
			if l := r.exec(ru.action); l == awkNext || l == awkExit {
				return l
			}
		}
		return awkNone
	}
	exited = runRules(func(ru *awkRule) bool { return ru.begin })
	if !exited && slices.ContainsFunc(rules, func(ru *awkRule) bool { return !ru.begin }) {
		for {
			l, ok := r.nextMain()
			if !ok {
				break
			}
			r.setRecord(l)
			if record() == awkExit {
				break
			}
		}
	}
	runRules(func(ru *awkRule) bool { return ru.end }) // exit in BEGIN or a rule still runs END, as awk does
	r.flush()
	return r.code
}

// flush writes what print > "file" collected, as the files are closed at exit.
func (r *awkRun) flush() {
	for _, k := range r.order {
		name, redir, _ := strings.Cut(k, "\x00")
		if err := r.c.h.write(r.c.path(name), r.files[name].String(), redir == ">>"); err != nil {
			fmt.Fprintf(&r.c.err, "mawk: cannot open \"%s\" for output\n", name)
			r.code = 2
		}
	}
	r.order = nil
	for _, name := range slices.Clone(r.pipeOrder) {
		r.closeIO(name)
	}
}
