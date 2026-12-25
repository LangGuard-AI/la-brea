package vite

// A bounded JavaScript scanner: enough of js-tokens and es-module-lexer to strip literals as
// strip-literal does (Vite finds import.meta.glob and new Worker in the stripped code) and to
// find dynamic imports with a literal specifier (Vite's import analysis). Positions are UTF-16
// units, as in JavaScript.

const maxCode = 1 << 16 // a request line is at most 16 KB (Node's header limit); a stub is a few times that

type tokKind int

const (
	tEOF tokKind = iota
	tIdent
	tNum
	tStr   // '...' or "..."
	tTmpl  // a whole template literal; parts and expressions in tmpl
	tRegex // /.../flags
	tPunct
)

type token struct {
	kind       tokKind
	start, end int    // in UTF-16 units
	text       string // identifier, punctuator, number text, regex source
	val        string // a string's cooked value
	ok         bool   // a string or template that is terminated and well-formed
	nl         bool   // a line break comes before it: where automatic semicolon insertion ends a statement
	tmpl       *tmplLit
}

type tmplLit struct {
	quasis []string  // cooked text between expressions
	raws   []string  // raw text between expressions
	exprs  [][]token // each ${...}'s tokens
}

// scanner tokenizes code; the stripped copy blanks literal contents and comments.
type scanner struct {
	c     []uint16
	i     int
	clean []uint16
	last  *token // the previous significant token, for the regex-or-division choice
	depth int
}

func newScanner(code []uint16) *scanner {
	sc := &scanner{c: code, clean: append([]uint16(nil), code...)}
	return sc
}

func (sc *scanner) blank(from, to int) {
	for k := from; k < to && k < len(sc.clean); k++ {
		if sc.clean[k] != '\n' {
			sc.clean[k] = ' '
		}
	}
}

func isIDStart(c uint16) bool {
	return c == '$' || c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 && c != 0x2028 && c != 0x2029 && c != 0xa0 && c != 0xfeff
}

func isIDPart(c uint16) bool { return isIDStart(c) || c >= '0' && c <= '9' }

func isSpace(c uint16) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == 0xa0 || c == 0xfeff || c == 0x2028 || c == 0x2029
}

func lineTerm(c uint16) bool { return c == '\n' || c == '\r' || c == 0x2028 || c == 0x2029 }

// regexAllowed: after these a '/' starts a regular expression, not a division.
func (sc *scanner) regexAllowed() bool {
	t := sc.last
	if t == nil {
		return true
	}
	switch t.kind {
	case tNum, tStr, tTmpl, tRegex:
		return false
	case tIdent:
		switch t.text {
		case "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await":
			return true
		}
		return false
	case tPunct:
		return t.text != ")" && t.text != "]" && t.text != "}"
	}
	return true
}

// next returns the next significant token; comments are skipped (and blanked).
func (sc *scanner) next() token {
	nl := false
	for sc.i < len(sc.c) {
		c := sc.c[sc.i]
		if isSpace(c) {
			nl = nl || lineTerm(c)
			sc.i++
			continue
		}
		if c == '/' && sc.i+1 < len(sc.c) && sc.c[sc.i+1] == '/' {
			s := sc.i
			for sc.i < len(sc.c) && !lineTerm(sc.c[sc.i]) {
				sc.i++
			}
			sc.blank(s, sc.i)
			continue
		}
		if c == '/' && sc.i+1 < len(sc.c) && sc.c[sc.i+1] == '*' {
			s := sc.i
			e := indexU16(sc.c, sc.i+2, "*/")
			if e < 0 {
				sc.i = len(sc.c)
			} else {
				sc.i = e + 2
			}
			for _, x := range sc.c[s:sc.i] {
				nl = nl || lineTerm(x)
			}
			sc.blank(s, sc.i)
			continue
		}
		break
	}
	if sc.i >= len(sc.c) {
		return token{kind: tEOF, start: sc.i, end: sc.i, nl: nl}
	}
	t := sc.lex()
	t.nl = nl
	sc.last = &t
	return t
}

func (sc *scanner) lex() token {
	s := sc.i
	c := sc.c[s]
	switch {
	case isIDStart(c) || c == '\\':
		for sc.i < len(sc.c) && (isIDPart(sc.c[sc.i]) || sc.c[sc.i] == '\\') {
			sc.i++
		}
		return token{kind: tIdent, start: s, end: sc.i, text: str16(sc.c[s:sc.i])}
	case c >= '0' && c <= '9' || c == '.' && s+1 < len(sc.c) && sc.c[s+1] >= '0' && sc.c[s+1] <= '9':
		hex := c == '0' && s+1 < len(sc.c) && (sc.c[s+1] == 'x' || sc.c[s+1] == 'X')
		for sc.i < len(sc.c) && (isIDPart(sc.c[sc.i]) || sc.c[sc.i] == '.' ||
			!hex && (sc.c[sc.i] == '+' || sc.c[sc.i] == '-') && (sc.c[sc.i-1] == 'e' || sc.c[sc.i-1] == 'E')) { // 1e-7
			sc.i++
		}
		return token{kind: tNum, start: s, end: sc.i, text: str16(sc.c[s:sc.i])}
	case c == '"' || c == '\'':
		return sc.str(c)
	case c == '`':
		return sc.template()
	case c == '/' && sc.regexAllowed():
		return sc.regex()
	}
	for _, p := range []string{">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>"} {
		if hasU16(sc.c, s, p) {
			sc.i += len(p)
			return token{kind: tPunct, start: s, end: sc.i, text: p}
		}
	}
	sc.i++
	return token{kind: tPunct, start: s, end: sc.i, text: string(rune(c))}
}

func (sc *scanner) str(q uint16) token {
	s := sc.i
	sc.i++
	var b []uint16
	ok, bad := false, false
	for sc.i < len(sc.c) {
		c := sc.c[sc.i]
		if c == q {
			sc.i++
			ok = true
			break
		}
		if c == '\n' || c == '\r' { // js-tokens: an unterminated string ends at the line's end
			break
		}
		if c == '\\' {
			v, n, good := escape(sc.c, sc.i)
			bad = bad || !good
			b = append(b, v...)
			sc.i += n
			continue
		}
		b = append(b, c)
		sc.i++
	}
	end := sc.i
	inner := end - 1
	if !ok {
		inner = end
	}
	sc.blank(s+1, inner)
	return token{kind: tStr, start: s, end: end, val: str16(b), ok: ok && !bad}
}

// escape cooks the escape sequence at c[i] ('\\'): its value, its length, and whether it is valid.
func escape(c []uint16, i int) ([]uint16, int, bool) {
	if i+1 >= len(c) {
		return nil, 1, false
	}
	e := c[i+1]
	switch e {
	case 'n':
		return []uint16{'\n'}, 2, true
	case 't':
		return []uint16{'\t'}, 2, true
	case 'r':
		return []uint16{'\r'}, 2, true
	case 'b':
		return []uint16{'\b'}, 2, true
	case 'f':
		return []uint16{'\f'}, 2, true
	case 'v':
		return []uint16{'\v'}, 2, true
	case '0':
		if i+2 < len(c) && c[i+2] >= '0' && c[i+2] <= '9' {
			return nil, 2, false // legacy octal: not in templates or strict code
		}
		return []uint16{0}, 2, true
	case '\r':
		if i+2 < len(c) && c[i+2] == '\n' {
			return nil, 3, true
		}
		return nil, 2, true
	case '\n', 0x2028, 0x2029:
		return nil, 2, true
	case 'x':
		if i+3 < len(c) {
			if v, ok := hexVal(c[i+2 : i+4]); ok {
				return []uint16{uint16(v)}, 4, true
			}
		}
		return nil, 2, false
	case 'u':
		if i+2 < len(c) && c[i+2] == '{' {
			e := i + 3
			for e < len(c) && c[e] != '}' && e-i < 10 {
				e++
			}
			if e < len(c) && c[e] == '}' {
				if v, ok := hexVal(c[i+3 : e]); ok && v <= 0x10ffff {
					return u16(string(rune(v))), e + 1 - i, true
				}
			}
			return nil, 2, false
		}
		if i+5 < len(c) {
			if v, ok := hexVal(c[i+2 : i+6]); ok {
				return []uint16{uint16(v)}, 6, true
			}
		}
		return nil, 2, false
	}
	if e >= '1' && e <= '9' {
		return nil, 2, false
	}
	return []uint16{e}, 2, true
}

func hexVal(u []uint16) (int, bool) {
	if len(u) == 0 {
		return 0, false
	}
	v := 0
	for _, c := range u {
		switch {
		case c >= '0' && c <= '9':
			v = v*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v*16 + int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v*16 + int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

func (sc *scanner) template() token {
	s := sc.i
	sc.i++
	tl := &tmplLit{}
	var cooked, raw []uint16
	ok, good := false, true
	qs := sc.i
	for sc.i < len(sc.c) {
		c := sc.c[sc.i]
		if c == '`' {
			sc.blank(qs, sc.i)
			sc.i++
			ok = true
			break
		}
		if c == '\\' {
			v, n, g := escape(sc.c, sc.i)
			good = good && g
			cooked = append(cooked, v...)
			raw = append(raw, sc.c[sc.i:min(sc.i+n, len(sc.c))]...)
			sc.i += n
			continue
		}
		if c == '$' && sc.i+1 < len(sc.c) && sc.c[sc.i+1] == '{' {
			sc.blank(qs, sc.i)
			tl.quasis, tl.raws = append(tl.quasis, str16(cooked)), append(tl.raws, str16(raw))
			cooked, raw = nil, nil
			sc.i += 2
			if sc.depth > 32 {
				sc.i = len(sc.c)
				break
			}
			sc.depth++
			sc.last = nil
			var ex []token
			depth := 0
			for {
				t := sc.next()
				if t.kind == tEOF {
					break
				}
				if t.kind == tPunct && t.text == "{" {
					depth++
				}
				if t.kind == tPunct && t.text == "}" {
					if depth == 0 {
						break
					}
					depth--
				}
				ex = append(ex, t)
			}
			sc.depth--
			tl.exprs = append(tl.exprs, ex)
			qs = sc.i
			continue
		}
		cooked, raw = append(cooked, c), append(raw, c)
		sc.i++
	}
	if !ok {
		sc.blank(qs, sc.i)
	}
	tl.quasis, tl.raws = append(tl.quasis, str16(cooked)), append(tl.raws, str16(raw))
	return token{kind: tTmpl, start: s, end: sc.i, ok: ok && good, tmpl: tl}
}

func (sc *scanner) regex() token {
	s := sc.i
	sc.i++
	class := false
	for sc.i < len(sc.c) && !lineTerm(sc.c[sc.i]) {
		c := sc.c[sc.i]
		if c == '\\' {
			sc.i += 2
			continue
		}
		if c == '[' {
			class = true
		} else if c == ']' {
			class = false
		} else if c == '/' && !class {
			break
		}
		sc.i++
	}
	sc.i = min(sc.i, len(sc.c))
	body := str16(sc.c[s+1 : sc.i])
	sc.blank(s+1, sc.i)
	closed := sc.i < len(sc.c) && sc.c[sc.i] == '/'
	if !closed {
		return token{kind: tRegex, start: sc.i, end: sc.i, text: body} // unterminated: es-module-lexer fails at the line's end
	}
	sc.i++
	fs := sc.i
	for sc.i < len(sc.c) && isIDPart(sc.c[sc.i]) {
		sc.i++
	}
	return token{kind: tRegex, start: s, end: sc.i, text: body, val: str16(sc.c[fs:sc.i]), ok: true}
}

func indexU16(c []uint16, from int, s string) int {
	for i := from; i+len(s) <= len(c); i++ {
		if hasU16(c, i, s) {
			return i
		}
	}
	return -1
}

func hasU16(c []uint16, i int, s string) bool {
	if i+len(s) > len(c) {
		return false
	}
	for k := 0; k < len(s); k++ {
		if c[i+k] != uint16(s[k]) {
			return false
		}
	}
	return true
}

// tokens scans all of code; the flat list holds template expressions' tokens inside their template.
func tokens(code []uint16) ([]token, []uint16) {
	sc := newScanner(code)
	var out []token
	for len(out) < maxCode {
		t := sc.next()
		if t.kind == tEOF {
			break
		}
		out = append(out, t)
	}
	return out, sc.clean
}

// eachToken calls f for every token of ts and of its template literals' expressions.
func eachToken(ts []token, f func(ts []token, i int)) {
	for i, t := range ts {
		if t.kind == tTmpl && t.tmpl != nil {
			for _, ex := range t.tmpl.exprs {
				eachToken(ex, f)
			}
		}
		f(ts, i)
	}
}

// dynImport is import("specifier") with a literal specifier, as es-module-lexer reports it.
type dynImport struct {
	start, end       int // the specifier literal, quotes included
	expStart, expEnd int // import( ... )
	spec             string
}

// dynImports finds dynamic imports anywhere in code, template expressions included.
func dynImports(code []uint16) []dynImport {
	toks, _ := tokens(code)
	var out []dynImport
	var walk func(ts []token)
	walk = func(ts []token) {
		for i, t := range ts {
			if t.kind == tTmpl {
				for _, ex := range t.tmpl.exprs {
					walk(ex)
				}
				continue
			}
			if t.kind != tIdent || t.text != "import" || i+2 >= len(ts) || ts[i+1].kind != tPunct || ts[i+1].text != "(" {
				continue
			}
			if i > 0 && ts[i-1].kind == tPunct && (ts[i-1].text == "." || ts[i-1].text == "?.") {
				continue
			}
			a := ts[i+2]
			lit := a.kind == tStr && a.ok || a.kind == tTmpl && a.ok && len(a.tmpl.exprs) == 0
			if !lit || i+3 >= len(ts) || ts[i+3].kind != tPunct || ts[i+3].text != ")" && ts[i+3].text != "," {
				continue
			}
			v := a.val
			if a.kind == tTmpl {
				v = a.tmpl.quasis[0]
			}
			ee := ts[i+3].end
			for k, d := i+3, 0; k < len(ts); k++ {
				if ts[k].kind == tPunct && (ts[k].text == "(" || ts[k].text == "[" || ts[k].text == "{") {
					d++
				} else if ts[k].kind == tPunct && (ts[k].text == ")" || ts[k].text == "]" || ts[k].text == "}") {
					if d == 0 {
						ee = ts[k].end
						break
					}
					d--
				}
			}
			out = append(out, dynImport{start: a.start, end: a.end, expStart: t.start, expEnd: ee, spec: v})
		}
	}
	walk(toks)
	return out
}

// staticImports finds top-level import declarations' specifiers (import "x", import a from "x").
func staticImports(code []uint16) []dynImport {
	toks, _ := tokens(code)
	var out []dynImport
	depth := 0
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == tPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
			continue
		}
		if depth != 0 || t.kind != tIdent || t.text != "import" || i+1 >= len(toks) {
			continue
		}
		if i > 0 && toks[i-1].kind == tPunct && (toks[i-1].text == "." || toks[i-1].text == "?.") {
			continue
		}
		n := toks[i+1]
		if n.kind == tPunct && (n.text == "(" || n.text == ".") {
			continue
		}
		j := i + 1
		if n.kind != tStr {
			for j < len(toks) && j < i+64 && !(toks[j].kind == tIdent && toks[j].text == "from") {
				j++
			}
			j++
		}
		if j < len(toks) && toks[j].kind == tStr && toks[j].ok {
			out = append(out, dynImport{start: toks[j].start, end: toks[j].end, expStart: t.start, expEnd: toks[j].end, spec: toks[j].val})
			i = j
		}
	}
	return out
}

// stripped is strip-literal's output for code: literal contents and comments blanked.
func stripped(code []uint16) []uint16 {
	_, clean := tokens(code)
	return clean
}
