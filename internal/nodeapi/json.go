// Package nodeapi emulates a Node.js 26.15.0 JSON API: V8's JSON.parse (its verdicts, error
// messages and CVE-2026-143945's crash), JSON.stringify of what it parsed, and an app that runs
// posted scripts. It runs no JavaScript.
package nodeapi

import (
	"strconv"
	"strings"
	"unicode/utf16"
)

// A JS string is UTF-16 code units, as V8 keeps it: positions, columns and lone surrogates are
// counted and printed as Node prints them.
type jsString []uint16

func jsStr(s string) jsString { return utf16.Encode([]rune(s)) }

func (s jsString) String() string { return string(utf16.Decode(s)) }

// V8 14.6's JsonParser, from json-parser.cc: tokens, messages and the positions they name.
type token int

const (
	tEOS token = iota
	tString
	tNumber
	tTrue
	tFalse
	tNull
	tWS
	tColon
	tComma
	tLBrack
	tRBrack
	tLBrace
	tRBrace
	tIllegal
)

// tokenOf is one_char_json_tokens; c < 0 is the end of the input.
func tokenOf(c int) token {
	switch {
	case c < 0:
		return tEOS
	case c == '"':
		return tString
	case c == '-' || c >= '0' && c <= '9':
		return tNumber
	case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		return tWS
	}
	switch c {
	case 't':
		return tTrue
	case 'f':
		return tFalse
	case 'n':
		return tNull
	case ':':
		return tColon
	case ',':
		return tComma
	case '[':
		return tLBrack
	case ']':
		return tRBrack
	case '{':
		return tLBrace
	case '}':
		return tRBrace
	}
	return tIllegal
}

// The MessageTemplates that name a position.
const (
	msgPropOrRBrace   = "Expected property name or '}'"
	msgCommaOrRBrack  = "Expected ',' or ']' after array element"
	msgCommaOrRBrace  = "Expected ',' or '}' after property value"
	msgColon          = "Expected ':' after property name"
	msgDoubleQuoted   = "Expected double-quoted property name"
	msgUnterminated   = "Unterminated string"
	msgControl        = "Bad control character in string literal"
	msgUnicode        = "Bad Unicode escape"
	msgEscape         = "Bad escaped character"
	msgMinus          = "No number after minus sign"
	msgFraction       = "Unterminated fractional number"
	msgExponent       = "Exponent part is missing a number"
	msgNonWhitespace  = "Unexpected non-whitespace character after"
	maxContext        = 10 // kMaxContextCharacters
	minContextSource  = 2*maxContext + 1
	nonWhitespaceTail = " JSON"
)

// SyntaxError is JSON.parse's failure: Message is e.message.
type SyntaxError struct{ Message jsString }

func (e *SyntaxError) Error() string { return e.Message.String() }

// value is what JSON.parse built: an object keeps V8's property order (integer keys first).
type value struct {
	kind byte // 's', 'n', 't', 'f', 'z' (null), 'a', 'o'
	str  jsString
	num  float64
	arr  []*value
	keys []jsString
	vals map[string]*value
}

type parser struct {
	s   jsString
	i   int
	err *SyntaxError
	// openArrays counts arrays still open that hold an element: CVE-2026-143945's shape
	openArrays int
	maxOpen    int
}

type bail struct{}

func (p *parser) cur() int {
	if p.i < len(p.s) {
		return int(p.s[p.i])
	}
	return -1
}

func (p *parser) skipWS() {
	for p.i < len(p.s) && tokenOf(int(p.s[p.i])) == tWS {
		p.i++
	}
}

func (p *parser) peek() token {
	p.skipWS()
	return tokenOf(p.cur())
}

func (p *parser) check(t token) bool {
	if p.peek() != t {
		return false
	}
	p.i++
	return true
}

// expect is Expect: the token at the cursor, whitespace already skipped.
func (p *parser) expect(t token, msg string) {
	if tokenOf(p.cur()) != t {
		p.report(tokenOf(p.cur()), msg)
	}
	p.i++
}

func (p *parser) expectNext(t token, msg string) {
	p.skipWS()
	p.expect(t, msg)
}

// report is ReportUnexpectedToken with the cursor at the error.
func (p *parser) report(t token, msg string) {
	line, col := p.location()
	where := " in JSON at position " + strconv.Itoa(p.i) + " (line " + strconv.Itoa(line) + " column " + strconv.Itoa(col) + ")"
	var m string
	switch {
	case msg == msgNonWhitespace:
		m = msg + nonWhitespaceTail + where[len(" in JSON"):]
	case msg != "":
		m = msg + where
	case t == tEOS:
		m = "Unexpected end of JSON input"
	case t == tNumber:
		m = "Unexpected number" + where
	case t == tString:
		m = "Unexpected string" + where
	}
	if m != "" {
		p.err = &SyntaxError{jsStr(m)}
		panic(bail{})
	}
	q := jsString{'"'}
	var out jsString
	n := len(p.s)
	switch src := p.s.String(); {
	case src == "[object Object]" || src == "undefined" || src == "Infinity" || src == "NaN":
		out = append(append(append(q, p.s...), q...), jsStr(" is not valid JSON")...)
	default:
		out = append(jsStr("Unexpected token '"), p.s[p.i], '\'', ',', ' ')
		switch {
		case n < minContextSource:
			out = append(append(append(out, q...), p.s...), q...)
		case p.i < maxContext:
			out = append(append(append(append(out, q...), p.s[:p.i+maxContext]...), q...), '.', '.', '.')
		case p.i < n-maxContext:
			out = append(append(append(append(append(out, '.', '.', '.'), q...), p.s[p.i-maxContext:p.i+maxContext]...), q...), '.', '.', '.')
		default:
			out = append(append(append(append(out, '.', '.', '.'), q...), p.s[p.i-maxContext:]...), q...)
		}
		out = append(out, jsStr(" is not valid JSON")...)
	}
	p.err = &SyntaxError{out}
	panic(bail{})
}

// location is CalculateFileLocation: \r, \n and \r\n end a line.
func (p *parser) location() (line, col int) {
	line, last, c := 1, 0, 0
	for ; c < p.i; c++ {
		if p.s[c] == '\r' && c < p.i-1 && p.s[c+1] == '\n' {
			c++
		}
		if p.s[c] == '\r' || p.s[c] == '\n' {
			line++
			last = c + 1
		}
	}
	return line, 1 + c - last
}

// unexpectedChar is ReportUnexpectedCharacter.
func (p *parser) unexpectedChar() {
	c := p.cur()
	if c > 0xff {
		p.report(tIllegal, "")
	}
	p.report(tokenOf(c), "")
}

// Parse is JSON.parse(src): the value, or the SyntaxError V8 throws.
func Parse(src jsString) (v *value, err *SyntaxError) {
	p := &parser{s: src}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(bail); !ok {
				panic(r)
			}
			v, err = nil, p.err
		}
	}()
	v = p.parse()
	if !p.check(tEOS) {
		p.report(tokenOf(p.cur()), msgNonWhitespace)
	}
	return v, nil
}

// frame is a continuation: an array or object being filled.
type frame struct {
	v   *value
	key jsString
}

func (p *parser) parse() *value {
	var stack []*frame
	var v *value
	for {
	produce:
		for {
			switch t := p.peek(); t {
			case tString:
				p.i++
				v = &value{kind: 's', str: p.scanString()}
			case tNumber:
				v = p.number()
			case tLBrace:
				p.i++
				if p.check(tRBrace) {
					v = newObject()
					break
				}
				f := &frame{v: newObject()}
				stack = append(stack, f)
				p.expectNext(tString, msgPropOrRBrace)
				f.key = p.scanString()
				p.expectNext(tColon, msgColon)
				continue
			case tLBrack:
				p.i++
				if p.check(tRBrack) {
					v = &value{kind: 'a'}
					break
				}
				stack = append(stack, &frame{v: &value{kind: 'a'}})
				continue
			case tTrue:
				p.literal("true")
				v = &value{kind: 't'}
			case tFalse:
				p.literal("false")
				v = &value{kind: 'f'}
			case tNull:
				p.literal("null")
				v = &value{kind: 'z'}
			default:
				p.unexpectedChar()
			}
			break produce
		}
		for {
			if len(stack) == 0 {
				return v
			}
			f := stack[len(stack)-1]
			if f.v.kind == 'o' {
				f.v.set(f.key, v)
				if p.check(tComma) {
					p.expectNext(tString, msgDoubleQuoted)
					f.key = p.scanString()
					p.expectNext(tColon, msgColon)
					break
				}
				p.expect(tRBrace, msgCommaOrRBrace)
			} else {
				if len(f.v.arr) == 0 {
					p.openArrays++
					p.maxOpen = max(p.maxOpen, p.openArrays)
				}
				f.v.arr = append(f.v.arr, v)
				if p.check(tComma) {
					break
				}
				p.expect(tRBrack, msgCommaOrRBrack)
				p.openArrays--
			}
			v = f.v
			stack = stack[:len(stack)-1]
		}
	}
}

// literal is ScanLiteral: the first letter matched already.
func (p *parser) literal(s string) {
	p.i++
	for _, c := range []byte(s[1:]) {
		if p.cur() < 0 {
			p.report(tEOS, "")
		}
		if p.cur() != int(c) {
			p.unexpectedChar()
		}
		p.i++
	}
}

func isDigit(c int) bool { return c >= '0' && c <= '9' }

// number is ParseJsonNumber.
func (p *parser) number() *value {
	start := p.i
	if p.cur() == '-' {
		p.i++
	}
	if p.cur() == '0' {
		p.i++
		if isDigit(p.cur()) {
			p.report(tNumber, "")
		}
	} else {
		if !isDigit(p.cur()) {
			p.report(tIllegal, msgMinus)
		}
		for isDigit(p.cur()) {
			p.i++
		}
	}
	if p.cur() == '.' {
		p.i++
		if !isDigit(p.cur()) {
			p.report(tIllegal, msgFraction)
		}
		for isDigit(p.cur()) {
			p.i++
		}
	}
	if p.cur() == 'e' || p.cur() == 'E' {
		p.i++
		if p.cur() == '-' || p.cur() == '+' {
			p.i++
		}
		if !isDigit(p.cur()) {
			p.report(tIllegal, msgExponent)
		}
		for isDigit(p.cur()) {
			p.i++
		}
	}
	f, _ := strconv.ParseFloat(p.s[start:p.i].String(), 64) // out of range: ±Inf, as V8's strtod
	return &value{kind: 'n', num: f}
}

// scanString is ScanJsonString after the opening quote.
func (p *parser) scanString() jsString {
	var out jsString
	for {
		c := p.cur()
		switch {
		case c < 0:
			p.report(tIllegal, msgUnterminated)
		case c == '"':
			p.i++
			return out
		case c < 0x20:
			p.report(tIllegal, msgControl)
		case c == '\\':
			p.i++
			e := p.cur()
			if e < 0 || e > 0xff {
				p.unexpectedChar()
			}
			switch e {
			case '"', '\\', '/':
				out = append(out, uint16(e))
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				var u uint16
				for range 4 {
					p.i++
					d := hexVal(p.cur())
					if d < 0 {
						p.report(tIllegal, msgUnicode)
					}
					u = u<<4 | uint16(d)
				}
				out = append(out, u)
			default:
				p.report(tIllegal, msgEscape)
			}
			p.i++
		default:
			out = append(out, uint16(c))
			p.i++
		}
	}
}

func hexVal(c int) int {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return -1
}

func newObject() *value { return &value{kind: 'o', vals: map[string]*value{}} }

// set is CreateDataProperty: a repeated key keeps its first place and takes the last value.
func (o *value) set(k jsString, v *value) {
	ks := keyOf(k)
	if _, ok := o.vals[ks]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[ks] = v
}

func (o *value) get(k string) *value {
	if o == nil || o.kind != 'o' {
		return nil
	}
	return o.vals[keyOf(jsStr(k))]
}

// keyOf is a property key as a map key, every code unit kept.
func keyOf(k jsString) string {
	b := make([]byte, 0, 2*len(k))
	for _, c := range k {
		b = append(b, byte(c>>8), byte(c))
	}
	return string(b)
}

// arrayIndex says k is a canonical array index, which V8 orders first, ascending.
func arrayIndex(k jsString) (uint32, bool) {
	if len(k) == 0 || len(k) > 10 || (k[0] == '0' && len(k) > 1) {
		return 0, false
	}
	var n uint64
	for _, c := range k {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return uint32(n), n < 1<<32-1
}

// Stringify is JSON.stringify(v).
func (v *value) Stringify() jsString {
	var b jsString
	v.stringify(&b)
	return b
}

func (v *value) stringify(b *jsString) {
	switch v.kind {
	case 's':
		quote(b, v.str)
	case 'n':
		*b = append(*b, jsStr(numberJSON(v.num))...)
	case 't':
		*b = append(*b, jsStr("true")...)
	case 'f':
		*b = append(*b, jsStr("false")...)
	case 'z':
		*b = append(*b, jsStr("null")...)
	case 'a':
		*b = append(*b, '[')
		for i, e := range v.arr {
			if i > 0 {
				*b = append(*b, ',')
			}
			e.stringify(b)
		}
		*b = append(*b, ']')
	case 'o':
		*b = append(*b, '{')
		for i, k := range v.orderedKeys() {
			if i > 0 {
				*b = append(*b, ',')
			}
			quote(b, k)
			*b = append(*b, ':')
			v.vals[keyOf(k)].stringify(b)
		}
		*b = append(*b, '}')
	}
}

func (v *value) orderedKeys() []jsString {
	var idx, rest []jsString
	for _, k := range v.keys {
		if _, ok := arrayIndex(k); ok {
			idx = append(idx, k)
		} else {
			rest = append(rest, k)
		}
	}
	for i := 1; i < len(idx); i++ { // few keys: insertion sort by numeric value
		for j := i; j > 0; j-- {
			a, _ := arrayIndex(idx[j-1])
			c, _ := arrayIndex(idx[j])
			if a < c {
				break
			}
			idx[j-1], idx[j] = idx[j], idx[j-1]
		}
	}
	return append(idx, rest...)
}

// quote is JSON.stringify's QuoteJSONString: lone surrogates escaped (well-formed stringify).
func quote(b *jsString, s jsString) {
	const hex = "0123456789abcdef"
	*b = append(*b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			*b = append(*b, '\\', c)
		case c == '\b':
			*b = append(*b, '\\', 'b')
		case c == '\f':
			*b = append(*b, '\\', 'f')
		case c == '\n':
			*b = append(*b, '\\', 'n')
		case c == '\r':
			*b = append(*b, '\\', 'r')
		case c == '\t':
			*b = append(*b, '\\', 't')
		case c < 0x20:
			*b = append(*b, '\\', 'u', '0', '0', uint16(hex[c>>4]), uint16(hex[c&15]))
		case c >= 0xd800 && c < 0xdc00 && i+1 < len(s) && s[i+1] >= 0xdc00 && s[i+1] < 0xe000:
			*b = append(*b, c, s[i+1])
			i++
		case c >= 0xd800 && c < 0xe000:
			*b = append(*b, '\\', 'u', uint16(hex[c>>12]), uint16(hex[c>>8&15]), uint16(hex[c>>4&15]), uint16(hex[c&15]))
		default:
			*b = append(*b, c)
		}
	}
	*b = append(*b, '"')
}

// numberJSON is JSON.stringify of a number: Number::toString, and null for NaN and the infinities.
func numberJSON(f float64) string {
	if f != f || f > 1.7976931348623157e308 || f < -1.7976931348623157e308 {
		return "null"
	}
	return numberString(f)
}

// numberString is Number.prototype.toString() (ECMA-262 Number::toString, radix 10).
func numberString(f float64) string {
	switch {
	case f != f:
		return "NaN"
	case f == 0:
		return "0"
	case f > 1.7976931348623157e308:
		return "Infinity"
	case f < -1.7976931348623157e308:
		return "-Infinity"
	case f < 0:
		return "-" + numberString(-f)
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±x: the shortest digits
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	k, n := len(digits), x+1
	switch {
	case k <= n && n <= 21:
		return digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return "0." + strings.Repeat("0", -n) + digits
	}
	sign := "+"
	if n-1 < 0 {
		sign = "-"
	}
	ex := strconv.Itoa(max(n-1, 1-n))
	if k == 1 {
		return digits + "e" + sign + ex
	}
	return digits[:1] + "." + digits[1:] + "e" + sign + ex
}

// TriggerDepth is how many open arrays, each holding an element, a failed parse must leave on
// V8 14.6's continuation stack for its early return to free memory still in use
// (CVE-2026-143945): the lab saw corruption from about 7200. The memory is only reused when the
// app splits the same string into as many lines: without line breaks the lab never crashed.
// shortcut: one depth and one shape (nested arrays with elements and a line break each, as the
// public PoCs send), while real corruption also depends on the heap; record other shapes if
// attackers send them.
const TriggerDepth = 7200

// Triggers says src is JSON.parse input that hits CVE-2026-143945 on 26.0.0 to 26.15.0, when
// the app reuses it with split('\n').
func Triggers(src jsString) bool {
	if strings.Count(src.String(), "\n") < TriggerDepth {
		return false
	}
	p := &parser{s: src}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(bail); !ok {
					panic(r)
				}
			}
		}()
		p.parse()
		if !p.check(tEOS) {
			p.report(tokenOf(p.cur()), msgNonWhitespace)
		}
	}()
	return p.err != nil && p.openArrays >= TriggerDepth
}
