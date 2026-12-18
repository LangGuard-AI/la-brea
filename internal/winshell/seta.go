package winshell

import (
	"fmt"
	"strconv"
	"strings"
)

// aErr is a SET /A error: cmd's message and the errorlevel it leaves.
type aErr struct {
	msg  string
	code int
}

var (
	errOperand = aErr{"Missing operand.", 1073750988}
	errOperatr = aErr{"Missing operator.", 1073750989}
	errParen   = aErr{"Unbalanced parenthesis.", 1073750990}
	errDivZero = aErr{"Divide by zero error.", 1073750993}
	errNumber  = aErr{"Invalid number.  Numeric constants are either decimal (17),\nhexadecimal (0x11), or octal (021).", 1073750992}
	errNum32   = aErr{"Invalid number.  Numbers are limited to 32-bits of precision.", 1073750991}
)

// setA is SET /A: cmd's integer expressions with ( ) ! ~ - * / % + - << >> & ^ | and the
// assignments = *= /= %= += -= &= ^= |= <<= >>=, comma-separated, in 32 bits.
func (r *run) setA(c *call, expr string) int {
	p := &arithP{r: r, toks: arithLex(expr)}
	v, err := p.run()
	if err != nil {
		c.errorf("%s\n", err.msg)
		return err.code
	}
	if r.batch == nil { // at the prompt SET /A prints the value, with no newline
		c.printf("%d", v)
	}
	return 0
}

var arithOps = []string{"<<=", ">>=", "<<", ">>", "*=", "/=", "%=", "+=", "-=", "&=", "^=", "|="}

func arithLex(s string) []string {
	var toks []string
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == ' ' || ch == '\t' {
			i++
			continue
		}
		op := ""
		for _, o := range arithOps {
			if strings.HasPrefix(s[i:], o) {
				op = o
				break
			}
		}
		if op == "" && strings.IndexByte("()!~-*/%+&^|=,", ch) >= 0 {
			op = s[i : i+1]
		}
		if op != "" {
			toks, i = append(toks, op), i+len(op)
			continue
		}
		j := i
		for j < len(s) && strings.IndexByte(" \t()!~-*/%+&^|=,<>", s[j]) < 0 {
			j++
		}
		if j == i { // a lone < or >
			j++
		}
		toks, i = append(toks, s[i:j]), j
	}
	return toks
}

type arithP struct {
	r    *run
	toks []string
	i    int
}

func (p *arithP) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *arithP) run() (int32, *aErr) {
	if len(p.toks) == 0 {
		return 0, &errOperand
	}
	v, err := p.comma()
	if err == nil && p.i < len(p.toks) {
		if p.peek() == ")" {
			return 0, &errParen
		}
		return 0, &errOperatr
	}
	return v, err
}

func (p *arithP) comma() (int32, *aErr) {
	v, err := p.assign()
	for err == nil && p.peek() == "," {
		p.i++
		v, err = p.assign()
	}
	return v, err
}

func isName(t string) bool {
	return t != "" && strings.IndexByte("0123456789()!~-*/%+&^|=,<>", t[0]) < 0
}

func (p *arithP) assign() (int32, *aErr) {
	if isName(p.peek()) && p.i+1 < len(p.toks) && strings.HasSuffix(p.toks[p.i+1], "=") {
		name, op := p.toks[p.i], strings.TrimSuffix(p.toks[p.i+1], "=")
		p.i += 2
		v, err := p.assign()
		if err != nil {
			return 0, err
		}
		if op != "" {
			if v, err = binop(op, p.value(name), v); err != nil {
				return 0, err
			}
		}
		p.r.set(&call{raw: name + "=" + fmt.Sprint(v)})
		return v, nil
	}
	return p.binary(0)
}

// levels from loosest to tightest
var arithLevels = [][]string{{"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "/", "%"}}

func (p *arithP) binary(lvl int) (int32, *aErr) {
	if lvl == len(arithLevels) {
		return p.unary()
	}
	v, err := p.binary(lvl + 1)
	for err == nil {
		op := p.peek()
		found := false
		for _, o := range arithLevels[lvl] {
			found = found || o == op
		}
		if !found {
			break
		}
		p.i++
		var w int32
		if w, err = p.binary(lvl + 1); err == nil {
			v, err = binop(op, v, w)
		}
	}
	return v, err
}

func binop(op string, v, w int32) (int32, *aErr) {
	switch op {
	case "|":
		return v | w, nil
	case "^":
		return v ^ w, nil
	case "&":
		return v & w, nil
	case "<<":
		return v << (uint32(w) & 31), nil
	case ">>":
		return v >> (uint32(w) & 31), nil
	case "+":
		return v + w, nil
	case "-":
		return v - w, nil
	case "*":
		return v * w, nil
	}
	if w == 0 {
		return 0, &errDivZero
	}
	if op == "/" {
		return v / w, nil
	}
	return v % w, nil
}

func (p *arithP) unary() (int32, *aErr) {
	switch t := p.peek(); t {
	case "!", "~", "-", "+":
		p.i++
		v, err := p.unary()
		switch t {
		case "!":
			if v == 0 {
				return 1, err
			}
			return 0, err
		case "~":
			return ^v, err
		case "-":
			return -v, err
		}
		return v, err
	case "(":
		p.i++
		v, err := p.comma()
		if err != nil {
			return 0, err
		}
		if p.peek() != ")" {
			return 0, &errParen
		}
		p.i++
		return v, nil
	case "":
		return 0, &errOperand
	}
	t := p.toks[p.i]
	p.i++
	if t[0] >= '0' && t[0] <= '9' {
		return arithNum(t)
	}
	if !isName(t) {
		return 0, &errOperand
	}
	return p.value(t), nil
}

// value is a variable's number: unset or not a number is 0.
func (p *arithP) value(name string) int32 {
	v, _ := p.r.getenv(name)
	n, err := arithNum(strings.TrimSpace(v))
	if err != nil {
		return 0
	}
	return n
}

func arithNum(t string) (int32, *aErr) {
	base, digits := 10, t
	switch {
	case len(t) > 2 && (t[:2] == "0x" || t[:2] == "0X"):
		base, digits = 16, t[2:]
	case len(t) > 1 && t[0] == '0':
		base, digits = 8, t[1:]
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		if e, ok := err.(*strconv.NumError); ok && e.Err == strconv.ErrRange {
			return 0, &errNum32
		}
		return 0, &errNumber
	}
	if n > 0xffffffff {
		return 0, &errNum32
	}
	return int32(uint32(n)), nil
}
