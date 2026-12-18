package sqlengine

import (
	"strconv"
	"strings"
)

// Precedence, lowest first: OR, AND, NOT, IS, comparison, LIKE/IN/BETWEEN, other operators (||, ~),
// + -, * / %, ^, unary minus, ::.
func (ps *parser) expr() expr {
	ps.enter()
	defer ps.leave()
	return ps.or()
}

func (ps *parser) or() expr {
	l := ps.and()
	for ps.acceptKw("or") {
		l = &eBin{"or", l, ps.and(), 0}
	}
	return l
}

func (ps *parser) and() expr {
	l := ps.not()
	for ps.acceptKw("and") {
		l = &eBin{"and", l, ps.not(), 0}
	}
	return l
}

func (ps *parser) not() expr {
	if ps.acceptKw("not") {
		ps.enter()
		defer ps.leave()
		return &eUnary{"not", ps.not()}
	}
	return ps.is()
}

func (ps *parser) is() expr {
	x := ps.cmp()
	for {
		switch {
		case ps.acceptKw("is"):
			e := &eIs{x: x, not: ps.acceptKw("not")}
			switch {
			case ps.acceptKw("null"):
				e.what = "null"
			case ps.acceptKw("true"):
				e.what = "true"
			case ps.acceptKw("false"):
				e.what = "false"
			case ps.acceptKw("unknown"):
				e.what = "null"
			case ps.acceptKw("distinct", "from"):
				e.what, e.other = "distinct", ps.cmp()
			default:
				ps.fail()
			}
			x = e
		case ps.acceptKw("isnull"):
			x = &eIs{x: x, what: "null"}
		case ps.acceptKw("notnull"):
			x = &eIs{x: x, what: "null", not: true}
		default:
			return x
		}
	}
}

func (ps *parser) cmp() expr {
	l := ps.like()
	for {
		t := ps.peek()
		if t.k == tOp && (t.s == "=" || t.s == "<>" || t.s == "!=" || t.s == "<" || t.s == ">" || t.s == "<=" || t.s == ">=") {
			ps.next()
			op := t.s
			if op == "!=" {
				op = "<>"
			}
			l = &eBin{op, l, ps.like(), t.pos}
			continue
		}
		return l
	}
}

func (ps *parser) like() expr {
	x := ps.other()
	for {
		save := ps.p
		not := ps.acceptKw("not")
		switch {
		case ps.acceptKw("like"):
			x = &eLike{x: x, pat: ps.other(), op: "like", not: not}
		case ps.acceptKw("ilike"):
			x = &eLike{x: x, pat: ps.other(), op: "ilike", not: not}
		case ps.acceptKw("similar", "to"):
			x = &eLike{x: x, pat: ps.other(), op: "similar", not: not}
		case ps.acceptKw("between"):
			ps.acceptKw("symmetric")
			lo := ps.other()
			ps.expectKw("and")
			x = &eBetween{x, lo, ps.other(), not}
		case ps.acceptKw("in"):
			ps.expect("(")
			in := &eIn{x: x, not: not}
			if ps.kw("select") {
				in.sub = ps.selectStmt()
			} else {
				for {
					in.list = append(in.list, ps.expr())
					if !ps.accept(",") {
						break
					}
				}
			}
			ps.expect(")")
			x = in
		default:
			ps.p = save
			return x
		}
	}
}

func (ps *parser) other() expr {
	l := ps.add()
	for {
		t := ps.peek()
		if t.k == tOp && (t.s == "||" || t.s == "~" || t.s == "~*" || t.s == "!~" || t.s == "!~*" || t.s == "&" || t.s == "|" || t.s == "#" || t.s == "<<" || t.s == ">>") {
			ps.next()
			l = &eBin{t.s, l, ps.add(), t.pos}
			continue
		}
		return l
	}
}

func (ps *parser) add() expr {
	l := ps.mul()
	for ps.op("+") || ps.op("-") {
		t := ps.next()
		l = &eBin{t.s, l, ps.mul(), t.pos}
	}
	return l
}

func (ps *parser) mul() expr {
	l := ps.pow()
	for ps.op("*") || ps.op("/") || ps.op("%") {
		t := ps.next()
		l = &eBin{t.s, l, ps.pow(), t.pos}
	}
	return l
}

func (ps *parser) pow() expr {
	l := ps.unary()
	for ps.op("^") {
		t := ps.next()
		l = &eBin{"^", l, ps.unary(), t.pos}
	}
	return l
}

func (ps *parser) unary() expr {
	if ps.op("-") || ps.op("+") || ps.op("~") {
		op := ps.next().s
		ps.enter()
		defer ps.leave()
		return &eUnary{op, ps.unary()}
	}
	return ps.postfix()
}

func (ps *parser) postfix() expr {
	x := ps.primary()
	for ps.op("::") {
		ps.next()
		typ, mod := splitType(ps.typeName())
		x = &eCast{x, typ, mod}
	}
	return x
}

func splitType(t string) (string, []int) {
	name, rest, ok := strings.Cut(t, "(")
	if !ok {
		return t, nil
	}
	var mod []int
	for _, m := range strings.Split(strings.TrimSuffix(rest, ")"), ",") {
		n, _ := strconv.Atoi(m)
		mod = append(mod, n)
	}
	return name, mod
}

var noParenFuncs = map[string]bool{
	"current_user": true, "session_user": true, "user": true, "current_role": true, "current_catalog": true,
	"current_schema": true, "current_date": true, "current_timestamp": true, "localtimestamp": true, "current_time": true,
}

func (ps *parser) primary() expr {
	t := ps.peek()
	switch t.k {
	case tNumber:
		ps.next()
		return &eLit{numLit(t.s)}
	case tString:
		ps.next()
		return &eLit{Value{T: tyUnknown, S: t.s}}
	case tPunct:
		if t.s == "(" {
			ps.next()
			var e expr
			if ps.kw("select") {
				e = &eSub{ps.selectStmt()}
			} else {
				e = ps.expr()
			}
			ps.expect(")")
			return e
		}
	case tQIdent:
		return ps.colRef(ps.next().s)
	case tIdent:
		switch t.s {
		case "null":
			ps.next()
			return &eLit{Value{T: tyNull}}
		case "true", "false":
			ps.next()
			return &eLit{boolV(t.s == "true")}
		case "case":
			ps.next()
			return ps.caseExpr()
		case "cast":
			ps.next()
			ps.expect("(")
			x := ps.expr()
			ps.expectKw("as")
			typ, mod := splitType(ps.typeName())
			ps.expect(")")
			return &eCast{x, typ, mod}
		case "exists":
			ps.next()
			ps.expect("(")
			q := ps.selectStmt()
			ps.expect(")")
			return &eExists{q}
		case "not":
			ps.fail()
		}
		if noParenFuncs[t.s] && !(ps.peekAt(1).k == tPunct && ps.peekAt(1).s == "(") {
			ps.next()
			return &eFunc{name: t.s}
		}
		if reserved[t.s] {
			ps.fail()
		}
		ps.next()
		// Typed literal: int '5', text 'x', timestamp '...'
		if nt := ps.peek(); nt.k == tString && isTypeWord(t.s) {
			ps.next()
			typ, mod := splitType(t.s)
			return &eCast{&eLit{Value{T: tyUnknown, S: nt.s}}, typ, mod}
		}
		if ps.punct("(") {
			return ps.funcCall(t.s)
		}
		return ps.colRef(t.s)
	}
	ps.fail()
	return nil
}

func isTypeWord(s string) bool {
	switch s {
	case "int", "integer", "int4", "int8", "bigint", "text", "varchar", "numeric", "timestamp", "date", "boolean", "bool", "inet", "interval":
		return true
	}
	return false
}

func (ps *parser) colRef(name string) expr {
	pos := ps.toks[ps.p-1].pos // name was just read
	if ps.accept(".") {
		if ps.op("*") {
			ps.next()
			return &eStar{table: name}
		}
		col := ps.labelName()
		if ps.punct("(") { // schema-qualified function, e.g. pg_catalog.version()
			return ps.funcCall(col)
		}
		return &eCol{name, col, pos}
	}
	return &eCol{"", name, pos}
}

func (ps *parser) funcCall(name string) *eFunc {
	f := &eFunc{name: name, pos: ps.toks[ps.p-1].pos}
	ps.expect("(")
	switch {
	case ps.accept(")"):
		return f
	case ps.op("*"):
		ps.next()
		f.star = true
		ps.expect(")")
		return f
	}
	f.distinct = ps.acceptKw("distinct")
	// SQL-standard syntax for a few functions.
	switch name {
	case "substring":
		x := ps.expr()
		if ps.acceptKw("from") {
			f.args = []expr{x, ps.expr()}
			if ps.acceptKw("for") {
				f.args = append(f.args, ps.expr())
			}
			ps.expect(")")
			return f
		}
		f.args = []expr{x}
		for ps.accept(",") {
			f.args = append(f.args, ps.expr())
		}
		ps.expect(")")
		return f
	case "position":
		sub := ps.other()
		ps.expectKw("in")
		f.args = []expr{ps.expr(), sub}
		f.name = "strpos"
		ps.expect(")")
		return f
	case "trim":
		f.name = "btrim"
		if ps.acceptKw("leading") {
			f.name = "ltrim"
		} else if ps.acceptKw("trailing") {
			f.name = "rtrim"
		} else {
			ps.acceptKw("both")
		}
		if ps.acceptKw("from") {
			f.args = []expr{ps.expr()}
		} else {
			x := ps.expr()
			if ps.acceptKw("from") {
				f.args = []expr{ps.expr(), x}
			} else {
				f.args = []expr{x}
			}
		}
		ps.expect(")")
		return f
	}
	for {
		f.args = append(f.args, ps.expr())
		if !ps.accept(",") {
			break
		}
	}
	if ps.acceptKw("order") { // string_agg(x, ',' ORDER BY y): order ignored
		ps.expectKw("by")
		ps.expr()
		ps.acceptKw("desc")
		ps.acceptKw("asc")
	}
	ps.expect(")")
	return f
}

func (ps *parser) caseExpr() expr {
	c := &eCase{}
	if !ps.kw("when") {
		c.operand = ps.expr()
	}
	for ps.acceptKw("when") {
		w := ps.expr()
		ps.expectKw("then")
		c.whens = append(c.whens, [2]expr{w, ps.expr()})
	}
	if len(c.whens) == 0 {
		ps.fail()
	}
	if ps.acceptKw("else") {
		c.els = ps.expr()
	}
	ps.expectKw("end")
	return c
}
