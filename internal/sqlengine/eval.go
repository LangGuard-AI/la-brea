package sqlengine

import (
	"math"
	"regexp"
	"strings"
)

type colRef struct{ table, name string }

// scope is one row being evaluated. group is set while computing aggregates for a group;
// groupCols lists the columns usable bare in a grouped query.
type scope struct {
	cols      []colRef
	vals      []Value
	parent    *scope
	group     []*scope
	grouped   bool
	groupKeys []expr
}

func (x *exec) lookup(c *eCol, sc *scope) Value {
	for s := sc; s != nil; s = s.parent {
		idx := -1
		for i, cr := range s.cols {
			if cr.name == c.name && (c.table == "" || cr.table == c.table) {
				if idx >= 0 {
					panic(pgErr("42702", "column reference \"%s\" is ambiguous", c.name))
				}
				idx = i
			}
		}
		if idx >= 0 {
			if s.grouped && !inGroupBy(c, s.groupKeys) {
				name := c.name
				if c.table != "" {
					name = c.table + "." + c.name
				}
				panic(pgErr("42803", "column \"%s\" must appear in the GROUP BY clause or be used in an aggregate function", name))
			}
			return s.vals[idx]
		}
	}
	if c.table != "" {
		if !x.knownAlias(c.table, sc) {
			panic(pgErr("42P01", "missing FROM-clause entry for table \"%s\"", c.table))
		}
		e := pgErr("42703", "column %s.%s does not exist", c.table, c.name)
		e.Pos = c.pos
		panic(e)
	}
	e := pgErr("42703", "column \"%s\" does not exist", c.name)
	e.Pos = c.pos
	panic(e)
}

func (x *exec) knownAlias(t string, sc *scope) bool {
	for s := sc; s != nil; s = s.parent {
		for _, c := range s.cols {
			if c.table == t {
				return true
			}
		}
	}
	return false
}

func inGroupBy(c *eCol, keys []expr) bool {
	for _, k := range keys {
		if kc, ok := k.(*eCol); ok && kc.name == c.name && (kc.table == "" || c.table == "" || kc.table == c.table) {
			return true
		}
	}
	return false
}

func truth(v Value, ctx string) (val, isNull bool) {
	switch v.T {
	case tyNull:
		return false, true
	case tyBool:
		return v.I != 0, false
	case tyUnknown:
		return cast(v, tyBool, nil).I != 0, false
	}
	panic(pgErr("42804", "argument of %s must be type boolean, not type %s", ctx, v.T))
}

func (x *exec) eval(e expr, sc *scope) Value {
	x.tick()
	switch e := e.(type) {
	case *eLit:
		return e.v
	case *eCol:
		return x.lookup(e, sc)
	case *eStar:
		panic(pgErr("42601", "syntax error at or near \"*\""))
	case *eSub:
		return x.scalarSub(e.q, sc)
	case *eExists:
		rs := x.sub(e.q, sc)
		return boolV(len(rs.rows) > 0)
	case *eCast:
		t, ok := typeByName(e.typ)
		if !ok {
			panic(pgErr("42704", "type \"%s\" does not exist", e.typ))
		}
		return cast(x.eval(e.x, sc), t, e.mod)
	case *eUnary:
		v := x.eval(e.x, sc)
		switch e.op {
		case "not":
			b, n := truth(v, "NOT")
			if n {
				return Value{T: tyNull}
			}
			return boolV(!b)
		case "-":
			if v.null() {
				return v
			}
			if v.T == tyUnknown {
				v = cast(v, tyNum, nil)
			}
			switch v.T {
			case tyInt4, tyInt8:
				return intV(-v.I)
			case tyNum:
				return numV(-v.F, scaleOf(v))
			case tyFloat:
				return floatV(-v.F)
			}
			panic(pgErr("42883", "operator does not exist: - %s", v.T))
		case "+":
			return v
		}
		panic(pgErr("42883", "operator does not exist: %s %s", e.op, v.T))
	case *eBin:
		return x.binary(e, sc)
	case *eFunc:
		return x.call(e, sc)
	case *eCase:
		var operand Value
		if e.operand != nil {
			operand = x.eval(e.operand, sc)
		}
		for _, w := range e.whens {
			var hit bool
			if e.operand != nil {
				hit, _ = truth(x.compare("=", operand, x.eval(w[0], sc)), "CASE")
			} else {
				hit, _ = truth(x.eval(w[0], sc), "CASE/WHEN")
			}
			if hit {
				return x.eval(w[1], sc)
			}
		}
		if e.els != nil {
			return x.eval(e.els, sc)
		}
		return Value{T: tyNull}
	case *eIs:
		v := x.eval(e.x, sc)
		var r bool
		switch e.what {
		case "null":
			r = v.null()
		case "true", "false":
			b, n := truth(v, "IS "+strings.ToUpper(e.what))
			r = !n && b == (e.what == "true")
		case "distinct":
			o := x.eval(e.other, sc)
			switch {
			case v.null() && o.null():
				r = false
			case v.null() || o.null():
				r = true
			default:
				eq, _ := truth(x.compare("=", v, o), "")
				r = !eq
			}
		}
		return boolV(r != e.not)
	case *eIn:
		v := x.eval(e.x, sc)
		var cands []Value
		if e.sub != nil {
			rs := x.sub(e.sub, sc)
			if len(rs.cols) != 1 {
				panic(pgErr("42601", "subquery has too many columns"))
			}
			for _, r := range rs.rows {
				cands = append(cands, r[0])
			}
		} else {
			for _, le := range e.list {
				cands = append(cands, x.eval(le, sc))
			}
		}
		sawNull := v.null()
		for _, c := range cands {
			if c.null() || v.null() {
				sawNull = true
				continue
			}
			if eq, _ := truth(x.compare("=", v, c), ""); eq {
				return boolV(!e.not)
			}
		}
		if sawNull {
			return Value{T: tyNull}
		}
		return boolV(e.not)
	case *eBetween:
		v, lo, hi := x.eval(e.x, sc), x.eval(e.lo, sc), x.eval(e.hi, sc)
		a, n1 := truth(x.compare(">=", v, lo), "")
		b, n2 := truth(x.compare("<=", v, hi), "")
		if n1 || n2 {
			return Value{T: tyNull}
		}
		return boolV((a && b) != e.not)
	case *eLike:
		v, p := x.eval(e.x, sc), x.eval(e.pat, sc)
		if v.null() || p.null() {
			return Value{T: tyNull}
		}
		if v.T.cat() != 'S' {
			panic(pgErr("42883", "operator does not exist: %s ~~ %s", v.T, p.T))
		}
		re := likeRegexp(p.text(), e.op)
		return boolV(re.MatchString(v.text()) != e.not)
	}
	panic(pgErr("XX000", "unsupported expression"))
}

func likeRegexp(pat, op string) *regexp.Regexp {
	var b strings.Builder
	if op == "ilike" {
		b.WriteString("(?is)^")
	} else {
		b.WriteString("(?s)^")
	}
	rs := []rune(pat)
	for i := 0; i < len(rs); i++ {
		switch c := rs[i]; {
		case c == '\\' && i+1 < len(rs):
			i++
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		case c == '%':
			b.WriteString(".*")
		case c == '_':
			b.WriteString(".")
		case op == "similar" && c == '|':
			b.WriteString("|")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// sub runs a subquery. Uncorrelated ones run once and are reused, as PostgreSQL's InitPlan does,
// so pg_sleep inside one sleeps once rather than once per outer row.
func (x *exec) sub(q *selectStmt, sc *scope) *resultSet {
	if rs, ok := x.memo[q]; ok {
		if rs == nil {
			return x.runSelect(q, sc) // known to be correlated
		}
		return rs
	}
	if x.memo == nil {
		x.memo = map[*selectStmt]*resultSet{}
	}
	rs, correlated := func() (rs *resultSet, correlated bool) {
		defer func() {
			if r := recover(); r != nil {
				if pe, ok := r.(*PGError); ok && (pe.Code == "42703" || pe.Code == "42P01") && sc != nil {
					correlated = true
					return
				}
				panic(r)
			}
		}()
		return x.runSelect(q, nil), false
	}()
	if correlated {
		x.memo[q] = nil
		return x.runSelect(q, sc)
	}
	x.memo[q] = rs
	return rs
}

func (x *exec) scalarSub(q *selectStmt, sc *scope) Value {
	rs := x.sub(q, sc)
	if len(rs.cols) != 1 {
		panic(pgErr("42601", "subquery must return only one column"))
	}
	switch len(rs.rows) {
	case 0:
		return Value{T: tyNull}
	case 1:
		return rs.rows[0][0]
	}
	panic(pgErr("21000", "more than one row returned by a subquery used as an expression"))
}

// unify coerces untyped literals to the other operand's type, as PostgreSQL resolves operators.
func unify(a, b Value) (Value, Value) {
	switch {
	case a.T == tyUnknown && b.T == tyUnknown:
		return Value{T: tyText, S: a.S}, Value{T: tyText, S: b.S}
	case a.T == tyUnknown:
		return cast(a, b.T, nil), b
	case b.T == tyUnknown:
		return a, cast(b, a.T, nil)
	}
	return a, b
}

func (x *exec) compare(op string, a, b Value) Value {
	if a.null() || b.null() {
		return Value{T: tyNull}
	}
	a, b = unify(a, b)
	if a.T.cat() != b.T.cat() {
		panic(pgErr("42883", "operator does not exist: %s %s %s", a.T, op, b.T))
	}
	c := cmpSame(a, b)
	switch op {
	case "=":
		return boolV(c == 0)
	case "<>":
		return boolV(c != 0)
	case "<":
		return boolV(c < 0)
	case ">":
		return boolV(c > 0)
	case "<=":
		return boolV(c <= 0)
	}
	return boolV(c >= 0)
}

// cmpSame orders two non-null values of the same category.
func cmpSame(a, b Value) int {
	switch a.T.cat() {
	case 'N':
		if (a.T == tyInt4 || a.T == tyInt8) && (b.T == tyInt4 || b.T == tyInt8) {
			return cmp3(a.I, b.I)
		}
		return cmp3(a.num(), b.num())
	case 'B':
		return cmp3(a.I, b.I)
	}
	return strings.Compare(a.text(), b.text())
}

func cmp3[T int64 | float64](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (x *exec) binary(e *eBin, sc *scope) Value {
	defer func() {
		if r := recover(); r != nil {
			if pe, ok := r.(*PGError); ok && pe.Code == "42883" && pe.Pos == 0 && strings.HasPrefix(pe.Msg, "operator ") {
				pe.Pos = e.pos
			}
			panic(r)
		}
	}()
	switch e.op {
	case "and", "or":
		l, ln := truth(x.eval(e.l, sc), strings.ToUpper(e.op))
		if e.op == "and" && !ln && !l {
			return boolV(false)
		}
		if e.op == "or" && !ln && l {
			return boolV(true)
		}
		r, rn := truth(x.eval(e.r, sc), strings.ToUpper(e.op))
		if e.op == "and" {
			if !rn && !r {
				return boolV(false)
			}
		} else if !rn && r {
			return boolV(true)
		}
		if ln || rn {
			return Value{T: tyNull}
		}
		return boolV(e.op == "and")
	}
	a, b := x.eval(e.l, sc), x.eval(e.r, sc)
	switch e.op {
	case "=", "<>", "<", ">", "<=", ">=":
		return x.compare(e.op, a, b)
	case "||":
		if a.null() || b.null() {
			return Value{T: tyNull}
		}
		if a.T.cat() != 'S' && b.T.cat() != 'S' {
			panic(pgErr("42883", "operator does not exist: %s || %s", a.T, b.T))
		}
		return x.limitText(a.text() + b.text())
	case "~", "~*", "!~", "!~*":
		if a.null() || b.null() {
			return Value{T: tyNull}
		}
		if a.T.cat() != 'S' || b.T.cat() != 'S' {
			panic(pgErr("42883", "operator does not exist: %s %s %s", a.T, e.op, b.T))
		}
		p := b.text()
		if strings.Contains(e.op, "*") {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if err != nil {
			panic(pgErr("2201B", "invalid regular expression: %s", err))
		}
		return boolV(re.MatchString(a.text()) != strings.HasPrefix(e.op, "!"))
	}
	return arith(e.op, a, b)
}

func arith(op string, a, b Value) Value {
	if a.null() || b.null() {
		return Value{T: tyNull}
	}
	if a.T == tyUnknown && b.T == tyUnknown {
		panic(pgErr("42725", "operator is not unique: unknown %s unknown", op))
	}
	if a.T == tyUnknown {
		a = cast(a, b.T, nil)
	} else if b.T == tyUnknown {
		b = cast(b, a.T, nil)
	}
	if a.T.cat() != 'N' || b.T.cat() != 'N' {
		panic(pgErr("42883", "operator does not exist: %s %s %s", a.T, op, b.T))
	}
	ints := (a.T == tyInt4 || a.T == tyInt8) && (b.T == tyInt4 || b.T == tyInt8)
	if ints && op != "^" {
		wide := a.T == tyInt8 || b.T == tyInt8
		var r int64
		switch op {
		case "+":
			r = a.I + b.I
			if (r > a.I) != (b.I > 0) {
				panic(pgErr("22003", "bigint out of range"))
			}
		case "-":
			r = a.I - b.I
			if (r < a.I) != (b.I > 0) {
				panic(pgErr("22003", "bigint out of range"))
			}
		case "*":
			r = a.I * b.I
			if a.I != 0 && (r/a.I != b.I || (a.I == -1 && b.I == math.MinInt64)) {
				panic(pgErr("22003", "bigint out of range"))
			}
		case "/", "%":
			if b.I == 0 {
				panic(pgErr("22012", "division by zero"))
			}
			if op == "/" {
				r = a.I / b.I
			} else {
				r = a.I % b.I
			}
		default:
			panic(pgErr("42883", "operator does not exist: %s %s %s", a.T, op, b.T))
		}
		if !wide && (r > math.MaxInt32 || r < math.MinInt32) {
			panic(pgErr("22003", "integer out of range"))
		}
		if wide {
			return Value{T: tyInt8, I: r}
		}
		return Value{T: tyInt4, I: r}
	}
	fa, fb := a.num(), b.num()
	var r float64
	switch op {
	case "+":
		r = fa + fb
	case "-":
		r = fa - fb
	case "*":
		r = fa * fb
	case "/":
		if fb == 0 {
			panic(pgErr("22012", "division by zero"))
		}
		r = fa / fb
	case "%":
		if fb == 0 {
			panic(pgErr("22012", "division by zero"))
		}
		r = math.Mod(fa, fb)
	case "^":
		r = math.Pow(fa, fb)
		if a.T != tyNum && b.T != tyNum {
			return floatV(r)
		}
	default:
		panic(pgErr("42883", "operator does not exist: %s %s %s", a.T, op, b.T))
	}
	if a.T == tyFloat || b.T == tyFloat {
		return floatV(r)
	}
	scale := max(scaleOf(a), scaleOf(b))
	switch op {
	case "*":
		scale = scaleOf(a) + scaleOf(b)
	case "/":
		scale = max(scale, 16)
	}
	return numV(r, scale)
}
