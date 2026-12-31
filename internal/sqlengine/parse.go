package sqlengine

import (
	"slices"
	"strings"
)

// ---- AST ----

type expr any

type (
	eLit struct{ v Value }
	eCol struct {
		table, name string
		pos         int // of the name in the query, for the error's POSITION
	}
	eStar  struct{ table string }
	eUnary struct {
		op string
		x  expr
	}
	eBin struct {
		op   string
		l, r expr
		pos  int // operator token, for 42883 POSITION
	}
	eFunc struct {
		pos      int
		name     string
		args     []expr
		star     bool
		distinct bool
	}
	eCast struct {
		x   expr
		typ string
		mod []int
	}
	eCase struct {
		operand expr
		whens   [][2]expr
		els     expr
	}
	eSub    struct{ q *selectStmt }
	eExists struct{ q *selectStmt }
	eIn     struct {
		x    expr
		list []expr
		sub  *selectStmt
		not  bool
	}
	eBetween struct {
		x, lo, hi expr
		not       bool
	}
	eLike struct {
		x, pat expr
		op     string // like, ilike, similar
		not    bool
	}
	eIs struct {
		x     expr
		what  string // null, true, false, distinct
		not   bool
		other expr
	}
)

type selectStmt struct {
	cores  []*selectCore
	ops    []string // "union", "union all", "intersect", "except"
	order  []orderItem
	limit  expr
	offset expr
}

type selectCore struct {
	distinct bool
	targets  []target
	from     []fromItem
	where    expr
	groupBy  []expr
	having   expr
	paren    *selectStmt
}

type target struct {
	e     expr
	alias string
}

type orderItem struct {
	e    expr
	desc bool
}

type fromItem struct {
	schema, table, alias string
	sub                  *selectStmt
	fn                   *eFunc
	join                 string // "" first item, "cross", "inner", "left"
	on                   expr
	pos                  int // of the table name, for the error's POSITION
}

type (
	deleteStmt struct {
		table, alias string
		pos          int
		using        []fromItem
		where        expr
		ret          []target
	}
	updateStmt struct {
		table, alias string
		pos          int
		sets         []setItem
		where        expr
		ret          []target
	}
	setItem struct {
		col string
		e   expr
	}
	insertStmt struct {
		table string
		pos   int
		cols  []string
		rows  [][]expr
		sel   *selectStmt
		ret   []target
	}
	createStmt struct {
		table       string
		cols        []string
		types       []string
		key         []string // the primary key's columns, from the column or the table form
		keyName     string   // the primary key's CONSTRAINT name; "" for <table>_pkey
		keyPos      int      // where the primary key's constraint starts
		dupKeyPos   int      // where a second primary key starts; 0 for none
		ifNotExists bool
	}
	extStmt struct {
		name        string
		ifNotExists bool
	}
	dropStmt struct {
		table    string
		ifExists bool
	}
	copyStmt struct {
		table   string
		cols    []string
		query   *selectStmt
		from    bool
		program bool
		target  string
	}
	noopStmt struct{ what string }
)

// ---- parser ----

const maxDepth = 120

type parser struct {
	toks  []token
	p     int
	depth int
}

var reserved = map[string]bool{
	"all": true, "and": true, "any": true, "as": true, "asc": true, "between": true, "case": true, "cast": true,
	"create": true, "cross": true, "desc": true, "distinct": true, "else": true, "end": true, "except": true,
	"exists": true, "false": true, "for": true, "from": true, "full": true, "group": true, "having": true,
	"ilike": true, "in": true, "inner": true, "intersect": true, "into": true, "is": true, "join": true,
	"left": true, "like": true, "limit": true, "not": true, "null": true, "offset": true, "on": true, "or": true,
	"order": true, "right": true, "select": true, "similar": true, "table": true, "then": true, "true": true,
	"union": true, "using": true, "returning": true, "when": true, "where": true, "with": true,
}

func (ps *parser) peek() token { return ps.toks[ps.p] }
func (ps *parser) peekAt(o int) token {
	if ps.p+o < len(ps.toks) {
		return ps.toks[ps.p+o]
	}
	return token{k: tEOF}
}
func (ps *parser) next() token {
	t := ps.toks[ps.p]
	if t.k != tEOF {
		ps.p++
	}
	return t
}
func (ps *parser) kw(s string) bool { t := ps.peek(); return t.k == tIdent && t.s == s }
func (ps *parser) acceptKw(s ...string) bool {
	for i, w := range s {
		t := ps.peekAt(i)
		if t.k != tIdent || t.s != w {
			return false
		}
	}
	ps.p += len(s)
	return true
}
func (ps *parser) punct(s string) bool { t := ps.peek(); return t.k == tPunct && t.s == s }
func (ps *parser) op(s string) bool    { t := ps.peek(); return t.k == tOp && t.s == s }
func (ps *parser) accept(s string) bool {
	if ps.punct(s) || ps.op(s) {
		ps.p++
		return true
	}
	return false
}

func (ps *parser) fail() {
	t := ps.peek()
	e := pgErr("42601", "syntax error at or near \"%s\"", t.raw)
	if t.k == tEOF {
		e = pgErr("42601", "syntax error at end of input")
	}
	e.Pos = t.pos
	panic(e)
}

func (ps *parser) expect(s string) {
	if !ps.accept(s) {
		ps.fail()
	}
}
func (ps *parser) expectKw(s string) {
	if !ps.acceptKw(s) {
		ps.fail()
	}
}

func (ps *parser) enter() {
	ps.depth++
	if ps.depth > maxDepth {
		panic(pgErr("54001", "stack depth limit exceeded"))
	}
}
func (ps *parser) leave() { ps.depth-- }

func (ps *parser) ident() string {
	t := ps.peek()
	if t.k == tQIdent || (t.k == tIdent && !reserved[t.s]) {
		ps.p++
		return t.s
	}
	ps.fail()
	return ""
}

// parseAll parses every statement before any runs, as PostgreSQL does for a multi-statement query.
func parseAll(toks []token) []any {
	ps := &parser{toks: toks}
	var out []any
	for {
		for ps.accept(";") {
		}
		if ps.peek().k == tEOF {
			return out
		}
		out = append(out, ps.statement())
		if !ps.punct(";") && ps.peek().k != tEOF {
			ps.fail()
		}
	}
}

func (ps *parser) statement() any {
	switch {
	case ps.kw("select") || ps.punct("("):
		return ps.selectStmt()
	case ps.acceptKw("update"):
		return ps.update()
	case ps.acceptKw("delete"):
		ps.expectKw("from")
		d := &deleteStmt{pos: ps.peek().pos, table: ps.tableName()}
		if ps.acceptKw("as") || (ps.peek().k == tIdent && !ps.kw("where") && !ps.kw("using") && !ps.kw("returning")) {
			d.alias = ps.ident()
		}
		if ps.acceptKw("using") {
			d.using = append(d.using, ps.fromItem(""))
			for ps.accept(",") {
				d.using = append(d.using, ps.fromItem("cross"))
			}
		}
		if ps.acceptKw("where") {
			d.where = ps.expr()
		}
		d.ret = ps.returning()
		return d
	case ps.acceptKw("insert"):
		return ps.insert()
	case ps.acceptKw("create"):
		return ps.create()
	case ps.acceptKw("drop"):
		ps.expectKw("table")
		d := &dropStmt{}
		d.ifExists = ps.acceptKw("if", "exists")
		d.table = ps.tableName()
		ps.acceptKw("cascade")
		return d
	case ps.acceptKw("copy"):
		return ps.copy()
	case ps.kw("alter"), ps.kw("set"), ps.kw("begin"), ps.kw("commit"), ps.kw("rollback"), ps.kw("grant"), ps.kw("revoke"), ps.kw("reset"):
		// Accepted without effect; the statement text is still logged by the caller.
		what := ps.next().s
		for !ps.punct(";") && ps.peek().k != tEOF {
			ps.next()
		}
		return &noopStmt{what}
	}
	ps.fail()
	return nil
}

// tableName reads [schema.]name and drops "public."/"pg_catalog." for lookup by the executor.
func (ps *parser) tableName() string {
	n := ps.ident()
	if ps.accept(".") {
		s := n
		n = ps.ident()
		if s != "public" && s != "pg_catalog" {
			return s + "." + n
		}
	}
	return n
}

func (ps *parser) selectStmt() *selectStmt {
	ps.enter()
	defer ps.leave()
	s := &selectStmt{cores: []*selectCore{ps.selectCore()}}
	for {
		var op string
		switch {
		case ps.acceptKw("union"):
			op = "union"
		case ps.acceptKw("intersect"):
			op = "intersect"
		case ps.acceptKw("except"):
			op = "except"
		default:
			goto tail
		}
		if ps.acceptKw("all") {
			op += " all"
		} else {
			ps.acceptKw("distinct")
		}
		s.ops = append(s.ops, op)
		s.cores = append(s.cores, ps.selectCore())
	}
tail:
	if ps.acceptKw("order") {
		ps.expectKw("by")
		for {
			oi := orderItem{e: ps.expr()}
			if ps.acceptKw("desc") {
				oi.desc = true
			} else {
				ps.acceptKw("asc")
			}
			if ps.acceptKw("nulls") {
				if !ps.acceptKw("first") {
					ps.expectKw("last")
				}
			}
			s.order = append(s.order, oi)
			if !ps.accept(",") {
				break
			}
		}
	}
	for i := 0; i < 2; i++ {
		if ps.acceptKw("limit") {
			if ps.acceptKw("all") {
				continue
			}
			s.limit = ps.expr()
		} else if ps.acceptKw("offset") {
			s.offset = ps.expr()
			ps.acceptKw("rows")
			ps.acceptKw("row")
		}
	}
	return s
}

func (ps *parser) selectCore() *selectCore {
	if ps.accept("(") {
		c := &selectCore{paren: ps.selectStmt()}
		ps.expect(")")
		return c
	}
	ps.expectKw("select")
	c := &selectCore{}
	if ps.acceptKw("distinct") {
		c.distinct = true
	} else {
		ps.acceptKw("all")
	}
	if !ps.kw("from") && !ps.punct(";") && !ps.punct(")") && ps.peek().k != tEOF {
		c.targets = ps.targetList()
	}
	if ps.acceptKw("into") {
		ps.fail() // SELECT INTO is not supported by the persona's app path
	}
	if ps.acceptKw("from") {
		c.from = append(c.from, ps.fromItem(""))
		for {
			switch {
			case ps.accept(","):
				c.from = append(c.from, ps.fromItem("cross"))
			case ps.acceptKw("cross", "join"):
				c.from = append(c.from, ps.fromItem("cross"))
			case ps.acceptKw("join"), ps.acceptKw("inner", "join"):
				fi := ps.fromItem("inner")
				ps.expectKw("on")
				fi.on = ps.expr()
				c.from = append(c.from, fi)
			case ps.acceptKw("left", "join"), ps.acceptKw("left", "outer", "join"):
				fi := ps.fromItem("left")
				ps.expectKw("on")
				fi.on = ps.expr()
				c.from = append(c.from, fi)
			default:
				goto where
			}
		}
	}
where:
	if ps.acceptKw("where") {
		c.where = ps.expr()
	}
	if ps.acceptKw("group") {
		ps.expectKw("by")
		for {
			c.groupBy = append(c.groupBy, ps.expr())
			if !ps.accept(",") {
				break
			}
		}
	}
	if ps.acceptKw("having") {
		c.having = ps.expr()
	}
	return c
}

// labelName allows keywords after AS (SELECT 1 AS from is legal).
func (ps *parser) labelName() string {
	t := ps.peek()
	if t.k == tIdent || t.k == tQIdent {
		ps.p++
		return t.s
	}
	ps.fail()
	return ""
}

func (ps *parser) fromItem(join string) fromItem {
	fi := fromItem{join: join}
	switch {
	case ps.punct("("):
		ps.next()
		fi.sub = ps.selectStmt()
		ps.expect(")")
	default:
		fi.pos = ps.peek().pos
		name := ps.ident()
		if ps.punct("(") {
			fi.fn = ps.funcCall(name)
			fi.table = name
		} else {
			fi.table = name
			if ps.accept(".") {
				fi.schema, fi.table = name, ps.ident()
			}
		}
	}
	if ps.acceptKw("as") {
		fi.alias = ps.ident()
	} else if tk := ps.peek(); tk.k == tQIdent || (tk.k == tIdent && !reserved[tk.s] && !isClauseWord(tk.s)) {
		fi.alias = ps.ident()
	}
	if fi.sub != nil && fi.alias == "" {
		panic(pgErr("42601", "subquery in FROM must have an alias"))
	}
	return fi
}

func isClauseWord(s string) bool {
	switch s {
	case "left", "inner", "cross", "join", "natural", "full", "right", "outer":
		return true
	}
	return false
}

func (ps *parser) update() any {
	u := &updateStmt{pos: ps.peek().pos, table: ps.tableName()}
	if ps.acceptKw("as") || (ps.peek().k == tIdent && !ps.kw("set")) {
		u.alias = ps.ident()
	}
	ps.expectKw("set")
	for {
		col := ps.ident()
		ps.expect("=")
		u.sets = append(u.sets, setItem{col, ps.expr()})
		if !ps.accept(",") {
			break
		}
	}
	if ps.acceptKw("where") {
		u.where = ps.expr()
	}
	u.ret = ps.returning()
	return u
}

func (ps *parser) insert() any {
	ps.expectKw("into")
	in := &insertStmt{pos: ps.peek().pos, table: ps.tableName()}
	if ps.accept("(") {
		for {
			in.cols = append(in.cols, ps.ident())
			if !ps.accept(",") {
				break
			}
		}
		ps.expect(")")
	}
	if ps.acceptKw("values") {
		for {
			ps.expect("(")
			var row []expr
			for {
				row = append(row, ps.expr())
				if !ps.accept(",") {
					break
				}
			}
			ps.expect(")")
			in.rows = append(in.rows, row)
			if !ps.accept(",") {
				break
			}
		}
	} else {
		in.sel = ps.selectStmt()
	}
	in.ret = ps.returning()
	return in
}

func (ps *parser) create() any {
	ps.acceptKw("temp")
	ps.acceptKw("temporary")
	if ps.acceptKw("extension") {
		e := &extStmt{}
		e.ifNotExists = ps.acceptKw("if", "not", "exists")
		e.name = ps.ident()
		for !ps.punct(";") && ps.peek().k != tEOF {
			ps.next()
		}
		return e
	}
	ps.expectKw("table")
	c := &createStmt{}
	c.ifNotExists = ps.acceptKw("if", "not", "exists")
	c.table = ps.tableName()
	ps.expect("(")
	for {
		if ps.tableConstraint(c) {
			if !ps.accept(",") {
				break
			}
			continue
		}
		col := ps.ident()
		c.cols = append(c.cols, col)
		ty, depth, notNull := ps.typeName(), 0, false
		for (depth > 0 || !ps.punct(",") && !ps.punct(")")) && ps.peek().k != tEOF { // column constraints
			switch {
			case ps.punct("("):
				depth++
			case ps.punct(")"):
				depth--
			case ps.kw("primary") && depth == 0:
				notNull = true
				name, pos := "", ps.peek().pos
				if t := ps.toks[ps.p-2]; t.k == tIdent && t.s == "constraint" { // CONSTRAINT name PRIMARY KEY
					name, pos = ps.toks[ps.p-1].s, t.pos
				}
				c.primaryKey([]string{col}, name, pos)
			case ps.kw("primary"), ps.kw("not") && ps.peekAt(1).k == tIdent && ps.peekAt(1).s == "null":
				notNull = true
			}
			ps.next()
		}
		if notNull { // the world's spelling, which \d and information_schema read
			ty += " NOT NULL"
		}
		c.types = append(c.types, ty)
		if !ps.accept(",") {
			break
		}
	}
	ps.expect(")")
	return c
}

// tableConstraint reads a table constraint, [CONSTRAINT name] PRIMARY KEY (columns), UNIQUE (columns), CHECK (...),
// FOREIGN KEY (...) ... or, after a name, EXCLUDE ..., and is false at a column. It keeps a primary key with its name;
// the other constraints and the options after the columns change nothing, as in the column form.
func (ps *parser) tableConstraint(c *createStmt) bool {
	t := ps.peek()
	if t.k != tIdent || !slices.Contains([]string{"constraint", "primary", "unique", "check", "foreign"}, t.s) { // reserved words in PostgreSQL, so never a column
		return false
	}
	name := ""
	if ps.acceptKw("constraint") {
		name = ps.ident()
	}
	switch {
	case ps.acceptKw("check"):
		if !ps.punct("(") {
			ps.fail()
		}
	case ps.acceptKw("foreign"):
		ps.expectKw("key")
		if !ps.punct("(") {
			ps.fail()
		}
	case name != "" && ps.acceptKw("exclude"): // not reserved, so without a name it is a column
	case ps.acceptKw("primary"):
		ps.expectKw("key")
		c.primaryKey(ps.columnList(), name, t.pos)
	default:
		ps.expectKw("unique")
		if ps.acceptKw("nulls") {
			ps.acceptKw("not")
			ps.expectKw("distinct")
		}
		ps.columnList()
	}
	for depth := 0; (depth > 0 || !ps.punct(",") && !ps.punct(")")) && ps.peek().k != tEOF; ps.next() { // INCLUDE, WITH, DEFERRABLE
		if ps.punct("(") {
			depth++
		} else if ps.punct(")") {
			depth--
		}
	}
	return true
}

// columnList reads (column, ...).
func (ps *parser) columnList() []string {
	var cols []string
	ps.expect("(")
	for {
		cols = append(cols, ps.ident())
		if !ps.accept(",") {
			break
		}
	}
	ps.expect(")")
	return cols
}

// primaryKey keeps the table's primary key. A second one is an error at its start (42P16), which exec raises after it
// checked the first one's columns, as PostgreSQL does.
func (c *createStmt) primaryKey(cols []string, name string, pos int) {
	if c.key != nil {
		if c.dupKeyPos == 0 {
			c.dupKeyPos = pos
		}
		return
	}
	c.key, c.keyName, c.keyPos = cols, name, pos
}

func (ps *parser) copy() any {
	c := &copyStmt{}
	if ps.accept("(") {
		c.query = ps.selectStmt()
		ps.expect(")")
	} else {
		c.table = ps.tableName()
		if ps.accept("(") {
			for {
				c.cols = append(c.cols, ps.ident())
				if !ps.accept(",") {
					break
				}
			}
			ps.expect(")")
		}
	}
	switch {
	case ps.acceptKw("from"):
		c.from = true
	case ps.acceptKw("to"):
	default:
		ps.fail()
	}
	if c.from && c.query != nil {
		ps.fail()
	}
	c.program = ps.acceptKw("program")
	t := ps.peek()
	switch {
	case t.k == tString:
		c.target = t.s
		ps.next()
	case ps.kw("stdin") || ps.kw("stdout"):
		c.target = ps.next().s
	default:
		ps.fail()
	}
	for !ps.punct(";") && ps.peek().k != tEOF { // WITH (FORMAT ...) options
		ps.next()
	}
	return c
}

// typeName reads a type such as int, varchar(10), character varying, double precision,
// timestamp without time zone. It returns the canonical lowercase name with modifiers.
func (ps *parser) typeName() string {
	name := ps.labelName()
	switch name {
	case "character", "char":
		if ps.acceptKw("varying") {
			name = "varchar"
		}
	case "double":
		ps.expectKw("precision")
		name = "float8"
	case "timestamp", "time":
		if ps.acceptKw("with", "time", "zone") {
			name += "tz"
		} else {
			ps.acceptKw("without", "time", "zone")
		}
	}
	if ps.accept("(") {
		var mods []string
		for {
			t := ps.next()
			if t.k != tNumber {
				ps.p--
				ps.fail()
			}
			mods = append(mods, t.s)
			if !ps.accept(",") {
				break
			}
		}
		ps.expect(")")
		name += "(" + strings.Join(mods, ",") + ")"
	}
	if ps.accept("[") {
		ps.expect("]")
		name += "[]"
	}
	return name
}

// targetList is a select list: expressions with optional aliases, or *.
func (ps *parser) targetList() []target {
	var out []target
	for {
		t := target{}
		if ps.op("*") {
			ps.next()
			t.e = &eStar{}
		} else {
			t.e = ps.expr()
			if ps.acceptKw("as") {
				t.alias = ps.labelName()
			} else if tk := ps.peek(); tk.k == tQIdent || (tk.k == tIdent && !reserved[tk.s]) {
				t.alias = ps.ident()
			}
		}
		out = append(out, t)
		if !ps.accept(",") {
			return out
		}
	}
}

// returning is an optional RETURNING list.
func (ps *parser) returning() []target {
	if ps.acceptKw("returning") {
		return ps.targetList()
	}
	return nil
}
