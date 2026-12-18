package drupal

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

var operators = []string{"=", "<>", ">", ">=", "<", "<=", "STARTS_WITH", "CONTAINS", "ENDS_WITH", "IN", "NOT IN", "BETWEEN", "NOT BETWEEN", "IS NULL", "IS NOT NULL"}

// cond is a filter tree node: a group (conj set) or a condition.
type cond struct {
	conj    string
	members []*cond
	path    string // resolved
	op      string
	value   *Val
	col     *column
	never   bool // a group that can match nothing (TemporaryQueryGuard's alwaysFalse)
	prefix  string
	leftJn  bool
	resolve string // the path as given, for telemetry
}

// filterItem is one expanded filter parameter.
type filterItem struct {
	id       string
	memberOf string
	group    *Arr // the group's keys, when a group
	cond     *Arr // the condition's keys
	condRaw  *Val
}

// parseFilter is Filter::createFromQueryParameter: expand, resolve each condition's path, then
// build the tree (which validates each condition's keys). Errors come in that order.
func (c *cx) parseFilter(rt *resourceType, v *Val) (*cond, []string, *apiErr) {
	if v.Arr == nil {
		return nil, nil, &apiErr{status: 400, detail: `Unexpected value for parameter "filter": expecting "array", got "string".`, poor: true, plain: true}
	}
	var items []*filterItem
	for _, key := range v.Arr.Keys {
		item := v.Arr.M[key]
		ia := item.Arr
		if ia == nil { // filter[x]=v: shorthand for a value
			ia = newArr()
			ia.set("value", &Val{S: item.S})
		}
		if key == "@root" {
			return nil, nil, fatal("'@root' is a reserved filter id.")
		}
		fi := &filterItem{id: key, memberOf: "@root"}
		cv, gv := ia.Get("condition"), ia.Get("group")
		switch {
		case cv != nil && cv.Arr != nil && cv.Arr.Get("memberOf") != nil:
			fi.memberOf = scalar(cv.Arr.Get("memberOf"))
		case gv != nil && gv.Arr != nil && gv.Arr.Get("memberOf") != nil:
			fi.memberOf = scalar(gv.Arr.Get("memberOf"))
		}
		// expandItem: a top-level value makes the item a condition with its key as the path
		if ia.Get("value") != nil {
			ca := newArr()
			for _, k := range ia.Keys {
				ca.set(k, ia.M[k])
			}
			if ca.Get("path") == nil {
				ca.set("path", &Val{S: key})
			}
			ca.set("memberOf", &Val{S: fi.memberOf})
			ca.set("id", &Val{S: key})
			fi.cond = ca
		} else {
			if cv != nil {
				if cv.Arr == nil {
					return nil, nil, fatal("Cannot access offset of type string on string")
				}
				fi.cond = cv.Arr
			} else {
				fi.cond = newArr()
			}
		}
		if fi.cond.Get("operator") == nil {
			fi.cond.set("operator", &Val{S: "="})
		}
		if gv != nil {
			if gv.Arr == nil {
				return nil, nil, fatal("Cannot access offset of type string on string")
			}
			fi.group = gv.Arr
		}
		items = append(items, fi)
	}
	var paths []string
	resolved := map[*filterItem]string{}
	for _, fi := range items {
		p := fi.cond.Get("path")
		if p == nil {
			continue
		}
		if p.Arr != nil {
			return nil, nil, fatal("explode(): Argument #2 ($string) must be of type string, array given")
		}
		op := fi.cond.Get("operator")
		ops := ""
		if op.Arr == nil {
			ops = op.S
		}
		r, err := c.resolve(rt, p.S, ops)
		if err != nil {
			return nil, nil, err
		}
		resolved[fi] = r
		paths = append(paths, p.S)
	}
	nodes := 0
	var build func(id string, conj string) (*cond, *apiErr)
	build = func(id, conj string) (*cond, *apiErr) {
		if conj != "AND" && conj != "OR" {
			return nil, fatal("Allowed conjunctions: AND, OR.")
		}
		g := &cond{conj: conj}
		for _, fi := range items {
			if !looseEq(fi.memberOf, id) {
				continue
			}
			if nodes++; nodes > 512 {
				return nil, fatal("Maximum function nesting level of '256' reached, aborting!")
			}
			if fi.group != nil {
				cj := ""
				if x := fi.group.Get("conjunction"); x != nil && x.Arr == nil {
					cj = x.S
				}
				sub, err := build(fi.id, cj)
				if err != nil {
					return nil, err
				}
				g.members = append(g.members, sub)
				continue
			}
			if err := validCondition(fi.cond); err != nil {
				return nil, err
			}
			m := &cond{op: "=", value: fi.cond.Get("value")}
			if x := fi.cond.Get("operator"); x != nil && x.Arr == nil {
				m.op = x.S
			}
			m.path, m.resolve = resolved[fi], scalar(fi.cond.Get("path"))
			g.members = append(g.members, m)
		}
		return g, nil
	}
	root, err := build("@root", "AND")
	return root, paths, err
}

func scalar(v *Val) string {
	if v == nil || v.Arr != nil {
		return ""
	}
	return v.S
}

// validCondition is EntityCondition::validate.
func validCondition(a *Arr) *apiErr {
	has := func(k string) bool { return a.Get(k) != nil }
	valid := has("path") && (has("value") || has("operator"))
	if !valid {
		if !has("operator") {
			if !has("path") {
				return bad("Filter parameter is missing a 'path' key.")
			}
			if !has("value") {
				return bad("Filter parameter is missing a 'value' key.")
			}
		}
		return bad("You must provide a valid filter condition. Check that you have set the required keys for your filter.")
	}
	if op := a.Get("operator"); op != nil {
		s := op.S
		if op.Arr != nil {
			s = "Array"
		}
		if op.Arr != nil || !slices.Contains(operators, s) {
			return bad("The '%s' operator is not allowed in a filter parameter.", s)
		}
		if (s == "IS NULL" || s == "IS NOT NULL") && has("value") {
			return bad("Filters using the '%s' operator should not provide a value.", s)
		}
	}
	return nil
}

// guard is TemporaryQueryGuard::applyAccessControls: the access conditions the filtered paths
// call for, each its own group. The base entity's always; then each entity a path reaches through
// a reference's entity property. A target_id property reaches nothing, so nothing is added.
func (c *cx) guard(rt *resourceType, root *cond) []*cond {
	var fields []string
	var walk func(g *cond)
	walk = func(g *cond) {
		for _, m := range g.members {
			if m.conj != "" {
				walk(m)
			} else if !slices.Contains(fields, m.path) {
				fields = append(fields, m.path)
			}
		}
	}
	walk(root)
	if len(fields) == 0 {
		return nil
	}
	var out []*cond
	if g := c.access(rt.entity, ""); g != nil {
		out = append(out, g)
	}
	type tnode struct {
		keys []string
		kids map[string]*tnode
	}
	tree := &tnode{kids: map[string]*tnode{}}
	for _, f := range fields {
		n := tree
		for _, s := range strings.Split(f, ".") {
			k := n.kids[s]
			if k == nil {
				k = &tnode{kids: map[string]*tnode{}}
				n.kids[s], n.keys = k, append(n.keys, s)
			}
			n = k
		}
	}
	var secure func(entity string, n *tnode, prefix string, fs *field)
	secure = func(entity string, n *tnode, prefix string, fs *field) {
		if et := types[entity]; et == nil || et.config {
			return
		}
		for _, s := range n.keys {
			child := s
			if prefix != "" {
				child = prefix + "." + s
			}
			if fs == nil {
				secure(entity, n.kids[s], child, types[entity].field(s))
				continue
			}
			name, target, _ := strings.Cut(s, ":")
			p := fs.prop(name)
			switch {
			case p != nil && p.ref:
				if target == "" {
					target = fs.target
				}
				if g := c.access(target, child); g != nil {
					out = append(out, g)
				}
				secure(target, n.kids[s], child, nil)
			case p == nil:
				secure(entity, n.kids[s], child, fs)
			}
		}
	}
	secure(rt.entity, tree, "", nil)
	return out
}

// access is the access condition for entity type t for this request's user, its fields under prefix.
func (c *cx) access(t, prefix string) *cond {
	pf := func(f string) string {
		if prefix == "" {
			return f
		}
		return prefix + "." + f
	}
	eq := func(f, v string) *cond { return &cond{path: pf(f), op: "=", value: &Val{S: v}} }
	switch t {
	case "node":
		if c.viewer != 0 { // content_editor: view own unpublished content
			c.poor = true
			return &cond{conj: "AND", members: []*cond{{conj: "OR", members: []*cond{eq("status", "1"), eq("uid", strconv.Itoa(c.viewer))}}}}
		}
		return &cond{conj: "AND", members: []*cond{eq("status", "1")}}
	case "taxonomy_term":
		return &cond{conj: "AND", members: []*cond{eq("status", "1")}}
	case "user": // nobody here may 'access user profiles'
		c.poor = true
		return &cond{conj: "AND", never: true}
	case "file":
		return &cond{conj: "AND", members: []*cond{{conj: "OR", members: []*cond{
			{path: pf("uri"), op: "STARTS_WITH", value: &Val{S: "public://"}}, eq("uid", strconv.Itoa(c.viewer))}}}}
	}
	return nil
}

// prepare compiles every condition's path, numbering groups as Sql\Condition::compile does: a
// group inside an AND gets its own table prefix, so its multi-valued joins are its own.
func (c *cx) prepare(entity string, g *cond, prefix string, inOr bool) *apiErr {
	g.prefix = prefix
	or := inOr || g.conj == "OR"
	for i, m := range g.members {
		if m.conj != "" {
			p := prefix
			if g.conj == "AND" {
				p = prefix + "." + strconv.Itoa(i)
			}
			if err := c.prepare(entity, m, p, or); err != nil {
				return err
			}
			continue
		}
		m.leftJn = or || m.op == "IS NULL"
		col, err := compile(entity, m.path, prefix)
		if err != nil {
			return err
		}
		m.col = col
	}
	return nil
}

// binding is one row of a condition's joins: join -> delta.
type binding struct {
	v    any
	null bool
	j    map[string]int
}

// rows lists the values column col takes on e, one per combination of its multi-valued joins.
func (c *cx) rows(e *ent, col *column, left bool) []binding {
	var out []binding
	var walk func(e *ent, i int, j map[string]int)
	walk = func(e *ent, i int, j map[string]int) {
		if c.budget--; c.budget < 0 {
			return
		}
		h := col.hops[i]
		var rs []row
		if e != nil && h.f != nil && e.typ == h.typ {
			rs = e.vals[h.f.name]
		}
		idx := []int{}
		for d := range rs {
			if h.delta < 0 || h.delta == d {
				idx = append(idx, d)
			}
		}
		if len(idx) == 0 { // no row: an inner join drops e, a left join gives NULL
			if left {
				out = append(out, binding{null: true, j: j})
			}
			return
		}
		for _, d := range idx {
			jj := j
			if h.join != "" && h.f.dedicated {
				jj = clone(j)
				jj[h.join] = d
			}
			if col.delta && i == len(col.hops)-1 {
				out = append(out, binding{v: int64(d), j: jj})
				continue
			}
			v := rs[d][h.col]
			if h.next == "" {
				out = append(out, binding{v: v, null: v == nil, j: jj})
				continue
			}
			t := c.target(h.next, v)
			if t == nil {
				if left {
					out = append(out, binding{null: true, j: jj})
				}
				continue
			}
			if i == len(col.hops)-1 { // the path ends at the join: the target's id column
				out = append(out, binding{v: t.id, j: jj})
				continue
			}
			walk(t, i+1, jj)
		}
	}
	walk(e, 0, map[string]int{})
	return out
}

func clone(m map[string]int) map[string]int {
	n := make(map[string]int, len(m)+1)
	for k, v := range m {
		n[k] = v
	}
	return n
}

// target is the entity a reference's target_id names, joined by id as the query joins it.
func (c *cx) target(entity string, v any) *ent {
	var id int64
	switch x := v.(type) {
	case int64:
		id = x
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return nil
		}
		id = n
	default:
		return nil
	}
	return c.st.byID[entity][id]
}

// match evaluates group g on e.
func (c *cx) match(e *ent, g *cond) (bool, *apiErr) {
	if g.never {
		return false, nil
	}
	if g.conj == "OR" {
		for _, m := range g.members {
			ok, err := c.matchMember(e, m, nil)
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	}
	// AND: subgroups on their own; conditions on one row of each join they share.
	var leaves []*cond
	for _, m := range g.members {
		if m.conj != "" {
			ok, err := c.match(e, m)
			if err != nil || !ok {
				return false, err
			}
			continue
		}
		leaves = append(leaves, m)
	}
	cands := make([][]binding, len(leaves))
	for i, l := range leaves {
		if l.col.never {
			return false, nil
		}
		for _, b := range c.rows(e, l.col, l.leftJn) {
			ok, err := test(l, b, l.col)
			if err != nil {
				return false, err
			}
			if ok {
				cands[i] = append(cands[i], b)
			}
		}
		if len(cands[i]) == 0 {
			return false, nil
		}
	}
	var pick func(i int, j map[string]int) bool
	pick = func(i int, j map[string]int) bool {
		if i == len(cands) {
			return true
		}
		for _, b := range cands[i] {
			if c.budget--; c.budget < 0 {
				return true // shortcut: past the budget joins are taken as independent
			}
			ok := true
			for k, d := range b.j {
				if x, seen := j[k]; seen && x != d {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			nj := clone(j)
			for k, d := range b.j {
				nj[k] = d
			}
			if pick(i+1, nj) {
				return true
			}
		}
		return false
	}
	return pick(0, map[string]int{}), nil
}

func (c *cx) matchMember(e *ent, m *cond, _ map[string]int) (bool, *apiErr) {
	if m.conj != "" {
		return c.match(e, m)
	}
	if m.col.never {
		return false, nil
	}
	for _, b := range c.rows(e, m.col, m.leftJn) {
		ok, err := test(m, b, m.col)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// test applies m's operator to one row, as SQLite would after Drupal's translation: = and <> on a
// case-insensitive property become LIKE; STARTS_WITH, CONTAINS and ENDS_WITH are LIKE, or a
// case-sensitive match on a case-sensitive property; the rest compare with the column's collation.
func test(m *cond, b binding, col *column) (bool, *apiErr) {
	switch m.op {
	case "IS NULL":
		return b.null, nil
	case "IS NOT NULL":
		return !b.null, nil
	}
	if b.null {
		return false, nil
	}
	v := m.value
	if v == nil { // a condition with no value compares with NULL
		if m.op == "STARTS_WITH" || m.op == "CONTAINS" || m.op == "ENDS_WITH" {
			return true, nil // LIKE '%'
		}
		return false, nil
	}
	cmp := func(a string) int { return sqlCompare(b.v, a, col) }
	if v.Arr != nil {
		vals := make([]string, 0, len(v.Arr.Keys))
		for _, k := range v.Arr.Keys {
			x := v.Arr.M[k]
			if x.Arr != nil {
				return false, fatal("Array to string conversion")
			}
			vals = append(vals, x.S)
		}
		switch m.op {
		case "IN", "NOT IN", "=", "<>":
			in := false
			for _, x := range vals {
				if cmp(x) == 0 {
					in = true
				}
			}
			if len(vals) == 0 {
				return false, fatal("SQLSTATE[HY000]: General error: 1 near \")\": syntax error")
			}
			if (m.op == "=" || m.op == "<>") && len(vals) > 1 {
				return false, fatal("SQLSTATE[HY000]: General error: 1 near \":db_condition_placeholder_1\": syntax error")
			}
			return in == (m.op == "IN" || m.op == "="), nil
		case "BETWEEN", "NOT BETWEEN":
			if len(vals) != 2 {
				return false, fatal("SQLSTATE[HY000]: General error: 1 near \"AND\": syntax error")
			}
			in := cmp(vals[0]) >= 0 && cmp(vals[1]) <= 0
			return in == (m.op == "BETWEEN"), nil
		case "STARTS_WITH", "CONTAINS", "ENDS_WITH":
			return false, fatal("addcslashes(): Argument #1 ($string) must be of type string, array given")
		}
		if len(vals) != 1 {
			return false, fatal("SQLSTATE[HY000]: General error: 1 near \":db_condition_placeholder_1\": syntax error")
		}
		v = &Val{S: vals[0]}
	}
	s := v.S
	switch m.op {
	case "=", "<>":
		eq := false
		if col.cs == csFalse {
			eq = like(textOf(b.v), s, false, "", "")
		} else {
			eq = cmp(s) == 0
		}
		return eq == (m.op == "="), nil
	case "STARTS_WITH":
		return like(textOf(b.v), s, col.cs != csFalse && col.cs != csNull, "", "%"), nil
	case "CONTAINS":
		return like(textOf(b.v), s, col.cs != csFalse && col.cs != csNull, "%", "%"), nil
	case "ENDS_WITH":
		return like(textOf(b.v), s, col.cs != csFalse && col.cs != csNull, "%", ""), nil
	case "<":
		return cmp(s) < 0, nil
	case "<=":
		return cmp(s) <= 0, nil
	case ">":
		return cmp(s) > 0, nil
	case ">=":
		return cmp(s) >= 0, nil
	case "IN":
		return cmp(s) == 0, nil
	case "NOT IN":
		return cmp(s) != 0, nil
	case "BETWEEN", "NOT BETWEEN":
		return false, fatal("SQLSTATE[HY000]: General error: 1 near \")\": syntax error")
	}
	return false, nil
}

func textOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return ""
}

// like matches s against the escaped literal lit with the given wildcards: ASCII case-insensitive
// unless binary (the case-sensitive LIKE BINARY).
func like(s, lit string, binary bool, pre, post string) bool {
	if !binary {
		s, lit = foldASCII(s), foldASCII(lit)
	}
	switch {
	case pre == "%" && post == "%":
		return strings.Contains(s, lit)
	case pre == "%":
		return strings.HasSuffix(s, lit)
	case post == "%":
		return strings.HasPrefix(s, lit)
	}
	return s == lit
}

func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func foldCmp(a, b string) int { return strings.Compare(foldASCII(a), foldASCII(b)) }

// sqlCompare compares a column value with a query value as SQLite does: an integer column takes a
// numeric text as a number, and any number sorts before any text; text compares by collation.
func sqlCompare(v any, s string, col *column) int {
	if n, ok := v.(int64); ok {
		if f, ok := sqliteNum(s); ok {
			switch {
			case float64(n) < f:
				return -1
			case float64(n) > f:
				return 1
			}
			return 0
		}
		return -1
	}
	t := textOf(v)
	if col.nocase {
		return foldCmp(t, s)
	}
	return strings.Compare(t, s)
}

func sqliteNum(s string) (float64, bool) {
	t := strings.TrimSpace(s)
	if t == "" || strings.ContainsAny(t, "xX_") || strings.ContainsAny(strings.ToLower(t), "in") {
		return 0, false
	}
	f, err := strconv.ParseFloat(t, 64)
	return f, err == nil
}

// sortKey is one sort field: its column and direction.
type sortKey struct {
	col  *column
	desc bool
}

// parseSort is Sort::createFromQueryParameter.
func parseSort(v *Val) ([][2]string, *apiErr) {
	if v.Arr == nil && phpEmpty(v.S) || v.Arr != nil && len(v.Arr.Keys) == 0 {
		return nil, bad("You need to provide a value for the sort parameter.")
	}
	var out [][2]string
	if v.Arr == nil {
		for _, f := range strings.Split(v.S, ",") {
			if strings.HasPrefix(f, "-") {
				out = append(out, [2]string{f[1:], "DESC"})
			} else {
				out = append(out, [2]string{f, "ASC"})
			}
		}
		return out, nil
	}
	for _, k := range v.Arr.Keys {
		it := v.Arr.M[k]
		if it.Arr == nil {
			return nil, fatal(fmt.Sprintf("Drupal\\jsonapi\\Query\\Sort::expandItem(): Argument #1 ($sort_item) must be of type array, string given"))
		}
		p := it.Arr.Get("path")
		if p == nil {
			return nil, bad("You need to provide a field name for the sort parameter.")
		}
		dir := "ASC"
		if d := it.Arr.Get("direction"); d != nil {
			dir = d.S
		}
		out = append(out, [2]string{scalar(p), dir})
	}
	return out, nil
}

// sortVal is the value e sorts by on col: its first row (min ascending, max descending for
// several), NULL first ascending as SQLite sorts.
func (c *cx) sortVal(e *ent, col *column, desc bool) (any, bool) {
	var best any
	found := false
	for _, b := range c.rows(e, col, true) {
		if b.null {
			continue
		}
		if !found || (compareVals(b.v, best, col) < 0) != desc {
			best, found = b.v, true
		}
	}
	return best, found
}

func compareVals(a, b any, col *column) int {
	an, aok := a.(int64)
	bn, bok := b.(int64)
	switch {
	case aok && bok:
		return cmpInt(an, bn)
	case aok:
		return -1
	case bok:
		return 1
	}
	if col.nocase {
		return foldCmp(textOf(a), textOf(b))
	}
	return strings.Compare(textOf(a), textOf(b))
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func sortStable[T any](s []T, less func(a, b T) bool) {
	slices.SortStableFunc(s, func(a, b T) int {
		switch {
		case less(a, b):
			return -1
		case less(b, a):
			return 1
		}
		return 0
	})
}
