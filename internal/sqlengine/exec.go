package sqlengine

import (
	"fmt"
	"labrea/internal/azure"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"labrea/internal/shell"
)

// Request is one query from the persona's app: Template with {input} replaced by the attacker's Input.
type Request struct {
	Template string `json:"template"`
	Input    string `json:"input"`
	DB       DB     `json:"db"`
	Last     bool   `json:"last,omitempty"` // report the last statement's rows, as psql does, not the first
}

// DB is the fake database as one session sees it.
type DB struct {
	Banner     string      `json:"banner"`
	Version    string      `json:"version"`
	User       string      `json:"user"`
	Database   string      `json:"database"`
	Addr       string      `json:"addr"`
	ClientAddr string      `json:"client_addr"`
	DataDir    string      `json:"data_dir"`
	Extensions []string    `json:"extensions"`
	Host       *shell.Host `json:"host"` // the database server, as user postgres in the data directory
	Rels       []*Rel      `json:"rels"`
	Quota      int         `json:"quota"` // bytes this request may add to the session overlay
	// Password is the login role's password (the session's issued secret); pg_shadow and pg_authid
	// show its SCRAM-SHA-256 verifier, so a cracked hash gives back the issued password.
	Password string `json:"password,omitempty"`
}

// Rel is a table. Keys identify world rows for overlay updates; scratch tables are the session's own.
type Rel struct {
	Name    string      `json:"name"`
	Columns []string    `json:"columns"`
	Types   []string    `json:"types"`
	Rows    [][]*string `json:"rows"`
	Keys    []string    `json:"keys,omitempty"`
	Scratch bool        `json:"scratch,omitempty"`
	// PKey is the primary key a session's CREATE TABLE gave, PKeyName its constraint name. With no PKey, a NOT NULL first
	// column is the key (pkeyOf).
	PKey     []string `json:"pkey,omitempty"`
	PKeyName string   `json:"pkey_name,omitempty"`
}

type Result struct {
	Injected  bool            `json:"injected"`
	Columns   []string        `json:"columns,omitempty"`
	Rows      [][]*string     `json:"rows,omitempty"`
	Code      string          `json:"code,omitempty"`
	Error     string          `json:"error,omitempty"`
	Position  int             `json:"position,omitempty"` // of a syntax error, as Npgsql shows it
	Detail    string          `json:"detail,omitempty"`
	Kinds     []string        `json:"kinds,omitempty"`
	Updates   []Update        `json:"updates,omitempty"`
	Inserts   []Insert        `json:"inserts,omitempty"`
	Deletes   []Delete        `json:"deletes,omitempty"`
	Scratch   []*Rel          `json:"scratch,omitempty"`  // final state of scratch tables this request changed
	Affected  int             `json:"affected,omitempty"` // rows the last INSERT, UPDATE or DELETE touched, for its command tag
	OIDs      []uint32        `json:"oids,omitempty"`     // each column's pg_type oid, for the wire protocol's RowDescription
	Dropped   []string        `json:"dropped,omitempty"`
	Created   []string        `json:"created_extensions,omitempty"`
	Programs  []Program       `json:"programs,omitempty"`
	Runs      []shell.ProgRun `json:"runs,omitempty"` // dropped programs COPY ... PROGRAM started
	Connects  []string        `json:"connects,omitempty"`
	FilesRead []string        `json:"files_read,omitempty"`
	// Files the server wrote (COPY TO, programs). Kept even when the statement fails, as on a real server.
	Files     map[string]shell.Change            `json:"files,omitempty"`
	Uncovered []string                           `json:"uncovered,omitempty"` // shell commands for the model fallback
	Fetch     []string                           `json:"fetch,omitempty"`     // requests programs made to the tarpit's own site
	Sleep     float64                            `json:"sleep,omitempty"`
	Cloud     []shell.Cloud                      `json:"cloud,omitempty"` // calls programs made to emulated cloud services
	Azure     []*azure.Changes                   `json:"azure,omitempty"`
	Remote    map[string]map[string]shell.Change `json:"remote,omitempty"`  // programs' writes over ssh: host -> path
	Reached   []string                           `json:"reached,omitempty"` // hosts programs logged on to over ssh
}

type Update struct {
	Table string  `json:"table"`
	Key   string  `json:"key"`
	Col   string  `json:"col"`
	Val   *string `json:"val"`
}

type Delete struct {
	Table string `json:"table"`
	Key   string `json:"key"`
}

type Insert struct {
	Table string    `json:"table"`
	Row   []*string `json:"row"`
}

type Program struct {
	Cmd     string   `json:"cmd"`
	Dir     string   `json:"dir"` // from | to
	Exit    int      `json:"exit"`
	Targets []string `json:"targets,omitempty"`
}

const (
	maxSteps   = 3_000_000
	maxRows    = 200_000
	maxOutRows = 2_000
)

type relation struct {
	name    string
	cols    []string
	types   []typ
	tdefs   []string
	rows    [][]Value
	keys    []string
	scratch bool
	virtual bool
	pkey    []string // the primary key a session's CREATE TABLE gave (primaryKey)
	pkName  string
}

type exec struct {
	db      *DB
	res     *Result
	rels    map[string]*relation
	order   []string
	steps   int
	written int
	touched map[string]bool
	exts    []string
	memo    map[*selectStmt]*resultSet
	query   string // the whole statement text, as pg_stat_activity shows it
}

func (x *exec) tick() {
	x.steps++
	if x.steps > maxSteps {
		panic(pgErr("57014", "canceling statement due to statement timeout"))
	}
}

// Exec runs the request. It never panics: PostgreSQL errors come back in Result.Code/Error,
// and every write is dropped on error, as one implicit transaction would be.
func Exec(req Request) (res Result) {
	q := strings.Replace(req.Template, "{input}", req.Input, 1)
	res.Injected = injected(req.Template, req.Input)
	if req.DB.Host == nil {
		req.DB.Host = &shell.Host{Files: map[string]string{}} // no host in the world: programs find nothing
	}
	x := &exec{db: &req.DB, res: &res, rels: map[string]*relation{}, touched: map[string]bool{}, exts: req.DB.Extensions, query: q}
	for _, r := range req.DB.Rels {
		x.load(r)
	}
	defer func() {
		if r := recover(); r != nil {
			pe, ok := r.(*PGError)
			if !ok {
				panic(r) // engine bug: the sandbox reports it and restarts the worker
			}
			res.Code, res.Error, res.Position, res.Detail = pe.Code, pe.Msg, pe.Pos, pe.Detail
			res.Columns, res.Rows = nil, nil
			res.Updates, res.Inserts, res.Deletes, res.Scratch, res.Dropped = nil, nil, nil, nil, nil
		}
		res.Files = req.DB.Host.Changes
	}()
	if cols, rows, ok := x.psqlDescribe(q); ok {
		res.Columns, res.Rows = cols, rows
		return res
	}
	toks, err := lex(q)
	if err != nil {
		panic(scanErr(toks, err.(*PGError)))
	}
	stmts := parseAll(toks)
	for i, st := range stmts {
		rs := x.run(st)
		if req.Last && i > 0 {
			res.Columns, res.Rows = nil, nil
		}
		if (i == 0 || req.Last) && rs != nil {
			res.Columns, res.OIDs = rs.cols, nil
			for j := range rs.cols {
				oid := uint32(25) // text, for a column of unknown type
				if j < len(rs.types) && pgTypes[rs.types[j]].oid != 705 {
					oid = uint32(pgTypes[rs.types[j]].oid)
				}
				res.OIDs = append(res.OIDs, oid)
			}
			for j, row := range rs.rows {
				if j == maxOutRows {
					break
				}
				out := make([]*string, len(row))
				for k, v := range row {
					if !v.null() {
						s := v.text()
						out[k] = &s
					}
				}
				res.Rows = append(res.Rows, out)
			}
		}
	}
	for _, name := range x.order {
		if r := x.rels[name]; r != nil && r.scratch && x.touched[name] {
			res.Scratch = append(res.Scratch, r.export())
		}
	}
	return res
}

// scanErr is what PostgreSQL reports for a query its scanner rejects at err: its parser pulls
// tokens one at a time, so a syntax error in the tokens before the bad one comes first.
func scanErr(before []token, err *PGError) (e *PGError) {
	e = err
	defer func() {
		if r := recover(); r != nil {
			pe, ok := r.(*PGError)
			if !ok {
				panic(r)
			}
			if pe.Pos > 0 && pe.Pos < err.Pos {
				e = pe
			}
		}
	}()
	parseAll(before)
	return e
}

// injected reports whether the input changed the query's structure, rather than staying
// inside the string literal the template put it in.
func injected(template, input string) bool {
	benign, err := lex(strings.Replace(template, "{input}", "x", 1))
	if err != nil {
		return true
	}
	got, err := lex(strings.Replace(template, "{input}", input, 1))
	if err != nil || len(got) != len(benign) {
		return true
	}
	for i := range got {
		if got[i].k != benign[i].k {
			return true
		}
		if got[i].k == tString && benign[i].s == "x" {
			if got[i].s != input {
				return true
			}
		} else if got[i].s != benign[i].s {
			return true
		}
	}
	return false
}

func convertCell(s *string, t typ) (v Value) {
	if s == nil {
		return Value{T: tyNull}
	}
	if *s == "" && t.cat() != 'S' {
		return Value{T: tyNull}
	}
	defer func() {
		if recover() != nil {
			v = textV(*s) // bad world data shows as text rather than failing the query
		}
	}()
	return cast(Value{T: tyUnknown, S: *s}, t, nil)
}

func (x *exec) load(r *Rel) {
	rel := &relation{name: r.Name, cols: r.Columns, tdefs: r.Types, keys: r.Keys, scratch: r.Scratch, pkey: r.PKey, pkName: r.PKeyName}
	for _, d := range r.Types {
		rel.types = append(rel.types, columnType(d))
	}
	for _, row := range r.Rows {
		vals := make([]Value, len(rel.cols))
		for i := range vals {
			if i < len(row) {
				vals[i] = convertCell(row[i], rel.types[i])
			}
		}
		rel.rows = append(rel.rows, vals)
	}
	x.rels[r.Name] = rel
	x.order = append(x.order, r.Name)
}

func (r *relation) export() *Rel {
	out := &Rel{Name: r.name, Columns: r.cols, Types: r.tdefs, Scratch: true, PKey: r.pkey, PKeyName: r.pkName}
	for _, row := range r.rows {
		cells := make([]*string, len(row))
		for i, v := range row {
			if !v.null() {
				s := v.text()
				cells[i] = &s
			}
		}
		out.Rows = append(out.Rows, cells)
	}
	return out
}

func (x *exec) hasExt(name string) bool { return slices.Contains(x.exts, name) }

func (x *exec) write(n int) {
	x.written += n
	if x.written > x.db.Quota {
		panic(pgErr("53100", "could not extend file \"base/16384/%d\": No space left on device", 16400+len(x.rels)))
	}
}

// ---- statements ----

type resultSet struct {
	cols  []string
	types []typ
	rows  [][]Value
}

func (x *exec) run(st any) *resultSet {
	switch s := st.(type) {
	case *selectStmt:
		x.kind("select")
		return x.runSelect(s, nil)
	case *updateStmt:
		x.kind("update")
		return x.returning(s.table, s.alias, s.ret, x.update(s))
	case *deleteStmt:
		x.kind("delete")
		return x.returning(s.table, s.alias, s.ret, x.delete(s))
	case *insertStmt:
		x.kind("insert")
		return x.returning(s.table, "", s.ret, x.insert(s))
	case *createStmt:
		x.kind("create")
		x.create(s)
	case *dropStmt:
		x.kind("drop")
		x.drop(s)
	case *extStmt:
		x.kind("extension")
		x.extension(s)
	case *copyStmt:
		x.copy(s)
	case *noopStmt:
		x.kind(s.what)
	}
	return nil
}

func (x *exec) kind(k string) { x.res.Kinds = append(x.res.Kinds, k) }

func (x *exec) table(name string, pos int) *relation {
	r := x.rels[name]
	if r == nil {
		if _, ok := virtualTables[name]; ok {
			panic(pgErr("55000", "cannot change view \"%s\"", name))
		}
		err := pgErr("42P01", "relation \"%s\" does not exist", name)
		err.Pos = pos
		panic(err)
	}
	return r
}

func (r *relation) col(name string) int {
	for i, c := range r.cols {
		if c == name {
			return i
		}
	}
	panic(pgErr("42703", "column \"%s\" of relation \"%s\" does not exist", name, r.name))
}

// assign converts a value for storage in a column of type t, with PostgreSQL's assignment rules.
func assign(v Value, t typ, col string) Value {
	if v.null() || v.T == tyUnknown || v.T.cat() == t.cat() || t.cat() == 'S' {
		return cast(v, t, nil)
	}
	panic(pgErr("42804", "column \"%s\" is of type %s but expression is of type %s", col, t, v.T))
}

// scope names the row's columns by the table's alias, or its name when there is none.
func (x *exec) scope(r *relation, alias string, row []Value) *scope {
	if alias == "" {
		alias = r.name
	}
	sc := &scope{vals: row}
	for _, c := range r.cols {
		sc.cols = append(sc.cols, colRef{alias, c})
	}
	return sc
}

func (x *exec) update(s *updateStmt) (done [][]Value) {
	r := x.table(s.table, s.pos)
	idx := make([]int, len(s.sets))
	for i, set := range s.sets {
		idx[i] = r.col(set.col)
	}
	x.res.Affected = 0
	for ri, row := range r.rows {
		x.tick()
		sc := x.scope(r, s.alias, row)
		if s.where != nil {
			if ok, _ := truth(x.eval(s.where, sc), "WHERE"); !ok {
				continue
			}
		}
		x.res.Affected++
		newVals := make([]Value, len(s.sets))
		for i, set := range s.sets {
			newVals[i] = assign(x.eval(set.e, sc), r.types[idx[i]], set.col)
		}
		for i, ci := range idx {
			row[ci] = newVals[i]
			x.write(len(newVals[i].text()) + 16)
			if r.scratch {
				x.touched[r.name] = true
			} else if ri < len(r.keys) {
				var val *string
				if !newVals[i].null() {
					t := newVals[i].text()
					val = &t
				}
				x.res.Updates = append(x.res.Updates, Update{r.name, r.keys[ri], r.cols[ci], val})
			}
		}
		done = append(done, row)
	}
	return done
}

func (x *exec) delete(s *deleteStmt) (done [][]Value) {
	r := x.table(s.table, s.pos)
	// USING: a row goes when the condition holds for it and any row of the other tables.
	var ucols []colRef
	var urows [][]Value
	if len(s.using) > 0 {
		ucols, urows = x.from(s.using, nil)
	}
	match := func(row []Value) bool {
		sc := x.scope(r, s.alias, row)
		if len(s.using) == 0 {
			if s.where == nil {
				return true
			}
			ok, _ := truth(x.eval(s.where, sc), "WHERE")
			return ok
		}
		for _, u := range urows {
			x.tick()
			joined := &scope{cols: append(slices.Clone(sc.cols), ucols...), vals: append(slices.Clone(row), u...)}
			if s.where == nil {
				return true
			}
			if ok, _ := truth(x.eval(s.where, joined), "WHERE"); ok {
				return true
			}
		}
		return false
	}
	keep, keys := r.rows[:0:0], r.keys[:0:0]
	x.res.Affected = 0
	for ri, row := range r.rows {
		x.tick()
		if !match(row) {
			keep = append(keep, row)
			if ri < len(r.keys) {
				keys = append(keys, r.keys[ri])
			}
			continue
		}
		x.res.Affected++
		done = append(done, row)
		if r.scratch {
			x.touched[r.name] = true
		} else if ri < len(r.keys) {
			x.res.Deletes = append(x.res.Deletes, Delete{r.name, r.keys[ri]})
		}
	}
	r.rows, r.keys = keep, keys
	return done
}

// returning projects a RETURNING list over the rows a statement wrote; nil when it has none.
func (x *exec) returning(table, alias string, ret []target, rows [][]Value) *resultSet {
	if ret == nil {
		return nil
	}
	r := x.table(table, 0)
	rs := &resultSet{}
	for _, t := range ret {
		if _, ok := t.e.(*eStar); ok {
			rs.cols = append(rs.cols, r.cols...)
			rs.types = append(rs.types, r.types...)
			continue
		}
		rs.cols = append(rs.cols, colName(t))
		rs.types = append(rs.types, tyText)
	}
	for _, row := range rows {
		sc := x.scope(r, alias, row)
		var out []Value
		for _, t := range ret {
			if _, ok := t.e.(*eStar); ok {
				out = append(out, row...)
				continue
			}
			out = append(out, x.eval(t.e, sc))
		}
		rs.rows = append(rs.rows, out)
	}
	return rs
}

func (x *exec) addRow(r *relation, cols []string, vals []Value) {
	row := make([]Value, len(r.cols))
	for i := range row {
		row[i] = Value{T: tyNull}
	}
	size := 0
	for i, c := range cols {
		ci := r.col(c)
		row[ci] = assign(vals[i], r.types[ci], c)
		size += len(row[ci].text()) + 4
	}
	if name, key := r.primaryKey(); key != nil {
		idx, vals, null := make([]int, len(key)), make([]string, len(key)), false
		for i, k := range key {
			idx[i] = r.col(k)
			vals[i], null = row[idx[i]].text(), null || row[idx[i]].null()
		}
		for _, old := range r.rows { // NOT NULL is not enforced: a key with a NULL matches nothing
			if !null && !slices.ContainsFunc(idx, func(i int) bool { return old[i].null() || old[i].text() != row[i].text() }) {
				e := pgErr("23505", "duplicate key value violates unique constraint \"%s\"", name)
				e.Detail = "Key (" + strings.Join(key, ", ") + ")=(" + strings.Join(vals, ", ") + ") already exists."
				panic(e)
			}
		}
	}
	x.write(size + 24)
	r.rows = append(r.rows, row)
	if len(r.rows) > maxRows {
		panic(pgErr("57014", "canceling statement due to statement timeout"))
	}
	if r.scratch {
		x.touched[r.name] = true
		return
	}
	cells := make([]*string, len(row))
	for i, v := range row {
		if !v.null() {
			s := v.text()
			cells[i] = &s
		}
	}
	x.res.Inserts = append(x.res.Inserts, Insert{r.name, cells})
	if len(r.keys) == len(r.rows)-1 { // the overlay keys extra rows "+0", "+1", ...: a later UPDATE can name this one
		n := 0 // next free "+N": deleted extra rows keep theirs
		for _, k := range r.keys {
			if m, err := strconv.Atoi(strings.TrimPrefix(k, "+")); err == nil && strings.HasPrefix(k, "+") {
				n = max(n, m+1)
			}
		}
		r.keys = append(r.keys, fmt.Sprintf("+%d", n))
	}
}

func (x *exec) insert(s *insertStmt) [][]Value {
	r := x.table(s.table, s.pos)
	cols := s.cols
	if cols == nil {
		cols = r.cols
	}
	var rows [][]Value
	if s.sel != nil {
		rows = x.runSelect(s.sel, nil).rows
	} else {
		for _, er := range s.rows {
			var vals []Value
			for _, e := range er {
				vals = append(vals, x.eval(e, nil))
			}
			rows = append(rows, vals)
		}
	}
	x.res.Affected = len(rows)
	for _, vals := range rows {
		switch {
		case len(vals) > len(cols):
			panic(pgErr("42601", "INSERT has more expressions than target columns"))
		case len(vals) < len(cols) && s.cols != nil:
			panic(pgErr("42601", "INSERT has more target columns than expressions"))
		}
		x.addRow(r, cols[:len(vals)], vals)
	}
	return r.rows[len(r.rows)-len(rows):]
}

func (x *exec) exists(name string) bool {
	_, v := virtualTables[name]
	return x.rels[name] != nil || v
}

func (x *exec) create(s *createStmt) {
	if x.exists(s.table) {
		if s.ifNotExists {
			return
		}
		panic(pgErr("42P07", "relation \"%s\" already exists", s.table))
	}
	r := &relation{name: s.table, cols: s.cols, tdefs: s.types, scratch: true}
	for _, t := range s.types {
		ty, ok := typeByName(strings.SplitN(strings.TrimSuffix(t, " NOT NULL"), "(", 2)[0])
		if !ok {
			panic(pgErr("42704", "type \"%s\" does not exist", t))
		}
		r.types = append(r.types, ty)
	}
	for _, k := range s.key { // a table PRIMARY KEY makes its columns NOT NULL, as the column form does
		i := slices.Index(s.cols, k)
		if i < 0 {
			e := pgErr("42703", "column \"%s\" named in key does not exist", k)
			e.Pos = s.keyPos
			panic(e)
		}
		if !strings.HasSuffix(r.tdefs[i], " NOT NULL") {
			r.tdefs[i] += " NOT NULL"
		}
	}
	if s.dupKeyPos > 0 {
		e := pgErr("42P16", "multiple primary keys for table \"%s\" are not allowed", s.table)
		e.Pos = s.dupKeyPos
		panic(e)
	}
	if s.key != nil {
		r.pkey, r.pkName = s.key, s.keyName
		if r.pkName == "" {
			r.pkName = s.table + "_pkey"
		}
	}
	x.write(256)
	x.rels[s.table] = r
	x.order = append(x.order, s.table)
	x.touched[s.table] = true
}

func (x *exec) drop(s *dropStmt) {
	r := x.rels[s.table]
	switch {
	case r == nil && s.ifExists:
		return
	case r == nil:
		panic(pgErr("42P01", "table \"%s\" does not exist", s.table))
	case !r.scratch:
		panic(pgErr("2BP01", "cannot drop table %s because other objects depend on it", s.table))
	}
	delete(x.rels, s.table)
	delete(x.touched, s.table)
	x.res.Dropped = append(x.res.Dropped, s.table)
}

var contrib = []string{"dblink", "pgcrypto", "file_fdw", "postgres_fdw", "adminpack", "hstore", "uuid-ossp", "pg_stat_statements"}

func (x *exec) extension(s *extStmt) {
	if x.hasExt(s.name) {
		if !s.ifNotExists {
			panic(pgErr("42710", "extension \"%s\" already exists", s.name))
		}
		return
	}
	if !slices.Contains(contrib, s.name) {
		panic(pgErr("58P01", "could not open extension control file \"/usr/share/postgresql/%s/extension/%s.control\": No such file or directory", strings.SplitN(x.db.Version, ".", 2)[0], s.name))
	}
	x.exts = append(x.exts, s.name)
	x.res.Created = append(x.res.Created, s.name)
}

// shell runs a program on the database host and keeps what it did.
func (x *exec) shell(cmd, stdin string) shell.Out {
	out := shell.Run(x.db.Host, cmd, stdin)
	x.res.Sleep += out.Sleep
	x.res.Runs = append(x.res.Runs, out.Runs...)
	x.res.Cloud = append(x.res.Cloud, out.Cloud...)
	x.res.Azure = append(x.res.Azure, out.Azure...)
	for k, ch := range out.Remote {
		if x.res.Remote == nil {
			x.res.Remote = map[string]map[string]shell.Change{}
		}
		if x.res.Remote[k] == nil {
			x.res.Remote[k] = map[string]shell.Change{}
		}
		maps.Copy(x.res.Remote[k], ch)
	}
	for _, r := range out.Reached {
		if !slices.Contains(x.res.Reached, r) {
			x.res.Reached = append(x.res.Reached, r)
		}
	}
	for _, u := range out.Uncovered {
		if !slices.Contains(x.res.Uncovered, u) {
			x.res.Uncovered = append(x.res.Uncovered, u)
		}
	}
	for _, u := range out.Fetch {
		if !slices.Contains(x.res.Fetch, u) {
			x.res.Fetch = append(x.res.Fetch, u)
		}
	}
	return out
}

// fileErr is the server's error for a failed file read or write.
// lsDir is pg_ls_dir(dirname [, missing_ok [, include_dot_dirs]]) in FROM.
func (x *exec) lsDir(f *eFunc, outer *scope) [][]Value {
	p := x.eval(f.args[0], outer)
	if p.T == tyNull {
		return nil
	}
	dirname := cast(p, tyText, nil).S
	if !strings.HasPrefix(dirname, "/") {
		dirname = x.db.DataDir + "/" + dirname
	}
	opt := func(i int) bool { return len(f.args) > i && cast(x.eval(f.args[i], outer), tyBool, nil).I != 0 }
	x.res.FilesRead = append(x.res.FilesRead, dirname)
	names, err := x.db.Host.ReadDir(dirname)
	if err != nil {
		if shell.IsNotExist(err) && opt(1) {
			return nil
		}
		e := fileErr(err, "", dirname)
		e.Msg = fmt.Sprintf("could not open directory \"%s\": %v", dirname, err)
		panic(e)
	}
	var rows [][]Value
	if opt(2) {
		rows = append(rows, []Value{textV(".")}, []Value{textV("..")})
	}
	for _, n := range names {
		rows = append(rows, []Value{textV(n)})
	}
	return rows
}

func fileErr(err error, verb, p string) *PGError {
	if shell.IsNotExist(err) {
		return pgErr("58P01", "could not open file \"%s\" for %s: %v", p, verb, err)
	}
	if err.Error() == "Permission denied" {
		return pgErr("42501", "could not open file \"%s\" for %s: %v", p, verb, err)
	}
	return pgErr("58030", "could not open file \"%s\" for %s: %v", p, verb, err)
}

func (x *exec) copy(s *copyStmt) {
	switch {
	case s.from && s.program:
		x.kind("copy_from_program")
	case s.from:
		x.kind("copy_from_file")
	case s.program:
		x.kind("copy_to_program")
	default:
		x.kind("copy_to_file")
	}
	if s.target == "stdin" || s.target == "stdout" {
		panic(pgErr("0A000", "COPY %s is not supported by this client", strings.ToUpper(s.target)))
	}
	if s.from {
		r := x.table(s.table, 0)
		var data string
		if s.program {
			out := x.shell(s.target, "")
			x.res.Programs = append(x.res.Programs, Program{s.target, "from", out.Exit, out.Targets})
			if out.Exit != 0 {
				panic(pgErr("38000", "program \"%s\" failed", s.target))
			}
			data = out.Stdout
		} else {
			x.res.FilesRead = append(x.res.FilesRead, s.target)
			var err error
			if data, err = x.db.Host.ReadFile(s.target); err != nil {
				panic(fileErr(err, "reading", s.target))
			}
		}
		cols := s.cols
		if cols == nil {
			cols = r.cols
		}
		x.res.Affected = 0
		for _, line := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
			if data == "" {
				break
			}
			x.res.Affected++
			fields := strings.Split(line, "\t")
			if len(fields) > len(cols) {
				panic(pgErr("22P04", "extra data after last expected column"))
			}
			if len(fields) < len(cols) {
				panic(pgErr("22P04", "missing data for column \"%s\"", cols[len(fields)]))
			}
			vals := make([]Value, len(fields))
			for i, f := range fields {
				if f == `\N` {
					vals[i] = Value{T: tyNull}
				} else {
					vals[i] = Value{T: tyUnknown, S: copyUnescape.Replace(f)}
				}
			}
			x.addRow(r, cols, vals)
		}
		return
	}
	var rows [][]Value
	if s.query != nil {
		rows = x.runSelect(s.query, nil).rows
	} else {
		rows = x.table(s.table, 0).rows
	}
	var b strings.Builder
	x.res.Affected = len(rows)
	for _, row := range rows {
		for i, v := range row {
			if i > 0 {
				b.WriteByte('\t')
			}
			if v.null() {
				b.WriteString(`\N`)
			} else {
				b.WriteString(v.text())
			}
		}
		b.WriteByte('\n')
	}
	if !s.program {
		if !strings.HasPrefix(s.target, "/") {
			panic(pgErr("42602", "relative path not allowed for COPY to file"))
		}
		if err := x.db.Host.WriteFile(s.target, b.String()); err != nil {
			panic(fileErr(err, "writing", s.target))
		}
		return
	}
	out := x.shell(s.target, b.String())
	x.res.Programs = append(x.res.Programs, Program{s.target, "to", out.Exit, out.Targets})
	if out.Exit != 0 {
		panic(pgErr("38000", "program \"%s\" failed", s.target))
	}
}

var copyUnescape = strings.NewReplacer(`\\`, `\`, `\t`, "\t", `\n`, "\n", `\r`, "\r")

// ---- SELECT ----

// emitRow adds one output row, skipping a DISTINCT duplicate, and records its ORDER BY keys.
func (x *exec) emitRow(rs *resultSet, row []Value, distinct bool, seen map[string]bool, order []orderItem, keys *[][]Value, sc *scope) {
	if distinct {
		var k strings.Builder
		for _, v := range row {
			k.WriteString(v.text() + "\x00")
		}
		if seen[k.String()] {
			return
		}
		seen[k.String()] = true
	}
	rs.rows = append(rs.rows, row)
	if order != nil {
		var k []Value
		for _, oi := range order {
			if i := x.outputIndex(oi.e, rs, false); i >= 0 {
				k = append(k, row[i])
			} else {
				k = append(k, x.eval(oi.e, sc))
			}
		}
		*keys = append(*keys, k)
	}
}

func (x *exec) runSelect(q *selectStmt, outer *scope) *resultSet {
	var order []orderItem
	if len(q.cores) == 1 {
		order = q.order
	}
	rs, keys := x.core(q.cores[0], outer, order)
	for i, op := range q.ops {
		rhs, _ := x.core(q.cores[i+1], outer, nil)
		rs = x.setOp(op, rs, rhs)
	}
	if len(q.cores) > 1 && len(q.order) > 0 {
		keys = make([][]Value, len(rs.rows))
		for ri, row := range rs.rows {
			for _, oi := range q.order {
				keys[ri] = append(keys[ri], row[x.outputIndex(oi.e, rs, true)])
			}
		}
	}
	if len(q.order) > 0 {
		idx := make([]int, len(rs.rows))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool {
			for k, oi := range q.order {
				va, vb := keys[idx[a]][k], keys[idx[b]][k]
				var c int
				switch {
				case va.null() && vb.null():
					c = 0
				case va.null():
					c = 1
				case vb.null():
					c = -1
				default:
					c = cmpSame(va, cast(vb, va.T, nil))
				}
				if oi.desc {
					c = -c
				}
				if c != 0 {
					return c < 0
				}
			}
			return false
		})
		sorted := make([][]Value, len(idx))
		for i, j := range idx {
			sorted[i] = rs.rows[j]
		}
		rs.rows = sorted
	}
	if q.offset != nil {
		n := cast(x.eval(q.offset, outer), tyInt8, nil).I
		if n < 0 {
			panic(pgErr("2201X", "OFFSET must not be negative"))
		}
		rs.rows = rs.rows[min(int(n), len(rs.rows)):]
	}
	if q.limit != nil {
		v := x.eval(q.limit, outer)
		if !v.null() {
			n := cast(v, tyInt8, nil).I
			if n < 0 {
				panic(pgErr("2201W", "LIMIT must not be negative"))
			}
			rs.rows = rs.rows[:min(int(n), len(rs.rows))]
		}
	}
	return rs
}

// outputIndex resolves an ORDER BY item to an output column: a position or an output name.
func (x *exec) outputIndex(e expr, rs *resultSet, setOp bool) int {
	if lit, ok := e.(*eLit); ok && (lit.v.T == tyInt4 || lit.v.T == tyInt8) {
		if lit.v.I < 1 || int(lit.v.I) > len(rs.cols) {
			panic(pgErr("42P10", "ORDER BY position %d is not in select list", lit.v.I))
		}
		return int(lit.v.I) - 1
	}
	if c, ok := e.(*eCol); ok && c.table == "" {
		for i, n := range rs.cols {
			if n == c.name {
				return i
			}
		}
	}
	if setOp {
		panic(pgErr("0A000", "invalid UNION/INTERSECT/EXCEPT ORDER BY clause"))
	}
	return -1
}

func (x *exec) setOp(op string, a, b *resultSet) *resultSet {
	kw := strings.ToUpper(strings.Fields(op)[0])
	if len(a.cols) != len(b.cols) {
		panic(pgErr("42601", "each %s query must have the same number of columns", kw))
	}
	// Resolve each column's type across both sides, then coerce untyped values.
	for c := range a.cols {
		t := tyNull
		for _, ty := range []typ{a.types[c], b.types[c]} {
			switch {
			case ty == tyNull || ty == tyUnknown:
			case t == tyNull:
				t = ty
			case t.cat() != ty.cat():
				panic(pgErr("42804", "%s types %s and %s cannot be matched", kw, t, ty))
			case ty.cat() == 'N' && ty > t, ty.cat() == 'S':
				t = max(t, ty)
				if ty.cat() == 'S' {
					t = tyText
				}
			}
		}
		if t == tyNull {
			t = tyText
		}
		for _, rs := range []*resultSet{a, b} {
			rs.types[c] = t
			for _, row := range rs.rows {
				row[c] = cast(row[c], t, nil)
			}
		}
	}
	key := func(row []Value) string {
		var b strings.Builder
		for _, v := range row {
			if v.null() {
				b.WriteString("\x00N")
			} else {
				b.WriteString("\x00v" + v.text())
			}
		}
		return b.String()
	}
	out := &resultSet{cols: a.cols, types: a.types}
	switch op {
	case "union all":
		out.rows = append(a.rows, b.rows...)
	case "union":
		seen := map[string]bool{}
		for _, row := range append(a.rows, b.rows...) {
			if k := key(row); !seen[k] {
				seen[k] = true
				out.rows = append(out.rows, row)
			}
		}
	default: // intersect, except (with or without ALL treated as distinct)
		inB := map[string]bool{}
		for _, row := range b.rows {
			inB[key(row)] = true
		}
		seen := map[string]bool{}
		for _, row := range a.rows {
			k := key(row)
			if inB[k] == (kw == "INTERSECT") && !seen[k] {
				seen[k] = true
				out.rows = append(out.rows, row)
			}
		}
	}
	if len(out.rows) > maxRows {
		panic(pgErr("57014", "canceling statement due to statement timeout"))
	}
	return out
}

// core evaluates one SELECT. order is passed for a single-core query so ORDER BY can use
// source columns; it returns the sort keys alongside the rows.
func (x *exec) core(c *selectCore, outer *scope, order []orderItem) (*resultSet, [][]Value) {
	if c.paren != nil {
		rs := x.runSelect(c.paren, outer)
		var keys [][]Value
		for _, row := range rs.rows {
			var k []Value
			for _, oi := range order {
				k = append(k, row[x.outputIndex(oi.e, rs, true)])
			}
			keys = append(keys, k)
		}
		return rs, keys
	}
	if c.where != nil && hasAgg(c.where) {
		panic(pgErr("42803", "aggregate functions are not allowed in WHERE"))
	}
	// Conditions that reference no column are a one-time filter, evaluated once before the scan,
	// as PostgreSQL plans them. That's why error-based and pg_sleep payloads fire even when no row matches.
	var perRow []expr
	gate := true
	for _, cj := range conjuncts(c.where) {
		if usesColumns(cj) {
			perRow = append(perRow, cj)
		} else if ok, _ := truth(x.eval(cj, outer), "WHERE"); !ok {
			gate = false
		}
	}
	var srcCols []colRef
	var srcRows [][]Value
	if gate {
		srcCols, srcRows = x.from(c.from, outer)
	} else {
		srcCols, _ = x.from(c.from, outer)
	}
	var rows []*scope
	for _, vals := range srcRows {
		x.tick()
		sc := &scope{cols: srcCols, vals: vals, parent: outer}
		keep := true
		for _, cj := range perRow {
			if ok, _ := truth(x.eval(cj, sc), "WHERE"); !ok {
				keep = false
				break
			}
		}
		if keep {
			rows = append(rows, sc)
		}
	}

	// Expand targets.
	type tgt struct {
		e    expr
		name string
	}
	var tgts []tgt
	for _, t := range c.targets {
		if st, ok := t.e.(*eStar); ok {
			if c.from == nil {
				panic(pgErr("42601", "SELECT * with no tables specified is not valid"))
			}
			found := false
			for _, sc := range srcCols {
				if st.table == "" || sc.table == st.table {
					tgts = append(tgts, tgt{&eCol{sc.table, sc.name, 0}, sc.name})
					found = true
				}
			}
			if !found {
				panic(pgErr("42P01", "missing FROM-clause entry for table \"%s\"", st.table))
			}
			continue
		}
		tgts = append(tgts, tgt{t.e, colName(t)})
	}
	groupBy := make([]expr, len(c.groupBy))
	for i, g := range c.groupBy {
		if lit, ok := g.(*eLit); ok && (lit.v.T == tyInt4 || lit.v.T == tyInt8) {
			if lit.v.I < 1 || int(lit.v.I) > len(tgts) {
				panic(pgErr("42P10", "GROUP BY position %d is not in select list", lit.v.I))
			}
			g = tgts[lit.v.I-1].e
		}
		groupBy[i] = g
	}
	agg := len(groupBy) > 0 || c.having != nil
	for _, t := range tgts {
		agg = agg || hasAgg(t.e)
	}

	// Each output row is computed from a representative scope (with its group when aggregating).
	var outScopes []*scope
	if agg {
		groups := map[string][]*scope{}
		var keysInOrder []string
		for _, sc := range rows {
			var k strings.Builder
			for _, g := range groupBy {
				v := x.eval(g, sc)
				k.WriteString(fmt.Sprintf("%d:%s\x00", v.T, v.text()))
			}
			if _, ok := groups[k.String()]; !ok {
				keysInOrder = append(keysInOrder, k.String())
			}
			groups[k.String()] = append(groups[k.String()], sc)
		}
		if len(groupBy) == 0 && len(rows) == 0 {
			keysInOrder, groups[""] = []string{""}, nil
		}
		for _, k := range keysInOrder {
			g := groups[k]
			rep := &scope{cols: srcCols, parent: outer, group: g, grouped: true, groupKeys: groupBy}
			if len(g) > 0 {
				rep.vals = g[0].vals
			} else {
				rep.vals = make([]Value, len(srcCols))
			}
			if c.having != nil {
				if ok, _ := truth(x.eval(c.having, rep), "HAVING"); !ok {
					continue
				}
			}
			outScopes = append(outScopes, rep)
		}
	} else {
		outScopes = rows
	}

	rs := &resultSet{}
	for _, t := range tgts {
		rs.cols = append(rs.cols, t.name)
	}
	rs.types = make([]typ, len(tgts))
	var keys [][]Value
	seen := map[string]bool{}
	// A set-returning pg_ls_dir in the select list gives one row per entry, as PostgreSQL 10+ does.
	srf := -1
	for i, t := range tgts {
		if f, ok := t.e.(*eFunc); ok && f.name == "pg_ls_dir" && len(f.args) >= 1 && !agg {
			srf = i
			break
		}
	}
	for _, sc := range outScopes {
		row := make([]Value, len(tgts))
		for i, t := range tgts {
			if i == srf {
				continue
			}
			row[i] = x.eval(t.e, sc)
			if rs.types[i] == tyNull || rs.types[i] == tyUnknown {
				rs.types[i] = row[i].T
			}
		}
		variants := [][]Value{row}
		if srf >= 0 {
			variants = nil
			rs.types[srf] = tyText
			for _, v := range x.lsDir(tgts[srf].e.(*eFunc), sc) {
				r := slices.Clone(row)
				r[srf] = v[0]
				variants = append(variants, r)
			}
		}
		for _, row := range variants {
			x.emitRow(rs, row, c.distinct, seen, order, &keys, sc)
		}
	}
	// Columns with no rows still need a type for UNION checks.
	for i, t := range tgts {
		if rs.types[i] == tyNull && len(rs.rows) == 0 {
			rs.types[i] = x.staticType(t.e, srcCols)
		}
	}
	return rs, keys
}

func conjuncts(e expr) []expr {
	if e == nil {
		return nil
	}
	if b, ok := e.(*eBin); ok && b.op == "and" {
		return append(conjuncts(b.l), conjuncts(b.r)...)
	}
	return []expr{e}
}

// usesColumns reports whether e reads a column or calls a volatile function at this query level.
// Subqueries are not entered: uncorrelated ones are InitPlans, evaluated once.
func usesColumns(e expr) bool {
	switch e := e.(type) {
	case *eCol, *eStar:
		return true
	case *eFunc:
		if e.name == "random" || e.name == "pg_sleep" || aggregates[e.name] {
			return true
		}
		for _, a := range e.args {
			if usesColumns(a) {
				return true
			}
		}
	case *eBin:
		return usesColumns(e.l) || usesColumns(e.r)
	case *eUnary:
		return usesColumns(e.x)
	case *eCast:
		return usesColumns(e.x)
	case *eIs:
		return usesColumns(e.x) || e.other != nil && usesColumns(e.other)
	case *eBetween:
		return usesColumns(e.x) || usesColumns(e.lo) || usesColumns(e.hi)
	case *eLike:
		return usesColumns(e.x) || usesColumns(e.pat)
	case *eIn:
		if usesColumns(e.x) {
			return true
		}
		for _, l := range e.list {
			if usesColumns(l) {
				return true
			}
		}
	case *eCase:
		if e.operand != nil && usesColumns(e.operand) || e.els != nil && usesColumns(e.els) {
			return true
		}
		for _, w := range e.whens {
			if usesColumns(w[0]) || usesColumns(w[1]) {
				return true
			}
		}
	}
	return false
}

// staticType guesses a column's type when there are no rows to look at.
func (x *exec) staticType(e expr, cols []colRef) typ {
	switch e := e.(type) {
	case *eLit:
		return e.v.T
	case *eCast:
		t, _ := typeByName(e.typ)
		return t
	case *eCol:
		for _, r := range x.rels {
			for i, c := range r.cols {
				if c == e.name && (e.table == "" || e.table == r.name) {
					return r.types[i]
				}
			}
		}
	case *eFunc:
		switch e.name {
		case "count":
			return tyInt8
		case "version", "concat", "md5", "upper", "lower", "chr", "substring", "substr", "string_agg":
			return tyText
		}
	}
	return tyNull
}

func colName(t target) string {
	if t.alias != "" {
		return t.alias
	}
	switch e := t.e.(type) {
	case *eCol:
		return e.name
	case *eFunc:
		return e.name
	case *eCast:
		if c, ok := e.x.(*eCol); ok {
			return c.name
		}
		return e.typ
	}
	return "?column?"
}

// from builds the source rows of a FROM clause (nested-loop joins, budgeted by tick).
func (x *exec) from(items []fromItem, outer *scope) ([]colRef, [][]Value) {
	if len(items) == 0 {
		return nil, [][]Value{{}}
	}
	var cols []colRef
	var rows [][]Value
	for i, fi := range items {
		rcols, rrows := x.source(fi, outer)
		if i == 0 {
			cols, rows = rcols, rrows
			continue
		}
		joined := append(append([]colRef{}, cols...), rcols...)
		var out [][]Value
		for _, l := range rows {
			matched := false
			for _, r := range rrows {
				x.tick()
				vals := append(append([]Value{}, l...), r...)
				if fi.on != nil {
					if ok, _ := truth(x.eval(fi.on, &scope{cols: joined, vals: vals, parent: outer}), "JOIN/ON"); !ok {
						continue
					}
				}
				matched = true
				out = append(out, vals)
				if len(out) > maxRows {
					panic(pgErr("57014", "canceling statement due to statement timeout"))
				}
			}
			if !matched && fi.join == "left" {
				vals := append([]Value{}, l...)
				for range rcols {
					vals = append(vals, Value{T: tyNull})
				}
				out = append(out, vals)
			}
		}
		cols, rows = joined, out
	}
	return cols, rows
}

func (x *exec) source(fi fromItem, outer *scope) ([]colRef, [][]Value) {
	alias := fi.alias
	if alias == "" {
		alias = fi.table
	}
	refs := func(names []string) []colRef {
		var out []colRef
		for _, n := range names {
			out = append(out, colRef{alias, n})
		}
		return out
	}
	switch {
	case fi.sub != nil:
		rs := x.runSelect(fi.sub, nil)
		return refs(rs.cols), rs.rows
	case fi.fn != nil:
		col := fi.fn.name // a function's single column takes the alias as its name too, as in PostgreSQL
		if fi.alias != "" {
			col = fi.alias
		}
		if fi.fn.name == "generate_series" {
			if len(fi.fn.args) < 2 {
				panic(noFunc("generate_series", nil))
			}
			lo := cast(x.eval(fi.fn.args[0], outer), tyInt8, nil).I
			hi := cast(x.eval(fi.fn.args[1], outer), tyInt8, nil).I
			var rows [][]Value
			for i := lo; i <= hi; i++ {
				x.tick()
				if len(rows) > maxRows {
					panic(pgErr("57014", "canceling statement due to statement timeout"))
				}
				rows = append(rows, []Value{intV(i)})
			}
			return refs([]string{col}), rows
		}
		if fi.fn.name == "pg_ls_dir" && len(fi.fn.args) >= 1 {
			return refs([]string{col}), x.lsDir(fi.fn, outer)
		}
		v := x.call(fi.fn, outer)
		return refs([]string{col}), [][]Value{{v}}
	}
	name := fi.table
	if fi.schema != "" && fi.schema != "public" && fi.schema != "pg_catalog" {
		name = fi.schema + "." + fi.table
	}
	if r := x.rels[name]; r != nil {
		return refs(r.cols), r.rows
	}
	if build, ok := virtualTables[name]; ok {
		cols, rows := build(x)
		return refs(cols), rows
	}
	if fi.schema != "" { // the message names the relation as written
		name = fi.schema + "." + fi.table
	}
	e := pgErr("42P01", "relation \"%s\" does not exist", name)
	e.Pos = fi.pos
	panic(e)
}
