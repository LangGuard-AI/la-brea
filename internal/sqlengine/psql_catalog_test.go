package sqlengine

import (
	"fmt"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// TestPsqlListTables runs psql 16's \dt query: the catalog joins it needs answer.
func TestPsqlListTables(t *testing.T) {
	v := "x"
	db := DB{User: "u", Database: "d", Rels: []*Rel{{Name: "customers", Columns: []string{"id"}, Types: []string{"integer"}, Rows: [][]*string{{&v}}, Scratch: true}}}
	q := `SELECT n.nspname as "Schema",
  c.relname as "Name",
  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'i' THEN 'index' WHEN 'S' THEN 'sequence' WHEN 't' THEN 'TOAST table' WHEN 'f' THEN 'foreign table' WHEN 'p' THEN 'partitioned table' WHEN 'I' THEN 'partitioned index' END as "Type",
  pg_catalog.pg_get_userbyid(c.relowner) as "Owner"
FROM pg_catalog.pg_class c
     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam
WHERE c.relkind IN ('r','p','')
      AND n.nspname <> 'pg_catalog'
      AND n.nspname !~ '^pg_toast'
      AND n.nspname <> 'information_schema'
  AND pg_catalog.pg_table_is_visible(c.oid)
ORDER BY 1,2;`
	r := Exec(Request{Template: "{input}", Input: q, DB: db, Last: true})
	if r.Error != "" || len(r.Rows) != 1 || *r.Rows[0][1] != "customers" || *r.Rows[0][2] != "table" || *r.Rows[0][3] != "u" {
		t.Fatalf("%q %v", r.Error, r.Rows)
	}
}

// TestPsqlListDatabasesRoles runs psql 16's \l and \du queries.
func TestPsqlListDatabasesRoles(t *testing.T) {
	db := DB{User: "u", Database: "d"}
	for q, want := range map[string]string{
		`SELECT d.datname as "Name", pg_catalog.pg_get_userbyid(d.datdba) as "Owner", pg_catalog.pg_encoding_to_char(d.encoding) as "Encoding",
  CASE d.datlocprovider WHEN 'c' THEN 'libc' WHEN 'i' THEN 'icu' END AS "Locale Provider", d.datcollate as "Collate", d.datctype as "Ctype",
  d.daticulocale as "ICU Locale", d.daticurules as "ICU Rules", pg_catalog.array_to_string(d.datacl, E'\n') AS "Access privileges"
FROM pg_catalog.pg_database d ORDER BY 1;`: "d u UTF8 libc C.UTF-8 C.UTF-8",
		`SELECT r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole, r.rolcreatedb, r.rolcanlogin, r.rolconnlimit, r.rolvaliduntil
, r.rolreplication , r.rolbypassrls FROM pg_catalog.pg_roles r WHERE r.rolname !~ '^pg_' ORDER BY 1;`: "u t t t t t -1",
	} {
		r := Exec(Request{Template: "{input}", Input: q, DB: db, Last: true})
		var got []string
		for _, c := range r.Rows[0] {
			if c != nil {
				got = append(got, *c)
			}
		}
		if r.Error != "" || !strings.HasPrefix(strings.Join(got, " "), want) {
			t.Errorf("%q %q", r.Error, got)
		}
	}
}

// TestTagCounts: command tags count rows, on session tables too, and an UPDATE of two columns counts each row once.
func TestTagCounts(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	for q, want := range map[string]string{
		"CREATE TABLE t(a int, b int); INSERT INTO t VALUES (1,1),(2,2),(3,3)":                          "INSERT 0 3",
		"CREATE TABLE t(a int, b int); INSERT INTO t VALUES (1,1),(2,2); UPDATE t SET a=0, b=0":         "UPDATE 2",
		"CREATE TABLE t(a int, b int); INSERT INTO t VALUES (1,1),(2,2),(3,3); DELETE FROM t WHERE a>1": "DELETE 2",
	} {
		r := Exec(Request{Template: "{input}", Input: q, DB: db, Last: true})
		if got := Tag(q, &r); r.Error != "" || got != want {
			t.Errorf("%s: %q %q", q, r.Error, got)
		}
	}
}

// TestPsqlDescribe answers psql 16's \d <table> queries from the table's definition.
func TestPsqlDescribe(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20, Rels: []*Rel{{Name: "customers", Columns: []string{"id", "email"},
		Types: []string{"bigint NOT NULL", "character varying(128)"}, Scratch: true}}}
	run := func(q string) Result { return Exec(Request{Template: "{input}", Input: q, DB: db, Last: true}) }
	r := run(`SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname OPERATOR(pg_catalog.~) '^(customers)$' COLLATE pg_catalog.default AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 2, 3;`)
	if len(r.Rows) != 1 || *r.Rows[0][2] != "customers" {
		t.Fatalf("lookup: %q %v", r.Error, r.Rows)
	}
	oid := *r.Rows[0][0]
	r = run(`SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute a WHERE a.attrelid = '` + oid + `' AND a.attnum > 0 ORDER BY a.attnum;`)
	if len(r.Rows) != 2 || *r.Rows[1][1] != "character varying(128)" || *r.Rows[0][3] != "t" {
		t.Fatalf("columns: %q %v", r.Error, r.Rows)
	}
	r = run(`SELECT c2.relname, i.indisprimary FROM pg_catalog.pg_class c, pg_catalog.pg_class c2, pg_catalog.pg_index i WHERE c.oid = '` + oid + `' AND c.oid = i.indrelid`)
	if len(r.Rows) != 1 || *r.Rows[0][0] != "customers_pkey" {
		t.Fatalf("index: %q %v", r.Error, r.Rows)
	}
	// An attacker's own catalog query by oid still runs in the engine.
	if r = run(`SELECT relname FROM pg_catalog.pg_class WHERE oid = '` + oid + `'`); len(r.Columns) != 1 || r.Columns[0] != "relname" {
		t.Fatalf("engine query: %q %v", r.Error, r.Columns)
	}
	if psqlTypeName("varchar(20)") != "character varying(20)" || psqlTypeName("int") != "integer" {
		t.Fatal("type names")
	}
}

// TestPsqlMeta: psql's backslash commands print as psql does.
func TestPsqlMeta(t *testing.T) {
	v := &shell.Host{Hostname: "ledger-db1", Addr: "10.0.0.5", PG: &shell.PGServer{User: "etl_1", Database: "etl",
		Tables: []shell.PGTable{{Name: "customers", Columns: []string{"id", "email"}, Types: []string{"bigint NOT NULL", "varchar(64)"}}}}}
	for cmd, want := range map[string]string{
		`\dt`:          "         List of relations\n Schema |   Name    | Type  | Owner\n--------+-----------+-------+-------\n public | customers | table | etl_1\n(1 row)\n\n",
		`\d customers`: "                    Table \"public.customers\"\n Column |         Type          | Collation | Nullable | Default\n--------+-----------------------+-----------+----------+---------\n id     | bigint                |           | not null |\n email  | character varying(64) |           |          |\nIndexes:\n    \"customers_pkey\" PRIMARY KEY, btree (id)\n\n",
		`\conninfo`:    "You are connected to database \"etl\" as user \"etl_1\" on host \"ledger-db1\" (address \"10.0.0.5\") at port \"5432\".\n",
		`\du`:          "List of roles",
		`\l`:           "=c/etl_1",
	} {
		o, _ := psql(v, cmd, false)
		if !strings.Contains(o.Stdout, want) {
			t.Errorf("%s:\n%q\nwant %q", cmd, o.Stdout, want)
		}
	}
	if o, _ := psql(v, `\nosuch`, false); o.Stderr != "invalid command \\nosuch\nTry \\? for help.\n" {
		t.Errorf("%q", o.Stderr)
	}
	if o, _ := psql(v, "SELECT * FROM customers WHERE email = 'x", false); o.Exit != 1 || o.Stderr != "ERROR:  unterminated quoted string at or near \"'x\"\n"+
		"LINE 1: SELECT * FROM customers WHERE email = 'x\n"+strings.Repeat(" ", 46)+"^\n" {
		t.Errorf("%q", o.Stderr)
	}
}

// TestPsqlList: psql -l and --list print what \l does, sorted by name, and a cell with a line break
// takes several lines, each but the last marked with a +.
func TestPsqlList(t *testing.T) {
	h := &shell.Host{Hostname: "ledger-db1", Addr: "10.0.0.5", User: "postgres", PG: &shell.PGServer{User: "postgres", OSUser: "postgres", Password: "x", Database: "etl"},
		Sizes: map[string]int64{}, Links: map[string]string{}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.InstallPG("16", true)
	want := " etl       | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           |\n" +
		" postgres  | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           |\n" +
		" template0 | postgres | UTF8     | libc            | C.UTF-8 | C.UTF-8 |            |           | =c/postgres          +\n" +
		"           |          |          |                 |         |         |            |           | postgres=CTc/postgres\n" +
		" template1 |"
	for _, line := range []string{"psql -l", "psql --list", `psql -c '\l'`} {
		if r := shell.Exec(shell.ExecRequest{Host: h.Clone(), Line: line, Command: true}); r.Exit != 0 || !strings.Contains(r.Stdout, want) {
			t.Errorf("%s: %d %q\n%s", line, r.Exit, r.Stderr, r.Stdout)
		}
	}
	h.User = "app"
	if r := shell.Exec(shell.ExecRequest{Host: h.Clone(), Line: "psql -l", Command: true}); r.Exit != 2 || !strings.Contains(r.Stderr, `role "app" does not exist`) {
		t.Errorf("no such role: %d %q", r.Exit, r.Stderr)
	}
}

// TestReturningUsing: INSERT/UPDATE/DELETE ... RETURNING, and DELETE ... USING.
func TestReturningUsing(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	run := func(q string) Result { return Exec(Request{Template: "{input}", Input: q, DB: db, Last: true}) }
	base := "CREATE TABLE t(id int, v text); INSERT INTO t VALUES (1,'a'),(2,'b'),(3,'c'); CREATE TABLE k(id int); INSERT INTO k VALUES (2),(3); "
	for q, want := range map[string]string{
		"INSERT INTO t VALUES (4,'d') RETURNING id, v":              "[id v] [[4 d]]",
		"UPDATE t SET v = 'z' WHERE id > 2 RETURNING *":             "[id v] [[3 z]]",
		"DELETE FROM t USING k WHERE t.id = k.id RETURNING t.id":    "[id] [[2] [3]]",
		"DELETE FROM t AS x USING k WHERE x.id = k.id AND k.id = 3": "[] []",
		"DELETE FROM t WHERE id = 1 RETURNING upper(v) AS big":      "[big] [[A]]",
	} {
		r := run(base + q)
		var rows [][]string
		for _, row := range r.Rows {
			var out []string
			for _, c := range row {
				out = append(out, *c)
			}
			rows = append(rows, out)
		}
		if got := fmt.Sprint(r.Columns, " ", rows); r.Error != "" || strings.ReplaceAll(got, "  ", " ") != want {
			t.Errorf("%s: %q %s", q, r.Error, got)
		}
	}
	if r := run(base + "DELETE FROM t USING k WHERE t.id = k.id"); r.Affected != 2 || Tag("DELETE FROM t USING k", &r) != "DELETE 2" {
		t.Errorf("using count: %d", r.Affected)
	}
}

func TestErrorPositions(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	for q, want := range map[string]int{
		"UPDATE nosuch SET a = 1":       8,
		"DELETE FROM nosuch":            13,
		"INSERT INTO nosuch VALUES (1)": 13,
		"SELECT 'a'::text = 1":          18,
		"SELECT 1 + ('a'::text = 1)":    23,
	} {
		r := Exec(Request{Template: "{input}", Input: q, DB: db, Last: true})
		if r.Code == "" || r.Position != want {
			t.Errorf("%s: %s %s @%d, want pos %d", q, r.Code, r.Error, r.Position, want)
		}
	}
}

func TestCreateTableKeepsKey(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	r := Exec(Request{Template: "{input}", DB: db, Last: true, Input: "CREATE TABLE k(id int PRIMARY KEY, v text CHECK (v IN ('a','b')), w int NOT NULL); " +
		"SELECT column_name||':'||is_nullable FROM information_schema.columns WHERE table_name='k' UNION ALL SELECT constraint_name FROM information_schema.table_constraints WHERE table_name='k'"})
	if len(r.Rows) != 4 || *r.Rows[0][0] != "id:NO" || *r.Rows[1][0] != "v:YES" || *r.Rows[2][0] != "w:NO" || *r.Rows[3][0] != "k_pkey" {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
}

// TestCreateTableTableKey: a primary key, in the column or the table form, with or without CONSTRAINT name, makes its
// columns NOT NULL; the table keeps it with its name, so information_schema and \d show it and INSERT enforces it on all
// its columns, also in a later request. UNIQUE, CHECK, FOREIGN KEY and a named EXCLUDE parse and change nothing; bad key
// clauses and a second primary key fail.
func TestCreateTableTableKey(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	check := "; SELECT string_agg(column_name||':'||is_nullable, ' ') FROM information_schema.columns WHERE table_name='t'" +
		" UNION ALL SELECT constraint_name FROM information_schema.table_constraints WHERE table_name='t'" +
		" UNION ALL SELECT constraint_name||':'||column_name FROM information_schema.key_column_usage WHERE table_name='t'"
	for q, want := range map[string]string{
		"CREATE TABLE t (id int, name text, PRIMARY KEY (id))":                  "id:NO name:YES|t_pkey|t_pkey:id",
		"CREATE TABLE t (id int, name text, CONSTRAINT t_pk PRIMARY KEY (id))":  "id:NO name:YES|t_pk|t_pk:id",
		"CREATE TABLE t (id int CONSTRAINT t_pk PRIMARY KEY, name text)":        "id:NO name:YES|t_pk|t_pk:id",
		"CREATE TABLE t (id int, name text, UNIQUE (name))":                     "id:YES name:YES",
		"CREATE TABLE t (PRIMARY KEY (a, b), a int, b int, c text)":             "a:NO b:NO c:YES|t_pkey|t_pkey:a|t_pkey:b",
		"CREATE TABLE t (a int, b int NOT NULL, PRIMARY KEY (a, b) DEFERRABLE)": "a:NO b:NO|t_pkey|t_pkey:a|t_pkey:b",
		"CREATE TABLE t (name text NOT NULL, id int, PRIMARY KEY (id))":         "name:NO id:NO|t_pkey|t_pkey:id",
		"CREATE TABLE t (id int, CONSTRAINT c CHECK (id > 0), CHECK (id < 9), CONSTRAINT fk FOREIGN KEY (id) REFERENCES u (id) ON DELETE CASCADE," +
			" FOREIGN KEY (id) REFERENCES u, CONSTRAINT ex EXCLUDE USING gist (id WITH =))": "id:YES",
	} {
		r := Exec(Request{Template: "{input}", DB: db, Last: true, Input: q + check})
		var got []string
		for _, row := range r.Rows {
			got = append(got, *row[0])
		}
		if r.Error != "" || strings.Join(got, "|") != want {
			t.Errorf("%s: %q %q", q, r.Error, got)
		}
	}
	v := &shell.Host{Hostname: "h", Quota: 1 << 20, PG: &shell.PGServer{User: "u", Database: "d"}}
	for q, want := range map[string][]string{
		"CREATE TABLE t (id int, name text, PRIMARY KEY (id))":                 {" id     | integer |           | not null |\n", " name   | text    |           |          |\n", "\"t_pkey\" PRIMARY KEY, btree (id)\n"},
		"CREATE TABLE t (a int, b int, c text, PRIMARY KEY (a, b))":            {" a      | integer |           | not null |\n", " b      | integer |           | not null |\n", " c      | text    |           |          |\n", "\"t_pkey\" PRIMARY KEY, btree (a, b)\n"},
		"CREATE TABLE t (id int, name text, CONSTRAINT t_pk PRIMARY KEY (id))": {"\"t_pk\" PRIMARY KEY, btree (id)\n"},
		"CREATE TABLE t (name text NOT NULL, id int PRIMARY KEY)":              {"\"t_pkey\" PRIMARY KEY, btree (id)\n"},
	} {
		o, _ := psql(v, q+"\n\\d t", false)
		for _, w := range want {
			if !strings.Contains(o.Stdout, w) {
				t.Errorf("%s: \\d t:\n%s%s\nwant %q", q, o.Stdout, o.Stderr, w)
			}
		}
	}
	for q, want := range map[string]string{
		"CREATE TABLE t (a int, b int, PRIMARY KEY (a, b)); INSERT INTO t VALUES (1, 1); INSERT INTO t VALUES (1, 2); INSERT INTO t VALUES (2, 1)": " ",
		"CREATE TABLE t (a int, b int, PRIMARY KEY (a, b)); INSERT INTO t VALUES (1, 1); INSERT INTO t VALUES (1, 1)":                              "23505 duplicate key value violates unique constraint \"t_pkey\" Key (a, b)=(1, 1) already exists.",
		"CREATE TABLE t (id int, CONSTRAINT t_pk PRIMARY KEY (id)); INSERT INTO t VALUES (1); INSERT INTO t VALUES (1)":                            "23505 duplicate key value violates unique constraint \"t_pk\" Key (id)=(1) already exists.",
		"CREATE TABLE t (name text NOT NULL, id int, PRIMARY KEY (id)); INSERT INTO t VALUES ('a', 1); INSERT INTO t VALUES ('a', 2)":              " ",
		"CREATE TABLE t (name text NOT NULL, id int PRIMARY KEY); INSERT INTO t VALUES ('a', 1); INSERT INTO t VALUES ('b', 1)":                    "23505 duplicate key value violates unique constraint \"t_pkey\" Key (id)=(1) already exists.",
	} {
		r := Exec(Request{Template: "{input}", DB: db, Last: true, Input: q})
		if got := r.Code + " " + r.Error + " " + r.Detail; strings.TrimSpace(got) != strings.TrimSpace(want) {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
	// The key goes with the table to the next request.
	r := Exec(Request{Template: "{input}", DB: db, Last: true, Input: "CREATE TABLE t (a int, b int, CONSTRAINT t_ab PRIMARY KEY (a, b)); INSERT INTO t VALUES (1, 1)"})
	next := db
	next.Rels = r.Scratch
	for q, want := range map[string]string{
		"INSERT INTO t VALUES (1, 2)": " ",
		"INSERT INTO t VALUES (1, 1)": "23505 duplicate key value violates unique constraint \"t_ab\" Key (a, b)=(1, 1) already exists.",
	} {
		r := Exec(Request{Template: "{input}", DB: next, Last: true, Input: q})
		if got := r.Code + " " + r.Error + " " + r.Detail; strings.TrimSpace(got) != strings.TrimSpace(want) {
			t.Errorf("after CREATE: %s: %s, want %s", q, got, want)
		}
	}
	for q, want := range map[string]string{
		"CREATE TABLE t (id int, PRIMARY KEY id)":                                              "42601 syntax error at or near \"id\" @37",
		"CREATE TABLE t (id int, PRIMARY (id))":                                                "42601 syntax error at or near \"(\" @33",
		"CREATE TABLE t (id int, UNIQUE ())":                                                   "42601 syntax error at or near \")\" @33",
		"CREATE TABLE t (primary int)":                                                         "42601 syntax error at or near \"int\" @25",
		"CREATE TABLE t (check int)":                                                           "42601 syntax error at or near \"int\" @23",
		"CREATE TABLE t (id int, FOREIGN (id) REFERENCES u)":                                   "42601 syntax error at or near \"(\" @33",
		"CREATE TABLE t (id int, PRIMARY KEY (nope))":                                          "42703 column \"nope\" named in key does not exist @25",
		"CREATE TABLE t (id int PRIMARY KEY, x int, PRIMARY KEY (x))":                          "42P16 multiple primary keys for table \"t\" are not allowed @44",
		"CREATE TABLE t (a int, CONSTRAINT k1 PRIMARY KEY (a), CONSTRAINT k2 PRIMARY KEY (a))": "42P16 multiple primary keys for table \"t\" are not allowed @55",
	} {
		r := Exec(Request{Template: "{input}", DB: db, Last: true, Input: q})
		if got := fmt.Sprintf("%s %s @%d", r.Code, r.Error, r.Position); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
}

func TestPgProc(t *testing.T) {
	db := DB{User: "u", Database: "d", Quota: 1 << 20}
	q := func(s string) Result { return Exec(Request{Template: "{input}", DB: db, Last: true, Input: s}) }
	if r := q("SELECT proname FROM pg_proc WHERE proname IN ('pg_read_file','count','dblink')"); len(r.Rows) != 2 {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
	if r := q("CREATE EXTENSION dblink; SELECT count(*) FROM pg_proc WHERE proname LIKE 'dblink%'"); r.Error != "" || *r.Rows[0][0] != "5" {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
	// every listed builtin is one the engine answers
	for _, n := range strings.Fields(builtinProcs) {
		known := false
		for _, args := range []string{"", "'1'", "'1','1'", "'1',1,'1'"} {
			known = known || !strings.Contains(q("SELECT "+n+"("+args+")").Error, "does not exist")
		}
		if !known {
			t.Errorf("%s is listed but not answered", n)
		}
	}
}

func TestPgStatActivityPool(t *testing.T) {
	r := Exec(Request{Template: "{input}", DB: testDB(), Last: true, Input: "SELECT pid, state, query FROM pg_stat_activity WHERE state = 'idle'"})
	if r.Error != "" || len(r.Rows) == 0 || !strings.Contains(*r.Rows[0][2], "WHERE id = $1") {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
	t.Log(*r.Rows[0][0], *r.Rows[0][2])
}
