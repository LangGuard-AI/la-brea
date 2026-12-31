package sqlengine

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// scram is PostgreSQL's stored SCRAM-SHA-256 verifier for password, with a salt derived from it
// (stable across a session's queries; PostgreSQL's is random) and from the server's world.
func scram(h *shell.Host, password string) string {
	if password == "" {
		return ""
	}
	world := ""
	if h != nil {
		world = h.World
	}
	k := salt.For(world).Key("scram")
	sum := sha256.Sum256(append(k[:], password...))
	salt := sum[:16]
	salted, _ := pbkdf2.Key(sha256.New, password, salt, 4096, 32)
	mac := func(k []byte, m string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(m)); return h.Sum(nil) }
	stored := sha256.Sum256(mac(salted, "Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return "SCRAM-SHA-256$4096:" + enc(salt) + "$" + enc(stored[:]) + ":" + enc(mac(salted, "Server Key"))
}

// builtinProcs are the pg_catalog functions the engine answers, as pg_proc lists them.
const builtinProcs = `abs array_to_string ascii btrim ceil ceiling char_length character_length chr clock_timestamp coalesce concat concat_ws convert_from
convert_to current_database current_date current_setting current_user encode floor greatest has_database_privilege has_schema_privilege
has_table_privilege host inet_client_addr inet_server_addr inet_server_port initcap least left length localtimestamp lower lpad ltrim md5 mod now
nullif octet_length pg_backend_pid pg_encoding_to_char pg_get_userbyid pg_has_role pg_ls_dir pg_read_binary_file pg_read_file pg_sleep
pg_table_is_visible pg_typeof pow power quote_ident quote_literal quote_nullable random repeat replace reverse right round rpad rtrim
session_user sqrt statement_timestamp strpos substr substring transaction_timestamp upper version`

// virtualTables are catalog views computed from the session's tables.
// pg_class/pg_attribute list only the session's tables (no system catalogs or indexes) and the common columns: the engine holds tables, not a catalog.
var virtualTables map[string]func(x *exec) ([]string, [][]Value)

// pgTypes is each type's real pg_type oid and typname.
var pgTypes = [...]struct {
	oid  int64
	name string
}{{705, "unknown"}, {705, "unknown"}, {25, "text"}, {1043, "varchar"}, {19, "name"}, {23, "int4"}, {20, "int8"}, {1700, "numeric"}, {701, "float8"}, {16, "bool"}, {1114, "timestamp"}, {1082, "date"}, {2278, "void"}, {17, "bytea"}, {869, "inet"}}

// relOID is a user table's oid: stable for the table's place in the world, in the range PostgreSQL gives user objects.
func relOID(i int) Value { return intV(int64(16385 + 3*i)) }

var systemTables = []string{"pg_statistic", "pg_type", "pg_authid", "pg_attribute", "pg_proc", "pg_class"}

func init() {
	name := func(s string) Value { return Value{T: tyName, S: s} }
	str := func(s string) Value { return Value{T: tyVarchar, S: s} }
	virtualTables = map[string]func(x *exec) ([]string, [][]Value){
		"information_schema.tables": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, n := range x.tableNames() {
				rows = append(rows, []Value{str(x.db.Database), str("public"), str(n), str("BASE TABLE")})
			}
			for _, n := range systemTables {
				rows = append(rows, []Value{str(x.db.Database), str("pg_catalog"), str(n), str("BASE TABLE")})
			}
			return []string{"table_catalog", "table_schema", "table_name", "table_type"}, rows
		},
		"information_schema.columns": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, n := range x.tableNames() {
				r := x.rels[n]
				for i, c := range r.cols {
					nullable := "YES"
					if strings.Contains(strings.ToLower(r.tdefs[i]), "not null") {
						nullable = "NO"
					}
					rows = append(rows, []Value{str(x.db.Database), str("public"), str(n), str(c), intV(int64(i + 1)), {T: tyNull}, str(nullable), str(r.types[i].String())})
				}
			}
			return []string{"table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "column_default", "is_nullable", "data_type"}, rows
		},
		// The primary keys (primaryKey): a session table's own, or a world table's NOT NULL first column.
		"information_schema.table_constraints": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, n := range x.tableNames() {
				pk, key := x.rels[n].primaryKey()
				if key == nil {
					continue
				}
				rows = append(rows, []Value{str(x.db.Database), str("public"), str(pk), str(x.db.Database), str("public"), str(n), str("PRIMARY KEY"), str("NO"), str("NO")})
			}
			return []string{"constraint_catalog", "constraint_schema", "constraint_name", "table_catalog", "table_schema", "table_name", "constraint_type", "is_deferrable", "initially_deferred"}, rows
		},
		"information_schema.key_column_usage": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, n := range x.tableNames() {
				pk, key := x.rels[n].primaryKey()
				for i, c := range key {
					rows = append(rows, []Value{str(x.db.Database), str("public"), str(pk), str(x.db.Database), str("public"), str(n), str(c), intV(int64(i + 1)), {T: tyNull}})
				}
			}
			return []string{"constraint_catalog", "constraint_schema", "constraint_name", "table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "position_in_unique_constraint"}, rows
		},
		"information_schema.schemata": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, s := range []string{"public", "pg_catalog", "information_schema"} {
				rows = append(rows, []Value{str(x.db.Database), str(s), str(x.db.User)})
			}
			return []string{"catalog_name", "schema_name", "schema_owner"}, rows
		},
		"pg_tables": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, n := range x.tableNames() {
				rows = append(rows, []Value{name("public"), name(n), name(x.db.User), boolV(true)})
			}
			for _, n := range systemTables {
				rows = append(rows, []Value{name("pg_catalog"), name(n), name("postgres"), boolV(true)})
			}
			return []string{"schemaname", "tablename", "tableowner", "hasindexes"}, rows
		},
		"pg_stat_activity": func(x *exec) ([]string, [][]Value) {
			null := Value{T: tyNull}
			now := time.Now().UTC()
			ts := func(d time.Duration) Value {
				return Value{T: tyTs, S: now.Add(-d).Format("2006-01-02 15:04:05.000000")}
			}
			pid := int64(18000 + len(x.db.Database)*37) // pg_backend_pid()
			// The app's pooled connection running this statement, then the server's background processes.
			rows := [][]Value{{intV(16384), name(x.db.Database), intV(pid), null, intV(10), name(x.db.User), textV(""), {T: tyInet, S: x.db.ClientAddr}, null, intV(49152 + pid%16000),
				ts(37 * time.Minute), ts(0), ts(0), ts(0), null, null, textV("active"), null, null, null, textV(truncText(x.query, 1024)), textV("client backend")}}
			// The app's other pooled connections, idle after their last statement.
			for i, n := range x.tableNames() {
				if i == 3 || x.rels[n].scratch {
					break
				}
				p := pid - int64(211*(i+1))
				q := "SELECT " + strings.Join(x.rels[n].cols[:min(4, len(x.rels[n].cols))], ", ") + " FROM " + n + " WHERE " + x.rels[n].cols[0] + " = $1"
				rows = append(rows, []Value{intV(16384), name(x.db.Database), intV(p), null, intV(10), name(x.db.User), textV(""), {T: tyInet, S: x.db.ClientAddr}, null, intV(49152 + p%16000),
					ts(time.Duration(41+i*3) * time.Minute), null, ts(time.Duration(2+i*5) * time.Second), ts(time.Duration(2+i*5) * time.Second), textV("Client"), textV("ClientRead"), textV("idle"), null, null, null, textV(q), textV("client backend")})
			}
			for i, bt := range []string{"autovacuum launcher", "logical replication launcher", "background writer", "checkpointer", "walwriter"} {
				wait := map[string]string{"autovacuum launcher": "AutoVacuumMain", "logical replication launcher": "LogicalLauncherMain", "background writer": "BgWriterHibernate", "checkpointer": "CheckpointerMain", "walwriter": "WalWriterMain"}[bt]
				user := null
				if bt == "logical replication launcher" {
					user = name(x.db.User)
				}
				rows = append(rows, []Value{null, null, intV(int64(812 + 3 + i)), null, null, user, textV(""), null, null, null,
					ts(52 * 24 * time.Hour), null, null, null, textV("Activity"), textV(wait), null, null, null, null, textV(""), textV(bt)})
			}
			return []string{"datid", "datname", "pid", "leader_pid", "usesysid", "usename", "application_name", "client_addr", "client_hostname", "client_port",
				"backend_start", "xact_start", "query_start", "state_change", "wait_event_type", "wait_event", "state", "backend_xid", "backend_xmin", "query_id", "query", "backend_type"}, rows
		},
		"pg_user": func(x *exec) ([]string, [][]Value) {
			return []string{"usename", "usesysid", "usecreatedb", "usesuper", "passwd"}, [][]Value{{name(x.db.User), intV(10), boolV(true), boolV(true), textV("********")}}
		},
		"pg_shadow": func(x *exec) ([]string, [][]Value) {
			pw := Value{T: tyNull}
			if v := scram(x.db.Host, x.db.Password); v != "" {
				pw = textV(v)
			}
			return []string{"usename", "usesysid", "usecreatedb", "usesuper", "userepl", "usebypassrls", "passwd", "valuntil", "useconfig"},
				[][]Value{{name(x.db.User), intV(10), boolV(true), boolV(true), boolV(true), boolV(true), pw, {T: tyNull}, {T: tyNull}}}
		},
		"pg_authid": func(x *exec) ([]string, [][]Value) {
			pw := Value{T: tyNull}
			if v := scram(x.db.Host, x.db.Password); v != "" {
				pw = textV(v)
			}
			return []string{"oid", "rolname", "rolsuper", "rolinherit", "rolcreaterole", "rolcreatedb", "rolcanlogin", "rolreplication", "rolbypassrls", "rolconnlimit", "rolpassword", "rolvaliduntil"},
				[][]Value{
					{intV(10), name(x.db.User), boolV(true), boolV(true), boolV(true), boolV(true), boolV(true), boolV(true), boolV(true), intV(-1), pw, {T: tyNull}},
					{intV(4569), name("pg_read_server_files"), boolV(false), boolV(true), boolV(false), boolV(false), boolV(false), boolV(false), boolV(false), intV(-1), {T: tyNull}, {T: tyNull}},
					{intV(4571), name("pg_execute_server_program"), boolV(false), boolV(true), boolV(false), boolV(false), boolV(false), boolV(false), boolV(false), intV(-1), {T: tyNull}, {T: tyNull}},
				}
		},
		"pg_roles": func(x *exec) ([]string, [][]Value) {
			// the psql \du columns; every flag but rolsuper and rolcanlogin follows rolsuper
			row := func(n string, super bool, oid int64) []Value {
				b := boolV(super)
				return []Value{name(n), b, boolV(super), intV(oid), boolV(true), b, b, b, b, intV(-1), {T: tyNull}}
			}
			return []string{"rolname", "rolsuper", "rolcanlogin", "oid", "rolinherit", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls", "rolconnlimit", "rolvaliduntil"},
				[][]Value{row(x.db.User, true, 10), row("pg_read_server_files", false, 4569), row("pg_execute_server_program", false, 4571)}
		},
		"pg_database": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, d := range []string{"postgres", x.db.Database, "template1", "template0"} {
				rows = append(rows, []Value{name(d), boolV(d == "template0" || d == "template1"), intV(10), intV(6), {T: tyText, S: "c"},
					textV("C.UTF-8"), textV("C.UTF-8"), {T: tyNull}, {T: tyNull}, {T: tyNull}})
			}
			return []string{"datname", "datistemplate", "datdba", "encoding", "datlocprovider", "datcollate", "datctype", "daticulocale", "daticurules", "datacl"}, rows
		},
		"pg_class": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for i, n := range x.tableNames() {
				r := x.rels[n]
				rows = append(rows, []Value{relOID(i), name(n), intV(2200), {T: tyText, S: "r"}, intV(10), intV(2),
					intV(int64(len(r.cols))), {T: tyFloat, S: strconv.Itoa(len(r.rows))}, intV(int64(1 + len(r.rows)/60)), boolV(psqlPKey(r)), {T: tyText, S: "p"}})
			}
			return []string{"oid", "relname", "relnamespace", "relkind", "relowner", "relam", "relnatts", "reltuples", "relpages", "relhasindex", "relpersistence"}, rows
		},
		"pg_attribute": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for i, n := range x.tableNames() {
				for j, c := range x.rels[n].cols {
					notNull := strings.HasSuffix(x.rels[n].tdefs[j], " NOT NULL")
					rows = append(rows, []Value{relOID(i), name(c), intV(pgTypes[x.rels[n].types[j]].oid), intV(int64(j + 1)), boolV(false), boolV(notNull), intV(-1)})
				}
			}
			return []string{"attrelid", "attname", "atttypid", "attnum", "attisdropped", "attnotnull", "atttypmod"}, rows
		},
		"pg_type": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			for _, t := range pgTypes[2:] {
				rows = append(rows, []Value{intV(t.oid), name(t.name), intV(11), intV(10), {T: tyText, S: "b"}})
			}
			return []string{"oid", "typname", "typnamespace", "typowner", "typtype"}, rows
		},
		"pg_proc": func(x *exec) ([]string, [][]Value) {
			var rows [][]Value
			add := func(n, kind string, lang int64, ns int64) {
				rows = append(rows, []Value{intV(int64(1200 + 7*len(rows))), name(n), intV(ns), intV(10), intV(lang), {T: tyText, S: kind}, textV(n)})
			}
			for _, n := range strings.Fields(builtinProcs) {
				add(n, "f", 12, 11)
			}
			for _, n := range slices.Sorted(maps.Keys(aggregates)) {
				add(n, "a", 12, 11)
			}
			if x.hasExt("dblink") {
				for _, n := range []string{"dblink", "dblink_connect", "dblink_connect_u", "dblink_exec", "dblink_send_query"} {
					add(n, "f", 13, 2200) // C functions in public
				}
			}
			return []string{"oid", "proname", "pronamespace", "proowner", "prolang", "prokind", "prosrc"}, rows
		},
		"pg_am": func(x *exec) ([]string, [][]Value) { // psql's \dt joins it
			return []string{"oid", "amname", "amtype"}, [][]Value{{intV(2), name("heap"), {T: tyText, S: "t"}}, {intV(403), name("btree"), {T: tyText, S: "i"}}}
		},
		"pg_namespace": func(x *exec) ([]string, [][]Value) {
			return []string{"oid", "nspname"}, [][]Value{{intV(11), name("pg_catalog")}, {intV(2200), name("public")}, {intV(13216), name("information_schema")}}
		},
	}
}

func (x *exec) tableNames() []string {
	var out []string
	for _, n := range x.order {
		if x.rels[n] != nil {
			out = append(out, n)
		}
	}
	return out
}

func truncText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
