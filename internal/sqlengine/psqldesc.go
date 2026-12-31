package sqlengine

import (
	"regexp"
	"strings"
)

var (
	psqlNamePat = regexp.MustCompile(`OPERATOR\(pg_catalog\.~\) '((?:[^']|'')*)'`)
	psqlOIDPat  = regexp.MustCompile(`= '(16\d{3})'`)
)

func strs(v ...string) []*string {
	out := make([]*string, len(v))
	for i := range v {
		out[i] = &v[i]
	}
	return out
}

// psqlDescribe answers the catalog queries psql's \d <table> sends, from the table's own definition;
// ok is false for any other query, which the engine runs.
func (x *exec) psqlDescribe(q string) ([]string, [][]*string, bool) {
	if !strings.Contains(q, "pg_catalog.") || !(strings.Contains(q, "OPERATOR(pg_catalog.~)") || strings.Contains(q, "= '16")) {
		return nil, nil, false
	}
	if m := psqlNamePat.FindStringSubmatch(q); m != nil && strings.Contains(q, "c.relname") {
		re, err := regexp.Compile(strings.ReplaceAll(m[1], "''", "'"))
		if err != nil {
			return nil, nil, false
		}
		var rows [][]*string
		for i, n := range x.tableNames() {
			if re.MatchString(n) {
				oid, ns, name := relOID(i).text(), "public", n
				rows = append(rows, []*string{&oid, &ns, &name})
			}
		}
		return []string{"oid", "nspname", "relname"}, rows, true
	}
	m := psqlOIDPat.FindStringSubmatch(q)
	if m == nil {
		return nil, nil, false
	}
	var rel *relation
	for i, n := range x.tableNames() {
		if relOID(i).text() == m[1] {
			rel = x.rels[n]
		}
	}
	if rel == nil {
		return nil, nil, false
	}
	switch {
	case strings.Contains(q, "c.relchecks"): // the table's kind and flags
		return []string{"relchecks", "relkind", "relhasindex", "relhasrules", "relhastriggers", "relrowsecurity", "relforcerowsecurity", "relhasoids",
				"relispartition", "?column?", "reltablespace", "reloftype", "relpersistence", "relreplident", "amname"},
			[][]*string{strs("0", "r", map[bool]string{true: "t", false: "f"}[psqlPKey(rel)], "f", "f", "f", "f", "f", "f", "", "0", "", "p", "d", "heap")}, true
	case strings.Contains(q, "a.attname") && strings.Contains(q, "format_type"): // the columns
		var rows [][]*string
		for i, c := range rel.cols {
			t, notNull := strings.CutSuffix(rel.tdefs[i], " NOT NULL")
			t = psqlTypeName(t)
			nn := map[bool]string{true: "t", false: "f"}[notNull]
			row := strs(c, t, "", nn, "", "", "")
			row[2], row[4] = nil, nil // no default, default collation
			rows = append(rows, row)
		}
		return []string{"attname", "format_type", "pg_get_expr", "attnotnull", "attcollation", "attidentity", "attgenerated"}, rows, true
	case strings.Contains(q, "pg_catalog.pg_index i") && strings.Contains(q, "indisprimary"): // the primary key
		cols := []string{"relname", "indisprimary", "indisunique", "indisclustered", "indisvalid", "pg_get_indexdef", "pg_get_constraintdef",
			"contype", "condeferrable", "condeferred", "indisreplident", "reltablespace"}
		pk, key := rel.primaryKey()
		if key == nil {
			return cols, nil, true
		}
		k := strings.Join(key, ", ")
		return cols, [][]*string{strs(pk, "t", "t", "f", "t", "CREATE UNIQUE INDEX "+pk+" ON public."+rel.name+" USING btree ("+k+")",
			"PRIMARY KEY ("+k+")", "p", "f", "f", "f", "0")}, true
	}
	// Policies, statistics, publications, inheritance, triggers, rules: none on these tables.
	for _, t := range []string{"pg_policy", "pg_statistic_ext", "pg_publication", "pg_inherits", "pg_trigger", "pg_rewrite", "pg_constraint", "pg_foreign_table"} {
		if strings.Contains(q, "pg_catalog."+t) {
			return []string{"?column?"}, nil, true
		}
	}
	return nil, nil, false
}

// psqlPKey reports whether the table has a primary key (primaryKey).
func psqlPKey(r *relation) bool {
	_, key := r.primaryKey()
	return key != nil
}

// primaryKey is the table's primary key: its constraint name and columns, or none.
func (r *relation) primaryKey() (string, []string) {
	return pkeyOf(r.name, r.cols, r.tdefs, r.pkName, r.pkey)
}

// pkeyOf is a table's primary key: the one a session's CREATE TABLE gave (key, with its name), else the first column
// when it is NOT NULL, the world's convention, named <table>_pkey.
func pkeyOf(table string, cols, types []string, name string, key []string) (string, []string) {
	switch {
	case len(key) > 0 && name != "":
		return name, key
	case len(key) > 0:
		return table + "_pkey", key
	case len(types) > 0 && strings.HasSuffix(types[0], " NOT NULL"):
		return table + "_pkey", cols[:1]
	}
	return "", nil
}

// psqlTypeName is format_type's spelling of a type as CREATE TABLE gave it.
// A session's CREATE TABLE keeps NOT NULL and PRIMARY KEY but not DEFAULT, so \d shows no defaults: attackers' tables stage output, where defaults play no part.
func psqlTypeName(t string) string {
	l := strings.ToLower(strings.TrimSpace(t))
	base, args, _ := strings.Cut(l, "(")
	if args != "" {
		args = "(" + args
	}
	if n, ok := map[string]string{"int": "integer", "int4": "integer", "integer": "integer", "int8": "bigint", "int2": "smallint", "serial": "integer",
		"bigserial": "bigint", "varchar": "character varying", "bool": "boolean", "float8": "double precision", "float": "double precision",
		"float4": "real", "timestamp": "timestamp without time zone", "timestamptz": "timestamp with time zone", "char": "character"}[base]; ok {
		return n + args
	}
	return t
}
