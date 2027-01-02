package sqlengine

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"labrea/internal/shell"
)

func init() { shell.PGQuery = psql }

// psql runs sql on v's server for the shell's psql and formats the reply as psql's aligned output.
func psql(v *shell.Host, sql string, tuplesOnly bool) (shell.Out, []shell.PGTable) {
	pg := v.PG
	if m := strings.TrimSpace(sql); strings.HasPrefix(m, "\\") {
		return psqlMeta(v, m, tuplesOnly), nil
	}
	if i := strings.LastIndex(sql, "\n\\"); i >= 0 && !strings.Contains(sql[i+1:], "\n") { // replayed writes, then a backslash command
		pre, m := sql[:i], sql[i+2:]
		o, made := psql(v, pre, true)
		if o.Exit != 0 {
			return o, nil
		}
		w := *v
		w.PG = &shell.PGServer{}
		*w.PG = *pg
		w.PG.Tables = slices.Clone(pg.Tables)
		w.PG.Keep(made)
		return psqlMeta(&w, "\\"+m, tuplesOnly), nil
	}
	db := DB{Banner: pg.Banner, Version: pg.Version, User: pg.User, Database: pg.Database, Addr: v.Addr, DataDir: pg.DataDir,
		Host: v, Quota: v.Quota, Password: pg.Password}
	for _, t := range pg.Tables {
		db.Rels = append(db.Rels, &Rel{Name: t.Name, Columns: t.Columns, Types: t.Types, Rows: t.Rows, Scratch: true, PKey: t.PKey, PKeyName: t.PKeyName})
	}
	res := Exec(Request{Template: "{input}", Input: sql, DB: db, Last: true})
	o := shell.Out{Sleep: res.Sleep, Cloud: res.Cloud, Remote: res.Remote, Reached: res.Reached, Runs: res.Runs}
	for _, p := range res.Programs {
		o.Targets = append(o.Targets, p.Targets...)
	}
	var made []shell.PGTable // every table this call changed, in its final state
	for _, r := range res.Scratch {
		made = append(made, shell.PGTable{Name: r.Name, Columns: r.Columns, Types: r.Types, Rows: r.Rows, PKey: r.PKey, PKeyName: r.PKeyName})
	}
	if res.Error != "" {
		o.Stderr, o.Exit = "ERROR:  "+res.Error+"\n"+errLine(sql, res.Position), 1
		if res.Detail != "" {
			o.Stderr += "DETAIL:  " + res.Detail + "\n"
		}
		return o, made
	}
	if res.Columns == nil {
		if !tuplesOnly {
			o.Stdout = Tag(sql, &res) + "\n"
		}
		return o, made
	}
	o.Stdout = table(res.Columns, res.Rows, tuplesOnly)
	if t := Tag(sql, &res); !tuplesOnly && t != "SELECT" && t != "WITH" && t != "VALUES" && t != "TABLE" && t != "SHOW" { // DML ... RETURNING
		o.Stdout += t + "\n"
	}
	return o, made
}

// errLine is the LINE and caret psql prints under an error with a 1-based character position, as
// libpq's reportErrorPosition does: the query's line holding it, tabs as spaces, cut to 60 columns
// around it with "..." where cut.
// shortcut: lines count from the start of the text run (right for -c), so an -f or stdin script's later
// statements, and interactive psql replaying writes ahead of a statement, get later LINE numbers than
// psql's per-statement ones; split scripts per statement if that shows. Every character is one column.
func errLine(query string, pos int) string {
	q, loc := []rune(strings.ReplaceAll(query, "\t", " ")), pos-1
	if loc < 0 || loc > len(q) {
		return ""
	}
	line, beg, end := 1, 0, len(q)
	for i, c := range q {
		if c != '\r' && c != '\n' {
			continue
		}
		if i >= loc {
			end = i
			break
		}
		if c == '\r' || i == 0 || q[i-1] != '\r' { // \r\n is one line break
			line++
		}
		beg = i + 1
	}
	const display, rightCut = 60, 10
	pre, post := fmt.Sprintf("LINE %d: ", line), ""
	if end-beg > display {
		if beg+display >= loc+rightCut {
			end, post = beg+display, "..."
		} else {
			if loc+rightCut < end {
				end, post = loc+rightCut, "..."
			}
			if end-beg > display {
				beg, pre = end-display, pre+"..."
			}
		}
	}
	return pre + string(q[beg:end]) + post + "\n" + strings.Repeat(" ", len(pre)+loc-beg) + "^\n"
}

// Tag is the command tag psql prints for the last statement when it returns no rows.
func Tag(sql string, res *Result) string {
	stmts := strings.Split(strings.TrimRight(strings.TrimSpace(sql), ";"), ";")
	f := strings.Fields(strings.ToUpper(stmts[len(stmts)-1]))
	if len(f) == 0 {
		return ""
	}
	switch f[0] {
	case "INSERT":
		return fmt.Sprintf("INSERT 0 %d", res.Affected)
	case "UPDATE":
		return fmt.Sprintf("UPDATE %d", res.Affected)
	case "DELETE":
		return fmt.Sprintf("DELETE %d", res.Affected)
	case "COPY":
		return fmt.Sprintf("COPY %d", res.Affected)
	case "CREATE", "DROP", "ALTER":
		if len(f) > 1 {
			return f[0] + " " + strings.TrimSuffix(f[1], "(")
		}
	}
	return f[0]
}

// table is psql's aligned format: centred headers, a dashed rule, left-aligned cells and a row count.
// Columns whose every value is a number are right-aligned, as psql does for numeric types.
func table(cols []string, rows [][]*string, tuplesOnly bool) string {
	w := make([]int, len(cols))
	for i, c := range cols {
		w[i] = utf8.RuneCountInString(c)
	}
	cell := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, r := range rows {
		for i, s := range r {
			for _, l := range strings.Split(cell(s), "\n") {
				w[i] = max(w[i], utf8.RuneCountInString(l))
			}
		}
	}
	var b strings.Builder
	line := func(f func(i int) string) {
		parts := make([]string, len(cols))
		for i := range cols {
			parts[i] = f(i)
		}
		b.WriteString(strings.TrimRight(strings.Join(parts, "|"), " ") + "\n")
	}
	if !tuplesOnly {
		line(func(i int) string {
			pad := w[i] - utf8.RuneCountInString(cols[i])
			return " " + strings.Repeat(" ", pad/2) + cols[i] + strings.Repeat(" ", pad-pad/2) + " "
		})
		rule := make([]string, len(cols))
		for i := range cols {
			rule[i] = strings.Repeat("-", w[i]+2)
		}
		b.WriteString(strings.Join(rule, "+") + "\n")
	}
	num := make([]bool, len(cols))
	for i := range cols {
		num[i] = len(rows) > 0
		for _, r := range rows {
			if r[i] != nil {
				if _, err := strconv.ParseFloat(*r[i], 64); err != nil {
					num[i] = false
				}
			}
		}
	}
	for _, r := range rows {
		// A cell with line breaks takes several lines, each but the last marked with a +.
		cells, n := make([][]string, len(r)), 1
		for i := range r {
			cells[i] = strings.Split(cell(r[i]), "\n")
			n = max(n, len(cells[i]))
		}
		for k := range n {
			line(func(i int) string {
				s, end := "", " "
				if k < len(cells[i]) {
					s = cells[i][k]
				}
				if k < len(cells[i])-1 {
					end = "+"
				}
				pad := strings.Repeat(" ", w[i]-utf8.RuneCountInString(s))
				if num[i] {
					return " " + pad + s + end
				}
				return " " + s + pad + end
			})
		}
	}
	if !tuplesOnly {
		fmt.Fprintf(&b, "(%d row%s)\n", len(rows), map[bool]string{true: "", false: "s"}[len(rows) == 1])
		b.WriteString("\n")
	}
	return b.String()
}

// psqlMeta answers psql's backslash commands from the server's own tables, as psql prints them.
func psqlMeta(v *shell.Host, cmd string, tuplesOnly bool) shell.Out {
	pg := v.PG
	f := strings.Fields(cmd)
	titled := func(title string, cols []string, rows [][]*string) shell.Out {
		t := table(cols, rows, tuplesOnly)
		if !tuplesOnly {
			w := utf8.RuneCountInString(strings.Split(t, "\n")[1]) // the rule: psql centres the title over the table's width
			t = strings.Repeat(" ", max(0, (w-utf8.RuneCountInString(title))/2)) + title + "\n" + t
		}
		return shell.Out{Stdout: t}
	}
	switch f[0] {
	case "\\dt", "\\d", "\\dt+", "\\d+":
		if len(f) > 1 {
			for _, t := range pg.Tables {
				if strings.EqualFold(t.Name, strings.Trim(f[1], `"`)) || strings.EqualFold("public."+t.Name, f[1]) {
					return psqlDescribeOut(t, tuplesOnly)
				}
			}
			return shell.Out{Stderr: "Did not find any relation named \"" + f[1] + "\".\n", Exit: 1}
		}
		if len(pg.Tables) == 0 {
			return shell.Out{Stderr: "Did not find any relations.\n"}
		}
		var rows [][]*string
		for _, t := range pg.Tables {
			rows = append(rows, strs("public", t.Name, "table", pg.User))
		}
		return titled("List of relations", []string{"Schema", "Name", "Type", "Owner"}, rows)
	case "\\l", "\\l+", "\\list":
		var rows [][]*string
		dbs := []string{"postgres", pg.Database, "template0", "template1"}
		slices.Sort(dbs) // as \l orders them
		for _, d := range dbs {
			acl := ""
			if strings.HasPrefix(d, "template") {
				acl = "=c/" + pg.User + "\n" + pg.User + "=CTc/" + pg.User
			}
			rows = append(rows, strs(d, pg.User, "UTF8", "libc", "C.UTF-8", "C.UTF-8", "", "", acl))
		}
		return titled("List of databases", []string{"Name", "Owner", "Encoding", "Locale Provider", "Collate", "Ctype", "ICU Locale", "ICU Rules", "Access privileges"}, rows)
	case "\\du", "\\du+", "\\dg":
		return titled("List of roles", []string{"Role name", "Attributes"}, [][]*string{strs(pg.User, "Superuser, Create role, Create DB, Replication, Bypass RLS")})
	case "\\conninfo":
		return shell.Out{Stdout: fmt.Sprintf("You are connected to database \"%s\" as user \"%s\" on host \"%s\" (address \"%s\") at port \"5432\".\n", pg.Database, pg.User, v.Hostname, v.Addr)}
	case "\\q":
		return shell.Out{}
	}
	return shell.Out{Stderr: "invalid command " + f[0] + "\nTry \\? for help.\n", Exit: 1}
}

// psqlDescribeOut is \d table: its columns, nullability and primary key, as psqlDescribe gives them.
func psqlDescribeOut(t shell.PGTable, tuplesOnly bool) shell.Out {
	var rows [][]*string
	for i, c := range t.Columns {
		ty, notNull := strings.CutSuffix(t.Types[i], " NOT NULL")
		nn := ""
		if notNull {
			nn = "not null"
		}
		rows = append(rows, strs(c, psqlTypeName(ty), "", nn, ""))
	}
	if tuplesOnly {
		return shell.Out{Stdout: table([]string{"Column", "Type", "Collation", "Nullable", "Default"}, rows, true)}
	}
	full := table([]string{"Column", "Type", "Collation", "Nullable", "Default"}, rows, false)
	full = full[:strings.LastIndex(strings.TrimSuffix(full, "\n\n"), "\n")+1] // \d prints no row count
	title := "Table \"public." + t.Name + "\""
	w := utf8.RuneCountInString(strings.Split(full, "\n")[1])
	full = strings.Repeat(" ", max(0, (w-utf8.RuneCountInString(title))/2)) + title + "\n" + full
	if pk, key := pkeyOf(t.Name, t.Columns, t.Types, t.PKeyName, t.PKey); key != nil {
		full += "Indexes:\n    \"" + pk + "\" PRIMARY KEY, btree (" + strings.Join(key, ", ") + ")\n"
	}
	return shell.Out{Stdout: full + "\n"}
}
