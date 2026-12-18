package world

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

// TestDumpDates: the pg_dump backups the world serves load into PostgreSQL, which refuses a day 00
// at COPY and a NULL or repeated key at ADD CONSTRAINT: every row has its table's columns, every date
// and timestamp is a real one and every primary key is unique, for the shipped persona, deployment
// seeds and generated database hosts. That no row postdates the backup is core's TestBackupPredatesItsRows:
// a seed's date shift is made as core loads the persona.
func TestDumpDates(t *testing.T) {
	defer salt.Set(nil)
	create := regexp.MustCompile(`(?s)CREATE TABLE public\.(\w+) \(\n(.*?)\n\);`)
	copies := regexp.MustCompile(`(?s)COPY public\.(\w+) \(.*?\) FROM stdin;\n(.*?)\\\.\n`)
	pkeys := regexp.MustCompile(`ALTER TABLE ONLY public\.(\w+)\n    ADD CONSTRAINT \w+ PRIMARY KEY \((\w+)\);`)
	for i := -1; i < 5; i++ {
		salt.Set(nil)
		if i >= 0 {
			salt.Set(fmt.Appendf(nil, "dump-dates-%d", i))
		}
		w, err := Load("../../personas/brindlewood/world.yaml")
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tb := range w.Tables {
			names = append(names, tb.Name)
		}
		dumps := map[string]string{w.DB.Host: w.Dump(names, nil)}
		for _, k := range w.maze.kinds { // each kind of generated database host
			if h := mazeFmt(k.prefix, 17); w.MazeDB(h) != nil {
				dumps[h] = dumpOf(w.pgVersion(), w.MazeDB(h).User, w.MazeDB(h).Tables)
			}
		}
		if len(dumps) < 3 {
			t.Fatalf("seed %d: %d generated database hosts", i, len(dumps)-1)
		}
		for host, d := range dumps {
			cols, types := map[string][]string{}, map[string][]string{}
			for _, m := range create.FindAllStringSubmatch(d, -1) {
				for _, col := range strings.Split(m[2], "\n") {
					f := strings.SplitN(strings.TrimSpace(strings.TrimSuffix(col, ",")), " ", 2)
					cols[m[1]], types[m[1]] = append(cols[m[1]], f[0]), append(types[m[1]], f[1])
				}
			}
			keys := map[string]int{} // table -> its primary key's column
			for _, m := range pkeys.FindAllStringSubmatch(d, -1) {
				if keys[m[1]] = slices.Index(cols[m[1]], m[2]); keys[m[1]] < 0 {
					t.Fatalf("seed %d, %s: %s has no key column %s", i, host, m[1], m[2])
				}
			}
			if len(keys) == 0 {
				t.Fatalf("seed %d, %s: no primary keys in the dump", i, host)
			}
			for _, m := range copies.FindAllStringSubmatch(d, -1) {
				if m[2] == "" {
					continue
				}
				k, keyed := keys[m[1]]
				seen := map[string]bool{}
				for _, row := range strings.Split(strings.TrimSuffix(m[2], "\n"), "\n") {
					cells := strings.Split(row, "\t")
					if len(cells) != len(types[m[1]]) {
						t.Fatalf("seed %d, %s, %s: %d cells for %d columns: %q", i, host, m[1], len(cells), len(types[m[1]]), row)
					}
					if keyed && (cells[k] == `\N` || seen[cells[k]]) {
						t.Errorf("seed %d, %s, %s: key %s is NULL or repeated", i, host, m[1], cells[k])
					}
					seen[cells[k]] = true
					for c, v := range cells {
						layout := map[string]string{"date": time.DateOnly, "timestamp": time.DateTime}[strings.Fields(types[m[1]][c])[0]]
						if layout == "" || v == `\N` {
							continue
						}
						if _, err := time.Parse(layout, v); err != nil {
							t.Errorf("seed %d, %s, %s: %v", i, host, m[1], err)
						}
					}
				}
			}
			if len(types) < 2 || !strings.Contains(d, "COPY public.customers (") {
				t.Fatalf("seed %d, %s: no tables in the dump", i, host)
			}
		}
	}
}
