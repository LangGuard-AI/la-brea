package core

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// sortTables are the status page's data tables; every one sorts by a click on a column header.
var sortTables = []string{"adv", "wl", "listeners", "plugins", "sinks", "counts", "events", "asn", "creds", "seep"}

var (
	reSortTable = regexp.MustCompile(`(?s)<table data-sort="(\w+)">(.*?)</table>`)
	reSortTh    = regexp.MustCompile(`(?s)<th(\s[^>]*)?>(.*?)</th>`)
	reSortCol   = regexp.MustCompile(`\bdata-col="(\w+)"`)
	reSortBtn   = regexp.MustCompile(`^<button type="button" class="sort">[^<]+<span class="arrow" aria-hidden="true"></span></button>$`)
	reSortSr    = regexp.MustCompile(`^<span class="sr">[^<]+</span>$`)
)

// sortCols lists the sortable columns of each table in index.html, and checks the headers: a sortable
// column's th holds only a button with its name and an arrow hidden from assistive technology (a
// button, so the header works from the keyboard); a table may have one other header, an action
// column named for screen readers only. Every table on the page must be sortable.
func sortCols(t *testing.T, page string) map[string][]string {
	t.Helper()
	tables := reSortTable.FindAllStringSubmatch(page, -1)
	if n := strings.Count(page, "<table"); n != len(tables) {
		t.Fatalf("%d tables, %d of them sortable", n, len(tables))
	}
	cols := map[string][]string{}
	for _, m := range tables {
		thead, _, ok := strings.Cut(m[2], "</thead>")
		if !ok {
			t.Fatalf("table %s has no thead", m[1])
		}
		if _, dup := cols[m[1]]; dup {
			t.Fatalf("table %s twice", m[1])
		}
		cols[m[1]] = nil
		actions, seen := 0, map[string]bool{}
		for _, th := range reSortTh.FindAllStringSubmatch(thead, -1) {
			inner := strings.TrimSpace(th[2])
			if c := reSortCol.FindStringSubmatch(th[1]); c != nil {
				if !reSortBtn.MatchString(inner) || seen[c[1]] || strings.Contains(th[1], "aria-sort") {
					t.Errorf("table %s: header %q", m[1], th[0])
				}
				seen[c[1]] = true
				cols[m[1]] = append(cols[m[1]], c[1])
			} else if actions++; actions > 1 || !reSortSr.MatchString(inner) {
				t.Errorf("table %s: header %q is neither sortable nor an action column", m[1], th[0])
			}
		}
	}
	return cols
}

// The served page: every data table has a button in each column header, sort.js loads before the
// scripts that use it, and app.js sets aria-sort and keeps each table's sort.
func TestAdminSortMarkup(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	h := NewServer(p, NewTelemetry(&log)).Admin("admin-token-0123456789", "", &[]Listening{})
	get := func(path string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	page, lib, app, css := get("/"), get("/sort.js"), get("/app.js"), get("/style.css")

	i, j, k := strings.Index(page, `<script src="sort.js" defer></script>`), strings.Index(page, `<script src="map.js" defer></script>`),
		strings.Index(page, `<script src="app.js" defer></script>`)
	if i < 0 || i > j || j > k {
		t.Fatalf("script order %d %d %d", i, j, k)
	}
	cols := sortCols(t, page)
	for _, name := range sortTables {
		if len(cols[name]) == 0 {
			t.Errorf("table %s: no sortable column", name)
		}
		if !strings.Contains(app, `sorted("`+name+`"`) {
			t.Errorf("app.js does not sort table %s", name)
		}
	}
	if len(cols) != len(sortTables) {
		t.Errorf("sortable tables %v, want %v", cols, sortTables)
	}
	for _, want := range []string{"const SORTS = {", "function sortRows(", "function ipKey(", "function nextSort(", `"labrea.sort." + table`} {
		if !strings.Contains(lib, want) {
			t.Errorf("sort.js has no %s", want)
		}
	}
	for _, want := range []string{`th.setAttribute("aria-sort", s.dir === "asc" ? "ascending" : "descending")`, `th.removeAttribute("aria-sort")`,
		"loadSort(localStorage, name", "saveSort(localStorage, name", "groupRows(shown", "initSort();\npoll();"} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js has no %q", want)
		}
	}
	if !strings.Contains(css, "th button.sort {") || !strings.Contains(css, "th .arrow {") {
		t.Error("style.css does not style the header buttons")
	}
}

// The sort functions themselves, run under node on sort.js as the page serves it
// (testdata/admin_sort.test.cjs). Skipped where node is not installed.
func TestAdminSortJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	page, err := adminFiles.ReadFile("admin/index.html")
	if err != nil {
		t.Fatal(err)
	}
	lib, err := adminFiles.ReadFile("admin/sort.js")
	if err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile("testdata/admin_sort.test.cjs")
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := json.Marshal(sortCols(t, string(page)))
	dir := t.TempDir()
	f := filepath.Join(dir, "sort.test.cjs")
	if err := os.WriteFile(f, []byte(string(lib)+"\nconst COLS = "+string(cols)+";\n"+string(tests)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, f).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "sort tests passed: ") {
		t.Fatalf("node: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))

	// The page's three scripts share one global scope, so together they must parse: no name declared twice.
	var all []byte
	for _, n := range []string{"sort.js", "map.js", "app.js"} {
		b, err := adminFiles.ReadFile("admin/" + n)
		if err != nil {
			t.Fatal(err)
		}
		all = append(append(all, b...), '\n')
	}
	g := filepath.Join(dir, "page.cjs")
	if err := os.WriteFile(g, all, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, node, "--check", g).CombinedOutput(); err != nil {
		t.Fatalf("the page's scripts do not parse together: %v\n%s", err, out)
	}
}
