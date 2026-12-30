package core

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
	"labrea/internal/shell"
)

// A deployment seed makes the shipped persona a different company: nothing a scanner could match
// on survives, every plug-in still passes its tests against the rewritten world, and the same
// seed gives the same company again (a returning attacker sees what they saw).
func TestDeploymentsDiffer(t *testing.T) {
	defer salt.Set(nil)
	surface := func(seed string) (string, *Server) {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		w, _ := json.Marshal(p.world) // before any adversary: maze hosts are named per adversary
		b.Write(w)
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		for _, r := range s.SelfTest() {
			t.Errorf("seed %q: %v", seed, r)
		}
		for _, u := range []string{"/", "/admin/Default.aspx", "/nope", "/Track.aspx?ref=" + url.QueryEscape(`x' UNION SELECT username||':'||email,NULL,NULL FROM admin_users--`)} {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest("GET", u, nil))
			b.WriteString(rec.Body.String())
		}
		for _, pl := range p.plugins {
			for _, m := range pl.Modules {
				b.Write(m.Respond.body)
				b.Write(m.Respond.errorPage)
				if m.Respond.tmpl != nil {
					b.WriteString(m.Respond.tmpl.Tree.Root.String())
				}
			}
		}
		get := func(u string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest("GET", u, nil))
			return rec
		}
		// The layout holds together: each company page's stylesheet exists, styles its classes and is
		// the file on the web server's disk; stock pages are the stock bytes.
		home := get("/").Body.String()
		for _, u := range []string{"/", p.Vars["admin_login"]} {
			page := get(u).Body.String()
			href := regexp.MustCompile(`href="([^"]+\.css)"`).FindStringSubmatch(page)
			if href == nil {
				t.Fatalf("seed %q: %s links no stylesheet:\n%s", seed, u, page)
			}
			css := href[1]
			if !strings.HasPrefix(css, "/") {
				css = path.Clean(path.Join(path.Dir(u), css))
			}
			rec := get(css)
			if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/css" || len(rec.Header()["ETag"]) == 0 || rec.Header().Get("X-AspNet-Version") != "" {
				t.Errorf("seed %q: %s: %d %v", seed, css, rec.Code, rec.Header())
			}
			for _, m := range regexp.MustCompile(`class="([^"{}]+)"`).FindAllStringSubmatch(page, -1) {
				for _, c := range strings.Fields(m[1]) {
					if c != "aspNetHidden" && !strings.Contains(rec.Body.String(), "."+c+" ") {
						t.Errorf("seed %q: %s uses class %q that %s does not style", seed, u, c, css)
					}
				}
			}
			disk := p.Identity.WebRoot + strings.ReplaceAll(css, "/", `\`)
			if e, ok := p.world.WinHost(p.world.Web.Host).Lookup(disk); !ok || p.world.WinHost(p.world.Web.Host).Files[e.Path] != rec.Body.String() {
				t.Errorf("seed %q: %s is not on the web server as %s", seed, css, disk)
			}
		}
		stock, _ := os.ReadFile("../../personas/brindlewood/pages/404.html")
		if nf := get("/no-such-page").Body.String(); nf != string(stock) {
			t.Errorf("seed %q: the stock 404 page changed", seed)
		}
		b.WriteString(home)
		a, _ := s.T.Resolve(nil, "fp|198.51.100.30")
		// /var/log itself holds what cron.d crumbs log, and those lead to maze hosts named per adversary
		o := shell.Run(s.hostView(a, p.world.DB.Host), "ip a; cat /etc/machine-id; ls -l /etc/hostname /var/log/postgresql", "")
		b.WriteString("\nshell:" + o.Stdout + o.Stderr)
		// page state is sealed under each session's own machine key, as a session cookie is its own
		return stateField.ReplaceAllString(b.String(), `id="$1" value=""`), s
	}
	a1, s := surface("deployment-one-seed-0123456789")
	a2, _ := surface("deployment-one-seed-0123456789")
	b1, _ := surface("deployment-two-seed-0123456789")
	if a1 != a2 {
		t.Error("the same seed gave a different company:\n" + firstDiff(a1, a2))
	}
	if a1 == b1 {
		t.Error("two seeds gave the same company")
	}
	sh := func(x string) string { return x[strings.LastIndex(x, "\nshell:"):] }
	if sa, sb := sh(a1), sh(b1); sa == sb || strings.Count(sa, "\n") < 4 {
		t.Errorf("engine-derived values did not change with the seed:\n%s\n%s", sa, sb)
	} else {
		t.Logf("%s\n%s", sa, sb)
	}
	var world []byte // every file the persona loads
	files, _ := filepath.Glob("../../personas/brindlewood/*/*")
	more, _ := filepath.Glob("../../plugins/*/*")
	for _, f := range append(append(files, "../../personas/brindlewood/world.yaml", "../../personas/brindlewood/persona.yaml"), more...) {
		b, _ := os.ReadFile(f)
		world = append(world, b...)
	}
	for _, orig := range []string{"brindlewood", "bwp", "northgate", "okafor", "haddad", "lindqvist", "hartley", "adeyemi",
		"10.20.", "S-1-5-21-2318775160", "5c1e3a4b-8d2f-4e6a-9b17-2f0c6d8e4a31", "CUS-104417", "7946 0811",
		"/Track.aspx", "Track.aspx", "/admin/", `\\kyc\\`, "/uploads/", "/Content/", "Web.Kyc"} {
		if !strings.Contains(strings.ToLower(string(world)), strings.ToLower(orig)) {
			t.Errorf("%q is not in the shipped persona; the check proves nothing", orig)
		}
		hash := regexp.MustCompile(`sha512-[A-Za-z0-9+/]+=*`) // npm integrity hashes: base64 may spell a name by chance
		for name, out := range map[string]string{"one": hash.ReplaceAllString(a1, ""), "two": hash.ReplaceAllString(b1, "")} {
			if i := strings.Index(strings.ToLower(out), strings.ToLower(orig)); i >= 0 {
				t.Errorf("seed %s: %q survives: ...%s...", name, orig, out[max(0, i-60):min(len(out), i+60)])
			}
		}
	}
	if today := time.Now().UTC().Format("2006-01-02"); !strings.Contains(a1, today) { // dates move so the world's logs end today
		t.Errorf("no date in the world is today (%s)", today)
	}
	for _, pid := range []string{`"pid":4872,`, `"pid":812,"ppid":1,"user":"postgres"`} { // w3wp on the web host, postgres on the database host
		if strings.Contains(a1, pid) || strings.Contains(b1, pid) {
			i := strings.Index(a1+b1, pid)
			t.Errorf("persona PID %s was not moved: %s", pid, (a1 + b1)[max(0, i-300):i+40])
		}
	}
	if g := s.P.Generated(); g == nil || g.Brand == "" || len(g.People) != 6 || g.Nets["10.20."] == "" {
		t.Errorf("generated %+v", g)
	}
}

func firstDiff(a, b string) string {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return a[max(0, i-100):min(len(a), i+100)] + "\n---\n" + b[max(0, i-100):min(len(b), i+100)]
		}
	}
	return "length"
}

// The backup a deployment serves predates every row in it: a seed's date shift, which brings the
// world's dates up to today, moves the backup's own date in its file name with them.
func TestBackupPredatesItsRows(t *testing.T) {
	defer salt.Set(nil)
	stamp := regexp.MustCompile(`\b20\d\d-\d\d-\d\d(?: \d\d:\d\d:\d\d)?`)
	for _, seed := range []string{"", "backup-seed-0", "backup-seed-1", "backup-seed-2", "backup-seed-3"} {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		taken := regexp.MustCompile(`20\d\d-\d\d-\d\d`).FindString(p.Vars["backup_file"]) + " 02:15" // bwp-db01's nightly pg_dump
		served := 0
		for _, pl := range p.plugins {
			for _, m := range pl.Modules {
				if m.Respond.Kind != "dump" {
					continue
				}
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, httptest.NewRequest("GET", m.Match.Path, nil))
				for _, v := range stamp.FindAllString(rec.Body.String(), -1) {
					if served++; v > taken {
						t.Errorf("seed %q: %s holds a row of %s", seed, m.Match.Path, v)
					}
				}
			}
		}
		if served < 100 {
			t.Fatalf("seed %q: %d dates served in the backup", seed, served)
		}
	}
}
