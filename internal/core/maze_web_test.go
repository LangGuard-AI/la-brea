package core

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"labrea/internal/model"
	"labrea/internal/shell"
	"labrea/internal/winshell"
	"labrea/internal/world"
)

// TestMazeWeb finds a generated database host, one hop from the persona's, whose monitoring script
// calls a generated web server's internal tool, and injects a command through the tool's parameter with curl.
func TestMazeWeb(t *testing.T) {
	s := load(t)
	w := s.P.world
	for i := 0; i < 200; i++ {
		a, _ := s.T.Resolve(nil, fmt.Sprintf("fp|198.51.100.%d", i))
		root := s.T.Root(a).ID
		db := ""
		for _, n := range w.MazeNext(root, w.DB.Host) {
			if w.MazeDB(n) != nil {
				db = strings.ToLower(n)
			}
		}
		if db == "" {
			continue
		}
		a.Overlay.Reach(db)
		files, _ := w.MazeLinuxCrumbs(root, rawHost(s, db))
		var script, next string
		var site world.MazeSite
		for _, n := range w.MazeNext(root, db) {
			if st, ok := w.MazeSite(n); ok {
				for p, d := range files {
					if strings.Contains(d, "http://"+strings.ToLower(n)+st.Path+"?") && !strings.HasPrefix(p, "/etc/cron.d/") {
						script, next, site = p, strings.ToLower(n), st
					}
				}
			}
		}
		if script == "" {
			continue
		}
		run := func(cmd string) string {
			o := shell.Run(s.hostView(a, db), cmd, "")
			if len(o.Fetch) > 0 && s.fetch(context.Background(), a, db, s.hostView(a, db).Addr, o.Fetch) {
				o = shell.Run(s.hostView(a, db), cmd, "")
			}
			return o.Stdout + o.Stderr
		}
		if out := run("cat " + script); !strings.Contains(out, site.Path+"?"+site.Param+"=") {
			t.Fatalf("%s: %s", script, out)
		}
		if out := run("curl -s http://" + next + "/"); !strings.Contains(out, site.Path) {
			t.Fatalf("index of %s: %s", next, out)
		}
		u := "http://" + next + site.Path + "?" + site.Param + "=" + url.QueryEscape("127.0.0.1 & whoami & hostname")
		out := run("curl -s '" + u + "'")
		if !strings.Contains(out, `iis apppool\bwpay`) || !strings.Contains(strings.ToLower(out), next) {
			t.Fatalf("injection on %s:\n%s", next, out)
		}
		t.Logf("%s:\n%s", u, out)
		if !slices.Contains(a.Overlay.Reached(), strings.ToUpper(next)) {
			t.Fatalf("%s not reached: %v", next, a.Overlay.Reached())
		}
		if out := run("curl -s 'http://" + next + "/nope.aspx'"); !strings.Contains(out, "404") {
			t.Fatalf("404: %s", out)
		}
		// a command the engine leaves uncovered gets the model's answer, as in a WinRM shell
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"stdout\": \"Module Name  Display Name\", \"exit\": 0}"}}],"usage":{"total_tokens":900}}`))
		}))
		defer provider.Close()
		s.T.budget.ModelCalls = 1
		s.Model, _ = model.New(provider.URL+"/v1", "any-model", "k")
		u = "http://" + next + site.Path + "?" + site.Param + "=" + url.QueryEscape("127.0.0.1 & driverquery")
		if out := run("curl -s '" + u + "'"); !strings.Contains(out, "Module Name  Display Name") {
			t.Fatalf("model answer not shown:\n%s", out)
		}
		return
	}
	t.Fatal("no adversary's database host led to a generated web server's tool")
}

// TestMazeComputers lists the generated servers a session has been led to among the domain's computers.
func TestMazeComputers(t *testing.T) {
	s := load(t)
	w := s.P.world
	a, _ := s.T.Resolve(nil, "fp|198.51.100.7")
	o := winshell.Run(s.winRunView(a, w.Web.Host), `net group "Domain Computers" /domain`, s.tools())
	for _, n := range w.MazeNext(s.T.Root(a).ID, w.Web.Host) {
		if w.MazeHost(n) != nil && !strings.Contains(o.Stdout, strings.ToUpper(n)+"$") {
			t.Fatalf("%s missing:\n%s", n, o.Stdout)
		}
	}
	if !strings.Contains(o.Stdout, strings.ToUpper(w.Web.Host)+"$") {
		t.Fatalf("own host missing:\n%s", o.Stdout)
	}
	t.Log(o.Stdout)
}
