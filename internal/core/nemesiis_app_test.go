package core

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// nemIdle sets the NemesIIS module's app pool idle time-out, after checking it is IIS's default.
func (n *nemTest) nemIdle(t *testing.T, d time.Duration) {
	t.Helper()
	for _, pl := range n.s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "vbinject" {
				if m.Respond.idle != 20*time.Minute {
					t.Fatalf("idle time-out %v, want IIS's 20m", m.Respond.idle)
				}
				m.Respond.idle = d
			}
		}
	}
}

// The site's app domain is the session's: HttpRuntime.Cache carries a value from one request to the
// next, another session does not see it, and once the session was idle past the time-out the app
// pool has recycled and the cache is empty.
func TestNemesIISAppDomain(t *testing.T) {
	n := newNemTest(t)
	store := []string{`HttpRuntime.Cache("qin")=HttpContext.Current.Request.Form("d")`, `HttpContext.Current.Response.Write("Q_SUB")`}
	read := []string{"Dim r=HttpContext.Current.Response", `r.Write(CType(HttpRuntime.Cache(HttpContext.Current.Request.Headers("X-K")),String))`}
	if r := n.send("POST", "lab-app", []byte("d=whoami"), false, store, "Content-Type", "application/x-www-form-urlencoded"); r.Body.String() != "Q_SUB" {
		t.Fatalf("store: %d %q", r.Code, r.Body)
	}
	if r := n.send("GET", "lab-app", nil, false, read, "X-K", "qin"); r.Body.String() != "whoami" {
		t.Fatalf("read: %d %q", r.Code, r.Body)
	}
	ev := n.last("nemesiis", "lab-app")
	if in, _ := ev["inputs"].(map[string]any); len(in) != 1 || in["header:x-k"] != "qin" || ev["recycled"] != nil {
		t.Errorf("event: %v", ev)
	}
	if r := n.send("GET", "lab-other", nil, false, read, "X-K", "qin"); r.Code != 200 || r.Body.String() != "" {
		t.Errorf("another session: %d %q", r.Code, r.Body)
	}
	n.nemIdle(t, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if r := n.send("GET", "lab-app", nil, false, read, "X-K", "qin"); r.Body.String() != "" {
		t.Errorf("after the idle time-out: %q", r.Body)
	}
	if ev := n.last("nemesiis", "lab-app"); ev["recycled"] != true {
		t.Errorf("not recycled: %v", ev)
	}
}

// A built page's Shared Sub New runs once per app domain: after a recycle it runs again from the
// assembly built before, so no compiler runs.
func TestNemesIISRecycleRunsInitialiser(t *testing.T) {
	n := newNemTest(t)
	frame := []string{",1)", "#If P=0", "End Sub", "Shared Sub New", `HttpContext.Current.Response.Write("init")`, "End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf"}
	compiles := func() int {
		adv := n.last("nemesiis", "lab-init")["adversary"]
		k := 0
		for _, ev := range n.events("edr") {
			if img, _ := ev["image"].(string); ev["adversary"] == adv && strings.HasSuffix(img, `\vbc.exe`) {
				k++
			}
		}
		return k
	}
	if r := n.send("GET", "lab-init", nil, false, frame); r.Body.String() != "init" || compiles() != 1 {
		t.Fatalf("first: %q, %d compiles", r.Body, compiles())
	}
	if r := n.send("GET", "lab-init", nil, false, frame); r.Body.String() != "" || n.last("nemesiis", "lab-init")["cached"] != true {
		t.Fatalf("again: %q %v", r.Body, n.last("nemesiis", "lab-init"))
	}
	n.nemIdle(t, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	r := n.send("GET", "lab-init", nil, false, frame)
	if ev := n.last("nemesiis", "lab-init"); r.Body.String() != "init" || ev["cached"] != false || ev["recycled"] != true || compiles() != 1 {
		t.Errorf("recycled: %q %v, %d compiles", r.Body, ev, compiles())
	}
}

// idle_timeout is a Go duration: empty is IIS's 20m, 0 turns recycling off, a negative or
// unreadable value is refused.
func TestNemesIISIdleTimeoutConfig(t *testing.T) {
	n := newNemTest(t)
	found := false
	for _, pl := range n.s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind != "vbinject" {
				continue
			}
			found = true
			for v, want := range map[string]time.Duration{"": 20 * time.Minute, "0": 0, "45m": 45 * time.Minute} {
				m.Respond.IdleTimeout = v
				if err := m.prepare(n.s.P); err != nil || m.Respond.idle != want {
					t.Errorf("%q: %v, idle %v", v, err, m.Respond.idle)
				}
			}
			for _, v := range []string{"-1m", "soon"} {
				m.Respond.IdleTimeout = v
				if err := m.prepare(n.s.P); err == nil {
					t.Errorf("%q accepted", v)
				}
			}
		}
	}
	if !found {
		t.Fatal("no vbinject module")
	}
}

// The header and cookie values the code reads are logged in clear and give their indicators; a
// header it does not read gives none.
func TestNemesIISInputIntel(t *testing.T) {
	n := newNemTest(t)
	code := []string{`Dim v=HttpContext.Current.Request.Headers("X-A")`, `Dim w=HttpContext.Current.Request.Cookies("k")`, `HttpContext.Current.Response.Write("ok")`}
	n.send("GET", "lab-input", nil, false, code, "X-A", "fetch http://203.0.113.21/a", "X-B", "http://203.0.113.23/c", "Cookie", "k=http://198.51.100.22/b")
	ev := n.last("nemesiis", "lab-input")
	if in, _ := ev["inputs"].(map[string]any); len(in) != 2 || in["header:x-a"] != "fetch http://203.0.113.21/a" || in["cookie:k"] != "http://198.51.100.22/b" {
		t.Errorf("inputs: %v", ev["inputs"])
	}
	if !n.ioc("url", "http://203.0.113.21/") || !n.ioc("url", "http://198.51.100.22/") || n.ioc("url", "http://203.0.113.23/") {
		t.Errorf("iocs: %v", n.events("ioc"))
	}
}

// VB's Shell gives the started program's PID, and the program stays in the session's process table.
func TestNemesIISShellPID(t *testing.T) {
	n := newNemTest(t)
	r := n.send("GET", "lab-shell", nil, false, []string{`HttpContext.Current.Response.Write(Shell("cmd /c ping -n 30 192.0.2.5"))`})
	pid, err := strconv.Atoi(r.Body.String())
	if err != nil || pid <= 0 {
		t.Fatalf("shell: %d %q", r.Code, r.Body)
	}
	r = n.send("GET", "lab-shell", nil, false, []string{`HttpContext.Current.Response.Write(CreateObject("WScript.Shell").Exec("tasklist").StdOut.ReadAll())`})
	if !regexp.MustCompile(`(?m)^cmd\.exe +` + strconv.Itoa(pid) + ` `).MatchString(r.Body.String()) {
		t.Errorf("tasklist:\n%s", r.Body)
	}
}
