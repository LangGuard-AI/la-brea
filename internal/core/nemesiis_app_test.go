package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/sandbox"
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

// Any request the session sends to the site keeps its app pool alive, not only the injected ones;
// a pool already idle past the time-out recycles on such a request, and the next injected one says so.
func TestNemesIISIdleSiteRequests(t *testing.T) {
	n := newNemTest(t)
	read := []string{`HttpContext.Current.Response.Write(HttpRuntime.Cache("k"))`}
	n.send("GET", "lab-idle", nil, false, []string{`HttpRuntime.Cache("k")="v"`})
	age := func(d time.Duration) { // the session's last request to the site was d earlier
		st := &n.s.root().apps
		st.mu.Lock()
		defer st.mu.Unlock()
		for _, x := range st.m {
			x.mu.Lock()
			x.last = x.last.Add(-d)
			x.mu.Unlock()
		}
	}
	page := func() {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("User-Agent", "lab-idle")
		n.s.handle(httptest.NewRecorder(), req)
	}
	age(15 * time.Minute)
	page()
	age(10 * time.Minute) // 25 minutes after the injected request, 10 after the page
	if r := n.send("GET", "lab-idle", nil, false, read); r.Body.String() != "v" || n.last("nemesiis", "lab-idle")["recycled"] != nil {
		t.Errorf("kept alive: %q %v", r.Body, n.last("nemesiis", "lab-idle"))
	}
	age(25 * time.Minute)
	page()
	if r := n.send("GET", "lab-idle", nil, false, read); r.Body.String() != "" || n.last("nemesiis", "lab-idle")["recycled"] != true {
		t.Errorf("recycled on the page: %q %v", r.Body, n.last("nemesiis", "lab-idle"))
	}
}

// The first event a request logs after the pool recycled says so, whatever it is: the 404 of a
// missing page, or an engine error. Later events of the session do not.
func TestNemesIISRecycleFirstEvent(t *testing.T) {
	n := newNemTest(t)
	n.nemIdle(t, time.Millisecond)
	n.send("GET", "lab-rc", nil, false, []string{`HttpRuntime.Cache("k")="v"`})
	time.Sleep(5 * time.Millisecond)
	miss := func() map[string]any {
		req := httptest.NewRequest("GET", "/(S(ab12cd34ef56gh78))"+strings.Repeat("/...", 8)+"/Windows/WinSxS/none/default.aspx", nil)
		req.Header.Set("User-Agent", "lab-rc")
		rec := httptest.NewRecorder()
		if n.s.handle(rec, req); rec.Code != 404 {
			t.Fatalf("missing page: %d", rec.Code)
		}
		return n.last("nemesiis", "lab-rc")
	}
	if ev := miss(); ev["injected"] != false || ev["recycled"] != true {
		t.Errorf("404 after the recycle: %v", ev)
	}
	n.nemIdle2(t, time.Hour)
	if ev := miss(); ev["recycled"] != nil {
		t.Errorf("404 again: %v", ev)
	}
	if n.send("GET", "lab-rc", nil, false, []string{`Response.Write("x")`}); n.last("nemesiis", "lab-rc")["recycled"] != nil {
		t.Errorf("injected after the 404: %v", n.last("nemesiis", "lab-rc"))
	}
	// an engine that fails: the engine error carries it
	n.nemIdle2(t, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	closed, err := sandbox.Start(1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close() // a call waits its time-out for a child, then fails busy
	n.s.Pool = closed
	if r := n.send("GET", "lab-rc", nil, false, []string{`Response.Write("x")`}); r.Code != 500 {
		t.Errorf("failed engine: %d", r.Code)
	}
	var errs []map[string]any
	for _, ev := range n.events("engine_error") {
		if ev["engine"] == "vbinject" {
			errs = append(errs, ev)
		}
	}
	if len(errs) != 1 || errs[0]["recycled"] != true {
		t.Errorf("engine errors: %v", errs)
	}
}

// nemIdle2 sets the NemesIIS module's app pool idle time-out again.
func (n *nemTest) nemIdle2(t *testing.T, d time.Duration) {
	t.Helper()
	for _, pl := range n.s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "vbinject" {
				m.Respond.idle = d
			}
		}
	}
}

// Request body bytes stored in the cache load in a later request: the load names the key and has
// the body's hash and kind, and the call on what it made is logged. Nothing runs.
func TestNemesIISCacheBodyLoad(t *testing.T) {
	n := newNemTest(t)
	asm := nemPE(0x8664, true, "")
	sum := sha256.Sum256(asm)
	sha := hex.EncodeToString(sum[:])
	store := []string{`HttpRuntime.Cache("pb")=HttpContext.Current.Request.BinaryRead(HttpContext.Current.Request.ContentLength)`, `HttpContext.Current.Response.Write("B_OK")`}
	if r := n.send("POST", "lab-cbody", asm, false, store, "Content-Type", "application/octet-stream"); r.Code != 200 || r.Body.String() != "B_OK" {
		t.Fatalf("store: %d %q", r.Code, r.Body)
	}
	load := []string{`Dim a=Reflection.Assembly.Load(HttpRuntime.Cache("pb"))`, `a.CreateInstance("Lab.Agent")`, `HttpContext.Current.Response.Write("Q_OK")`}
	if r := n.send("GET", "lab-cbody", nil, false, load); r.Code != 200 || r.Body.String() != "Q_OK" {
		t.Fatalf("load: %d %q", r.Code, r.Body)
	}
	ev := n.last("nemesiis", "lab-cbody")
	if l := nemOneLoad(ev); l["cache"] != "pb" || l["sha256"] != sha || l["kind"] != "pe" || l["dotnet"] != true || l["ok"] != true || l["size"] != float64(len(asm)) {
		t.Errorf("loads: %v", ev["loads"])
	}
	var call map[string]any
	if inv, _ := ev["invokes"].([]any); len(inv) == 1 {
		call, _ = inv[0].(map[string]any)
	}
	if call["call"] != "CreateInstance(Lab.Agent)" || call["sha256"] != sha {
		t.Errorf("invokes: %v", ev["invokes"])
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
