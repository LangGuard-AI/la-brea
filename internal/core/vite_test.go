package core

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"labrea/internal/vite"
)

// loadWith is the shipped persona with more plug-ins enabled: ones that ship gated, or test
// fixtures (testdata/plugins).
func loadWith(t *testing.T, names ...string) *Server {
	t.Helper()
	p, err := LoadPersona(personaWith(t, names...))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool = pool
	return s
}

// personaWith is a copy of the shipped persona with more plug-ins enabled, and a plug-in folder
// holding the shipped plug-ins and the test fixtures.
func personaWith(t testing.TB, names ...string) (persona, plugins string) {
	t.Helper()
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "brindlewood")
	if err := os.CopyFS(dir, os.DirFS("../../personas/brindlewood")); err != nil {
		t.Fatal(err)
	}
	persona = filepath.Join(dir, "persona.yaml")
	b, _ := os.ReadFile(persona)
	list := regexp.MustCompile(`(?m)^plugins: \[([^\]]*)\]`).FindSubmatch(b)
	var add []string
	for _, n := range names { // the shipped list may hold it already (worlds does)
		if list == nil || !strings.Contains(", "+string(list[1])+", ", ", "+n+", ") {
			add = append(add, n)
		}
	}
	if len(add) > 0 {
		b = []byte(strings.Replace(string(b), "plugins: [", "plugins: ["+strings.Join(add, ", ")+", ", 1))
	}
	os.WriteFile(persona, b, 0o644)
	plugins = filepath.Join(tmp, "plugins")
	os.Mkdir(plugins, 0o755)
	for _, from := range []string{"../../plugins", "testdata/plugins"} {
		ents, _ := os.ReadDir(from)
		for _, e := range ents {
			abs, _ := filepath.Abs(filepath.Join(from, e.Name()))
			if err := os.Symlink(abs, filepath.Join(plugins, e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	return persona, plugins
}

// The Vite plug-in's tests pass in the shipped persona.
func TestVitePluginWhenEnabled(t *testing.T) {
	s := load(t)
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	w := s.P.world
	if h := w.Host("bwp-fe-dev01"); h == nil || !strings.Contains(h.Files["/home/azureuser/merchant-dashboard/src/App.jsx"], "export default") {
		t.Fatal("the dev host or its project is missing")
	}
	// recorded files git would drop: node_modules (the project's .gitignore) and .git (its own tree)
	for _, f := range []string{"node_modules/vite/package.json", "node_modules/.vite/deps/_metadata.json", ".git/config"} {
		if w.Host("bwp-fe-dev01").Files["/home/azureuser/merchant-dashboard/"+f] == "" {
			t.Fatal("the planted project lacks " + f)
		}
	}
	if !strings.Contains(w.Host("bwp-db01").Files["/etc/postgresql/16/main/pg_hba.conf"], "10.20.5.24/32") {
		t.Fatal("no crumb on bwp-db01")
	}
	if w.Host("bwp-db01").Peers["bwp-fe-dev01"] != "10.20.5.24" {
		t.Fatal("bwp-db01 does not know the dev host")
	}
}

// A real connection: keep-alive, a crash resets the connection and the server stays down.
func TestViteListener(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	for _, p := range []string{"/src/api.js", "/nope.js"} {
		c.Write([]byte("GET " + p + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\n\r\n"))
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(p, err)
		}
		res.Body.Close()
		if res.Header.Get("Keep-Alive") != "timeout=5" {
			t.Fatalf("%s: %v", p, res.Header)
		}
	}
	c.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: " + strings.Repeat("a", 17<<10) + "\r\n\r\n"))
	if b, _ := br.ReadString('\n'); b != "HTTP/1.1 431 Request Header Fields Too Large\r\n" {
		t.Fatalf("got %q", b)
	}
	// /etc/shadow allowed, then read: the readable check fails and Node's process dies
	get := func(p string) (string, error) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		c.Write([]byte("GET " + p + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n"))
		b, err := bufio.NewReader(c).ReadString('\n')
		return b, err
	}
	if l, err := get("/@id/__vite-browser-external:x$%7Bimport(%22/etc/shadow%22)%7D"); err != nil || !strings.Contains(l, " 200 ") {
		t.Fatal(l, err)
	}
	if l, err := get("/@fs/etc/shadow?raw"); err == nil {
		t.Fatalf("the crash answered %q", l)
	}
	if l, err := get("/"); err == nil {
		t.Fatalf("down, but answered %q", l)
	}
}

// After the downtime the developer starts it again: a new token, nothing allowed.
func TestViteRestart(t *testing.T) {
	s := load(t)
	v := s.service("vite").module("vite").Respond.Vite
	vs := v.state(&Adversary{ID: "x"})
	tok := vs.token
	vs.st.Allow = []string{"/etc/shadow"}
	vs.down = time.Now().Add(-time.Second)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if v.isDown(c1, vs, nil) || vs.token == tok || len(vs.st.Allow) > 0 || !strings.Contains(string(vs.site["/@vite/client"].Body), `"`+vs.token+`"`) {
		t.Fatalf("not restarted: %q %q %v", tok, vs.token, vs.st.Allow)
	}
}

// The global data of all sessions shares one budget: with no room left a payload's global write
// gets the "not static" error; a restart gives the session's share back.
func TestViteGlobalBudget(t *testing.T) {
	saved := viteGlobals
	defer func() { viteGlobals = saved }()
	viteGlobals = &globalBudget{max: 100} // less than the bot's chunk 0
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	b, err := os.ReadFile("../vite/testdata/payloads-20261224/1.uri")
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		c.Write([]byte("GET " + strings.TrimSpace(string(b)) + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n"))
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return string(body)
	}
	used := func() int {
		viteGlobals.mu.Lock()
		defer viteGlobals.mu.Unlock()
		return viteGlobals.used
	}
	// no room for one name (its bytes and vite's per-name overhead)
	if r := get(); !strings.Contains(r, "the value is not static") || used() > 100 {
		t.Fatalf("no room: %d bytes, %.300s", used(), r)
	}
	viteGlobals.mu.Lock()
	viteGlobals.max = 1 << 20
	viteGlobals.mu.Unlock()
	if r := get(); !strings.Contains(r, "RCE_B64:QzA=") {
		t.Fatalf("room: %.300s", r)
	}
	v := s.service("vite").module("vite").Respond.Vite
	var vs *viteState
	v.states.Range(func(_, x any) bool {
		vs = x.(*viteState)
		return false
	})
	vs.Lock()
	defer vs.Unlock()
	if n := used(); n < 500 || n != vs.held || n != vite.GlobalCost(vs.st) {
		t.Fatalf("used %d, held %d, state %d", n, vs.held, vite.GlobalCost(vs.st))
	}
	if v.start(vs); used() != 0 || vs.held != 0 || len(vs.st.Globals) != 0 {
		t.Fatalf("restart: used %d, held %d, %v", used(), vs.held, vs.st.Globals)
	}
}

// A request that waits for a sandbox worker holds no global budget: it takes its room only when
// it has a worker. Many sessions in the queue do not use up the budget of the others.
func TestViteBudgetWhileQueued(t *testing.T) {
	saved := viteGlobals
	defer func() { viteGlobals = saved }()
	viteGlobals = &globalBudget{max: 16 << 20}
	used := func() int {
		viteGlobals.mu.Lock()
		defer viteGlobals.mu.Unlock()
		return viteGlobals.used
	}
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	b, err := os.ReadFile("../vite/testdata/payloads-20261224/1.uri")
	if err != nil {
		t.Fatal(err)
	}
	// hold both workers of the pool: Pool.Call makes a late request when it has a worker
	release := make(chan struct{})
	var taken, done sync.WaitGroup
	for range 2 {
		taken.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			var res map[string]any
			pool.Call("selfcheck", lateRequest(func() any { taken.Done(); <-release; return nil }), &res)
		}()
	}
	taken.Wait()
	reply := make(chan string, 1)
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			reply <- err.Error()
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		c.Write([]byte("GET " + strings.TrimSpace(string(b)) + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n"))
		body, _ := io.ReadAll(c)
		reply <- string(body)
	}()
	time.Sleep(500 * time.Millisecond) // the request is in the queue
	if n := used(); n != 0 {
		t.Errorf("a request in the queue holds %d of the budget", n)
	}
	close(release)
	done.Wait()
	if r := <-reply; !strings.Contains(r, "RCE_B64:QzA=") {
		t.Fatalf("reply: %.300s", r)
	}
	if n := used(); n == 0 || n > vite.MaxGlobalCost {
		t.Errorf("after the request: %d of the budget", n)
	}
}

// viteChunk is the bot's request of 2026-12-24 (1.uri) with code as its Function body; "" is the
// real request.
func viteChunk(t *testing.T, code string) string {
	t.Helper()
	b, err := os.ReadFile("../vite/testdata/payloads-20261224/1.uri")
	if err != nil {
		t.Fatal(err)
	}
	real := strings.TrimSpace(string(b))
	if code == "" {
		return real
	}
	re := regexp.MustCompile(`Buffer\.from\(%22[A-Za-z0-9_-]+%22,%22base64url%22\)`)
	return re.ReplaceAllLiteralString(real, "Buffer.from(%22"+base64.RawURLEncoding.EncodeToString([]byte(code))+"%22,%22base64url%22)")
}

// viteDo sends one request for uri to s's dev server as adversary a, on a pipe. It answers the
// status line and the body, or "" when the server hung up.
func viteDo(t *testing.T, s *Server, a *Adversary, uri string) string {
	t.Helper()
	c, sc := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sc.Close()
		s.viteConn(sc, a, "192.0.2.1", "", s.service("vite").module("vite"))
	}()
	defer func() { c.Close(); <-done }()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := c.Write([]byte("GET " + uri + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n")); err != nil {
		return ""
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.Status + "\n" + string(b)
}

// When the sandbox engine fails (busy, timed out, crashed), the request hangs up as a wedged dev
// server's would, but the process keeps its state: the chunks uploaded before are still there.
func TestViteEngineFailKeepsState(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "ua:x|192.0.2.81")
	if r := viteDo(t, s, a, viteChunk(t, "")); !strings.Contains(r, "RCE_B64:QzA=") {
		t.Fatalf("chunk 0: %.300s", r)
	}
	if r := viteDo(t, s, a, viteChunk(t, `globalThis._pc[1]="b";return"C1"`)); !strings.Contains(r, "RCE_B64:QzE=") {
		t.Fatalf("chunk 1: %.300s", r)
	}
	s.Pool = nil // the path of a Pool.Call error
	if r := viteDo(t, s, a, viteChunk(t, `globalThis._pc[2]="c";return"C2"`)); r != "" {
		t.Fatalf("a failed engine answered %.300s", r)
	}
	s.Pool = pool
	if r := viteDo(t, s, a, viteChunk(t, `globalThis._pc[2]="c";return"C2"`)); !strings.Contains(r, "RCE_B64:QzI=") {
		t.Fatalf("chunk 2 after the failure: %.300s", r)
	}
}

// A session keeps its global data while it sends requests. When the budget has no room for a new
// session's request, the sessions idle for viteIdle are reclaimed (their dev servers start again)
// and the request gets the room; a session in use is not reclaimed. An evicted world's sessions
// give their share back.
func TestViteReclaim(t *testing.T) {
	saved := viteGlobals
	defer func() { viteGlobals = saved }()
	viteGlobals = &globalBudget{max: 16 << 20}
	used := func() int {
		viteGlobals.mu.Lock()
		defer viteGlobals.mu.Unlock()
		return viteGlobals.used
	}
	s := load(t)
	s.NoDelay = true
	a1, _ := s.T.Resolve(nil, "ua:x|192.0.2.82")
	a2, _ := s.T.Resolve(nil, "ua:x|192.0.2.83")
	if r := viteDo(t, s, a1, viteChunk(t, "")); !strings.Contains(r, "RCE_B64:QzA=") {
		t.Fatalf("a1: %.300s", r)
	}
	vs1 := s.service("vite").module("vite").Respond.Vite.state(a1)
	vs1.Lock()
	tok := vs1.token
	vs1.Unlock()
	one := used()
	viteGlobals.mu.Lock()
	viteGlobals.max = one + 100 // room for one upload, not two
	viteGlobals.mu.Unlock()
	if r := viteDo(t, s, a2, viteChunk(t, "")); !strings.Contains(r, "the value is not static") {
		t.Fatalf("a2 while a1 is in use: %.300s", r)
	}
	viteGlobals.mu.Lock()
	viteGlobals.holders[vs1] = time.Now().Add(-viteIdle) // a1 left, or the tracker forgot it
	viteGlobals.mu.Unlock()
	if r := viteDo(t, s, a2, viteChunk(t, "")); !strings.Contains(r, "RCE_B64:QzA=") {
		t.Fatalf("a2 after a1 went idle: %.300s", r)
	}
	vs1.Lock()
	if len(vs1.st.Globals) != 0 || vs1.held != 0 || vs1.token == tok || used() != one {
		t.Errorf("a1 not reclaimed: globals %v, held %d, used %d, want %d", vs1.st.Globals, vs1.held, used(), one)
	}
	vs1.Unlock()

	w := newWorlds(s)
	w.max = 1
	w.loaded["x"] = &loadedWorld{srv: s}
	w.mu.Lock()
	w.evict()
	w.mu.Unlock()
	for i := 0; i < 400 && used() != 0; i++ { // the release runs on its own
		time.Sleep(5 * time.Millisecond)
	}
	viteGlobals.mu.Lock()
	defer viteGlobals.mu.Unlock()
	if viteGlobals.used != 0 || len(viteGlobals.holders) != 0 {
		t.Errorf("after the world's eviction: used %d, %d sessions hold a share", viteGlobals.used, len(viteGlobals.holders))
	}
}

// HMR clients: an error is pushed to them; a write to .env restarts the server (they are dropped,
// the token changes); process.exit takes it down.
func TestViteHMR(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	enc := strings.NewReplacer("{", "%7B", "}", "%7D", `"`, "%22", "`", "%60", " ", "%20", `\`, "%5C")
	send := func(raw string) (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		c.Write([]byte(raw))
		return c, bufio.NewReader(c)
	}
	get := func(p string) string {
		c, br := send("GET " + enc.Replace(p) + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nAccept: */*\r\nSec-Fetch-Dest: script\r\nConnection: close\r\n\r\n")
		defer c.Close()
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			return ""
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.Status + "\n" + string(b)
	}
	token := func() string {
		m := regexp.MustCompile(`wsToken = "([^"]+)"`).FindStringSubmatch(get("/@vite/client"))
		if m == nil {
			t.Fatal("no token in /@vite/client")
		}
		return m[1]
	}
	hmr := func(tok string) (net.Conn, *bufio.Reader) {
		c, br := send("GET /?token=" + tok + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: vite-hmr\r\n\r\n")
		if l, _ := br.ReadString('\n'); !strings.Contains(l, " 101 ") {
			t.Fatalf("no upgrade: %q", l)
		}
		for l, _ := br.ReadString('\n'); l != "\r\n"; l, _ = br.ReadString('\n') {
		}
		return c, br
	}
	ext := "/@id/__vite-browser-external:x${import.meta.glob(\"/src/*.js\",{query:%s})}"
	tok := token()
	c, br := hmr(tok)
	defer c.Close()
	if st := get(fmt.Sprintf(ext, "5")); !strings.HasPrefix(st, "500 ") {
		t.Fatalf("the glob did not fail: %.200s", st)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64<<10)
	n, _ := io.ReadAtLeast(br, buf, 1)
	for n < len(buf) && !strings.Contains(string(buf[:n]), "got number") {
		m, err := br.Read(buf[n:])
		if err != nil {
			break
		}
		n += m
	}
	if !strings.Contains(string(buf[:n]), `{"type":"error","err":{"message":"Expected glob option \"query\" to be of type object or string, but got number"`) {
		t.Fatalf("no error pushed: %q", buf[:n])
	}
	write := "Function`return process.getBuiltinModule(\"fs\").appendFileSync(\"/home/azureuser/merchant-dashboard/.env\",\"%23 x\\\\n\")```"
	get(fmt.Sprintf(ext, write))
	if _, err := io.ReadAll(br); err != nil {
		t.Fatalf("the restart did not drop the HMR client: %v", err)
	}
	if token() == tok {
		t.Fatal("the restart kept the token")
	}
	get(fmt.Sprintf(ext, "Function`return process.exit()```"))
	if st := get("/"); st != "" {
		t.Fatalf("exited, but answered %.100s", st)
	}
}
