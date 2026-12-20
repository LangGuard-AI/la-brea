package core

import (
	"bufio"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	b = []byte(strings.Replace(string(b), "plugins: [", "plugins: ["+strings.Join(names, ", ")+", ", 1))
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

// The Vite plug-in ships gated; its tests have to pass when an operator enables it.
func TestVitePluginWhenEnabled(t *testing.T) {
	s := loadWith(t, "vite-dev-server")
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
	s := loadWith(t, "vite-dev-server")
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
	s := loadWith(t, "vite-dev-server")
	v := s.service("vite").module("vite").Respond.Vite
	vs := v.state(&Adversary{ID: "x"})
	tok := vs.token
	vs.st.Allow = []string{"/etc/shadow"}
	vs.down = time.Now().Add(-time.Second)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if v.isDown(c1, vs) || vs.token == tok || len(vs.st.Allow) > 0 || !strings.Contains(string(vs.site["/@vite/client"].Body), `"`+vs.token+`"`) {
		t.Fatalf("not restarted: %q %q %v", tok, vs.token, vs.st.Allow)
	}
}
