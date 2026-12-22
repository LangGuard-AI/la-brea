package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// A plug-in's http service answers its vhost on the web listener entirely as itself, its own
// address (-plugin-listen, with TLS) and an ssh tunnel to its host's port; the rest stays IIS's.
func TestPluginService(t *testing.T) {
	s := loadWith(t, "newsroom")
	var tel bytes.Buffer
	s.Tel, s.NoDelay = NewTelemetry(&tel), true
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	dom := strings.ToLower(s.P.world.Domain)
	news := "newsroom." + dom
	notFound, _ := os.ReadFile("testdata/plugins/newsroom/404.html")
	get := func(host, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Host, req.RemoteAddr = host, "192.0.2.50:40000"
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	for _, h := range []string{news, strings.ToUpper(news) + ":443", news + "."} {
		r := get(h, "/")
		if r.Code != 200 || !strings.Contains(r.Body.String(), "Newsroom") || r.Header().Get("Server") != "nginx/1.18.0 (Ubuntu)" ||
			r.Header().Get("Set-Cookie") != "" || r.Header().Get("X-Frame-Options") != "" || r.Header().Get("Cache-Control") != "" {
			t.Fatalf("%s: %d %v %q", h, r.Code, r.Header(), r.Body)
		}
	}
	if r := get(news, "/Default.aspx"); r.Code != 404 || r.Body.String() != string(notFound) || r.Header().Get("Server") != "nginx/1.18.0 (Ubuntu)" || r.Header().Get("Content-Type") != "text/html" {
		t.Fatalf("the service's own 404: %d %v %q", r.Code, r.Header(), r.Body)
	}
	for _, h := range []string{dom, "www." + dom, "203.0.113.9", "203.0.113.9:443", "", "newsroom.other.test"} {
		if r := get(h, "/nope.aspx"); r.Code != 404 || r.Header().Get("Server") != "Microsoft-IIS/10.0" || r.Body.String() == string(notFound) {
			t.Fatalf("%q is the IIS site's: %d %v", h, r.Code, r.Header())
		}
	}
	if !strings.Contains(tel.String(), `"vhost":"`+news+`"`) || strings.Count(tel.String(), `"vhost"`) != 4 {
		t.Fatalf("telemetry: %s", tel.String())
	}
	// every spelling of its Host is one place on the status page's map: the service's
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = news
	want := Place{Node: "svc:" + svcName(s.vhost(req).Name), Zone: "edge"}
	var vh []Hop
	for _, v := range s.T.Snapshot() {
		hops, _, _ := s.Tel.Path(v.ID)
		for _, h := range hops {
			if h.Kind == "vhost" {
				vh = append(vh, h)
			}
		}
	}
	if p := s.place("", "vhost", strings.ToUpper(news)+".:8080"); len(vh) != 1 || vh[0].Node != news || vh[0].N != 4 || p != want {
		t.Fatalf("vhost hops %+v, place %+v, want %+v", vh, p, want)
	}

	// its own address, over TLS when given a cert
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	cfg := s.TLSConfig()
	cfg.Certificates = ts.TLS.Certificates
	cli := ts.Client()
	ts.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("newsroom", tls.NewListener(ln, cfg))
	res, err := cli.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(b), "Newsroom") || res.Header.Get("Server") != "nginx/1.18.0 (Ubuntu)" {
		t.Fatalf("-plugin-listen: %d %v", res.StatusCode, res.Header)
	}
	if err := s.ServePlugin("nope", ln); err == nil {
		t.Fatal("an unknown service served")
	}

	// an ssh tunnel to the host's port
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	go s.ServeSSH(sl, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.92")
	sc, err := ssh.Dial("tcp", sl.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	c, err := sc.Dial("tcp", "bwp-news01:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET /missing HTTP/1.1\r\nHost: bwp-news01\r\n\r\n"))
	res, err = http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 404 || res.Header.Get("Server") != "nginx/1.18.0 (Ubuntu)" {
		t.Fatalf("tunnel: %d %v", res.StatusCode, res.Header)
	}
}

// Services, their names and vhosts are checked at load; -plugin-listen's pairs too.
func TestServiceValidation(t *testing.T) {
	s := loadWith(t, "newsroom")
	p := s.P
	base := func() *Service {
		return &Service{Name: "press", Engine: "http", Host: "bwp-news01", Ports: []int{80}, VHosts: []string{"press." + p.world.Domain}}
	}
	for what, f := range map[string]func(*Service){
		"name":          func(v *Service) { v.Name = "Press_Site" },
		"core listener": func(v *Service) { v.Name = "winrm" },
		"engine":        func(v *Service) { v.Engine = "ldapx" },
		"host":          func(v *Service) { v.Host = "bwp-nope01" },
		"port":          func(v *Service) { v.Ports = []int{0} },
		"no port":       func(v *Service) { v.Ports = nil },
		"vhost":         func(v *Service) { v.VHosts = []string{"press.example.org"} },
		"apex":          func(v *Service) { v.VHosts = []string{p.world.Domain} },
		"raw vhost":     func(v *Service) { v.Engine = "vite" },
	} {
		v := base()
		f(v)
		if err := (&Plugin{dir: "x", Services: []*Service{v}}).prepareServices(p); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if err := (&Plugin{dir: "x", Services: []*Service{base()}}).prepareServices(p); err != nil {
		t.Fatal(err)
	}
	if err := (&Plugin{dir: "x", Services: []*Service{base(), base()}}).prepareServices(p); err == nil {
		t.Error("two services named alike in one plug-in")
	}
	a, b := &Plugin{Name: "a", Services: []*Service{base()}}, &Plugin{Name: "b", Services: []*Service{base()}}
	if checkServices([]*Plugin{a, b}) == nil {
		t.Error("two plug-ins with one service name")
	}
	b.Services[0].Name = "other"
	if checkServices([]*Plugin{a, b}) == nil {
		t.Error("two plug-ins with one vhost")
	}
	b.Services[0].VHosts = nil
	if err := checkServices([]*Plugin{a, b}); err != nil {
		t.Error(err)
	}
	if m, err := ParsePairs("vite=:5173, newsroom=127.0.0.1:8080"); err != nil || m["vite"] != ":5173" || m["newsroom"] != "127.0.0.1:8080" {
		t.Fatal(m, err)
	}
	for _, bad := range []string{"vite", "vite=", "=:1", "Vite=:1", "vite=:1,vite=:2"} {
		if _, err := ParsePairs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// a plug-in's public name needs a world host and a name of its own
	for _, c := range []struct{ from, to string }{{"public:\n  - {name: newsroom, host: bwp-news01}", "public:\n  - {name: newsroom, host: bwp-nope01}"},
		{"public:\n  - {name: newsroom, host: bwp-news01}", "public:\n  - {name: \"@\", host: bwp-news01}"},
		{"vhosts: [newsroom.brindlewoodpay.example]", "vhosts: [newsroom.example.org]"},
		{"match: {listener: newsroom,", "match: {listener: press,"}} {
		persona, plugins := personaWith(t, "newsroom")
		dir := filepath.Join(plugins, "newsroom")
		os.Remove(dir)
		os.CopyFS(dir, os.DirFS("testdata/plugins/newsroom"))
		f := filepath.Join(dir, "plugin.yaml")
		y, _ := os.ReadFile(f)
		if !bytes.Contains(y, []byte(c.from)) {
			t.Fatal(c.from)
		}
		os.WriteFile(f, bytes.Replace(y, []byte(c.from), []byte(c.to), 1), 0o644)
		if _, err := LoadPersona(persona, plugins); err == nil {
			t.Errorf("%q loaded", c.to)
		}
	}
}

// A plug-in's public name is published (-dns-records) and given the public address outside;
// inside, it resolves to the host that serves it.
func TestPluginPublicName(t *testing.T) {
	s := loadWith(t, "newsroom")
	w := s.P.world
	news := "newsroom." + strings.ToLower(w.Domain)
	if z := s.P.PublicZone("198.51.100.7"); !strings.Contains(z, "\nnewsroom                 3600   IN  A     198.51.100.7\n") {
		t.Fatalf("-dns-records:\n%s", z)
	}
	if a := w.DNSOutside("198.51.100.7").Lookup(news, 1).Answer; len(a) != 1 || a[0].Data != "198.51.100.7" {
		t.Fatalf("outside: %+v", a)
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.93")
	if o := shell.Run(s.hostView(a, w.DB.Host), "getent hosts "+news, ""); !strings.HasPrefix(o.Stdout, w.Host("bwp-news01").Addr+" ") {
		t.Fatalf("inside: %+v", o)
	}
}
