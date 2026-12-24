package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"labrea/internal/salt"
	"labrea/internal/shell"
)

// The Drupal plug-in ships gated; its tests have to pass when an operator enables it.
func TestDrupalPluginWhenEnabled(t *testing.T) {
	s := loadWith(t, "drupal-newsroom")
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	w := s.P.world
	h := w.Host("bwp-news01")
	if h == nil || !strings.Contains(h.Files["/var/www/newsroom/web/sites/default/settings.php"], ".ht.sqlite") {
		t.Fatal("the CMS host or its settings are missing")
	}
	if !strings.Contains(h.Files["/var/www/newsroom/web/core/lib/Drupal.php"], "const VERSION = '11.4.14';") || h.Files["/etc/nginx/sites-enabled/newsroom"] == "" {
		t.Fatal("the CMS host's shell does not show the site its HTTP side serves")
	}
	if !strings.Contains(w.Host("bwp-db01").Files["/home/bwpadmin/.bash_history"], "/jsonapi/node/article") {
		t.Fatal("no crumb on bwp-db01")
	}
	found := false
	for _, p := range w.DNSConf.Public {
		found = found || p.Host == "bwp-news01"
	}
	if !found {
		t.Fatal("the CMS has no public name")
	}
}

type drupalClient struct {
	t   *testing.T
	srv *httptest.Server
	cli *http.Client
}

func newDrupalClient(t *testing.T, s *Server, ua string) *drupalClient {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("User-Agent", ua) // one adversary per client
		s.Listener("cms").ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &drupalClient{t, srv, &http.Client{Jar: jar, Transport: srv.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *drupalClient) get(p string) (*http.Response, string) {
	c.t.Helper()
	res, err := c.cli.Get(c.srv.URL + p)
	if err != nil {
		c.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

func (c *drupalClient) login(name, pass string) (*http.Response, string) {
	c.t.Helper()
	res, err := c.cli.PostForm(c.srv.URL+"/user/login", url.Values{"name": {name}, "pass": {pass}, "form_id": {"user_login_form"}, "op": {"Log in"}})
	if err != nil {
		c.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

// oracle filters articles by the author's name and a prefix of the author's hash.
func (c *drupalClient) oracle(name, prefix string) bool {
	q := url.Values{}
	q.Set("filter[a][condition][path]", "uid.meta.drupal_internal__target_id.entity.name")
	q.Set("filter[a][condition][value]", name)
	q.Set("filter[b][condition][path]", "uid.meta.drupal_internal__target_id.entity.pass")
	q.Set("filter[b][condition][operator]", "STARTS_WITH")
	q.Set("filter[b][condition][value]", prefix)
	_, b := c.get("/jsonapi/node/article?" + q.Encode())
	return !strings.Contains(b, `"data":[]`)
}

func drupalStateOf(t *testing.T, s *Server, ua string) *drupalState {
	a, _ := s.T.Resolve(nil, "ua:"+ua+"|127.0.0.1")
	x, ok := s.service("cms").module("drupal").Respond.Drupal.states.Load(s.T.Root(a).ID)
	if !ok {
		t.Fatalf("%s has no CMS session", ua)
	}
	return x.(*drupalState)
}

// A drupal event of a trigger that shows techniques carries them, as the other plug-ins' do.
func TestDrupalEventAttack(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "drupal-newsroom"))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	c := newDrupalClient(t, s, "attack-field")
	c.get("/")
	c.oracle("t.adeyemi", "$2y$")
	if res, err := c.cli.PostForm(c.srv.URL+"/user/password", url.Values{"name": {"p.walsh\x07"}, "form_id": {"user_pass"}, "op": {"Submit"}}); err != nil || res.StatusCode != 303 {
		t.Fatalf("reset: %v %v", res, err)
	}
	var oracle, probe, reset int
	for sc := bufio.NewScanner(bytes.NewReader(log.Bytes())); sc.Scan(); {
		var ev map[string]any
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev["event"] != "drupal" {
			continue
		}
		if ev["reset_user"] == "p.walsh\uFFFD" && ev["reset_user_sha256"] == nil { // the name in clear, cleaned
			reset++
		}
		switch ev["trigger"] {
		case "drupal.smuggle": // the filter on the password hash
			if l, _ := ev["attack"].([]any); len(l) == 2 && l[0] == "T1190" && l[1] == "T1212" {
				oracle++
			}
		case "drupal.probe":
			if ev["attack"] != nil {
				probe++
			}
		}
	}
	if oracle != 1 || probe != 0 || reset != 1 {
		t.Fatalf("%d smuggle events with their techniques, %d probes with techniques, %d resets naming the user: %s", oracle, probe, reset, log.String())
	}
}

// The whole way through: the oracle reads a hash, the hash is of a weak issued password, the password
// logs on once the hash was read (not before), the editor's draft names the session's maze host, and
// Karim's password opens ssh.
func TestDrupalChain(t *testing.T) {
	s := loadWith(t, "drupal-newsroom")
	s.NoDelay = true
	c := newDrupalClient(t, s, "chain")
	c.oracle("t.adeyemi", "$2y$")
	st := drupalStateOf(t, s, "chain")
	if st.maze == "" || st.home == "" {
		t.Fatal("no maze host, or no account on it")
	}
	a, _ := s.T.Resolve(nil, "ua:chain|127.0.0.1")
	if res, _ := c.login("t.adeyemi", st.weak["t.adeyemi"]); res.StatusCode != 200 {
		t.Fatal("a weak password logs on before its hash was read")
	}
	if s.T.CheckIssued(a, "ssh", "k.haddad@bwp-news01", st.weak["k.haddad"]) {
		t.Fatal("Karim's weak password opens ssh before his hash was read")
	}
	pw := map[string]string{}
	for _, u := range st.site.Users {
		if u.Name != "t.adeyemi" && u.Name != "k.haddad" {
			continue
		}
		hash := *u.Pass
		for i := 8; i <= len(hash); i++ { // read it a character at a time, as an attacker does
			if !c.oracle(u.Name, hash[:i]) {
				t.Fatalf("%s: the oracle does not read the hash at %d", u.Name, i)
			}
		}
		if c.oracle(u.Name, hash[:19]+"#") {
			t.Fatalf("%s: the oracle matches what is not the hash", u.Name)
		}
		p := st.hashed[u.Name]
		if bcrypt.CompareHashAndPassword([]byte("$2a$"+hash[4:]), []byte(p)) != nil {
			t.Fatalf("%s: the hash is not of the issued password", u.Name)
		}
		if !regexp.MustCompile(`^[A-Z][a-z]+20(19|2[0-6])(!|1|!!)?$`).MatchString(p) {
			t.Fatalf("%s: %q is no weak password", u.Name, p)
		}
		pw[u.Name] = p
	}
	if !st.cracked {
		t.Fatalf("%d pass filters did not crack", st.passQ)
	}
	if res, _ := c.login("T.Adeyemi", pw["t.adeyemi"]); res.StatusCode != 303 || !strings.HasSuffix(res.Header.Get("Location"), "/user/2?check_logged_in=1") {
		t.Fatalf("login: %d %v", res.StatusCode, res.Header)
	}
	if _, b := c.get("/user/2"); !strings.Contains(b, "t.adeyemi") {
		t.Fatal("the editor's own page is not hers")
	}
	res, b := c.get("/node/1")
	if res.StatusCode != 200 || !strings.Contains(b, st.maze+" under "+st.home) || strings.Contains(b, "bwp-app03") || strings.Contains(b, "/srv/dataroom") {
		t.Fatalf("the draft as its author sees it: %d, maze host %s", res.StatusCode, st.maze)
	}
	if _, b := c.get("/jsonapi/node/article/e80c187b-9a5c-46b9-ab92-5b7eb62fa737"); !strings.Contains(b, st.maze) {
		t.Fatal("the draft over JSON:API does not name the maze host")
	}
	if _, b := c.get("/jsonapi/node/article?filter[title]=" + st.maze); !strings.Contains(b, "filter%5Btitle%5D="+st.maze) {
		t.Fatal("the session's own input was rewritten")
	}
	if _, b := c.get("/admin/nosuch"); !strings.Contains(b, "toolbar") {
		t.Fatal("an editor's 404 is not the editor's")
	}
	res, err := c.cli.PostForm(c.srv.URL+"/user/logout/confirm", url.Values{"form_id": {"user_logout_confirm"}})
	if err != nil || res.StatusCode != 303 {
		t.Fatalf("logout: %v %v", res, err)
	}
	if res, _ := c.get("/node/1"); res.StatusCode != 403 {
		t.Fatalf("after logout the draft answers %d", res.StatusCode)
	}
	// JSON login, and the session token that goes with it
	jr, err := c.cli.Post(c.srv.URL+"/user/login?_format=json", "application/json", strings.NewReader(`{"name":"k.haddad","pass":"`+pw["k.haddad"]+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	jb, _ := io.ReadAll(jr.Body)
	jr.Body.Close()
	if jr.StatusCode != 200 || !strings.HasPrefix(string(jb), `{"current_user":{"uid":"3","name":"k.haddad"},"csrf_token":"`) {
		t.Fatalf("JSON login: %d %s", jr.StatusCode, jb)
	}
	if _, tok := c.get("/session/token"); !strings.Contains(string(jb), `"csrf_token":"`+tok+`"`) {
		t.Fatalf("the session token %s is not the login's %s", tok, jb)
	}
	if _, b := c.get("/user/login_status?_format=json"); b != "1" {
		t.Fatalf("login status %q", b)
	}
	if !s.T.CheckIssued(a, "ssh", "k.haddad@bwp-news01", pw["k.haddad"]) {
		t.Fatal("Karim's CMS password is not his ssh password on the CMS host")
	}
	if login, _, ok := s.P.world.MazeLogin(st.maze); ok && !s.T.CheckIssued(a, "ssh", login+"@"+st.maze, pw["k.haddad"]) {
		t.Fatal("Karim's password does not open the maze host's account")
	}
	if s.T.CheckIssued(a, "drupal", "k.haddad", "Lab-Only-Pass-3") {
		t.Fatal("the lab's password works")
	}
}

// Common guesses and another session's weak password never work: a spray of the weak passwords'
// whole form from another adversary logs on to nothing and merges no one, and Drupal's flood control
// stops it.
func TestDrupalSpray(t *testing.T) {
	s := loadWith(t, "drupal-newsroom")
	s.NoDelay = true
	victim := newDrupalClient(t, s, "victim")
	victim.get("/")
	vst := drupalStateOf(t, s, "victim")
	sprayer := newDrupalClient(t, s, "sprayer")
	sprayer.get("/")
	b, _ := s.T.Resolve(nil, "ua:sprayer|127.0.0.1")
	if s.T.CheckIssued(b, "drupal", "t.adeyemi", vst.weak["t.adeyemi"]) || s.T.CheckIssued(b, "ssh", "k.haddad@bwp-news01", vst.weak["k.haddad"]) {
		t.Fatal("another session's weak password works for a guesser")
	}
	a, _ := s.T.Resolve(nil, "ua:victim|127.0.0.1")
	if s.T.Root(a) == s.T.Root(b) {
		t.Fatal("a guess merged two adversaries")
	}
	for i, pw := range []string{"Summer2024!", "Winter2023", "Password1", "Spring2025!", vst.weak["t.adeyemi"]} {
		if res, _ := sprayer.login("t.adeyemi", pw); res.StatusCode != 200 {
			t.Fatalf("guess %d: %d", i, res.StatusCode)
		}
	}
	if res, body := sprayer.login("t.adeyemi", vst.weak["t.adeyemi"]); res.StatusCode != 403 || !strings.Contains(body, "failed login attempts for this account") {
		t.Fatalf("the sixth try is not flood-blocked: %d", res.StatusCode)
	}
	for i := 0; i < floodIP; i++ {
		sprayer.login("nosuch", "x")
	}
	if res, body := sprayer.login("k.haddad", "x"); res.StatusCode != 403 || !strings.Contains(body, "from your IP address") {
		t.Fatalf("fifty failures do not block the address: %d", res.StatusCode)
	}
	if s.T.Root(a) == s.T.Root(b) {
		t.Fatal("the spray merged two adversaries")
	}
}

// From inside the world the CMS answers as its host: the crumb's curl on bwp-db01, and localhost on the
// CMS host itself.
func TestDrupalInsideCurl(t *testing.T) {
	s := loadWith(t, "drupal-newsroom")
	a, _ := s.T.Resolve(nil, "ua:inside|127.0.0.1")
	run := func(host, cmd string) string {
		o := shell.Run(s.hostView(a, host), cmd, "")
		if len(o.Fetch) > 0 && s.fetch(context.Background(), a, host, s.hostView(a, host).Addr, o.Fetch) {
			o = shell.Run(s.hostView(a, host), cmd, "")
		}
		return o.Stdout + o.Stderr
	}
	hist := s.P.world.Host("bwp-db01").Files["/home/bwpadmin/.bash_history"]
	crumb := hist[strings.LastIndex(hist, "curl -s http"):]
	crumb = strings.TrimSpace(crumb[:strings.Index(crumb, "\n")])
	if out := run("bwp-db01", crumb); !strings.HasPrefix(out, `{"jsonapi":{"version":"1.1"`) {
		t.Fatalf("%s: %q", crumb, out)
	}
	if out := run("bwp-news01", "curl -s localhost/jsonapi/node/article | head -c 300"); !strings.Contains(out, `"href":"http:\/\/localhost\/jsonapi\/node\/article\/`) {
		t.Fatalf("localhost on the CMS host: %q", out)
	}
	if out := run("bwp-news01", "systemctl status nginx php8.3-fpm"); !strings.Contains(out, "nginx.service - A high performance web server") || !strings.Contains(out, "php8.3-fpm.service - The PHP 8.3 FastCGI Process Manager") {
		t.Fatalf("systemctl: %q", out)
	}
}

// In a renamed deployment the CMS answers under its own name with Drupal's own paths, nothing it sends
// names the persona's raw domain, and what a Drupal site makes up at install is the deployment's own.
func TestDrupalNames(t *testing.T) {
	defer salt.Set(nil)
	ids := map[string]bool{}
	for _, seed := range []string{"drupal-names", "drupal-names-2"} {
		salt.Set([]byte(seed))
		p, err := LoadPersona(personaWith(t, "drupal-newsroom"))
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		if r := s.SelfTest(); len(r) > 0 {
			t.Fatal(r)
		}
		vh := s.service("cms").VHosts[0]
		if !strings.HasSuffix(vh, "."+p.Generated().Domain) {
			t.Fatalf("vhost %s is not under %s", vh, p.Generated().Domain)
		}
		var all strings.Builder
		get := func(path string, secure bool) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", path, nil)
			req.Host = vh
			if secure {
				req.TLS = &tls.ConnectionState{}
			}
			s.ServeHTTP(rec, req)
			if rec.Header().Get("Server") != "nginx/1.18.0 (Ubuntu)" {
				t.Fatalf("%s: not the CMS: %v", path, rec.Header())
			}
			all.WriteString(rec.Body.String())
			for k, v := range rec.Header() {
				all.WriteString(k + ": " + strings.Join(v, ",") + "\n")
			}
			return rec
		}
		for _, path := range []string{"/", "/user/login", "/node/2", "/node/1", "/jsonapi", "/jsonapi/node/article?include=uid,field_tags", "/jsonapi/user/user", "/nope", "/rss.xml"} {
			get(path, false)
		}
		if !strings.Contains(all.String(), `http:\/\/`+vh+`\/jsonapi`) || !strings.Contains(all.String(), "http://"+vh+"/") {
			t.Fatal("the CMS does not name itself")
		}
		if i := strings.Index(all.String(), ".example"); i >= 0 {
			t.Fatalf("%q", all.String()[max(0, i-100):i+20])
		}
		if rec := get("/admin", false); rec.Code != 403 {
			t.Fatalf("/admin: %d", rec.Code)
		}
		if rec := get("/robots.txt", false); !strings.Contains(rec.Body.String(), "Disallow: /admin/\n") || rec.Header().Get("Content-Length") != "2141" {
			t.Fatalf("robots.txt: %v", rec.Header())
		}
		if d := s.service("cms").module("drupal").Respond.Drupal; d.pages["2 GET /admin/nosuch"] == nil || d.pages["2 GET /admin/content"] == nil {
			t.Fatal("the editor's pages are not under Drupal's own paths")
		}
		if rec := get("/jsonapi/node/article", true); !strings.Contains(rec.Body.String(), `https:\/\/`+vh+`\/jsonapi\/node\/article`) {
			t.Fatal("over TLS the CMS's links are not https")
		}
		if rec := get("/user/login", true); strings.Contains(rec.Body.String(), "http://"+vh) {
			t.Fatal("over TLS a page links http")
		}
		mine := map[string]bool{}
		for _, id := range anyUUID.FindAllString(all.String(), -1) {
			if ids[id] {
				t.Fatalf("UUID %s in two deployments", id)
			}
			mine[id] = true
		}
		maps.Copy(ids, mine)
		if strings.Contains(all.String(), "6296f23a-d83c-4133-a8bf-2fd4494c5cf7") || strings.Contains(all.String(), "a2e0e25393e6358bd0e5469136aa121865d3419f7b09eb711f25cab25127eba4") {
			t.Fatal("the lab's own IDs are served")
		}
	}
}

// Drupal's empty streamed replies go out chunked, as PHP-FPM behind nginx sends them.
func TestDrupalChunked(t *testing.T) {
	s := loadWith(t, "drupal-newsroom")
	s.NoDelay = true
	c := newDrupalClient(t, s, "chunked")
	res, _ := c.get("/sites/default/settings.php")
	if res.StatusCode != 200 || len(res.TransferEncoding) == 0 || res.TransferEncoding[0] != "chunked" {
		t.Fatalf("settings.php: %d %v %d", res.StatusCode, res.TransferEncoding, res.ContentLength)
	}
	// the page cache and the dynamic cache's 404 sub-request, as the lab's second 404 has them
	r1, _ := c.get("/nope-twice")
	r2, _ := c.get("/nope-twice")
	if r1.Header.Get("X-Drupal-Cache") != "MISS" || r2.Header.Get("X-Drupal-Cache") != "HIT" ||
		!strings.Contains(r1.Header.Get("X-Drupal-Dynamic-Cache"), "sub-request: MISS") || !strings.Contains(r2.Header.Get("X-Drupal-Dynamic-Cache"), "sub-request: HIT") {
		t.Fatalf("404 caches: %v / %v", r1.Header, r2.Header)
	}
	// the password reset says the same for any name, once, on the next page
	res, err := c.cli.PostForm(c.srv.URL+"/user/password", url.Values{"name": {"<i>p.walsh</i>"}, "form_id": {"user_pass"}, "op": {"Submit"}})
	if err != nil || res.StatusCode != 303 {
		t.Fatalf("reset: %v %v", res, err)
	}
	if _, b := c.get("/"); !strings.Contains(b, `If <em class="placeholder">&lt;i&gt;p.walsh&lt;/i&gt;</em> is a valid account`) {
		t.Fatal("no reset message")
	}
	if _, b := c.get("/"); strings.Contains(b, "is a valid account") {
		t.Fatal("the reset message shows twice")
	}
}
