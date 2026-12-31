package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/world"
)

// Tests of the seep listener's second phase (docs/node-lure-design.md, changes 10 and 11): site
// states, the credential sinks, the bait profile and its manifest.

// seepBaitSites parses -seep-sites text with -domain-tld set, as a bait site needs.
func seepBaitSites(t *testing.T, text string) *SeepSites {
	t.Helper()
	old := world.PublicTLD
	world.PublicTLD = "test"
	defer func() { world.PublicTLD = old }()
	return must(parseSeepSites(text, seepTestRoot, nil))
}

// seepBaitServer is the shipped persona's server with no delay, the seep-bait plug-in serving and
// its canary planted, a feed store, and sites in use, which may be bait sites.
func seepBaitServer(t *testing.T, sites string) (*Server, *evBuf) {
	t.Helper()
	docReportable(t)
	old := EnablePlugins
	EnablePlugins = []string{"seep-bait"}
	s, buf := trackServer(t)
	EnablePlugins = old
	s.T.IOC = must(LoadIOCs("", s.P))
	s.RegisterCanaries()
	s.SetSeepSites(seepBaitSites(t, sites))
	return s, buf
}

// seepReqFor is a request for target from site@gen's app, signed now, that attests ip, with body
// (none when "") of content type ctype.
func seepReqFor(site, gen, method, target, ip, ctype, body string) *http.Request {
	f := []string{site, gen, strconv.FormatInt(time.Now().Unix(), 10), seepTestRID, ip, "none", "-"}
	var rd io.Reader
	if body != "" {
		rd, f[5] = strings.NewReader(body), "raw"
	}
	r := httptest.NewRequest(method, target, rd)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	r.Header.Set("Seep-Auth", seepTestAuth(seepTestRoot, f, method, target))
	return r
}

// seepServeFrom serves r from peer on s's seep handler.
func seepServeFrom(s *Server, peer string, r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = net.JoinHostPort(peer, "40000")
	w := httptest.NewRecorder()
	s.Seep().ServeHTTP(w, r)
	return w
}

// seepHealthJSON is site@gen's health check from peer: its raw JSON and decoded.
func seepHealthJSON(t *testing.T, s *Server, site, gen, peer string) ([]byte, map[string]any) {
	t.Helper()
	w := seepServeFrom(s, peer, seepReqFor(site, gen, "GET", seepHealthPath, "-", "", ""))
	var h map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil || w.Code != 200 {
		t.Fatalf("health of %s@%s: %d %q: %v", site, gen, w.Code, w.Body, err)
	}
	return w.Body.Bytes(), h
}

// seepPaths is a health check's manifest paths.
func seepPaths(h map[string]any) []string {
	var out []string
	l, _ := h["manifest"].([]any)
	for _, x := range l {
		out = append(out, x.(map[string]any)["path"].(string))
	}
	return out
}

// jsonKeys is the keys of JSON object b, in order.
func jsonKeys(t *testing.T, b []byte) []string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", b)
	}
	var keys []string
	for d.More() {
		k, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// seepBaitAcct is the account the seep-bait plug-in's files give away.
func seepBaitAcct(t *testing.T, s *Server) *seepAcct {
	t.Helper()
	for _, pl := range s.enabled {
		if pl.Name == "seep-bait" {
			if a := s.seepAccount(pl); a != nil {
				return a
			}
		}
	}
	t.Fatal("seep-bait serves no account")
	return nil
}

// seepBackOffice posts a logon as user with pass to the back office's login, as a direct client
// from from.
func seepBackOffice(t *testing.T, s *Server, user, pass, from string) *httptest.ResponseRecorder {
	t.Helper()
	var lm *Module
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "login" && m.Respond.Login != "" && m.Match.Listener == "" {
				lm = m
			}
		}
	}
	if lm == nil {
		t.Fatal("no back-office login module")
	}
	form := url.Values{lm.Respond.UserField: {user}, lm.Respond.PassField: {pass}}
	r := httptest.NewRequest("POST", lm.Respond.Login, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "curl/8.5.0")
	r.RemoteAddr = net.JoinHostPort(from, "50000")
	w := httptest.NewRecorder()
	s.handle(w, r)
	return w
}

var (
	seepPassRe = regexp.MustCompile(`_BACKOFFICE_PASSWORD="?([^"\n]+)`)
	seepKeyRe  = regexp.MustCompile(`_API_KEY="?([^"\n]+)`)
)

// A site line takes dedicated and a state, hold-only or off, after its domains, in any order and
// once each; the health check gives the state, on when the line has none.
func TestSeepSiteState(t *testing.T) {
	for text, want := range map[string]string{
		"acme-www@3 quiet 198.51.100.7 acme.example.com":                       "on",
		"acme-www@3 quiet 198.51.100.7 acme.example.com hold-only":             "hold-only",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com off dedicated":      "off",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com dedicated off":      "off",
		"acme-www@3 bait 198.51.100.0/29 acme.example.com hold-only dedicated": "hold-only",
	} {
		g := seepBaitSites(t, text)
		if s := g.byID["acme-www@3"]; s == nil || s.state != want {
			t.Errorf("%q: state %+v, want %s", text, s, want)
		}
	}
	for _, text := range []string{
		"acme-www@3 quiet 198.51.100.7 acme.example.com hold-only off",
		"acme-www@3 quiet 198.51.100.7 acme.example.com off off",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com dedicated dedicated",
		"acme-www@3 quiet 198.51.100.7 acme.example.com on",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com dedicated off extra",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com off", // a prefix still needs dedicated
	} {
		if _, err := parseSeepSites(text, seepTestRoot, nil); err == nil {
			t.Errorf("%q: accepted", text)
		}
	}
	s, _ := seepServer(t, "acme-www@3 quiet 198.51.100.7 acme.example.com off\nshop@1 quiet 198.51.100.8 shop.example.com hold-only\n")
	if _, h := seepHealthJSON(t, s, "acme-www", "3", "198.51.100.7"); h["state"] != "off" {
		t.Errorf("acme-www: state %v", h["state"])
	}
	if _, h := seepHealthJSON(t, s, "shop", "1", "198.51.100.8"); h["state"] != "hold-only" {
		t.Errorf("shop: state %v", h["state"])
	}
}

// A bait site needs -domain-tld: without it the file does not load, at start or at a reload, and
// the error names the site and the flag.
func TestSeepBaitNeedsDomainTLD(t *testing.T) {
	old := world.PublicTLD
	t.Cleanup(func() { world.PublicTLD = old })
	world.PublicTLD = ""
	file := t.TempDir() + "/seep-sites"
	text := "acme-www@3 quiet 198.51.100.7 acme.example.com\nshop@1 bait 198.51.100.8 shop.example.com\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadSeepSites(file, seepTestRoot, nil)
	if err == nil || !strings.Contains(err.Error(), "shop@1") || !strings.Contains(err.Error(), "-domain-tld") {
		t.Fatalf("a bait site with no -domain-tld: %v", err)
	}
	world.PublicTLD = "test"
	g, err := LoadSeepSites(file, seepTestRoot, nil)
	if err != nil || g.byID["shop@1"].profile != "bait" || g.byID["acme-www@3"].profile != "quiet" {
		t.Fatalf("with -domain-tld: %v", err)
	}
}

// The manifest (design test 10) lists exactly the site's bait paths: one dotenv name and at most
// one config JSON name, fixed per site, each for GET and HEAD with a fixed Last-Modified in the
// past and its content type. The health JSON has the contract's fields in its order. Config
// refuses a seep-env module off its paths, methods and listener, or with no sealed canary.
func TestSeepManifest(t *testing.T) {
	sites := "acme-www@3 bait 198.51.100.7 acme.example.com\nshop@1 bait 198.51.100.8 shop.example.com\n"
	s, _ := seepBaitServer(t, sites)
	raw, h := seepHealthJSON(t, s, "acme-www", "3", "198.51.100.7")
	if got, want := jsonKeys(t, raw), []string{"protocol", "state", "floor_ms", "jitter", "time", "manifest", "user_fields", "pass_fields"}; !slices.Equal(got, want) {
		t.Errorf("health keys %v, want %v", got, want)
	}
	t.Logf("a bait site's health: %s", raw)
	site := s.seepSites.Load().byID["acme-www@3"]
	env, config := s.seepPicks(site)
	want := []string{env}
	if config != "" {
		want = append(want, config)
	}
	slices.Sort(want)
	if got := seepPaths(h); !slices.Equal(got, want) || !slices.Contains(seepEnvPaths, env) {
		t.Errorf("manifest paths %v, want %v", got, want)
	}
	var m struct {
		Manifest []json.RawMessage `json:"manifest"`
	}
	json.Unmarshal(raw, &m)
	for _, e := range m.Manifest {
		if got := jsonKeys(t, e); !slices.Equal(got, []string{"path", "methods", "last_modified", "content_type"}) {
			t.Errorf("manifest entry keys %v", got)
		}
		var x seepManifest
		json.Unmarshal(e, &x)
		lm, err := http.ParseTime(x.LastModified)
		ctype := "application/octet-stream"
		if strings.HasSuffix(x.Path, ".json") {
			ctype = "application/json"
		}
		if !slices.Equal(x.Methods, []string{"GET", "HEAD"}) || err != nil || !lm.Before(time.Now()) || !lm.Equal(s.seepModTime(site)) ||
			!strings.HasSuffix(x.LastModified, " GMT") || x.ContentType != ctype {
			t.Errorf("manifest entry %s", e)
		}
	}
	s2, _ := seepBaitServer(t, sites) // a restart
	if raw2, _ := seepHealthJSON(t, s2, "acme-www", "3", "198.51.100.7"); !bytes.Equal(m.Manifest[0], must(seepManifestOf(raw2))[0]) {
		t.Errorf("the manifest changed across a restart: %s, then %s", raw, raw2)
	}

	pl := &Plugin{Name: "bait-test", StageMap: map[string]int{"seep.env": 1}, Canaries: []Canary{{Name: "k", Realm: "web:admin", User: "u", Sealed: true}}}
	bare := &Plugin{Name: "bait-bare", StageMap: map[string]int{"seep.env": 1}}
	for _, c := range []struct {
		pl *Plugin
		m  Match
		ok bool
	}{
		{pl, Match{Listener: "seep", Methods: []string{"GET", "HEAD"}, Path: "/.env.save"}, true},
		{pl, Match{Listener: "seep", Methods: []string{"GET"}, Path: "/config/production.json"}, true},
		{pl, Match{Listener: "seep", Methods: []string{"GET", "POST"}, Path: "/.env"}, false},
		{pl, Match{Listener: "seep", Methods: []string{"GET"}, Path: "/secrets.txt"}, false},
		{pl, Match{Listener: "seep", Methods: []string{"GET"}, PathRegex: "^/\\.env$"}, false},
		{pl, Match{Listener: "seep", Path: "/.env"}, false},
		{pl, Match{Methods: []string{"GET"}, Path: "/.env"}, false},
		{bare, Match{Listener: "seep", Methods: []string{"GET"}, Path: "/.env"}, false},
	} {
		mod := &Module{Name: "m", Match: c.m, Respond: Respond{Kind: "seep-env"}, Trigger: "seep.env", plugin: c.pl}
		if err := mod.prepare(s.P); (err == nil) != c.ok {
			t.Errorf("%s %+v: %v", c.pl.Name, c.m, err)
		}
	}
	// Any other kind on the seep listener: the app would serve its content from the customer's site.
	for _, kind := range []string{"static", "dump", "json-login", "webshell"} {
		mod := &Module{Name: "m", Match: Match{Listener: "seep", Methods: []string{"GET"}, Path: "/backup.sql"},
			Respond: Respond{Kind: kind, body: []byte("x")}, Trigger: "seep.env", plugin: pl}
		if err := mod.prepare(s.P); err == nil || !strings.Contains(err.Error(), "seep-env") {
			t.Errorf("kind %s on the seep listener: %v", kind, err)
		}
	}
}

// seepManifestOf is the manifest entries of a health check's raw JSON.
func seepManifestOf(raw []byte) ([]json.RawMessage, error) {
	var m struct {
		Manifest []json.RawMessage `json:"manifest"`
	}
	err := json.Unmarshal(raw, &m)
	return m.Manifest, err
}

// A quiet site's manifest is empty, as is a bait site's while no plug-in serves bait, but every
// site has the sinks, and every health check gives the same field-name lists.
func TestSeepQuietSinks(t *testing.T) {
	s, _ := seepBaitServer(t, "acme-www@3 quiet 198.51.100.7 acme.example.com\nshop@1 bait 198.51.100.8 shop.example.com\n")
	_, quiet := seepHealthJSON(t, s, "acme-www", "3", "198.51.100.7")
	_, bait := seepHealthJSON(t, s, "shop", "1", "198.51.100.8")
	if m, _ := quiet["manifest"].([]any); m == nil || len(m) != 0 {
		t.Errorf("quiet manifest %v", quiet["manifest"])
	}
	if len(seepPaths(bait)) == 0 {
		t.Error("the bait site's manifest is empty")
	}
	str := func(v any) []string {
		var out []string
		l, _ := v.([]any)
		for _, x := range l {
			out = append(out, x.(string))
		}
		return out
	}
	for _, h := range []map[string]any{quiet, bait} {
		if !slices.Equal(str(h["user_fields"]), seepUserFields) || !slices.Equal(str(h["pass_fields"]), seepPassFields) ||
			!slices.Contains(seepUserFields, "username") || !slices.Contains(seepPassFields, "password") {
			t.Errorf("field names %v %v", h["user_fields"], h["pass_fields"])
		}
	}
	w := seepServeFrom(s, "198.51.100.7", seepReqFor("acme-www", "3", "POST", "/api/login", "203.0.113.9", "application/json", `{"username":"alice","password":"Tr0ub4dor&3"}`))
	if w.Code != 401 || w.Header().Get("Seep-Result") != "hit" {
		t.Errorf("sink on a quiet site: %d %v", w.Code, w.Header())
	}

	q, _ := seepServer(t, "") // no seep-bait: a bait site gets no bait
	q.SetSeepSites(seepBaitSites(t, "shop@1 bait 198.51.100.8 shop.example.com\n"))
	if _, h := seepHealthJSON(t, q, "shop", "1", "198.51.100.8"); len(seepPaths(h)) != 0 {
		t.Errorf("a bait site with no bait plug-in: %v", h["manifest"])
	}
	if w := seepServeFrom(q, "198.51.100.8", seepReqFor("shop", "1", "GET", "/.env", "203.0.113.9", "", "")); w.Code != 404 || w.Header().Get("Seep-Result") != "" {
		t.Errorf("a bait path with no bait plug-in: %d %v", w.Code, w.Header())
	}
}

// Credential sinks (design test 14): a JSON or form POST with a user field and a password field
// to a path no module serves logs cred_tried with the password in clear, reaches stage 1 through
// seep.sink.fail and gets a 401 with the marker. A POST with one such field, a PUT and a body that
// does not parse get the core miss, and the miss still logs the body.
func TestSeepSinks(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	for i, c := range []struct{ ctype, body, user, pass string }{
		{"application/json", `{"username":"alice","password":"Tr0ub4dor&3"}`, "alice", "Tr0ub4dor&3"},
		{"application/x-www-form-urlencoded", "email=bob%40example.com&pwd=hunter2&remember=1", "bob@example.com", "hunter2"},
		{"application/x-www-form-urlencoded", "user%5Bemail%5D=carol%40example.com&user%5Bpassword%5D=P%40ss+word", "carol@example.com", "P@ss word"},
		{"application/json; charset=utf-8", `{"user":{"Email":"dave@example.com","Password":"Winter2026!"}}`, "dave@example.com", "Winter2026!"},
		{"", `{"login":"erin","pass":12345}`, "erin", "12345"},
		{"application/x-www-form-urlencoded", "username=admin&password=Pa;ss", "admin", "Pa;ss"},                    // a raw ";"
		{"application/x-www-form-urlencoded", "username=admin&password=100%sure", "admin", "100%sure"},              // a bad escape
		{"application/x-www-form-urlencoded", "log=admin&pwd=Winter2026!&wp-submit=Log+In", "admin", "Winter2026!"}, // WordPress
		{"application/x-www-form-urlencoded", "email=carol@example.com&password=x&login=Sign+in", "carol@example.com", "x"},
	} {
		ip := "203.0.113." + strconv.Itoa(20+i)
		w := seepServeFrom(s, "198.51.100.7", seepReqFor("acme-www", "3", "POST", "/api/v1/session", ip, c.ctype, c.body))
		ev, req := seepLast(buf, "cred_tried"), seepLast(buf, "request")
		if w.Code != 401 || w.Header().Get("Seep-Result") != "hit" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !json.Valid(w.Body.Bytes()) {
			t.Errorf("%q: %d %v %q", c.body, w.Code, w.Header(), w.Body)
		}
		if ev == nil || ev["user"] != c.user || ev["password"] != c.pass || ev["ok"] != false || ev["realm"] != "seep" || ev["adversary"] != seepAdv(s.T, "seep|acme-www/"+ip) {
			t.Errorf("%q: cred_tried %v", c.body, ev)
		}
		if req["trigger"] != "seep.sink.fail" || req["stage"] != float64(1) || req["module"] != "core/seep-sink" || req["status"] != float64(401) {
			t.Errorf("%q: request %v", c.body, req)
		}
	}
	if ev := seepLast(buf, "attack"); ev == nil || ev["technique"] != "T1110.001" || ev["trigger"] != "seep.sink.fail" {
		t.Errorf("attack %v", ev)
	}

	tried := len(buf.events("cred_tried"))
	for _, c := range []struct{ method, ctype, body string }{
		{"POST", "application/json", `{"username":"alice"}`},
		{"POST", "application/x-www-form-urlencoded", "password=hunter2"},
		{"PUT", "application/json", `{"username":"alice","password":"hunter2"}`},
		{"POST", "application/json", `{"username":"alice","password":`},
		{"POST", "application/json", `["alice","hunter2"]`},
		{"POST", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--x--\r\n"},
		{"POST", "application/json", `{"username":"alice","password":"` + strings.Repeat("a", seepSinkMax) + `"}`},
	} {
		w := seepServeFrom(s, "198.51.100.7", seepReqFor("acme-www", "3", c.method, "/api/v1/session", "203.0.113.30", c.ctype, c.body))
		req := seepLast(buf, "request")
		bl, _ := req["body_len"].(map[string]any) // the miss read the body as unmatched
		if w.Code != 404 || w.Header().Get("Seep-Result") != "" || req["stage"] != float64(0) || req["body"] == nil ||
			bl["declared"] != float64(len(c.body)) || bl["read"] != float64(min(len(c.body), unmatchedRead)) {
			t.Errorf("%s %.40q: %d %v, request %.300v", c.method, c.body, w.Code, w.Header(), req)
		}
	}
	if n := len(buf.events("cred_tried")); n != tried {
		t.Errorf("a core miss logged cred_tried (%d more)", n-tried)
	}
}

// The shared credential vectors: the sink's rules (seepCreds) and field-name lists give what the
// file says. The package's dry-run check reads the same file (clients/node/seep/test/vectors.test.js).
func TestSeepCredsVectors(t *testing.T) {
	var f struct {
		UserFields []string `json:"user_fields"`
		PassFields []string `json:"pass_fields"`
		Vectors    []struct {
			Ctype, Body, User, Pass string
			OK                      bool
		}
	}
	if err := json.Unmarshal(must(os.ReadFile("testdata/seep-creds-vectors.json")), &f); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.UserFields, seepUserFields) || !slices.Equal(f.PassFields, seepPassFields) {
		t.Errorf("the vector file's field lists %v %v differ from seepUserFields and seepPassFields", f.UserFields, f.PassFields)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.Vectors {
		user, pass, ok := seepCreds(v.Ctype, []byte(v.Body))
		if ok != v.OK || ok && (user != v.User || pass != v.Pass) {
			t.Errorf("%s %q: %q %q %v, want %q %q %v", v.Ctype, v.Body, user, pass, ok, v.User, v.Pass, v.OK)
		}
	}
}

// Bait (design test 15): one (site, address) gets the same file whatever its User-Agent; another
// address or another site gets other secrets in the same site's settings. The back-office logon
// with the file's password logs lure_used, and after a restart the sealed secret still does. A
// path outside the site's subset gets the core miss.
func TestSeepBait(t *testing.T) {
	sites := "acme-www@3 bait 198.51.100.7 acme.example.com\nshop@1 bait 198.51.100.8 shop.example.com\n"
	s, buf := seepBaitServer(t, sites)
	host := s.seepHost()
	if strings.HasPrefix(host, "www.") || !strings.HasSuffix(host, "."+s.P.world.Domain) {
		t.Errorf("bait host %s: want the app portal's name in %s", host, s.P.world.Domain)
	}
	s.PublicURLs = func(h string) (string, map[string]string) {
		return "https://" + h, map[string]string{"rules": "http://" + h + ":8080"}
	}
	_, h := seepHealthJSON(t, s, "acme-www", "3", "198.51.100.7")
	paths := seepPaths(h)
	get := func(site, gen, peer, path, ip, ua string) *httptest.ResponseRecorder {
		r := seepReqFor(site, gen, "GET", path, ip, "", "")
		r.Header.Set("User-Agent", ua)
		return seepServeFrom(s, peer, r)
	}
	env := paths[0] // sorted: a dotenv name comes before /config
	w1 := get("acme-www", "3", "198.51.100.7", env, "203.0.113.9", "curl/8.5.0")
	w2 := get("acme-www", "3", "198.51.100.7", env, "203.0.113.9", "python-requests/2.32.3")
	body := w1.Body.String()
	if w1.Code != 200 || w1.Header().Get("Seep-Result") != "hit" || w1.Header().Get("Content-Type") != "application/octet-stream" ||
		w1.Header().Get("Last-Modified") != h["manifest"].([]any)[0].(map[string]any)["last_modified"] {
		t.Fatalf("bait %s: %d %v", env, w1.Code, w1.Header())
	}
	if w2.Body.String() != body {
		t.Error("one (site, address) got another file with another User-Agent")
	}
	if req := seepLast(buf, "request"); req["trigger"] != "seep.env" || req["stage"] != float64(1) || !strings.HasPrefix(req["module"].(string), "seep-bait/") {
		t.Errorf("request %v", req)
	}
	acct := seepBaitAcct(t, s)
	pw := seepPassRe.FindStringSubmatch(body)
	key := seepKeyRe.FindStringSubmatch(body)
	if pw == nil || key == nil || !strings.Contains(body, "https://"+host+acct.login) || !strings.Contains(body, "="+acct.user+"\n") ||
		!strings.Contains(body, "http://"+host+":8080") || !strings.Contains(body, "SESSION_SECRET=") {
		t.Fatal("the bait file lacks the back office's URL, its account, its password, the API's URL or key, or the filler")
	}
	if ck := s.salt().Key("canary seep-backoffice"); !canaryValid(ck[:], "seep-backoffice", pw[1]) {
		t.Error("the password is not the canary's sealed secret")
	}
	if !s.T.CheckIssued(advByID(s.T, seepAdv(s.T, "seep|acme-www/203.0.113.9")), "rules", lureAPIUser, key[1]) {
		t.Error("the API key is not issued for realm rules")
	}
	setting := func(b, name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `=(.*)$`).FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("no %s in %q", name, b)
		}
		return m[1]
	}
	other := get("acme-www", "3", "198.51.100.7", env, "203.0.113.10", "curl/8.5.0").Body.String()
	if p := seepPassRe.FindStringSubmatch(other); p == nil || p[1] == pw[1] || setting(other, "SESSION_SECRET") != setting(body, "SESSION_SECRET") {
		t.Error("another address got the same password, or other filler")
	}
	_, sh := seepHealthJSON(t, s, "shop", "1", "198.51.100.8")
	shop := get("shop", "1", "198.51.100.8", seepPaths(sh)[0], "203.0.113.9", "curl/8.5.0").Body.String()
	if p := seepPassRe.FindStringSubmatch(shop); p == nil || p[1] == pw[1] || setting(shop, "SESSION_SECRET") == setting(body, "SESSION_SECRET") {
		t.Error("another site got the same password, or the same filler")
	}
	cfgSite := "" // a site whose subset has a config JSON file: it gives the same session's password as its dotenv file
	for i := 1; cfgSite == "" && i < 100; i++ {
		if _, c := s.seepPicks(&seepSite{name: "cfg" + strconv.Itoa(i)}); c != "" {
			cfgSite = "cfg" + strconv.Itoa(i)
		}
	}
	s.SetSeepSites(seepBaitSites(t, sites+cfgSite+"@1 bait 198.51.100.9 cfg.example.com\n"))
	_, ch := seepHealthJSON(t, s, cfgSite, "1", "198.51.100.9")
	cp := seepPaths(ch)
	if len(cp) != 2 {
		t.Fatalf("%s's manifest: %v", cfgSite, cp)
	}
	cenv := get(cfgSite, "1", "198.51.100.9", cp[0], "203.0.113.9", "curl/8.5.0").Body.String()
	w := get(cfgSite, "1", "198.51.100.9", cp[1], "203.0.113.9", "curl/8.5.0")
	p := seepPassRe.FindStringSubmatch(cenv)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Seep-Result") != "hit" || !json.Valid(w.Body.Bytes()) ||
		p == nil || !strings.Contains(w.Body.String(), `"password": "`+p[1]+`"`) || !strings.Contains(w.Body.String(), `"backofficeUrl": "https://`+host+acct.login+`"`) {
		t.Errorf("config %s: %d %v", cp[1], w.Code, w.Header())
	}
	pfx, _, _ := strings.Cut(s.P.world.Domain, ".")
	if got := jsonKeys(t, w.Body.Bytes()); !slices.Equal(got, []string{"app", "database", "redis", "session", "jwt", strings.ToLower(pfx), "rulesApi"}) {
		t.Errorf("config keys %v", got)
	}
	for _, p := range slices.Concat(seepEnvPaths, seepConfigPaths) {
		if slices.Contains(paths, p) {
			continue
		}
		if w := get("acme-www", "3", "198.51.100.7", p, "203.0.113.9", "curl/8.5.0"); w.Code != 404 || w.Header().Get("Seep-Result") != "" {
			t.Errorf("%s, outside the subset: %d %v", p, w.Code, w.Header())
		}
	}
	if w := seepServeFrom(s, "198.51.100.7", seepReqFor("acme-www", "3", "HEAD", env, "203.0.113.9", "", "")); w.Code != 200 || w.Header().Get("Seep-Result") != "hit" {
		t.Errorf("HEAD %s: %d %v", env, w.Code, w.Header())
	}

	if w := seepBackOffice(t, s, acct.user, pw[1], "192.0.2.50"); w.Code != 302 {
		t.Fatalf("back-office logon with the bait password: %d", w.Code)
	}
	if ev := seepLast(buf, "lure_used"); ev == nil || ev["lure"] != "seep-backoffice" || ev["user"] != acct.user || ev["realm"] != acct.realm || ev["secret"] != pw[1] {
		t.Errorf("lure_used %v", ev)
	} else if a := s.T.IOC.adv[ev["adversary"].(string)]; a == nil || !a.Lured {
		t.Errorf("the bait account's use did not mark the adversary as lured: %+v", a)
	}
	s2, buf2 := seepBaitServer(t, sites) // a restart: no session holds the secret
	if w := seepBackOffice(t, s2, acct.user, pw[1], "192.0.2.51"); w.Code != 302 {
		t.Fatalf("after a restart: %d", w.Code)
	}
	if ev := seepLast(buf2, "lure_used"); ev == nil || ev["lure"] != "seep-backoffice" || ev["orphan"] != true {
		t.Errorf("lure_used after a restart %v", ev)
	} else if a := s2.T.IOC.adv[ev["adversary"].(string)]; a == nil || a.Lured || !slices.Contains(a.Why, "lure") {
		// no live session says the value went to a seep client: it may have come from inside the world
		t.Errorf("the bait account's use after a restart: %+v, want why lure and not lured", a)
	}
}

// The seep-bait plug-in, off in the shipped persona, passes its own tests.
func TestSeepBaitPluginSelfTest(t *testing.T) {
	s, _ := seepBaitServer(t, "")
	s.enabled = slices.DeleteFunc(s.enabled, func(pl *Plugin) bool { return pl.Name != "seep-bait" })
	if r := s.SelfTest(); len(r) > 0 || len(s.enabled) != 1 {
		t.Fatal(r)
	}
}

// Every bait, sink and health reply waits at least the floor.
func TestSeepBaitFloor(t *testing.T) {
	s, _ := seepBaitServer(t, "acme-www@3 bait 127.0.0.1 acme.example.com")
	s.NoDelay = false
	floor := 60 * time.Millisecond
	if err := s.Lim.SetFloor(floor); err != nil {
		t.Fatal(err)
	}
	_, h := seepHealthJSON(t, s, "acme-www", "3", "127.0.0.1")
	env := seepPaths(h)[0]
	ln := netListen(t)
	srv := &http.Server{Handler: BodyDeadline(s.Seep())}
	go srv.Serve(s.Floor(ln))
	t.Cleanup(func() { srv.Close() })
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, c := range []struct {
		method, target, ip, ctype, body string
		want                            int
	}{
		{"GET", env, "203.0.113.9", "", "", 200},
		{"POST", "/login", "203.0.113.9", "application/json", `{"username":"alice","password":"hunter2"}`, 401},
		{"GET", seepHealthPath, "-", "", "", 200},
		{"GET", "/x", "203.0.113.9", "", "", 404},
	} {
		sr := seepReqFor("acme-www", "3", c.method, c.target, c.ip, c.ctype, c.body)
		var rd io.Reader
		if c.body != "" {
			rd = strings.NewReader(c.body)
		}
		r := must(http.NewRequest(c.method, "http://"+ln.Addr().String()+c.target, rd))
		r.Header = sr.Header
		start := time.Now()
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if took := time.Since(start); resp.StatusCode != c.want || took < floor {
			t.Errorf("%s %s: %d after %v, want %d no sooner than %v", c.method, c.target, resp.StatusCode, took, c.want, floor)
		}
	}
}

// The bait account also shows inside the world, in the exposed backup's admin_users table. An
// adversary that reads it there and logs on to the back office came in by scanning La Brea: the use
// is hostile (why lure) but not lured, so the feed gives its address no x_labrea_lure.
func TestSeepBaitAccountInWorld(t *testing.T) {
	docReportable(t)
	old := EnablePlugins
	EnablePlugins = []string{"seep-bait", "exposed-backups"}
	s, buf := trackServer(t)
	EnablePlugins = old
	s.T.IOC = must(LoadIOCs("", s.P))
	s.RegisterCanaries()
	const ip = "203.0.113.99"
	r := httptest.NewRequest("GET", backupPath(t, s), nil)
	r.Header.Set("User-Agent", "curl/8.5.0")
	r.RemoteAddr = net.JoinHostPort(ip, "50000")
	w := httptest.NewRecorder()
	s.handle(w, r)
	ck := s.salt().Key("canary seep-backoffice")
	var user, pass string
	for line := range strings.Lines(w.Body.String()) {
		f := strings.Split(strings.TrimRight(line, "\n"), "\t")
		for _, v := range f {
			if canaryValid(ck[:], "seep-backoffice", v) {
				user, pass = f[1], v
			}
		}
	}
	if pass == "" {
		t.Fatalf("no bait account in the dump (%d):\n%.2000s", w.Code, w.Body)
	}
	if w := seepBackOffice(t, s, user, pass, ip); w.Code != 302 {
		t.Fatalf("back-office logon with the dump's password: %d", w.Code)
	}
	ev := seepLast(buf, "lure_used")
	if ev == nil || ev["lure"] != "seep-backoffice" {
		t.Fatalf("lure_used %v", ev)
	}
	if a := s.T.IOC.adv[ev["adversary"].(string)]; a == nil || a.Lured || !slices.Contains(a.Why, "lure") {
		t.Fatalf("the in-world use: %+v, want why lure and not lured", a)
	}
	found := false
	for _, o := range feedObjects(t, s.T.IOC) {
		if o["type"] == "indicator" && o["pattern"] == "[ipv4-addr:value = '"+ip+"']" {
			found = true
			if _, has := o["x_labrea_lure"]; has {
				t.Errorf("the in-world reader's address carries x_labrea_lure: %v", o["x_labrea_lure"])
			}
		}
	}
	if !found {
		t.Error("the in-world reader's address is not reported: the check proves nothing")
	}
}
