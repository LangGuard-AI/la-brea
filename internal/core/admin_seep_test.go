package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	seepjs "labrea/clients/node/seep"
)

// seepEditView is GET /api/seep/sites as a test reads it.
type seepEditView struct {
	File     string         `json:"file"`
	Writable bool           `json:"writable"`
	Why      string         `json:"why"`
	Error    string         `json:"error"`
	Endpoint string         `json:"endpoint"`
	EpOK     bool           `json:"endpoint_ok"`
	Port     string         `json:"port"`
	Done     string         `json:"done"`
	Sites    []seepLineView `json:"sites"`
}

// seepEditor is a server whose sites editor edits sites, a file in dir (made with text), with the
// kits in dir and 192.0.2.0/24 as the operator's nets. Its reload is main.go's, and counts its calls
// in *reloads. do sends a request, with the admin token when auth.
func seepEditor(t *testing.T, dir, sites, text string) (s *Server, reloads *int, do func(method, path, body string, auth bool) *httptest.ResponseRecorder) {
	t.Helper()
	const tok = "admin-token-0123456789"
	s, _ = seepServer(t, "")
	if text != "" {
		if err := os.WriteFile(sites, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ops := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	reloads = new(int)
	s.SeepAdmin = &SeepAdmin{Sites: sites, Dir: dir, Key: seepTestRoot, Ops: ops, Endpoint: "203.0.113.10:9443", Port: "9443",
		Reload: func() (*SeepSites, error) {
			*reloads++
			g, err := LoadSeep(sites, dir, seepTestRoot, ops)
			if err == nil {
				err = s.T.IOC.SetIgnore(g.Ignore())
			}
			if err != nil {
				return nil, err
			}
			s.SetSeepSites(g)
			return g, nil
		}}
	h := s.Admin(tok, "", &[]Listening{})
	do = func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	return s, reloads, do
}

// The sites editor: add, change, remove and new generation each build the file from the one there
// (its comments kept), make the missing kits, write it and reload it through the reload callback,
// SIGHUP's. A line that fails the checks leaves the file as it was, and so does a reload that fails.
// A kit downloads by its site's name alone, to a signed-in operator only.
func TestAdminSeepEditor(t *testing.T) {
	dir := t.TempDir()
	sites := filepath.Join(dir, "seep-sites")
	head := SeepSitesHeader + "# kept: the operator's own note\n"
	s, reloads, do := seepEditor(t, dir, sites, head)
	file := func() string { b, _ := os.ReadFile(sites); return string(b) }
	inUse := func() string { return s.seepSites.Load().String() }
	post := func(body string, code int, want string) seepEditView {
		t.Helper()
		before, n := file(), *reloads
		r := do("POST", "/api/seep/sites", body, true)
		var v seepEditView
		if r.Code != code || code == 200 && json.Unmarshal(r.Body.Bytes(), &v) != nil || !strings.Contains(r.Body.String(), want) {
			t.Fatalf("POST %s: %d %s", body, r.Code, r.Body)
		}
		if code != 200 && (file() != before || *reloads != n && !strings.Contains(want, "back as it was")) {
			t.Fatalf("POST %s: refused, but the file is now %q (%d reloads)", body, file(), *reloads-n)
		}
		return v
	}

	for _, r := range []*httptest.ResponseRecorder{do("GET", "/api/seep/sites", "", false), do("GET", "/api/seep/kit?site=shop@1", "", false),
		do("POST", "/api/seep/sites", `{"action":"remove","site":"shop@1"}`, false)} {
		if r.Code != 401 || r.Body.Len() > len("unauthorized\n") {
			t.Fatalf("no token: %d %s", r.Code, r.Body)
		}
	}
	form := httptest.NewRequest("POST", "/api/seep/sites", strings.NewReader("action=remove"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.Header.Set("Authorization", "Bearer admin-token-0123456789")
	rec := httptest.NewRecorder()
	if s.Admin("admin-token-0123456789", "", &[]Listening{}).ServeHTTP(rec, form); rec.Code != 400 {
		t.Fatalf("form post: %d", rec.Code)
	}

	v := post(`{"action":"add","name":"shop","profile":"quiet","addrs":"198.51.100.8","domains":"shop.example.com","mode":"on"}`, 200, "")
	if v.Done != "shop@1" || *reloads != 1 || file() != head+"shop@1 quiet 198.51.100.8 shop.example.com\n" || inUse() != "shop@1" {
		t.Fatalf("add: %+v, %d reloads, file %q, in use %s", v, *reloads, file(), inUse())
	}
	for _, f := range []string{"seep-shop@1.crt", "seep-shop@1.key", "seep-shop@1.json", "seep-sites"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, err, fi)
		}
	}
	acme := "acme-www@1 quiet 198.51.100.16/28,2001:db8:7::7 acme.example.com,www.acme.example.com dedicated hold-only\n"
	v = post(`{"action":"add","name":"acme-www","profile":"quiet","addrs":"198.51.100.16/28, 2001:db8:7::7","domains":"acme.example.com www.acme.example.com","dedicated":true,"mode":"hold-only"}`, 200, "")
	if v.Done != "acme-www@1" || file() != head+"shop@1 quiet 198.51.100.8 shop.example.com\n"+acme || len(v.Sites) != 2 || !v.Writable ||
		v.File != sites || v.Endpoint != "203.0.113.10:9443" || !v.EpOK || v.Port != "9443" {
		t.Fatalf("second add: %+v, file %q", v, file())
	}
	const allow = "aws ec2 authorize-security-group-ingress --group-id <security group of the tarpit interface> "
	if sh, ac := v.Sites[0], v.Sites[1]; sh.Site != "shop@1" || sh.Name != "shop" || sh.Gen != 1 || !sh.Kit || sh.Mode != "on" || sh.Dedicated ||
		strings.Join(sh.Addrs, " ") != "198.51.100.8" || strings.Join(sh.Allow, "\n") != allow+"--protocol tcp --port 9443 --cidr 198.51.100.8/32" ||
		ac.Site != "acme-www@1" || !ac.Dedicated || ac.Mode != "hold-only" || strings.Join(ac.Addrs, " ") != "198.51.100.16/28 2001:db8:7::7" ||
		strings.Join(ac.Domains, " ") != "acme.example.com www.acme.example.com" || len(ac.Allow) != 2 ||
		ac.Allow[0] != allow+"--protocol tcp --port 9443 --cidr 198.51.100.16/28" ||
		ac.Allow[1] != allow+"--ip-permissions 'IpProtocol=tcp,FromPort=9443,ToPort=9443,Ipv6Ranges=[{CidrIpv6=2001:db8:7::7/128}]'" {
		t.Fatalf("sites: %+v", v.Sites)
	}

	post(`{"action":"change","site":"shop@1","profile":"quiet","addrs":"198.51.100.9","domains":"shop.example.com","mode":"off"}`, 200, `"done":"shop@1"`)
	if file() != head+"shop@1 quiet 198.51.100.9 shop.example.com off\n"+acme || s.seepSites.Load().byID["shop@1"].state != "off" || *reloads != 3 {
		t.Fatalf("change: file %q", file())
	}
	// a new generation: a new key beside the old one, which stays until it is removed (a rotation)
	post(`{"action":"generation","site":"shop@1"}`, 200, `"done":"shop@2"`)
	g := s.seepSites.Load()
	if file() != head+"shop@1 quiet 198.51.100.9 shop.example.com off\nshop@2 quiet 198.51.100.9 shop.example.com off\n"+acme ||
		inUse() != "acme-www@1, shop@1, shop@2" || g.cert("shop") != g.byID["shop@1"].cert || !s.SeepAdmin.hasKit("shop@2") {
		t.Fatalf("new generation: file %q, in use %s", file(), inUse())
	}
	// no third generation while the rotation runs: the listener still presents shop@1's certificate
	for _, id := range []string{"shop@1", "shop@2"} {
		post(`{"action":"generation","site":"`+id+`"}`, 400, "shop has more than one generation")
	}
	post(`{"action":"remove","site":"shop@1"}`, 200, `"done":"shop@1"`)
	if file() != head+"shop@2 quiet 198.51.100.9 shop.example.com off\n"+acme || inUse() != "acme-www@1, shop@2" {
		t.Fatalf("remove: file %q, in use %s", file(), inUse())
	}

	// refused, the file as it was: by the editor, and by the checks LoadSeep makes
	for _, c := range [][2]string{
		{`{"action":"add","name":"shop","profile":"quiet","addrs":"198.51.100.20","domains":"shop.example.com"}`, "listed already"},
		{`{"action":"add","name":"Shop!","profile":"quiet","addrs":"198.51.100.20","domains":"shop.example.com"}`, "lowercase"},
		{`{"action":"add","name":"ops","profile":"quiet","addrs":"192.0.2.5","domains":"ops.example.com"}`, "operator-nets"},
		{`{"action":"add","name":"other","profile":"quiet","addrs":"198.51.100.9","domains":"other.example.com"}`, "overlap"},
		{`{"action":"add","name":"wide","profile":"quiet","addrs":"198.51.100.64/26","domains":"wide.example.com"}`, "dedicated"},
		{`{"action":"add","name":"evil","profile":"quiet","addrs":"198.51.100.20","domains":"x.example.com\nevil@1 quiet 198.51.100.50 evil.example.com"}`, "give domains"},
		{`{"action":"add","name":"loud","profile":"loud","addrs":"198.51.100.20","domains":"loud.example.com"}`, "quiet or bait"},
		{`{"action":"add","name":"maybe","profile":"quiet","addrs":"198.51.100.20","domains":"maybe.example.com","mode":"maybe"}`, "hold-only"},
		{`{"action":"add","name":"bare","profile":"quiet","addrs":"","domains":"bare.example.com"}`, "egress addresses"},
		{`{"action":"change","site":"nope@1","profile":"quiet","addrs":"198.51.100.20","domains":"nope.example.com"}`, "is not in"},
		{`{"action":"remove","site":"# kept:"}`, "is not in"},
		{`{"action":"rename","site":"shop@2"}`, "give add, change, remove or generation"},
	} {
		post(c[0], 400, c[1])
	}
	// a reload that fails: the callback ran, the file is back, the sites in use stay
	reload := s.SeepAdmin.Reload
	s.SeepAdmin.Reload = func() (*SeepSites, error) { *reloads++; return nil, errors.New("test: reload refused") }
	n := *reloads
	post(`{"action":"add","name":"late","profile":"quiet","addrs":"198.51.100.40","domains":"late.example.com"}`, 400, "back as it was")
	if *reloads != n+1 || inUse() != "acme-www@1, shop@2" {
		t.Fatalf("failed reload: %d calls, in use %s", *reloads-n, inUse())
	}
	s.SeepAdmin.Reload = reload
	// -seep-listen on every address and no -seep-endpoint (Docker): the page says so, and a new kit is refused
	s.SeepAdmin.Endpoint = "0.0.0.0:9443"
	r := do("GET", "/api/seep/sites", "", true)
	if json.Unmarshal(r.Body.Bytes(), &v); v.EpOK || len(v.Sites) != 2 {
		t.Fatalf("unspecified endpoint: %s", r.Body)
	}
	post(`{"action":"add","name":"dock","profile":"quiet","addrs":"198.51.100.41","domains":"dock.example.com"}`, 400, "-seep-endpoint")
	s.SeepAdmin.Endpoint = "203.0.113.10:9443"
	// a site added again after its removal gets a generation after any it had: no old key again
	post(`{"action":"remove","site":"shop@2"}`, 200, `"done":"shop@2"`)
	post(`{"action":"add","name":"shop","profile":"quiet","addrs":"198.51.100.8","domains":"shop.example.com"}`, 200, `"done":"shop@3"`)

	// the kit: by its name alone, logged without its content
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	r = do("GET", "/api/seep/kit?site=shop@3", "", true)
	kit, err := os.ReadFile(filepath.Join(dir, "seep-shop@3.json"))
	var k struct{ Key, Site string }
	if err != nil || json.Unmarshal(kit, &k) != nil || k.Key == "" || k.Site != "shop" {
		t.Fatalf("kit file: %v %s", err, kit)
	}
	if r.Code != 200 || !bytes.Equal(r.Body.Bytes(), kit) || r.Header().Get("Content-Disposition") != `attachment; filename="seep-shop@3.json"` ||
		r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("kit: %d %v", r.Code, r.Header())
	}
	if l := logs.String(); !strings.Contains(l, "kit of seep site shop@3 downloaded, from ") || strings.Contains(l, k.Key) {
		t.Errorf("log: %s", l)
	}
	for _, q := range []string{"", "site=", "site=shop", "site=shop@03", "site=Shop@3", "site=../seep-sites", "site=shop@3/../../x", "site=shop%403%00"} {
		if r := do("GET", "/api/seep/kit?"+q, "", true); r.Code != 400 {
			t.Errorf("kit %q: %d", q, r.Code)
		}
	}
	if r := do("GET", "/api/seep/kit?site=shop@1", "", true); r.Code != 404 {
		t.Errorf("kit of a removed site: %d", r.Code)
	}

	// seep off: no editor and no kits
	s.SeepAdmin = nil
	for _, r := range []*httptest.ResponseRecorder{do("GET", "/api/seep/sites", "", true), do("POST", "/api/seep/sites", `{"action":"remove","site":"shop@3"}`, true)} {
		if r.Code != 503 || !strings.Contains(r.Body.String(), "Settings, Seep") {
			t.Errorf("seep off: %d %s", r.Code, r.Body)
		}
	}
	if r := do("GET", "/api/seep/kit?site=shop@3", "", true); r.Code != 404 {
		t.Errorf("kit with seep off: %d", r.Code)
	}
}

// The root key of the site keys: $LABREA_SEEP_KEY when set (it wins over seep.key), else seep.key
// beside the seed, which the service makes (random, mode 0600) and -seep-kit never makes. The log
// line never holds the key.
func TestSeepRootKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SeepKeyFile)
	if _, _, err := SeepRootKey("", dir, false); err == nil || !strings.Contains(err.Error(), "$LABREA_SEEP_KEY") || !strings.Contains(err.Error(), path) {
		t.Fatalf("offline with no key: %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("offline made seep.key")
	}
	k, note, err := SeepRootKey("", dir, true)
	fi, serr := os.Stat(path)
	if err != nil || serr != nil || fi.Mode().Perm() != 0o600 || len(k) < SeepKeyMin || !strings.Contains(note, "made the root key") || strings.Contains(note, string(k)) {
		t.Fatalf("made: %v %v %v %q", err, serr, fi, note)
	}
	for _, create := range []bool{true, false} { // the same key at the next start, and offline
		if k2, note, err := SeepRootKey("", dir, create); err != nil || string(k2) != string(k) || note != "" {
			t.Fatalf("read back (create %v): %v %q", create, err, note)
		}
	}
	env := "seep-env-root-key-0123456789abcdef"
	if k2, note, err := SeepRootKey(env, dir, true); err != nil || string(k2) != env || !strings.Contains(note, "is not used") || strings.Contains(note, env) {
		t.Fatalf("the variable: %q %v %q", k2, err, note)
	}
	if _, _, err := SeepRootKey("short", dir, true); err == nil {
		t.Fatal("a short $LABREA_SEEP_KEY")
	}
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SeepRootKey("", dir, true); err == nil {
		t.Fatal("a short seep.key")
	}
	if k2, _, err := SeepRootKey(env, t.TempDir(), true); err != nil || string(k2) != env {
		t.Fatalf("the variable, no file: %v", err)
	}

	// -seep-sites' default: made once, with the header install.sh writes; never offline
	if p, made, err := SeepSitesFile(dir, false); err != nil || made || p != filepath.Join(dir, "seep-sites") {
		t.Fatalf("offline sites file: %v %v %s", err, made, p)
	}
	if _, err := os.Stat(filepath.Join(dir, "seep-sites")); err == nil {
		t.Fatal("offline made the sites file")
	}
	p, made, err := SeepSitesFile(dir, true)
	b, _ := os.ReadFile(p)
	if fi, _ := os.Stat(p); err != nil || !made || p != filepath.Join(dir, "seep-sites") || string(b) != SeepSitesHeader || fi.Mode().Perm() != 0o600 {
		t.Fatalf("sites file: %v %v %q", err, made, b)
	}
	if err := os.WriteFile(p, []byte(SeepSitesHeader+"shop@1 quiet 198.51.100.8 shop.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p2, made, err := SeepSitesFile(dir, true); err != nil || made || p2 != p {
		t.Fatalf("again: %v %v", err, made)
	}
	if g, err := parseSeepSites(SeepSitesHeader, seepTestRoot, nil); err != nil || len(g.list) != 0 {
		t.Fatalf("the header alone: %v", err)
	}
	inst, err := os.ReadFile("../../deploy/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSuffix(SeepSitesHeader, "\n"), "\n") {
		if !strings.Contains(string(inst), "'"+l+"'") {
			t.Errorf("install.sh does not write %q", l)
		}
	}
}

// A sites file La Brea cannot write, as /etc/labrea/seep-sites under labrea.service: the editor
// lists the sites and says why it cannot change them, refuses every change, and still gives the kits.
func TestAdminSeepReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into any folder")
	}
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	if err := os.Mkdir(etc, 0o700); err != nil {
		t.Fatal(err)
	}
	sites := filepath.Join(etc, "seep-sites")
	text := "shop@1 quiet 198.51.100.8 shop.example.com\n"
	s, reloads, do := seepEditor(t, dir, sites, text)
	if _, err := SeepKit(seepTestRoot, "shop@1", "203.0.113.10:9443", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReloadSeep(); err != nil || *reloads != 1 {
		t.Fatal(err)
	}
	if err := os.Chmod(etc, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(etc, 0o700) })

	var v seepEditView
	r := do("GET", "/api/seep/sites", "", true)
	if json.Unmarshal(r.Body.Bytes(), &v); r.Code != 200 || v.Writable || !strings.Contains(v.Why, etc+": permission denied") || len(v.Sites) != 1 || !v.Sites[0].Kit {
		t.Fatalf("read-only: %d %s", r.Code, r.Body)
	}
	r = do("POST", "/api/seep/sites", `{"action":"add","name":"new","profile":"quiet","addrs":"198.51.100.9","domains":"new.example.com"}`, true)
	b, _ := os.ReadFile(sites)
	if r.Code != 400 || !strings.Contains(r.Body.String(), "La Brea cannot write "+sites) || string(b) != text || *reloads != 1 {
		t.Fatalf("add to a read-only file: %d %s", r.Code, r.Body)
	}
	if _, err := os.Stat(filepath.Join(dir, "seep-new@1.json")); err == nil {
		t.Error("a refused add made a kit")
	}
	if r := do("GET", "/api/seep/kit?site=shop@1", "", true); r.Code != 200 {
		t.Errorf("kit from a read-only file: %d", r.Code)
	}
}

// The status page serves labrea-seep as an npm tarball to a signed-in operator only, and lists each
// seep site with its profile, state, bait files, and its app's last health check and package.
func TestAdminSeep(t *testing.T) {
	const tok = "admin-token-0123456789"
	s, _ := seepBaitServer(t, "shop@1 quiet 198.51.100.8 shop.example.com off\nacme-www@3 bait 198.51.100.7 acme.example.com\n")
	h := s.Admin(tok, "", &[]Listening{})
	do := func(path string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if auth {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, p := range []string{"/api/seep", "/api/seep/package"} {
		if r := do(p, false); r.Code != 401 || r.Body.Len() > len("unauthorized\n") {
			t.Errorf("%s with no token: %d", p, r.Code)
		}
	}
	file, data, err := seepjs.Tarball()
	if err != nil {
		t.Fatal(err)
	}
	r := do("/api/seep/package", true)
	if r.Code != 200 || r.Header().Get("Content-Type") != "application/gzip" || r.Header().Get("Content-Disposition") != `attachment; filename="`+file+`"` ||
		!bytes.Equal(r.Body.Bytes(), data) || file != "labrea-seep-"+seepjs.Version()+".tgz" {
		t.Fatalf("package: %d %v, %d bytes", r.Code, r.Header(), r.Body.Len())
	}

	type view struct {
		File      string         `json:"file"`
		Version   string         `json:"version"`
		On        bool           `json:"on"`
		Error     string         `json:"error"`
		Sites     []seepSiteView `json:"sites"`
		SitesFile string         `json:"sites_file"`
		Port      string         `json:"port"`
	}
	get := func(h http.Handler) view {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/seep", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var v view
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
			t.Fatalf("/api/seep: %d %s", rec.Code, rec.Body)
		}
		return v
	}
	v := get(h)
	if v.File != file || v.Version != seepjs.Version() || !v.On || v.Error != "" || len(v.Sites) != 2 {
		t.Fatalf("view %+v", v)
	}
	if a, b := v.Sites[0], v.Sites[1]; a.Site != "acme-www@3" || a.Profile != "bait" || a.State != "on" || a.Bait == 0 || a.Health != nil ||
		b.Site != "shop@1" || b.Profile != "quiet" || b.State != "off" || b.Bait != 0 || b.Health != nil {
		t.Fatalf("sites before a health check: %+v", v.Sites)
	}
	before := time.Now()
	hr := seepReqFor("acme-www", "3", "GET", seepHealthPath, "-", "", "")
	hr.Header.Set("User-Agent", "labrea-seep/"+seepjs.Version())
	if w := seepServeFrom(s, "198.51.100.7", hr); w.Code != 200 {
		t.Fatalf("health: %d", w.Code)
	}
	v = get(h)
	if a := v.Sites[0]; a.Health == nil || a.Health.Before(before.Add(-time.Second)) || a.Package != "labrea-seep/"+seepjs.Version() || v.Sites[1].Health != nil {
		t.Fatalf("sites after acme-www's health check: %+v", v.Sites)
	}

	// with -seep-listen off: the package still downloads, and the card says seep is off
	bare, _ := trackServer(t)
	fs := flag.NewFlagSet("labrea", flag.ContinueOnError)
	fs.String("seep-listen", "", "")
	fs.String("seep-sites", "", "")
	bare.Flags = fs
	bh := bare.Admin(tok, "", &[]Listening{})
	if v := get(bh); v.On || len(v.Sites) != 0 || v.File != file || v.SitesFile != "" || v.Port != "" {
		t.Fatalf("with seep off: %+v", v)
	}
	// with the listener on and a sites file that lists no site: the file and the port, which the
	// card's steps name
	fs.Set("seep-listen", "192.0.2.10:9443")
	fs.Set("seep-sites", "/etc/labrea/seep-sites")
	bare.seepSites.Store(&SeepSites{})
	if v := get(bh); !v.On || len(v.Sites) != 0 || v.SitesFile != "/etc/labrea/seep-sites" || v.Port != "9443" {
		t.Fatalf("with no seep site: %+v", v)
	}
	page := do("/", false).Body.String()
	js := do("/app.js", false).Body.String()
	if !strings.Contains(page, `id="seep-dl" class="btn" href="/api/seep/package" download`) || !strings.Contains(js, `fetch("/api/seep"`) ||
		!strings.Contains(js, `"npm install ./" + v.file`) {
		t.Fatal("the page has no 404 seep card")
	}
	if !strings.Contains(page, `id="seep-off"`) || !strings.Contains(page, `id="seep-empty"`) ||
		!strings.Contains(js, `$("seep-empty").hidden = !v.on || rows.length > 0`) || !strings.Contains(js, `$("seep-off").hidden = v.on`) {
		t.Fatal("the 404 seep card does not tell seep off from no sites")
	}
	// seep off says where on this page it turns on, and the Docker port; no site points to the form
	para := func(id string) string {
		_, p, _ := strings.Cut(page, `<p id="`+id+`"`)
		p, _, _ = strings.Cut(p, "</p>")
		return p
	}
	if off := para("seep-off"); !strings.Contains(off, "-seep-listen under Flags, Seep") || !strings.Contains(off, "restart") ||
		!strings.Contains(off, "compose.yaml") || strings.Contains(off, "LABREA_SEEP=1") {
		t.Errorf("seep off: %s", off)
	}
	if empty := para("seep-empty"); !strings.Contains(empty, "No site yet. Add one below.") || strings.Contains(empty, "-seep-kit") {
		t.Errorf("no seep site: %s", empty)
	}
	// the editor: built from text and elements only, the kit by its link, the AWS step said plainly
	for _, want := range []string{`id="seep-form"`, `id="seep-allow-cmd"`, "This page cannot change AWS", `id="seep-ro"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %s", want)
		}
	}
	if strings.Contains(js, ".innerHTML") || strings.Contains(js, "insertAdjacentHTML") || !strings.Contains(js, `"/api/seep/kit?" + new URLSearchParams({ site: l.site })`) ||
		!strings.Contains(js, `postJSON("/api/seep/sites", body)`) {
		t.Error("app.js does not build the sites editor as it should")
	}
}
