package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"mime/multipart"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/salt"
)

// clockTime is a time of day, as a scheduled job's comment would give it.
var clockTime = regexp.MustCompile(`\d{1,2}:\d{2}`)

// iisGet sends a request to s's IIS site as a client at the given address would.
func iisGet(s *Server, method, target, from string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = from + ":40000"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

// events reads a telemetry log.
func events(log *bytes.Buffer) (evs []map[string]any) {
	for sc := bufio.NewScanner(bytes.NewReader(log.Bytes())); sc.Scan(); {
		var ev map[string]any
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			evs = append(evs, ev)
		}
	}
	return evs
}

// backupPath is the dump's path on s's site, as the exposed-backups plug-in serves it.
func backupPath(t *testing.T, s *Server) string {
	t.Helper()
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if pl.Name == "exposed-backups" && m.Respond.Kind == "dump" {
				return m.Match.Path
			}
		}
	}
	t.Fatal("no exposed backup")
	return ""
}

// robots.txt is a static file on the site, as IIS serves it, and keeps crawlers out of the admin
// and backup folders among ordinary entries; with a seed it names this deployment's folders.
func TestRobotsTxt(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	rec := iisGet(s, "GET", "/robots.txt", "192.0.2.10")
	body, h := rec.Body.String(), rec.Header()
	if rec.Code != 200 || h.Get("Content-Type") != "text/plain" || h.Get("Accept-Ranges") != "bytes" || h.Get("Last-Modified") == "" ||
		len(h["ETag"]) == 0 || h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("X-AspNet-Version") != "" || h.Get("Set-Cookie") != "" {
		t.Fatalf("robots.txt: %d %v", rec.Code, h)
	}
	for _, want := range []string{"User-agent: *\n", "Disallow: /admin/\n", "Disallow: /backups/\n", "Disallow: /aspnet_client/\n", "Disallow: /bin/\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("robots.txt lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "{%") || strings.Contains(body, "Sitemap") || strings.Contains(body, s.P.world.Domain) {
		t.Errorf("robots.txt:\n%s", body)
	}
	if rec := iisGet(s, "GET", "/ROBOTS.TXT", "192.0.2.10"); rec.Code != 200 || rec.Body.String() != body {
		t.Errorf("IIS matches paths in any case: %d", rec.Code)
	}

	defer salt.Set(nil)
	for i := range 8 {
		salt.Set(fmt.Appendf(nil, "robots-seed-%02d-0123456789", i))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		g := p.Generated()
		if g.Paths["admin"] == "admin" || g.Paths["backups"] == "backups" {
			continue // a seed that keeps a name proves nothing
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		body := iisGet(s, "GET", "/robots.txt", "192.0.2.10").Body.String()
		if !strings.Contains(body, "Disallow: /"+g.Paths["admin"]+"/\n") || !strings.Contains(body, "Disallow: /"+g.Paths["backups"]+"/\n") ||
			strings.Contains(body, "/admin/") || strings.Contains(body, "/backups/") {
			t.Fatalf("seed %d: robots.txt does not name the folders %s and %s:\n%s", i, g.Paths["admin"], g.Paths["backups"], body)
		}
		// the folders it names are the site's: the backups list the dump
		dir := "/" + g.Paths["backups"] + "/"
		if rec := iisGet(s, "GET", dir, "192.0.2.10"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `<A HREF="`+backupPath(t, s)+`">`) {
			t.Fatalf("seed %d: %s: %d", i, dir, rec.Code)
		}
		if rec := iisGet(s, "GET", "/backups/", "192.0.2.10"); rec.Code != 404 {
			t.Errorf("seed %d: the persona's own folder name answers %d", i, rec.Code)
		}
		return
	}
	t.Fatal("no seed renamed both folders")
}

// A folder the site has, asked for without its slash, gets IIS's courtesy redirect to the folder with
// it, absolute, in the client's case; any other path stays the stock 404.
func TestFolderRedirect(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	for _, dir := range []string{"/backups", "/Backups", "/admin", "/aspnet_client", "/aspnet_client/system_web", "/kyc", "/Content", "/uploads", "/uploads/kyc"} {
		rec := iisGet(s, "GET", dir, "192.0.2.11")
		loc, h := "http://example.com"+dir+"/", rec.Header()
		want := "<head ><title>Document Moved</title></head>\n<body><h1>Object Moved</h1>This document may be found <a HREF=\"" + loc + "\">here</a></body>"
		if rec.Code != 301 || h.Get("Location") != loc || rec.Body.String() != want || h.Get("Content-Type") != "text/html; charset=UTF-8" ||
			h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("X-AspNet-Version") != "" || h.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v\n%s", dir, rec.Code, h, rec.Body)
		}
	}
	if rec := iisGet(s, "HEAD", "/backups", "192.0.2.11"); rec.Code != 301 {
		t.Errorf("HEAD: %d", rec.Code)
	}
	// the query string is kept
	if rec := iisGet(s, "GET", "/admin?ReturnUrl=%2fadmin&x=1", "192.0.2.11"); rec.Code != 301 || rec.Header().Get("Location") != "http://example.com/admin/?ReturnUrl=%2fadmin&x=1" ||
		!strings.Contains(rec.Body.String(), `<a HREF="http://example.com/admin/?ReturnUrl=%2fadmin&amp;x=1">here</a>`) {
		t.Errorf("with a query: %d %q\n%s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	// HTTP/1.0 without a Host: IIS names its own address
	req := httptest.NewRequest("GET", "/admin", nil)
	req.Host = ""
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); rec.Code != 301 || loc != "http://"+s.P.world.WebAddr+"/admin/" || !strings.HasPrefix(loc, "http://10.") {
		t.Errorf("no Host: %d %q", rec.Code, loc)
	}
	stock, _ := os.ReadFile("../../personas/brindlewood/pages/404.html")
	for _, u := range []string{"/no-such-folder", "/no-such-folder/", "/bin", "/backups/nope", "/admin/nope/"} {
		if rec := iisGet(s, "GET", u, "192.0.2.11"); rec.Code != 404 || rec.Body.String() != string(stock) {
			t.Errorf("%s: %d", u, rec.Code)
		}
	}
	if rec := iisGet(s, "POST", "/backups", "192.0.2.11"); rec.Code != 404 {
		t.Errorf("POST: %d", rec.Code)
	}
}

// Directory browsing is on for the backup folder only: its listing names the dump at the size the
// download then has, and shows no password (none is issued).
func TestBackupListing(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	backup := backupPath(t, s)
	name := backup[strings.LastIndex(backup, "/")+1:]
	rec := iisGet(s, "GET", "/backups/", "192.0.2.12")
	body, h := rec.Body.String(), rec.Header()
	if rec.Code != 200 || h.Get("Content-Type") != "text/html; charset=UTF-8" || h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("X-AspNet-Version") != "" {
		t.Fatalf("listing: %d %v", rec.Code, h)
	}
	for _, want := range []string{"<html><head><title>example.com - /backups/</title></head><body><H1>example.com - /backups/</H1><hr>",
		`<pre><A HREF="/">[To Parent Directory]</A><br><br>`, "</pre><hr></body></html>"} {
		if !strings.Contains(body, want) {
			t.Errorf("listing lacks %q:\n%s", want, body)
		}
	}
	line := regexp.MustCompile(`(\d{1,2})/(\d{1,2})/(20\d\d) +\d{1,2}:\d\d [AP]M +(\d+) <A HREF="` + regexp.QuoteMeta(backup) + `">` + regexp.QuoteMeta(name) + `</A><br>`).FindStringSubmatch(body)
	if line == nil {
		t.Fatalf("listing has no line for %s:\n%s", backup, body)
	}
	if !strings.Contains(name, line[3]+"-") {
		t.Errorf("the dump %s is dated %s/%s/%s", name, line[1], line[2], line[3])
	}
	if strings.Count(log.String(), `"event":"cred_issued"`) != 0 {
		t.Error("the listing issued secrets")
	}
	dump := iisGet(s, "GET", backup, "192.0.2.12")
	if size, _ := strconv.Atoi(line[4]); dump.Code != 200 || size != dump.Body.Len() {
		t.Errorf("the listing says %s bytes; the download is %d bytes (%d)", line[4], dump.Body.Len(), dump.Code)
	}
	if strings.Count(log.String(), `"event":"cred_issued"`) == 0 {
		t.Error("the download issued no secrets")
	}
	if rec := iisGet(s, "GET", "/BACKUPS/", "192.0.2.12"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "<title>example.com - /BACKUPS/</title>") {
		t.Errorf("/BACKUPS/: %d", rec.Code)
	}
}

// Every other folder without a default document answers IIS's 403 page, in the style of its 404.
func TestFolderForbidden(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	page, _ := os.ReadFile("../../personas/brindlewood/pages/403.html")
	for _, want := range []string{"403 - Forbidden: Access is denied.", "You do not have permission to view this directory or page using the credentials that you supplied.", "#header{"} {
		if !bytes.Contains(page, []byte(want)) {
			t.Fatalf("pages/403.html lacks %q", want)
		}
	}
	for _, dir := range []string{"/aspnet_client/", "/aspnet_client/system_web/4_0_30319/", "/kyc/", "/Content/", "/uploads/", "/uploads/kyc/"} {
		rec := iisGet(s, "GET", dir, "192.0.2.13")
		if h := rec.Header(); rec.Code != 403 || rec.Body.String() != string(page) || h.Get("Content-Type") != "text/html" || h.Get("X-AspNet-Version") != "" || h.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v", dir, rec.Code, h)
		}
	}
	if rec := iisGet(s, "GET", "/admin/", "192.0.2.13"); rec.Code != 200 { // its default document: the login
		t.Errorf("/admin/: %d", rec.Code)
	}
	// IIS has one 403 page: a refused config file gets the same one
	if rec := iisGet(s, "GET", "/web.config", "192.0.2.13"); rec.Code != 403 || rec.Body.String() != string(page) {
		t.Errorf("/web.config: %d, or another 403 page", rec.Code)
	}
}

// A folder the session's upload made in the upload folder is a folder of the site for that session:
// 301 without its slash, 403 with it. Another session has no such folder.
func TestUploadFolder(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var page string
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "upload" {
				page = m.Match.Path
			}
		}
	}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("document", "passport.pdf")
	fw.Write([]byte("%PDF-1.4\n%%EOF\n"))
	mw.Close()
	req := httptest.NewRequest("POST", page, &form)
	req.RemoteAddr = "192.0.2.16:40000"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	dir := regexp.MustCompile(regexp.QuoteMeta(s.P.world.Web.UploadURL) + `/CUS-\d{6}`).FindString(rec.Body.String())
	if dir == "" {
		t.Fatalf("upload to %s: %d, no folder named", page, rec.Code)
	}
	if rec := iisGet(s, "GET", dir+"/passport.pdf", "192.0.2.16"); rec.Code != 200 {
		t.Fatalf("the uploaded file: %d", rec.Code)
	}
	forbidden, _ := os.ReadFile("../../personas/brindlewood/pages/403.html")
	if rec := iisGet(s, "GET", dir, "192.0.2.16"); rec.Code != 301 || rec.Header().Get("Location") != "http://example.com"+dir+"/" {
		t.Errorf("%s: %d %q", dir, rec.Code, rec.Header().Get("Location"))
	}
	if rec := iisGet(s, "GET", dir+"/", "192.0.2.16"); rec.Code != 403 || rec.Body.String() != string(forbidden) {
		t.Errorf("%s/: %d", dir, rec.Code)
	}
	for _, u := range []string{dir, dir + "/"} {
		if rec := iisGet(s, "GET", u, "198.51.100.42"); rec.Code != 404 {
			t.Errorf("another session: %s: %d", u, rec.Code)
		}
	}
}

// envField is a setting's value in a dotenv file: the first whose name ends in one of suffixes.
func envField(env string, suffixes ...string) string {
	for _, l := range strings.Split(env, "\n") {
		for _, s := range suffixes {
			if k, v, _ := strings.Cut(l, "="); strings.HasSuffix(k, s) {
				return strings.Trim(v, `"`)
			}
		}
	}
	return ""
}

// envMisfit is the first thing in a site .env that an IIS site's file would not have: a web
// framework's settings, a database or cache on localhost, or a placeholder address. "" for none.
func envMisfit(env string) string {
	for _, name := range []string{"APP_KEY=", "APP_URL=", "DJANGO_", "DATABASE_URL=", "REDIS_", "SESSION_SECRET="} {
		if strings.Contains(env, "\n"+name) {
			return name
		}
	}
	for _, v := range []string{"localhost", "127.0.0.1", "example.com", "mysql://", "postgres://"} {
		if strings.Contains(env, v) {
			return v
		}
	}
	return ""
}

// The .env in the site's root leaks a login per session, issued through the tracker, so it logs
// in at the back office and over SSH at the host the client reached, and the export job's database
// login works with psql through that SSH login; its mail and AWS secrets are issued too. Its
// download is logged at stage 1 with T1552.001. No check prints the file or a password from it.
func TestEnvFile(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var tel intelLog // the SSH listener logs from its own goroutines
	s := NewServer(p, NewTelemetry(&tel))
	s.Pool, s.NoDelay = pool, true
	s.SSHHost, s.SSHPort = "bwp-db01", "22"
	logged := func() []map[string]any { return events(bytes.NewBufferString(tel.String())) }
	const pub = "203.0.113.7" // the address the client reached
	envGet := func(host, from string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/.env", nil)
		req.Host, req.RemoteAddr = host, from+":40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	rec := envGet(pub, "192.0.2.14")
	env, h := rec.Body.String(), rec.Header()
	if rec.Code != 200 || h.Get("Content-Type") != "text/plain" || h.Get("Accept-Ranges") != "bytes" || h.Get("Server") != "Microsoft-IIS/10.0" ||
		h.Get("X-AspNet-Version") != "" || h.Get("Set-Cookie") != "" {
		t.Fatalf(".env: %d %v", rec.Code, h)
	}
	var rs *Respond
	for _, pl := range s.enabled {
		if m := pl.lureLogin(); m != nil {
			rs = &m.Respond
		}
	}
	realm := p.world.Table(rs.Table).Credential.Realm
	user := envField(env, "_BACKOFFICE_USER", "_BACKOFFICE_USERNAME")
	u, err := url.Parse(envField(env, "_BACKOFFICE_URL", "_PORTAL_URL", "_ADMIN_URL"))
	if err != nil {
		t.Fatal("the back-office URL does not parse")
	}
	if u.Scheme != "http" || u.Host != pub || u.Path != rs.Login || user != rs.LureUser {
		t.Errorf("back office: %q %q %q, user %q", u.Scheme, u.Host, u.Path, user)
	}
	if host, port, sshUser := envField(env, "_SSH_HOST"), envField(env, "_SSH_PORT"), envField(env, "_SSH_USER", "_SSH_USERNAME"); host != pub || port != "22" || sshUser != "bwpadmin" {
		t.Errorf("SSH: host %q port %q user %q", host, port, sshUser)
	}
	// the export job's settings: the internal database, mail at the public host, the made-up AWS key
	w := p.world
	if envField(env, "DB_HOST") != "bwp-db01" || envField(env, "DB_PORT") != "5432" || envField(env, "DB_DATABASE") != w.DBName || envField(env, "DB_USERNAME") != w.DB.User ||
		envField(env, "MAIL_HOST") != pub || envField(env, "MAIL_PORT") != "587" || !strings.HasSuffix(envField(env, "MAIL_USERNAME"), "@"+w.Domain) {
		t.Errorf("export job: DB %q:%q/%q as %q, mail %q:%q as %q", envField(env, "DB_HOST"), envField(env, "DB_PORT"), envField(env, "DB_DATABASE"), envField(env, "DB_USERNAME"),
			envField(env, "MAIL_HOST"), envField(env, "MAIL_PORT"), envField(env, "MAIL_USERNAME"))
	}
	if id, sk := envField(env, "AWS_ACCESS_KEY_ID"), envField(env, "AWS_SECRET_ACCESS_KEY"); !strings.HasPrefix(id, "AKIA") || len(id) != 20 || len(sk) != 40 || envField(env, "AWS_DEFAULT_REGION") != "eu-west-2" {
		t.Errorf("AWS key: %d and %d characters", len(id), len(sk))
	}
	for _, l := range strings.Split(env, "\n") {
		if k, v, _ := strings.Cut(l, "="); (strings.HasSuffix(k, "_HOST") || strings.HasSuffix(k, "_URL")) && strings.Contains(strings.ToLower(v), strings.ToLower(w.Domain)) {
			t.Errorf("%s names a host in the company's public domain, though the client came by address", k)
		}
	}
	// a front-end build's and a script's file, deployed to the web server; no web framework's settings
	if bad := envMisfit(env); bad != "" {
		t.Errorf("the .env has %q", bad)
	}
	// its comments on the export job say only what the world shows: settle-export.bat copies CSVs to
	// the backup share; no other script, scheduled time, mail or S3 step
	if wf := w.WinHost(w.Web.Host); wf == nil || !strings.Contains(wf.Files[`C:\Temp\settle-export.bat`], `backups$`) {
		t.Fatal("the world's export script is gone: update siteJobNotes")
	}
	if !slices.ContainsFunc(siteJobNotes, func(n string) bool { return strings.Contains(env, n+"\n") }) {
		t.Errorf("no export note in the .env:\n%s", env)
	}
	for _, n := range siteJobNotes {
		if l := strings.ToLower(n); !strings.Contains(l, "backup share") || strings.Contains(l, "s3") || strings.Contains(l, "mail") || strings.Contains(l, ".js") || clockTime.MatchString(l) {
			t.Errorf("export note %q says what the world does not show", n)
		}
	}
	// the host the client named: a name in the company's domain or an address is used, with its port;
	// a made-up name is not, and the web server's own name stands in
	for _, c := range []struct{ host, url, ssh string }{
		{"WWW." + strings.ToUpper(w.Domain), "www." + w.Domain, "www." + w.Domain},
		{"[2001:db8::7]:8080", "[2001:db8::7]:8080", "2001:db8::7"},
		{pub + ":80", pub, pub},
		{"scanner.invalid", strings.ToLower(w.Web.Host), strings.ToLower(w.Web.Host)},
		{"", strings.ToLower(w.Web.Host), strings.ToLower(w.Web.Host)},
	} {
		e := envGet(c.host, "192.0.2.14").Body.String()
		u, _ := url.Parse(envField(e, "_BACKOFFICE_URL", "_PORTAL_URL", "_ADMIN_URL"))
		if u == nil || u.Host != c.url || envField(e, "_SSH_HOST") != c.ssh || envField(e, "MAIL_HOST") != c.ssh {
			t.Errorf("Host %q: back office at %v, SSH at %q, mail at %q", c.host, u, envField(e, "_SSH_HOST"), envField(e, "MAIL_HOST"))
		}
		if envField(e, "_BACKOFFICE_PASSWORD") != envField(env, "_BACKOFFICE_PASSWORD") || envField(e, "_SSH_PASSWORD") != envField(env, "_SSH_PASSWORD") {
			t.Errorf("Host %q: the session's passwords changed with the host", c.host)
		}
	}
	// no AWS credentials file: IIS has no MIME type for a file with no extension
	if rec := iisGet(s, "GET", "/.aws/credentials", "192.0.2.14"); rec.Code != 404 {
		t.Errorf("/.aws/credentials: %d", rec.Code)
	}
	if h := envField(env, "DEPLOY_HOST"); h != strings.ToLower(p.world.Web.Host) || envField(env, "NODE_ENV") != "production" {
		t.Errorf("deploy host %q", h)
	}
	for i := range 12 { // other deployments' variants
		k := &LureKit{Name: "site", User: "u", Pass: "p", LoginURL: "http://h/x"}
		if bad := envMisfit(p.siteEnv(fmt.Appendf(nil, "site-env-%02d-0123456789", i), k)); bad != "" {
			t.Errorf("variant %d has %q", i, bad)
		}
	}
	var req map[string]any
	issued := map[string]string{} // realm -> the secret cred_issued logged, in clear
	for _, ev := range logged() {
		switch ev["event"] {
		case "request":
			if ev["trigger"] == "env.download" {
				req = ev
			}
		case "cred_issued":
			issued[fmt.Sprint(ev["realm"])], _ = ev["secret"].(string)
		}
	}
	if req == nil || req["stage"] != 1.0 || fmt.Sprint(req["attack"]) != "[T1552.001]" {
		t.Errorf("request event: trigger %v stage %v attack %v", req["trigger"], req["stage"], req["attack"])
	}
	for r, name := range map[string]string{realm: "_BACKOFFICE_PASSWORD", "ssh": "_SSH_PASSWORD", "postgres": "DB_PASSWORD", "smtp": "MAIL_PASSWORD",
		"awskey": "AWS_ACCESS_KEY_ID", "awssecret": "AWS_SECRET_ACCESS_KEY"} {
		if v := envField(env, name); v == "" || issued[r] != v {
			t.Errorf("cred_issued for realm %s does not log the .env's %s in clear (realms %v)", r, name, slices.Sorted(maps.Keys(issued)))
		}
	}
	if again := envGet(pub, "192.0.2.14").Body.String(); again != env {
		t.Error("a second download gave the session other values")
	}
	other := envGet(pub, "198.51.100.41")
	if a, b := envField(env, "_BACKOFFICE_PASSWORD"), envField(other.Body.String(), "_BACKOFFICE_PASSWORD"); a == "" || a == b {
		t.Error("two sessions share a back-office password, or there is none")
	}

	login := func(pass string) int {
		form := url.Values{rs.UserField: {user}, rs.PassField: {pass}}
		req := httptest.NewRequest("POST", u.Path, strings.NewReader(form.Encode()))
		req.RemoteAddr = "203.0.113.40:40000" // another address: the password is the session's wherever it is used
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := login("Winter2026!"); c != 200 {
		t.Errorf("a guessed password: %d", c)
	}
	// An uncommon guess logs on and is pinned: after it only the issued path takes the .env's password.
	if c := login("Tq8-uncommon-guess"); c != 302 {
		t.Errorf("an uncommon guessed password: %d", c)
	}
	if c := login(envField(env, "_BACKOFFICE_PASSWORD")); c != 302 {
		t.Fatalf("the .env's back-office login: %d", c)
	}
	// issuedLogon checks the last cred_tried event for user: it logged on as issued, not as a guess,
	// in the session the .env was shown to (the two sessions merged).
	var owner string
	for _, ev := range logged() {
		if ev["event"] == "request" && ev["ip"] == "192.0.2.14" && owner == "" {
			owner, _ = ev["adversary"].(string)
		}
	}
	issuedLogon := func(name, user string) {
		var last map[string]any
		for _, ev := range logged() {
			if ev["event"] == "cred_tried" && ev["user"] == user {
				last = ev
			}
		}
		if last == nil || last["ok"] != true || last["guessed"] != nil || last["adversary"] != owner {
			t.Errorf("%s: cred_tried %v, want ok, no guess, adversary %s", name, last, owner)
		}
	}
	issuedLogon("back office", user)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	dial := func(pass string) error {
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: envField(env, "_SSH_USER", "_SSH_USERNAME"),
			Auth: []ssh.AuthMethod{ssh.Password(pass)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			cl.Close()
		}
		return err
	}
	dial("Tq8-uncommon-guess") // pins the account when it takes guesses
	if err := dial(envField(env, "_SSH_PASSWORD")); err != nil {
		t.Fatalf("the .env's SSH login: %v", err)
	}
	issuedLogon("SSH", envField(env, "_SSH_USER", "_SSH_USERNAME"))
	// the export job's database login, from the SSH login's shell: psql takes it, and a guess fails
	psql := func(pass string) string {
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: envField(env, "_SSH_USER", "_SSH_USERNAME"),
			Auth: []ssh.AuthMethod{ssh.Password(envField(env, "_SSH_PASSWORD"))}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		se, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, _ := se.CombinedOutput("PGPASSWORD='" + pass + "' psql -h " + envField(env, "DB_HOST") + " -p " + envField(env, "DB_PORT") + " -U " + envField(env, "DB_USERNAME") +
			" " + envField(env, "DB_DATABASE") + " -c 'select count(*) from customers'")
		return string(out)
	}
	if out := psql(envField(env, "DB_PASSWORD")); !strings.Contains(out, " count") {
		t.Errorf("the .env's database login through SSH: psql printed %d bytes without a count", len(out))
	}
	if out := psql("Tq8-uncommon-guess"); !strings.Contains(out, "password authentication failed") {
		t.Errorf("a guessed database password through SSH: psql printed %d bytes without a refusal", len(out))
	}

	// without an SSH listener the file names none
	s2 := load(t)
	s2.NoDelay = true
	if rec := iisGet(s2, "GET", "/.env", "192.0.2.15"); rec.Code != 200 || strings.Contains(rec.Body.String(), "_SSH_") {
		t.Errorf("no SSH listener: %d, or the file names SSH", rec.Code)
	}
}
