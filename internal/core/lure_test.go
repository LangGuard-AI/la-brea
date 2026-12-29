package core

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/vite"
)

var testLureKey = []byte("0123456789abcdef-lure")

// A lure's password is the same every time, differs per lure, account and key, and reads as a
// generated password: no characters a config or script eats, several tools' shapes.
func TestLurePassword(t *testing.T) {
	pw := LurePassword(testLureKey, "shop", "web:admin", "svc")
	if LurePassword(testLureKey, "shop", "web:admin", "svc") != pw {
		t.Fatal("not deterministic")
	}
	for _, other := range []string{LurePassword(testLureKey, "shop2", "web:admin", "svc"), LurePassword(testLureKey, "shop", "ssh", "svc"),
		LurePassword(testLureKey, "shop", "web:admin", "svc2"), LurePassword([]byte("another-key-0123456"), "shop", "web:admin", "svc")} {
		if other == pw {
			t.Fatal("a lure, account or key shares a password with another")
		}
	}
	lens := map[int]bool{}
	for i := range 200 {
		pw := LurePassword(testLureKey, fmt.Sprintf("lure-%d", i), "web:admin", "svc")
		if len(pw) < 16 || len(pw) > 64 || strings.ContainsAny(pw, "%^ '\"`\\$&;<>") || strings.ContainsAny(pw[:1], "/!#*@-_=?.") {
			t.Fatalf("password %q: wrong length or unsafe characters", pw)
		}
		lens[len(pw)] = true
	}
	if len(lens) < 6 {
		t.Fatalf("lengths %v: one shape", lens)
	}
}

// Lure credentials log in only with the key and a listed lure name; each adversary that uses one
// stays its own, and lure_used logs the password in clear (secret), as cred_issued does.
func TestLureCredentials(t *testing.T) {
	var log bytes.Buffer
	tr := NewTracker(DefaultBudget, NewTelemetry(&log))
	a, _ := tr.Resolve(nil, "ua:nuclei|203.0.113.5")
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	pw := LurePassword(testLureKey, "shop", "web:admin", "svc")
	if tr.CheckIssued(a, "web:admin", "svc", pw) {
		t.Fatal("lure credential accepted with lures off")
	}
	tr.LureKey, tr.Lures = testLureKey, []string{"blog"}
	if tr.CheckIssued(a, "web:admin", "svc", pw) {
		t.Fatal("unlisted lure accepted")
	}
	tr.Lures = []string{"blog", "shop"}
	if tr.CheckIssued(a, "web:admin", "svc", "Winter2026!") || tr.CheckIssued(a, "web:admin", "svc", LurePassword(testLureKey, "retired", "web:admin", "svc")) ||
		tr.CheckIssued(a, "web:admin", "other", pw) {
		t.Fatal("guessed, retired-lure or other account's credential accepted")
	}
	if !tr.CheckIssued(a, "web:admin", "svc", pw) || !tr.CheckIssued(a, "web:admin", "svc", pw) || !tr.CheckIssued(b, "web:admin", "svc", pw) {
		t.Fatal("listed lure credential rejected")
	}
	if tr.Root(a) == tr.Root(b) {
		t.Fatal("two scanners using one leak were merged")
	}
	if tr.Issue(a, "web:admin", "svc") != pw {
		t.Fatal("the account's issued password disagrees with the leak")
	}
	// b folded into c (b used c's minted credential) keeps the lure out of the shared credentials.
	c, _ := tr.Resolve(nil, "ua:curl|192.0.2.4")
	tr.CheckIssued(b, "ssh", "root@db", tr.Issue(c, "ssh", "root@db"))
	d, _ := tr.Resolve(nil, "ua:go|192.0.2.5")
	if !tr.CheckIssued(d, "web:admin", "svc", pw) || tr.Root(d) == tr.Root(c) || tr.Root(b) != tr.Root(c) {
		t.Fatal("a merge put the lure credential in the shared credentials")
	}
	// e was shown the account's minted password first (a dump): the leak is refused but still alerts.
	e, _ := tr.Resolve(nil, "ua:zgrab|192.0.2.6")
	if x := tr.Issue(e, "web:admin", "svc"); x == pw || tr.CheckIssued(e, "web:admin", "svc", pw) || !tr.CheckIssued(e, "web:admin", "svc", x) {
		t.Fatal("an account took a second password from the leak")
	}
	if !strings.Contains(log.String(), `"stale":true`) {
		t.Fatal("stale lure use not logged")
	}
	used := eventsNamed(&log, "lure_used")
	if len(used) != 4 {
		t.Fatalf("%d lure_used events, want one per adversary:\n%s", len(used), log.String())
	}
	for _, ev := range used {
		if ev["lure"] != "shop" || ev["secret"] != pw || ev["secret_sha256"] != nil {
			t.Errorf("lure_used %v, want lure shop and the password in clear in secret", ev)
		}
	}
	var v []string
	for _, x := range tr.Snapshot() {
		v = append(v, strings.Join(x.Lures, ","))
	}
	if strings.Join(v, " ") != "shop shop shop shop" {
		t.Fatalf("admin view lures %v", v)
	}
}

// The kit's leaked credentials log in at the back office and over SSH of a server built from the
// same deployment, once the lure is listed, through the lure and not as a guess. cred_tried and
// lure_used log the passwords in clear. A session shown another password for the account first is
// refused the leak, and that is no guess either.
func TestLureKitLogsIn(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log intelLog
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay, s.SSHHost = pool, true, "bwp-db01" // -ssh-listen: the kit's SSH host
	k, err := s.P.Lure(testLureKey, "shop", "backoffice.example.net", "bwp-db01", "22", map[string]string{"rules": "http://backoffice.example.net:3000"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteLureKit(dir, k); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"README.txt", "robots.txt", "nginx.conf", "apache.htaccess", "Caddyfile", "express.js", "aspnetcore.cs", "flask_lure.py"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || !strings.Contains(string(b), "env") {
			t.Fatalf("%s: %v", f, err)
		}
	}
	env, _ := os.ReadFile(filepath.Join(dir, "env"))
	get := func(suffixes ...string) string {
		for _, l := range strings.Split(string(env), "\n") {
			for _, s := range suffixes {
				if k, v, _ := strings.Cut(l, "="); strings.HasSuffix(k, s) {
					return strings.Trim(v, `"`)
				}
			}
		}
		return ""
	}
	u, err := url.Parse(get("_BACKOFFICE_URL", "_PORTAL_URL", "_ADMIN_URL"))
	if err != nil || u.Host != "backoffice.example.net" || get("_SSH_HOST") != "backoffice.example.net" || get("_SSH_PORT") != "22" {
		t.Fatalf("leak:\n%s", env)
	}
	// the back office is on the planned site port, tcp 80: no https, no -listen :443 step
	readme, _ := os.ReadFile(filepath.Join(dir, "README.txt"))
	if u.Scheme != "http" || u.Port() != "" || strings.Contains(string(readme), ":443") || !strings.Contains(string(readme), "http://backoffice.example.net/") {
		t.Fatalf("back office %s, README:\n%s", u, readme)
	}
	k2 := *k // a deployment that serves the site with -tls-cert
	k2.SiteAt("https://backoffice.example.net")
	if k2.LoginURL != "https://backoffice.example.net"+k.LoginPath || !strings.Contains(siteStep(&k2), "certificate for backoffice.example.net") {
		t.Fatalf("TLS site: %s, %s", k2.LoginURL, siteStep(&k2))
	}
	if !strings.Contains(k2.Env, k2.LoginURL) || strings.Contains(k2.Env, "http://backoffice.example.net"+k.LoginPath) || k.Env == k2.Env {
		t.Fatalf("TLS site: the leaked file does not name %s", k2.LoginURL) // the file holds the kit's passwords: not printed
	}
	var rs *Respond
	for _, pl := range s.P.plugins {
		for _, m := range pl.Modules {
			if m.Respond.LureUser != "" {
				rs = &m.Respond
			}
		}
	}
	boUser, boPass, sshUser, sshPass := get("_BACKOFFICE_USER", "_BACKOFFICE_USERNAME"), get("_BACKOFFICE_PASSWORD"), get("_SSH_USER", "_SSH_USERNAME"), get("_SSH_PASSWORD")
	const pin = "Tq8-uncommon-guess" // an uncommon guess logs on first and is pinned: only the lure path takes the leak after it
	login := func(from, pass string) int {
		form := url.Values{rs.UserField: {boUser}, rs.PassField: {pass}}
		req := httptest.NewRequest("POST", u.Path, strings.NewReader(form.Encode()))
		req.RemoteAddr = from + ":40000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	// lastTry is the last cred_tried event for user.
	lastTry := func(user string) (last map[string]any) {
		for _, ev := range events(bytes.NewBufferString(log.String())) {
			if ev["event"] == "cred_tried" && ev["user"] == user {
				last = ev
			}
		}
		return last
	}
	// byLure checks that the leak logged on through the lure: ok, no guess, the password in clear.
	byLure := func(name, user, pass string) {
		ev := lastTry(user)
		if ev == nil || ev["ok"] != true || ev["guessed"] != nil || ev["password"] != pass || ev["secret_sha256"] != nil {
			t.Errorf("%s: cred_tried %v, want ok, no guess and the leak's password in clear", name, ev)
		}
	}
	if c := login("198.51.100.20", pin); c != 302 {
		t.Fatalf("uncommon guess: %d", c)
	}
	if c := login("198.51.100.20", boPass); c != 200 {
		t.Fatal("lure credential logged in before -lures listed it")
	}
	s.T.LureKey, s.T.Lures = testLureKey, []string{"shop"}
	if c := login("198.51.100.20", boPass); c != 302 {
		t.Fatalf("leaked back-office login: %d", c)
	}
	byLure("back office", boUser, boPass)

	// A session shown the account's minted password first takes the leak as an old config: refused,
	// and not a guess, although no password is pinned for it.
	stale, _ := s.T.Resolve(nil, "ua:|198.51.100.21")
	s.T.Issue(stale, s.P.world.Table(rs.Table).Credential.Realm, boUser)
	if c := login("198.51.100.21", boPass); c != 200 {
		t.Fatalf("stale leak at the back office: %d", c)
	}
	if ev := lastTry(boUser); ev == nil || ev["ok"] != false || ev["guessed"] != nil || ev["password"] != boPass || ev["secret_sha256"] != nil {
		t.Errorf("stale leak: cred_tried %v, want refused, no guess, the leak's password in clear", ev)
	}
	if !strings.Contains(log.String(), `"stale":true`) {
		t.Error("stale lure use not logged")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	dial := func(pass string) error {
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: sshUser, Auth: []ssh.AuthMethod{ssh.Password(pass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			cl.Close()
		}
		return err
	}
	dial(pin) // pins the account when it takes guesses
	if err := dial(sshPass); err != nil {
		t.Fatalf("leaked SSH login: %v\n%s", err, env)
	}
	byLure("SSH", sshUser, sshPass)
	used := map[string]bool{}
	for _, ev := range eventsNamed(&log, "lure_used") {
		if ev["secret_sha256"] == nil {
			used[fmt.Sprint(ev["secret"])] = true
		}
	}
	if !used[boPass] || !used[sshPass] {
		t.Errorf("lure_used secrets %v, want the back-office and SSH kit passwords in clear", used)
	}

	// The rules API: the env names it, the site's client carries the key, and the key logs lure_used.
	js, _ := os.ReadFile(filepath.Join(dir, "rules-client.js"))
	snippet, _ := os.ReadFile(filepath.Join(dir, "rules-snippet.html"))
	robots, _ := os.ReadFile(filepath.Join(dir, "robots.txt"))
	key := get("_RULES_API_KEY")
	if get("_RULES_API_URL") != "http://backoffice.example.net:3000" || key == "" || !strings.Contains(string(js), `"`+key+`"`) ||
		!strings.Contains(string(js), `post("/api/validate", rule)`) || !strings.Contains(string(js), "Node.js v26.15.0") ||
		!strings.Contains(string(snippet), `src="/assets/js/rules-client.js"`) || !strings.Contains(string(robots), "Disallow: /assets/js/rules-client.js") {
		t.Fatalf("API lure:\n%s\n%s\n%s", env, js, snippet)
	}
	a, _ := s.T.Resolve(nil, "ua:python|198.51.100.9")
	sv := s.service("rules")
	req := &vite.HTTPRequest{Method: "GET", Target: "/info", Proto: "HTTP/1.1", Header: [][2]string{{"X-Api-Key", key}}}
	if res, ok := s.nodeRequest(a, "198.51.100.9", sv.module("node"), req); !ok || res.Status != 200 || s.T.Issue(a, "rules", lureAPIUser) != key {
		t.Fatalf("the leaked API key was not taken as the lure's: %v %d", ok, res.Status)
	}
}

// A listed kit's password is logged in clear on any account: the SSH kit password tried for root
// or piped to sudo -S, and the back-office kit password tried for another account or typed at the
// sudo prompt. lure_used logs the kit password its own account took in clear too (secret).
func TestLureLoggedOnAnyAccount(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay, s.SSHHost = pool, true, "bwp-db01"
	s.T.LureKey, s.T.Lures = testLureKey, []string{"shop"}
	k, err := s.P.Lure(testLureKey, "shop", "backoffice.example.net", "bwp-db01", "22", nil)
	if err != nil {
		t.Fatal(err)
	}
	var rs *Respond
	for _, pl := range s.P.plugins {
		for _, m := range pl.Modules {
			if m.Respond.LureUser != "" {
				rs = &m.Respond
			}
		}
	}
	tb := s.P.world.Table(rs.Table)
	other := ""
	for _, row := range tb.Rows {
		if u := row[tb.Col(tb.Credential.UserColumn)]; u != k.User && other == "" {
			other = u
		}
	}
	login := func(from, user, pass string) int {
		form := url.Values{rs.UserField: {user}, rs.PassField: {pass}}
		req := httptest.NewRequest("POST", rs.Login, strings.NewReader(form.Encode()))
		req.RemoteAddr = from + ":40000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	login("198.51.100.30", other, k.Pass)
	if c := login("198.51.100.32", k.User, k.Pass); c != 302 { // the kit's own account: through the lure
		t.Fatalf("leaked back-office login: %d", c)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	if cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password(k.SSHPass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}); err == nil {
		cl.Close()
	}
	// sudo -S with the SSH kit password piped in, and the back-office kit password typed at the
	// interactive sudo prompt
	adv, _ := s.T.Resolve(nil, "ssh|198.51.100.31")
	s.sshRun(adv, "bwp-db01", "bwpadmin", nil, "echo '"+k.SSHPass+"' | sudo -S id")
	pw := s.T.Issue(adv, "ssh", "bwpadmin@bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	se.Shell()
	io.WriteString(in, "sudo -i\r"+k.Pass+"\rx\ry\rexit\r")
	se.Wait()

	seen := map[string]bool{}
	for _, e := range eventsNamed(log, "cred_tried") {
		for _, c := range []struct{ realm, user, pw string }{
			{tb.Credential.Realm, other, k.Pass}, {"ssh", "root", k.SSHPass}, {"sudo:bwp-db01", "bwpadmin", k.SSHPass}, {"sudo", "bwpadmin", k.Pass},
		} {
			if e["realm"] == c.realm && e["user"] == c.user && e["password"] == c.pw && e["secret_sha256"] == nil {
				seen[c.realm+" "+c.user] = true
			}
		}
	}
	if len(seen) != 4 {
		t.Errorf("cred_tried with the kit password in clear: %v, want %s, root, sudo -S and the sudo prompt", seen, other)
	}
	var used []map[string]any
	for _, e := range eventsNamed(log, "lure_used") {
		if e["user"] == k.User {
			used = append(used, e)
		}
	}
	if len(used) != 1 || used[0]["secret"] != k.Pass || used[0]["secret_sha256"] != nil {
		t.Errorf("lure_used %v, want one with the back-office kit password in clear in secret", used)
	}
}
