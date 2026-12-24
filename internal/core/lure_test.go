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
	"regexp"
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
// stays its own, and telemetry never holds the password.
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
	if n := strings.Count(log.String(), `"event":"lure_used"`); n != 4 || !strings.Contains(log.String(), Hash(pw)) || strings.Contains(log.String(), pw) ||
		!strings.Contains(log.String(), `"lure":"shop"`) {
		t.Fatalf("%d lure_used events, want one per adversary, hashed:\n%s", n, log.String())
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
// same deployment, once the lure is listed, through the lure and not as a guess. The passwords
// never appear in telemetry: cred_tried holds their hash, as lure_used does. A session shown
// another password for the account first is refused the leak, and that is no guess either.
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
	// byLure checks that the leak logged on through the lure: ok, no guess, its hash and no password.
	byLure := func(name, user, pass string) {
		ev := lastTry(user)
		if ev == nil || ev["ok"] != true || ev["guessed"] != nil || ev["password"] != nil || ev["secret_sha256"] != Hash(pass) {
			t.Errorf("%s: cred_tried %v, want ok, no guess, the leak's hash and no password", name, ev)
		}
	}
	if c := login("198.51.100.20", pin); c != 302 {
		t.Fatalf("uncommon guess: %d", c)
	}
	if c := login("198.51.100.20", boPass); c != 200 {
		t.Fatal("lure credential logged in before -lures listed it")
	}
	listed := len(log.String()) // an unlisted kit's password is no canary: it is logged as any other tried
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
	if ev := lastTry(boUser); ev == nil || ev["ok"] != false || ev["guessed"] != nil || ev["password"] != nil || ev["secret_sha256"] != Hash(boPass) {
		t.Errorf("stale leak: cred_tried %v, want refused, no guess, the leak's hash", ev)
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
	evName := regexp.MustCompile(`"event":"[^"]*"`)
	for _, l := range strings.Split(log.String()[listed:], "\n") {
		if strings.Contains(l, boPass) || strings.Contains(l, sshPass) {
			t.Errorf("telemetry holds a lure kit's password in clear: %s", evName.FindString(l))
		}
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

// A listed kit's password is a canary on any account: the SSH kit password tried for root or piped
// to sudo -S, and the back-office kit password tried for another account or typed at the sudo
// prompt, log only its hash, never the password.
func TestLureHiddenOnAnyAccount(t *testing.T) {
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
	form := url.Values{rs.UserField: {other}, rs.PassField: {k.Pass}}
	req := httptest.NewRequest("POST", rs.Login, strings.NewReader(form.Encode()))
	req.RemoteAddr = "198.51.100.30:40000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.ServeHTTP(httptest.NewRecorder(), req)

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
			if e["realm"] == c.realm && e["user"] == c.user && e["password"] == nil && e["secret_sha256"] == Hash(c.pw) {
				seen[c.realm+" "+c.user] = true
			}
		}
	}
	if len(seen) != 4 {
		t.Errorf("cred_tried with the kit's hash: %v, want %s, root, sudo -S and the sudo prompt", seen, other)
	}
	evName := regexp.MustCompile(`"event":"[^"]*"`)
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, `"event":"ssh_cmd"`) {
			continue // the sudo -S line, logged as typed
		}
		if strings.Contains(l, k.Pass) || strings.Contains(l, k.SSHPass) {
			t.Errorf("telemetry holds a lure kit's password in clear: %s", evName.FindString(l))
		}
	}
}
