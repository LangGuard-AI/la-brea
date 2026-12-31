package core

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/salt"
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
	// get is the value the file gives for one of the kit's logins (leakFields), "" when it has none
	by, _ := leakFields(string(env), k)
	if bad := leakMisnamed(k, by); bad != "" {
		t.Fatalf("leak: %s:\n%s", bad, env)
	}
	vals := map[string]string{}
	for _, kv := range envPairs(string(env)) {
		vals[kv[0]] = kv[1]
	}
	get := func(role string) string { return vals[by[role]] }
	u, err := url.Parse(get("url"))
	if err != nil || u.Host != "backoffice.example.net" || get("ssh-host") != "backoffice.example.net" || by["ssh-port"] != "" && get("ssh-port") != "22" {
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
	boUser, boPass, sshUser, sshPass := get("user"), get("pass"), get("ssh-user"), get("ssh-pass")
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
	key := get("api-key")
	if get("api-url") != "http://backoffice.example.net:3000" || key == "" || !strings.Contains(string(js), `"`+key+`"`) ||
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

// envPairs are a dotenv file's settings in order, with their quotes taken off.
func envPairs(env string) [][2]string {
	var out [][2]string
	for _, l := range strings.Split(env, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(l, "#") || k == "" {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out = append(out, [2]string{k, v})
	}
	return out
}

// leakFields finds k's logins in its file by their values: by role (url, user, pass, ssh-host,
// ssh-port, ssh-user, ssh-pass, api-url, api-key) the setting's name, and the back-office and SSH
// names in the file's order.
func leakFields(env string, k *LureKit) (by map[string]string, order []string) {
	roles := map[string]string{k.LoginURL: "url", k.User: "user", k.Pass: "pass"}
	if k.SSHUser != "" {
		roles[k.Host], roles[k.SSHUser], roles[k.SSHPass] = "ssh-host", "ssh-user", "ssh-pass"
	}
	if k.APIURL != "" {
		roles[k.APIURL], roles[k.APIKey] = "api-url", "api-key"
	}
	by = map[string]string{}
	for _, kv := range envPairs(env) {
		role := roles[kv[1]]
		if role == "" && k.SSHUser != "" && kv[1] == k.SSHPort && strings.Contains(kv[0], "SSH") {
			role = "ssh-port"
		}
		if role == "" {
			continue
		}
		by[role] = kv[0]
		if !strings.HasPrefix(role, "api-") {
			order = append(order, kv[0])
		}
	}
	return by, order
}

// leakMisnamed is the first of k's logins that the file leaves out or names as something else; ""
// when each is there under a name a reader takes for it.
func leakMisnamed(k *LureKit, by map[string]string) string {
	words := map[string][]string{"url": {"_URL", "_ENDPOINT", "_HOST"}, "user": {"_USER", "_USERNAME", "_LOGIN"}, "pass": {"_PASSWORD", "_PASS", "_PWD", "_SECRET"},
		"ssh-host": {"SSH_HOST", "SSH_HOSTNAME", "SSH_SERVER"}, "ssh-port": {"SSH_PORT"}, "ssh-user": {"SSH_USER", "SSH_USERNAME", "SSH_LOGIN"},
		"ssh-pass": {"SSH_PASSWORD", "SSH_PASS", "SSH_PWD"}, "api-url": {"_URL", "_ENDPOINT"}, "api-key": {"_KEY", "_TOKEN"}}
	need := []string{"url", "user", "pass"}
	if k.SSHUser != "" {
		need = append(need, "ssh-host", "ssh-user", "ssh-pass")
	}
	if k.APIURL != "" {
		need = append(need, "api-url", "api-key")
	}
	for _, role := range need {
		if by[role] == "" {
			return role + " missing"
		}
	}
	for role, name := range by {
		if !slices.ContainsFunc(words[role], func(w string) bool { return strings.HasSuffix(name, w) }) ||
			!strings.HasPrefix(role, "ssh-") && strings.Contains(name, "SSH") {
			return role + " named " + name
		}
	}
	return ""
}

var (
	reEnvLine  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*=("[^"]*"|'[^']*'|[^\s"'#]*)$`)
	reAspPaths = regexp.MustCompile(`new\[\] \{ ([^}]*) \}`)
	reFlask    = regexp.MustCompile(`(?m)^for _p in \((.*),\):$`)
)

// envMalformed is the first line of a .env that is neither blank, a comment nor NAME=value with
// closed quotes, or a name set twice; "" when there is none.
func envMalformed(env string) string {
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSuffix(env, "\n"), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, _, _ := strings.Cut(l, "=")
		if !reEnvLine.MatchString(l) || seen[k] {
			return l
		}
		seen[k] = true
	}
	return ""
}

// quotedList is a snippet's list of paths: "a", "b".
func quotedList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		out = append(out, strings.Trim(strings.TrimSpace(p), `"`))
	}
	return out
}

// kitPaths are the paths the kit's ASP.NET snippet serves.
func kitPaths(files map[string]string) []string {
	if m := reAspPaths.FindStringSubmatch(files["aspnetcore.cs"]); m != nil {
		return quotedList(m[1])
	}
	return nil
}

// snippetMisfit is the first of a kit's snippets that does not serve exactly paths, with what it
// serves; "" when all do. The regex snippets are tried on every pool name and on near misses.
func snippetMisfit(files map[string]string, paths []string) string {
	want := slices.Sorted(slices.Values(paths))
	try := slices.Concat([]string{"/.env"}, lurePathPool, []string{"/.envx", "/.env-bak", "/.env.bakx", "/.env.example", "/x/.env", "/.env/", "/.env.swp", "/.ENV", "/lure-x/env"})
	res := map[string]string{"nginx.conf": `(?m)^location ~ (\S+) \{$`, "Caddyfile": `(?m)path_regexp (\S+)$`, "express.js": `(?m)^app\.get\(/(.+)/, `,
		"apache.htaccess": `(?m)^RewriteRule (\^\\\.env\S*) lure-`}
	for _, f := range slices.Sorted(maps.Keys(res)) {
		m := regexp.MustCompile(res[f]).FindStringSubmatch(files[f])
		if m == nil {
			return f + ": no regex"
		}
		src := m[1]
		if f == "express.js" {
			src = strings.ReplaceAll(src, `\/`, "/")
		}
		re, err := regexp.Compile(src)
		if err != nil {
			return f + ": " + err.Error()
		}
		var got []string
		for _, p := range try {
			if f == "apache.htaccess" && re.MatchString(p[1:]) || f != "apache.htaccess" && re.MatchString(p) {
				got = append(got, p)
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			return fmt.Sprintf("%s serves %v", f, got)
		}
	}
	m := reFlask.FindStringSubmatch(files["flask_lure.py"])
	if m == nil || !slices.Equal(quotedList(m[1]), paths) {
		return "flask_lure.py: " + fmt.Sprint(m)
	}
	if !slices.Equal(kitPaths(files), paths) {
		return fmt.Sprintf("aspnetcore.cs serves %v", kitPaths(files))
	}
	if !strings.Contains(files["README.txt"], "leak on "+strings.Join(paths, " ")+"\n") {
		return "README.txt does not list the paths"
	}
	if !strings.Contains(files["robots.txt"], "\nDisallow: /.env\n") || slices.ContainsFunc(paths, func(p string) bool { return !strings.HasPrefix(p, "/.env") }) {
		return "robots.txt does not cover the paths"
	}
	return ""
}

// lureTestPersonas are the shipped persona and a seeded deployment of it, each with the SSH host a
// kit names (its database host).
func lureTestPersonas(t *testing.T) (ps []*Persona, ssh []string) {
	t.Helper()
	for _, seed := range []string{"", "lure fingerprint seed 0123456789"} {
		if seed != "" {
			salt.Set([]byte(seed))
		}
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		salt.Set(nil)
		if err != nil {
			t.Fatal(err)
		}
		h, _, _ := strings.Cut(strings.ToLower(p.world.DB.Host), ".")
		ps, ssh = append(ps, p), append(ssh, h)
	}
	return ps, ssh
}

// Kits of different deployments share no layout a scanner could match: no line is in more than a
// quarter of them, almost every file has its names in an order of its own, the back-office part
// has many forms, and the paths differ. Every framework style is drawn. Each file is well formed
// and names its logins as a reader expects; each kit's snippets serve exactly its paths. The same
// key and name give the same kit, and a node service adds its lines and changes no other.
func TestLureKitFingerprint(t *testing.T) {
	ps, sshHosts := lureTestPersonas(t)
	rng := rand.New(rand.NewPCG(7, 11))
	const n = 320
	lines, seqs, forms, sets, styles := map[string]int{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	for i := range n {
		key := make([]byte, 24)
		for j := range key {
			key[j] = byte(rng.Uint32())
		}
		name := fmt.Sprintf("%s-%d", []string{"shop", "billing", "portal", "ops", "x"}[rng.IntN(5)], rng.IntN(100000))
		p, ssh, services := ps[i%len(ps)], "", map[string]string(nil)
		if i%4 != 3 {
			ssh = sshHosts[i%len(ps)]
		}
		if i%3 == 0 {
			services = map[string]string{"rules": "http://backoffice.example.net:3000"}
		}
		k, err := p.Lure(key, name, "backoffice.example.net", ssh, "22", services)
		if err != nil {
			t.Fatal(err)
		}
		d := p.lureDoc(key, k)
		if d.String() != k.Env {
			t.Fatalf("kit %d: lureDoc and the kit's file differ", i)
		}
		styles[d.style]++
		if l := envMalformed(k.Env); l != "" {
			t.Errorf("kit %d (%s): line %q", i, d.style, l)
		}
		by, order := leakFields(k.Env, k)
		if bad := leakMisnamed(k, by); bad != "" {
			t.Errorf("kit %d (%s): %s", i, d.style, bad)
		}
		seen := map[string]bool{}
		for _, l := range strings.Split(k.Env, "\n") {
			if l != "" && !seen[l] {
				seen[l] = true
				lines[l]++
			}
		}
		var keys []string
		for _, kv := range envPairs(k.Env) {
			keys = append(keys, kv[0])
		}
		seqs[strings.Join(keys, ",")] = true
		forms[strings.Join(order, ",")] = true
		files := k.Files()
		if len(k.Paths) < 4 || k.Paths[0] != "/.env" || len(slices.Compact(slices.Sorted(slices.Values(k.Paths)))) != len(k.Paths) {
			t.Errorf("kit %d: paths %v", i, k.Paths)
		}
		if bad := snippetMisfit(files, k.Paths); bad != "" {
			t.Errorf("kit %d, paths %v: %s", i, k.Paths, bad)
		}
		sets[strings.Join(k.Paths, " ")] = true
		if i%8 == 0 {
			if again, _ := p.Lure(key, name, "backoffice.example.net", ssh, "22", services); !maps.Equal(again.Files(), files) {
				t.Errorf("kit %d: made again, it differs", i)
			}
		}
		if services != nil { // drawn last: without the service, the same file less its lines
			plain, _ := p.Lure(key, name, "backoffice.example.net", ssh, "22", nil)
			d.groups = slices.DeleteFunc(d.groups, func(g envGroup) bool {
				return slices.ContainsFunc(g.vars, func(v envVar) bool { return v.v == k.APIURL })
			})
			if d.String() != plain.Env || !slices.Equal(plain.Paths, k.Paths) {
				t.Errorf("kit %d: a node service changed more than its own lines", i)
			}
		}
	}
	worst, most := "", 0
	for l, c := range lines {
		if c > most || c == most && l < worst {
			worst, most = l, c
		}
	}
	if most > n/4 {
		t.Errorf("(a) %q is in %d of %d kits", worst, most, n)
	}
	if len(seqs) < n*95/100 {
		t.Errorf("(b) %d orders of names in %d kits", len(seqs), n)
	}
	if len(forms) < 40 {
		t.Errorf("(c) %d forms of the back-office part", len(forms))
	}
	if len(sets) < 30 {
		t.Errorf("(d) %d sets of paths", len(sets))
	}
	for _, st := range lureStyles {
		if styles[st.name] == 0 {
			t.Errorf("style %s not drawn in %d kits", st.name, n)
		}
	}
	t.Logf("%d kits: most common line in %d (%q); %d name orders, %d back-office forms, %d path sets; styles %v",
		n, most, worst, len(seqs), len(forms), len(sets), styles)
}

// Each file reads as its framework's loader needs: a value that names another setting
// (${APP_NAME}) comes after that setting, and a cookiecutter-django file uses PostgreSQL, the only
// database that template supports.
func TestLureEnvCoherent(t *testing.T) {
	ps, _ := lureTestPersonas(t)
	rng := rand.New(rand.NewPCG(3, 5))
	ref := regexp.MustCompile(`\$\{([A-Z0-9_]+)\}`)
	styles := map[string]int{}
	for _, p := range ps {
		k, err := p.Lure(testLureKey, "shop", "backoffice.example.net", "", "22", nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 4000 {
			key := make([]byte, 24)
			for j := range key {
				key[j] = byte(rng.Uint32())
			}
			d := p.lureDoc(key, k)
			env := d.String()
			styles[d.style]++
			set := map[string]bool{}
			for _, kv := range envPairs(env) {
				for _, m := range ref.FindAllStringSubmatch(kv[1], -1) {
					if !set[m[1]] {
						t.Errorf("doc %d (%s): %s names %s before it is set", i, d.style, kv[0], m[1])
					}
				}
				set[kv[0]] = true
			}
			if d.style == "django" && set["DJANGO_ADMIN_URL"] && strings.Contains(env, "mysql://") {
				t.Errorf("doc %d: a cookiecutter-django file on MySQL", i)
			}
		}
	}
	t.Logf("styles %v", styles)
}

// Kits made before the file's layout varied still log in: the passwords, the API key and the
// persona's values are the ones the earlier code gave.
func TestLureLoginsKept(t *testing.T) {
	if pw := LurePassword(testLureKey, "shop", "web:admin", "svc"); pw != "OIWMvflNXYo7Kpfb" {
		t.Errorf("LurePassword changed: %q", pw)
	}
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	k, err := p.Lure(testLureKey, "shop", "backoffice.example.net", "bwp-db01", "22", map[string]string{"rules": "http://backoffice.example.net:3000"})
	if err != nil {
		t.Fatal(err)
	}
	if k.Pass != "6b3fb5422789504b4a5775dbcec3b01d05aa7839" || k.SSHPass != "9ClS9r4oJs5jJoToObf5zzmBCV5/0pKmMSnXGsM/K8w=" || k.APIKey != "PPvYFBjDqxfijy8_?8GByea4K8#uwcUx" ||
		k.User != "svc_reporting" || k.SSHUser != "bwpadmin" || k.Realm != "web:admin" || k.LoginURL != "http://backoffice.example.net/admin/Default.aspx" || k.SSHPort != "22" {
		t.Errorf("kit shop: logins changed: %q %q %q %q %q %q %q", k.Pass, k.SSHPass, k.APIKey, k.User, k.SSHUser, k.Realm, k.LoginURL)
	}
	k2, err := p.Lure([]byte("another-lure-key-0123456789"), "billing-2", "bo.example.org", "bwp-db01", "2222", nil)
	if err != nil {
		t.Fatal(err)
	}
	if k2.Pass != "jvJPoaHcSC0Qq19Uupzh8VathS/955wY" || k2.SSHPass != "ELxpnYn8wXAh!FiGo3fvSUxr" || k2.SSHPort != "2222" {
		t.Errorf("kit billing-2: logins changed: %q %q", k2.Pass, k2.SSHPass)
	}
	by, _ := leakFields(k2.Env, k2)
	if bad := leakMisnamed(k2, by); bad != "" || by["ssh-port"] == "" {
		t.Errorf("kit billing-2 (SSH on 2222): %s, port named %q", bad, by["ssh-port"])
	}
}
