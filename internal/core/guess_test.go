package core

import (
	"context"
	"encoding/json"
	"fmt"
	"labrea/internal/proto"
	"labrea/internal/world"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// eventsNamed is the telemetry events called name in log.
func eventsNamed(log fmt.Stringer, name string) []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(log.String(), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(l), &e) == nil && e["event"] == name {
			out = append(out, e)
		}
	}
	return out
}

// TestGuessPolicy: the shared rules. A common guess (any case), the user name and an empty password
// fail; an uncommon guess logs on and is then the account's only password for that adversary; an
// account that does not exist takes nothing.
func TestGuessPolicy(t *testing.T) {
	if len(commonPasswords) < 1000 {
		t.Fatalf("%d common passwords", len(commonPasswords))
	}
	for _, pw := range []string{"123456", "ubuntu", "123qwe", "Winter2026!", "PASSWORD", "P@ssw0rd", "Passw0rd!", "admin@123", "Welcome1", "raspberry", "toor", "VMware123!",
		"123456\r", " admin ", "password\n"} {
		if !commonPassword(pw) {
			t.Errorf("%q is not common", pw)
		}
	}
	if commonPassword("Kestrel-Lantern-58") || commonPassword("") {
		t.Fatal("an uncommon password is common")
	}
	s := load(t)
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.21")
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.22")
	none := func() bool { return false }
	try := func(x *Adversary, user, pw string, exists bool) (ok, guessed bool) {
		return s.passwordLogon(x, "ssh", user+"@bwp-db01", user, pw, exists, none)
	}
	for _, pw := range []string{"", "123456", "UBUNTU", "Root", "rOOt", "Winter2026!", strings.Repeat("Kx9-", 33)} {
		if ok, _ := try(a, "root", pw, true); ok {
			t.Fatalf("%q logged on", pw)
		}
	}
	if ok, _ := try(a, "nosuch", "Kestrel-Lantern-58", false); ok {
		t.Fatal("an account that does not exist took a guess")
	}
	if ok, guessed := try(a, "root", "Kestrel-Lantern-58", true); !ok || !guessed {
		t.Fatal("an uncommon guess failed")
	}
	if ok, _ := try(a, "root", "Orchid-Basalt-31", true); ok {
		t.Fatal("a second password for the account logged on")
	}
	if ok, _ := try(a, "root", "kestrel-lantern-58", true); ok {
		t.Fatal("the pinned password matched in another case")
	}
	if ok, guessed := try(a, "root", "Kestrel-Lantern-58", true); !ok || !guessed {
		t.Fatal("the pinned password failed")
	}
	if ok, _ := try(b, "root", "Orchid-Basalt-31", true); !ok {
		t.Fatal("another adversary's own guess failed")
	}
	if ok, _ := try(a, "bwpadmin", "Orchid-Basalt-31", true); !ok {
		t.Fatal("another account's guess failed")
	}
	if !s.T.Pinned(a, "ssh", "root@bwp-db01", "Kestrel-Lantern-58") || s.T.Pinned(a, "ssh", "root@bwp-db01", "Orchid-Basalt-31") {
		t.Fatal("the pin is not the first password accepted")
	}
}

// TestGuessPinCap: one session pins at most pinMax accounts, and an account named by more than
// credMax bytes takes no guess; a pinned account keeps its password past the cap. A back-office row
// whose user name the session renamed (stacked UPDATE) is checked as stored, so renames pin nothing.
func TestGuessPinCap(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.41")
	none := func() bool { return false }
	for i := range pinMax {
		u := fmt.Sprintf("u%d", i)
		if ok, _ := s.passwordLogon(a, "ssh", u+"@bwp-db01", u, "Kestrel-Lantern-58", true, none); !ok {
			t.Fatalf("guess %d failed", i)
		}
	}
	if ok, _ := s.passwordLogon(a, "ssh", "over@bwp-db01", "over", "Kestrel-Lantern-58", true, none); ok {
		t.Fatal("a guess past the pin cap logged on")
	}
	if ok, _ := s.passwordLogon(a, "ssh", "u0@bwp-db01", "u0", "Kestrel-Lantern-58", true, none); !ok {
		t.Fatal("a pinned account failed past the cap")
	}
	b, _ := s.T.Resolve(nil, "ssh|192.0.2.42")
	long := strings.Repeat("n", credMax+1)
	if ok, _ := s.passwordLogon(b, "ssh", long, long, "Kestrel-Lantern-58", true, none); ok {
		t.Fatal("an account with a name over credMax bytes took a guess")
	}

	var tb *world.Table
	for _, pl := range s.enabled {
		if m := pl.lureLogin(); m != nil {
			tb = s.P.world.Table(m.Respond.Table)
		}
	}
	c, _ := s.T.Resolve(nil, "ua:x|192.0.2.43")
	ov := s.ov(s.T.Root(c))
	_, keys := tb.View(ov, nil)
	ov.Set(tb.Name, keys[0], tb.Credential.UserColumn, "renamed-user")
	if ok, _ := s.checkLogin(c, tb, "renamed-user", "Kestrel-Lantern-58"); ok {
		t.Fatal("a renamed row took a guess")
	}
	if len(s.T.Root(c).pins) != 0 {
		t.Fatal("a renamed row pinned a password")
	}
}

// A back-office login reached inside the network (a shell's curl through fetch) is the same site
// as the front door's: a guess logs on and pins the account there too (README, guess policy).
func TestBackOfficeInsideGuess(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var m *Module
	for _, pl := range s.enabled {
		if x := pl.lureLogin(); x != nil {
			m = x
		}
	}
	tb := s.P.world.Table(m.Respond.Table)
	rows, _ := tb.View(nil, nil)
	user := rows[0][tb.Col(tb.Credential.UserColumn)] // an account the table holds
	out := func(st int, _ string, _ []byte, _ string) *Response {
		return &Response{Status: st, Header: http.Header{}}
	}
	login := func(ctx context.Context, a *Adversary, pass string) int {
		form := url.Values{m.Respond.UserField: {user}, m.Respond.PassField: {pass}}
		req := httptest.NewRequestWithContext(ctx, "POST", "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return s.login(m, a, req, out).Status
	}
	inside := context.WithValue(context.Background(), fetchKey{}, true)
	a, _ := s.T.Resolve(nil, "ua:|192.0.2.51")
	if c := login(inside, a, "123456"); c != 200 {
		t.Fatalf("a common password inside the network: %d", c)
	}
	if c := login(inside, a, "Kestrel-Lantern-58"); c != 302 || !s.T.Pinned(a, tb.Credential.Realm, user, "Kestrel-Lantern-58") {
		t.Fatalf("a guess inside the network: %d", c)
	}
	if c := login(context.Background(), a, "Orchid-Basalt-31"); c != 200 {
		t.Fatalf("another guess at the front door after the pin: %d", c)
	}
	if c := login(context.Background(), a, s.T.Issue(a, tb.Credential.Realm, user)); c != 302 {
		t.Fatalf("an issued password: %d", c)
	}
}

// TestGuessIssued: an issued password logs on first, as no guess, pins the account and keeps working
// beside a pinned guess; a weak secret held for cracking is no guess; a merge keeps the pins.
func TestGuessIssued(t *testing.T) {
	s := load(t)
	none := func() bool { return false }
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.31")
	pw := s.T.Issue(a, "ssh", "bwpadmin@bwp-db01")
	issued := func(x *Adversary, p string) func() bool {
		return func() bool { return s.T.CheckIssued(x, "ssh", "bwpadmin@bwp-db01", p) }
	}
	if ok, guessed := s.passwordLogon(a, "ssh", "bwpadmin@bwp-db01", "bwpadmin", pw, true, issued(a, pw)); !ok || guessed {
		t.Fatal("the issued password failed or counted as a guess")
	}
	if ok, _ := s.passwordLogon(a, "ssh", "bwpadmin@bwp-db01", "bwpadmin", "Kestrel-Lantern-58", true, issued(a, "Kestrel-Lantern-58")); ok {
		t.Fatal("a guess logged on after the issued password")
	}
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.32")
	if ok, _ := s.passwordLogon(b, "ssh", "root@bwp-db01", "root", "Orchid-Basalt-31", true, none); !ok {
		t.Fatal("an uncommon guess failed")
	}
	rpw := s.T.Issue(b, "ssh", "root@bwp-db01")
	rootIssued := func() bool { return s.T.CheckIssued(b, "ssh", "root@bwp-db01", rpw) }
	if ok, guessed := s.passwordLogon(b, "ssh", "root@bwp-db01", "root", rpw, true, rootIssued); !ok || guessed {
		t.Fatal("an issued password failed after a pinned guess")
	}
	if ok, guessed := s.passwordLogon(b, "ssh", "root@bwp-db01", "root", "Orchid-Basalt-31", true, none); !ok || !guessed {
		t.Fatal("the pinned guess failed after the issued password")
	}
	s.T.Hold("drupal", "t.adeyemi", "Quartz-Harbor-19")
	if ok, _ := s.passwordLogon(b, "drupal", "t.adeyemi", "t.adeyemi", "Quartz-Harbor-19", true, none); ok {
		t.Fatal("a secret held for cracking logged on as a guess")
	}
	d, _ := s.T.Resolve(nil, "ssh|203.0.113.33")
	if ok, _ := s.passwordLogon(d, "ssh", "deploy@bwp-db01", "deploy", "Lark-Meadow-77", true, none); !ok {
		t.Fatal("an uncommon guess failed")
	}
	if !s.T.CheckIssued(d, "ssh", "bwpadmin@bwp-db01", pw) || s.T.Root(d) != s.T.Root(a) {
		t.Fatal("the issued password did not link the sessions")
	}
	if !s.T.Pinned(a, "ssh", "deploy@bwp-db01", "Lark-Meadow-77") || !s.T.Pinned(a, "ssh", "bwpadmin@bwp-db01", pw) {
		t.Fatal("a merge lost a pin")
	}
}

// TestSSHGuess: a common guess for root is a refused logon (stage 1, T1110.001); an uncommon one
// reaches the shell, is logged in clear with guessed and shows T1078; it is then root's password for
// the session, and an account the host does not have takes no guess.
func TestSSHGuess(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	dial := func(user, pw string) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pw)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	}
	if _, err := dial("root", "123456"); err == nil {
		t.Fatal("a common guess logged on")
	}
	a, _ := s.T.Resolve(nil, "ssh|127.0.0.1")
	if st := s.T.Root(a).Stage; st != 1 {
		t.Fatalf("stage after a refused guess: %d", st)
	}
	cl, err := dial("root", "Kestrel-Lantern-58")
	if err != nil {
		t.Fatalf("an uncommon guess: %v", err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	if out, err := se.CombinedOutput("whoami"); strings.TrimSpace(string(out)) != "root" {
		t.Fatalf("whoami: %v %q", err, out)
	}
	if _, err := dial("root", "Orchid-Basalt-31"); err == nil {
		t.Fatal("a second password for root logged on")
	}
	if _, err := dial("nosuchuser", "Orchid-Basalt-31"); err == nil {
		t.Fatal("an account the host does not have logged on")
	}
	var refused, guessed, hashed bool
	for _, e := range eventsNamed(log, "cred_tried") {
		_, h := e["secret_sha256"]
		hashed = hashed || h
		refused = refused || e["user"] == "root" && e["password"] == "123456" && e["ok"] == false && e["guessed"] == nil
		guessed = guessed || e["user"] == "root" && e["password"] == "Kestrel-Lantern-58" && e["ok"] == true && e["guessed"] == true
	}
	if !refused || !guessed || hashed {
		t.Fatalf("cred_tried: refused %v, guessed %v, hashed %v", refused, guessed, hashed)
	}
	shown := map[string]bool{}
	for _, e := range eventsNamed(log, "attack") {
		shown[fmt.Sprint(e["trigger"], " ", e["technique"])] = true
	}
	if !shown["ssh.fail T1110.001"] || !shown["ssh.guessed T1078"] {
		t.Fatalf("attack: %v", shown)
	}
	if st := s.T.Root(a).Stage; st < 1 {
		t.Fatalf("stage after a guessed logon: %d", st)
	}
}

// TestSSHPinnedInside: the password a session logged on to an account with works for sshpass inside
// the network, as at the interactive prompt; another password does not.
func TestSSHPinnedInside(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.41")
	w, id := s.P.world, s.T.Root(a).ID
	next := ""
	for _, n := range w.MazeNext(id, "bwp-db01") {
		if w.MazeLinux(n) != nil {
			next = n
			break
		}
	}
	if next == "" {
		t.Fatal("no generated host next to bwp-db01")
	}
	s.T.Pin(a, "ssh", "root@"+strings.ToLower(next), "Kestrel-Lantern-58") // as a guessed logon at its front door pins it
	for pw, want := range map[string]int{"Kestrel-Lantern-58": 0, "Orchid-Basalt-31": 5} {
		res, _ := s.sshRun(a, "bwp-db01", "bwpadmin", nil, "sshpass -p "+pw+" ssh -o StrictHostKeyChecking=no root@"+next+" whoami")
		if res.Exit != want || want == 0 && res.Stdout != "root\n" {
			t.Errorf("%s: exit %d %q %q", pw, res.Exit, res.Stdout, res.Stderr)
		}
	}
	var ok []any
	for _, e := range eventsNamed(log, "cred_tried") {
		ok = append(ok, e["ok"])
	}
	if fmt.Sprint(ok) != "[true false]" && fmt.Sprint(ok) != "[false true]" {
		t.Fatalf("cred_tried ok: %v", ok)
	}
	// sudo -S takes the password the session logged on to an account with: the copy's login is no
	// sudoer, so it gets the sudoers refusal, as at the terminal; another password gets another try.
	login, _, _ := w.MazeLogin(next)
	hk := strings.ToLower(next)
	s.T.Pin(a, "ssh", login+"@"+hk, "Lark-Meadow-77")
	ask := "[sudo] password for " + login + ": "
	if res, _ := s.sshRun(a, hk, login, nil, "echo Lark-Meadow-77 | sudo -S id"); res.Exit != 1 || res.Stderr != ask+login+" is not in the sudoers file.  This incident will be reported.\n" {
		t.Errorf("the pinned password: exit %d %q", res.Exit, res.Stderr)
	}
	if res, _ := s.sshRun(a, hk, login, nil, "printf 'a\\nb\\nc\\n' | sudo -S id"); res.Exit != 1 || res.Stderr != ask+"Sorry, try again.\n"+ask+"Sorry, try again.\n"+ask+"sudo: 3 incorrect password attempts\n" {
		t.Errorf("wrong passwords: exit %d %q", res.Exit, res.Stderr)
	}
}

// TestRDPConnectStage: an RDP connection's X.224 request alone is any scanner's: stage 0, no
// technique, and only its listener event (no cloud record).
func TestRDPConnectStage(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	if _, err := s.P.RDPTLS(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeRDP(ln, s.P.RDPTLS)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(proto.X224Request("svc_settle", 3))
	if _, err := readTPKT(c); err != nil {
		t.Fatal(err)
	}
	a, _ := s.T.Resolve(nil, "rdp|127.0.0.1")
	if st := s.T.Root(a).Stage; st != 0 {
		t.Fatalf("stage after an RDP connect: %d", st)
	}
	var classes []string
	for _, e := range eventsNamed(log, "cloud") {
		if e["service"] == "ad" {
			classes = append(classes, fmt.Sprint(e["class"], e["attack"]))
		}
	}
	if len(classes) != 0 || len(eventsNamed(log, "attack")) != 0 || s.T.Root(a).Steps == 0 {
		t.Fatalf("cloud classes: %q, attack events %d, steps %d", classes, len(eventsNamed(log, "attack")), s.T.Root(a).Steps)
	}
	var connect int
	for _, e := range eventsNamed(log, "listener") {
		if e["service"] == "rdp" && e["phase"] == "connect" {
			connect++
		}
	}
	if connect != 1 {
		t.Fatalf("%d rdp connect events", connect)
	}
}
