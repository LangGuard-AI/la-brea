package core

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// TestSetPassword: a password set in a shell replaces the session's pin and pins the account for
// its cluster, common or not; another cluster does not get it. After pinTTL the cluster's pin is
// gone and the session keeps its own. The pin is saved with its set mark.
func TestSetPassword(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	join := func(ip string) *Adversary {
		a, _ := tr.Resolve(nil, "ssh|"+ip)
		tr.Signal(a, "ssh", "SSH-2.0-set-test", "")
		return a
	}
	a, b := join("192.0.2.10"), join("198.51.100.20")
	c, _ := tr.Resolve(nil, "ssh|203.0.113.30")
	const acct = "root@db01"
	if !tr.Guess(a, "ssh", acct, "root", "Tulip-Quartz-41") {
		t.Fatal("the first guess failed")
	}
	tr.SetPassword(a, "ssh", acct, "123456", true)
	if tr.Guess(a, "ssh", acct, "root", "Tulip-Quartz-41") || !tr.Guess(a, "ssh", acct, "root", "123456") {
		t.Error("the session's pin is not the password it set")
	}
	if !tr.SetPinned(a, "ssh", acct, "123456") || !tr.SetPinned(b, "ssh", acct, "123456") || !tr.Pinned(b, "ssh", acct, "123456") {
		t.Error("the cluster did not get the password set")
	}
	if tr.SetPinned(b, "ssh", acct, "Tulip-Quartz-41") || tr.SetPinned(c, "ssh", acct, "123456") || tr.Pinned(c, "ssh", acct, "123456") || tr.Guess(c, "ssh", acct, "root", "123456") {
		t.Error("another password or another cluster took the set password")
	}
	tr2, _, _ := trackReload(t, tr, path, clk)
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `"pw":"123456","at":`) || !strings.Contains(string(raw), `"set":true`) {
		t.Fatalf("no set pin line: %s", raw)
	}
	if b2 := advByID(tr2, b.ID); b2 == nil || !tr2.SetPinned(b2, "ssh", acct, "123456") {
		t.Error("the set pin did not survive the restart")
	}
	clk.add(pinTTL)
	if tr.SetPinned(b, "ssh", acct, "123456") || tr.Pinned(b, "ssh", acct, "123456") {
		t.Error("the cluster's set pin outlived pinTTL")
	}
	if !tr.Guess(a, "ssh", acct, "root", "123456") {
		t.Error("the session lost the password it set")
	}
	tr.SetPassword(a, "ssh", acct, strings.Repeat("k", guessMax+1), true)
	if !tr.Guess(a, "ssh", acct, "root", "123456") {
		t.Error("an over-long password replaced the pin")
	}

	// An account with no ssh login gets the session's pin only; past pinMax a new account gets none.
	tr.SetPassword(a, "ssh", "postgres@db01", "Fern-Cobalt-92", false)
	if !tr.Guess(a, "ssh", "postgres@db01", "postgres", "Fern-Cobalt-92") || tr.SetPinned(b, "ssh", "postgres@db01", "Fern-Cobalt-92") {
		t.Error("a password set for an account with no ssh login: wrong pins")
	}
	for i := 0; tr.pinCount(a) < pinMax; i++ {
		tr.Pin(a, "ssh", fmt.Sprintf("u%d@db01", i), "Moss-Amber-17")
	}
	tr.SetPassword(a, "ssh", "root@db09", "Orchid-Basalt-31", true)
	if tr.pinCount(a) != pinMax || tr.SetPinned(b, "ssh", "root@db09", "Orchid-Basalt-31") {
		t.Error("a password set past pinMax pinned the account")
	}
}

// pinCount is the number of session pins a's root holds.
func (t *Tracker) pinCount(a *Adversary) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(root(a).pins)
}

// TestSetPinJoined: a password set in a cluster that later joins an older one logs on for the
// joined cluster; a logon of the joined cluster looks through the pins for one only when a password
// was set for the account, so a guessed pin stays where it was until a guess moves it.
func TestSetPinJoined(t *testing.T) {
	tr, _, clk := trackTracker(t)
	join := func(ip, sig string) *Adversary {
		a, _ := tr.Resolve(nil, "ssh|"+ip)
		tr.Signal(a, "ssh", sig, "")
		return a
	}
	a := join("192.0.2.10", "SSH-2.0-set-old")
	clk.add(time.Minute)
	x, y := join("198.51.100.20", "SSH-2.0-set-new"), join("198.51.100.21", "SSH-2.0-set-new")
	const guessed, set = "root@db01", "root@db02"
	if !tr.Guess(y, "ssh", guessed, "root", "Tulip-Quartz-41") {
		t.Fatal("the first guess failed")
	}
	tr.SetPassword(y, "ssh", set, "123456", true)
	before := tr.clusterID(y.ID)
	tr.Signal(x, "ssh", "SSH-2.0-set-old", "") // x's cluster joins a's
	d := join("192.0.2.44", "SSH-2.0-set-old")
	if id := tr.clusterID(a.ID); id == before || tr.clusterID(y.ID) != id || tr.clusterID(d.ID) != id {
		t.Fatalf("clusters did not join: a %s, y %s, d %s", id, tr.clusterID(y.ID), tr.clusterID(d.ID))
	}
	if !tr.SetPinned(d, "ssh", set, "123456") {
		t.Error("the joined cluster's set password does not log on")
	}
	if tr.SetPinned(d, "ssh", guessed, "Tulip-Quartz-41") {
		t.Error("a guessed pin counts as set")
	}
	tr.mu.Lock()
	_, kept := tr.cpins[before+"\x00ssh"+tr.suffix+"\x00"+guessed]
	tr.mu.Unlock()
	if !kept {
		t.Error("a logon with no set password looked through the pins")
	}
	if !tr.Guess(d, "ssh", guessed, "root", "Tulip-Quartz-41") || tr.Guess(d, "ssh", guessed, "root", "Fern-Cobalt-92") {
		t.Error("the joined cluster's guessed pin failed")
	}
}

// TestCredSetShell: chpasswd and passwd as root in a shell log cred_set in clear with the method
// and show T1098; the session then logs on over SSH with the password it set, a common one too,
// as no guess (passwordLogon), and its old password stops working. Another adversary does not get
// it. chpasswd -e logs the hash and pins nothing.
func TestCredSetShell(t *testing.T) {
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
	dial := func(user, pw string) error {
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pw)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			cl.Close()
		}
		return err
	}
	a, _ := s.T.Resolve(nil, "ssh|127.0.0.1")
	res, _ := s.sshRun(a, "bwp-db01", "root", nil, "echo 'root:123456' | chpasswd && grep -c '^root:[$]y[$]j9T[$]' /etc/shadow")
	if res.Exit != 0 || res.Stdout != "1\n" {
		t.Fatalf("chpasswd: %+v", res)
	}
	ev := eventsNamed(log, "cred_set")
	if len(ev) != 1 || ev[0]["user"] != "root" || ev[0]["password"] != "123456" || ev[0]["method"] != "chpasswd" || ev[0]["host"] != "bwp-db01" || ev[0]["adversary"] != s.T.Root(a).ID {
		t.Fatalf("cred_set: %v", ev)
	}
	shown := false
	for _, e := range eventsNamed(log, "attack") {
		shown = shown || e["technique"] == "T1098"
	}
	if !shown {
		t.Error("chpasswd shows no T1098")
	}
	if err := dial("root", "123456"); err != nil {
		t.Fatalf("the password set: %v", err)
	}
	for _, e := range eventsNamed(log, "cred_tried") {
		if e["password"] == "123456" && (e["ok"] != true || e["guessed"] != nil) {
			t.Errorf("cred_tried: %v", e)
		}
	}
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.40")
	none := func() bool { return false }
	if ok, _ := s.passwordLogon(b, "ssh", "root@bwp-db01", "root", "123456", true, none); ok {
		t.Error("another adversary logged on with the password set")
	}

	if res, _ := s.sshRun(a, "bwp-db01", "root", nil, `printf 'Lark-Meadow-77\nLark-Meadow-77\n' | passwd`); res.Exit != 0 {
		t.Fatalf("passwd: %+v", res)
	}
	if ev := eventsNamed(log, "cred_set"); len(ev) != 2 || ev[1]["password"] != "Lark-Meadow-77" || ev[1]["method"] != "passwd" {
		t.Fatalf("cred_set: %v", ev)
	}
	if dial("root", "123456") == nil || dial("root", "Lark-Meadow-77") != nil {
		t.Error("the old password still works, or the new one does not")
	}
	if res, _ := s.sshRun(a, "bwp-db01", "root", nil, `echo 'root:$6$Mq0b$Xy' | chpasswd -e`); res.Exit != 0 {
		t.Fatalf("chpasswd -e: %+v", res)
	}
	if ev := eventsNamed(log, "cred_set"); len(ev) != 3 || ev[2]["hash"] != "$6$Mq0b$Xy" || ev[2]["password"] != nil {
		t.Fatalf("cred_set: %v", ev)
	}
	if dial("root", "Lark-Meadow-77") != nil {
		t.Error("a hash set with -e changed the pin")
	}
	// A password is logged whole, however long. An account with no ssh login (postgres) gets no
	// cluster pin: its password does not open the front door.
	long := strings.Repeat("Quartz-", 50)
	if res, _ := s.sshRun(a, "bwp-db01", "root", nil, "echo 'postgres:"+long+"' | chpasswd && echo postgres:Fern-Cobalt-92 | chpasswd"); res.Exit != 0 {
		t.Fatalf("chpasswd: %+v", res)
	}
	if ev := eventsNamed(log, "cred_set"); len(ev) != 5 || ev[3]["password"] != long || ev[3]["user"] != "postgres" || ev[4]["password"] != "Fern-Cobalt-92" {
		t.Fatalf("cred_set: %v", ev)
	}
	if s.T.SetPinned(a, "ssh", "postgres@bwp-db01", "Fern-Cobalt-92") || !s.T.Pinned(a, "ssh", "postgres@bwp-db01", "Fern-Cobalt-92") {
		t.Error("a password set for an account with no ssh login: a cluster pin, or no session pin")
	}
}

// TestSSHTerminalPasswd: passwd typed at root's terminal asks for the new password twice without
// echoing it, says when none was given, and sets it; a mismatch leaves it unchanged.
func TestSSHTerminalPasswd(t *testing.T) {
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
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("Kestrel-Lantern-58")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	se.Shell()
	io.WriteString(in, "passwd\r\rOrchid-Basalt-31\rOrchid-Basalt-31\rpasswd bwpadmin\ra1b2c3\rd4e5f6\rexit\r")
	se.Wait()
	got := buf.String()
	for _, want := range []string{
		"root@bwp-db01:~# passwd\r\nNew password: \r\nNo password has been supplied.\r\nNew password: \r\nRetype new password: \r\npasswd: password updated successfully\r\nroot@bwp-db01:~# ",
		"passwd bwpadmin\r\nNew password: \r\nRetype new password: \r\nSorry, passwords do not match.\r\npasswd: Authentication token manipulation error\r\npasswd: password unchanged\r\nroot@bwp-db01:~# ",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, "Orchid-Basalt-31") || strings.Contains(got, "a1b2c3") {
		t.Fatal("a password was echoed")
	}
	if ev := eventsNamed(log, "cred_set"); len(ev) != 1 || ev[0]["password"] != "Orchid-Basalt-31" || ev[0]["method"] != "passwd" || ev[0]["user"] != "root" {
		t.Fatalf("cred_set: %v", ev)
	}
}

// TestSSHTerminalPasswdRefused: when the core's hold refuses the session at passwd's prompt, the
// session ends with 255, as a refused command does; no prompt follows.
func TestSSHTerminalPasswdRefused(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&lockedBuf{}))
	s.Pool, s.NoDelay = pool, true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("Kestrel-Lantern-58")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	out, _ := se.StdoutPipe()
	se.Shell()
	const prompt = "root@bwp-db01:~# "
	var got []byte
	for buf := make([]byte, 4096); !bytes.Contains(got, []byte(prompt)); {
		n, err := out.Read(buf)
		if err != nil {
			t.Fatalf("no prompt: %v %q", err, got)
		}
		got = append(got, buf[:n]...)
	}
	s.T.mu.Lock()
	s.T.budget.AllHeldBytes, s.T.heldB = 1, 2 // the server holds too much: the next hold is refused
	s.T.mu.Unlock()
	io.WriteString(in, "passwd\r")
	rest, _ := io.ReadAll(out)
	err = se.Wait()
	if e, ok := err.(*ssh.ExitError); !ok || e.ExitStatus() != 255 {
		t.Fatalf("exit: %v", err)
	}
	if bytes.Contains(rest, []byte("password")) || bytes.Contains(rest, []byte(prompt)) {
		t.Fatalf("output after the refusal: %q", rest)
	}
}

// TestCredSetInWorld: a password set on a host of a world inside the maze is pinned and logged by
// that world's server, for its account there; when the world is not loaded any more it is logged
// with the world and pins nothing.
func TestCredSetInWorld(t *testing.T) {
	log := &lockedBuf{}
	s := worldsOn(t, "worlds-credset", NewTelemetry(log))
	d := gateOf(t, s, "subsidiary-gw")
	c := loadNow(t, s, d)
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	host := strings.ToLower(d.DB)
	s.credSet(s.T.Root(a), shell.Cloud{Service: "cred_set", Class: "chpasswd", Principal: "root@" + d.ID + "|" + d.DB, Call: "Lark-Meadow-77"})
	if !c.T.Pinned(a, "ssh", "root@"+host, "Lark-Meadow-77") || s.T.Pinned(a, "ssh", "root@"+host, "Lark-Meadow-77") {
		t.Error("the password was not pinned in its world only")
	}
	ev := eventsNamed(log, "cred_set")
	if len(ev) != 1 || ev[0]["world"] != d.ID || ev[0]["host"] != host || ev[0]["password"] != "Lark-Meadow-77" || ev[0]["method"] != "chpasswd" {
		t.Fatalf("cred_set: %v", ev)
	}
	s.credSet(s.T.Root(a), shell.Cloud{Service: "cred_set", Class: "passwd", Principal: "root@zz-gone|DB01", Call: "Fern-Cobalt-92"})
	ev = eventsNamed(log, "cred_set")
	if len(ev) != 2 || ev[1]["world"] != "zz-gone" || ev[1]["host"] != "db01" || ev[1]["password"] != "Fern-Cobalt-92" {
		t.Fatalf("cred_set: %v", ev)
	}
	if s.T.Pinned(a, "ssh", "root@db01", "Fern-Cobalt-92") {
		t.Error("a password set in a world not loaded was pinned")
	}
}
