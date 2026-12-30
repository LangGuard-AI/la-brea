package core

import (
	"bytes"
	"io"
	"maps"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/model"
	"labrea/internal/shell"
)

// TestBshSSHExecSession runs commands over real SSH from a client address the listener gives: ssh's
// command is bash -c under sshd: user@notty, with the client in SSH_CONNECTION and SSH_CLIENT, no
// PostgreSQL service env, and each connection's shell its own pid. bash runs the command's last
// program in place of itself (exec), so that ps has $$ under sshd: user@notty and no bash row.
func TestBshSSHExecSession(t *testing.T) {
	l := newSSHLab(t)
	addr := l.listen("11.50.0.7")
	web, _ := l.s.T.Resolve(nil, "fp|192.0.2.91")
	pw := l.s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	dial := func() *ssh.Client {
		cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cl.Close() })
		return cl
	}
	run := func(cl *ssh.Client, cmd string) string {
		se, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer se.Close()
		out, _ := se.CombinedOutput(cmd)
		return string(out)
	}

	cl := dial()
	se, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var so, sx strings.Builder
	se.Stdout, se.Stderr = &so, &sx
	se.Run("echo $SSH_CONNECTION\necho $SSH_CLIENT; echo $- $SHLVL\nnosuch")
	se.Close()
	if !regexp.MustCompile(`^11\.50\.0\.7 40000 \d+\.\d+\.\d+\.\d+ 22\n11\.50\.0\.7 40000 22\nhBc 1\n$`).MatchString(so.String()) ||
		sx.String() != "bash: line 3: nosuch: command not found\n" {
		t.Errorf("session: %q %q", so.String(), sx.String())
	}
	out := run(cl, "hostname -I; echo $SSH_CONNECTION")
	if f := strings.Fields(out); len(f) < 5 || f[0] != f[3] {
		t.Errorf("SSH_CONNECTION's host address is not the host's: %q", out)
	}
	if out := run(cl, "env"); strings.Contains(out, "PG_GRANDPARENT_PID") || strings.Contains(out, "PGSYSCONFDIR") || !strings.Contains(out, "\nXDG_SESSION_ID=") {
		t.Errorf("env: %q", out)
	}
	out = run(cl, "echo $$; ps -ef")
	self := strings.SplitN(out, "\n", 2)[0]
	m := regexp.MustCompile(`\nbwpadmin +` + self + ` +(\d+) +0 \d\d:\d\d \? +00:00:00 ps -ef\n`).FindStringSubmatch(out)
	if m == nil || strings.Contains(out, "bash -c") || !regexp.MustCompile(`\nbwpadmin +`+m[1]+` .* sshd: bwpadmin@notty\n`).MatchString(out) ||
		!strings.Contains(out, " sshd: bwpadmin [priv]\n") {
		t.Errorf("ps: %s", out)
	}
	if out := run(cl, "ps -ef; exit 0"); !strings.Contains(out, " bash -c ps -ef; exit 0\n") {
		t.Errorf("ps under bash -c: %s", out)
	}
	other := strings.TrimSpace(run(dial(), "echo $$"))
	if other == self || other == "" {
		t.Errorf("two connections' shells share pid %s", self)
	}
	// A multi-line command: bash reads its own /proc entry for a redirection.
	if out := run(cl, "echo start\nread -r l < /proc/$$/status; echo \"$l\""); out != "start\nName:\tbash\n" {
		t.Errorf("multi-line /proc/$$: %q", out)
	}
}

// TestBshPIDUseAtEnd: ssh's command records its pids when it ends, not when it came: a model answer
// that takes a while moves the record's time with it.
func TestBshPIDUseAtEnd(t *testing.T) {
	const delay = 400 * time.Millisecond
	url, calls := answerModel(t, func(string, int32) string { time.Sleep(delay); return "x\n" })
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&lockedBuf{}))
	s.Pool, s.NoDelay = pool, true
	if s.Model, err = model.New(url, "any-model", "k"); err != nil {
		t.Fatal(err)
	}
	host := p.DBHost()
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.74")
	t0 := time.Now().UnixMilli()
	res, _ := s.sshRun(a, host, "root", nil, `python3 -c "import uuid; print(uuid.getnode())"`)
	if calls.Load() != 1 || res.PIDs == 0 {
		t.Fatalf("%d model calls, %d pids: %q %q", calls.Load(), res.PIDs, res.Stdout, res.Stderr)
	}
	var rec []shell.PIDUse
	for _, u := range pidUses(pidKey(s.P.world.ID, host)) {
		if u.At >= t0 && u.Logins == 0 && u.N == res.PIDs {
			rec = append(rec, u)
		}
	}
	if len(rec) != 1 || rec[0].At < t0+delay.Milliseconds() {
		t.Errorf("records %v, want one at %d or later", rec, t0+delay.Milliseconds())
	}
}

// TestBshShellLoopHold: a terminal login holds the time its lines ask the pid clock about (Since,
// in whole seconds) while it is open, besides its connection's login; both go when it ends.
func TestBshShellLoopHold(t *testing.T) {
	l := newSSHLab(t)
	addr := l.listen("11.50.0.8")
	web, _ := l.s.T.Resolve(nil, "fp|192.0.2.92")
	pw := l.s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	key := pidKey(l.s.P.world.ID, "bwp-db01")
	from := time.Now().Unix() * 1000
	held := func() (n int, sec bool) { // the holds from the test's start on, and whether one is in whole seconds
		pidLedger.Lock()
		m := maps.Clone(pidLedger.live[key])
		pidLedger.Unlock()
		for at, c := range m {
			if at >= from {
				n, sec = n+c, sec || at%1000 == 0
			}
		}
		return n, sec
	}
	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	out, _ := se.StdoutPipe()
	se.Shell()
	const prompt = "bwpadmin@bwp-db01:~$ "
	var got []byte
	for buf := make([]byte, 4096); !bytes.Contains(got, []byte(prompt)); {
		n, err := out.Read(buf)
		if err != nil {
			t.Fatalf("no prompt: %v %q", err, got)
		}
		got = append(got, buf[:n]...)
	}
	if n, sec := held(); n < 2 || !sec {
		t.Errorf("open: %d holds, one in whole seconds %v", n, sec)
	}
	io.WriteString(in, "exit\r")
	go io.Copy(io.Discard, out)
	se.Wait()
	cl.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if n, _ := held(); n == 0 {
			break
		} else if time.Now().After(end) {
			t.Fatalf("%d holds kept after the login ended", n)
		}
	}
}

// TestBshPIDLedgerMerge: past pidLedgerMax entries the older ones merge, but what the ledger counts
// before a time an open connection holds stays the same, and that connection's login stays whole,
// so its commands find it by Conn. A released hold is gone.
func TestBshPIDLedgerMerge(t *testing.T) {
	key := pidKey("bsh-test", t.Name())
	defer func() {
		pidLedger.Lock()
		delete(pidLedger.m, key)
		pidLedger.Unlock()
	}()
	count := func(at int64) (n int) {
		for _, u := range pidUses(key) {
			if u.At < at {
				n += u.N
			}
		}
		return n
	}
	release := pidLogin(key, shell.PIDUse{At: 1300, N: 7, Logins: 1, Conn: "198.51.100.9:4242"})
	hold := pidHold(key, 1505)
	for i := range 300 {
		pidUse(key, shell.PIDUse{At: 1000 + int64(i)*10, N: 1})
	}
	for at, want := range map[int64]int{1300: 30, 1505: 51 + 7, 1 << 40: 300 + 7} {
		if n := count(at); n != want {
			t.Errorf("before %d: %d pids, want %d", at, n, want)
		}
	}
	l := pidUses(key)
	if len(l) > pidLedgerMax {
		t.Errorf("%d entries kept", len(l))
	}
	own := false
	for _, u := range l {
		own = own || u.Conn == "198.51.100.9:4242" && u.At == 1300 && u.N == 7 && u.Logins == 1
	}
	if !own {
		t.Errorf("the open connection's login was merged: %v", l)
	}
	hold()
	release()
	pidLedger.Lock()
	_, held := pidLedger.live[key]
	pidLedger.Unlock()
	if held {
		t.Error("holds kept after release")
	}
}
