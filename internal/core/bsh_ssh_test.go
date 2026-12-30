package core

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestBshSSHExecSession runs commands over real SSH from a client address the listener gives: ssh's
// command is bash -c under sshd: user@notty, with the client in SSH_CONNECTION and SSH_CLIENT, no
// PostgreSQL service env, and each connection's shell its own pid.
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
	if !regexp.MustCompile(`\nbwpadmin +`+self+` +\d+ +0 \d\d:\d\d \? +00:00:00 bash -c echo \$\$; ps -ef\n`).MatchString(out) ||
		!strings.Contains(out, " sshd: bwpadmin@notty\n") || !strings.Contains(out, " sshd: bwpadmin [priv]\n") {
		t.Errorf("ps: %s", out)
	}
	other := strings.TrimSpace(run(dial(), "echo $$"))
	if other == self || other == "" {
		t.Errorf("two connections' shells share pid %s", self)
	}
}
