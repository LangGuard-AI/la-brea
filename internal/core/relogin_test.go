package core

import (
	"bytes"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSSHReconnect: a second login sees the first in last, auth.log and "Last login"; ip addr keeps
// to the device and family asked for.
func TestSSHReconnect(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	run := func(lines ...string) string {
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("Lark-Meadow-7731")},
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
		io.WriteString(in, strings.Join(append(lines, "exit"), "\r")+"\r")
		se.Wait()
		return buf.String()
	}
	run("id")
	time.Sleep(1100 * time.Millisecond) // logins are told apart by the second
	got := run("last", "grep -c 'Accepted password for root' /var/log/auth.log", "su - bwpadmin", "who", "exit", "ip -4 addr show eth0", "ip addr show eth9")
	today := time.Now().UTC().Format("Mon Jan _2")
	for _, want := range []string{"Last login: " + today, "auth.log\r\n2\r\n", "$ who\r\nroot     pts/0", `Device "eth9" does not exist.`, "eth0\r\n2: eth0: "} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if !regexp.MustCompile(`root     pts/0        127\.0\.0\.1        ` + today + ` \d\d:\d\d - \d\d:\d\d  \(00:00\)`).MatchString(got) {
		t.Errorf("last has no finished session: %q", got)
	}
	if strings.Contains(got, "link/ether") || strings.Contains(got, "1: lo") {
		t.Errorf("ip -4 addr show eth0 shows more: %q", got)
	}
}
