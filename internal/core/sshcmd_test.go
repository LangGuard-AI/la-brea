package core

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshCmdServer serves SSH for bwp-db01 with telemetry to a buffer, and dials bwpadmin with the
// password reading the web host's migration push script issues.
func sshCmdServer(t *testing.T) (*Server, *bytes.Buffer, *ssh.Client) {
	t.Helper()
	s := load(t)
	s.NoDelay = true
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.90")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	return s, &log, cl
}

// sshCmdEvent runs cmd as ssh's command and gives its ssh_cmd event.
func sshCmdEvent(t *testing.T, log *bytes.Buffer, cl *ssh.Client, cmd string) map[string]any {
	t.Helper()
	se, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	se.CombinedOutput(cmd)
	for _, ev := range events(log) {
		if ev["event"] == "ssh_cmd" && ev["cmd"] == cmd {
			return ev
		}
	}
	t.Fatalf("no ssh_cmd for %q", cmd)
	return nil
}

// TestSSHCmdMissing: ssh_cmd lists the reads under /proc, /sys and /etc that found nothing.
func TestSSHCmdMissing(t *testing.T) {
	_, log, cl := sshCmdServer(t)
	ev := sshCmdEvent(t, log, cl, "cat /etc/worker /proc/sys/kernel/nope /proc/uptime 2>/dev/null")
	if got := fmt.Sprint(ev["missing"]); got != "[/etc/worker /proc/sys/kernel/nope]" {
		t.Errorf("missing: %s", got)
	}
	if ev := sshCmdEvent(t, log, cl, "cat /proc/uptime"); ev["missing"] != nil {
		t.Errorf("missing on a read that found its file: %v", ev["missing"])
	}
}
