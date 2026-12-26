package core

import (
	"bytes"
	"fmt"
	"net"
	"os"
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
	before := bytes.Count(log.Bytes(), []byte(`"event":"ssh_cmd"`))
	se.CombinedOutput(cmd)
	var last map[string]any
	for _, ev := range events(log) {
		if ev["event"] == "ssh_cmd" {
			last = ev
		}
	}
	if bytes.Count(log.Bytes(), []byte(`"event":"ssh_cmd"`)) != before+1 {
		t.Fatalf("no ssh_cmd for %q", cmd)
	}
	return last
}

// TestSSHCmdClass: each SSH command line is a Unix shell command (stage 2); uname, id, hostname
// and reads under /proc or /etc are discovery, and init's binary, boot_id and a search for a rare
// fixed string are sandbox checks (stage 3).
func TestSSHCmdClass(t *testing.T) {
	for _, c := range []struct{ line, cls, ids string }{
		{"  ", "", "[]"},
		{"echo hi", "ssh.cmd", "[T1059.004]"},
		{"grep -r localhost /var/www", "ssh.cmd", "[T1059.004]"},
		{"grep -rl password /var/www", "ssh.cmd", "[T1059.004 T1552.001]"},
		{"id", "ssh.discover", "[T1033 T1059.004 T1082]"},
		{"uname -a; hostname", "ssh.discover", "[T1033 T1059.004 T1082]"},
		{"cat /etc/hostname", "ssh.discover", "[T1033 T1059.004 T1082]"},
		{"head -1 /proc/uptime", "ssh.discover", "[T1033 T1059.004 T1082]"},
		{"readlink /proc/1/exe", "ssh.sandbox", "[T1033 T1059.004 T1082 T1497.001]"},
		{"cat /proc/sys/kernel/random/boot_id", "ssh.sandbox", "[T1033 T1059.004 T1082 T1497.001]"},
		{"grep -rl q7ZtCanaryX1 /opt 2>/dev/null", "ssh.sandbox", "[T1059.004 T1497.001]"},
		{"find /var -type f -exec grep -l 'Zq81probe' {} +", "ssh.sandbox", "[T1059.004 T1083 T1497.001]"},
		{"find /srv -type f | xargs grep -l Ab12cd34", "ssh.sandbox", "[T1059.004 T1083 T1497.001]"},
	} {
		cls, ids := sshCmdClass(c.line)
		if cls != c.cls || fmt.Sprint(ids) != c.ids {
			t.Errorf("%q: %s %v, want %s %s", c.line, cls, ids, c.cls, c.ids)
		}
	}
}

// TestSSHCmdStage: an SSH command advances the adversary to stage 2 and records its techniques
// (attack events before ssh_cmd, which carries the class); discovery moves it to 3, and a sandbox
// check records T1497.001.
func TestSSHCmdStage(t *testing.T) {
	s, log, cl := sshCmdServer(t)
	a, _ := s.T.Resolve(nil, "ssh|127.0.0.1")
	stage := func() int { return s.T.Root(a).Stage }
	if stage() != 0 {
		t.Fatalf("stage %d after an issued password's logon", stage())
	}
	if ev := sshCmdEvent(t, log, cl, "echo hi"); ev["class"] != "ssh.cmd" || stage() != 2 {
		t.Errorf("echo: class %v stage %d", ev["class"], stage())
	}
	if ev := sshCmdEvent(t, log, cl, "uname -a"); ev["class"] != "ssh.discover" || stage() != 3 {
		t.Errorf("uname: class %v stage %d", ev["class"], stage())
	}
	script, err := os.ReadFile("../shell/testdata/sshb-check.sh")
	if err != nil {
		t.Fatal(err)
	}
	if ev := sshCmdEvent(t, log, cl, string(script)); ev["class"] != "ssh.sandbox" || stage() != 3 {
		t.Errorf("checker: class %v stage %d", ev["class"], stage())
	}
	got := map[string]string{} // technique -> trigger
	for _, ev := range events(log) {
		if ev["event"] == "attack" {
			got[ev["technique"].(string)] = ev["trigger"].(string)
		}
	}
	for id, trig := range map[string]string{"T1059.004": "ssh.cmd", "T1082": "ssh.discover", "T1033": "ssh.discover", "T1497.001": "ssh.sandbox"} {
		if got[id] != trig {
			t.Errorf("attack %s: trigger %q, want %q (%v)", id, got[id], trig, got)
		}
	}
}

// TestSSHHoneypotCheck: after an ok logon, a refused try from the same address within 60 s with a
// made-up password or an hk account is flagged honeypot_check and records T1497.001; a common
// guess, or a try with no ok logon before it, is not.
func TestSSHHoneypotCheck(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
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
	if dial("hkq0w9e8r7t6", "x") == nil {
		t.Fatal("an hk account logged on")
	}
	web, _ := s.T.Resolve(nil, "fp|192.0.2.90")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	if err := dial("bwpadmin", pw); err != nil {
		t.Fatal(err)
	}
	dial("bwpadmin", "Np4kWq8ZrT2m") // made up: the account's password is pinned
	dial("hkz1x2c3v4b5", pw)
	dial("bwpadmin", "123456")
	flags := map[string]bool{}
	for _, ev := range events(&log) {
		if ev["event"] == "cred_tried" {
			flags[ev["user"].(string)+"/"+ev["password"].(string)] = ev["honeypot_check"] == true
		}
	}
	want := map[string]bool{"hkq0w9e8r7t6/x": false, "bwpadmin/" + pw: false, "bwpadmin/Np4kWq8ZrT2m": true, "hkz1x2c3v4b5/" + pw: true, "bwpadmin/123456": false}
	if fmt.Sprint(flags) != fmt.Sprint(want) {
		t.Errorf("honeypot_check: %v, want %v", flags, want)
	}
	if !bytes.Contains(log.Bytes(), []byte(`"technique":"T1497.001"`)) {
		t.Error("no T1497.001 attack event")
	}
}

// TestRandomPassword: a checker's made-up password, with digits or letters only, is random; a
// word, CamelCase words, a common password or a short one is not.
func TestRandomPassword(t *testing.T) {
	for pw, want := range map[string]bool{
		"Np4kWq8ZrT2m":      true,
		"qWzRtkPLmxBvNs":    true, // letters only, cases mixed at random
		"xKqbTRwmLpZv":      true,
		"HelloWorldAgain":   false, // CamelCase words
		"PASSWORDsecret":    false,
		"Correcthorsebattr": false,
		"abcdefghijkl":      false,
		"ABCDEFGHIJKL":      false,
		"qWzRtkPLmx":        false, // letters only and under 12
		"Password123":       false, // common
		"Np4kWq8Z!T2m":      false,
	} {
		if got := randomPassword(pw); got != want {
			t.Errorf("randomPassword(%q) = %v, want %v", pw, got, want)
		}
	}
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
