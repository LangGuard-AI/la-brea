package core

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRDPLive logs on over RDP with real clients when LABREA_IMPACKET names impacket's script
// directory and xfreerdp and xvfb-run are installed: rdp_check.py completes CredSSP; xfreerdp goes on
// through the MCS connection and Client Info PDU to the licensing disconnect, and a plain user is told
// they lack the right to log on remotely.
func TestRDPLive(t *testing.T) {
	bin := os.Getenv("LABREA_IMPACKET")
	if bin == "" {
		t.Skip("set LABREA_IMPACKET to impacket's script directory")
	}
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.85")
	admin, user := s.T.Issue(web, "ad", "svc_settle"), s.T.Issue(web, "ad", "k.haddad")
	if _, err := s.P.RDPTLS(); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"13389", "3389"} { // impacket 0.12's rdp_check.py dials only 13389, 0.13's only 3389
		ln, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go s.ServeRDP(ln, s.P.RDPTLS)
	}
	run := func(name string, args ...string) string {
		cmd := exec.Command(name, args...)
		done := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() })
		out, _ := cmd.CombinedOutput()
		done.Stop()
		return string(out)
	}
	if out := run(bin+"/rdp_check.py", "BWPAY/svc_settle:"+admin+"@127.0.0.1"); !strings.Contains(out, "Access Granted") {
		t.Fatalf("rdp_check:\n%s", out)
	}
	// rdp_check speaks CredSSP version 2: Windows refuses it with a TLS alert Go cannot send, so it sees the close
	if out := run(bin+"/rdp_check.py", "BWPAY/svc_settle:nope@127.0.0.1"); strings.Contains(out, "Access Granted") {
		t.Fatalf("rdp_check with a guessed password:\n%s", out)
	}
	xf := func(u, pw string, extra ...string) string {
		return run("xvfb-run", append([]string{"-a", "xfreerdp", "/v:127.0.0.1:13389", "/u:" + u, "/p:" + pw, "/d:BWPAY", "/cert:ignore", "/log-level:INFO"}, extra...)...)
	}
	if out := xf("svc_settle", admin); !strings.Contains(out, "ERRINFO_LICENSE_NO_LICENSE_SERVER") {
		t.Fatalf("xfreerdp:\n%s", out)
	}
	if out := xf("k.haddad", user); !strings.Contains(out, "ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES") {
		t.Fatalf("xfreerdp as a plain user:\n%s", out)
	}
}
