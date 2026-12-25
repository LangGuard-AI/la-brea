package core

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// sshLab is an SSH listener on a server whose telemetry the test reads.
type sshLab struct {
	t   *testing.T
	s   *Server
	log *lockedBuf
}

func newSSHLab(t *testing.T) *sshLab {
	t.Helper()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	return &sshLab{t, s, log}
}

// listen serves SSH as bwp-db01 to connections that seem to come from ip; it gives the address.
func (l *sshLab) listen(ip string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { ln.Close() })
	go l.s.ServeSSH(fromLn{ln, ip}, "bwp-db01")
	return ln.Addr().String()
}

// failed waits for the listener event that ends ip's connection before logon.
func (l *sshLab) failed(ip string) map[string]any {
	l.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		for _, e := range eventsNamed(l.log, "listener") {
			if e["ip"] == ip && e["result"] == "failed" {
				return e
			}
		}
	}
	l.t.Fatalf("no failed event for %s in %s", ip, l.log.String())
	return nil
}

// rawSSH dials addr, sends hello and reads the server's identification line.
func rawSSH(t *testing.T, addr, hello string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if hello != "" {
		io.WriteString(c, hello)
	}
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); line != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n" {
		t.Fatalf("server line %q %v", line, err)
	}
	return c, r
}

// readPacket reads one binary packet before encryption and gives its payload.
func readPacket(t *testing.T, r *bufio.Reader) []byte {
	t.Helper()
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		t.Fatal(err)
	}
	l := binary.BigEndian.Uint32(h[:])
	b := make([]byte, l-1)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b[:len(b)-int(h[4])]
}

// TestSSHKexInitMatchesOpenSSH89: the server's KEXINIT has OpenSSH 8.9p1's lists, in its order, less
// what x/crypto lacks; none of x/crypto's own extras (ML-KEM, SHA-1 kex, hmac-sha1-96).
func TestSSHKexInitMatchesOpenSSH89(t *testing.T) {
	l := newSSHLab(t)
	_, r := rawSSH(t, l.listen("198.51.100.10"), "SSH-2.0-OpenSSH_9.6\r\n")
	lists, ok := parseKexInit(readPacket(t, r))
	if !ok {
		t.Fatal("server KEXINIT not parsed")
	}
	want := [10]string{
		"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,kex-strict-s-v00@openssh.com",
		"rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256,ssh-ed25519",
		"chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
		"none", "none", "", "",
	}
	for i := range want {
		if lists[i] != want[i] {
			t.Errorf("list %d: %q, want %q", i, lists[i], want[i])
		}
	}
	for _, bad := range []string{"mlkem768x25519-sha256", "diffie-hellman-group14-sha1,", "hmac-sha1-96", "ssh-rsa,"} {
		if strings.Contains(strings.Join(lists[:], ",")+",", bad) {
			t.Errorf("offers %s", bad)
		}
	}
}

// TestSSHHostKeyTypes: a client that takes only RSA (SHA-2), ECDSA or Ed25519 finishes the key
// exchange and sees that host key from the seed; one that takes only ssh-rsa (SHA-1) does not.
func TestSSHHostKeyTypes(t *testing.T) {
	l := newSSHLab(t)
	addr := l.listen("198.51.100.11")
	w := l.s.P.world.ID
	rk, _ := ssh.NewPublicKey(&shell.HostKeyRSA(w, "bwp-db01").PublicKey)
	ek, _ := ssh.NewPublicKey(&shell.HostKeyECDSA(w, "bwp-db01").PublicKey)
	dk, _ := ssh.NewPublicKey(shell.HostKey(w, "bwp-db01").Public())
	for algo, want := range map[string]ssh.PublicKey{ssh.KeyAlgoRSASHA512: rk, ssh.KeyAlgoRSASHA256: rk, ssh.KeyAlgoECDSA256: ek, ssh.KeyAlgoED25519: dk} {
		var seen ssh.PublicKey
		_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.Password("Orchid-Basalt-31")}, HostKeyAlgorithms: []string{algo},
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { seen = k; return nil }, Timeout: 5 * time.Second})
		if err == nil || seen == nil || string(seen.Marshal()) != string(want.Marshal()) {
			t.Errorf("%s: %v, key %v", algo, err, seen != nil)
		}
	}
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.Password("x")}, HostKeyAlgorithms: []string{ssh.KeyAlgoRSA},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "no common algorithm for host key") {
		t.Fatalf("ssh-rsa only: %v", err)
	}
}

// cutConn ends the client's side of the connection once it has sent NEWKEYS: the key exchange is
// over and no logon is asked for. A half-close, so the server reads NEWKEYS before the end.
type cutConn struct{ *net.TCPConn }

func (c cutConn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	if len(b) >= 6 && binary.BigEndian.Uint32(b) == uint32(len(b)-4) && b[5] == 21 {
		c.CloseWrite()
	}
	return n, err
}

// TestSSHPreauthReasons: each way a connection ends before it logs on gets its reason, its stage and
// what the client sent. A bad first line gets sshd's text after the banner.
func TestSSHPreauthReasons(t *testing.T) {
	l := newSSHLab(t)
	check := func(ip, reason, stage string, more func(e map[string]any) string) {
		t.Helper()
		e := l.failed(ip)
		if e["reason"] != reason || e["stage"] != stage {
			t.Errorf("%s: reason %v stage %v, want %s %s: %v", ip, e["reason"], e["stage"], reason, stage, e)
		} else if more != nil {
			if why := more(e); why != "" {
				t.Errorf("%s (%s): %s: %v", ip, reason, why, e)
			}
		}
	}
	rest := func(r *bufio.Reader) string {
		b, _ := io.ReadAll(r)
		return string(b)
	}

	ip := "198.51.100.20" // connect, then close
	c, err := net.Dial("tcp", l.listen(ip))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	check(ip, "no_data", "connect", nil)

	ip = "198.51.100.21" // an HTTP request
	_, r := rawSSH(t, l.listen(ip), "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if got := rest(r); got != sshBadIdentReply {
		t.Errorf("after the banner: %q", got)
	}
	check(ip, "no_version", "version", func(e map[string]any) string {
		if e["client"] != "GET / HTTP/1.1" {
			return "client"
		}
		return ""
	})

	ip = "198.51.100.22" // SSH 1
	_, r = rawSSH(t, l.listen(ip), "SSH-1.5-x\r\n")
	if got := rest(r); got != sshBadProtoReply {
		t.Errorf("after the banner: %q", got)
	}
	check(ip, "bad_version", "version", nil)

	ip = "198.51.100.23" // a version line, then close
	c, _ = rawSSH(t, l.listen(ip), "SSH-2.0-Go\r\n")
	c.Close()
	check(ip, "closed_after_version", "version", func(e map[string]any) string {
		if e["client"] != "SSH-2.0-Go" || e["hassh"] != nil {
			return "client or hassh"
		}
		return ""
	})

	ip = "198.51.100.24" // only SHA-1 kex
	c, r = rawSSH(t, l.listen(ip), "SSH-2.0-libssh-0.6.0\r\n"+string(sshPacket(clientKexInit("diffie-hellman-group1-sha1", "aes128-cbc", "hmac-sha1"))))
	io.ReadAll(r)
	algs := "diffie-hellman-group1-sha1;aes128-cbc;hmac-sha1;none"
	check(ip, "kex_failed", "kexinit", func(e map[string]any) string {
		if e["hassh"] != md5hex(algs) || e["hassh_algorithms"] != algs || !strings.Contains(fmt.Sprint(e["err"]), "no common algorithm for key exchange") {
			return "hassh or err"
		}
		return ""
	})

	ip = "198.51.100.25" // a host key scan: the client refuses the key
	addr := l.listen(ip)
	ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "root", HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return errors.New("scan done") }, Timeout: 5 * time.Second})
	check(ip, "closed_in_kex", "kexinit", func(e map[string]any) string {
		if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(fmt.Sprint(e["hassh"])) {
			return "hassh"
		}
		return ""
	})

	ip = "198.51.100.26" // the whole key exchange, then close
	c, err = net.Dial("tcp", l.listen(ip))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	ssh.NewClientConn(cutConn{c.(*net.TCPConn)}, "x:22", &ssh.ClientConfig{User: "root", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	c.Close()
	check(ip, "closed_after_kex", "newkeys", nil)

	ip = "198.51.100.27" // a method listing only
	ssh.Dial("tcp", l.listen(ip), &ssh.ClientConfig{User: "root", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	check(ip, "no_auth", "auth", nil)

	ip = "198.51.100.28" // six refused passwords
	ssh.Dial("tcp", l.listen(ip), &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.Password("Orchid-Basalt-31"), 10)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), ClientVersion: "SSH-2.0-OpenSSH_7.4", Timeout: 5 * time.Second})
	check(ip, "auth_failed", "auth", func(e map[string]any) string {
		if e["tries"] != float64(6) || e["client"] != "SSH-2.0-OpenSSH_7.4" || e["hassh"] == nil {
			return "tries, client or hassh"
		}
		return ""
	})

	defer func(g time.Duration) { sshGrace = g }(sshGrace)
	sshGrace = time.Second
	ip = "198.51.100.29" // silent after its version line
	c, _ = rawSSH(t, l.listen(ip), "SSH-2.0-x\r\n")
	t0 := time.Now()
	check(ip, "timeout", "version", nil)
	if d := time.Since(t0); d > 3*time.Second {
		t.Errorf("grace took %v", d)
	}
}

// TestSSHGraceSkipsHolds: the failed-login delays do not count against LoginGraceTime, so a client
// that waits them out gets every password it sends logged.
func TestSSHGraceSkipsHolds(t *testing.T) {
	l := newSSHLab(t)
	l.s.NoDelay = false
	l.s.Lim = Limits{DMin: 1.2, DMax: 2, BaseMax: 5, GrowthMax: 3, WMax: 10, Jitter: 0.25} // every hold 1.2 s or more
	defer func(g time.Duration) { sshGrace = g }(sshGrace)
	sshGrace = 2 * time.Second
	ip := "198.51.100.30"
	ssh.Dial("tcp", l.listen(ip), &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.Password("Orchid-Basalt-31"), 3)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	e := l.failed(ip)
	n := 0
	for _, c := range eventsNamed(l.log, "cred_tried") {
		if c["user"] == "nosuch" && c["password"] == "Orchid-Basalt-31" {
			n++
		}
	}
	if e["reason"] != "auth_failed" || e["tries"] != float64(3) || n != 3 {
		t.Fatalf("%d passwords logged, %v", n, e)
	}
}

// TestSSHEventsCarryHASSH: cred_tried (password and keyboard-interactive), the publickey listener
// event and the logon carry the client's HASSH; cred_tried also carries its version line, and the
// password stays in clear.
func TestSSHEventsCarryHASSH(t *testing.T) {
	l := newSSHLab(t)
	ip := "198.51.100.31"
	addr := l.listen(ip)
	web, _ := l.s.T.Resolve(nil, "fp|198.51.100.32")
	pw := l.s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	key, _ := ssh.NewSignerFromKey(shell.HostKey("", "client key"))
	kbd := ssh.KeyboardInteractive(func(_, _ string, q []string, echo []bool) ([]string, error) {
		if len(q) != 1 || q[0] != "Password: " || echo[0] {
			return nil, errors.New("not PAM's prompt")
		}
		return []string{"Quartz-Meadow-77"}, nil
	})
	ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.PublicKeys(key), kbd, ssh.Password("Orchid-Basalt-31")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), ClientVersion: "SSH-2.0-PuTTY_Release_0.81", Timeout: 5 * time.Second})
	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	results := map[string]bool{}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) { // the "ok" event is logged after the client returns
		clear(results)
		for _, e := range eventsNamed(l.log, "listener") {
			if hex32.MatchString(fmt.Sprint(e["hassh"])) {
				results[fmt.Sprint(e["result"])] = true
			}
		}
		if results["publickey"] && results["ok"] && results["failed"] || time.Now().After(end) {
			break
		}
	}
	if !results["publickey"] || !results["ok"] || !results["failed"] {
		t.Errorf("listener events with hassh: %v", results)
	}
	var pws []string
	for _, e := range eventsNamed(l.log, "cred_tried") {
		if e["user"] == "nosuch" && hex32.MatchString(fmt.Sprint(e["hassh"])) && e["client"] == "SSH-2.0-PuTTY_Release_0.81" {
			pws = append(pws, fmt.Sprint(e["password"]))
		}
	}
	slices.Sort(pws)
	if !slices.Equal(pws, []string{"Orchid-Basalt-31", "Quartz-Meadow-77"}) {
		t.Errorf("cred_tried with hassh and client: %v", pws)
	}
}
