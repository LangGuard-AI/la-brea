package core

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestVersionMismatch: a client claiming OpenSSH 8.5 or later with no post-quantum key exchange,
// or with a CBC or arcfour cipher, mismatches; older claims and other clients never do.
func TestVersionMismatch(t *testing.T) {
	const pq = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,ext-info-c"
	for _, c := range []struct {
		client, algs string
		want         bool
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "curve25519-sha256,ext-info-c;aes128-ctr;hmac-sha2-256;none", true},
		{"SSH-2.0-OpenSSH_9.6p1", pq + ";chacha20-poly1305@openssh.com,aes128-ctr;hmac-sha2-256-etm@openssh.com;none", false},
		{"SSH-2.0-OpenSSH_9.6p1", pq + ";aes128-ctr,aes256-cbc;hmac-sha2-256;none", true},
		{"SSH-2.0-OpenSSH_9.6p1", pq + ";aes128-ctr,arcfour256;hmac-sha2-256;none", true},
		{"SSH-2.0-OpenSSH_9.9", "mlkem768x25519-sha256,curve25519-sha256;aes256-gcm@openssh.com;hmac-sha2-512;none", false},
		{"SSH-2.0-OpenSSH_10.0", "curve25519-sha256;aes128-ctr;hmac-sha2-256;none", true},
		{"SSH-2.0-OpenSSH_8.5", "curve25519-sha256;aes128-ctr;hmac-sha2-256;none", true},
		{"SSH-2.0-OpenSSH_8.4", "curve25519-sha256;aes128-cbc;hmac-sha2-256;none", false},
		{"SSH-2.0-OpenSSH_5.9p1", "diffie-hellman-group1-sha1;3des-cbc;hmac-md5;none", false},
		{"SSH-2.0-OpenSSH_for_Windows_9.5", "curve25519-sha256;aes128-ctr;hmac-sha2-256;none", true},
		{"SSH-2.0-Go", "curve25519-sha256;aes128-ctr;hmac-sha2-256;none", false},
		{"SSH-2.0-OpenSSH_9.6p1", "", false},
	} {
		if got := versionMismatch(c.client, c.algs); got != c.want {
			t.Errorf("%q %q: %v, want %v", c.client, c.algs, got, c.want)
		}
	}
}

// TestHASSHRare: a HASSH is an IOC for a tool's own client, or a mainstream version string over
// another client's algorithms; never for a library or a consistent mainstream build.
func TestHASSHRare(t *testing.T) {
	const h = "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		client, hash string
		mismatch     bool
		want         bool
	}{
		{"SSH-2.0-Go", h, false, false},
		{"SSH-2.0-Go", h, true, false},
		{"SSH-2.0-paramiko_3.4.0", h, false, false},
		{"SSH-2.0-libssh_0.10.6", h, false, false},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", h, false, false},
		{"SSH-2.0-PuTTY_Release_0.81", h, false, false},
		{"SSH-2.0-OpenSSH_9.6p1", h, true, true},
		{"SSH-2.0-probe_x7", h, false, true},
		{"SSH-2.0-probe_x7", "", false, false},
		{"SSH-2.0-probe_x7", "98ddc5604ef6a1006a2b49a58759fbe6", false, false},
		{"SSH-2.0-OpenSSH_9.6p1", "98ddc5604ef6a1006a2b49a58759fbe6", true, false},
	} {
		if got := hasshRare(c.client, c.hash, c.mismatch); got != c.want {
			t.Errorf("%q mismatch %v: %v, want %v", c.client, c.mismatch, got, c.want)
		}
	}
}

// hasshServer serves SSH on a loopback port with an IOC store. dial makes one failed password
// logon with the client line and, when cfg is not nil, its algorithm lists.
func hasshServer(t *testing.T) (log *bytes.Buffer, c *IOCs, dial func(version string, cfg *ssh.ClientConfig)) {
	s := load(t)
	s.NoDelay = true
	log = &bytes.Buffer{}
	s.Tel = NewTelemetry(log)
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.ServeSSH(ln, "bwp-db01")
	dial = func(version string, cfg *ssh.ClientConfig) {
		if cfg == nil {
			cfg = &ssh.ClientConfig{}
		}
		cfg.User, cfg.Auth, cfg.ClientVersion = "bwpadmin", []ssh.AuthMethod{ssh.Password("123456")}, version
		cfg.HostKeyCallback, cfg.Timeout = ssh.InsecureIgnoreHostKey(), 5*time.Second
		if cl, err := ssh.Dial("tcp", ln.Addr().String(), cfg); err == nil {
			cl.Close()
			t.Fatal("a common password logged on")
		}
	}
	return log, c, dial
}

// hasshObservables are the store's observables of kind hassh.
func hasshObservables(c *IOCs) []*Observable {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*Observable
	for _, o := range c.obs {
		if o.Kind == "hassh" {
			out = append(out, o)
		}
	}
	return out
}

// TestSSHHASSHIOC: a client with non-default algorithms (no post-quantum key exchange, a CBC
// cipher) that claims OpenSSH 9.6 gets version_mismatch on cred_tried and on the listener events,
// and its HASSH becomes an ioc of kind hassh; the same client as plain SSH-2.0-Go records no hassh.
func TestSSHHASSHIOC(t *testing.T) {
	log, c, dial := hasshServer(t)
	custom := func() *ssh.ClientConfig {
		cfg := &ssh.ClientConfig{}
		cfg.KeyExchanges = []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}
		cfg.Ciphers = []string{"aes128-ctr", "aes128-cbc"}
		cfg.MACs = []string{"hmac-sha2-256"}
		return cfg
	}
	dial("SSH-2.0-Go", custom())
	dial("SSH-2.0-OpenSSH_9.6p1", custom())
	time.Sleep(200 * time.Millisecond) // the failed listener event comes after the client's close
	var hassh string
	mism := map[string]bool{}
	for _, ev := range events(log) {
		switch ev["event"] {
		case "cred_tried":
			mism["cred_tried "+ev["client"].(string)] = ev["version_mismatch"] == true
			hassh, _ = ev["hassh"].(string)
		case "listener":
			if ev["result"] == "failed" {
				mism["failed "+ev["client"].(string)] = ev["version_mismatch"] == true
			}
		}
	}
	iocs := hasshObservables(c)
	want := map[string]bool{"cred_tried SSH-2.0-Go": false, "cred_tried SSH-2.0-OpenSSH_9.6p1": true, "failed SSH-2.0-Go": false, "failed SSH-2.0-OpenSSH_9.6p1": true}
	for k, v := range want {
		if got, ok := mism[k]; !ok || got != v {
			t.Errorf("%s: version_mismatch %v (seen %v), want %v", k, got, ok, v)
		}
	}
	if sshGenericHASSH[hassh] {
		t.Fatalf("the custom algorithm lists gave a generic HASSH %q", hassh)
	}
	// both clients send the same KEXINIT: one observable, from the OpenSSH_9.6p1 claim only
	if hassh == "" || len(iocs) != 1 || iocs[0].Value != hassh || iocs[0].Count != 1 || !iocs[0].Hostile {
		t.Errorf("hassh %q, observables %+v", hassh, iocs)
	}
}

// TestSSHGenericHASSH: a client with x/crypto's default algorithms records no hassh IOC, with a
// custom line or with a spoofed OpenSSH line. Its HASSH must be in sshGenericHASSH, so a change
// of the vendored x/crypto's defaults fails here until the value is updated.
func TestSSHGenericHASSH(t *testing.T) {
	log, c, dial := hasshServer(t)
	dial("SSH-2.0-probe_x7", nil)
	dial("SSH-2.0-OpenSSH_9.6p1", nil)
	n := 0
	for _, ev := range events(log) {
		if ev["event"] != "cred_tried" {
			continue
		}
		n++
		if h, _ := ev["hassh"].(string); !sshGenericHASSH[h] {
			t.Errorf("%v: x/crypto's default HASSH %q is not in sshGenericHASSH", ev["client"], h)
		}
	}
	if n != 2 {
		t.Errorf("%d cred_tried events, want 2", n)
	}
	if iocs := hasshObservables(c); len(iocs) != 0 {
		t.Errorf("generic HASSH recorded: %+v", iocs)
	}
}
