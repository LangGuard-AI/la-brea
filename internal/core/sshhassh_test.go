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
	} {
		if got := hasshRare(c.client, c.hash, c.mismatch); got != c.want {
			t.Errorf("%q mismatch %v: %v, want %v", c.client, c.mismatch, got, c.want)
		}
	}
}

// TestSSHHASSHIOC: a client that claims OpenSSH 9.6 and offers a CBC cipher gets version_mismatch
// on cred_tried and on the listener events, and its HASSH becomes an ioc of kind hassh; the same
// client as plain SSH-2.0-Go records no hassh.
func TestSSHHASSHIOC(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	dial := func(version string) {
		cfg := &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password("123456")}, ClientVersion: version,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
		cfg.Ciphers = []string{"aes128-ctr", "aes128-cbc"}
		if cl, err := ssh.Dial("tcp", ln.Addr().String(), cfg); err == nil {
			cl.Close()
			t.Fatal("a common password logged on")
		}
	}
	dial("SSH-2.0-Go")
	dial("SSH-2.0-OpenSSH_9.6p1")
	time.Sleep(200 * time.Millisecond) // the failed listener event comes after the client's close
	var hassh string
	mism := map[string]bool{}
	for _, ev := range events(&log) {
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
	c.mu.Lock()
	var iocs []*Observable
	for _, o := range c.obs {
		if o.Kind == "hassh" {
			iocs = append(iocs, o)
		}
	}
	c.mu.Unlock()
	want := map[string]bool{"cred_tried SSH-2.0-Go": false, "cred_tried SSH-2.0-OpenSSH_9.6p1": true, "failed SSH-2.0-Go": false, "failed SSH-2.0-OpenSSH_9.6p1": true}
	for k, v := range want {
		if got, ok := mism[k]; !ok || got != v {
			t.Errorf("%s: version_mismatch %v (seen %v), want %v", k, got, ok, v)
		}
	}
	// both clients send the same KEXINIT: one observable, from the OpenSSH_9.6p1 claim only
	if hassh == "" || len(iocs) != 1 || iocs[0].Value != hassh || iocs[0].Count != 1 || !iocs[0].Hostile {
		t.Errorf("hassh %q, observables %+v", hassh, iocs)
	}
}
