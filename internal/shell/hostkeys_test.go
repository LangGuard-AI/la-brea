package shell

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// TestHostKeyGolden: the Ed25519 host key, its known_hosts lines and the RSA login keys come out as
// before for a fixed seed. A change here breaks known_hosts entries and key files already handed out.
func TestHostKeyGolden(t *testing.T) {
	HostKey("", "x") // the seed is set once per process
	old := hostKeys.seed
	defer func() { hostKeys.seed = old }()
	hostKeys.seed = sha256.Sum256([]byte("labrea test host seed"))
	for _, c := range []struct{ got, want string }{
		{HostKeyLine("w1", "DB01", nil), "db01 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKoDGasl4HvlfN+SVfi6blFWAPZ584vo16aPC+lBZsQs\n"},
		{HostKeyLine("", "db01", bytes.Repeat([]byte{7}, 20)), "|1|BwcHBwcHBwcHBwcHBwcHBwcHBwc=|peB/p4wWMaSbGX1DW5ZYSTakGM4= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMogFezVeBHN4bb9zcJdgek/pPZI751sQWSihTYcf17s\n"},
		{sum(RenderKeys("${sshpub-rsa:c:x}")), "0c77c3a6757b7b63bdf1a772af0533850dd1c02985cd54f3b499a44cb45ebe4f"},
		{sum(RenderKeys("${sshkey-rsa:c:x}")), "deb4ba12360203f7f559899bb19fec7b8ea1bd872072c82a6773b1ecc72803ed"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestHostKeysStable: the RSA and ECDSA host keys are Ubuntu 22.04's sizes, the same for the same
// seed and name, their own for another host or another world, and they sign.
func TestHostKeysStable(t *testing.T) {
	r1, r2 := HostKeyRSA("w1", "db01"), HostKeyRSA("w1", "DB01")
	if r1.N.Cmp(r2.N) != 0 || r1.N.BitLen() != 3072 || r1.E != 65537 || r1.Validate() != nil {
		t.Fatalf("RSA host key: %d bits, e %d, same %v, valid %v", r1.N.BitLen(), r1.E, r1.N.Cmp(r2.N) == 0, r1.Validate())
	}
	if HostKeyRSA("w2", "db01").N.Cmp(r1.N) == 0 || HostKeyRSA("w1", "db02").N.Cmp(r1.N) == 0 {
		t.Fatal("two hosts share an RSA host key")
	}
	if rsaLoginKey("x").N.Cmp(r1.N) == 0 {
		t.Fatal("an RSA host key is a login key")
	}
	e1, e2 := HostKeyECDSA("w1", "db01"), HostKeyECDSA("w1", "DB01")
	if e1.Curve != elliptic.P256() || !e1.Equal(e2) || !e1.Curve.IsOnCurve(e1.X, e1.Y) {
		t.Fatalf("ECDSA host key: curve %v, same %v", e1.Curve.Params().Name, e1.Equal(e2))
	}
	if HostKeyECDSA("w2", "db01").Equal(e1) || HostKeyECDSA("w1", "db02").Equal(e1) {
		t.Fatal("two hosts share an ECDSA host key")
	}
	d := sha256.Sum256([]byte("kex hash"))
	if sig, err := ecdsa.SignASN1(rand.Reader, e1, d[:]); err != nil || !ecdsa.VerifyASN1(&e1.PublicKey, d[:], sig) {
		t.Fatalf("ECDSA sign: %v", err)
	}
	if sig, err := rsa.SignPKCS1v15(rand.Reader, r1, crypto.SHA256, d[:]); err != nil || rsa.VerifyPKCS1v15(&r1.PublicKey, crypto.SHA256, d[:], sig) != nil {
		t.Fatalf("RSA sign: %v", err)
	}
}

// TestHostKeyLRU: the RSA key cache drops the least recently used key, not all of them.
func TestHostKeyLRU(t *testing.T) {
	c := &keyLRU{max: 2}
	key := func(b byte) [32]byte { return [32]byte{b} }
	ka, kb, kc := &rsa.PrivateKey{}, &rsa.PrivateKey{}, &rsa.PrivateKey{}
	c.put(key(1), ka)
	c.put(key(2), kb)
	if c.get(key(1)) != ka { // 1 is now the most recently used
		t.Fatal("key 1 missing")
	}
	c.put(key(3), kc)
	if c.get(key(2)) != nil || c.get(key(1)) != ka || c.get(key(3)) != kc || len(c.m) != 2 || c.l.Len() != 2 {
		t.Fatalf("after a third key: %d kept, 2 kept %v", len(c.m), c.get(key(2)) != nil)
	}
}

// TestHostKeyRSACached: the cache says whether a host's RSA key is kept, without making one, and it
// keeps a world's worth of maze hosts.
func TestHostKeyRSACached(t *testing.T) {
	if hostRSAMax < 1024 {
		t.Fatalf("the RSA key cache keeps %d keys", hostRSAMax)
	}
	const world, host = "cache-test", "fix1-host"
	if HostKeyRSACached(world, host) {
		t.Fatal("a key never made is cached")
	}
	if HostKeyRSACached(world, host) {
		t.Fatal("asking made the key")
	}
	k := HostKeyRSA(world, host)
	if !HostKeyRSACached(world, host) || HostKeyRSACached(world, host+"x") {
		t.Fatal("the cache does not say which key is kept")
	}
	if HostKeyRSA(world, host) != k {
		t.Fatal("the kept key was made again")
	}
}

// TestSSHDConfigKeyboardInteractive: the lure sshd_config allows keyboard-interactive, as the SSH
// listener offers it (it takes passwords from bots that use only that method).
func TestSSHDConfigKeyboardInteractive(t *testing.T) {
	h := &Host{Hostname: "db01", Addr: "10.1.0.4"}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	if c := h.Files["/etc/ssh/sshd_config"]; !strings.Contains(c, "\nKbdInteractiveAuthentication yes\n") {
		t.Fatalf("sshd_config: %q", c)
	}
}
