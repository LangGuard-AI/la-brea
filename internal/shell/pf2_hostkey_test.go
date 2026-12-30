package shell

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// pf2Block is the private block of an OpenSSH private key file: check words, key, comment, padding.
func pf2Block(t *testing.T, file string) []byte {
	t.Helper()
	var b64 strings.Builder
	for _, l := range strings.Split(file, "\n") {
		if !strings.HasPrefix(l, "-----") {
			b64.WriteString(l)
		}
	}
	b, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || !strings.HasPrefix(string(b), "openssh-key-v1\x00") {
		t.Fatalf("not an OpenSSH key file: %v", err)
	}
	b = b[len("openssh-key-v1\x00"):]
	str := func() []byte {
		n := binary.BigEndian.Uint32(b)
		s := b[4 : 4+n]
		b = b[4+n:]
		return s
	}
	str() // cipher
	str() // kdf
	str() // kdf options
	b = b[4:]
	str() // public key
	return str()
}

// pf2Pad checks that the block's padding after n bytes counts 1, 2, 3 and so on, and gives its length.
func pf2Pad(t *testing.T, block []byte, n int) int {
	t.Helper()
	if len(block)%8 != 0 {
		t.Errorf("private block of %d bytes", len(block))
	}
	for i, c := range block[n:] {
		if int(c) != i+1 {
			t.Fatalf("pad byte %d is %d", i, c)
		}
	}
	return len(block) - n
}

// TestPf2HostKeySizeIsFileLength: before and after the key is made, stat and ls show the RSA host
// key files' sizes as the bytes cat reads, for names of every length mod 8 and for keys with a short
// iqmp. The file holds the key sshd presents, with d as OpenSSL 3 writes it (below lcm(p-1, q-1)).
func TestPf2HostKeySizeIsFileLength(t *testing.T) {
	HostKey("", "x") // the seed is set once per process
	old := hostKeys.seed
	defer func() { hostKeys.seed = old }()
	hostKeys.seed = sha256.Sum256([]byte("labrea pf2 host seed"))
	const p = "/etc/ssh/ssh_host_rsa_key"
	short := map[int]int{} // keys by how much shorter than the longest they are
	for i := range 10 {
		h := &Host{World: "pf2-size", Hostname: "pf2-h" + strings.Repeat("x", i), Addr: "10.1.0.9"}
		if err := h.Fill(); err != nil {
			t.Fatal(err)
		}
		h.User, h.Cwd = "root", "/root"
		before := Run(h.Clone(), "stat -c %s "+p+" "+p+".pub", "").Stdout
		if HostKeyRSACached(h.World, h.Hostname) {
			t.Fatal("stat made the key")
		}
		priv, pub := Run(h.Clone(), "cat "+p, "").Stdout, Run(h.Clone(), "cat "+p+".pub", "").Stdout
		want := strconv.Itoa(len(priv)) + "\n" + strconv.Itoa(len(pub)) + "\n"
		after := Run(h.Clone(), "stat -c %s "+p+" "+p+".pub", "").Stdout
		ls := strings.Fields(Run(h.Clone(), "ls -l "+p, "").Stdout)
		if before != want || after != want || len(ls) < 5 || ls[4] != strconv.Itoa(len(priv)) {
			t.Errorf("%s: stat before %q, after %q, ls %q; cat reads %q", h.Hostname, before, after, ls, want)
		}
		k, err := ssh.ParseRawPrivateKey([]byte(priv))
		rk, ok := k.(*rsa.PrivateKey)
		hk := HostKeyRSA(h.World, h.Hostname)
		if err != nil || !ok || !rk.PublicKey.Equal(&hk.PublicKey) || rk.Validate() != nil {
			t.Fatalf("%s: the file does not hold the key sshd presents: %v", h.Hostname, err)
		}
		one := big.NewInt(1)
		p1, q1 := new(big.Int).Sub(rk.Primes[0], one), new(big.Int).Sub(rk.Primes[1], one)
		if lcm := new(big.Int).Div(new(big.Int).Mul(p1, q1), new(big.Int).GCD(nil, nil, p1, q1)); rk.D.Cmp(lcm) >= 0 {
			t.Errorf("%s: d is not below lcm(p-1, q-1)", h.Hostname)
		}
		pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
		if sk, _ := ssh.NewPublicKey(&hk.PublicKey); err != nil || comment != "root@"+h.Hostname || ssh.FingerprintSHA256(pk) != ssh.FingerprintSHA256(sk) {
			t.Errorf("%s.pub = %q (%v)", p, pub, err)
		}
		block, off := pf2Block(t, priv), 8
		for range 8 { // type, n, e, d, iqmp, p, q, comment
			off += 4 + int(binary.BigEndian.Uint32(block[off:]))
		}
		pf2Pad(t, block, off)
		short[rsaHostPriv-(off-8-4-len("root@"+h.Hostname))]++
	}
	if short[0] == 0 || short[1] == 0 {
		t.Errorf("keys by shortfall %v: want both the longest keys and shorter ones", short)
	}
}

// TestPf2HostKeyPadding: a private block shorter than the longest key's is padded up to it, the pad
// bytes counting 1, 2, 3 and so on, so every key's file is as long as hostRSAPrivSize says.
func TestPf2HostKeyPadding(t *testing.T) {
	for _, host := range []string{"a", "db0003", "pf2-padding-host"} {
		c := len("root@" + host)
		for short := 0; short <= 24; short++ {
			n := rsaHostPriv + 4 + c - short
			f := openSSHKey(make([]byte, rsaHostPub), make([]byte, n), 7, rsaHostBlock(host)) + "\n"
			if int64(len(f)) != hostRSAPrivSize(host) {
				t.Errorf("%s, %d bytes short: file of %d bytes, want %d", host, short, len(f), hostRSAPrivSize(host))
			}
			if pad := pf2Pad(t, pf2Block(t, f), 8+n); pad < 0 || pad > 7+short {
				t.Errorf("%s, %d bytes short: %d pad bytes", host, short, pad)
			}
		}
	}
}
