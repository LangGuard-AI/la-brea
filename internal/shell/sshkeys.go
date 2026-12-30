package shell

import (
	"bytes"
	clist "container/list"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/salt"
)

// KeySeed is the ed25519 seed of the private key that logs on with secret: a generated host's
// account takes a key whose private half is this seed's, so the key file needs no secret in clear.
func KeySeed(secret string) [32]byte {
	return sha256.Sum256([]byte("labrea ed25519 login\x00" + secret))
}

// KeyHolds reports whether d, an OpenSSH private key file, is the key that logs on with secret,
// of whichever type it is.
func KeyHolds(d, secret string) bool {
	if secret == "" || !strings.Contains(d, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		return false
	}
	_, body, _ := strings.Cut(d, "-----BEGIN OPENSSH PRIVATE KEY-----")
	body, _, _ = strings.Cut(body, "-----END")
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return false
	}
	seed := KeySeed(secret)
	if bytes.Contains(b, seed[:]) { // ed25519's seed and ecdsa's private scalar are the seed itself
		return true
	}
	if !bytes.Contains(b, []byte("ssh-rsa")) {
		return false
	}
	pub, _ := loginKey("rsa", secret, "")
	return bytes.Contains(b, pub)
}

var hostKeys struct {
	once  sync.Once
	seed  [32]byte
	fixed atomic.Bool // seed is chosen: set, or taken by the first key
	rnd   struct {    // the seed with no deployment seed, made once
		once sync.Once
		seed [32]byte
	}
}

// SetHostKeySeed makes every host key come from seed; call it before any key is made.
func SetHostKeySeed(seed [32]byte) {
	hostKeys.once.Do(func() {
		hostKeys.seed = seed
		hostKeys.fixed.Store(true)
	})
}

// HostKeySeed is the seed host keys come from, for a sandbox worker that must make the same keys:
// the chosen one, else the one the first key would take now. Asking chooses nothing, so a
// SetHostKeySeed after it still counts (main starts the sandbox before it reads -ssh-key).
func HostKeySeed() [32]byte {
	if hostKeys.fixed.Load() {
		return hostKeys.seed
	}
	return defaultHostKeySeed()
}

// UseHostKeySeed makes host keys come from seed from now on, even after a key is made: a sandbox
// worker takes its parent's HostKeySeed with each request, as the parent can choose it after the
// worker started.
func UseHostKeySeed(seed [32]byte) {
	hostKeys.once.Do(func() {})
	hostKeys.seed = seed
	hostKeys.fixed.Store(true)
}

// defaultHostKeySeed is the seed when none is set: the deployment's, else one for this process.
func defaultHostKeySeed() [32]byte {
	if salt.Active() {
		return salt.Key("ssh host key")
	}
	hostKeys.rnd.once.Do(func() { rand.Read(hostKeys.rnd.seed[:]) })
	return hostKeys.rnd.seed
}

// hostKeyName is host's name in the host key seeds: world is the host's (Host.World), so a host of
// another company by the same name has keys of its own.
func hostKeyName(world, host string) string {
	hostKeys.once.Do(func() {
		hostKeys.seed = defaultHostKeySeed()
		hostKeys.fixed.Store(true)
	})
	name := strings.ToLower(host)
	if world != "" {
		name = "world\x00" + world + "\x00" + name
	}
	return name
}

// HostKey is a world host's ssh host key, the same wherever it is shown (the nested server, an
// admin's known_hosts): from SetHostKeySeed's seed, else the deployment's, else one for this process.
// world is the host's (Host.World): a host of another company by the same name has its own key.
func HostKey(world, host string) ed25519.PrivateKey {
	name := hostKeyName(world, host)
	seed := sha256.Sum256(append(hostKeys.seed[:], name...))
	return ed25519.NewKeyFromSeed(seed[:])
}

// HostKeyRSA is host's RSA host key (3072 bits, as Ubuntu 22.04's ssh-keygen makes it), from the
// same seed as HostKey. Kept once made, as the search takes 0.1 to 0.5 s of CPU.
func HostKeyRSA(world, host string) *rsa.PrivateKey {
	name := hostKeyName(world, host)
	seed := sha256.Sum256(append(hostKeys.seed[:], name...))
	if k := hostRSA.get(seed); k != nil {
		return k
	}
	hostRSAMake.Lock() // one search at a time: a burst of new hosts costs one CPU, not all
	defer hostRSAMake.Unlock()
	if k := hostRSA.get(seed); k != nil {
		return k
	}
	k := seededRSA("labrea rsa host\x00", seed)
	hostRSA.put(seed, k)
	return k
}

// HostKeyRSACached reports whether host's RSA host key is made and kept, so HostKeyRSA returns at
// once.
func HostKeyRSACached(world, host string) bool {
	name := hostKeyName(world, host)
	return hostRSA.has(sha256.Sum256(append(hostKeys.seed[:], name...)))
}

// HostKeyECDSA is host's ECDSA P-256 host key, from the same seed as HostKey.
func HostKeyECDSA(world, host string) *ecdsa.PrivateKey {
	name := hostKeyName(world, host)
	s := sha256.Sum256(append(append(hostKeys.seed[:], "ecdsa\x00"...), name...))
	k, err := ecdh.P256().NewPrivateKey(s[:])
	for err != nil { // a seed past the curve's order: practically never
		s = sha256.Sum256(s[:])
		k, err = ecdh.P256().NewPrivateKey(s[:])
	}
	q := k.PublicKey().Bytes() // 0x04, X, Y
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(q[1:33]), Y: new(big.Int).SetBytes(q[33:])},
		D:         new(big.Int).SetBytes(k.Bytes()),
	}
}

// hostRSAMax caps the RSA host keys kept (about 2 KB each, so 2 MB). Past it the least recently used
// goes: the maze has hundreds of Linux host names in each world, and a key made again costs a search.
const hostRSAMax = 1024

var (
	hostRSA     = &keyLRU{max: hostRSAMax}
	hostRSAMake sync.Mutex
)

// keyLRU keeps up to max keys by seed, dropping the least recently used.
type keyLRU struct {
	mu  sync.Mutex
	max int
	m   map[[32]byte]*clist.Element
	l   clist.List // front: most recently used; values are *keyEntry
}

type keyEntry struct {
	seed [32]byte
	k    *rsa.PrivateKey
}

func (c *keyLRU) get(seed [32]byte) *rsa.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[seed]
	if e == nil {
		return nil
	}
	c.l.MoveToFront(e)
	return e.Value.(*keyEntry).k
}

// has reports whether seed's key is kept, without marking it used.
func (c *keyLRU) has(seed [32]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[seed] != nil
}

func (c *keyLRU) put(seed [32]byte, k *rsa.PrivateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[32]byte]*clist.Element{}
	}
	if e := c.m[seed]; e != nil {
		e.Value.(*keyEntry).k = k
		c.l.MoveToFront(e)
		return
	}
	c.m[seed] = c.l.PushFront(&keyEntry{seed, k})
	for c.l.Len() > c.max {
		old := c.l.Back()
		c.l.Remove(old)
		delete(c.m, old.Value.(*keyEntry).seed)
	}
}

// KnownHost reports whether a known_hosts file has an entry for any of names: in clear (name or
// name,addr) or hashed as HashKnownHosts writes them (|1|salt|HMAC-SHA1 of the name).
func KnownHost(d string, names ...string) bool {
	for _, l := range strings.Split(d, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		for _, n := range names {
			if n == "" {
				continue
			}
			if s, h, ok := strings.Cut(strings.TrimPrefix(f[0], "|1|"), "|"); ok && strings.HasPrefix(f[0], "|1|") {
				key, err1 := base64.StdEncoding.DecodeString(s)
				want, err2 := base64.StdEncoding.DecodeString(h)
				m := hmac.New(sha1.New, key)
				m.Write([]byte(strings.ToLower(n)))
				if err1 == nil && err2 == nil && hmac.Equal(m.Sum(nil), want) {
					return true
				}
				continue
			}
			for _, e := range strings.Split(f[0], ",") {
				if strings.EqualFold(e, n) {
					return true
				}
			}
		}
	}
	return false
}

func edBlob(pub []byte) []byte {
	return append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), pub...)
}

// HostKeyLine is host's known_hosts line: hashed with salt (20 bytes) as HashKnownHosts writes
// it, or the name in clear if salt is nil.
func HostKeyLine(world, host string, salt []byte) string {
	name := strings.ToLower(host)
	if len(salt) > 0 {
		m := hmac.New(sha1.New, salt)
		m.Write([]byte(name))
		name = "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
	}
	return name + " ssh-ed25519 " + base64.StdEncoding.EncodeToString(edBlob(HostKey(world, host).Public().(ed25519.PublicKey))) + "\n"
}

// keyRef is a key file's place in a host's files before its secret is known: ${sshkey:comment:secret}
// is the private key that logs on with secret, ${sshpub:comment:secret} its public half;
// ${sshkey-rsa:...} and ${sshkey-ecdsa:...} the same as an RSA (3072-bit) or ECDSA (P-256) key.
var keyRef = regexp.MustCompile(`\$\{ssh(key|pub)(?:-(rsa|ecdsa|ed25519))?:([^:}]*):([^}]*)\}`)

// RenderKeys writes out the keys d names by keyRef, once their secrets are filled in.
func RenderKeys(d string) string {
	if !strings.Contains(d, "${ssh") {
		return d
	}
	return keyRef.ReplaceAllStringFunc(d, func(m string) string {
		g := keyRef.FindStringSubmatch(m)
		if strings.HasPrefix(g[4], "${") {
			return m
		}
		pub, priv := loginKey(g[2], g[4], g[3])
		if g[1] == "pub" {
			return string(pub[4:4+binary.BigEndian.Uint32(pub)]) + " " + base64.StdEncoding.EncodeToString(pub) + " " + g[3]
		}
		seed := KeySeed(g[4])
		return openSSHKey(pub, priv, binary.BigEndian.Uint32(seed[28:]), 0)
	})
}

// openSSHKey is an unencrypted OpenSSH private key file (without its last newline): pub is the
// public blob, priv the private part (type, keys and comment), check the check word. The private
// block (check words, priv and padding) is padded to a multiple of 8 bytes and to at least block
// bytes; OpenSSH and x/crypto check only that the padding counts 1, 2, 3 and so on.
func openSSHKey(pub, priv []byte, check uint32, block int) string {
	p := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, check), check)
	p = append(p, priv...)
	for i := byte(1); len(p)%8 != 0 || len(p) < block; i++ {
		p = append(p, i)
	}
	b := []byte("openssh-key-v1\x00")
	b = append(b, sshStr([]byte("none"))...)
	b = append(b, sshStr([]byte("none"))...)
	b = append(b, sshStr(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pub)...)
	b = append(b, sshStr(p)...)
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	out.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(s) > 70 {
		out.WriteString(s[:70] + "\n")
		s = s[70:]
	}
	out.WriteString(s + "\n-----END OPENSSH PRIVATE KEY-----")
	return out.String()
}

// hostKeyFile is one of host's /etc/ssh/ssh_host_*_key files, as ssh-keygen -A wrote them at first
// boot: the keys sshd presents (HostKey, HostKeyECDSA, HostKeyRSA), commented root@host.
func hostKeyFile(world, host, p string) (string, bool) {
	name, pub := strings.CutSuffix(path.Base(p), ".pub")
	var blob, priv []byte
	block := 0
	switch name {
	case "ssh_host_ed25519_key":
		k := HostKey(world, host)
		pk := k.Public().(ed25519.PublicKey)
		blob = edBlob(pk)
		priv = append(append(sshStr([]byte("ssh-ed25519")), sshStr(pk)...), sshStr(k)...)
	case "ssh_host_ecdsa_key":
		k := HostKeyECDSA(world, host)
		q, err := k.PublicKey.ECDH()
		if err != nil {
			return "", false
		}
		blob = append(append(sshStr([]byte("ecdsa-sha2-nistp256")), sshStr([]byte("nistp256"))...), sshStr(q.Bytes())...)
		priv = append(slices.Clone(blob), sshMpint(k.D)...)
	case "ssh_host_rsa_key":
		k := HostKeyRSA(world, host)
		e := big.NewInt(int64(k.E))
		blob = append(append(sshStr([]byte("ssh-rsa")), sshMpint(e)...), sshMpint(k.N)...)
		kp, kq, one := k.Primes[0], k.Primes[1], big.NewInt(1)
		p1, q1 := new(big.Int).Sub(kp, one), new(big.Int).Sub(kq, one)
		// d as OpenSSL 3's key generation (SP 800-56B) writes it: the inverse of e mod lcm(p-1, q-1),
		// so below n/2. The key is the same: d is the same mod p-1 and mod q-1.
		d := new(big.Int).ModInverse(e, new(big.Int).Div(new(big.Int).Mul(p1, q1), new(big.Int).GCD(nil, nil, p1, q1)))
		priv = sshStr([]byte("ssh-rsa"))
		for _, n := range []*big.Int{k.N, e, d, new(big.Int).ModInverse(kq, kp), kp, kq} {
			priv = append(priv, sshMpint(n)...)
		}
		block = rsaHostBlock(host)
	default:
		return "", false
	}
	comment := "root@" + host
	if pub {
		return string(blob[4:4+binary.BigEndian.Uint32(blob)]) + " " + base64.StdEncoding.EncodeToString(blob) + " " + comment + "\n", true
	}
	sum := sha256.Sum256(blob)
	return openSSHKey(blob, append(priv, sshStr([]byte(comment))...), binary.BigEndian.Uint32(sum[:4]), block) + "\n", true
}

// The encoded lengths of a 3072-bit RSA host key's parts. n, p and q always have their top bits
// set (seededRSA), so each takes a leading zero; d (below n/2) and iqmp (below p) at their longest.
const (
	rsaHostPub  = 11 + 7 + 389                         // the public blob: "ssh-rsa", e, n
	rsaHostPriv = 11 + 389 + 7 + 388 + 197 + 197 + 197 // "ssh-rsa", n, e, d, iqmp, p, q
)

// rsaHostBlock is the private block of host's RSA key file at its longest: check words, the key's
// parts and the comment. Every key's file is padded to it, so its size is known without the key.
func rsaHostBlock(host string) int { return 8 + rsaHostPriv + 4 + len("root@"+host) }

// hostRSAPubSize is the size of host's ssh_host_rsa_key.pub, worked out without making the key (a
// search of up to a second), so ls can show it: n always has all 3072 bits, so the line's length is
// fixed.
func hostRSAPubSize(host string) int64 {
	return 8 + (rsaHostPub+2)/3*4 + 1 + int64(len("root@"+host)) + 1
}

// hostRSAPrivSize is the size of host's ssh_host_rsa_key, worked out without making the key: the
// file of any key, with its private block padded to rsaHostBlock.
func hostRSAPrivSize(host string) int64 {
	c := len("root@" + host)
	return int64(len(openSSHKey(make([]byte, rsaHostPub), make([]byte, rsaHostPriv+4+c), 0, rsaHostBlock(host)))) + 1
}

// hostKeySize is the size of an RSA host key file as ssh-keygen -A wrote it, without making the key;
// ok is false for any other file, and for one the world wrote or the session changed.
func (h *Host) hostKeySize(p string) (int64, bool) {
	if c, kept := h.Files[p]; !kept || c != "" || h.Authored[p] || h.Mtimes[p] != 0 {
		return 0, false
	}
	switch p {
	case "/etc/ssh/ssh_host_rsa_key":
		return hostRSAPrivSize(h.Hostname), true
	case "/etc/ssh/ssh_host_rsa_key.pub":
		return hostRSAPubSize(h.Hostname), true
	}
	return 0, false
}

// sshModuli is /etc/ssh/moduli as the openssh-server package ships it: the same safe primes on every
// host, made once per process from a fixed stream, so they look the part but are not checked.
var sshModuli = sync.OnceValue(func() string {
	var b strings.Builder
	b.WriteString("#    $OpenBSD: moduli,v 1.32 2022/02/21 21:18:00 dtucker Exp $\n# Time Type Tests Tries Size Generator Modulus\n")
	ctr := uint32(0)
	next := func() []byte {
		x := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("labrea moduli\x00"), ctr))
		ctr++
		return x[:]
	}
	t := time.Date(2022, 2, 11, 1, 46, 21, 0, time.UTC)
	const hex = "0123456789ABCDEF"
	for _, g := range []struct {
		bits, n int
		step    time.Duration
	}{{2047, 81, 40 * time.Second}, {3071, 79, 3 * time.Minute}, {4095, 76, 9 * time.Minute},
		{6143, 70, 45 * time.Minute}, {7679, 63, 2 * time.Hour}, {8191, 68, 3 * time.Hour}} {
		for range g.n {
			r := next()
			t = t.Add(g.step/2 + time.Duration(binary.BigEndian.Uint32(r)%uint32(g.step/time.Second))*time.Second)
			size := (g.bits + 1) / 4
			var digits []byte
			for len(digits) < size {
				for _, c := range next() {
					digits = append(digits, hex[c>>4], hex[c&15])
				}
			}
			digits = digits[:size]
			digits[0] = hex[8+r[4]%8] // the top bit set: a full-size prime
			gen := 2                  // a safe prime 7 mod 8 takes generator 2, one 3 mod 8 generator 5
			if r[5]%3 == 0 {
				gen = 5
				digits[len(digits)-1] = "3B"[r[6]%2]
			} else {
				digits[len(digits)-1] = "7F"[r[6]%2]
			}
			fmt.Fprintf(&b, "%s 2 6 100 %d %d %s\n", t.Format("20060102150405"), g.bits, gen, digits)
		}
	}
	return b.String()
})

func sshStr(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

// sshMpint is n as SSH writes a positive integer: big-endian, a zero byte first if its top bit is set.
func sshMpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshStr(b)
}

// loginKey is the key of kind (ed25519 if "") that logs on with secret: its public blob, and the
// private part of an OpenSSH key file (its type, keys and comment).
func loginKey(kind, secret, comment string) (pub, priv []byte) {
	seed := KeySeed(secret)
	switch kind {
	case "ecdsa":
		k, err := ecdh.P256().NewPrivateKey(seed[:])
		for s := seed; err != nil; k, err = ecdh.P256().NewPrivateKey(s[:]) { // a seed past the curve's order: practically never
			s = sha256.Sum256(s[:])
		}
		q := k.PublicKey().Bytes()
		pub = append(append(sshStr([]byte("ecdsa-sha2-nistp256")), sshStr([]byte("nistp256"))...), sshStr(q)...)
		priv = append(append(slices.Clone(pub), sshMpint(new(big.Int).SetBytes(k.Bytes()))...), sshStr([]byte(comment))...)
		return pub, priv
	case "rsa":
		k := rsaLoginKey(secret)
		e := big.NewInt(int64(k.E))
		pub = append(append(sshStr([]byte("ssh-rsa")), sshMpint(e)...), sshMpint(k.N)...)
		iqmp := new(big.Int).ModInverse(k.Primes[1], k.Primes[0])
		priv = sshStr([]byte("ssh-rsa"))
		for _, n := range []*big.Int{k.N, e, k.D, iqmp, k.Primes[0], k.Primes[1]} {
			priv = append(priv, sshMpint(n)...)
		}
		return pub, append(priv, sshStr([]byte(comment))...)
	}
	k := ed25519.NewKeyFromSeed(seed[:])
	pub = edBlob(k.Public().(ed25519.PublicKey))
	priv = append(append(append(sshStr([]byte("ssh-ed25519")), sshStr(k.Public().(ed25519.PublicKey))...), sshStr(k)...), sshStr([]byte(comment))...)
	return pub, priv
}

var rsaKeys struct {
	sync.Mutex
	m map[string]*rsa.PrivateKey
}

// rsaLoginKey is the 3072-bit RSA key that logs on with secret: its primes searched for from a
// stream seeded by it, so the same secret gives the same key. Kept once made, as the search takes
// a while.
func rsaLoginKey(secret string) *rsa.PrivateKey {
	rsaKeys.Lock()
	defer rsaKeys.Unlock()
	if k := rsaKeys.m[secret]; k != nil {
		return k
	}
	k := seededRSA("labrea rsa\x00", KeySeed(secret))
	if rsaKeys.m == nil || len(rsaKeys.m) > 64 {
		rsaKeys.m = map[string]*rsa.PrivateKey{}
	}
	rsaKeys.m[secret] = k
	return k
}

// seededRSA is a 3072-bit RSA key whose primes are searched for from a stream of label and seed, so
// the same pair gives the same key.
func seededRSA(label string, seed [32]byte) *rsa.PrivateKey {
	ctr := uint32(0)
	prime := func() *big.Int {
		b := make([]byte, 0, 192)
		for len(b) < 192 { // 1536 bits
			x := sha256.Sum256(binary.BigEndian.AppendUint32(append([]byte(label), seed[:]...), ctr))
			b, ctr = append(b, x[:]...), ctr+1
		}
		b[0] |= 0xc0 // the product has all 3072 bits
		b[len(b)-1] |= 1
		return nextPrime(new(big.Int).SetBytes(b[:192]), 4096)
	}
	p, q := prime(), prime()
	if p.Cmp(q) < 0 {
		p, q = q, p
	}
	one := big.NewInt(1)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}, Primes: []*big.Int{p, q}}
	k.D = new(big.Int).ModInverse(big.NewInt(65537), phi)
	k.Precompute()
	return k
}

// nextPrime is the first of x, x+2, x+4 and so on (x odd) that ProbablyPrime(20) takes, with p-1
// not a multiple of 65537. A sieve passes over span candidates at a time and skips those an odd
// prime below 2^16 divides, which ProbablyPrime turns down anyway: the same prime as testing each
// candidate, for less than half the Miller-Rabin tests.
func nextPrime(x *big.Int, span int) *big.Int {
	ps := sievePrimes()
	off := make([]int, len(ps)) // for each small prime: the first candidate of this pass it divides
	m := new(big.Int)
	for i, p := range ps {
		r := int(m.Mod(x, big.NewInt(int64(p))).Int64())
		off[i] = (p - r) % p * ((p + 1) / 2) % p // x + 2j = 0 mod p: j = -r/2 mod p
	}
	e, one := big.NewInt(65537), big.NewInt(1)
	skip := make([]bool, span)
	for base := 0; ; base += span {
		clear(skip)
		for i, p := range ps {
			j := off[i]
			for ; j < span; j += p {
				skip[j] = true
			}
			off[i] = j - span
		}
		for j, s := range skip {
			if s {
				continue
			}
			c := new(big.Int).Add(x, big.NewInt(int64(2*(base+j))))
			if c.ProbablyPrime(20) && new(big.Int).GCD(nil, nil, new(big.Int).Sub(c, one), e).Cmp(one) == 0 {
				return c
			}
		}
	}
}

// sievePrimes are the odd primes below 2^16.
var sievePrimes = sync.OnceValue(func() []int {
	const n = 1 << 16
	comp := make([]bool, n)
	var ps []int
	for i := 3; i < n; i += 2 {
		if !comp[i] {
			ps = append(ps, i)
			for j := i * i; j < n; j += 2 * i {
				comp[j] = true
			}
		}
	}
	return ps
})
