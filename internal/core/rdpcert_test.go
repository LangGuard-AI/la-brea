package core

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

func rdpCacheClear() {
	rdpCerts.Range(func(k, _ any) bool {
		rdpCerts.Delete(k)
		return true
	})
	rdpCertN.Store(0)
}

// A seeded host's RDP certificate is the same after a restart; another seed gives another.
func TestRDPCertStable(t *testing.T) {
	s := load(t)
	defer salt.Set(nil)
	defer rdpCacheClear()
	salt.Set([]byte("net-rdp-seed-0123456789abcdef"))
	rdpCacheClear()
	a, err := s.P.RDPTLS()
	if err != nil {
		t.Fatal(err)
	}
	rdpCacheClear() // a restart
	b, err := s.P.RDPTLS()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Certificate[0], b.Certificate[0]) {
		t.Fatal("the certificate changed across a restart")
	}
	salt.Set([]byte("net-rdp-seed-other-0123456789"))
	rdpCacheClear()
	c, err := s.P.RDPTLS()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Certificate[0], c.Certificate[0]) || a.Leaf.SerialNumber.Cmp(c.Leaf.SerialNumber) == 0 {
		t.Fatal("two seeds share a certificate")
	}
}

// The certificate is as Windows makes its own: self-signed, CN the host's FQDN, RSA 2048 and
// SHA-256, six months, Key and Data Encipherment, Server Authentication, a 16-byte serial, dates to
// the second, valid now or expired within its renewal gap.
func TestRDPCertShape(t *testing.T) {
	s := load(t)
	defer salt.Set(nil)
	defer rdpCacheClear()
	for _, seed := range []string{"net-rdp-shape-0123456789abcdef", ""} {
		salt.Set([]byte(seed))
		if seed == "" {
			salt.Set(nil)
		}
		rdpCacheClear()
		kp, err := s.P.RDPTLS()
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(kp.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		name := strings.ToLower(s.P.world.Web.Host) + "." + s.P.world.AD.DNS
		now := time.Now()
		switch {
		case c.Subject.CommonName != name || c.Issuer.CommonName != name:
			t.Errorf("%q: names %q %q", seed, c.Subject.CommonName, c.Issuer.CommonName)
		case c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil || c.SignatureAlgorithm != x509.SHA256WithRSA:
			t.Errorf("%q: not self-signed with SHA-256: %v", seed, c.SignatureAlgorithm)
		case c.PublicKey.(*rsa.PublicKey).N.BitLen() != 2048:
			t.Errorf("%q: key %d bits", seed, c.PublicKey.(*rsa.PublicKey).N.BitLen())
		case c.KeyUsage != x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth:
			t.Errorf("%q: usage %v %v", seed, c.KeyUsage, c.ExtKeyUsage)
		case len(c.SerialNumber.Bytes()) != 16 || c.SerialNumber.Sign() <= 0:
			t.Errorf("%q: serial %x", seed, c.SerialNumber)
		case !c.NotAfter.Equal(c.NotBefore.AddDate(0, 6, 0)) || c.NotBefore.Nanosecond() != 0:
			t.Errorf("%q: dates %v %v", seed, c.NotBefore, c.NotAfter)
		case c.NotBefore.After(now) || now.Sub(c.NotAfter) > rdpRenewMax*time.Second:
			t.Errorf("%q: not current: %v %v", seed, c.NotBefore, c.NotAfter)
		case c.IsCA || len(c.DNSNames) != 0:
			t.Errorf("%q: CA %v, SANs %v", seed, c.IsCA, c.DNSNames)
		}
	}
}

// Within three days of its expiry a seeded certificate renews with a new key and serial; until then
// the expired one is still served, never one not yet valid.
func TestRDPCertRenews(t *testing.T) {
	s := load(t)
	defer salt.Set(nil)
	defer rdpCacheClear()
	defer func() { rdpNow = time.Now }()
	salt.Set([]byte("net-rdp-renew-0123456789abcdef"))
	rdpCacheClear()
	name := strings.ToLower(s.P.world.Web.Host) + "." + s.P.world.AD.DNS
	who := s.P.world.ID + "\x00" + name
	i, _, end := rdpWindow(who, time.Now())
	j, next, _ := rdpWindow(who, end.Add(4*24*time.Hour))
	if j != i+1 || !next.After(end.Add(-time.Second)) || next.Sub(end) > rdpRenewMax*time.Second {
		t.Fatalf("windows %d %d, renewal %v after expiry", i, j, next.Sub(end))
	}
	at := func(tm time.Time) *x509.Certificate {
		rdpNow = func() time.Time { return tm }
		kp, err := s.P.RDPTLS()
		if err != nil {
			t.Fatal(err)
		}
		return kp.Leaf
	}
	old, gap, renewed := at(end.Add(-time.Hour)), at(next.Add(-time.Second)), at(next)
	if !gap.NotAfter.Equal(old.NotAfter) || gap.SerialNumber.Cmp(old.SerialNumber) != 0 {
		t.Fatal("the renewal gap serves another certificate")
	}
	if !renewed.NotBefore.Equal(next) || renewed.SerialNumber.Cmp(old.SerialNumber) == 0 ||
		renewed.PublicKey.(*rsa.PublicKey).N.Cmp(old.PublicKey.(*rsa.PublicKey).N) == 0 {
		t.Fatalf("not renewed: %v %x", renewed.NotBefore, renewed.SerialNumber)
	}
}

// The certificate cache is bounded: the maze's hosts are many.
func TestRDPCertCacheCap(t *testing.T) {
	s := load(t)
	defer salt.Set(nil)
	defer rdpCacheClear()
	defer func(n int) { rdpCertMax = n }(rdpCertMax)
	salt.Set([]byte("net-rdp-cap-0123456789abcdef"))
	rdpCacheClear()
	rdpCertMax = 2
	for _, h := range []string{"ws01", "ws02", "ws03", "ws01"} {
		if _, err := s.P.rdpCert(h); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	rdpCerts.Range(func(_, _ any) bool { n++; return true })
	if n > 2 || rdpCertN.Load() > 2 || int64(n) != rdpCertN.Load() {
		t.Fatalf("%d cached, count %d", n, rdpCertN.Load())
	}
}
