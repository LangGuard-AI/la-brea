package core

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	mrand "math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/salt"
)

// A Windows host's Remote Desktop certificate, as Windows makes its own: self-signed, CN the
// computer's FQDN, RSA 2048, SHA-256, valid six months, Key and Data Encipherment and Server
// Authentication only, a new key at each renewal. It comes from the deployment seed, so a restart
// serves the same one, and it renews on a schedule within three days of its expiry.

var (
	rdpCertMax = 256      // certificates cached; cleared when full (the maze's hosts are many)
	rdpNow     = time.Now // tests move the clock
	rdpCerts   sync.Map   // world ID, name and window -> tls.Certificate
	rdpCertN   atomic.Int64
)

// rdpEpoch is the earliest a host's first certificate starts: its first window begins within a
// year after it.
var rdpEpoch = time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)

const rdpRenewMax = 3 * 24 * 3600 // seconds after an expiry within which the next certificate starts

// RDPTLS is the certificate the web host's Remote Desktop Services presents.
func (p *Persona) RDPTLS() (tls.Certificate, error) { return p.rdpCert(p.world.Web.Host) }

// rdpCert is host's Remote Desktop certificate in its current window. Without a deployment seed
// (tests and -replay) it is random and lasts the process's life, so unseeded runs never share a key.
func (p *Persona) rdpCert(host string) (tls.Certificate, error) {
	name := strings.ToLower(host) + "." + p.world.AD.DNS
	if !salt.Active() {
		return rdpRandom(name)
	}
	who := p.world.ID + "\x00" + name
	i, start, end := rdpWindow(who, rdpNow())
	label := who + "\x00" + strconv.Itoa(i)
	if c, ok := rdpCerts.Load(label); ok {
		return c.(tls.Certificate), nil
	}
	key, err := seededKey("rdp\x00" + label)
	if err != nil {
		return tls.Certificate{}, err
	}
	k := salt.Key("rdp-serial\x00" + label)
	c, err := rdpMake(name, key, k[:16], start, end)
	if err != nil {
		return tls.Certificate{}, err
	}
	return rdpKeep(label, c), nil
}

// rdpWindow is the window of who's certificate at now: its index (0 the first), start and end. The
// first starts at a seeded second of the year after rdpEpoch; each lasts six months, and the next
// starts a seeded time within rdpRenewMax after its expiry, when Windows would notice and renew.
// Until then the expired one is still served.
func rdpWindow(who string, now time.Time) (i int, start, end time.Time) {
	k := salt.Key("rdp-start\x00" + who)
	start = rdpEpoch.Add(time.Duration(binary.BigEndian.Uint32(k[:4])%(365*86400)) * time.Second)
	for i = 0; ; i++ {
		end = start.AddDate(0, 6, 0)
		r := salt.Key("rdp-renew\x00" + who + "\x00" + strconv.Itoa(i))
		next := end.Add(time.Duration(binary.BigEndian.Uint32(r[:4])%rdpRenewMax) * time.Second)
		if next.After(now) {
			return i, start, end
		}
		start = next
	}
}

// rdpRandom is an unseeded host's certificate: a random key, serial and start, kept for the
// process's life.
func rdpRandom(name string) (tls.Certificate, error) {
	label := "random\x00" + name
	if c, ok := rdpCerts.Load(label); ok {
		return c.(tls.Certificate), nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial := make([]byte, 16)
	rand.Read(serial)
	start := rdpNow().UTC().Add(-time.Duration(mrand.Int64N(150*86400)) * time.Second)
	c, err := rdpMake(name, key, serial, start, start.AddDate(0, 6, 0))
	if err != nil {
		return tls.Certificate{}, err
	}
	return rdpKeep(label, c), nil
}

// rdpMake signs name's certificate. PKCS#1 v1.5 signing uses no randomness, so the same key, serial
// and dates give the same bytes on every run.
func rdpMake(name string, key *rsa.PrivateKey, serial []byte, start, end time.Time) (tls.Certificate, error) {
	b := append([]byte(nil), serial...)
	b[0] &= 0x7f // positive, and 16 bytes long as Windows' are
	if b[0] == 0 {
		b[0] = 1
	}
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(b), Subject: pkix.Name{CommonName: name},
		NotBefore: start.UTC().Truncate(time.Second), NotAfter: end.UTC().Truncate(time.Second),
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// rdpKeep caches c under label, and empties the cache first when it is full.
func rdpKeep(label string, c tls.Certificate) tls.Certificate {
	if rdpCertN.Load() >= int64(rdpCertMax) {
		rdpCerts.Range(func(k, _ any) bool {
			rdpCerts.Delete(k)
			return true
		})
		rdpCertN.Store(0)
	}
	v, loaded := rdpCerts.LoadOrStore(label, c)
	if !loaded {
		rdpCertN.Add(1)
	}
	return v.(tls.Certificate)
}
