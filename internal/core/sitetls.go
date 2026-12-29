package core

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// The web site's certificate (-tls-cert, -tls-key) comes from two PEM files that a renewal replaces
// (deploy/cert.sh push). CertFiles reads them again when either file changes, so every web TLS
// listener (-listen with -tls-cert, and -tls-listen) serves the renewed pair with no restart.

// CertCheckEvery is the least time between two looks at the certificate files.
const CertCheckEvery = 60 * time.Second

// CertFiles serves the certificate and key pair in two PEM files, and reads them again after a change.
type CertFiles struct {
	cert, key string
	every     time.Duration                    // the least time between two looks at the files
	now       func() time.Time                 // time.Now; tests set another
	logf      func(format string, args ...any) // log.Printf; tests set another

	mu      sync.Mutex
	pair    *tls.Certificate
	stamp   certStamp // the files as pair was read from them
	checked time.Time // the last look at the files
	failed  string    // the last failure logged: the files' state and the error
}

// certStamp is what a look at the two files compares: each one's modification time and size.
type certStamp struct {
	certMod, keyMod   time.Time
	certSize, keySize int64
}

// LoadCertFiles reads the pair in cert and key, for a listener's start: a pair that does not load
// stops the start. every is the least time between two looks at the files (CertCheckEvery).
func LoadCertFiles(cert, key string, every time.Duration) (*CertFiles, error) {
	c := &CertFiles{cert: cert, key: key, every: every, now: time.Now, logf: log.Printf}
	st, err := c.stat()
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	c.pair, c.stamp, c.checked = &pair, st, c.now()
	return c, nil
}

// GetCertificate is the web TLS listeners' tls.Config.GetCertificate. At most once each every, it
// looks at the files, and reads them again when either changed. A pair that does not load leaves the
// pair in use as it is, and logs one line for each new failure.
func (c *CertFiles) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := c.now(); now.Sub(c.checked) >= c.every {
		c.checked = now
		c.reload()
	}
	return c.pair, nil
}

// Line is the pair in use for a log line: its names and when it expires.
func (c *CertFiles) Line() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return certLine(c.pair)
}

// Covers says the pair in use names host: a wildcard name covers one label. The site's URL for a
// host is https only then (cmd/labrea siteURL).
func (c *CertFiles) Covers(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	leaf := certLeaf(c.pair)
	return leaf != nil && leaf.VerifyHostname(host) == nil
}

// reload reads the files again when they are not as the pair in use was read from them.
func (c *CertFiles) reload() {
	st, err := c.stat()
	if err == nil && st == c.stamp {
		return
	}
	if err == nil {
		var pair tls.Certificate
		if pair, err = tls.LoadX509KeyPair(c.cert, c.key); err == nil {
			c.pair, c.stamp, c.failed = &pair, st, ""
			c.logf("web TLS certificate read again from %s: %s", c.cert, certLine(&pair))
			return
		}
	}
	if f := fmt.Sprint(st, err); f != c.failed {
		c.failed = f
		c.logf("warning: web TLS certificate: %v; the certificate in use stays (%s)", err, certLine(c.pair))
	}
}

func (c *CertFiles) stat() (certStamp, error) {
	ci, err := os.Stat(c.cert)
	if err != nil {
		return certStamp{}, err
	}
	ki, err := os.Stat(c.key)
	if err != nil {
		return certStamp{}, err
	}
	return certStamp{ci.ModTime(), ki.ModTime(), ci.Size(), ki.Size()}, nil
}

// certLeaf is a pair's first certificate, parsed; nil when there is none or it does not parse.
func certLeaf(pair *tls.Certificate) *x509.Certificate {
	if pair == nil || len(pair.Certificate) == 0 {
		return nil
	}
	if pair.Leaf != nil {
		return pair.Leaf
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

// certLine is a pair's names and expiry, for a log line.
func certLine(pair *tls.Certificate) string {
	if pair == nil || len(pair.Certificate) == 0 {
		return "none"
	}
	leaf := certLeaf(pair)
	if leaf == nil {
		return "a certificate that does not parse"
	}
	names := leaf.DNSNames
	if len(names) == 0 {
		names = []string{leaf.Subject.CommonName}
	}
	return fmt.Sprintf("%s, until %s", strings.Join(names, ", "), leaf.NotAfter.UTC().Format(time.DateOnly))
}
