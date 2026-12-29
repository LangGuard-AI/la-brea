package core

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// certPair is a self-signed certificate for names and its key, as PEM.
func certPair(t *testing.T, names ...string) (crt, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2027, 3, 29, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

// putFile replaces path with b as a renewal does (a new file, then a rename) and gives it time at.
func putFile(t *testing.T, path string, b []byte, at time.Time) {
	t.Helper()
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path+".new", at, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// logLines collects what logf writes, one line each.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.lines
	l.lines = nil
	return out
}

// The certificate files are read again at most once each interval, and only after a change. A pair
// that does not load (a certificate with another pair's key, a missing file) leaves the pair in use
// as it is and logs one line for each new failure; the next good pair is read.
func TestCertFilesReload(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	t0 := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	pairs := map[string][2][]byte{}
	for _, n := range []string{"a", "b", "c", "d"} {
		c, k := certPair(t, "*."+n+".example.com", n+".example.com")
		pairs[n] = [2][]byte{c, k}
	}
	put := func(n string, at time.Time) {
		putFile(t, crt, pairs[n][0], at)
		putFile(t, key, pairs[n][1], at)
	}
	put("a", t0)
	cf, err := LoadCertFiles(crt, key, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now, logs := t0, &logLines{}
	cf.now, cf.logf = func() time.Time { return now }, logs.logf
	cf.checked = now
	serves := func(step, n string, lines int) {
		t.Helper()
		c, err := cf.GetCertificate(nil)
		if err != nil || c == nil {
			t.Fatalf("%s: %v", step, err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if got := logs.take(); leaf.DNSNames[1] != n+".example.com" || len(got) != lines {
			t.Fatalf("%s: serves %v, want %s.example.com; log %q, want %d lines", step, leaf.DNSNames, n, got, lines)
		}
	}
	if l := cf.Line(); l != "*.a.example.com, a.example.com, until 2027-03-29" {
		t.Errorf("Line: %q", l)
	}
	serves("start", "a", 0)
	put("b", t0.Add(time.Second))
	now = t0.Add(30 * time.Second)
	serves("a change, before the interval", "a", 0)
	now = t0.Add(61 * time.Second)
	serves("a change, after the interval", "b", 1)
	now = now.Add(2 * time.Minute)
	serves("no change", "b", 0)

	putFile(t, crt, pairs["c"][0], now) // c's certificate with b's key
	now = now.Add(time.Minute)
	serves("a certificate with another key", "b", 1)
	now = now.Add(time.Minute)
	serves("the same failure", "b", 0)
	os.Remove(key)
	now = now.Add(time.Minute)
	serves("a missing key", "b", 1)
	now = now.Add(time.Minute)
	serves("the same missing key", "b", 0)
	put("d", now)
	now = now.Add(time.Minute)
	serves("a good pair again", "d", 1)

	if _, err := LoadCertFiles(crt, filepath.Join(dir, "none.key"), time.Minute); err == nil {
		t.Error("a start with a missing key")
	}
	putFile(t, key, pairs["a"][1], now)
	if _, err := LoadCertFiles(crt, key, time.Minute); err == nil {
		t.Error("a start with a pair that does not match")
	}
}

// Covers: the wildcard pair names the apex and one label under it, and no other host.
func TestCertCovers(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	c, k := certPair(t, "*.example.com", "example.com")
	putFile(t, crt, c, time.Now())
	putFile(t, key, k, time.Now())
	cf, err := LoadCertFiles(crt, key, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "Portal.Example.com": true,
		"a.b.example.com": false, "backoffice.example.net": false, "example.com.example.net": false, "": false,
	} {
		if got := cf.Covers(host); got != want {
			t.Errorf("Covers(%q) = %v, want %v", host, got, want)
		}
	}
	if (&CertFiles{}).Covers("www.example.com") {
		t.Error("no pair names a host")
	}
}

// One http.Server serves the site on two listeners, as cmd/labrea does with -tls-listen: plain HTTP
// on one, HTTPS on the other through the TLS front. The HTTPS listener presents a renewed
// certificate with no restart.
func TestSiteTLSListeners(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	c1, k1 := certPair(t, "*.example.com", "example.com")
	t0 := time.Now().Add(-time.Hour)
	putFile(t, crt, c1, t0)
	putFile(t, key, k1, t0)
	cf, err := LoadCertFiles(crt, key, 0) // every handshake looks at the files
	if err != nil {
		t.Fatal(err)
	}
	cf.logf = func(string, ...any) {}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "site "+r.URL.Path) })}
	s := new(Server)
	listen := func(cfg *tls.Config) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go s.ServeIIS(ln, srv, cfg)
		return ln.Addr().String()
	}
	plain, secure := listen(nil), listen(&tls.Config{GetCertificate: cf.GetCertificate})
	get := func(c net.Conn, path string) string {
		t.Helper()
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	c, err := net.Dial("tcp", plain)
	if err != nil {
		t.Fatal(err)
	}
	if got := get(c, "/plain"); got != "site /plain" {
		t.Errorf("plain listener: %q", got)
	}
	names := func(path string) []string {
		t.Helper()
		tc, err := tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true, ServerName: "www.example.com", NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		dns := tc.ConnectionState().PeerCertificates[0].DNSNames
		if got := get(tc, path); got != "site "+path {
			t.Errorf("TLS listener: %q", got)
		}
		return dns
	}
	if got := names("/tls"); !slices.Equal(got, []string{"*.example.com", "example.com"}) {
		t.Errorf("certificate %v", got)
	}
	c2, k2 := certPair(t, "*.example.net", "example.net")
	putFile(t, crt, c2, t0.Add(time.Minute))
	putFile(t, key, k2, t0.Add(time.Minute))
	if got := names("/renewed"); !slices.Equal(got, []string{"*.example.net", "example.net"}) {
		t.Errorf("after the renewal: certificate %v", got)
	}
}

// A bait site with no web TLS listener logs one warning at start and at each reload: the bait's
// back-office URL is http://. With HTTPS (PublicURLs gives https), or with quiet sites only, there
// is none.
func TestSeepBaitPlainWarning(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }))
	defer log.SetOutput(os.Stderr)
	warned := func() []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, "seep bait sites") {
				out = append(out, l)
			}
		}
		buf.Reset()
		return out
	}
	const sites = "acme-www@3 bait 198.51.100.7 acme.example.com\nshop@1 bait 198.51.100.8 shop.example.com\n"
	s, _ := seepBaitServer(t, sites) // the start
	host := s.seepHost()
	if w := warned(); len(w) != 1 || !strings.Contains(w[0], "acme-www@3, shop@1") || !strings.Contains(w[0], "back-office URL is http://"+host) {
		t.Fatalf("at start: %q", w)
	}
	s.PublicURLs = func(h string) (string, map[string]string) { return "https://" + h, nil }
	s.SetSeepSites(seepBaitSites(t, sites)) // a reload
	if w := warned(); len(w) != 0 {
		t.Errorf("with HTTPS: %q", w)
	}
	s.PublicURLs = func(h string) (string, map[string]string) { return "http://" + h, nil }
	s.SetSeepSites(seepBaitSites(t, sites))
	if w := warned(); len(w) != 1 {
		t.Errorf("at a reload: %q", w)
	}
	s.SetSeepSites(seepBaitSites(t, "acme-www@3 quiet 198.51.100.7 acme.example.com\n"))
	if w := warned(); len(w) != 0 {
		t.Errorf("quiet sites only: %q", w)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
