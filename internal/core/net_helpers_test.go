package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// Helpers of the net lane's tests (the TLS front, the HTTP.sys replies, RDP).

// netCert is a self-signed certificate for www.example.com.
func netCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// netServer is the brindlewood server with its telemetry (the tracker's too) in a buffer.
func netServer(t *testing.T) (*Server, *lockedBuf) {
	t.Helper()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuf{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	return s, log
}

// netEvents are the listener events with this result (tls_failed, tls_only, bad_request) or, when
// result is "", every event named name.
func netEvents(log fmt.Stringer, name, result string) []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(log.String(), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(l), &e) == nil && e["event"] == name && (result == "" || e["result"] == result) {
			out = append(out, e)
		}
	}
	return out
}

// netWait waits up to 5 s for ok.
func netWait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// netEvent waits for the listener event with this result and reason.
func netEvent(t *testing.T, log fmt.Stringer, result, reason string) map[string]any {
	t.Helper()
	var got map[string]any
	netWait(t, result+" "+reason, func() bool {
		for _, e := range netEvents(log, "listener", result) {
			if reason == "" || e["reason"] == reason {
				got = e
				return true
			}
		}
		return false
	})
	return got
}

// netListen is a loopback listener closed at the test's end.
func netListen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// netDrain accepts l's connections and gives each to serve, or closes it after reading it to its end.
func netDrain(l net.Listener, serve func(net.Conn)) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				if serve != nil {
					serve(c)
					return
				}
				io.Copy(io.Discard, c)
				c.Close()
			}()
		}
	}()
}

// netReadAll reads c to its end, at most 5 s.
func netReadAll(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("no close after %q", b)
	}
	return string(b)
}

// netHello is the bytes of the client hello cfg makes.
func netHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go tls.Client(a, cfg).Handshake()
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// netTLSIdle waits until no TLS front handshake is in flight.
func netTLSIdle(t *testing.T) {
	t.Helper()
	netWait(t, "idle TLS slots", func() bool {
		tlsBusy.Lock()
		defer tlsBusy.Unlock()
		return tlsBusy.n == 0
	})
}

// fpsLen counts the JA4 entries kept.
func fpsLen(s *Server) int {
	n := 0
	s.fps.Range(func(_, _ any) bool { n++; return true })
	return n
}
