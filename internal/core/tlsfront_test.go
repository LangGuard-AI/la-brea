package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// Each way a handshake fails is one tls_failed event, with the hello's fields when one was parsed,
// and none of them makes an adversary.
func TestTLSFrontFailureReasons(t *testing.T) {
	s, log := netServer(t)
	defer func(d time.Duration) { tlsHandshakeTimeout = d }(tlsHandshakeTimeout)
	tlsHandshakeTimeout = 300 * time.Millisecond
	ln := netListen(t)
	l := s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false)
	netDrain(l, nil)
	addr := ln.Addr().String()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	raw := func(b string) {
		c := dial()
		io.WriteString(c, b)
		netReadAll(t, c)
	}
	client := func(cfg *tls.Config) {
		c := tls.Client(dial(), cfg)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Handshake()
		c.Close()
	}

	client(&tls.Config{InsecureSkipVerify: true, ServerName: "www.example.com", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	e := netEvent(t, log, "tls_failed", "version")
	if ja4, _ := e["ja4"].(string); !strings.HasPrefix(ja4, "t11d") || e["sni"] != "www.example.com" || e["service"] != "svc" || e["ip"] != "127.0.0.1" {
		t.Errorf("version: %v", e)
	}
	if v, _ := e["versions"].([]any); len(v) != 2 || v[0] != "0302" || v[1] != "0301" {
		t.Errorf("versions: %v", e["versions"])
	}
	if n, _ := e["ciphers_n"].(float64); n < 1 {
		t.Errorf("ciphers_n: %v", e)
	}

	// an ECDSA certificate and only RSA suites
	client(&tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	netEvent(t, log, "tls_failed", "cipher")

	raw("\x80\x2e\x01\x00\x02\x00\x15\x00\x00\x00\x10")
	netEvent(t, log, "tls_failed", "sslv2")
	raw("\x00\x00\x00\x00\x05hello")
	netEvent(t, log, "tls_failed", "not_tls")
	raw("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	if e := netEvent(t, log, "tls_failed", "plain_http"); e["ja4"] != nil {
		t.Errorf("plain_http has a hello: %v", e)
	}
	c := dial()
	c.Close()
	netEvent(t, log, "tls_failed", "closed")

	hello := netHello(t, &tls.Config{ServerName: "www.example.com", NextProtos: []string{"h2"}})
	c = dial()
	c.Write(hello)
	c.(*net.TCPConn).CloseWrite()
	netReadAll(t, c)
	if e := netEvent(t, log, "tls_failed", "closed_after_hello"); e["ja4"] == nil || e["alpn"] == nil {
		t.Errorf("closed_after_hello: %v", e)
	}

	client(&tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return errors.New("refused") }})
	netEvent(t, log, "tls_failed", "client_alert")

	c = dial() // says nothing
	netReadAll(t, c)
	netEvent(t, log, "tls_failed", "timeout")

	for _, e := range netEvents(log, "listener", "tls_failed") {
		if e["adversary"] != nil {
			t.Errorf("tls_failed names an adversary: %v", e)
		}
	}
	if n := len(netEvents(log, "adversary_new", "")); n != 0 {
		t.Errorf("%d adversaries made by failed handshakes", n)
	}
}

// One tls_failed event per address, service and reason a window; the limiter's memory is bounded.
func TestTLSFrontRateLimit(t *testing.T) {
	s, log := netServer(t)
	ln := netListen(t)
	netDrain(s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false), nil)
	for range 3 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "\x00\x00\x00\x00\x05hello")
		netReadAll(t, c)
		c.Close()
	}
	netEvent(t, log, "tls_failed", "not_tls")
	time.Sleep(100 * time.Millisecond)
	if n := len(netEvents(log, "listener", "tls_failed")); n != 1 {
		t.Fatalf("%d events for one scanner", n)
	}

	var l eventLimit
	now := time.Now()
	if !l.allow("a", now) || l.allow("a", now.Add(time.Minute)) || !l.allow("a", now.Add(tlsEventWindow+time.Second)) {
		t.Fatal("window")
	}
	for i := range tlsEventKeys + 10 {
		l.allow(string(rune(i+0x100)), now)
	}
	if len(l.seen) > tlsEventKeys {
		t.Fatalf("%d keys kept", len(l.seen))
	}
}

// The limiter counts the events it held back, and the next event of the key reports them
// (suppressed); a key with none held back reports none.
func TestTLSFailedSuppressed(t *testing.T) {
	var l eventLimit
	now := time.Now()
	for i, c := range []struct {
		at   time.Duration
		ok   bool
		held int
	}{{0, true, 0}, {time.Minute, false, 0}, {2 * time.Minute, false, 0}, {tlsEventWindow + time.Second, true, 2}, {2*tlsEventWindow + 2*time.Second, true, 0}} {
		if ok, held := l.allowN("k", now.Add(c.at)); ok != c.ok || held != c.held {
			t.Fatalf("%d: %v %d, want %v %d", i, ok, held, c.ok, c.held)
		}
	}

	s, log := netServer(t)
	ln := netListen(t)
	netDrain(s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false), nil)
	s.root().tlsLim.mu.Lock()
	s.root().tlsLim.seen = map[string]limitEntry{"127.0.0.1|svc|not_tls": {t: time.Now().Add(-tlsEventWindow - time.Second), held: 3}}
	s.root().tlsLim.mu.Unlock()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "\x00\x00\x00\x00\x05hello")
	netReadAll(t, c)
	c.Close()
	if e := netEvent(t, log, "tls_failed", "not_tls"); e["suppressed"] != 3.0 {
		t.Fatalf("%v", e)
	}
	c, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if e := netEvent(t, log, "tls_failed", "closed"); e["suppressed"] != nil {
		t.Fatalf("a first event: %v", e)
	}
}

// fps loses each connection's entry when it closes: raw engines (vite) never pass ConnState, and
// failed handshakes store nothing.
func TestFPSNoLeak(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln := netListen(t)
	go s.ServePlugin("vite", s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "vite", false))
	for range 5 {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n")
		if _, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	for range 3 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "\x16\x03\x01\x00\x01\x01") // a hello cut short
		c.Close()
	}
	netWait(t, "empty fps", func() bool { return s.fpsN.Load() == 0 && fpsLen(s) == 0 })
}

// Past fpsMax entries a connection's JA4 is not kept; the count stays true.
func TestFPSCap(t *testing.T) {
	s := load(t)
	defer func(n int) { fpsMax = n }(fpsMax)
	fpsMax = 1
	ln := netListen(t)
	conns := make(chan net.Conn, 4)
	netDrain(s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false), func(c net.Conn) { conns <- c })
	var held []net.Conn
	for range 3 {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, <-conns)
	}
	if fpsLen(s) != 1 || s.fpsN.Load() != 1 {
		t.Fatalf("%d entries, count %d", fpsLen(s), s.fpsN.Load())
	}
	stored := 0
	for _, c := range held {
		if helloOf(c).stored.Load() {
			stored++
		}
		if connJA4(c) == "" {
			t.Error("the connection lost its own JA4")
		}
	}
	if stored != 1 {
		t.Fatalf("%d stored", stored)
	}
	for _, c := range held {
		c.Close()
	}
	if fpsLen(s) != 0 || s.fpsN.Load() != 0 {
		t.Fatalf("after close: %d entries, count %d", fpsLen(s), s.fpsN.Load())
	}
}

// The handshakes in flight are bounded, in all and per address: past either the connection closes
// at once.
func TestTLSFrontSlots(t *testing.T) {
	s := load(t)
	netTLSIdle(t)
	caps := func(n, m int) {
		tlsBusy.Lock()
		defer tlsBusy.Unlock()
		tlsHandshakes, tlsPerSource = n, m
	}
	defer caps(tlsHandshakes, tlsPerSource)
	ln := netListen(t)
	netDrain(s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false), nil)
	dial := func(from string) net.Conn {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	refused := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(time.Second))
		_, err := c.Read(make([]byte, 1))
		ne, ok := err.(net.Error)
		return err != nil && !(ok && ne.Timeout())
	}
	caps(1, 16)
	a := dial("127.0.0.1") // holds the only slot: it says nothing
	netWait(t, "a slot taken", func() bool { tlsBusy.Lock(); defer tlsBusy.Unlock(); return tlsBusy.n == 1 })
	if !refused(dial("127.0.0.2")) {
		t.Fatal("past the global cap: not refused")
	}
	caps(16, 1)
	if !refused(dial("127.0.0.1")) {
		t.Fatal("past the per-address cap: not refused")
	}
	c := tls.Client(dial("127.0.0.2"), &tls.Config{InsecureSkipVerify: true})
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatalf("another address: %v", err)
	}
	a.Close()
}

// An http.Server with no TLSConfig still speaks HTTP/2 on the front's connections; a Go product's
// front answers plain HTTP as net/http does, any other closes with no reply.
func TestTLSFrontH2AndPlain(t *testing.T) {
	s := load(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{netCert(t)}, NextProtos: []string{"h2", "http/1.1"}}
	ln := netListen(t)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Proto)
	})}
	go srv.Serve(s.TLSListener(ln, cfg, "kube-apiserver", true))
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	resp, err := cl.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "HTTP/2.0" {
		t.Fatalf("proto %q", b)
	}
	cl.CloseIdleConnections()

	plain := func(addr string) string {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		return netReadAll(t, c)
	}
	if got := plain(ln.Addr().String()); got != goPlainReply {
		t.Fatalf("go product: %q", got)
	}
	other := netListen(t)
	netDrain(s.TLSListener(other, cfg, "svc", false), nil)
	if got := plain(other.Addr().String()); got != "" {
		t.Fatalf("other product: %q", got)
	}
}

// A front that is not Go's does not negotiate X25519MLKEM768, as BoringSSL and Schannel do not; a Go
// product's front does.
func TestTLSFrontNoMLKEM(t *testing.T) {
	s := load(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{netCert(t)}}
	hs := func(goPlain bool) error {
		ln := netListen(t)
		netDrain(s.TLSListener(ln, cfg, "svc", goPlain), nil)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		return tc.Handshake()
	}
	if hs(false) == nil {
		t.Error("the IIS-like front negotiated X25519MLKEM768")
	}
	if err := hs(true); err != nil {
		t.Errorf("the Go front: %v", err)
	}
}

// A connection that completes its handshake and closes with no request is one tls_only event, with
// no adversary; one that sends a request is none.
func TestTLSOnlyEvent(t *testing.T) {
	s := loadWith(t, "newsroom")
	log := &lockedBuf{}
	s.Tel, s.NoDelay = NewTelemetry(log), true
	ln := netListen(t)
	go s.ServePlugin("newsroom", s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "newsroom", false))
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := cl.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	time.Sleep(300 * time.Millisecond)
	if n := len(netEvents(log, "listener", "tls_only")); n != 0 {
		t.Fatalf("tls_only after a request: %d", n)
	}
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	e := netEvent(t, log, "tls_only", "")
	if e["service"] != "newsroom" || e["tls_version"] != "0304" || e["sni"] != "www.example.com" || e["adversary"] != nil {
		t.Fatalf("%v", e)
	}
	if ja4, _ := e["ja4"].(string); !strings.HasPrefix(ja4, "t13d") {
		t.Fatalf("ja4 %v", e["ja4"])
	}
}

// r.TLS is set under the wrappers net/http cannot see through: a plug-in's goErrConn and the IIS
// rewriter (drupal's https links and IIS's redirects use it).
func TestTLSStateUnderWrappers(t *testing.T) {
	s := load(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{netCert(t)}}
	h := BodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			io.WriteString(w, "plain")
			return
		}
		io.WriteString(w, tls.VersionName(r.TLS.Version))
	}))
	get := func(addr string) string {
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
		resp, err := cl.Get("https://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	ln := netListen(t)
	go (&http.Server{Handler: h, ConnContext: TLSStateContext}).Serve(goErrListener{s.TLSListener(ln, cfg, "svc", false), s, "svc"})
	if got := get(ln.Addr().String()); got != "TLS 1.3" {
		t.Errorf("plug-in: %q", got)
	}
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: h, ConnContext: TLSStateContext}, cfg)
	if got := get(web.Addr().String()); got != "TLS 1.3" {
		t.Errorf("web: %q", got)
	}
}

// helloOf finds the hello under every wrapper; tlsReason names Go's own errors.
func TestTLSReason(t *testing.T) {
	for _, c := range []struct {
		err   error
		hello bool
		want  string
	}{
		{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake", RecordHeader: [5]byte{'P', 'R', 'I', ' ', '*'}}, false, "plain_http"},
		{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake", RecordHeader: [5]byte{'C', 'O', 'N', 'N', 'E'}}, false, "plain_http"},
		{errors.New("tls: client requested unsupported application protocols ([x])"), true, "alpn"},
		{io.ErrUnexpectedEOF, true, "closed_after_hello"},
		{errors.New("tls: something else"), true, "handshake"},
	} {
		if got := tlsReason(c.err, c.hello); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}

// JA4 of a hello with no versions at all (SSL 3.0) is "s3".
func TestJA4SSL3(t *testing.T) {
	got := helloFP(&tls.ClientHelloInfo{CipherSuites: []uint16{0x002f, 0x0a0a}, Extensions: []uint16{0x000a}})
	if !strings.HasPrefix(got, "ts3i0101") {
		t.Fatal(got)
	}
}

// JA4's ALPN part: the first and last characters, or of the hex form when either is not
// alphanumeric; a one-character value gives the character twice.
func TestJA4ALPN(t *testing.T) {
	for proto, want := range map[string]string{"h2": "h2", "http/1.1": "h1", "h": "hh", "\x01h": "08", "x-": "7d", "": "00"} {
		h := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, CipherSuites: []uint16{0x1301}, SupportedProtos: []string{proto}}
		if got := helloFP(h); got[8:10] != want {
			t.Errorf("%q: %s, want %s", proto, got[8:10], want)
		}
	}
}

// The hello logged is cleaned and cut: attacker bytes stay bounded.
func TestTLSHelloCaps(t *testing.T) {
	protos := slices.Repeat([]string{strings.Repeat("\x01", 300)}, 40)
	h := newHello(&tls.ClientHelloInfo{ServerName: strings.Repeat("a", 1000), SupportedProtos: protos, SupportedVersions: slices.Repeat([]uint16{0x0303}, 40)})
	if len(h.SNI) > tlsSNIMax || len(h.ALPN) != tlsListMax || len(h.Versions) != tlsListMax {
		t.Fatalf("sni %d alpn %d versions %d", len(h.SNI), len(h.ALPN), len(h.Versions))
	}
	for _, p := range h.ALPN {
		if len(p) > tlsItemMax {
			t.Fatalf("alpn value %d bytes", len(p))
		}
	}
}
