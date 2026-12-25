package core

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
)

// rdpTry runs an RDP connection's X.224 request, then gives the TLS step to step.
func rdpTry(t *testing.T, s *Server, step func(c net.Conn)) {
	t.Helper()
	ln := netListen(t)
	go s.ServeRDP(ln, s.P.RDPTLS)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(proto.X224Request("k.haddad", 3))
	if _, err := readTPKT(c); err != nil {
		t.Fatal(err)
	}
	step(c)
}

// An RDP connection's TLS step is a listener event (phase tls) with the client's JA4, and its logon
// carries the JA4 too; the connect, tls and logon phases all show.
func TestRDPJA4(t *testing.T) {
	s, log := netServer(t)
	rdpTry(t, s, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "rdp.example.com"})
		tc.Write(proto.TSChallenge(6, proto.ClientNegotiate()))
		ch, err := readDER(tc)
		if err != nil {
			t.Fatal(err)
		}
		tc.Write(proto.TSChallenge(6, proto.ClientAuthenticate(ch, "k.haddad", "BWPAY", proto.NTHash("Not-Issued-77"))))
		readDER(tc)
	})
	phases := map[any]map[string]any{}
	netWait(t, "rdp phases", func() bool {
		for _, e := range netEvents(log, "listener", "") {
			if e["service"] == "rdp" {
				phases[e["phase"]] = e
			}
		}
		return phases["connect"] != nil && phases["tls"] != nil && phases["logon"] != nil
	})
	tl := phases["tls"]
	ja4, _ := tl["ja4"].(string)
	if !strings.HasPrefix(ja4, "t13d") || tl["sni"] != "rdp.example.com" || tl["tls_version"] != "0303" || tl["adversary"] == nil ||
		!strings.HasPrefix(tl["cipher"].(string), "TLS_ECDHE_") {
		t.Fatalf("tls: %v", tl)
	}
	if phases["logon"]["ja4"] != ja4 {
		t.Fatalf("logon: %v", phases["logon"])
	}
	if n := len(netEvents(log, "cloud", "")); n != 1 {
		t.Fatalf("%d cloud events: only the logon makes one, not the connect or the tls step", n)
	}
}

// An RDP logon's cloud record comes after the reply's hold, with the hold (delay_ms) and the client's
// fingerprint (fp, tls:<ja4>); a WinRM logon's has the request's ua and fp.
func TestLogonCloudFields(t *testing.T) {
	s, log := netServer(t)
	s.NoDelay, s.Lim.Jitter = false, 0
	s.adPlugin().Delay = DelayParams{Base: map[int]float64{0: 0.1, 1: 0.1}}
	rdpTry(t, s, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		tc.Write(proto.TSChallenge(6, proto.ClientNegotiate()))
		ch, err := readDER(tc)
		if err != nil {
			t.Fatal(err)
		}
		tc.Write(proto.TSChallenge(6, proto.ClientAuthenticate(ch, "k.haddad", "BWPAY", proto.NTHash("Not-Issued-78"))))
		readDER(tc)
	})
	var lo, cl map[string]any
	netWait(t, "rdp logon cloud record", func() bool {
		for _, e := range netEvents(log, "listener", "") {
			if e["service"] == "rdp" && e["phase"] == "logon" {
				lo = e
			}
		}
		for _, e := range netEvents(log, "cloud", "") {
			if e["class"] == "fail" {
				cl = e
			}
		}
		return lo != nil && cl != nil
	})
	if d, _ := cl["delay_ms"].(float64); d < float64(s.Lim.Floor().Milliseconds()-10) || cl["fp"] != "tls:"+lo["ja4"].(string) || lo["delay_ms"] != cl["delay_ms"] {
		t.Fatalf("cloud %v, logon %v", cl, lo)
	}

	s, log = netServer(t)
	req := httptest.NewRequest(http.MethodPost, "/wsman", strings.NewReader("<s:Envelope/>"))
	req.RemoteAddr = "192.0.2.93:50000"
	req.Header.Set("User-Agent", "Microsoft WinRM Client")
	req.SetBasicAuth("administrator", "Winter2026!")
	s.Listener("winrm").ServeHTTP(httptest.NewRecorder(), req)
	cl = nil
	for _, e := range netEvents(log, "cloud", "") {
		cl = e
	}
	if cl["ua"] != "Microsoft WinRM Client" || cl["fp"] != "ua:Microsoft WinRM Client" || cl["class"] != "fail" {
		t.Fatalf("winrm cloud %v", cl)
	}
}

// An RDP client's NTLM negotiate is a listener event (phase negotiate), and a connection that ends
// before its logon is one too (phase closed), with the last step and why. Neither makes a cloud
// record or moves the stage.
func TestRDPNegotiateClosed(t *testing.T) {
	for _, c := range []struct {
		name, after, reason string
		step                func(tc *tls.Conn)
	}{
		{"after tls", "tls", "eof", func(tc *tls.Conn) { tc.Handshake() }},
		{"after negotiate", "negotiate", "eof", func(tc *tls.Conn) {
			tc.Write(proto.TSChallenge(6, proto.ClientNegotiate()))
			readDER(tc)
		}},
		{"not a TSRequest", "tls", "bad_message", func(tc *tls.Conn) {
			tc.Write([]byte{0x04, 0x01, 0x00}) // an OCTET STRING
			io.ReadAll(tc)
		}},
		{"no token", "tls", "unsupported", func(tc *tls.Conn) {
			tc.Write([]byte{0x30, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x06}) // a TSRequest with only its version
			io.ReadAll(tc)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, log := netServer(t)
			rdpTry(t, s, func(conn net.Conn) {
				tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
				c.step(tc)
				tc.Close()
			})
			phases := map[any]map[string]any{}
			netWait(t, "rdp closed", func() bool {
				for _, e := range netEvents(log, "listener", "") {
					if e["service"] == "rdp" {
						phases[e["phase"]] = e
					}
				}
				return phases["closed"] != nil
			})
			cl := phases["closed"]
			if cl["after"] != c.after || cl["reason"] != c.reason || cl["ja4"] != phases["tls"]["ja4"] || cl["adversary"] == nil || cl["dur_ms"] == nil {
				t.Fatalf("closed: %v", cl)
			}
			if ng := phases["negotiate"]; (ng != nil) != (c.after == "negotiate") ||
				ng != nil && (ng["credssp"] != 6.0 || len(ng["ntlm_flags"].(string)) != 8 || ng["ja4"] != phases["tls"]["ja4"]) {
				t.Fatalf("negotiate: %v", ng)
			}
			a, _ := s.T.Resolve(nil, "rdp|127.0.0.1")
			if n := len(netEvents(log, "cloud", "")); n != 0 || s.T.Root(a).Stage != 0 {
				t.Fatalf("%d cloud events, stage %d", n, s.T.Root(a).Stage)
			}
		})
	}
	s, log := netServer(t)
	rdpNTLM(t, s, log, "k.haddad", "BWPAY", "Not-Issued-79")
	time.Sleep(100 * time.Millisecond)
	for _, e := range netEvents(log, "listener", "") {
		if e["phase"] == "closed" {
			t.Fatalf("a logon is no early close: %v", e)
		}
	}
}

// A failed RDP handshake is a tls_failed event that names the adversary its connect made.
func TestRDPTLSFailed(t *testing.T) {
	s, log := netServer(t)
	rdpTry(t, s, func(c net.Conn) {
		io.WriteString(c, "\x00\x00\x00\x00\x05hello")
		io.ReadAll(c)
	})
	e := netEvent(t, log, "tls_failed", "not_tls")
	if e["service"] != "rdp" || e["adversary"] == nil {
		t.Fatalf("%v", e)
	}
}

// RDP takes TLS 1.0, as Schannel on Windows Server 2019 does, also with only the RSA key exchange
// CBC suites a TLS 1.0 client offers; the TLS listeners keep TLS 1.2 as their minimum.
func TestRDPTLS10(t *testing.T) {
	for _, c := range []struct {
		suites []uint16
		cipher string
	}{
		{nil, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
		{[]uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, "TLS_RSA_WITH_AES_128_CBC_SHA"},
		{[]uint16{tls.TLS_RSA_WITH_AES_256_CBC_SHA}, "TLS_RSA_WITH_AES_256_CBC_SHA"},
	} {
		s, log := netServer(t)
		rdpTry(t, s, func(conn net.Conn) {
			tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: c.suites})
			if err := tc.Handshake(); err != nil {
				t.Fatalf("TLS 1.0 %v: %v", c.suites, err)
			}
		})
		var tl map[string]any
		netWait(t, "rdp tls", func() bool {
			for _, e := range netEvents(log, "listener", "") {
				if e["service"] == "rdp" && e["phase"] == "tls" {
					tl = e
				}
			}
			return tl != nil
		})
		if ja4, _ := tl["ja4"].(string); tl["tls_version"] != "0301" || tl["cipher"] != c.cipher || !strings.HasPrefix(ja4, "t10") {
			t.Fatalf("TLS 1.0 %v: %v", c.suites, tl)
		}
	}
	if cfg := rdpTLS(tls.Certificate{}); cfg.MinVersion != tls.VersionTLS10 || cfg.MaxVersion != tls.VersionTLS12 {
		t.Fatalf("versions %x to %x", cfg.MinVersion, cfg.MaxVersion)
	}
	s, log := netServer(t)
	ln := netListen(t)
	netDrain(s.TLSListener(ln, &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "vcenter", false), nil)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if tc.Handshake() == nil {
		t.Fatal("a TLS listener took TLS 1.0")
	}
	netEvent(t, log, "tls_failed", "version")
}

// The RDP front takes Schannel's TLS 1.2 suites: the RSA key exchange GCM suites work, and ChaCha20,
// which Schannel on Windows Server 2019 never negotiates, does not.
func TestRDPSuites(t *testing.T) {
	for _, c := range []struct {
		suite uint16
		ok    bool
	}{
		{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, true},
		{tls.TLS_RSA_WITH_AES_256_GCM_SHA384, true},
		{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, false},
	} {
		s, _ := netServer(t)
		rdpTry(t, s, func(conn net.Conn) {
			tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{c.suite}})
			err := tc.Handshake()
			if (err == nil) != c.ok {
				t.Errorf("%s: handshake error %v, want ok %v", tls.CipherSuiteName(c.suite), err, c.ok)
			}
			if err == nil && tc.ConnectionState().CipherSuite != c.suite {
				t.Errorf("%s: got %s", tls.CipherSuiteName(c.suite), tls.CipherSuiteName(tc.ConnectionState().CipherSuite))
			}
		})
	}
}

// The RDP front offers Schannel's curves only: no P-521, which Go's own default adds.
func TestRDPCurves(t *testing.T) {
	s, _ := netServer(t)
	rdpTry(t, s, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP521}})
		if tc.Handshake() == nil {
			t.Error("negotiated P-521")
		}
	})
}
