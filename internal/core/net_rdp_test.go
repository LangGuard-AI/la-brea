package core

import (
	"crypto/tls"
	"io"
	"net"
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
	if n := len(netEvents(log, "cloud", "")); n != 2 {
		t.Fatalf("%d cloud events: the tls step must make none", n)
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
