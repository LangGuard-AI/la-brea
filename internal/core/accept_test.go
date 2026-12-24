package core

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
)

func TestNextWait(t *testing.T) {
	var w time.Duration
	for i, want := range []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000} {
		if w = nextWait(w); w != want*time.Millisecond {
			t.Fatalf("step %d: %v, want %v", i, w, want*time.Millisecond)
		}
	}
}

// A raw listener keeps accepting after EMFILE and after an error that is not temporary.
func TestServeAcceptErrors(t *testing.T) {
	ln := newDNSErrListener(t, errEMFILE, errInvalid)
	handled, ret := make(chan struct{}, 1), make(chan error, 1)
	go func() { ret <- serve(ln, func(net.Conn) { handled <- struct{}{} }) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-handled:
	case err := <-ret:
		t.Fatalf("serve returned %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no connection handled")
	}
	select {
	case err := <-ret:
		t.Fatalf("serve returned %v before Close", err)
	default:
	}
	ln.Close()
	select {
	case err := <-ret:
		if err != nil {
			t.Fatalf("serve returned %v after Close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after Close")
	}
}

// http.Server.Serve returns a non-temporary accept error; through Steady it never sees one.
func TestSteadyListenerHTTP(t *testing.T) {
	tel := &lockedBuf{}
	s := &Server{Tel: NewTelemetry(tel)}
	ln := newDNSErrListener(t, errInvalid, errEMFILE)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	go srv.Serve(s.Steady("t", ln))
	defer srv.Close()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ok" {
		t.Fatalf("%q", b)
	}
	ev := dnsTelEvents(t, tel.String(), "accept_error")
	if len(ev) != 1 || ev[0]["listener"] != "t" || ev[0]["count"] != 1.0 || ev[0]["err"] != errInvalid.Error() || ev[0]["wait_ms"] != 5.0 {
		t.Fatalf("accept_error: %v", ev)
	}
}

// The web listener keeps answering after EMFILE: ServeIIS's own accept loop sees only Steady's
// net.ErrClosed, so its chanListener never keeps the error.
func TestServeIISAcceptError(t *testing.T) {
	s := &Server{}
	ln := newDNSErrListener(t, errEMFILE)
	go s.ServeIIS(s.Steady("web", ln), &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}, nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}

func TestAcceptErrorRate(t *testing.T) {
	tel := &lockedBuf{}
	a := &acceptLog{tel: NewTelemetry(tel), name: "x"}
	t0 := time.Now()
	for i := 0; i < 100; i++ {
		a.note(errInvalid, time.Second, t0.Add(time.Duration(i)*500*time.Millisecond))
	}
	if ev := dnsTelEvents(t, tel.String(), "accept_error"); len(ev) != 1 || ev[0]["count"] != 1.0 || ev[0]["wait_ms"] != 1000.0 {
		t.Fatalf("within a minute: %v", ev)
	}
	a.note(errInvalid, time.Second, t0.Add(61*time.Second))
	if ev := dnsTelEvents(t, tel.String(), "accept_error"); len(ev) != 2 || ev[1]["count"] != 100.0 {
		t.Fatalf("a minute on: %v", ev)
	}
	(&acceptLog{}).note(errInvalid, time.Second, t0) // no telemetry: the standard logger
}

// A UDP read error (ENOBUFS) does not end the DNS listener.
func TestDNSUDPReadError(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	q := dnsQuery("bwp-dc01."+strings.ToLower(s.P.world.AD.DNS), dnsz.A, -1)
	pc := newDNSScriptPC(dnsRead{err: errNoBufs}, dnsRead{err: errNoBufs}, dnsRead{b: q})
	defer pc.Close()
	go s.ServeDNS(nopListener{}, pc, "")
	select {
	case r := <-pc.wrote:
		if binary.BigEndian.Uint16(r) != binary.BigEndian.Uint16(q) || parseReply(t, r).an != 1 {
			t.Fatalf("reply %x", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply after the read errors")
	}
	if ev := dnsTelEvents(t, tel.String(), "accept_error"); len(ev) != 1 || ev[0]["listener"] != "dns/udp" || ev[0]["count"] != 1.0 {
		t.Fatalf("accept_error: %v", ev)
	}
}

// A UDP read error does not end the Kerberos listener either: it reads again.
func TestKerberosUDPReadError(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	pc := newDNSScriptPC(dnsRead{err: errNoBufs}, dnsRead{b: []byte{0x6a, 0}})
	defer pc.Close()
	go s.ServeKerberos(nopListener{}, pc)
	for end := time.Now().Add(5 * time.Second); pc.n.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d reads: the loop ended", pc.n.Load())
		}
	}
	if ev := dnsTelEvents(t, tel.String(), "accept_error"); len(ev) != 1 || ev[0]["listener"] != "kerberos/udp" {
		t.Fatalf("accept_error: %v", ev)
	}
}
