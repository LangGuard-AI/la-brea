package core

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"labrea/internal/dnsz"
)

// -floor takes a Go duration above 0s and at most 10s; the default is 750 ms. Anything else is
// refused with the range in the error.
func TestFloorFlag(t *testing.T) {
	parse := func(args ...string) (time.Duration, error) {
		fs := flag.NewFlagSet("labrea", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f := FloorFlag(DefaultLimits.Floor())
		fs.Var(&f, "floor", "")
		err := fs.Parse(args)
		return time.Duration(f), err
	}
	for args, want := range map[string]time.Duration{"": 750 * time.Millisecond, "-floor=1s": time.Second, "-floor=1500ms": 1500 * time.Millisecond, "-floor=10s": 10 * time.Second} {
		var a []string
		if args != "" {
			a = []string{args}
		}
		if d, err := parse(a...); err != nil || d != want {
			t.Errorf("%q: %v %v, want %v", args, d, err, want)
		}
	}
	for v, msg := range map[string]string{"0": "at most 10s", "0s": "at most 10s", "-1s": "at most 10s", "10001ms": "at most 10s", "1m": "at most 10s",
		"abc": "750ms or 1s", "750": "750ms or 1s", "": "750ms or 1s"} {
		if _, err := parse("-floor=" + v); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("-floor=%s: %v, want an error naming %q", v, err, msg)
		}
	}
	l := Limits{DMin: 0.5, DMax: 2}
	if err := l.SetFloor(2 * time.Second); err == nil || !strings.Contains(err.Error(), "below Dmax (2s)") || l.DMin != 0.5 {
		t.Errorf("a floor at Dmax: %v, DMin %v", err, l.DMin)
	}
	if err := l.SetFloor(time.Second); err != nil || l.DMin != 1 {
		t.Errorf("1s: %v, DMin %v", err, l.DMin)
	}
}

// The start log's line names the floor and the top its jitter reaches.
func TestFloorLine(t *testing.T) {
	if got := DefaultLimits.FloorLine(); got != "floor 750ms (to 937.5ms with jitter)" {
		t.Errorf("default: %q", got)
	}
	l := DefaultLimits
	l.SetFloor(time.Second)
	if got := l.FloorLine(); got != "floor 1s (to 1.25s with jitter)" {
		t.Errorf("1s: %q", got)
	}
}

// A delay under floor/0.6 is held whole before the first byte: 1.25 s at the default floor, 1.67 s
// at -floor 1s.
func TestFirstWaitFollowsFloor(t *testing.T) {
	s := &Server{Lim: DefaultLimits}
	ms := time.Millisecond
	check := func(d, want time.Duration) {
		t.Helper()
		if got := s.firstWait(d); got != want {
			t.Errorf("floor %v, delay %v: first wait %v, want %v", s.Lim.Floor(), d, got, want)
		}
	}
	check(1200*ms, 1200*ms)
	check(1250*ms, 750*ms)
	check(1300*ms, 780*ms)
	s.Lim.SetFloor(time.Second)
	check(1300*ms, 1300*ms)
	check(1600*ms, 1600*ms)
	check(1700*ms, 1020*ms)
}

// Nothing on a tarpit listener comes sooner than the configured floor: a reply, an error page, a
// close or a reset, over TCP and UDP. The table runs at the default floor and at -floor 1s. Each
// time runs from before the client's dial, so it is never shorter than the server's own wait.
func TestTarpitFloor(t *testing.T) {
	type tarpit struct {
		name  string
		serve func(*testing.T, *Server) (network, addr string) // starts the listener
		msg   func(*Server) []byte                             // what the client sends, nil for nothing
		want  string                                           // data, eof or reset
		drain bool                                             // data, then the close a floor later
	}
	send := func(b string) func(*Server) []byte { return func(*Server) []byte { return []byte(b) } }
	query := func(s *Server) []byte { return dnsQuery("bwp-dc01."+strings.ToLower(s.P.world.AD.DNS), dnsz.A, -1) }
	tcp := func(serve func(s *Server, ln net.Listener)) func(*testing.T, *Server) (string, string) {
		return func(t *testing.T, s *Server) (string, string) {
			ln := netListen(t)
			serve(s, s.Floor(ln))
			return "tcp", ln.Addr().String()
		}
	}
	web := tcp(func(s *Server, ln net.Listener) {
		go s.ServeIIS(ln, &http.Server{Handler: s, ConnState: s.ConnState, MaxHeaderBytes: 64 << 10}, nil)
	})
	dns := func(network string) func(*testing.T, *Server) (string, string) {
		return func(t *testing.T, s *Server) (string, string) {
			ln := netListen(t)
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pc.Close() })
			go s.ServeDNS(s.Floor(ln), pc, "192.0.2.53")
			if network == "udp" {
				return "udp", pc.LocalAddr().String()
			}
			return "tcp", ln.Addr().String()
		}
	}
	cases := []tarpit{
		{"web page", web, send("GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n"), "data", false},
		{"web error page", web, send("GET / HTTP/1.1\r\n\r\n"), "data", false}, // HTTP.sys's 400: no Host
		{"web too long", web, send("GET / HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("a", 20000) + "\r\n\r\n"), "data", true},
		{"web close", web, send("\x16\x03\x01\x00\x05hello"), "eof", false}, // a first byte no method starts with: a close with no reply
		{"tls close", func(t *testing.T, s *Server) (string, string) {
			ln := netListen(t)
			netDrain(s.TLSListener(s.Floor(ln), &tls.Config{Certificates: []tls.Certificate{netCert(t)}}, "svc", false), nil)
			return "tcp", ln.Addr().String()
		}, send("\x00\x00\x00\x00\x05hello"), "eof", false},
		{"smb close", tcp(func(s *Server, ln net.Listener) { go s.ServeSMB(ln) }), send("\xff\x00\x00\x00"), "eof", false},
		{"ssh banner", tcp(func(s *Server, ln net.Listener) { go s.ServeSSH(ln, "bwp-db01") }), nil, "data", false},
		{"vite reset", tcp(func(s *Server, ln net.Listener) { go s.ServePlugin("vite", ln) }), nil, "reset", false},
		{"rules reset", tcp(func(s *Server, ln net.Listener) { go s.ServePlugin("rules", ln) }), nil, "reset", false},
		{"dns tcp", dns("tcp"), func(s *Server) []byte {
			q := query(s)
			return append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
		}, "data", false},
		{"dns udp", dns("udp"), query, "data", false},
	}
	for _, floor := range []time.Duration{DefaultLimits.Floor(), time.Second} {
		t.Run(floor.String(), func(t *testing.T) {
			s := load(t)
			if err := s.Lim.SetFloor(floor); err != nil {
				t.Fatal(err)
			}
			if s.Lim.Floor() != floor {
				t.Fatalf("floor %v, want %v", s.Lim.Floor(), floor)
			}
			for _, name := range []string{"vite", "rules"} { // both processes are down for 127.0.0.1's session
				sv := s.service(name)
				a, _ := s.T.Resolve(nil, sv.plugin.Name+"|127.0.0.1")
				a = s.T.Root(a)
				if v := sv.module("vite"); v != nil {
					vs := v.Respond.Vite.state(a)
					vs.Lock()
					vs.down = time.Now().Add(time.Hour)
					vs.Unlock()
				} else {
					st := sv.module("node").Respond.Node.state(a)
					st.Lock()
					st.down = time.Now().Add(time.Hour)
					st.Unlock()
				}
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					t.Parallel()
					network, addr := c.serve(t, s)
					start := time.Now()
					conn, err := net.Dial(network, addr)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(floor + 10*time.Second))
					if c.msg != nil {
						conn.Write(c.msg(s))
					}
					n, err := conn.Read(make([]byte, 64<<10))
					took := time.Since(start)
					got := "data"
					switch {
					case n > 0:
					case errors.Is(err, io.EOF):
						got = "eof"
					case errors.Is(err, syscall.ECONNRESET):
						got = "reset"
					default:
						got = err.Error()
					}
					if got != c.want || took < floor {
						t.Errorf("%s after %v, want %s no sooner than %v", got, took, c.want, floor)
					}
					if c.drain {
						first := time.Now()
						io.Copy(io.Discard, conn)
						if gap := time.Since(first); gap < floor-20*time.Millisecond {
							t.Errorf("closed %v after the page, want the floor, %v", gap, floor)
						}
					}
				})
			}
		})
	}
}

// The status page shows the floor in use: floor_ms in /api/status, 0 with the floor off.
func TestAdminFloorMS(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	const tok = "admin-token-0123456789"
	get := func(s *Server, path string) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		s.Admin(tok, "", &[]Listening{}).ServeHTTP(rec, req)
		return rec.Body.String()
	}
	for _, c := range []struct {
		floor   time.Duration
		noDelay bool
		want    float64
	}{{0, false, 750}, {time.Second, false, 1000}, {1500 * time.Millisecond, false, 1500}, {0, true, 0}} {
		s := NewServer(p, NewTelemetry(&bytes.Buffer{}))
		s.NoDelay = c.noDelay
		if c.floor > 0 {
			s.Lim.SetFloor(c.floor)
		}
		var st map[string]any
		if err := json.Unmarshal([]byte(get(s, "/api/status")), &st); err != nil {
			t.Fatal(err)
		}
		if st["floor_ms"] != c.want {
			t.Errorf("floor %v, no delay %v: floor_ms %v, want %v", c.floor, c.noDelay, st["floor_ms"], c.want)
		}
	}
	s := NewServer(p, nil)
	if page, js := get(s, "/"), get(s, "/app.js"); !strings.Contains(page, `id="t-floor"`) || !strings.Contains(js, "s.floor_ms") {
		t.Error("the status page does not show floor_ms")
	}
}
