package core

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The TLS front: one handshake path for every TLS listener (the web site with -tls-cert, the plug-in
// services, the Kubernetes API server and kubelet) and for RDP. It keeps each client hello on its own
// connection, logs a handshake that fails (tls_failed) and a connection that closes after its
// handshake with no request (tls_only), and bounds the handshakes in flight.

var (
	tlsHandshakes       = 256              // handshakes in flight across every TLS listener: about 18 MiB of TLS buffers at most
	tlsPerSource        = 16               // one address's share of them
	tlsHandshakeTimeout = 10 * time.Second // a handshake not done by then fails (reason timeout)
	fpsMax              = 2048             // JA4 entries in fps: MaxHTTPConns, the raw slots and room for closes the floor holds
)

const (
	tlsEventWindow = 10 * time.Minute // one tls_failed, tls_only or bad_request event per address, service and reason a window
	tlsEventKeys   = 4096             // keys the limiter keeps; it starts over when full
	tlsListMax     = 16               // ALPN values and versions logged
	tlsItemMax     = 64               // bytes of one ALPN value logged
	tlsErrMax      = 256              // bytes of a handshake error logged
	tlsSNIMax      = 255              // bytes of a server name logged
)

// notGoCurves are the key exchanges of a TLS server that is not Go's: VCSA's envoy (BoringSSL) and
// Windows Schannel do not negotiate X25519MLKEM768, which Go 1.24 and later pick when a client offers it.
var notGoCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// tlsHello is what one client hello showed. Attacker strings in it are cleaned and cut.
type tlsHello struct {
	JA4      string
	SNI      string
	ALPN     []string // the first tlsListMax values, each cut at tlsItemMax bytes
	Versions []string // the versions offered, GREASE left out, as "%04x", the first tlsListMax
	Ciphers  int      // cipher suites offered, GREASE left out
}

func newHello(h *tls.ClientHelloInfo) *tlsHello {
	hl := &tlsHello{JA4: helloFP(h), SNI: clean(h.ServerName, tlsSNIMax)}
	for _, p := range h.SupportedProtos[:min(len(h.SupportedProtos), tlsListMax)] {
		hl.ALPN = append(hl.ALPN, clean(p, tlsItemMax))
	}
	for _, v := range h.SupportedVersions {
		if !grease(v) && len(hl.Versions) < tlsListMax {
			hl.Versions = append(hl.Versions, fmt.Sprintf("%04x", v))
		}
	}
	for _, c := range h.CipherSuites {
		if !grease(c) {
			hl.Ciphers++
		}
	}
	return hl
}

// fields adds the hello's JA4, server name and ALPN values to an event.
func (h *tlsHello) fields(ev map[string]any) {
	ev["ja4"] = h.JA4
	if h.SNI != "" {
		ev["sni"] = h.SNI
	}
	if len(h.ALPN) > 0 {
		ev["alpn"] = h.ALPN
	}
}

// helloConn is the TCP side of one TLS connection. Go passes it to GetConfigForClient as
// ClientHelloInfo.Conn, so the hello is kept on its own connection, not in a map keyed by address.
type helloConn struct {
	net.Conn
	s       *Server
	service string
	start   time.Time
	hello   atomic.Pointer[tlsHello]
	version uint16      // the version negotiated; set before the connection is handed over
	stored  atomic.Bool // its JA4 is in s.fps (storeFP)
	active  atomic.Bool // a request came in on it, or it was refused: no tls_only event
	done    atomic.Bool // the handshake completed
}

// Close takes the connection's JA4 out of fps: every path that ends a TLS connection closes it.
func (c *helloConn) Close() error {
	if c.stored.Swap(false) {
		c.s.dropFP(c.RemoteAddr().String())
	}
	return c.Conn.Close()
}

func (c *helloConn) ja4() string {
	if h := c.hello.Load(); h != nil {
		return h.JA4
	}
	return ""
}

// helloOf is the helloConn under c, nil when c went through no TLS front.
func helloOf(c net.Conn) *helloConn {
	for {
		switch x := c.(type) {
		case *helloConn:
			return x
		case *tls.Conn:
			c = x.NetConn()
		case *iisConn:
			c = x.Conn
		case *goErrConn:
			c = x.Conn
		default:
			return nil
		}
	}
}

// connJA4 is the JA4 of the TLS connection under c, "" when none.
func connJA4(c net.Conn) string {
	if hc := helloOf(c); hc != nil {
		return hc.ja4()
	}
	return ""
}

// helloCapture is every TLS listener's GetConfigForClient: it keeps the hello on its helloConn, or,
// on a connection that went through no front, its JA4 in fps.
func (s *Server) helloCapture(h *tls.ClientHelloInfo) (*tls.Config, error) {
	hl := newHello(h)
	if hc, ok := h.Conn.(*helloConn); ok {
		hc.hello.Store(hl)
	} else {
		s.storeFP(h.Conn.RemoteAddr().String(), hl.JA4)
	}
	return nil, nil
}

// storeFP keeps a connection's JA4 for the requests that come on it (handle). Past fpsMax entries
// it keeps none, and those requests are keyed by their User-Agent only. A new connection from an
// address still listed replaces the old one's entry.
func (s *Server) storeFP(addr, ja4 string) bool {
	if _, ok := s.fps.Load(addr); !ok && s.fpsN.Load() >= int64(fpsMax) {
		return false
	}
	if _, loaded := s.fps.Swap(addr, ja4); !loaded {
		s.fpsN.Add(1)
	}
	return true
}

func (s *Server) dropFP(addr string) {
	if _, ok := s.fps.LoadAndDelete(addr); ok {
		s.fpsN.Add(-1)
	}
}

// TLSListener does the TLS handshake for ln's connections before the protocol's server sees them.
// Accept gives a *tls.Conn whose handshake is done. goPlain says the real product is a Go server
// (the Kubernetes API server, kubelet): a plain HTTP request gets net/http's own 400, and the key
// exchange is Go's. Any other listener closes a plain HTTP request with no reply and does not offer
// X25519MLKEM768. An Accept error of ln ends the listener: Accept returns it.
func (s *Server) TLSListener(ln net.Listener, cfg *tls.Config, service string, goPlain bool) net.Listener {
	cfg = cfg.Clone()
	cfg.GetConfigForClient = s.helloCapture
	if !goPlain && cfg.CurvePreferences == nil {
		cfg.CurvePreferences = notGoCurves
	}
	cl := &chanListener{Listener: ln, conns: make(chan net.Conn), done: make(chan struct{})}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				cl.fail(err)
				return
			}
			ip := remoteIP(c)
			if !takeTLS(ip) {
				refuseFull(c) // full: a flooded server refuses
				continue
			}
			go s.tlsFront(cl, c, ip, cfg, service, goPlain)
		}
	}()
	return cl
}

// tlsFront runs one connection's handshake and hands the connection over. Its slot is held until the
// handshake is done, or until a failed one's close, which the floor holds, is done.
func (s *Server) tlsFront(cl *chanListener, c net.Conn, ip string, cfg *tls.Config, service string, goPlain bool) {
	held := true
	release := func() {
		if held {
			held = false
			giveTLS(ip)
		}
	}
	defer release()
	defer func() {
		if recover() != nil {
			c.Close()
		}
	}()
	tc, hc, err := s.tlsHandshake(c, cfg, service, tlsHandshakeTimeout)
	if err != nil {
		s.tlsFailed(service, hc, err, nil)
		var rhe tls.RecordHeaderError
		if goPlain && errors.As(err, &rhe) && goPlainHTTP(rhe.RecordHeader) {
			io.WriteString(hc.Conn, goPlainReply)
		}
		hc.Close()
		return
	}
	hc.stored.Store(s.storeFP(c.RemoteAddr().String(), hc.ja4()))
	release()
	cl.push(tc)
}

// tlsHandshake runs the server handshake on c and keeps the hello on the returned helloConn.
// timeout 0 keeps c's deadline (RDP sets its own).
func (s *Server) tlsHandshake(c net.Conn, cfg *tls.Config, service string, timeout time.Duration) (*tls.Conn, *helloConn, error) {
	hc := &helloConn{Conn: c, s: s, service: service, start: time.Now()}
	tc := tls.Server(hc, cfg)
	if timeout > 0 {
		tc.SetDeadline(time.Now().Add(timeout))
	}
	if err := tc.Handshake(); err != nil {
		return nil, hc, err
	}
	if timeout > 0 {
		tc.SetDeadline(time.Time{})
	}
	hc.version = tc.ConnectionState().Version
	hc.done.Store(true)
	return tc, hc, nil
}

var tlsBusy = struct {
	sync.Mutex
	n  int
	by map[string]int
}{by: map[string]int{}}

func takeTLS(ip string) bool {
	tlsBusy.Lock()
	defer tlsBusy.Unlock()
	if tlsBusy.n >= tlsHandshakes || tlsBusy.by[ip] >= tlsPerSource {
		return false
	}
	tlsBusy.n++
	tlsBusy.by[ip]++
	return true
}

func giveTLS(ip string) {
	tlsBusy.Lock()
	defer tlsBusy.Unlock()
	tlsBusy.n--
	if tlsBusy.by[ip]--; tlsBusy.by[ip] <= 0 {
		delete(tlsBusy.by, ip)
	}
}

// goPlainReply is what net/http writes to a plain HTTP request on a TLS listener.
const goPlainReply = "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"

// goPlainHTTP is net/http's own test for a plain HTTP request (tlsRecordHeaderLooksLikeHTTP).
func goPlainHTTP(h [5]byte) bool {
	switch string(h[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

// httpRecord says a record header is the start of a plain HTTP request: net/http's prefixes and the
// other methods.
func httpRecord(h [5]byte) bool {
	switch string(h[:]) {
	case "CONNE", "DELET", "PATCH", "TRACE", "PRI *":
		return true
	}
	return goPlainHTTP(h)
}

// tlsReason names why a handshake failed, from Go's own error texts. hello says a client hello was
// parsed.
func tlsReason(err error, hello bool) string {
	var rhe tls.RecordHeaderError
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.As(err, &rhe):
		switch {
		case httpRecord(rhe.RecordHeader):
			return "plain_http"
		case strings.Contains(rhe.Msg, "SSLv2"):
			return "sslv2"
		}
		return "not_tls"
	case strings.Contains(msg, "client offered only unsupported versions"), strings.Contains(msg, "no mutually supported protocol versions"):
		return "version"
	case strings.Contains(msg, "no cipher suite supported by both client and server"):
		return "cipher"
	case strings.Contains(msg, "client requested unsupported application protocols"):
		return "alpn"
	case strings.Contains(msg, "remote error: tls: "):
		return "client_alert" // the client refused the handshake, for example our certificate
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		if hello {
			return "closed_after_hello"
		}
		return "closed"
	}
	return "handshake"
}

// tlsFailed logs a handshake that failed, at most once per address, service and reason a window,
// with the failures held back since the last one (suppressed). A handshake that never completes
// makes no adversary (scanners do not add to the counts): the event names the adversary only when
// the listener already had one (RDP's, from its connect).
func (s *Server) tlsFailed(service string, hc *helloConn, err error, a *Adversary) {
	ip := remoteIP(hc)
	h := hc.hello.Load()
	reason := tlsReason(err, h != nil)
	ok, held := s.root().tlsLim.allowN(ip+"|"+service+"|"+reason, time.Now())
	if !ok {
		return
	}
	ev := map[string]any{"service": service, "ip": ip, "result": "tls_failed", "reason": reason,
		"err": clean(err.Error(), tlsErrMax), "dur_ms": time.Since(hc.start).Milliseconds()}
	if held > 0 {
		ev["suppressed"] = held
	}
	if a != nil {
		ev["adversary"] = s.T.Root(a).ID
	}
	if h != nil {
		h.fields(ev)
		if len(h.Versions) > 0 {
			ev["versions"] = h.Versions
		}
		ev["ciphers_n"] = h.Ciphers
	}
	s.Tel.Log("listener", ev)
}

// tlsOnly logs a connection of an HTTP listener that completed its handshake and closed with no
// request: a certificate grabber. Like tls_failed it makes no adversary.
func (s *Server) tlsOnly(c net.Conn) {
	hc := helloOf(c)
	if hc == nil || !hc.done.Load() || hc.active.Swap(true) {
		return
	}
	ip := remoteIP(c)
	ok, held := s.root().tlsLim.allowN(ip+"|"+hc.service+"|tls_only", time.Now())
	if !ok {
		return
	}
	ev := map[string]any{"service": hc.service, "ip": ip, "result": "tls_only", "tls_version": fmt.Sprintf("%04x", hc.version),
		"dur_ms": time.Since(hc.start).Milliseconds()}
	if held > 0 {
		ev["suppressed"] = held
	}
	if h := hc.hello.Load(); h != nil {
		h.fields(ev)
	}
	s.Tel.Log("listener", ev)
}

// eventLimit lets one event through per key a window (tlsEventWindow), so a scanner that repeats
// itself is logged once. Past tlsEventKeys keys it starts over.
type eventLimit struct {
	mu   sync.Mutex
	seen map[string]limitEntry
}

// limitEntry is when a key's last event went through, and how many were held back since.
type limitEntry struct {
	t    time.Time
	held int
}

func (l *eventLimit) allow(key string, now time.Time) bool {
	ok, _ := l.allowN(key, now)
	return ok
}

// allowN is allow, and how many events of key it held back since the last one it let through. A
// count is reported only with the key's next event: one held back in the last window before a
// scanner stops is never counted, nor one held back before the limiter starts over.
func (l *eventLimit) allowN(key string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.seen[key]
	if ok && now.Sub(e.t) < tlsEventWindow {
		e.held++
		l.seen[key] = e
		return false, 0
	}
	if l.seen == nil || len(l.seen) >= tlsEventKeys {
		l.seen = map[string]limitEntry{}
	}
	l.seen[key] = limitEntry{t: now}
	return true, e.held
}
