package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Go tells: net/http answers some requests itself, before any handler runs, in Go's own words. A
// listener whose real product is not Go changes these replies: the IIS site gives HTTP.sys's error
// pages, and a plug-in's http service closes the connection (its product's reply is not recorded).

// goErrorHeaders is what net/http writes after the status line of a reply it makes before any
// handler runs.
const goErrorHeaders = "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"

// goError says whether head (a whole response head) is one of net/http's pre-handler errors, with
// its status and why. A handler's reply cannot match: net/http adds Date to it and sorts its headers
// (Connection before Content-Type).
func goError(head []byte) (status int, why string, ok bool) {
	line, found := bytes.CutSuffix(head, []byte(goErrorHeaders))
	if !found || !bytes.HasPrefix(line, []byte("HTTP/1.1 ")) || bytes.Contains(line, []byte("\r\n")) {
		return 0, "", false
	}
	rest := line[len("HTTP/1.1 "):]
	if len(rest) < 4 || rest[3] != ' ' {
		return 0, "", false
	}
	status, err := strconv.Atoi(string(rest[:3]))
	if err != nil {
		return 0, "", false
	}
	text, detail, _ := strings.Cut(string(rest[4:]), ": ")
	if text != http.StatusText(status) {
		return 0, "", false
	}
	switch {
	case status == 431:
		why = "too_large"
	case status == 501:
		why = "bad_transfer_encoding"
	case status == 505:
		why = "bad_version"
	case status != 400:
		why = "other"
	case detail == "":
		why = "malformed"
	case detail == "missing required Host header":
		why = "missing_host"
	case detail == "malformed Host header":
		why = "malformed_host"
	case detail == "invalid header name", detail == "invalid header value":
		why = "invalid_header"
	default:
		why = "other"
	}
	return status, why, true
}

// goErrorIn finds a pre-handler error at the start of p: net/http writes each in one Write.
func goErrorIn(p []byte) (int, string, bool) {
	i := bytes.Index(p, []byte(goErrorHeaders))
	if i < 0 {
		return 0, "", false
	}
	return goError(p[:i+len(goErrorHeaders)])
}

// httpSysBody is the body of an HTTP.sys error page, as the recorded 414 page
// (personas/brindlewood/pages/414.html) has it.
func httpSysBody(title, h2, text string) string {
	return "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">\r\n" +
		"<HTML><HEAD><TITLE>" + title + "</TITLE>\r\n" +
		"<META HTTP-EQUIV=\"Content-Type\" Content=\"text/html; charset=us-ascii\"></HEAD>\r\n" +
		"<BODY><h2>" + h2 + "</h2>\r\n" +
		"<hr><p>" + text + "</p>\r\n" +
		"</BODY></HTML>\r\n"
}

// httpSysPage is a whole HTTP.sys error reply, its headers in the order of public
// Microsoft-HTTPAPI/2.0 banners.
// shortcut: the header order is from public scan banners, not a recording; record an IIS 10 host.
func httpSysPage(code int, title, h2, text string, now time.Time) []byte {
	body := httpSysBody(title, h2, text)
	return fmt.Appendf(nil, "HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=us-ascii\r\nServer: Microsoft-HTTPAPI/2.0\r\nDate: %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		code, http.StatusText(code), now.UTC().Format(http.TimeFormat), len(body), body)
}

// httpSys is HTTP.sys's reply to a request net/http refused (why), as the IIS site gives it, and the
// reason to log; a nil page closes the connection with no reply. line is the request line, simple
// says it has fewer than three fields, badHeader that a header line's name was not a token.
// shortcut: replies to 501, 505, HTTP/0.9 and short lines are not recorded, so they close; record an IIS 10 host.
func httpSys(why string, line []byte, simple, badHeader bool, now time.Time) ([]byte, string) {
	bad := func(h2, text string) []byte { return httpSysPage(400, "Bad Request", h2, text, now) }
	switch why {
	case "missing_host", "malformed_host":
		return bad("Bad Request - Invalid Hostname", "HTTP Error 400. The request hostname is invalid."), why
	case "invalid_header":
		return bad("Bad Request - Invalid Header", "HTTP Error 400. The request has an invalid header name."), why
	case "too_large": // HTTP.sys says 400 where Go says 431
		return bad("Bad Request - Request Too Long", "HTTP Error 400. The size of the request headers is too long."), why
	case "malformed":
		f := bytes.Fields(line)
		switch {
		case simple || len(f) < 3:
			return nil, why
		case badHeader:
			return bad("Bad Request - Invalid Header", "HTTP Error 400. The request has an invalid header name."), "invalid_header"
		case !validRequestURI(string(f[1])):
			return bad("Bad Request - Invalid URL", "HTTP Error 400. The request URL is invalid."), "invalid_url"
		}
		return bad("Bad Request", "HTTP Error 400. The request is badly formed."), why
	}
	return nil, why
}

// validRequestURI is net/http's own check of a request target.
func validRequestURI(u string) bool {
	_, err := url.ParseRequestURI(u)
	return err == nil
}

// badRequest logs a request the listener refused before any handler, at most once per address,
// service and reason a window. status is the code net/http chose (0 when net/http answered nothing),
// reply what the client got: "httpsys" (an HTTP.sys page) or "closed". Like tls_failed it makes no
// adversary: the connection never carried a request a handler saw.
func (s *Server) badRequest(service, addr string, status int, why, reply, line string) {
	ip, _, _ := net.SplitHostPort(addr)
	if !s.root().tlsLim.allow(ip+"|"+service+"|"+why, time.Now()) {
		return
	}
	ev := map[string]any{"service": service, "ip": ip, "result": "bad_request", "reason": why, "reply": reply}
	if status != 0 {
		ev["status"] = status
	}
	if line != "" {
		ev["line"] = clean(line, 256)
	}
	s.Tel.Log("listener", ev)
}

// goErrConn drops net/http's own error replies: the product behind the listener is not Go, and its
// reply is not recorded, so the connection closes with no reply.
type goErrConn struct {
	net.Conn
	s       *Server
	service string

	mu       sync.Mutex
	line     []byte // the current request's first line, up to 256 bytes
	lineDone bool
	newLine  bool // a response went out: the next read starts a new request
	dropped  atomic.Bool
}

func (c *goErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.newLine {
			c.line, c.lineDone, c.newLine = c.line[:0], false, false
		}
		if !c.lineDone {
			b := p[:n]
			if len(c.line) == 0 {
				b = bytes.TrimLeft(b, "\r\n")
			}
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				b, c.lineDone = b[:i], true
			}
			if room := 256 - len(c.line); len(b) >= room {
				b, c.lineDone = b[:room], true
			}
			c.line = append(c.line, b...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *goErrConn) Write(p []byte) (int, error) {
	if c.dropped.Load() {
		return len(p), nil
	}
	if bytes.HasPrefix(p, []byte("HTTP/1.1 ")) { // only a write that starts a response can be one
		if status, why, ok := goErrorIn(p); ok {
			c.dropped.Store(true)
			c.mu.Lock()
			line := string(bytes.TrimRight(c.line, "\r"))
			c.mu.Unlock()
			c.s.badRequest(c.service, c.RemoteAddr().String(), status, why, "closed", line)
			return len(p), nil
		}
	}
	c.mu.Lock()
	c.newLine = true
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// goErrListener wraps each connection of a plug-in's http service in a goErrConn.
type goErrListener struct {
	net.Listener
	s       *Server
	service string
}

func (l goErrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &goErrConn{Conn: c, s: l.s, service: l.service}, nil
}

// HTTPFront closes `OPTIONS *` with no reply, where net/http would answer it itself (a 200 with no
// body): the product's reply is not recorded. Set DisableGeneralOptionsHandler on the server so the
// request reaches it.
// shortcut: IIS answers OPTIONS * with Allow and Public headers (not recorded); record an IIS 10 host.
func (s *Server) HTTPFront(service string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" && r.RequestURI == "*" {
			s.badRequest(service, r.RemoteAddr, 0, "options_star", "closed", "OPTIONS * "+r.Proto)
			panic(http.ErrAbortHandler) // net/http closes the connection with no reply and no log line
		}
		h.ServeHTTP(w, r)
	})
}

type tlsStateKey struct{}

// TLSStateContext is an http.Server's ConnContext for a listener whose connections wrap the TLS
// front's *tls.Conn (the IIS site's rewriter, goErrConn): net/http does not see the TLS under the
// wrapper, so it keeps the connection's TLS state for BodyDeadline to put back in r.TLS.
func TLSStateContext(ctx context.Context, c net.Conn) context.Context {
	if tc := tlsConnOf(c); tc != nil {
		st := tc.ConnectionState()
		return context.WithValue(ctx, tlsStateKey{}, &st)
	}
	return ctx
}

// tlsConnOf is the *tls.Conn under c's wrappers, nil when none.
func tlsConnOf(c net.Conn) *tls.Conn {
	for {
		switch x := c.(type) {
		case *tls.Conn:
			return x
		case *iisConn:
			c = x.Conn
		case *goErrConn:
			c = x.Conn
		default:
			return nil
		}
	}
}

// withTLSState puts the connection's TLS state (TLSStateContext) in r.TLS when net/http left it nil.
func withTLSState(r *http.Request) *http.Request {
	if r.TLS != nil {
		return r
	}
	st, _ := r.Context().Value(tlsStateKey{}).(*tls.ConnectionState)
	if st == nil {
		return r
	}
	r = r.WithContext(r.Context())
	r.TLS = st
	return r
}

// httpTChar says b may be in an RFC 9110 token: a method or a header name.
func httpTChar(b byte) bool {
	return asciiAlnum(b) || strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func httpToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !httpTChar(c) {
			return false
		}
	}
	return true
}
