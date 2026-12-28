package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ServeIIS serves the persona's web site on ln. IIS decodes %uXXXX escapes in request URLs, which
// Go's URL parser rejects with a 400 before any handler runs, so HTTP/1.x request lines are
// rewritten to UTF-8 percent-escapes first, and the replies net/http makes itself become HTTP.sys's
// (httpsys.go). With cfg, the TLS front does the handshake (TLSListener): HTTP/2 connections go to
// srv untouched (its own h2 server), HTTP/1.x ones through the rewriter. The rewriter also keeps each
// request's header names in wire order for its handler (takeHdr): srv's ConnContext gets that part.
func (s *Server) ServeIIS(ln net.Listener, srv *http.Server, cfg *tls.Config) error {
	if cfg != nil {
		cfg = cfg.Clone()
		cfg.NextProtos = []string{"h2", "http/1.1"}
		ln = s.TLSListener(ln, cfg, "web", false)
	}
	cc := srv.ConnContext
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if cc != nil {
			ctx = cc(ctx, c)
		}
		return hdrContext(ctx, c)
	}
	return srv.Serve(iisListener{ln, s})
}

// iisListener puts each HTTP/1.x connection through the rewriter.
type iisListener struct {
	net.Listener
	s *Server
}

func (l iisListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
		return c, nil
	}
	return &iisConn{Conn: c, s: l.s}, nil
}

// chanListener hands connections accepted (and handshaken) elsewhere to an http.Server.
type chanListener struct {
	net.Listener
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error
}

func (l *chanListener) push(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.done:
		c.Close()
	}
}

func (l *chanListener) fail(err error) {
	l.once.Do(func() { l.err = err; close(l.done) })
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *chanListener) Close() error {
	l.fail(net.ErrClosed)
	return l.Listener.Close()
}

// iisConn rewrites %uXXXX in each request line of an HTTP/1.x stream. It follows the framing:
// request line, headers, then a Content-Length or chunked body. Framing it cannot follow (a bad
// Content-Length or chunk size) ends the rewriting for the connection: the rest passes through as
// is, and net/http refuses it. On the way out it puts each response's headers in the order IIS
// writes them (Go's server sorts them), follows Content-Length and chunked bodies, and turns
// net/http's own error replies into HTTP.sys's. With a server (s), a request whose first byte
// cannot start a method ends the connection at once, and headers past HTTP.sys's size limits get
// its Request Too Long page, as HTTP.sys refuses them. It keeps each request's header names in wire
// order for the request's handler (takeHdr); the bytes pass unchanged.
type iisConn struct {
	net.Conn
	s       *Server
	in      []byte // read but not yet framed
	out     []byte // ready for the caller
	state   int    // 0 request line, 1 headers, 2 body, 3 pass through, 4 chunk size line, 5 chunk data and its CRLF, 6 trailer
	length  int64  // body or chunk bytes left, or the Content-Length being read
	chunked bool
	headN   int  // bytes of the current request's header lines
	dead    bool // the connection was refused: reads end

	wmu       sync.Mutex
	methods   []string // request methods read and not yet answered, for HEAD's empty body
	head      []byte   // a response's status line and headers, until the blank line
	wstate    int      // 0 headers, 1 body, 2 pass through, 3 drop (an HTTP.sys error went out), 4 chunk size line, 5 chunk data and its CRLF, 6 trailer
	wlen      int64    // body or chunk bytes left
	wline     []byte   // a chunk size or trailer line written so far
	line      []byte   // the last request line read, decoded, at most 256 bytes: for the bad_request event
	simple    bool     // that line has fewer than three fields (HTTP/0.9, garbage)
	badHeader bool     // a header line of that request has a name that is not a token

	hdrs hdrQueue // heads of requests framed, for their handlers (hdrfp.go)
	hcur *hdrHead // the head of the request being framed, until its blank line
}

const (
	maxIISLine      = 64 << 10
	maxIISChunkLine = 4096 // a chunk size line, extensions included; longer: no framing to follow
	// iisHeadMax is HTTP.sys's MaxFieldLength and MaxRequestBytes defaults: a longer header line, or
	// header lines longer than this in all, get its Request Too Long page. The request line is left
	// to the site's URL limit (its 414). net/http's MaxHeaderBytes stays the outer bound.
	// shortcut: the defaults are from documentation, not measured; record an IIS 10 host.
	iisHeadMax = 16 << 10
)

// errIISRefused ends net/http's read of a request the rewriter refused and answered itself: a read
// error of this kind makes net/http close the connection with no reply of its own.
var errIISRefused = &net.OpError{Op: "read", Net: "tcp", Err: errors.New("request refused as HTTP.sys refuses it")}

func (c *iisConn) Read(p []byte) (int, error) {
	for len(c.out) == 0 {
		if c.dead {
			if c.state == 1 { // refused inside a request's headers: an EOF there would make net/http answer 400 itself
				return 0, errIISRefused
			}
			return 0, io.EOF
		}
		if c.state == 3 && len(c.in) == 0 {
			return c.Conn.Read(p)
		}
		if c.state == 0 && c.binary() {
			return 0, io.EOF // net/http takes EOF as a client gone: it closes with no reply, after the floor
		}
		if !c.frame() {
			buf := make([]byte, 4096)
			n, err := c.Conn.Read(buf)
			c.in = append(c.in, buf[:n]...)
			if n == 0 && err != nil {
				if len(c.in) > 0 { // a last partial line: hand it over as is
					c.out, c.in = c.in, nil
					break
				}
				return 0, err
			}
		}
	}
	n := copy(p, c.out)
	c.out = c.out[n:]
	return n, nil
}

// binary says the request starting in in begins with a byte that cannot start a method (a TLS hello
// sent to port 80, garbage). HTTP.sys refuses it at once, where net/http would wait for a line end
// until its header timeout. Only on a server's connection: the rewriter alone passes every byte.
// shortcut: HTTP.sys answers a 400 "Invalid Verb" page here (not recorded); the connection closes instead.
func (c *iisConn) binary() bool {
	if c.s == nil {
		return false
	}
	i := 0
	for i < len(c.in) && (c.in[i] == '\r' || c.in[i] == '\n') {
		i++
	}
	if i == len(c.in) || httpTChar(c.in[i]) {
		return false
	}
	c.dead = true
	if hc := helloOf(c.Conn); hc != nil {
		hc.active.Store(true) // a bad_request, not also a tls_only
	}
	c.s.badRequest("web", c.RemoteAddr().String(), 0, "binary", "closed", hex.EncodeToString(c.in[i:min(len(c.in), i+16)]))
	return true
}

// headerCtl says r is a control character a header value may not hold (net/textproto's rule).
func headerCtl(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }

// shortLine says a request line has fewer than three fields.
func shortLine(b []byte) bool {
	n, in := 0, false
	for _, x := range b {
		sp := x == ' ' || x == '\t' || x == '\r' || x == '\n'
		if !sp && !in {
			if n++; n >= 3 {
				return false
			}
		}
		in = !sp
	}
	return true
}

// frame moves what it can from in to out; false means it needs more input.
func (c *iisConn) frame() bool {
	switch c.state {
	case 2, 5:
		if len(c.in) == 0 {
			return false
		}
		n := min(int64(len(c.in)), c.length)
		c.out, c.in, c.length = append(c.out, c.in[:n]...), c.in[n:], c.length-n
		if c.length == 0 && c.state == 2 {
			c.state = 0
		} else if c.length == 0 {
			c.state = 4 // the next chunk's size follows
		}
		return true
	case 3:
		c.out, c.in = append(c.out, c.in...), nil
		return true
	}
	i := bytes.IndexByte(c.in, '\n')
	if i < 0 {
		switch {
		case c.state == 1 && c.s != nil && c.headN+len(c.in) > iisHeadMax:
			c.tooLarge()
		case c.state == 4 && len(c.in) > maxIISChunkLine, len(c.in) > maxIISLine: // no framing to follow: let the server reject it
			c.state = 3
		default:
			return false
		}
		return true
	}
	line := c.in[:i+1]
	c.in = c.in[i+1:]
	switch c.state {
	case 4:
		c.out = append(c.out, line...)
		switch n, ok := chunkSize(line); {
		case !ok:
			c.state = 3 // the server answers the bad chunk
		case n == 0:
			c.state = 6
		default:
			c.state, c.length = 5, n+2
		}
		return true
	case 6:
		c.out = append(c.out, line...)
		if len(bytes.TrimSpace(line)) == 0 {
			c.state = 0
		}
		return true
	case 0:
		if len(bytes.TrimSpace(line)) == 0 { // stray CRLF between requests
			c.out = append(c.out, line...)
			return true
		}
		dec := decodePercentU(line)
		c.out = append(c.out, dec...)
		c.state, c.length, c.chunked, c.headN = 1, 0, false, 0
		m, _, _ := bytes.Cut(line, []byte(" "))
		dec = bytes.TrimRight(dec, "\r\n")
		c.hcur = &hdrHead{line: string(dec[:min(len(dec), hdrLineMax)])}
		c.wmu.Lock()
		c.methods = append(c.methods, string(m))
		c.line = append(c.line[:0], dec[:min(len(dec), 256)]...)
		c.simple, c.badHeader = shortLine(dec), false
		c.wmu.Unlock()
		return true
	}
	if c.headN += len(line); c.s != nil && c.headN > iisHeadMax {
		c.tooLarge()
		return true
	}
	c.out = append(c.out, line...)
	k, v, colon := bytes.Cut(bytes.TrimSpace(line), []byte(":"))
	if len(bytes.TrimSpace(line)) > 0 && line[0] != ' ' && line[0] != '\t' && (!colon || !httpToken(k) || bytes.ContainsFunc(v, headerCtl)) {
		c.wmu.Lock()
		c.badHeader = true // net/http's 400 for it becomes HTTP.sys's Invalid Header
		c.wmu.Unlock()
	}
	if c.hcur != nil && colon && line[0] != ' ' && line[0] != '\t' && httpToken(k) {
		c.hcur.names = addHdrName(c.hcur.names, string(k))
	}
	switch {
	case len(bytes.TrimSpace(line)) == 0:
		if c.hcur != nil {
			c.hdrs.push(c.hcur)
			c.hcur = nil
		}
		switch {
		case c.chunked:
			c.state = 4
		case c.length > 0:
			c.state = 2
		default:
			c.state = 0
		}
	case bytes.EqualFold(k, []byte("Content-Length")):
		n, err := strconv.ParseInt(string(bytes.TrimSpace(v)), 10, 64)
		if err != nil || n < 0 {
			c.state = 3 // the server answers the bad header
		}
		c.length = n
	case bytes.EqualFold(k, []byte("Transfer-Encoding")):
		c.chunked = true
	}
	return true
}

// tooLarge refuses a request whose headers passed iisHeadMax as HTTP.sys does: its Request Too Long
// page, then the connection ends. net/http is reading this request's headers, so no response of its
// own is on its way out.
func (c *iisConn) tooLarge() {
	c.dead, c.in, c.out = true, nil, nil
	if hc := helloOf(c.Conn); hc != nil {
		hc.active.Store(true) // a bad_request, not also a tls_only
	}
	c.wmu.Lock()
	page, why := httpSys("too_large", c.line, c.simple, c.badHeader, time.Now())
	c.s.badRequest("web", c.RemoteAddr().String(), 0, why, "httpsys", string(c.line))
	c.wstate = 3
	_, err := c.Conn.Write(page)
	c.wmu.Unlock()
	if err == nil {
		// net/http closes next: what the client still sends is read for the configured floor, so the
		// close is not a reset that can take the page with it (net/http waits the same way after its own
		// 431) and comes no sooner than the floor after the page. A tunnel's connection has no read
		// deadline: the close ends that read.
		wait := c.s.Lim.Floor()
		c.Conn.SetReadDeadline(time.Now().Add(wait))
		done := make(chan struct{})
		go func() {
			defer close(done)
			io.Copy(io.Discard, io.LimitReader(c.Conn, 1<<20))
		}()
		select {
		case <-done:
		case <-time.After(wait):
		}
	}
}

// chunkSize is the size a chunk size line gives (hex digits before any extension), as net/http
// reads it; false when it gives none.
func chunkSize(line []byte) (int64, bool) {
	l, _, _ := bytes.Cut(bytes.TrimRight(line, " \t\r\n"), []byte(";"))
	if len(l) == 0 || len(l) > 15 || l[0] == '+' || l[0] == '-' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(l), 16, 64)
	return n, err == nil
}

func (c *iisConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n := len(p)
	for len(p) > 0 {
		switch c.wstate {
		case 3:
			return n, nil
		case 2:
			_, err := c.Conn.Write(p)
			return n, err
		case 1, 5:
			k := min(int64(len(p)), c.wlen)
			if _, err := c.Conn.Write(p[:k]); err != nil {
				return n, err
			}
			p, c.wlen = p[k:], c.wlen-k
			if c.wlen == 0 && c.wstate == 1 {
				c.wstate = 0
			} else if c.wlen == 0 {
				c.wstate = 4 // the next chunk's size follows
			}
		case 4, 6: // a chunk size line, or the trailer after the last chunk: written as they come
			k := len(p)
			if i := bytes.IndexByte(p, '\n'); i >= 0 {
				k = i + 1
			}
			if _, err := c.Conn.Write(p[:k]); err != nil {
				return n, err
			}
			c.wline, p = append(c.wline, p[:k]...), p[k:]
			if c.wline[len(c.wline)-1] != '\n' {
				if len(c.wline) > maxIISChunkLine {
					c.wstate, c.wline = 2, nil // no framing to follow: the rest as is
				}
				continue
			}
			line := c.wline
			c.wline = c.wline[:0]
			if c.wstate == 6 {
				if len(bytes.TrimSpace(line)) == 0 {
					c.wstate = 0
				}
				continue
			}
			switch size, ok := chunkSize(line); {
			case !ok:
				c.wstate = 2
			case size == 0:
				c.wstate = 6
			default:
				c.wstate, c.wlen = 5, size+2
			}
		default:
			c.head, p = append(c.head, p...), nil
			i := bytes.Index(c.head, []byte("\r\n\r\n"))
			if i < 0 {
				if len(c.head) > maxIISLine {
					p, c.head, c.wstate = c.head, nil, 2
				}
				continue
			}
			head, rest := c.head[:i+4], c.head[i+4:]
			c.head = nil
			if status, why, ok := goError(head); ok {
				// net/http refused the request before any handler, in one write (rest is its body):
				// HTTP.sys's page goes out instead, or nothing, and net/http closes the connection next
				page, why := httpSys(why, c.line, c.simple, c.badHeader, time.Now())
				if c.s != nil {
					reply := "closed"
					if page != nil {
						reply = "httpsys"
					}
					c.s.badRequest("web", c.RemoteAddr().String(), status, why, reply, string(c.line))
				}
				c.wstate = 3
				if page != nil {
					if _, err := c.Conn.Write(page); err != nil {
						return n, err
					}
				}
				return n, nil
			}
			method := "GET"
			if len(c.methods) > 0 && !bytes.HasPrefix(head, []byte("HTTP/1.1 100 ")) {
				method, c.methods = c.methods[0], c.methods[1:]
			}
			out, length := iisOrder(head, method)
			switch c.wlen = 0; {
			case length > 0:
				c.wstate, c.wlen = 1, length
			case length == 0:
				c.wstate = 0
			case length == iisChunked:
				c.wstate, c.wline = 4, c.wline[:0]
			default:
				c.wstate = 2 // 101, or a body to the connection's end
			}
			if _, err := c.Conn.Write(out); err != nil {
				return n, err
			}
			p = rest
		}
	}
	return n, nil
}

// iisRank is where IIS 10 puts a response header: the Allow of a 405 or an OPTIONS reply first, then
// ASP.NET's own, IIS's server headers, the session cookie, the Public of an OPTIONS reply, the site's
// custom headers, and Date and Content-Length last. Others keep their order among the custom headers.
// shortcut: Allow and Public are placed from public scan output, not a recording (iisverb.go).
var iisRank = map[string]int{"allow": -1, "cache-control": 0, "content-type": 1, "last-modified": 2, "accept-ranges": 3, "etag": 4, "location": 5,
	"vary": 6, "server": 10, "x-aspnetmvc-version": 11, "x-aspnet-version": 12, "set-cookie": 13, "www-authenticate": 14,
	"persistent-auth": 15, "public": 16, "x-powered-by": 20, "date": 30, "content-length": 31, "connection": 32}

// iisChunked is iisOrder's length for a chunked body.
const iisChunked = -2

// iisOrder puts the headers of one response in IIS's order, and says how long its body is:
// iisChunked for a chunked body, -1 for to the end of the connection (101, or no length).
func iisOrder(head []byte, method string) ([]byte, int64) {
	lines := bytes.Split(bytes.TrimSuffix(head, []byte("\r\n\r\n")), []byte("\r\n"))
	status, hs := lines[0], lines[1:]
	if bytes.Contains(bytes.ToLower(head), []byte("\r\ntransfer-encoding:")) {
		code := 0
		if f := bytes.Fields(status); len(f) > 1 {
			code, _ = strconv.Atoi(string(f[1]))
		}
		if method == "HEAD" || code == 204 || code == 304 || code >= 100 && code < 200 {
			return head, 0
		}
		return head, iisChunked // as written; the chunks are followed to the body's end
	}
	rank := func(l []byte) int {
		k, _, _ := bytes.Cut(l, []byte(":"))
		if r, ok := iisRank[strings.ToLower(string(k))]; ok {
			return r
		}
		return 21
	}
	slices.SortStableFunc(hs, func(a, b []byte) int { return rank(a) - rank(b) })
	out := append(append([]byte(nil), status...), "\r\n"...)
	length := int64(-1)
	for _, l := range hs {
		out = append(append(out, l...), "\r\n"...)
		if k, v, _ := bytes.Cut(l, []byte(":")); strings.EqualFold(string(k), "content-length") {
			length, _ = strconv.ParseInt(string(bytes.TrimSpace(v)), 10, 64)
		}
	}
	code := 0
	if f := bytes.Fields(status); len(f) > 1 {
		code, _ = strconv.Atoi(string(f[1]))
	}
	switch {
	case code == 101:
		length = -1
	case method == "HEAD" || code == 204 || code == 304 || code >= 100 && code < 200:
		length = 0
	}
	return append(out, "\r\n"...), length
}

// decodePercentU turns %uXXXX into the character's UTF-8 percent-escapes (%u002e -> %2E).
func decodePercentU(line []byte) []byte {
	if !bytes.Contains(line, []byte("%u")) && !bytes.Contains(line, []byte("%U")) {
		return line
	}
	var b bytes.Buffer
	for i := 0; i < len(line); i++ {
		if line[i] == '%' && i+5 < len(line) && (line[i+1] == 'u' || line[i+1] == 'U') {
			if v, err := strconv.ParseUint(string(line[i+2:i+6]), 16, 32); err == nil && utf8.ValidRune(rune(v)) {
				var enc [4]byte
				for _, x := range enc[:utf8.EncodeRune(enc[:], rune(v))] {
					fmt.Fprintf(&b, "%%%02X", x)
				}
				i += 5
				continue
			}
		}
		b.WriteByte(line[i])
	}
	return b.Bytes()
}
