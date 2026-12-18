package core

import (
	"bytes"
	"crypto/tls"
	"fmt"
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
// rewritten to UTF-8 percent-escapes first. With cfg, the TLS handshake happens here: HTTP/2
// connections go to srv untouched (its own h2 server), HTTP/1.x ones through the rewriter.
func ServeIIS(ln net.Listener, srv *http.Server, cfg *tls.Config) error {
	cl := &chanListener{Listener: ln, conns: make(chan net.Conn), done: make(chan struct{})}
	if cfg != nil {
		cfg = cfg.Clone()
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				cl.fail(err)
				return
			}
			go func() {
				if cfg == nil {
					cl.push(&iisConn{Conn: c})
					return
				}
				tc := tls.Server(c, cfg)
				tc.SetDeadline(time.Now().Add(10 * time.Second))
				if tc.Handshake() != nil {
					c.Close()
					return
				}
				tc.SetDeadline(time.Time{})
				if tc.ConnectionState().NegotiatedProtocol == "h2" {
					cl.push(tc)
				} else {
					cl.push(&iisConn{Conn: tc})
				}
			}()
		}
	}()
	return srv.Serve(cl)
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
// request line, headers, then a Content-Length body; a chunked body ends the rewriting for the
// connection (the rest passes through as is). On the way out it puts each response's headers in
// the order IIS writes them (Go's server sorts them).
type iisConn struct {
	net.Conn
	in      []byte // read but not yet framed
	out     []byte // ready for the caller
	state   int    // 0 request line, 1 headers, 2 body, 3 pass through
	length  int64  // body bytes left, or the Content-Length being read
	chunked bool

	wmu     sync.Mutex
	methods []string // request methods read and not yet answered, for HEAD's empty body
	head    []byte   // a response's status line and headers, until the blank line
	wstate  int      // 0 headers, 1 body, 2 pass through
	wlen    int64    // body bytes left
}

const maxIISLine = 64 << 10

func (c *iisConn) Read(p []byte) (int, error) {
	for len(c.out) == 0 {
		if c.state == 3 && len(c.in) == 0 {
			return c.Conn.Read(p)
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

// frame moves what it can from in to out; false means it needs more input.
func (c *iisConn) frame() bool {
	switch c.state {
	case 2:
		if len(c.in) == 0 {
			return false
		}
		n := min(int64(len(c.in)), c.length)
		c.out, c.in, c.length = append(c.out, c.in[:n]...), c.in[n:], c.length-n
		if c.length == 0 {
			c.state = 0
		}
		return true
	case 3:
		c.out, c.in = append(c.out, c.in...), nil
		return true
	}
	i := bytes.IndexByte(c.in, '\n')
	if i < 0 {
		if len(c.in) > maxIISLine { // no framing to follow: let the server reject it
			c.state = 3
			return true
		}
		return false
	}
	line := c.in[:i+1]
	c.in = c.in[i+1:]
	if c.state == 0 {
		if len(bytes.TrimSpace(line)) == 0 { // stray CRLF between requests
			c.out = append(c.out, line...)
			return true
		}
		c.out = append(c.out, decodePercentU(line)...)
		c.state, c.length, c.chunked = 1, 0, false
		m, _, _ := bytes.Cut(line, []byte(" "))
		c.wmu.Lock()
		c.methods = append(c.methods, string(m))
		c.wmu.Unlock()
		return true
	}
	c.out = append(c.out, line...)
	k, v, _ := bytes.Cut(bytes.TrimSpace(line), []byte(":"))
	switch {
	case len(bytes.TrimSpace(line)) == 0:
		switch {
		case c.chunked:
			c.state = 3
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

func (c *iisConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n := len(p)
	for len(p) > 0 {
		switch c.wstate {
		case 2:
			_, err := c.Conn.Write(p)
			return n, err
		case 1:
			k := min(int64(len(p)), c.wlen)
			if _, err := c.Conn.Write(p[:k]); err != nil {
				return n, err
			}
			p, c.wlen = p[k:], c.wlen-k
			if c.wlen == 0 {
				c.wstate = 0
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
			method := "GET"
			if len(c.methods) > 0 && !bytes.HasPrefix(head, []byte("HTTP/1.1 100 ")) {
				method, c.methods = c.methods[0], c.methods[1:]
			}
			out, length := iisOrder(head, method)
			c.wstate, c.wlen = 2, 0
			if length > 0 {
				c.wstate, c.wlen = 1, length
			} else if length == 0 {
				c.wstate = 0
			}
			if _, err := c.Conn.Write(out); err != nil {
				return n, err
			}
			p = rest
		}
	}
	return n, nil
}

// iisRank is where IIS 10 puts a response header: ASP.NET's own first, then IIS's server headers, the
// session cookie, the site's custom headers, and Date and Content-Length last. Others keep their order
// among the custom headers.
var iisRank = map[string]int{"cache-control": 0, "content-type": 1, "last-modified": 2, "accept-ranges": 3, "etag": 4, "location": 5,
	"vary": 6, "server": 10, "x-aspnetmvc-version": 11, "x-aspnet-version": 12, "set-cookie": 13, "www-authenticate": 14,
	"persistent-auth": 15, "x-powered-by": 20, "date": 30, "content-length": 31, "connection": 32}

// iisOrder puts the headers of one response in IIS's order, and says how long its body is: -1 for
// to the end of the connection (chunked, 101, or no length).
func iisOrder(head []byte, method string) ([]byte, int64) {
	if bytes.Contains(bytes.ToLower(head), []byte("\r\ntransfer-encoding:")) {
		return head, -1 // chunked: as written, and the rest of the connection with it
	}
	lines := bytes.Split(bytes.TrimSuffix(head, []byte("\r\n\r\n")), []byte("\r\n"))
	status, hs := lines[0], lines[1:]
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
