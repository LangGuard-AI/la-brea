package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"labrea/internal/vite"
)

// The HTTP header-order fingerprint (hdr_fp) and the User-Agent mismatch flag (ua_mismatch) of an
// HTTP/1.x request. hdr_fp is La Brea's own format, not JA4H (the JA4+ methods are under the FoxIO
// License 1.1):
//
//	hf1_<method>_<count>_<cookie><referer>_<hash>
//
// method is the request method in lower case, letters and digits only, cut at 8 (x when none is
// left); count is the number of header lines, two digits; cookie is c when a Cookie header is
// present, else -; referer is r when a Referer header is present, else -; hash is the first 12 hex
// digits of the SHA-256 of the header names in wire order, in lower case, joined by "," (repeated
// names included). Example: hf1_get_03_--_<hash of "host,user-agent,accept">.
//
// Only HTTP/1.x has a wire order here: the IIS site's rewriter (iisConn) and the Vite and Node
// fronts (vite.ReadRequest) keep it. HTTP/2 requests, requests on servers without the rewriter and
// requests with no header lines get no fingerprint.

const (
	hdrNamesMax = 99   // header names kept of one request: the count has two digits
	hdrNameMax  = 64   // bytes kept of one header name
	hdrOrderMax = 1024 // bytes of hdr_order in an event
	hdrHeadsMax = 8    // requests one connection's rewriter keeps for their handlers
	hdrLineMax  = 256  // bytes of a request line kept to match a head to its request
	hdrRareMin  = 4    // header lines a request needs for its hdr_fp to be an IOC
)

// hdrReq is what an HTTP/1.x request's head shows of its client.
type hdrReq struct {
	method, proto, ua string
	names             []string // header names in wire order, as sent (addHdrName)
}

// addHdrName appends a header name, cut at hdrNameMax bytes, while names has room.
func addHdrName(names []string, n string) []string {
	if len(names) >= hdrNamesMax {
		return names
	}
	return append(names, strings.Clone(truncate(n, hdrNameMax)))
}

// viteHdr is the head of a request the Vite and Node fronts read. A request the core builds itself
// (a shell's curl to a node service) has no header lines, so no fingerprint.
func viteHdr(r *vite.HTTPRequest) hdrReq {
	h := hdrReq{method: r.Method, proto: r.Proto}
	h.ua, _ = r.Get("User-Agent")
	for _, kv := range r.Header {
		h.names = addHdrName(h.names, kv[0])
	}
	return h
}

// has says the request has a header named n (lower case).
func (h hdrReq) has(n string) bool {
	for _, x := range h.names {
		if strings.EqualFold(x, n) {
			return true
		}
	}
	return false
}

// fp is the request's hdr_fp, "" when it has no header lines.
func (h hdrReq) fp() string {
	if len(h.names) == 0 {
		return ""
	}
	m := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, h.method)
	if m = truncate(m, 8); m == "" {
		m = "x"
	}
	flags := []byte("--")
	if h.has("cookie") {
		flags[0] = 'c'
	}
	if h.has("referer") {
		flags[1] = 'r'
	}
	return fmt.Sprintf("hf1_%s_%02d_%s_%s", m, len(h.names), flags, Hash(h.order())[:12])
}

// order is the header names in wire order, lower case, joined by ",".
func (h hdrReq) order() string { return strings.ToLower(strings.Join(h.names, ",")) }

// uaMismatch is why the request's headers cannot come from the browser its User-Agent claims, ""
// when they can or when it claims none (a well-formed Chrome, Edge, Firefox or Safari string, or one
// of a browser built on their engines: browserUA, the feed's test). Each rule holds for every
// request those browsers send over plain HTTP/1.x, so a browser never trips one:
//   - no_accept: browsers send Accept on every request (pages, sub-resources, fetches, preflights);
//   - no_accept_encoding: they send Accept-Encoding (gzip and deflate at least) on every request;
//   - no_accept_language: they send Accept-Language on every request;
//   - host_not_first: over HTTP/1.1 they write Host as the first header.
//
// Client hints (sec-ch-ua) are not required: Chromium sends them on secure origins only. A
// WebSocket upgrade (Chromium's handshake has no Accept) and a request that came through a proxy
// (Via, Forwarded or X-Forwarded-For: a proxy can reorder or drop headers) are not checked. More
// than one reason is joined by ",".
func (h hdrReq) uaMismatch() string {
	if len(h.names) == 0 || !browserUA.MatchString(h.ua) || h.has("upgrade") || h.has("via") || h.has("forwarded") || h.has("x-forwarded-for") {
		return ""
	}
	var why []string
	if h.proto == "HTTP/1.1" && !strings.EqualFold(h.names[0], "host") {
		why = append(why, "host_not_first")
	}
	for _, r := range [][2]string{{"accept", "no_accept"}, {"accept-encoding", "no_accept_encoding"}, {"accept-language", "no_accept_language"}} {
		if !h.has(r[0]) {
			why = append(why, r[1])
		}
	}
	return strings.Join(why, ",")
}

// fields adds hdr_fp, hdr_order (the names as sent, joined by ",", cut at hdrOrderMax bytes) and
// ua_mismatch to a request's event. A request with no header lines adds none.
func (h hdrReq) fields(ev map[string]any) {
	fp := h.fp()
	if fp == "" {
		return
	}
	ev["hdr_fp"] = fp
	ev["hdr_order"] = truncate(strings.Join(h.names, ","), hdrOrderMax)
	if m := h.uaMismatch(); m != "" {
		ev["ua_mismatch"] = m
	}
}

// hdrLibOrders are the header orders HTTP libraries and command-line clients write by default, in
// lower case, with a User-Agent set where the library puts it. Every program built on one writes
// its order whatever User-Agent it sets, so the hdr_fp names the library, not a tool: never an IOC.
// shortcut: written from the libraries' code and documentation, not measured; widen it from what
// the sensors see.
var hdrLibOrders = func() map[string]bool {
	m := map[string]bool{}
	for _, o := range []string{
		// Go net/http: Host, User-Agent, Content-Length, the other headers sorted, Accept-Encoding
		"host,user-agent,accept-encoding",
		"host,user-agent,content-length,accept-encoding",
		"host,user-agent,content-length,content-type,accept-encoding",
		"host,user-agent,accept,accept-encoding",
		// curl, also with -d
		"host,user-agent,accept",
		"host,user-agent,accept,content-length,content-type",
		// Python requests, also with a body
		"host,user-agent,accept-encoding,accept,connection",
		"host,user-agent,accept-encoding,accept,connection,content-length",
		"host,user-agent,accept-encoding,accept,connection,content-length,content-type",
		// Python urllib, GNU Wget, Java HttpURLConnection
		"accept-encoding,host,user-agent,connection",
		"user-agent,accept,accept-encoding,host,connection",
		"user-agent,host,accept,connection",
	} {
		m[o] = true
	}
	return m
}()

// rare says the request's hdr_fp is an IOC (kind hdr_fp): its User-Agent claims a browser that
// cannot send those headers (ua_mismatch), it has hdrRareMin header lines or more (fewer is what
// many scripts write by hand), and its order is no library's default (hdrLibOrders). As for a
// mainstream SSH version string with another client's algorithms (hasshRare), the false claim is
// what makes the order a tool's own.
func (h hdrReq) rare() bool {
	return len(h.names) >= hdrRareMin && h.uaMismatch() != "" && !hdrLibOrders[h.order()]
}

// hdrFPForm is the form of an hdr_fp, for the feed's check.
var hdrFPForm = regexp.MustCompile(`^hf1_[a-z0-9]{1,8}_[0-9]{2}_[c-][r-]_[0-9a-f]{12}$`)

// hdrHead is one request's head as the rewriter framed it: its request line (decoded, cut at
// hdrLineMax bytes), which net/http's request shows again, and its header names in wire order.
type hdrHead struct {
	line  string
	names []string
}

// hdrQueue is the heads one connection's rewriter framed and no handler took yet, oldest first.
type hdrQueue struct {
	mu    sync.Mutex
	heads []*hdrHead
}

// push queues a framed request's head. Past hdrHeadsMax the oldest goes: no handler took it.
func (q *hdrQueue) push(h *hdrHead) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.heads) >= hdrHeadsMax {
		q.heads = q.heads[1:]
	}
	q.heads = append(q.heads, h)
}

// take is the queued head whose request line is line, nil when none is: the heads before it go
// (requests whose handler never ran, such as one net/http refused).
func (q *hdrQueue) take(line string) *hdrHead {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, h := range q.heads {
		if h.line == line {
			q.heads = q.heads[i+1:]
			return h
		}
	}
	return nil
}

type hdrConnKey struct{}

// hdrContext is the part of an http.Server's ConnContext that keeps the connection's rewriter for
// takeHdr. c is the connection the listener gave: an iisConn, or a tunnel's closeNotify around one.
func hdrContext(ctx context.Context, c net.Conn) context.Context {
	for {
		switch x := c.(type) {
		case *iisConn:
			return context.WithValue(ctx, hdrConnKey{}, &x.hdrs)
		case *closeNotify:
			c = x.Conn
		default:
			return ctx
		}
	}
}

// takeHdr is the head of an HTTP/1.x request that came through the rewriter, with its header names
// in wire order; with no names for HTTP/2 and on a server without the rewriter. The handler takes
// each request's head once.
func takeHdr(r *http.Request) hdrReq {
	h := hdrReq{method: r.Method, proto: r.Proto, ua: r.UserAgent()}
	q, _ := r.Context().Value(hdrConnKey{}).(*hdrQueue)
	if q == nil || r.ProtoMajor != 1 {
		return h
	}
	if hd := q.take(truncate(r.Method+" "+r.RequestURI+" "+r.Proto, hdrLineMax)); hd != nil {
		h.names = hd.names
	}
	return h
}
