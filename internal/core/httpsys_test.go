package core

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The HTTP.sys page template gives the recorded 414 page byte for byte.
func TestHTTPSysTemplateMatchesRecorded414(t *testing.T) {
	want, err := os.ReadFile("../../personas/brindlewood/pages/414.html")
	if err != nil {
		t.Fatal(err)
	}
	if got := httpSysBody("Request URL Too Long", "Request URL Too Long", "HTTP Error 414. The request URL is too long."); got != string(want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

// goError knows net/http's own replies, as this Go writes them, and no handler's.
func TestGoErrorSignature(t *testing.T) {
	ln := netListen(t)
	go (&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Connection", "close")
		w.WriteHeader(400)
		io.WriteString(w, "400 Bad Request")
	}), MaxHeaderBytes: 1024}).Serve(ln)
	for _, tc := range [][2]string{
		{"GET / HTTP/1.1\r\n\r\n", "400 missing_host"},
		{"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "400 malformed_host"},
		// net/textproto refuses these before net/http looks (the first only in an older Go)
		{"GET / HTTP/1.1\r\nHost: x\r\nBad Name: v\r\n\r\n", "400 invalid_header|400 malformed"},
		{"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x01b\r\n\r\n", "400 malformed"},
		{"GET / HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("a", 8<<10) + "\r\n\r\n", "431 too_large"},
		{"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n", "501 bad_transfer_encoding"},
		{"GET / HTTP/2.5\r\nHost: x\r\n\r\n", "505 bad_version"},
		{"GET /\r\n\r\n", "400 malformed"},
		{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "handler"},
	} {
		req, want := tc[0], tc[1]
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, req)
		got := netReadAll(t, c)
		c.Close()
		i := strings.Index(got, "\r\n\r\n")
		if i < 0 {
			t.Fatalf("%q: %q", req, got)
		}
		status, why, ok := goError([]byte(got[:i+4]))
		res := "handler"
		if ok {
			res = strconv.Itoa(status) + " " + why
		}
		if !slices.Contains(strings.Split(want, "|"), res) {
			t.Errorf("%q: %s, want %s (%q)", req, res, want, got)
		}
	}
}

// On the web site net/http's own refusals become HTTP.sys's pages, or a close where HTTP.sys's reply
// is not recorded, and each is one bad_request event with no adversary.
func TestIISGoErrorsBecomeHTTPSys(t *testing.T) {
	s, log := netServer(t)
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }), MaxHeaderBytes: 1024}, nil)
	send := func(req string) string {
		c, err := net.Dial("tcp", web.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, req)
		return netReadAll(t, c)
	}
	page := func(req, h2, text string) {
		t.Helper()
		got := send(req)
		head, body, _ := strings.Cut(got, "\r\n\r\n")
		lines := strings.Split(head, "\r\n")
		var keys []string
		for _, l := range lines[1:] {
			k, _, _ := strings.Cut(l, ":")
			keys = append(keys, k)
		}
		if lines[0] != "HTTP/1.1 400 Bad Request" || strings.Join(keys, ",") != "Content-Type,Server,Date,Connection,Content-Length" ||
			!strings.Contains(head, "\r\nServer: Microsoft-HTTPAPI/2.0\r\n") || !strings.Contains(head, "\r\nContent-Type: text/html; charset=us-ascii\r\n") {
			t.Errorf("%q: head %q", req, head)
		}
		if body != httpSysBody("Bad Request", h2, text) {
			t.Errorf("%q: body %q", req, body)
		}
	}
	page("GET / HTTP/1.1\r\n\r\n", "Bad Request - Invalid Hostname", "HTTP Error 400. The request hostname is invalid.")
	page("GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "Bad Request - Invalid Hostname", "HTTP Error 400. The request hostname is invalid.")
	page("GET / HTTP/1.1\r\nHost: x\r\nBad Name: v\r\n\r\n", "Bad Request - Invalid Header", "HTTP Error 400. The request has an invalid header name.")
	page("GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x01b\r\n\r\n", "Bad Request - Invalid Header", "HTTP Error 400. The request has an invalid header name.")
	page("GET / HTTP/1.1\r\nHost: x\r\nX-A: "+strings.Repeat("a", 8<<10)+"\r\n\r\n", "Bad Request - Request Too Long", "HTTP Error 400. The size of the request headers is too long.")
	page("GET /a\x7fb HTTP/1.1\r\nHost: x\r\n\r\n", "Bad Request - Invalid URL", "HTTP Error 400. The request URL is invalid.")
	for _, req := range []string{"GET /\r\n\r\n", "GET / HTTP/2.5\r\nHost: x\r\n\r\n", "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n"} {
		if got := send(req); got != "" {
			t.Errorf("%q: %q, want a close", req, got)
		}
	}
	if got := send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); !strings.HasSuffix(got, "\r\n\r\nok") {
		t.Errorf("a good request: %q", got)
	}
	want := map[string]string{"missing_host": "httpsys", "malformed_host": "httpsys", "invalid_header": "httpsys", "too_large": "httpsys",
		"invalid_url": "httpsys", "malformed": "closed", "bad_version": "closed", "bad_transfer_encoding": "closed"}
	got := map[string]map[string]any{}
	netWait(t, "bad_request events", func() bool {
		for _, e := range netEvents(log, "listener", "bad_request") {
			got[e["reason"].(string)] = e
		}
		return len(got) >= len(want)
	})
	for why, reply := range want {
		e := got[why]
		if e == nil || e["reply"] != reply || e["service"] != "web" || e["ip"] != "127.0.0.1" || e["adversary"] != nil {
			t.Errorf("%s: %v", why, e)
		}
	}
	if e := got["missing_host"]; e["status"] != float64(400) || e["line"] != "GET / HTTP/1.1" {
		t.Errorf("missing_host: %v", e)
	}
	if e := got["bad_version"]; e["status"] != float64(505) {
		t.Errorf("bad_version: %v", e)
	}
	if n := len(netEvents(log, "adversary_new", "")); n != 0 {
		t.Errorf("%d adversaries from refused requests", n)
	}
}

// A request whose first byte cannot start a method (a TLS hello on port 80) closes at once, where
// net/http waits for a line end until its header timeout.
func TestIISBinaryFirstByte(t *testing.T) {
	s, log := netServer(t)
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}, nil)
	c, err := net.Dial("tcp", web.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hello := netHello(t, &tls.Config{ServerName: "www.example.com"})
	c.Write(hello)
	start := time.Now()
	if got := netReadAll(t, c); got != "" || time.Since(start) > 2*time.Second {
		t.Fatalf("%q after %v", got, time.Since(start))
	}
	e := netEvent(t, log, "bad_request", "binary")
	if line, _ := e["line"].(string); !strings.HasPrefix(line, "160301") || len(line) != 32 || e["reply"] != "closed" {
		t.Fatalf("%v", e)
	}
}

// OPTIONS * closes with no reply, on the web site and on a plug-in's http service; net/http's own
// answer is a 200 that no IIS or Apache gives.
func TestOptionsStarCloses(t *testing.T) {
	s, log := netServer(t)
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: s.HTTPFront("web", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	})), DisableGeneralOptionsHandler: true}, nil)
	n := loadWith(t, "newsroom")
	n.Tel, n.NoDelay = NewTelemetry(log), true
	plug := netListen(t)
	go n.ServePlugin("newsroom", plug)
	for _, l := range []net.Listener{web, plug} {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
		if got := netReadAll(t, c); got != "" {
			t.Errorf("%s: %q", l.Addr(), got)
		}
		c.Close()
	}
	seen := map[any]bool{}
	netWait(t, "options_star events", func() bool {
		for _, e := range netEvents(log, "listener", "bad_request") {
			if e["reason"] == "options_star" && e["line"] == "OPTIONS * HTTP/1.1" {
				seen[e["service"]] = true
			}
		}
		return seen["web"] && seen["newsroom"]
	})
}

// A plug-in's http service closes where net/http would answer in Go's words.
func TestPluginGoErrorsClosed(t *testing.T) {
	s := loadWith(t, "newsroom")
	log := &lockedBuf{}
	s.Tel, s.NoDelay = NewTelemetry(log), true
	ln := netListen(t)
	go s.ServePlugin("newsroom", ln)
	for _, req := range []string{"GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\nBad Name: v\r\n\r\n", "GET / HTTP/9.9\r\nHost: x\r\n\r\n"} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, req)
		if got := netReadAll(t, c); got != "" {
			t.Errorf("%q: %q", req, got)
		}
		c.Close()
	}
	e := netEvent(t, log, "bad_request", "missing_host")
	if e["service"] != "newsroom" || e["reply"] != "closed" || e["status"] != float64(400) || e["line"] != "GET / HTTP/1.1" {
		t.Fatalf("%v", e)
	}
	netEvent(t, log, "bad_request", "bad_version")

	// a keep-alive connection: the request line logged is the one refused, not the first
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	io.WriteString(c, "GET /first HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	io.WriteString(c, "POST /second HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n")
	rest, _ := io.ReadAll(br)
	if len(rest) != 0 {
		t.Fatalf("second: %q", rest)
	}
	if e := netEvent(t, log, "bad_request", "bad_transfer_encoding"); e["line"] != "POST /second HTTP/1.1" || e["status"] != float64(501) {
		t.Fatalf("%v", e)
	}
}
