package core

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/vite"
)

// User-Agents of the four browsers the mismatch rules know, as they send them.
const (
	hdrChrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	hdrEdge    = hdrChrome + " Edg/131.0.0.0"
	hdrFirefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
	hdrSafari  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
)

// hdrSum is the hash part of an hdr_fp: the first 12 hex digits of the SHA-256 of order.
func hdrSum(order string) string {
	h := sha256.Sum256([]byte(order))
	return hex.EncodeToString(h[:6])
}

func hdrOf(method, ua string, names ...string) hdrReq {
	return hdrReq{method: method, proto: "HTTP/1.1", ua: ua, names: names}
}

// hdr_fp is hf1_<method>_<count>_<cookie><referer>_<hash of the lower-case names in wire order>.
func TestHdrFP(t *testing.T) {
	many := make([]string, 0, hdrNamesMax)
	for range 120 {
		many = addHdrName(many, "X-"+strings.Repeat("n", 100))
	}
	if len(many) != hdrNamesMax || len(many[0]) != hdrNameMax {
		t.Fatalf("kept %d names, the first %d bytes", len(many), len(many[0]))
	}
	for _, c := range []struct {
		h    hdrReq
		want string
	}{
		{hdrOf("GET", "", "Host", "User-Agent", "Accept"), "hf1_get_03_--_" + hdrSum("host,user-agent,accept")},
		{hdrOf("POST", "", "host", "Cookie", "REFERER", "Content-Length", "Cookie"), "hf1_post_05_cr_" + hdrSum("host,cookie,referer,content-length,cookie")},
		{hdrOf("GET", "", "Host", "Referer"), "hf1_get_02_-r_" + hdrSum("host,referer")},
		{hdrOf("M-SEARCH", "", "HOST"), "hf1_msearch_01_--_" + hdrSum("host")},
		{hdrOf("PROPFIND2X", "", "Host"), "hf1_propfind_01_--_" + hdrSum("host")},
		{hdrOf("!#$", "", "Host"), "hf1_x_01_--_" + hdrSum("host")},
		{hdrReq{method: "GET", names: many}, "hf1_get_99_--_" + hdrSum(strings.ToLower(strings.Join(many, ",")))},
		{hdrOf("GET", ""), ""}, // no header lines
	} {
		got := c.h.fp()
		if got != c.want || got != "" && !hdrFPForm.MatchString(got) {
			t.Errorf("%s %v: %q, want %q", c.h.method, c.h.names, got, c.want)
		}
	}
	ev := map[string]any{}
	hdrOf("GET", "").fields(ev)
	viteHdr(&vite.HTTPRequest{Method: "GET", Target: "/", Proto: "HTTP/1.1"}).fields(ev) // a shell's curl to a node service
	if len(ev) != 0 {
		t.Errorf("no header lines: %v", ev)
	}
	r := &vite.HTTPRequest{Method: "GET", Proto: "HTTP/1.1", Header: [][2]string{{"Host", "x"}, {"user-agent", hdrChrome}, {"Accept", "*/*"}}}
	viteHdr(r).fields(ev)
	if ev["hdr_fp"] != "hf1_get_03_--_"+hdrSum("host,user-agent,accept") || ev["hdr_order"] != "Host,user-agent,Accept" || ev["ua_mismatch"] != "no_accept_encoding,no_accept_language" {
		t.Errorf("vite request: %v", ev)
	}
}

// ua_mismatch: the four browsers' own requests over plain HTTP never trip a rule; tools that send a
// browser's User-Agent with their own headers do. Upgrades, proxied requests and User-Agents that
// claim no browser are not checked.
func TestUAMismatch(t *testing.T) {
	chromeNav := []string{"Host", "Connection", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Accept-Encoding", "Accept-Language"}
	for _, c := range []struct {
		name string
		h    hdrReq
		want string
	}{
		{"chrome page", hdrOf("GET", hdrChrome, chromeNav...), ""},
		{"chrome image", hdrOf("GET", hdrChrome, "Host", "Connection", "User-Agent", "Accept", "Referer", "Accept-Encoding", "Accept-Language", "Cookie"), ""},
		{"edge page", hdrOf("GET", hdrEdge, chromeNav...), ""},
		{"chrome preflight", hdrOf("OPTIONS", hdrChrome, "Host", "Connection", "Accept", "Access-Control-Request-Method", "Origin", "User-Agent", "Sec-Fetch-Mode",
			"Referer", "Accept-Encoding", "Accept-Language"), ""},
		{"firefox page", hdrOf("GET", hdrFirefox, "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Upgrade-Insecure-Requests", "Priority"), ""},
		{"safari page", hdrOf("GET", hdrSafari, "Host", "Upgrade-Insecure-Requests", "Accept", "User-Agent", "Accept-Language", "Accept-Encoding", "Connection"), ""},
		{"chrome websocket", hdrOf("GET", hdrChrome, "Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin", "Sec-WebSocket-Version",
			"Accept-Encoding", "Accept-Language", "Sec-WebSocket-Key"), ""},
		{"curl as chrome", hdrOf("GET", hdrChrome, "Host", "User-Agent", "Accept"), "no_accept_encoding,no_accept_language"},
		{"go as edge", hdrOf("GET", hdrEdge, "Host", "User-Agent", "Accept-Encoding"), "no_accept,no_accept_language"},
		{"requests as firefox", hdrOf("GET", hdrFirefox, "Host", "User-Agent", "Accept-Encoding", "Accept", "Connection"), "no_accept_language"},
		{"wget as safari", hdrOf("GET", hdrSafari, "User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Host", "Connection"), "host_not_first"},
		{"wget as safari, HTTP/1.0", hdrReq{method: "GET", proto: "HTTP/1.0", ua: hdrSafari, names: []string{"User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Host"}}, ""},
		{"no host", hdrOf("GET", hdrChrome, "User-Agent"), "host_not_first,no_accept,no_accept_encoding,no_accept_language"},
		{"proxied", hdrOf("GET", hdrChrome, "Host", "User-Agent", "Via"), ""},
		{"forwarded", hdrOf("GET", hdrChrome, "Host", "User-Agent", "X-Forwarded-For"), ""},
		{"curl", hdrOf("GET", "curl/8.5.0", "Host", "User-Agent", "Accept"), ""},
		{"crawler", hdrOf("GET", "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 (compatible; ExampleBot/2.1; +http://bot.example.com/)",
			"Host", "Accept", "User-Agent", "Accept-Encoding"), ""},
		{"no user agent", hdrOf("GET", "", "Host"), ""},
	} {
		if got := c.h.uaMismatch(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The queue gives each handler its own request's head: heads whose handler never ran go, a line no
// head has takes nothing, and past hdrHeadsMax the oldest goes.
func TestHdrQueue(t *testing.T) {
	var q hdrQueue
	for _, l := range []string{"GET /a HTTP/1.1", "GET /b HTTP/1.1", "GET /c HTTP/1.1"} {
		q.push(&hdrHead{line: l, names: []string{l}})
	}
	if h := q.take("GET /b HTTP/1.1"); h == nil || h.names[0] != "GET /b HTTP/1.1" || len(q.heads) != 1 {
		t.Fatalf("take /b: %v, %d left", h, len(q.heads))
	}
	if h := q.take("GET /zz HTTP/1.1"); h != nil || len(q.heads) != 1 {
		t.Fatalf("take a line no head has: %v, %d left", h, len(q.heads))
	}
	for range hdrHeadsMax + 3 {
		q.push(&hdrHead{line: "GET /d HTTP/1.1"})
	}
	if len(q.heads) != hdrHeadsMax || q.take("GET /c HTTP/1.1") != nil {
		t.Fatalf("%d heads kept", len(q.heads))
	}
	r := httptest.NewRequest("GET", "/b", nil) // no rewriter under it
	if h := takeHdr(r); h.names != nil || h.method != "GET" {
		t.Fatalf("no rewriter: %+v", h)
	}
}

// hdrCert is a self-signed certificate for the TLS front.
func hdrCert(t *testing.T) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"www.example.com"}},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// The IIS site's request events carry the header order of each HTTP/1.x request, pipelined ones
// and those whose %u target the rewriter changes (matched by the line as rewritten) included, over plain HTTP and TLS, and the request records its
// hdr signal; HTTP/2 requests have none.
func TestServeIISHdrFP(t *testing.T) {
	s, buf := trackServer(t)
	start := func(cfg *tls.Config) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go s.ServeIIS(ln, &http.Server{Handler: s, ConnState: s.ConnState}, cfg)
		return ln.Addr().String()
	}
	reqs := "GET /a%u0041.aspx HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: " + hdrChrome + "\r\nAccept: */*\r\n\r\n" +
		"GET / HTTP/1.1\r\nhost: www.example.com\r\nUser-Agent: " + hdrFirefox + "\r\nAccept: text/html\r\nAccept-Language: en-US\r\n" +
		"Accept-Encoding: gzip, deflate\r\nReferer: http://www.example.com/\r\nCookie: a=b\r\nConnection: keep-alive\r\n\r\n" +
		"HEAD /missing HTTP/1.1\r\nUser-Agent: " + hdrChrome + "\r\nHost: www.example.com\r\nAccept: */*\r\nAccept-Encoding: gzip\r\n" +
		"Accept-Language: en\r\nConnection: close\r\n\r\n"
	c, err := net.Dial("tcp", start(nil))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, reqs) // one write: the three are pipelined
	br := bufio.NewReader(c)
	for _, m := range []string{"GET", "GET", "HEAD"} {
		resp, err := http.ReadResponse(br, &http.Request{Method: m})
		if err != nil {
			t.Fatalf("%s reply: %v", m, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	c.Close()
	byURI := map[string]map[string]any{}
	for _, e := range buf.events("request") {
		byURI[e["uri"].(string)] = e
	}
	want := map[string][3]string{
		"/a%41.aspx": {"hf1_get_03_--_" + hdrSum("host,user-agent,accept"), "Host,User-Agent,Accept", "no_accept_encoding,no_accept_language"},
		"/": {"hf1_get_08_cr_" + hdrSum("host,user-agent,accept,accept-language,accept-encoding,referer,cookie,connection"),
			"host,User-Agent,Accept,Accept-Language,Accept-Encoding,Referer,Cookie,Connection", ""},
		"/missing": {"hf1_head_06_--_" + hdrSum("user-agent,host,accept,accept-encoding,accept-language,connection"),
			"User-Agent,Host,Accept,Accept-Encoding,Accept-Language,Connection", "host_not_first"},
	}
	for uri, w := range want {
		e := byURI[uri]
		if e == nil {
			t.Errorf("no request event for %s: %v", uri, byURI)
			continue
		}
		mm, _ := e["ua_mismatch"].(string)
		if e["hdr_fp"] != w[0] || e["hdr_order"] != w[1] || mm != w[2] {
			t.Errorf("%s: hdr_fp %v hdr_order %v ua_mismatch %v", uri, e["hdr_fp"], e["hdr_order"], e["ua_mismatch"])
		}
	}
	key := "hdr\x00" + hdrKey(want["/a%41.aspx"][0], hdrChrome, "127.0.0.1")
	s.T.mu.Lock()
	_, ok := s.T.sigs[key]
	s.T.mu.Unlock()
	if !ok {
		t.Error("no hdr signal for the first request")
	}

	addr := start(hdrCert(t))
	tc, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(tc, "GET /tls HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: "+hdrChrome+"\r\nConnection: close\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	tc.Close()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	req, _ := http.NewRequest("GET", "https://"+addr+"/h2", nil)
	req.Header.Set("User-Agent", hdrChrome)
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("not HTTP/2: %s", resp.Proto)
	}
	seen := map[string]int{}
	for _, e := range buf.events("request") {
		switch e["uri"] {
		case "/tls":
			seen["/tls"]++
			if e["hdr_fp"] != "hf1_get_03_--_"+hdrSum("host,user-agent,connection") || e["ua_mismatch"] != "no_accept,no_accept_encoding,no_accept_language" {
				t.Errorf("HTTP/1.1 over TLS: hdr_fp %v ua_mismatch %v", e["hdr_fp"], e["ua_mismatch"])
			}
		case "/h2":
			seen["/h2"]++
			if e["hdr_fp"] != nil || e["hdr_order"] != nil || e["ua_mismatch"] != nil {
				t.Errorf("HTTP/2: %v", e)
			}
		}
	}
	if seen["/tls"] != 1 || seen["/h2"] != 1 {
		t.Fatalf("request events: %d for /tls, %d for /h2, want 1 each", seen["/tls"], seen["/h2"])
	}
}

// TestClusterHdrRule: one header order and User-Agent from one /24 within an hour joins; another
// User-Agent, another order, another /24 or a later hour does not, and a request with no
// User-Agent records nothing.
func TestClusterHdrRule(t *testing.T) {
	tr, buf, clk := trackTracker(t)
	s := &Server{T: tr}
	tool := hdrOf("GET", hdrChrome, "Host", "User-Agent", "Accept", "Connection", "X-Probe")
	try := func(ip string, h hdrReq) string {
		clk.add(time.Second)
		a, _ := tr.Resolve(nil, "ua:"+h.ua+"|"+ip)
		s.hdrSignal(a, ip, ip, "http", h)
		return a.ID
	}
	a := try("198.51.100.7", tool)
	b := try("198.51.100.9", tool)
	other := tool
	other.ua = hdrFirefox
	c := try("198.51.100.11", other)
	d := try("203.0.113.9", tool)
	moved := tool
	moved.names = []string{"User-Agent", "Host", "Accept", "Connection", "X-Probe"}
	e := try("198.51.100.13", moved)
	none := tool
	none.ua = ""
	f, g := try("198.51.100.14", none), try("198.51.100.15", none)
	clk.add(61 * time.Minute)
	late := try("198.51.100.20", tool)
	if v := viewOf(t, tr, b); v.ClusterID != a || !slices.Equal(v.ClusterRules, []string{"hdr"}) {
		t.Fatalf("one order and User-Agent in one /24: %+v", v)
	}
	for _, x := range []string{c, d, e, f, g, late} {
		if viewOf(t, tr, x).ClusterID != x {
			t.Errorf("%s joined", x)
		}
	}
	if l := buf.events("cluster_link"); len(l) != 1 || l[0]["rule"] != "hdr" {
		t.Fatalf("links %v", l)
	}
}

// A rare header order reaches the feed as a custom property of software; a library's default, a
// browser's own headers, a short request and a malformed stored value do not.
func TestFeedHdrFP(t *testing.T) {
	s, buf := trackServer(t)
	docReportable(t)
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	const ip = "198.51.100.7"
	a, _ := s.T.Resolve(nil, "ua:x|"+ip)
	id := s.T.Root(a).ID
	s.T.See("ip", ip, "http", id, ip, "login", "") // a hostile adversary
	rare := hdrOf("GET", hdrChrome, "Host", "User-Agent", "Accept", "Connection", "X-Probe")
	for _, h := range []hdrReq{
		rare,
		hdrOf("GET", hdrChrome, "Host", "User-Agent", "Accept-Encoding", "Accept", "Connection"), // Python requests
		hdrOf("GET", hdrFirefox, "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection"),
		hdrOf("GET", hdrChrome, "Host", "User-Agent", "X-Probe"), // too short
	} {
		s.hdrSignal(a, ip, ip, "http", h)
	}
	s.T.See("hdr_fp", "hf1_get_bad", "http", id, ip, "", "") // as an old store may hold it
	if c.n["hdr_fp"] != 2 {
		t.Fatalf("%d hdr_fp stored", c.n["hdr_fp"])
	}
	objs := feedObjects(t, c)
	pat := "[software:x_labrea_hdr_fp = '" + rare.fp() + "']"
	var found map[string]any
	for _, o := range objs {
		p, _ := o["pattern"].(string)
		if o["type"] != "indicator" {
			continue
		}
		if p == pat {
			found = o
		}
		if !strings.HasPrefix(p, "[ipv4-addr:value = ") && !stixPattern.MatchString(p) || strings.Contains(p, "hf1_get_bad") {
			t.Errorf("pattern %s", p)
		}
	}
	if found == nil || found["confidence"] != 30.0 || !slices.Contains(found["indicator_types"].([]any), any("anomalous-activity")) {
		t.Fatalf("indicator %v", found)
	}
	var feed []any
	for _, e := range buf.events("ioc") {
		if e["kind"] == "hdr_fp" && e["value"] == rare.fp() {
			feed = append(feed, e["feed"])
		}
	}
	if len(feed) != 1 || feed[0] != true {
		t.Errorf("ioc events of the rare hdr_fp: feed %v", feed)
	}
}

// The node front's events carry the header order of their requests.
func TestNodeHdrFP(t *testing.T) {
	_, addr, tel := rulesMCP(t)
	c := dialRules(t, addr)
	res, _ := c.do("GET", "/health", "", "User-Agent: "+hdrChrome, "Accept: */*")
	if res.StatusCode != 200 {
		t.Fatalf("GET /health: %d", res.StatusCode)
	}
	evs := eventsNamed(tel, "node")
	if len(evs) != 1 {
		t.Fatalf("%d node events", len(evs))
	}
	if ev := evs[0]; ev["hdr_fp"] != "hf1_get_03_--_"+hdrSum("host,user-agent,accept") || ev["hdr_order"] != "Host,User-Agent,Accept" ||
		ev["ua_mismatch"] != "no_accept_encoding,no_accept_language" {
		t.Errorf("node event: hdr_fp %v hdr_order %v ua_mismatch %v", ev["hdr_fp"], ev["hdr_order"], ev["ua_mismatch"])
	}
}

// The Vite front's events carry the header order of their requests.
func TestViteHdrFP(t *testing.T) {
	s, buf := trackServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	io.WriteString(c, "GET /x-hdr HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nUser-Agent: "+hdrSafari+"\r\nConnection: close\r\n\r\n")
	io.ReadAll(c)
	var ev map[string]any
	netWait(t, "the vite event", func() bool {
		for _, e := range buf.events("vite") {
			if e["uri"] == "/x-hdr" {
				ev = e
			}
		}
		return ev != nil
	})
	if ev["hdr_fp"] != "hf1_get_03_--_"+hdrSum("host,user-agent,connection") || ev["hdr_order"] != "Host,User-Agent,Connection" ||
		ev["ua_mismatch"] != "no_accept,no_accept_encoding,no_accept_language" {
		t.Errorf("vite event: hdr_fp %v hdr_order %v ua_mismatch %v", ev["hdr_fp"], ev["hdr_order"], ev["ua_mismatch"])
	}
}
