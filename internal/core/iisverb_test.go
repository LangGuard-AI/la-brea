package core

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The IIS error page template gives the site's 404 page byte for byte, and IIS's 405 page at the
// size IIS 10 sends it.
func TestIISErrorPageTemplate(t *testing.T) {
	stock, err := os.ReadFile("../../personas/brindlewood/pages/404.html")
	if err != nil {
		t.Fatal(err)
	}
	if got := iisErrorPage("404 - File or directory not found.", "The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable."); !bytes.Equal(got, stock) {
		t.Errorf("the template's 404 page differs from pages/404.html:\n%q\n%q", got, stock)
	}
	if len(iis405) != 1293 || !bytes.Contains(iis405, []byte("\r\n  <h2>405 - HTTP verb used to access this page is not allowed.</h2>\r\n")) {
		t.Errorf("the 405 page: %d bytes\n%s", len(iis405), iis405)
	}
}

// The site's pages and static files answer IIS 10's verbs: GET and HEAD serve them as before, a
// POST runs an .aspx page, OPTIONS gets the protocol support module's 200 with Allow and Public,
// and PUT, DELETE and any other verb (a POST to a static file too) get IIS's 405 page with the
// static file handler's Allow. None of these sets a session cookie. The request event logs the
// verb, the status and a body sent with the verb.
func TestIISVerbs(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	paths := slices.Sorted(maps.Keys(s.P.pages))
	if s.P.icon != nil {
		paths = append(paths, "/favicon.ico")
	}
	file := func(path string) []byte {
		if path == "/favicon.ico" {
			return s.P.icon
		}
		return s.P.pages[path]
	}
	// a page's __VIEWSTATE and __EVENTVALIDATION are sealed under the session's machine key
	// (viewstate.go): pages are compared with their values left out
	unsealed := func(b []byte) string { return stateField.ReplaceAllString(string(b), `id="$1" value=""`) }
	var pages, files int
	for i, path := range paths {
		from := fmt.Sprintf("192.0.2.%d", 20+i) // a new client per path: its first request is a PUT
		page := !static(path) && path != "/favicon.ico"
		if page {
			pages++
		} else {
			files++
		}
		verbs := []string{"PUT", "DELETE", "PATCH", "PROPFIND", "TRACE", "put"}
		if !page {
			verbs = append(verbs, "POST")
		}
		for _, verb := range verbs {
			rec := iisGet(s, verb, path, from)
			if h := rec.Header(); rec.Code != 405 || rec.Body.String() != string(iis405) || h.Get("Allow") != "GET, HEAD, OPTIONS, TRACE" || h.Get("Content-Type") != "text/html" ||
				h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("X-AspNet-Version") != "" || h.Get("Set-Cookie") != "" || h.Get("Last-Modified") != "" {
				t.Errorf("%s %s: %d %v", verb, path, rec.Code, h)
			}
		}
		rec := iisGet(s, "OPTIONS", path, from)
		if h := rec.Header(); rec.Code != 200 || rec.Body.Len() != 0 || h.Get("Allow") != "OPTIONS, TRACE, GET, HEAD, POST" || h.Get("Public") != "OPTIONS, TRACE, GET, HEAD, POST" ||
			h.Get("Content-Type") != "" || h.Get("Content-Length") != "0" || h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("Set-Cookie") != "" {
			t.Errorf("OPTIONS %s: %d %v", path, rec.Code, rec.Header())
		}
		size := "" // the GET's length: a page's state is sealed for the session, so its size is the session's
		for _, verb := range []string{"GET", "HEAD"} {
			rec := iisGet(s, verb, path, from)
			if verb == "GET" {
				size = strconv.Itoa(rec.Body.Len())
			}
			if rec.Code != 200 || rec.Header().Get("Allow") != "" || rec.Header().Get("Content-Length") != size || verb == "GET" && unsealed(rec.Body.Bytes()) != unsealed(file(path)) {
				t.Errorf("%s %s: %d %v", verb, path, rec.Code, rec.Header())
			}
		}
		if page {
			if rec := iisGet(s, "POST", path, from); rec.Code != 200 || unsealed(rec.Body.Bytes()) != unsealed(file(path)) {
				t.Errorf("POST %s: %d", path, rec.Code)
			}
		}
	}
	if pages < 2 || files < 2 || !slices.Contains(paths, "/default.aspx") || !slices.Contains(paths, "/robots.txt") {
		t.Fatalf("%d pages and %d static files: %v", pages, files, paths)
	}
	// IIS matches paths in any case; verbs it takes as sent
	if rec := iisGet(s, "DELETE", "/ROBOTS.TXT", "192.0.2.90"); rec.Code != 405 {
		t.Errorf("DELETE /ROBOTS.TXT: %d", rec.Code)
	}

	// a web shell PUT to a page: the request event has the verb, the 405 and the body
	shell := `<%@ Page Language="C#" %><% Response.Write(Request["c"]); %>`
	req := httptest.NewRequest("PUT", "/Default.aspx", strings.NewReader(shell))
	req.RemoteAddr = "192.0.2.91:40000"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 405 {
		t.Fatalf("PUT /Default.aspx with a body: %d", rec.Code)
	}
	var ev map[string]any
	for _, e := range events(&log) {
		if e["event"] == "request" && e["ip"] == "192.0.2.91" {
			ev = e
		}
	}
	if bl, _ := ev["body_len"].(map[string]any); ev == nil || ev["method"] != "PUT" || ev["uri"] != "/Default.aspx" || ev["status"] != 405.0 || bl["read"] != float64(len(shell)) || ev["body_sha256"] != Hash(shell) {
		t.Errorf("request event: %v", ev)
	}
}

// Through the IIS listener the 405 and the OPTIONS reply put Allow and Public where IIS does, and
// neither comes sooner than the reply floor.
func TestIISVerbWire(t *testing.T) {
	s := load(t) // the scheduler's delay holds each reply
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeIIS(ln, &http.Server{Handler: s, ConnState: s.ConnState}, nil)
	send := func(req string) (status string, keys []string) {
		t0 := time.Now()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		io.WriteString(c, req)
		raw, _ := io.ReadAll(c)
		if took := time.Since(t0); took < s.Lim.Floor() {
			t.Errorf("%.30q: a reply after %v, under the floor %v", req, took, s.Lim.Floor())
		}
		head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
		lines := strings.Split(head, "\r\n")
		for _, l := range lines[1:] {
			k, _, _ := strings.Cut(l, ": ")
			keys = append(keys, k)
		}
		return lines[0], keys
	}
	at := func(keys []string, k string) int { return slices.Index(keys, k) }
	status, keys := send("PUT /robots.txt HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest")
	if status != "HTTP/1.1 405 Method Not Allowed" || len(keys) == 0 || keys[0] != "Allow" || at(keys, "Content-Type") != 1 || at(keys, "Server") < 2 ||
		at(keys, "Date") < at(keys, "Server") || at(keys, "Content-Length") < at(keys, "Date") {
		t.Errorf("PUT: %s %v", status, keys)
	}
	status, keys = send("OPTIONS /Default.aspx HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
	if status != "HTTP/1.1 200 OK" || len(keys) == 0 || keys[0] != "Allow" || at(keys, "Server") < 1 || at(keys, "Public") < at(keys, "Server") ||
		at(keys, "Date") < at(keys, "Public") || at(keys, "Content-Type") >= 0 || at(keys, "X-Powered-By") >= 0 && at(keys, "X-Powered-By") < at(keys, "Public") {
		t.Errorf("OPTIONS: %s %v", status, keys)
	}
}
