package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"labrea/internal/sqlengine"
)

// TestHTTPReply: a response's reply is its status and the start of a text body; a body that is not
// text shows its size and type, an empty one "empty", a redirect its Location, and a long one is cut.
func TestHTTPReply(t *testing.T) {
	html := http.Header{"Content-Type": {"text/html; charset=utf-8"}}
	page := "<!DOCTYPE html>\r\n<html><head><title>Sign in</title>"
	png := "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 1016)
	long := strings.Repeat("<p>row</p>\n", 10000)
	for _, c := range []struct {
		name   string
		status int
		h      http.Header
		body   string
		want   string
	}{
		{"text", 200, html, page, "200 · <!DOCTYPE html> ⏎ <html><head><title>Sign in</title>"},
		{"binary", 200, http.Header{"Content-Type": {"application/octet-stream"}}, strings.Repeat("\x00", 9728), "200 · 9,728 bytes, application/octet-stream"},
		{"sniffed image", 200, nil, png, "200 · 1,024 bytes, image/png"},
		{"compressed", 200, http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {"gzip"}}, strings.Repeat("x", 2000), "200 · 2,000 bytes, text/html, gzip"},
		{"json", 404, http.Header{"Content-Type": {"application/problem+json"}}, `{"error":"not found"}`, `404 · {"error":"not found"}`},
		{"empty", 200, html, "", "200 · empty"},
		{"no content", 204, html, "x", "204 · empty"},
		{"redirect", 302, http.Header{"Location": {"/manage/Default.aspx"}}, "<html>moved</html>", "302 → /manage/Default.aspx"},
		{"upgrade", 101, http.Header{"Upgrade": {"SPDY/3.1"}}, "", "101 → SPDY/3.1"},
	} {
		if got := httpReply(c.status, c.h, replyHead([]byte(c.body)), len(c.body)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	got := httpReply(200, html, replyHead([]byte(long)), len(long))
	if len(got) > replyMax || !strings.HasPrefix(got, "200 · <p>row</p> ⏎ <p>row</p>") || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Fatalf("a long body: %d bytes %q", len(got), got)
	}
}

// TestRawReply: Vite's reply is read from the bytes it writes, chunked or not; a HEAD's has no body,
// whatever its Content-Length says.
func TestRawReply(t *testing.T) {
	for _, c := range []struct{ method, raw, want string }{
		{"GET", "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "200 · hello"},
		{"GET", "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden", "403 · Forbidden"},
		{"GET", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", "101 → websocket"},
		{"GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n\x00\x01\x02\r\n0\r\n\r\n", "200 · 3 bytes, application/octet-stream"},
		{"HEAD", "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nContent-Length: 1234\r\n\r\n", "500 · empty"},
		{"HEAD", "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 9728\r\n\r\n", "200 · empty"},
		{"GET", "", ""},
	} {
		if got := rawReply([]byte(c.raw), c.method); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.method, c.raw, got, c.want)
		}
	}
}

// TestOutReply: a run's reply is the start of its stdout, else its stderr, with its exit code when
// not 0; control characters show as symbols and bytes that are not UTF-8 as U+FFFD.
func TestOutReply(t *testing.T) {
	for _, c := range []struct {
		out, err string
		exit     int
		want     string
	}{
		{"uid=0(root) gid=0(root)\n", "", 0, "uid=0(root) gid=0(root)"},
		{"", "cat: /nope: No such file or directory\n", 1, "cat: /nope: No such file or directory (exit 1)"},
		{"", "", 0, "no output"},
		{" \n", "", 127, "no output (exit 127)"},
		{"\x7fELF\x02\x01\x01\x00\x00\x00", "", 0, "10 bytes, application/octet-stream"},
		{"\x1b[31mred\x1b[0m\r\n\tnext\x7f \xc2\x85\xff!", "", 0, "␛[31mred␛[0m ⏎ next␡ ��!"},
	} {
		if got := outReply(c.out, c.err, c.exit); got != c.want {
			t.Errorf("%q %q %d: %q, want %q", c.out, c.err, c.exit, got, c.want)
		}
	}
	if got := outReply(make([]byte, 9728), nil, 0); got != "9,728 bytes, application/octet-stream" { // only its start is read
		t.Errorf("bytes: %q", got)
	}
	got := outReply(strings.Repeat("é", 400), "", 2)
	if len(got) > replyMax || !utf8.ValidString(got) || !strings.HasSuffix(got, "… (exit 2)") {
		t.Fatalf("a long output: %d bytes %q", len(got), got)
	}
	if got := replyText("a\r\n\tb\x00c\x1b\x07", replyMax); got != "a ⏎ b␀c␛␇" {
		t.Fatalf("control characters: %q", got)
	}
}

// TestSQLReply: a query's reply is its error, or its command tag and first row.
func TestSQLReply(t *testing.T) {
	v := func(s string) *string { return &s }
	res := sqlengine.Result{Columns: []string{"usename", "usesuper"}, Rows: [][]*string{{v("postgres"), v("t")}, {v("app"), nil}}}
	if got := sqlReply(pgTag("select usename, usesuper from pg_user", &res), &res); got != "SELECT 2 · postgres | t" {
		t.Errorf("rows: %q", got)
	}
	bad := sqlengine.Result{Error: `relation "nope" does not exist`}
	if got := sqlReply("", &bad); got != `ERROR: relation "nope" does not exist` {
		t.Errorf("error: %q", got)
	}
}

// TestReplyNotLogged: a reply goes to the adversary's last actions and nowhere else: not in the
// logged line, the collector's or the webhook's.
func TestReplyNotLogged(t *testing.T) {
	var log bytes.Buffer
	tel := NewTelemetry(&log)
	tel.export = &sink{ch: make(chan []byte, 4)}
	tel.hook, tel.hookOn, tel.HookFormat = &sink{ch: make(chan []byte, 4)}, map[string]bool{"ssh_cmd": true}, "text"
	const reply = "uid=0(root) gid=0(root) groups=0(root)"
	tel.With("world", "w1").Log("ssh_cmd", map[string]any{"adversary": "a", "host": "db01", "cmd": "id", replyKey: reply})
	if got := tel.Activity("a").Recent[0].Reply; got != reply {
		t.Fatalf("reply %q", got)
	}
	for name, b := range map[string][]byte{"log": log.Bytes(), "export": <-tel.export.ch, "webhook": <-tel.hook.ch} {
		if bytes.Contains(b, []byte("uid=0")) || bytes.Contains(b, []byte(replyKey)) {
			t.Errorf("the reply is in the %s: %s", name, b)
		}
	}
	var ev map[string]any
	if err := json.Unmarshal(log.Bytes(), &ev); err != nil || ev["cmd"] != "id" || ev["world"] != "w1" || len(ev) != 6 { // adversary host cmd world ts event
		t.Fatalf("logged %s", log.Bytes())
	}
	tel.Log("listener", map[string]any{"adversary": "a", "service": "ssh", "user": "root", "result": "ok"})
	if got := tel.Activity("a").Recent[1].Reply; got != "ok" {
		t.Fatalf("a logon's reply %q", got)
	}
}

// TestReplyTrackerRoundTrip: tracker.jsonl keeps each action's reply, cut to replyMax on load; a
// file from before replies loads.
func TestReplyTrackerRoundTrip(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaa"
	tel := NewTelemetry(io.Discard)
	tel.Log("ssh_cmd", map[string]any{"adversary": id, "host": "db01", "cmd": "id", replyKey: "uid=0(root)"})
	b, _ := json.Marshal(tel.ExportActivity([]string{id}))
	if !bytes.Contains(b, []byte(`"reply":"uid=0(root)"`)) {
		t.Fatalf("saved %s", b)
	}
	var back map[string]*actRec
	json.Unmarshal(b, &back)
	tel2 := NewTelemetry(io.Discard)
	tel2.ImportActivity(id, back[id])
	if got := tel2.Activity(id).Recent[0].Reply; got != "uid=0(root)" {
		t.Fatalf("loaded %q", got)
	}
	var old actRec
	json.Unmarshal([]byte(`{"recent":[{"at":"2026-12-01T00:00:00Z","event":"ssh_cmd","what":"id"},`+
		`{"at":"2026-12-01T00:00:01Z","event":"ssh_cmd","what":"ls","reply":"`+strings.Repeat(`\n\u0007\u00e9`, 3000)+`\ud800"}]}`), &old)
	tel2.ImportActivity("b", &old)
	r := tel2.Activity("b").Recent
	if len(r) != 2 || r[0].What != "id" || r[0].Reply != "" || len(r[1].Reply) > replyMax || !utf8.ValidString(r[1].Reply) || strings.ContainsAny(r[1].Reply, "\n\a") {
		t.Fatalf("loaded %+v", r)
	}
}

// TestRequestReply: the request event's reply is the response the client got, and it is not logged.
func TestRequestReply(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	last := func(method string) (*httptest.ResponseRecorder, string) {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(method, "/", nil))
		evs := events(&log)
		if len(evs) == 0 || evs[len(evs)-1]["event"] != "request" {
			t.Fatalf("events %v", evs)
		}
		id, _ := evs[len(evs)-1]["adversary"].(string)
		x := s.Tel.Activity(id)
		return rec, x.Recent[len(x.Recent)-1].Reply
	}
	rec, got := last("GET")
	if want := httpReply(rec.Code, rec.Result().Header, rec.Body.String(), rec.Body.Len()); got != want || len(got) < 10 {
		t.Fatalf("reply %q, want %q", got, want)
	}
	if bytes.Contains(log.Bytes(), []byte(replyKey)) {
		t.Fatalf("the reply is logged: %s", log.Bytes())
	}
	if _, got := last("HEAD"); !strings.HasSuffix(got, " · empty") {
		t.Fatalf("a HEAD's reply %q", got)
	}
}

// TestSSHCmdReply: an SSH command's action shows its output, or its error and exit code.
func TestSSHCmdReply(t *testing.T) {
	s, log, cl := sshCmdServer(t)
	for cmd, want := range map[string]string{"echo hi; echo there": "hi ⏎ there", "cat /nope": "cat: /nope: No such file or directory (exit 1)"} {
		ev := sshCmdEvent(t, log, cl, cmd)
		if _, ok := ev[replyKey]; ok {
			t.Fatalf("the reply is logged: %v", ev)
		}
		x := s.Tel.Activity(ev["adversary"].(string))
		if got := x.Recent[len(x.Recent)-1].Reply; got != want {
			t.Errorf("%s: reply %q, want %q", cmd, got, want)
		}
	}
}

// lastAct is the latest action of the adversary of the last event named name in log.
func lastAct(t *testing.T, s *Server, log, name string) Action {
	t.Helper()
	id := ""
	for _, l := range strings.Split(log, "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) == nil && ev["event"] == name {
			id, _ = ev["adversary"].(string)
		}
	}
	x := s.Tel.Activity(id)
	if x == nil || len(x.Recent) == 0 {
		t.Fatalf("no %s event: %s", name, log)
	}
	return x.Recent[len(x.Recent)-1]
}

// TestNodeMCPReply: a node app's request and an MCP message show the response they got, with its
// status: a HEAD's has no body, on the page or on the wire.
func TestNodeMCPReply(t *testing.T) {
	s, addr, tel := rulesMCP(t)
	c := dialRules(t, addr)
	check := func(name, want string) {
		t.Helper()
		if a := lastAct(t, s, tel.String(), name); a.Event != name || a.Reply != want {
			t.Errorf("%s: %s %q, want %q", name, a.Event, a.Reply, want)
		}
	}
	res, body := c.do("POST", "/mcp", fmt.Sprintf(mcpInit, "2025-06-18"), jsonCT)
	want := httpReply(200, nil, body, len(body))
	if !strings.HasPrefix(want, `200 · {"result":{"protocolVersion":"2025-06-18"`) {
		t.Fatalf("initialize: %q", body)
	}
	check("mcp", want)
	sid := res.Header.Get("Mcp-Session-Id")
	res, body = c.do("GET", "/nope", "")
	check("node", httpReply(res.StatusCode, nil, body, len(body)))
	if !strings.HasPrefix(httpReply(res.StatusCode, nil, body, len(body)), "404 · ") {
		t.Fatalf("GET /nope: %d %q", res.StatusCode, body)
	}
	c.send("HEAD", "/", "")
	res, err := http.ReadResponse(c.br, &http.Request{Method: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	check("node", fmt.Sprint(res.StatusCode)+" · empty")
	if res, _ = c.do("GET", "/nope", ""); res.StatusCode != 404 { // nothing of the HEAD's is left on the connection
		t.Fatalf("after HEAD: %d", res.StatusCode)
	}
	// the transport's own answers
	for _, r := range [][]string{{"GET", "", "Mcp-Session-Id: nope", "Accept: text/event-stream"}, {"DELETE", "", "Mcp-Session-Id: nope"},
		{"POST", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, jsonCT, "Mcp-Session-Id: nope"}, {"DELETE", "", "Mcp-Session-Id: " + sid}} {
		res, body := c.do(r[0], "/mcp", r[1], r[2:]...)
		check("mcp", httpReply(res.StatusCode, nil, body, len(body)))
		if res.StatusCode != 400 && body != "" {
			t.Errorf("%s /mcp: %d %q", r[0], res.StatusCode, body)
		}
	}
	if strings.Contains(tel.String(), replyKey) {
		t.Fatal("the reply is logged")
	}
}

// TestRepliesNothingSent: when the hold gives up, nothing is written and the action says so.
func TestRepliesNothingSent(t *testing.T) {
	full := func(s *Server) { s.T.budget.AllHeldBytes, s.T.heldB = 1, 2 } // every hold is refused
	s, addr, tel := rulesMCP(t, full)
	for _, r := range []struct{ name, method, target, body string }{
		{"node", "GET", "/nope", ""},
		{"mcp", "POST", "/mcp", fmt.Sprintf(mcpInit, "2025-06-18")},
	} {
		c := dialRules(t, addr)
		c.send(r.method, r.target, r.body, jsonCT)
		if b, _ := io.ReadAll(c.br); len(b) > 0 {
			t.Fatalf("%s: got %q", r.name, b)
		}
		if a := lastAct(t, s, tel.String(), r.name); a.Reply != "connection closed" {
			t.Errorf("%s: %+v", r.name, a)
		}
	}

	s = load(t)
	s.NoDelay = true
	log := &lockedBuf{}
	s.Tel = NewTelemetry(log)
	full(s)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	c := dialRules(t, ln.Addr().String())
	c.send("GET", "/src/api.js", "")
	if b, _ := io.ReadAll(c.br); len(b) > 0 {
		t.Fatalf("vite: got %q", b)
	}
	if a := lastAct(t, s, log.String(), "vite"); a.Reply != "connection closed" {
		t.Errorf("vite: %+v", a)
	}
}

// TestNemesIISErrorReply: code that throws shows the error page the client got, not the exception.
func TestNemesIISErrorReply(t *testing.T) {
	n := newNemTest(t)
	rec := n.send("GET", "loader-empty", nil, false, nemLoader)
	ev := n.last("nemesiis", "loader-empty")
	if rec.Code != 500 || ev == nil {
		t.Fatalf("%d %v", rec.Code, ev)
	}
	got := ""
	for _, a := range n.s.Tel.Activity(ev["adversary"].(string)).Recent {
		if a.Event == "nemesiis" {
			got = a.Reply
		}
	}
	if want := httpReply(500, rec.Result().Header, rec.Body.String(), rec.Body.Len()); got != want {
		t.Fatalf("reply %q, want %q", got, want)
	}
}

// TestTrackerBudgetHoldsReplies: trackerAdvMax adversaries of about 1.5 KB each still fit in the file
// with the replies of their last actions, each the start of a web page that JSON makes longer.
func TestTrackerBudgetHoldsReplies(t *testing.T) {
	page := `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign in</title><link rel="stylesheet" href="/css/site.css"></head><body><div class="login"><form>`
	var with, without actRec
	for range actionsN {
		x := Action{At: time.Now(), Event: "request", What: "GET /login"}
		without.Recent = append(without.Recent, x)
		x.Reply = httpReply(200, htmlHeader, page, len(page))
		with.Recent = append(with.Recent, x)
	}
	a, _ := json.Marshal(with)
	b, _ := json.Marshal(without)
	if per := 1536 + len(a) - len(b); int64(trackerAdvMax*per) > trackerFileMax {
		t.Fatalf("%d adversaries of %d bytes do not fit in %d", trackerAdvMax, per, trackerFileMax)
	}
}
