package core

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/shell"
)

// A real connection to the rules API: Node's framing, CVE-2026-143945's crash (no answer, then
// nothing listening) and systemd's restart.
func TestNodeListener(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	if !strings.Contains(s.P.world.Host("bwp-db01").Files["/usr/local/bin/check-payout-rules"], "10.20.5.42:3000") {
		t.Fatal("no crumb on bwp-db01")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("rules", ln)
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		return c, bufio.NewReader(c)
	}
	post := func(c net.Conn, path, body, conn string) {
		c.Write([]byte("POST " + path + " HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nContent-Type: application/json\r\nConnection: " + conn + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body))
	}
	c, br := dial()
	post(c, "/api/validate", `[1,2]`, "keep-alive")
	head, _ := br.Peek(170)
	if !strings.HasPrefix(string(head), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: ") || !strings.Contains(string(head), " GMT\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\n\r\n1b\r\n") {
		t.Fatalf("not Node's framing: %q", head)
	}
	br.Discard(len(head))
	post(c, "/api/process", "x", "close") // the same connection, kept alive
	if b, _ := io.ReadAll(br); !strings.Contains(string(b), "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n") || !strings.Contains(string(b), `"details":"Unexpected token 'x', \"x\" is not valid JSON"}`) {
		t.Fatalf("got %q", b)
	}
	c.Close()

	trigger := strings.Repeat("[1,\n", 10000) + "1]"
	c, br = dial()
	post(c, "/api/process", trigger, "close") // this route never reuses the body: it survives
	if b, _ := io.ReadAll(br); !strings.Contains(string(b), "position 40002 (line 10001 column 3)") {
		t.Fatalf("got %q", b)
	}
	c, br = dial()
	post(c, "/api/validate", trigger, "close")
	if b, err := io.ReadAll(br); len(b) != 0 || err != nil {
		t.Fatalf("the crash answered %q (%v)", b, err)
	}
	c, br = dial()
	c.Write([]byte("GET /info HTTP/1.1\r\nHost: x\r\n\r\n"))
	if b, _ := io.ReadAll(br); len(b) != 0 {
		t.Fatalf("down, but answered %q", b)
	}
	// systemd's RestartSec passes
	n := s.service("rules").module("node").Respond.Node
	n.states.Range(func(_, v any) bool {
		st := v.(*nodeState)
		st.Lock()
		st.down = time.Now().Add(-time.Second)
		st.Unlock()
		return true
	})
	c, br = dial()
	c.Write([]byte("GET /info HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	if b, _ := io.ReadAll(br); !strings.Contains(string(b), `"node": "v26.15.0"`) {
		t.Fatalf("not back after the restart: %q", b)
	}
}

// A shell on bwp-db01 reaches the rules API with curl, as its cron script does, and can crash it.
func TestNodeFromShell(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.51")
	run := func(cmd, stdin string) string {
		h := s.hostView(a, "bwp-db01")
		o := shell.Run(h, cmd, stdin)
		if len(o.Fetch) > 0 && s.fetch(context.Background(), a, "bwp-db01", h.Addr, o.Fetch) {
			o = shell.Run(s.hostView(a, "bwp-db01"), cmd, stdin)
		}
		return o.Stdout + o.Stderr
	}
	if out := run(`curl -s -X POST http://10.20.5.42:3000/api/validate -H 'Content-Type: application/json' -d '[1,2]'`, ""); out != `{"valid":true,"rule":[1,2]}` {
		t.Fatalf("validate: %q", out)
	}
	if out := run("curl http://10.20.5.42/", ""); !strings.Contains(out, "port 80") {
		t.Fatalf("port 80 is not the API: %q", out)
	}
	trigger := strings.Repeat("[1,\n", 10000) + "1]"
	if out := run("curl -s -X POST http://10.20.5.42:3000/api/validate -d @-", trigger); !strings.Contains(out, `"valid":false`) {
		t.Fatalf("-d drops the line breaks, so no crash: %q", out)
	}
	if out := run("curl -X POST http://bwp-rules01:3000/api/validate --data-binary @-", trigger); out != "curl: (52) Empty reply from server\n" {
		t.Fatalf("the crash: %q", out)
	}
	if out := run("curl -s http://10.20.5.42:3000/info", ""); out != "" {
		t.Fatalf("down, but answered %q", out)
	}
}
