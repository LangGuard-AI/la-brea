package core

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

// While the dev server (vite) or the app (node) is down, a connection gets a reset no sooner than
// the configured floor (750 ms by default, and jitter), and the session's first connection of the
// window logs one down event.
func TestDownWindowHeld(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log intelLog
	s := NewServer(p, NewTelemetry(&log))
	s.Pool = pool
	until := time.Now().Add(time.Hour)
	for _, name := range []string{"vite", "rules"} {
		sv := s.service(name)
		a, _ := s.T.Resolve(nil, sv.plugin.Name+"|127.0.0.1")
		a = s.T.Root(a)
		if v := sv.module("vite"); v != nil {
			vs := v.Respond.Vite.state(a)
			vs.Lock()
			vs.down = until
			vs.Unlock()
		} else {
			st := sv.module("node").Respond.Node.state(a)
			st.Lock()
			st.down = until
			st.Unlock()
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go s.ServePlugin(name, s.Floor(ln))
		for i := range 2 {
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(10 * time.Second))
			t0 := time.Now()
			_, err = c.Read(make([]byte, 1))
			if took := time.Since(t0); !errors.Is(err, syscall.ECONNRESET) || took < s.Lim.Floor() {
				t.Errorf("%s connection %d: %v after %v, want a reset after the floor", name, i, err, took)
			}
			c.Close()
		}
	}
	downs := map[string]int{}
	for _, l := range strings.Split(log.String(), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) != nil || ev["event"] != "down" {
			continue
		}
		downs[ev["service"].(string)]++
		if ev["until"] != until.UTC().Format(time.RFC3339) || ev["ip"] != "127.0.0.1" || ev["adversary"] == "" {
			t.Errorf("down event: %v", ev)
		}
	}
	if downs["vite"] != 1 || downs["rules"] != 1 {
		t.Errorf("down events by service: %v, want one each", downs)
	}
}

// A keep-alive connection that opened before the process went down is reset at its next request,
// as Node's every socket is when the process dies.
func TestDownKeepAlive(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&intelLog{}))
	s.Pool, s.NoDelay = pool, true
	for name, path := range map[string]string{"vite": "/", "rules": "/health"} {
		sv := s.service(name)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go s.ServePlugin(name, ln)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		req := "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
		br := bufio.NewReader(c)
		c.Write([]byte(req))
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: first request: %v", name, err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		a, _ := s.T.Resolve(nil, sv.plugin.Name+"|127.0.0.1")
		a = s.T.Root(a)
		if v := sv.module("vite"); v != nil {
			vs := v.Respond.Vite.state(a)
			vs.Lock()
			vs.down = time.Now().Add(time.Hour)
			vs.Unlock()
		} else {
			st := sv.module("node").Respond.Node.state(a)
			st.Lock()
			st.down = time.Now().Add(time.Hour)
			st.Unlock()
		}
		c.Write([]byte(req))
		if _, err := br.ReadByte(); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("%s: the second request on the connection: %v, want a reset", name, err)
		}
	}
}
