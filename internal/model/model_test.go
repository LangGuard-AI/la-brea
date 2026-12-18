package model

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// Only the configured host is reachable, even after the process-wide resolver and transport are blocked.
func TestOnlyTheModelHost(t *testing.T) {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	}))
	port := l.Addr().(*net.TCPAddr).Port
	c, err := New("http://localhost:"+strconv.Itoa(port)+"/v1", "m", "")
	if err != nil {
		t.Fatal(err)
	}
	reply, tokens, err := c.Complete(context.Background(), "s", "u", 10)
	if err != nil || reply != "hi" || tokens == 0 {
		t.Fatalf("%q %d %v", reply, tokens, err)
	}
	c.URL = "http://127.0.0.2:" + strconv.Itoa(port) + "/v1" // anything else is refused by the dialer
	if _, _, err := c.Complete(context.Background(), "s", "u", 10); err == nil {
		t.Fatal("dialed a host other than the model host")
	}
}

func TestKeyHeader(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"content":"` + r.Header.Get("api-key") + `|` + r.Header.Get("Authorization") + `"}}]}`))
	}))
	c, err := New("http://127.0.0.1:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port)+"/v1", "m", "k1")
	if err != nil {
		t.Fatal(err)
	}
	if reply, _, _ := c.Complete(context.Background(), "s", "u", 10); reply != "|Bearer k1" {
		t.Fatal(reply)
	}
	c.KeyHeader = "api-key"
	if reply, _, _ := c.Complete(context.Background(), "s", "u", 10); reply != "k1|" {
		t.Fatal(reply)
	}
	if e := endpoint("https://x.openai.azure.com/openai/deployments/d/?api-version=2024-10-21"); e != "https://x.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-10-21" {
		t.Fatal(e)
	}
}

// The body sends max_completion_tokens and no temperature; Extra adds, overrides and removes fields.
func TestBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		out, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
		w.Write(out)
	}))
	defer srv.Close()
	c, err := New(srv.URL+"/v1", "m", "")
	if err != nil {
		t.Fatal(err)
	}
	sent := func() map[string]any {
		reply, _, err := c.Complete(context.Background(), "s", "u", 600)
		var m map[string]any
		if err != nil || json.Unmarshal([]byte(reply), &m) != nil {
			t.Fatal(reply, err)
		}
		return m
	}
	if m := sent(); len(m) != 3 || m["model"] != "m" || m["max_completion_tokens"] != 600.0 {
		t.Fatal(m)
	}
	c.Extra = map[string]any{"reasoning_effort": "low", "temperature": 0.0, "max_completion_tokens": nil, "max_tokens": 600.0}
	m := sent()
	if _, ok := m["max_completion_tokens"]; ok || len(m) != 5 || m["reasoning_effort"] != "low" || m["temperature"] != 0.0 || m["max_tokens"] != 600.0 {
		t.Fatal(m)
	}
}
