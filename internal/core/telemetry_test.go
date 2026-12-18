package core

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type collector struct {
	mu     sync.Mutex
	events map[string][]map[string]any
	auth   []string
	signed map[string]int // path -> POSTs whose X-Labrea-Signature verified with key "k"
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auth = append(c.auth, r.Header.Get("Authorization"))
	m := hmac.New(sha256.New, []byte("k"))
	m.Write([]byte(r.Header.Get("X-Labrea-Timestamp") + "."))
	m.Write(body)
	if r.Header.Get("X-Labrea-Signature") == "sha256="+hex.EncodeToString(m.Sum(nil)) {
		if c.signed == nil {
			c.signed = map[string]int{}
		}
		c.signed[r.URL.Path]++
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			c.events[r.URL.Path] = append(c.events[r.URL.Path], e)
		}
	}
}

func (c *collector) get(path string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.events[path]...)
}

func TestExportAndDetectionWebhook(t *testing.T) {
	c := &collector{events: map[string][]map[string]any{}}
	srv := httptest.NewServer(c)
	defer srv.Close()

	var local bytes.Buffer
	tel := NewTelemetry(&local)
	tel.Tags = map[string]any{"persona": "test"}
	if err := tel.Export(srv.URL+"/export", "ex"); err != nil {
		t.Fatal(err)
	}
	if err := tel.Webhook(srv.URL+"/hook", "wh", []string{"adversary_detected"}); err != nil {
		t.Fatal(err)
	}
	tel.SignWebhook("k")
	tr := NewTracker(DefaultBudget, tel)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	tr.Advance(a, 1)
	tr.Advance(a, 2) // a later stage is not a new detection
	tel.Flush(5 * time.Second)

	hook := c.get("/hook")
	if len(hook) != 1 || hook[0]["event"] != "adversary_detected" || hook[0]["fp_ip"] != "fp|198.51.100.7" || hook[0]["persona"] != "test" {
		t.Fatalf("webhook got %v", hook)
	}
	if n := len(c.get("/export")); n < 4 { // adversary_new, detected, 2 stage events
		t.Fatalf("export got %d events: %v", n, c.get("/export"))
	}
	if c.signed["/hook"] != 1 || c.signed["/export"] != 0 {
		t.Fatalf("signatures: %v", c.signed)
	}
	for _, h := range c.auth {
		if h != "Bearer ex" && h != "Bearer wh" {
			t.Fatalf("auth header %q", h)
		}
	}
}

func TestSlowCollectorNeverBlocksLog(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	tel := NewTelemetry(io.Discard)
	if err := tel.Webhook(srv.URL, "", []string{"x"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < sinkQueue+500; i++ {
		tel.Log("x", map[string]any{})
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Log blocked for %v", d)
	}
	if tel.hook.Dropped.Load() == 0 {
		t.Fatal("expected drops past the queue size")
	}
}

func TestSpoolResendsAfterOutage(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	c := &collector{events: map[string][]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		c.ServeHTTP(w, r)
	}))
	defer srv.Close()
	tel := NewTelemetry(io.Discard)
	if err := tel.Export(srv.URL+"/export", ""); err != nil {
		t.Fatal(err)
	}
	tel.export.waits = []time.Duration{0, 0, 0}
	dir := t.TempDir()
	if err := tel.spoolEvery(dir, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	tel.Log("x", map[string]any{"n": 1})
	tel.Log("x", map[string]any{"n": 2})
	tel.Flush(5 * time.Second)
	if files, _ := filepath.Glob(filepath.Join(dir, "export", "*.ndjson")); len(files) == 0 || tel.export.Dropped.Load() != 0 {
		t.Fatalf("not spooled: %v, dropped %d", files, tel.export.Dropped.Load())
	}
	down.Store(false)
	for end := time.Now().Add(5 * time.Second); len(c.get("/export")) < 2 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(c.get("/export")); n != 2 {
		t.Fatalf("%d events after the outage, want 2", n)
	}
	// The file goes once the resend's reply is in, a moment after the collector has the events.
	files, _ := filepath.Glob(filepath.Join(dir, "export", "*"))
	for end := time.Now().Add(2 * time.Second); len(files) != 0 && time.Now().Before(end); files, _ = filepath.Glob(filepath.Join(dir, "export", "*")) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(files) != 0 {
		t.Fatalf("spool not emptied: %v", files)
	}
}

func TestWebhookTextSummary(t *testing.T) {
	if got := summary("adversary_detected", map[string]any{"ts": "x", "event": "y", "ip": "192.0.2.1", "stage": 1}); got != "La Brea adversary_detected: ip=192.0.2.1 stage=1" {
		t.Fatal(got)
	}
}

// TestWebhookShapes checks the PagerDuty and Teams bodies carry what each service requires.
func TestWebhookShapes(t *testing.T) {
	f := map[string]any{"ts": "x", "event": "adversary_detected", "ip": "192.0.2.1", "adversary": "a1"}
	var pd struct {
		RoutingKey  string `json:"routing_key"`
		EventAction string `json:"event_action"`
		DedupKey    string `json:"dedup_key"`
		Payload     struct{ Summary, Source, Severity string }
	}
	json.Unmarshal(hookBody("pagerduty", "R0UT1NG", "adversary_detected", f, nil), &pd)
	if pd.RoutingKey != "R0UT1NG" || pd.EventAction != "trigger" || pd.DedupKey != "labrea-adversary_detected-a1" ||
		pd.Payload.Source != "labrea" || pd.Payload.Severity != "warning" || !strings.Contains(pd.Payload.Summary, "ip=192.0.2.1") {
		t.Fatalf("pagerduty: %+v", pd)
	}
	var tm struct {
		Type        string
		Attachments []struct {
			ContentType string
			Content     struct {
				Type string
				Body []struct{ Type, Text string }
			}
		}
	}
	json.Unmarshal(hookBody("teams", "", "adversary_detected", f, nil), &tm)
	if tm.Type != "message" || len(tm.Attachments) != 1 || tm.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" ||
		tm.Attachments[0].Content.Type != "AdaptiveCard" || tm.Attachments[0].Content.Body[0].Text != "La Brea adversary_detected" {
		t.Fatalf("teams: %+v", tm)
	}
	if got := string(hookBody("json", "", "e", f, []byte("raw"))); got != "raw" {
		t.Fatal(got)
	}
}

// TestSpoolOverflow checks a full queue spills to the spool instead of dropping when one is set.
func TestSpoolOverflow(t *testing.T) {
	dir := t.TempDir()
	s := &sink{url: "x", ch: make(chan []byte), batch: 500, spool: dir} // no reader: the queue is always full
	for i := 0; i < 600; i++ {
		s.put([]byte(`{"n":1}`))
	}
	s.mu.Lock()
	s.spill()
	s.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	if len(files) != 2 || s.Dropped.Load() != 0 {
		t.Fatalf("files %v, dropped %d", files, s.Dropped.Load())
	}
	lines := 0
	for _, f := range files {
		b, _ := os.ReadFile(f)
		lines += bytes.Count(b, []byte("\n"))
	}
	if lines != 600 {
		t.Fatalf("%d lines spooled, want 600", lines)
	}
	hook := &sink{url: "x", ch: make(chan []byte), batch: 1, spool: dir}
	hook.put([]byte(`{"event":"adversary_detected"}`))
	if files, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(files) != 1 {
		t.Fatalf("webhook overflow: %v", files)
	}
}
