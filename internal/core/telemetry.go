package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/outbound"
)

// Telemetry writes one JSON object per line locally, and optionally exports every event to a
// collector and posts selected events to a webhook. Sending never blocks a reply: events queue,
// and past the queue's size the newest are dropped and counted.
type Telemetry struct {
	mu   sync.Mutex
	w    io.Writer
	Tags map[string]any // added to every event, e.g. persona and sensor names
	// HookFormat shapes webhook bodies: "" or "json" (the raw event), "text" ({"text": ...} for Slack,
	// Mattermost, Google Chat and Teams incoming webhooks), "pagerduty" (Events API v2, HookKey as the
	// routing key) or "teams" (an adaptive card for a Teams Workflows webhook).
	HookFormat string
	HookKey    string

	export *sink
	hook   *sink
	hookOn map[string]bool

	recent [][]byte             // the last recentN lines, oldest first, for the admin page
	counts map[string]int       // events logged since start, by name
	act    map[string]*Activity // each adversary's latest moves, by ID, for the admin page

	up   *Telemetry     // With's: the telemetry it logs through
	with map[string]any // and the fields it adds
}

// With is telemetry that logs through t with field k set to v in every event that has none.
func (t *Telemetry) With(k string, v any) *Telemetry {
	if t == nil {
		return nil
	}
	c := &Telemetry{up: t, with: map[string]any{k: v}}
	if t.up != nil {
		c.up = t.up
		for k2, v2 := range t.with {
			if k2 != k {
				c.with[k2] = v2
			}
		}
	}
	return c
}

const recentN = 200

func NewTelemetry(w io.Writer) *Telemetry { return &Telemetry{w: w} }

func (t *Telemetry) Log(event string, f map[string]any) {
	if t == nil {
		return
	}
	if t.up != nil {
		for k, v := range t.with {
			if _, set := f[k]; !set {
				f[k] = v
			}
		}
		t.up.Log(event, f)
		return
	}
	f["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	f["event"] = event
	for k, v := range t.Tags {
		if _, set := f[k]; !set {
			f[k] = v
		}
	}
	line, err := json.Marshal(f)
	if err != nil {
		return
	}
	t.mu.Lock()
	t.w.Write(append(line, '\n'))
	if len(t.recent) == recentN {
		t.recent = t.recent[1:]
	}
	t.recent = append(t.recent, line)
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	t.counts[event]++
	if id, _ := f["adversary"].(string); id != "" {
		t.note(id, event, f)
	}
	t.mu.Unlock()
	t.export.put(line)
	if t.hookOn[event] {
		t.hook.put(hookBody(t.HookFormat, t.HookKey, event, f, line))
	}
}

// Activity is an adversary's latest moves, from its events: the last command it ran and where it
// last did anything.
type Activity struct {
	Cmd    string    `json:"cmd,omitempty"`     // the last command, query or web shell argument it ran
	CmdVia string    `json:"cmd_via,omitempty"` // the event that carried it: ssh_cmd, winrm_command, webshell...
	CmdOn  string    `json:"cmd_on,omitempty"`  // the host it ran on
	CmdAt  time.Time `json:"cmd_at,omitzero"`
	Where  string    `json:"where,omitempty"` // the host or service it last touched
	World  string    `json:"world,omitempty"` // the world inside the maze that was in; "" for the root world
	At     time.Time `json:"at"`
}

// actMax bounds the adversaries Activity is kept for. shortcut: past it, those idle past IdleTTL go,
// then the longest idle; key it on the tracker's sweep if the tracker gets a cap of its own.
const actMax = 1 << 15

// note records event's place and command in adversary id's Activity. Caller holds t.mu.
func (t *Telemetry) note(id, event string, f map[string]any) {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, _ := f[k].(string); v != "" {
				return v
			}
		}
		return ""
	}
	a := t.act[id]
	if a == nil {
		if t.act == nil {
			t.act = map[string]*Activity{}
		}
		if len(t.act) >= actMax {
			old, cut := "", time.Now().Add(-IdleTTL)
			for k, x := range t.act {
				if x.At.Before(cut) {
					delete(t.act, k)
				} else if old == "" || x.At.Before(t.act[old].At) {
					old = k
				}
			}
			if len(t.act) >= actMax {
				delete(t.act, old)
			}
		}
		a = &Activity{}
		t.act[id] = a
	}
	now := time.Now().UTC()
	a.At = now
	if event == "link" { // the merged adversary's moves are this one's now
		if b := t.act[str("merged")]; b != nil && b != a {
			if b.CmdAt.After(a.CmdAt) {
				a.Cmd, a.CmdVia, a.CmdOn, a.CmdAt = b.Cmd, b.CmdVia, b.CmdOn, b.CmdAt
			}
			delete(t.act, str("merged"))
		}
		return
	}
	where := str("host", "vhost", "pod", "service", "listener")
	if where == "" && event == "request" {
		where = "web site"
	}
	if where != "" {
		a.Where, a.World = where, str("world")
	}
	// edr events repeat a command's processes; the command's own event carries what was typed
	if c := str("cmd", "cmdline", "sql", "arg"); c != "" && event != "edr" {
		a.Cmd, a.CmdVia, a.CmdOn, a.CmdAt = truncate(c, 1024), event, where, now
	}
}

// Activity is a copy of adversary id's latest moves; nil if none were logged.
func (t *Telemetry) Activity(id string) *Activity {
	if t == nil {
		return nil
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if a := t.act[id]; a != nil {
		x := *a
		return &x
	}
	return nil
}

// Export sends every event to url as batched NDJSON (application/x-ndjson), with token as a Bearer
// token when set.
func (t *Telemetry) Export(url, token string) error {
	s, err := newSink(url, token, 500, 2*time.Second)
	t.export = s
	return err
}

// summary is an event as one line of text for chat webhooks: "La Brea adversary_detected: ip=... stage=...".
func summary(event string, f map[string]any) string {
	var b strings.Builder
	b.WriteString("La Brea " + event + ":")
	for _, k := range slices.Sorted(maps.Keys(f)) {
		if k != "ts" && k != "event" {
			fmt.Fprintf(&b, " %s=%v", k, f[k])
		}
	}
	return b.String()
}

func hookBody(format, key, event string, f map[string]any, raw []byte) []byte {
	var v any
	switch format {
	case "text":
		v = map[string]string{"text": summary(event, f)}
	case "pagerduty":
		src, _ := f["sensor"].(string)
		if src == "" {
			src = "labrea"
		}
		v = map[string]any{"routing_key": key, "event_action": "trigger", "dedup_key": fmt.Sprintf("labrea-%s-%v", event, f["adversary"]),
			"payload": map[string]any{"summary": truncate(summary(event, f), 1024), "source": src, "severity": "warning",
				"component": "labrea", "class": event, "custom_details": f}}
	case "teams":
		var facts []map[string]string
		for _, k := range slices.Sorted(maps.Keys(f)) {
			if k != "event" {
				facts = append(facts, map[string]string{"title": k, "value": truncate(fmt.Sprint(f[k]), 512)})
			}
		}
		v = map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []any{map[string]any{"type": "TextBlock", "text": "La Brea " + event, "weight": "bolder", "size": "medium"},
					map[string]any{"type": "FactSet", "facts": facts}}}}}}
	default:
		return raw
	}
	b, _ := json.Marshal(v)
	return b
}

// Webhook posts each event named in events to url, one JSON object per POST.
func (t *Telemetry) Webhook(url, token string, events []string) error {
	s, err := newSink(url, token, 1, 0)
	t.hook, t.hookOn = s, map[string]bool{}
	for _, e := range events {
		t.hookOn[e] = true
	}
	return err
}

// SignWebhook makes each webhook POST carry X-Labrea-Timestamp (Unix seconds) and
// X-Labrea-Signature: sha256=hex(HMAC-SHA256(secret, timestamp + "." + body)), so a receiver can
// reject forged or replayed alerts. Call after Webhook.
func (t *Telemetry) SignWebhook(secret string) {
	if t.hook != nil {
		t.hook.secret = []byte(secret)
	}
}

// Spool keeps batches the collector or webhook refused after three tries in dir/export and
// dir/webhook (each up to 256 MiB), and resends them oldest first every 30 s. Call after Export
// and Webhook. Delivery becomes at least once: a batch whose reply was lost is sent again.
func (t *Telemetry) Spool(dir string) error {
	return t.spoolEvery(dir, 30*time.Second)
}

func (t *Telemetry) spoolEvery(dir string, every time.Duration) error {
	for name, s := range map[string]*sink{"export": t.export, "webhook": t.hook} {
		if s == nil {
			continue
		}
		s.spool = filepath.Join(dir, name)
		if err := os.MkdirAll(s.spool, 0o700); err != nil {
			return err
		}
		old, _ := filepath.Glob(filepath.Join(s.spool, "*.*json"))
		for _, n := range old { // left by an earlier run
			if fi, err := os.Stat(n); err == nil {
				s.spooled.Add(fi.Size())
			}
		}
		go s.drain(every)
	}
	return nil
}

// Flush waits up to d for queued events to be sent.
func (t *Telemetry) Flush(d time.Duration) {
	deadline := time.Now().Add(d)
	for _, s := range []*sink{t.export, t.hook} {
		if s != nil {
			s.flush(time.Until(deadline))
		}
	}
}

type sink struct {
	url, token string
	secret     []byte // HMAC key for X-Labrea-Signature; nil sends none
	client     *http.Client
	ch         chan []byte
	batch      int
	every      time.Duration
	pending    atomic.Int64
	Dropped    atomic.Int64
	waits      []time.Duration // before each try
	spool      string          // folder for batches the collector refused; "" drops them
	spooled    atomic.Int64
	seq        atomic.Int64
	mu         sync.Mutex
	over       [][]byte // export lines the full queue spilled, waiting to fill a spool file
}

const sinkQueue = 10000

func newSink(url, token string, batch int, every time.Duration) (*sink, error) {
	c, err := outbound.Client(url, 15*time.Second)
	if err != nil {
		return nil, err
	}
	s := &sink{url: url, token: token, client: c, ch: make(chan []byte, sinkQueue), batch: batch, every: every,
		waits: []time.Duration{0, time.Second, 4 * time.Second}}
	go s.run()
	return s, nil
}

func (s *sink) put(line []byte) {
	if s == nil {
		return
	}
	select {
	case s.ch <- line:
		s.pending.Add(1)
	default:
		if s.spool != "" && s.overflow(line) {
			return
		}
		if s.Dropped.Add(1)%1000 == 1 {
			log.Printf("telemetry: %s is not keeping up; dropping events", s.url)
		}
	}
}

func (s *sink) run() {
	var buf [][]byte
	var tick <-chan time.Time
	if s.every > 0 {
		t := time.NewTicker(s.every)
		defer t.Stop()
		tick = t.C
	}
	send := func() {
		if len(buf) == 0 {
			return
		}
		body := bytes.Join(buf, []byte("\n"))
		ctype := "application/json"
		if s.batch > 1 {
			body, ctype = append(body, '\n'), "application/x-ndjson"
		}
		s.post(body, ctype)
		s.pending.Add(-int64(len(buf)))
		buf = buf[:0]
	}
	for {
		select {
		case line := <-s.ch:
			buf = append(buf, line)
			if len(buf) >= s.batch {
				send()
			}
		case <-tick:
			send()
			s.mu.Lock()
			s.spill()
			s.mu.Unlock()
		}
	}
}

// overflow spools what the full queue cannot hold: a webhook event to a file of its own, export lines
// 500 to a file (the rest at the next tick).
func (s *sink) overflow(line []byte) bool {
	if s.batch <= 1 {
		return s.save(line, "application/json")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over = append(s.over, line); len(s.over) >= 500 {
		s.spill()
	}
	return true
}

// spill writes the overflow lines as one spool file. Caller holds s.mu.
func (s *sink) spill() {
	if len(s.over) == 0 {
		return
	}
	if !s.save(append(bytes.Join(s.over, []byte("\n")), '\n'), "application/x-ndjson") {
		s.Dropped.Add(int64(len(s.over)))
	}
	s.over = nil
}

// post tries three times with backoff, then spools the batch (Spool) or drops it.
func (s *sink) post(body []byte, ctype string) {
	var last error
	for _, wait := range s.waits {
		time.Sleep(wait)
		if last = s.send(body, ctype); last == nil {
			return
		}
	}
	if s.spool != "" && s.save(body, ctype) {
		log.Printf("telemetry: %s: %v; batch spooled", s.url, last)
		return
	}
	s.Dropped.Add(int64(bytes.Count(body, []byte("\n")) + 1))
	log.Printf("telemetry: %s: %v; batch dropped", s.url, last)
}

func (s *sink) send(body []byte, ctype string) error {
	req, _ := http.NewRequest("POST", s.url, bytes.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "labrea-telemetry")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if len(s.secret) > 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		m := hmac.New(sha256.New, s.secret)
		m.Write([]byte(ts + "."))
		m.Write(body)
		req.Header.Set("X-Labrea-Timestamp", ts)
		req.Header.Set("X-Labrea-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// spoolMax bounds each sink's spool folder; past it batches are dropped as before.
const spoolMax = 256 << 20

var spoolExt = map[string]string{"application/x-ndjson": ".ndjson", "application/json": ".json"}

// save writes a batch the collector refused into the spool folder, oldest first by name.
func (s *sink) save(body []byte, ctype string) bool {
	if s.spooled.Load()+int64(len(body)) > spoolMax {
		return false
	}
	name := filepath.Join(s.spool, fmt.Sprintf("%020d-%09d%s", time.Now().UnixNano(), s.seq.Add(1), spoolExt[ctype])) // the count keeps same-instant names apart
	if err := os.WriteFile(name, body, 0o600); err != nil {
		log.Printf("telemetry: spool: %v", err)
		return false
	}
	s.spooled.Add(int64(len(body)))
	return true
}

// drain resends spooled batches oldest first every interval, stopping at the first failure.
func (s *sink) drain(every time.Duration) {
	for range time.Tick(every) {
		names, _ := filepath.Glob(filepath.Join(s.spool, "*.*json")) // sorted: names are zero-padded times
		for _, n := range names {
			body, err := os.ReadFile(n)
			if err != nil {
				continue
			}
			ctype := "application/json"
			if strings.HasSuffix(n, ".ndjson") {
				ctype = "application/x-ndjson"
			}
			if s.send(body, ctype) != nil {
				break
			}
			os.Remove(n)
			s.spooled.Add(-int64(len(body)))
		}
	}
}

func (s *sink) flush(d time.Duration) {
	end := time.Now().Add(d)
	for s.pending.Load() > 0 && time.Now().Before(end) {
		time.Sleep(50 * time.Millisecond)
	}
}

// Hash is used for credentials attackers bring, which may be real third-party credentials.
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Recent returns the last logged lines, oldest first, and the count of each event since start.
func (t *Telemetry) Recent() ([]json.RawMessage, map[string]int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := make([]json.RawMessage, len(t.recent))
	for i, l := range t.recent {
		r[i] = l
	}
	return r, maps.Clone(t.counts)
}
