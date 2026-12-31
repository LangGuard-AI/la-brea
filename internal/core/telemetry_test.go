package core

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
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

// TestActivityPath: each place an adversary reaches is one hop, keyed by world and name in lower
// case, with the move that first reached it; the path keeps the way in and the latest.
func TestActivityPath(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	w1 := tel.With("world", "w1")
	const id = "a1"
	tel.Log("request", map[string]any{"adversary": id, "listener": ""})
	tel.Log("webshell", map[string]any{"adversary": id, "host": "BWP-WEB01"})
	tel.Log("edr", map[string]any{"adversary": id, "host": "bwp-web01"})
	tel.Log("listener", map[string]any{"adversary": id, "service": "ssh", "host": "bwp-db01", "user": "app", "result": "ok"})
	tel.Log("ssh_hop", map[string]any{"adversary": id, "from": "bwp-db01", "host": "bwp-git05"})
	w1.Log("ssh_hop", map[string]any{"adversary": id, "from": "bwp-db01", "host": "bwp-git05"}) // the same name in another world
	w1.Log("world_enter", map[string]any{"adversary": id, "parent": "", "story": "subsidiary", "depth": 1, "via": "ssh"})
	w1.Reached(id, "w1", "PAY-SQL-PRD07", "bwp-db01")
	w1.Log("maze", map[string]any{"adversary": id, "host": "PAY-SQL-PRD07"})
	tel.Log("ssh_forward", map[string]any{"adversary": id, "from": "bwp-fe-dev01", "target": "localhost", "host": "bwp-fe-dev01"})
	tel.Reached("nobody", "", "BWP-FS01", "bwp-web01") // an adversary that logged nothing: nothing kept
	hops, cut, ok := tel.Path(id)
	want := []string{
		"/web site/site//request/1",
		"/bwp-web01/host//webshell/2",
		"/ssh/service//listener/1",
		"/bwp-db01/host/ssh/listener/1",
		"/bwp-git05/host/bwp-db01/ssh_hop/1",
		"w1/bwp-git05/host/bwp-db01/ssh_hop/1",
		"/w1/world//world_enter/1",
		"w1/bwp-db01/host//run/1",
		"w1/pay-sql-prd07/host/bwp-db01/reach/2",
		"/bwp-fe-dev01/host//ssh_forward/1",
	}
	var got []string
	for _, h := range hops {
		got = append(got, fmt.Sprintf("%s/%s/%s/%s/%s/%d", h.World, h.Node, h.Kind, h.From, h.Via, h.N))
	}
	if !ok || cut != 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("path (%v, cut %d):\n%s", ok, cut, strings.Join(got, "\n"))
	}
	if _, _, ok := tel.Path("nobody"); ok {
		t.Fatal("a path for an adversary that logged nothing")
	}
	hops[0].Node = "changed"
	if again, _, _ := tel.Path(id); again[0].Node != "web site" {
		t.Fatal("Path gave the store, not a copy")
	}
	if b, _ := json.Marshal(tel.Activity(id)); strings.Contains(string(b), "path") || strings.Contains(string(b), "hops") {
		t.Fatalf("the path is in the status list: %s", b)
	}
	// 40 more hosts: the way in stays first, then the latest 31
	tel.Log("request", map[string]any{"adversary": "a2", "listener": ""})
	for i := range 40 {
		tel.Log("ssh_cmd", map[string]any{"adversary": "a2", "host": fmt.Sprintf("host%02d.corp.example", i)})
	}
	hops, cut, _ = tel.Path("a2")
	if len(hops) != pathMax || cut != 9 || hops[0].Node != "web site" || hops[1].Node != "host09" || hops[31].Node != "host39" {
		t.Fatalf("%d hops, cut %d: %v ... %v", len(hops), cut, hops[:2], hops[len(hops)-1])
	}
}

// TestActivityPathLink: a link joins both adversaries' paths, and takes the merged one's place if
// it moved last.
func TestActivityPathLink(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	step := func() { time.Sleep(2 * time.Millisecond) } // distinct times
	tel.Log("listener", map[string]any{"adversary": "b", "service": "ssh", "host": "bwp-db01", "user": "app", "result": "ok"})
	step()
	tel.Log("request", map[string]any{"adversary": "a", "listener": ""})
	step()
	tel.Log("webshell", map[string]any{"adversary": "a", "host": "BWP-DB01"})
	step()
	tel.Log("ssh_cmd", map[string]any{"adversary": "b", "host": "bwp-db01", "cmd": "id"})
	step()
	tel.Log("link", map[string]any{"adversary": "a", "merged": "b"})
	hops, _, _ := tel.Path("a")
	var got []string
	for _, h := range hops {
		got = append(got, fmt.Sprintf("%s/%s/%s/%d", h.Node, h.From, h.Via, h.N))
	}
	if want := "ssh//listener/1 bwp-db01/ssh/listener/3 web site//request/1"; strings.Join(got, " ") != want {
		t.Fatalf("merged path %v, want %s", got, want)
	}
	if tel.Activity("b") != nil {
		t.Fatal("the merged adversary's activity is kept")
	}
	if x := tel.Activity("a"); x.Where != "bwp-db01" || x.kind != "host" {
		t.Fatalf("where %q (%s), want b's later bwp-db01", x.Where, x.kind)
	}
	tel.Log("link", map[string]any{"adversary": "c", "merged": "a"}) // c has done nothing of its own
	if x := tel.Activity("c"); x.Where != "bwp-db01" || x.kind != "host" {
		t.Fatalf("a new owner's where %q", x.Where)
	}
	if hops, _, _ := tel.Path("c"); len(hops) != 3 {
		t.Fatalf("c's path %v", hops)
	}
}

// TestActivityRecent: an adversary's last five actions, oldest first, as what it did; noise and
// La Brea's own events are not actions, and a credential shows no password.
func TestActivityRecent(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	long := strings.Repeat("é", 200) // 400 bytes
	for _, e := range []struct {
		ev string
		f  map[string]any
	}{
		{"request", map[string]any{"method": "GET", "uri": "/old"}},
		{"dns_query", map[string]any{"name": "x"}},
		{"listener", map[string]any{"service": "smb", "ip": "192.0.2.1"}}, // a bare connection
		{"cred_tried", map[string]any{"realm": "ssh", "user": "u", "password": "Tr1ed-pass", "ok": false}},
		{"ssh_cmd", map[string]any{"host": "bwp-db01", "cmd": long}},
		{"edr", map[string]any{"host": "bwp-db01", "cmdline": "/bin/sh"}},
		{"cred_issued", map[string]any{"realm": "ssh", "user": "u", "secret": "s3cret"}},
		{"file_rename", map[string]any{"service": "smb", "path": `a.txt`, "to": `b.txt`}},
		{"request", map[string]any{"method": "POST", "uri": "/x"}},
	} {
		e.f["adversary"] = "a"
		tel.Log(e.ev, e.f)
	}
	tel.With("world", "w1").Log("webshell", map[string]any{"adversary": "b", "host": "bwp-web01", "arg": "whoami"})
	tel.Log("link", map[string]any{"adversary": "a", "merged": "b"})
	x := tel.Activity("a")
	var got []string
	for _, r := range x.Recent {
		got = append(got, r.Event+"|"+r.Where+"|"+r.World)
	}
	if want := "cred_tried|| ssh_cmd|bwp-db01| file_rename|smb| request|web site| webshell|bwp-web01|w1"; strings.Join(got, " ") != want {
		t.Fatalf("recent %v, want %s", got, want)
	}
	if w := x.Recent[0].What; w != "ssh logon failed" {
		t.Fatalf("cred_tried shows %q", w)
	}
	if w := x.Recent[1].What; len(w) > whatMax || len(w) < whatMax-1 || !utf8.ValidString(w) {
		t.Fatalf("a long command shows %d bytes, valid %v", len(w), utf8.ValidString(w))
	}
	if x.Recent[2].What != "a.txt -> b.txt" || x.Recent[3].What != "POST /x" || x.Recent[4].What != "whoami" {
		t.Fatalf("what: %+v", x.Recent)
	}
	b, _ := json.Marshal(x)
	if strings.Contains(string(b), "Tr1ed-pass") || strings.Contains(string(b), "s3cret") {
		t.Fatalf("a credential in the actions: %s", b)
	}
	x.Recent[0].What = "changed"
	if tel.Activity("a").Recent[0].What == "changed" {
		t.Fatal("Activity gave the store's actions, not a copy")
	}
}

// TestActivityCloudSide: a cloud event is a side record of another event. It names no place; the
// probe a listener's connection records and the record a logon or LDAP search adds after its own
// event are no second action. A shell run's cloud call is an action.
func TestActivityCloudSide(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	for _, e := range []struct {
		ev string
		f  map[string]any
	}{
		{"request", map[string]any{"method": "GET", "uri": "/"}},
		{"listener", map[string]any{"service": "smb", "ip": "192.0.2.1"}}, // a scanner's connect, as logon logs it
		{"cloud", map[string]any{"service": "ad", "class": "probe", "call": "smb"}},
		{"listener", map[string]any{"service": "smb", "ip": "192.0.2.1", "user": "it", "result": "ok"}},
		{"cloud", map[string]any{"service": "ad", "class": "lateral", "principal": "it", "call": "smb"}},
		{"ldap_search", map[string]any{"user": "it", "filter": "(objectClass=user)"}},
		{"cloud", map[string]any{"service": "ad", "class": "discover", "principal": "it", "call": "ldap (objectClass=user)"}},
		{"cloud", map[string]any{"service": "azure", "class": "discover", "call": "GET management.azure.com/subscriptions"}},
	} {
		e.f["adversary"] = "a"
		tel.Log(e.ev, e.f)
	}
	x := tel.Activity("a")
	var got []string
	for _, r := range x.Recent {
		got = append(got, r.Event+"|"+r.Where)
	}
	if want := "request|web site listener|smb ldap_search| cloud|"; strings.Join(got, " ") != want {
		t.Fatalf("recent %v, want %s", got, want)
	}
	hops, _, _ := tel.Path("a")
	if x.Where != "smb" || len(hops) != 2 || hops[1].Node != "smb" {
		t.Fatalf("where %q, path %+v: a cloud service is no place", x.Where, hops)
	}
}

// TestActivityADAttacks: the AD record that names an attack is the only event that says what was
// done, so it is an action even right after a logon; the records that repeat a logon or a share
// connection are not. The events come in adnet.go's and smbshare.go's order.
func TestActivityADAttacks(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	for _, e := range []struct {
		ev string
		f  map[string]any
	}{
		{"listener", map[string]any{"service": "smb", "user": "it", "result": "ok"}},
		{"cloud", map[string]any{"service": "ad", "class": "lateral", "call": "smb"}},
		{"listener", map[string]any{"service": "smb", "host": "bwp-fs01", "path": `\\BWP-FS01\c$`, "user": "it"}}, // a tree connect
		{"cloud", map[string]any{"service": "ad", "class": "lateral", "call": `smb \\bwp-fs01\c$`}},
		{"cloud", map[string]any{"service": "ad", "class": "golden", "call": "golden ticket"}}, // tgs logs it before its logon
		{"listener", map[string]any{"service": "kerberos", "user": "administrator", "result": "ok"}},
		{"cloud", map[string]any{"service": "ad", "class": "lateral", "call": "kerberos"}},
		{"listener", map[string]any{"service": "kerberos", "user": "it", "result": "ok"}},
		{"cloud", map[string]any{"service": "ad", "class": "lateral", "call": "kerberos"}},
		{"cloud", map[string]any{"service": "ad", "class": "kerberoast", "call": "kerberoast http/bwp-web01"}},
	} {
		e.f["adversary"] = "a"
		tel.Log(e.ev, e.f)
	}
	var got []string
	for _, r := range tel.Activity("a").Recent {
		got = append(got, r.Event+"|"+r.What)
	}
	if want := `listener|\\BWP-FS01\c$ cloud|golden ticket listener|administrator listener|it cloud|kerberoast http/bwp-web01`; strings.Join(got, " ") != want {
		t.Fatalf("recent %q, want %s", got, want)
	}
}

// TestActivityKeepsNoEventStrings: the last actions and the path keep copies of what they cut from
// an event: a 32 KiB URI or Host header would otherwise stay in memory behind each one.
func TestActivityKeepsNoEventStrings(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for i := range 300 {
		for range 6 {
			tel.Log("request", map[string]any{"adversary": fmt.Sprint("a", i), "method": "GET", "uri": "/" + strings.Repeat("A", 32<<10),
				"vhost": strings.Repeat("h", 32<<10)[:200]}) // cut as server.go cuts a Host header
		}
	}
	// the last 200 events' lines (about 7 MiB) are kept on purpose; the 300 adversaries should add little
	if grew := int64(heap()) - int64(before); grew > 20<<20 {
		t.Fatalf("300 adversaries keep %d MiB", grew>>20)
	}
	runtime.KeepAlive(tel)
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

// TestActivityExportImport: an adversary's activity goes through tracker.jsonl as it was, and an
// import past actMax adversaries is dropped.
func TestActivityExportImport(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaa"
	tel := NewTelemetry(io.Discard)
	tel.Log("ssh_cmd", map[string]any{"adversary": id, "host": "db01", "cmd": "id"})
	tel.Log("cred_tried", credEvent(id, "ssh", "root", "toor", false))
	for i := range pathMax + 5 {
		tel.Reached(id, "", fmt.Sprintf("host%02d", i), "db01")
	}
	exp := tel.ExportActivity([]string{id, "nobody"})
	if len(exp) != 1 {
		t.Fatalf("exported %v", exp)
	}
	b, _ := json.Marshal(exp) // as the file holds it
	var back map[string]*actRec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	tel2 := NewTelemetry(io.Discard)
	tel2.ImportActivity(id, back[id])
	j := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if j(tel2.Activity(id)) != j(tel.Activity(id)) {
		t.Fatalf("activity %s, was %s", j(tel2.Activity(id)), j(tel.Activity(id)))
	}
	h1, cut1, _ := tel.Path(id)
	h2, cut2, _ := tel2.Path(id)
	if j(h1) != j(h2) || cut1 != cut2 || cut1 == 0 {
		t.Fatalf("path %d cut %d, was %d cut %d", len(h2), cut2, len(h1), cut1)
	}
	if c := tel2.Creds(id); j(c) != j(tel.Creds(id)) || len(c) != 1 || c[0].Password != "toor" {
		t.Fatalf("creds %s, was %s", j(c), j(tel.Creds(id)))
	}
	for i := range actMax {
		tel2.ImportActivity(fmt.Sprintf("x%d", i), &actRec{Cmd: "x"})
	}
	if tel2.Activity(fmt.Sprintf("x%d", actMax-1)) != nil || tel2.Activity(id) == nil {
		t.Fatal("imported past actMax")
	}
}

func TestClusterEventsNotActions(t *testing.T) {
	tr, buf, clk := trackTracker(t)
	tr.Resolve(nil, "ua:one|198.51.100.7")
	clk.add(time.Second)
	b, _ := tr.Resolve(nil, "ua:two|198.51.100.7")
	if len(buf.events("cluster_link")) != 1 {
		t.Fatal("no cluster_link")
	}
	if act := tr.tel.Activity(b.ID); act != nil {
		for _, r := range act.Recent {
			if r.Event == "cluster_link" {
				t.Fatal("cluster_link is an action")
			}
		}
	}
	for _, e := range []string{"cluster_link", "cluster_shared", "tracker_load"} {
		if !notActions[e] {
			t.Errorf("%s is an action", e)
		}
	}
}

// TestAnnotateNoLockOnTracker: the tracker logs under its lock and the annotate hook runs inside
// Log; the hook must never take the tracker's lock. Run with -race.
func TestAnnotateNoLockOnTracker(t *testing.T) {
	tr, _, _ := trackTracker(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for w := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 200 {
					a, _ := tr.Resolve(nil, fmt.Sprintf("ua:w%d-%d|198.51.100.%d", w, i%20, w+1)) // adversary_new, cluster_link
					tr.tel.Log("probe", map[string]any{"adversary": a.ID})
					if i%50 == 0 {
						tr.Sweep()
					}
				}
			}()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock between the tracker and the telemetry hook")
	}
}

func TestCountsExportImport(t *testing.T) {
	tel := NewTelemetry(io.Discard)
	tel.Log("ssh_cmd", map[string]any{})
	tel.Log("ssh_cmd", map[string]any{})
	tel.Log("probe", map[string]any{"operator": true})
	r, gen := tel.ExportCounts()
	if r.T != "cnt" || r.Counts["ssh_cmd"] != 2 || r.Counts["probe"] != 0 || r.Op["probe"] != 1 || gen != 3 || r.Since.IsZero() || !r.Since.Equal(tel.CountsSince()) {
		t.Fatalf("exported %+v, gen %d", r, gen)
	}
	b, _ := json.Marshal(r) // as the file holds it
	var back cntRec
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	back.Since = back.Since.Add(-48 * time.Hour)
	back.Counts["neg"], back.Counts[strings.Repeat("x", actStrMax+1)] = -4, 1
	tel2 := NewTelemetry(io.Discard)
	tel2.Log("ssh_cmd", map[string]any{}) // counted before the import: added to
	tel2.ImportCounts(&back)
	if _, c := tel2.Recent(); len(c) != 1 || c["ssh_cmd"] != 3 {
		t.Fatalf("counts %v", c)
	}
	if oc := tel2.OperatorCounts(); len(oc) != 1 || oc["probe"] != 1 { // the operator's apart
		t.Fatalf("operator counts %v", oc)
	}
	if !tel2.CountsSince().Equal(back.Since) {
		t.Fatalf("since %v, want %v", tel2.CountsSince(), back.Since)
	}
	tel2.ImportCounts(&cntRec{Since: time.Now().Add(time.Hour)}) // a later start does not move it
	if !tel2.CountsSince().Equal(back.Since) {
		t.Fatalf("since moved to %v", tel2.CountsSince())
	}
	big := &cntRec{Counts: map[string]int{}}
	for i := range trackerMapMax + 10 {
		big.Counts[fmt.Sprint("e", i)] = 1
	}
	tel3 := NewTelemetry(io.Discard)
	tel3.ImportCounts(big)
	if _, c := tel3.Recent(); len(c) != trackerMapMax {
		t.Fatalf("imported %d names", len(c))
	}
}
