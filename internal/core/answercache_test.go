package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"labrea/internal/model"
	"labrea/internal/shell"
)

// answerModel is a model provider that gives each call its own answer, "answer-N", so a test can
// tell one call's answer from another's. reply, when set, gives the stdout for a unit instead ("" is
// an HTTP 503).
func answerModel(t *testing.T, reply func(unit string, n int32) string) (string, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		n := calls.Add(1)
		out := fmt.Sprintf("answer-%d\n", n)
		if reply != nil {
			if out = reply(body.Messages[len(body.Messages)-1].Content, n); out == "" {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
		}
		content, _ := json.Marshal(map[string]any{"stdout": out, "exit": 0})
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": string(content)}}},
			"usage": map[string]any{"total_tokens": 10}})
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", calls
}

// answerServer is a server with no persona that asks the model at url.
func answerServer(t *testing.T, url string, log *lockedBuf) *Server {
	t.Helper()
	s := &Server{T: NewTracker(DefaultBudget, nil), Tel: NewTelemetry(log)}
	var err error
	if s.Model, err = model.New(url, "any-model", "k"); err != nil {
		t.Fatal(err)
	}
	return s
}

// stubModel is a host's model that sends the unit as the prompt and takes the reply's JSON as is.
func stubModel(host, user, cwd string) hostModel {
	return hostModel{
		prompt: func(u string) (string, string, bool) { return "system", u, true },
		parse: func(u, reply string) (shell.Answer, bool) {
			var a shell.Answer
			return a, json.Unmarshal([]byte(reply), &a) == nil
		},
		host: host, user: user, cwd: cwd,
	}
}

// spend is a's model calls and tokens.
func spend(s *Server, a *Adversary) (int, int) {
	s.T.mu.Lock()
	defer s.T.mu.Unlock()
	a = root(a)
	return a.modelCalls, a.modelTokens
}

// Two bots on one host running one command print the same answer, made by one model call: the
// second costs no budget and logs model_shared. The host's name is not case-sensitive. Another user
// or working directory gets its own answer. A shared answer comes even when the budget is spent, and
// is not one of the request's fallbackCalls.
func TestSharedAnswerOneCall(t *testing.T) {
	url, calls := answerModel(t, nil)
	log := &lockedBuf{}
	s := answerServer(t, url, log)
	ctx := t.Context()
	bot := func(ip string) *Adversary {
		a, _ := s.T.Resolve(nil, "ssh|"+ip)
		return a
	}
	unit := "dmidecode -s system-uuid"
	ask := func(a *Adversary, m hostModel, units ...string) string {
		t.Helper()
		if !s.fallback(ctx, a, m.host, units, m) {
			t.Fatalf("%s %v: no answer", a.ID, units)
		}
		return a.Overlay.Answers(m.host)[units[0]].Stdout
	}
	root := stubModel("rsp-db01", "root", "/root")
	a, b := bot("198.51.100.10"), bot("198.51.100.11")
	first := ask(a, root, unit)
	if got := ask(b, root, unit); first != "answer-1\n" || got != first || calls.Load() != 1 {
		t.Fatalf("a %q, b %q, %d model calls", first, got, calls.Load())
	}
	if n, tok := spend(s, b); n != 0 || tok != 0 {
		t.Errorf("b spent %d calls, %d tokens", n, tok)
	}
	ev := eventsNamed(log, "model_shared")
	if len(ev) != 1 || ev[0]["adversary"] != b.ID || ev[0]["unit"] != unit || ev[0]["kind"] != nil {
		t.Errorf("model_shared: %v", ev)
	}
	if len(eventsNamed(log, "model")) != 1 {
		t.Errorf("model events: %v", eventsNamed(log, "model"))
	}
	if got := ask(bot("198.51.100.12"), stubModel("RSP-DB01", "root", "/root"), unit); got != first || calls.Load() != 1 {
		t.Errorf("host name in upper case: %q, %d model calls", got, calls.Load())
	}
	if got := ask(bot("198.51.100.13"), stubModel("rsp-db01", "postgres", "/root"), unit); got == first || calls.Load() != 2 {
		t.Errorf("postgres: %q, %d model calls", got, calls.Load())
	}
	if got := ask(bot("198.51.100.14"), stubModel("rsp-db01", "root", "/tmp"), unit); got == first || calls.Load() != 3 {
		t.Errorf("in /tmp: %q, %d model calls", got, calls.Load())
	}
	// One request: a shared answer and three new units, all answered with three calls.
	c := bot("198.51.100.15")
	ask(c, root, unit, "n1", "n2", "n3")
	if got := c.Overlay.Answers("rsp-db01"); len(got) != 4 || got[unit].Stdout != first || calls.Load() != 6 {
		t.Errorf("shared with three new: %v, %d model calls", got, calls.Load())
	}
	s.T.budget.ModelCalls = 0 // every budget spent
	if got := ask(bot("198.51.100.16"), root, unit); got != first || calls.Load() != 6 {
		t.Errorf("budget spent: %q, %d model calls", got, calls.Load())
	}
}

// Only accepted answers are shared: a call that got no reply, or a reply the checks dropped, leaves
// nothing, and the next session asks itself.
func TestSharedAnswerNotOnFailure(t *testing.T) {
	url, calls := answerModel(t, func(unit string, n int32) string {
		if unit == "flaky" && n == 1 {
			return ""
		}
		return fmt.Sprintf("answer-%d\n", n)
	})
	s := answerServer(t, url, &lockedBuf{})
	m := stubModel("web01", "root", "/root")
	parse := m.parse
	m.parse = func(u, reply string) (shell.Answer, bool) {
		if u == "rejected" {
			return shell.Answer{}, false
		}
		return parse(u, reply)
	}
	ask := func(ip, unit string) bool {
		a, _ := s.T.Resolve(nil, "ssh|"+ip)
		return s.fallback(t.Context(), a, "web01", []string{unit}, m)
	}
	if ask("198.51.100.20", "flaky") || !ask("198.51.100.21", "flaky") || calls.Load() != 2 {
		t.Fatalf("flaky: %d model calls", calls.Load())
	}
	if !ask("198.51.100.22", "flaky") || calls.Load() != 2 {
		t.Errorf("flaky once answered: %d model calls", calls.Load())
	}
	if ask("198.51.100.23", "rejected") || ask("198.51.100.24", "rejected") || calls.Load() != 4 {
		t.Errorf("rejected: %d model calls", calls.Load())
	}
	if n := s.SharedAnswers().Len(); n != 1 {
		t.Errorf("%d answers kept", n)
	}
}

// What only one session has stays in that session: a unit naming a file it wrote on the host
// (whole, or relative to its folder), an answer holding its address, a secret issued to it or the
// name of a file it made. Another session's answer for the same unit is shared.
func TestSharedAnswerPrivate(t *testing.T) {
	var secret string
	url, calls := answerModel(t, func(unit string, n int32) string {
		switch unit {
		case "who-ip":
			return "root pts/0 198.51.100.30\n"
		case "cat-key":
			return secret + "\n"
		case "find-made":
			return "/var/tmp/kdevtmpfsi\n"
		}
		return fmt.Sprintf("answer-%d\n", n)
	})
	s := answerServer(t, url, &lockedBuf{})
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.30")
	secret = s.T.Issue(a, "ssh", "deploy")
	a.Overlay.PutFiles("web01", map[string]shell.Change{
		"/tmp/x.sh":           {Data: "id\n", Meta: "0644 root root", Mtime: 1},
		"/var/tmp/kdevtmpfsi": {Data: "\x7fELF", Meta: "0755 root root", Mtime: 1},
		"/tmp":                {Dir: true}, // a folder whose time changed names nothing
	})
	n := 0
	bot := func() *Adversary {
		n++
		b, _ := s.T.Resolve(nil, fmt.Sprintf("ssh|198.51.100.%d", 40+n))
		return b
	}
	for _, tc := range []struct{ name, cwd, unit string }{
		{"path", "/root", "python3 /tmp/x.sh"},
		{"relative path", "/tmp", "python3 x.sh"},
		{"address", "/root", "who-ip"},
		{"secret", "/root", "cat-key"},
		{"made file", "/root", "find-made"},
	} {
		m := stubModel("web01", "root", tc.cwd)
		before := calls.Load()
		if !s.fallback(t.Context(), a, "web01", []string{tc.unit}, m) {
			t.Fatalf("%s: a got no answer", tc.name)
		}
		b := bot()
		if !s.fallback(t.Context(), b, "web01", []string{tc.unit}, m) || calls.Load() != before+2 {
			t.Errorf("%s: a's answer was shared (%d model calls)", tc.name, calls.Load()-before)
		}
		if tc.name == "address" || tc.name == "secret" {
			continue // b's answer holds another session's address or a secret too
		}
		if c := bot(); !s.fallback(t.Context(), c, "web01", []string{tc.unit}, m) || calls.Load() != before+2 ||
			c.Overlay.Answers("web01")[tc.unit].Stdout != b.Overlay.Answers("web01")[tc.unit].Stdout {
			t.Errorf("%s: b's answer was not shared (%d model calls)", tc.name, calls.Load()-before)
		}
	}
	// a unit that does not name a's files is shared from a
	m := stubModel("web01", "root", "/root")
	if !s.fallback(t.Context(), a, "web01", []string{"lsattr -d /root"}, m) || !s.fallback(t.Context(), bot(), "web01", []string{"lsattr -d /root"}, m) ||
		calls.Load() != 11 {
		t.Errorf("a plain unit: %d model calls", calls.Load())
	}
}

// Single flight: a second session that asks a unit while the first is asking it waits for that
// call, then prints its answer: one model call, and the second spends nothing.
func TestSharedAnswerSingleFlight(t *testing.T) {
	started, release := make(chan struct{}, 2), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	url, calls := answerModel(t, func(unit string, n int32) string {
		started <- struct{}{}
		<-release
		return fmt.Sprintf("answer-%d\n", n)
	})
	t.Cleanup(free) // a failed test does not leave the handler waiting
	s := answerServer(t, url, &lockedBuf{})
	m := stubModel("web01", "root", "/root")
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.50")
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.51")
	done := make(chan bool, 2)
	go func() { done <- s.fallback(t.Context(), a, "web01", []string{"slow"}, m) }()
	<-started
	go func() { done <- s.fallback(t.Context(), b, "web01", []string{"slow"}, m) }()
	sh := s.SharedAnswers()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		sh.mu.Lock()
		w := int32(0)
		for _, f := range sh.flight {
			w += f.waiters.Load()
		}
		sh.mu.Unlock()
		if w == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("b never waited for a's call")
		}
	}
	free()
	if !<-done || !<-done {
		t.Fatal("no answer")
	}
	ga, gb := a.Overlay.Answers("web01")["slow"].Stdout, b.Overlay.Answers("web01")["slow"].Stdout
	if calls.Load() != 1 || ga != "answer-1\n" || gb != ga {
		t.Errorf("a %q, b %q, %d model calls", ga, gb, calls.Load())
	}
	if n, _ := spend(s, b); n != 0 {
		t.Errorf("b spent %d calls", n)
	}
}

// The answers saved are the answers loaded, in the same order, in a file only La Brea's user reads.
// A broken line and one of another fingerprint are skipped, and another fingerprint loads none.
// Through a server: an answer made before a restart is printed after it with no model call.
func TestSharedAnswersSaveLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "answers.jsonl")
	c := newAnswerCache("fp-1")
	c.Load(p)
	recs := []*answerRec{
		{FP: "fp-1", Host: "rsp-db01", As: "root", Cwd: "/root", Unit: "dmidecode -s system-uuid", Stdout: "4c4c4544\n"},
		{FP: "fp-1", Host: "rsp-db01", As: "root", Cwd: "/tmp", Unit: "tar xzf a.tgz" + shell.StdinSep + "x", Stdout: "", Exit: 2,
			Files: map[string]shell.Change{"/tmp/a": {Meta: "0644 root root", Mtime: 1767225600}}},
		{FP: "fp-1", World: "w1", Host: "bwp-web01", As: `iis apppool\bwpay`, Cwd: `c:\windows\system32\inetsrv`, Unit: "\x00program: {\"sha256\":\"ab\"}",
			Stdout: "[*] done\n", Writes: map[string]string{`C:\Users\Public\system.txt`: "token ok\n"}},
	}
	for _, r := range recs {
		c.add(r)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{broken\n" + `{"fp":"fp-2","host":"x","as":"root","cwd":"/","unit":"id","stdout":"uid=0"}` + "\n")
	f.Close()
	d := newAnswerCache("fp-1")
	if n, skipped := d.Load(p); n != 3 || skipped != 2 {
		t.Fatalf("loaded %d, skipped %d", n, skipped)
	}
	order := func(c *AnswerCache) (out []string) {
		for e := c.lru.Front(); e != nil; e = e.Next() {
			out = append(out, e.Value.(*answerEntry).rec.Unit)
		}
		return out
	}
	if !reflect.DeepEqual(order(c), order(d)) {
		t.Errorf("order: %q, then %q", order(c), order(d))
	}
	for _, r := range recs {
		if got, ok := d.get(r.key()); !ok || !reflect.DeepEqual(got, r) {
			t.Errorf("%q: %+v", r.Unit, got)
		}
	}
	if n, _ := newAnswerCache("fp-2").Load(p); n != 1 {
		t.Errorf("another fingerprint loaded %d", n)
	}

	url, calls := answerModel(t, nil)
	sp := filepath.Join(dir, "server.jsonl")
	m := stubModel("rsp-db01", "root", "/root")
	s1 := answerServer(t, url, &lockedBuf{})
	s1.SharedAnswers().Load(sp)
	a, _ := s1.T.Resolve(nil, "ssh|198.51.100.60")
	if !s1.fallback(t.Context(), a, "rsp-db01", []string{"lscpu"}, m) || s1.SharedAnswers().Save() != nil {
		t.Fatal("s1: no answer or no save")
	}
	s2 := answerServer(t, url, &lockedBuf{})
	s2.SharedAnswers().Load(sp)
	b, _ := s2.T.Resolve(nil, "ssh|198.51.100.61")
	if !s2.fallback(t.Context(), b, "rsp-db01", []string{"lscpu"}, m) || calls.Load() != 1 ||
		b.Overlay.Answers("rsp-db01")["lscpu"].Stdout != a.Overlay.Answers("rsp-db01")["lscpu"].Stdout {
		t.Errorf("after the restart: %q, %d model calls", b.Overlay.Answers("rsp-db01")["lscpu"].Stdout, calls.Load())
	}
}

// The cache keeps at most answerMax answers and answerBytesMax of text, and drops the least
// recently used first. An answer over answerEntryMax is not kept.
func TestSharedAnswersBounds(t *testing.T) {
	oldMax, oldBytes := answerMax, answerBytesMax
	t.Cleanup(func() { answerMax, answerBytesMax = oldMax, oldBytes })
	answerMax = 3
	c := newAnswerCache("fp")
	rec := func(unit string, size int) *answerRec {
		return &answerRec{FP: "fp", Host: "h", Unit: unit, Stdout: strings.Repeat("x", size)}
	}
	for _, u := range []string{"u1", "u2", "u3"} {
		c.add(rec(u, 10))
	}
	c.get(rec("u1", 0).key()) // u1 used: u2 is now the least recently used
	c.add(rec("u4", 10))
	if _, ok := c.get(rec("u2", 0).key()); ok || c.Len() != 3 {
		t.Errorf("past answerMax: %d kept, u2 there %v", c.Len(), ok)
	}
	answerMax, answerBytesMax = 100, 2*rec("v1", 100).size()+10
	c = newAnswerCache("fp")
	c.add(rec("v1", 100))
	c.add(rec("v2", 100))
	c.add(rec("v3", 100))
	if _, ok := c.get(rec("v1", 0).key()); ok || c.Len() != 2 || c.bytes > answerBytesMax {
		t.Errorf("past answerBytesMax: %d kept, %d bytes", c.Len(), c.bytes)
	}
	if c.add(rec("big", answerEntryMax+1)); c.Len() != 2 {
		t.Errorf("an answer over answerEntryMax was kept")
	}
}
