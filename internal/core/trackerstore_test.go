package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// trackFile writes lines (JSON values) as a tracker.jsonl.
func trackFile(t *testing.T, path string, lines ...any) {
	t.Helper()
	var b strings.Builder
	for _, l := range lines {
		if s, ok := l.(string); ok {
			b.WriteString(s + "\n")
			continue
		}
		j, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(j, '\n'))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func trackHeader(saved time.Time) map[string]any {
	return map[string]any{"labrea_tracker": 1, "saved": saved}
}

func trackAdvLine(id, ip string, seen time.Time) map[string]any {
	return map[string]any{"t": "adv", "id": id, "stage": 1, "first": "fp|" + ip, "ip": ip, "created": seen, "last_seen": seen, "keys": []string{"f:fp|" + ip}}
}

// jsonOf is v as JSON, to compare values that went through a file.
func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTrackerStoreRoundTrip(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	tr.BindToken(a, "tok-a-0123456789")
	tr.BindAuth(a, "auth-a-0123456789", "admin")
	tr.Advance(a, 1)
	tr.Advance(a, 3)
	sec := tr.Issue(a, "ssh", "root@db01")
	weak := tr.Peek(a, "ad", "svc_backup")
	tr.Hold("ad", "svc_backup", weak)
	tr.Enter(a, "w1", 2)
	tr.Attack(a, []string{"T1110"})
	tr.Slowed(a, 3*time.Second)
	tr.ModelCall(a)
	tr.tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "db01", "cmd": "id"})
	tr.tel.Reached(a.ID, "", "db02", "db01")
	clk.add(time.Minute)
	b, _ := tr.Resolve(nil, "ua:curl/8.5.0|203.0.113.5")
	before := map[string]AdversaryView{}
	for _, v := range tr.Snapshot() {
		before[v.ID] = v
	}
	act, path0 := tr.tel.Activity(a.ID), func() []Hop { h, _, _ := tr.tel.Path(a.ID); return h }()

	tr2, buf2, st := trackReload(t, tr, path, clk)
	if st.Adversaries != 2 || st.Skipped != 0 || st.Truncated || st.MovedAside != "" {
		t.Fatalf("load %+v", st)
	}
	if ev := buf2.events("tracker_load"); len(ev) != 1 || ev[0]["adversaries"] != 2.0 || ev[0]["path"] != path {
		t.Fatalf("tracker_load %v", ev)
	}
	for _, v := range tr2.Snapshot() {
		w := before[v.ID]
		if w.ID == "" || v.Stage != w.Stage || v.Steps != w.Steps || v.Issued != w.Issued || jsonOf(t, v.Lures) != jsonOf(t, w.Lures) || v.Depth != w.Depth ||
			jsonOf(t, v.IPs) != jsonOf(t, w.IPs) || v.SlowedMS != w.SlowedMS || v.ModelCalls != w.ModelCalls || v.ClusterID != w.ClusterID {
			t.Fatalf("after the load %+v, before %+v", v, w)
		}
	}
	if jsonOf(t, tr2.tel.Activity(a.ID)) != jsonOf(t, act) {
		t.Fatalf("activity %+v, was %+v", tr2.tel.Activity(a.ID), act)
	}
	if h, _, _ := tr2.tel.Path(a.ID); len(h) == 0 || jsonOf(t, h) != jsonOf(t, path0) {
		t.Fatalf("path %+v, was %+v", h, path0)
	}
	if x, isNew := tr2.Resolve([]string{"tok-a-0123456789"}, "fp9|198.51.100.7"); isNew || x.ID != a.ID {
		t.Fatalf("token: %s new %v", x.ID, isNew)
	}
	if x, isNew := tr2.Resolve(nil, "fp|198.51.100.7"); isNew || x.ID != a.ID {
		t.Fatal("fingerprint lost")
	}
	if u, ok := tr2.AuthUser("auth-a-0123456789"); !ok || u != "admin" {
		t.Fatal("auth token lost")
	}
	c, _ := tr2.Resolve(nil, "ua:other|203.0.113.9")
	if tr2.CheckIssued(c, "ad", "svc_backup", weak) {
		t.Fatal("a held secret logged on after the restart")
	}
	if !tr2.CheckIssued(c, "ssh", "root@db01", sec) || tr2.Root(c).ID != a.ID {
		t.Fatal("an issued secret did not link after the restart")
	}
	if x, _ := tr2.Resolve(nil, "ua:curl/8.5.0|203.0.113.5"); x.ID != b.ID {
		t.Fatal("second adversary lost")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if tmp, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tracker-*.tmp")); len(tmp) != 0 {
		t.Fatalf("temp files %v", tmp)
	}
}

func TestTrackerStoreSkipsIdle(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	tr.Resolve(nil, "fp|198.51.100.7")
	clk.add(IdleTTL + time.Minute)
	b, _ := tr.Resolve(nil, "fp|198.51.100.8")
	tr2, _, st := trackReload(t, tr, path, clk)
	if v := tr2.Snapshot(); st.Adversaries != 1 || len(v) != 1 || v[0].ID != b.ID {
		t.Fatalf("an idle adversary was saved: %+v", st)
	}
	now := clk.now()
	trackFile(t, path, trackHeader(now), trackAdvLine("aaaaaaaaaaaaaaaa", "198.51.100.9", now.Add(-IdleTTL-time.Minute)), `{"t":"end","n":1}`)
	tr3, _ := trackTrackerOn(clk)
	if st := NewTrackerStore(path, tr3).Load(); st.Expired != 1 || st.Adversaries != 0 || len(tr3.Snapshot()) != 0 {
		t.Fatalf("an idle adversary was loaded: %+v", st)
	}
}

func TestTrackerStoreCorruptMovedAside(t *testing.T) {
	path := trackPath(t)
	trackFile(t, path, "garbage", "{")
	tr, buf, _ := trackTracker(t)
	st := NewTrackerStore(path, tr).Load()
	if st.MovedAside == "" || !strings.HasPrefix(filepath.Base(st.MovedAside), "tracker.jsonl.bad-") || len(tr.Snapshot()) != 0 {
		t.Fatalf("load %+v", st)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the corrupt file is still in place")
	}
	if _, err := os.Stat(st.MovedAside); err != nil {
		t.Fatal(err)
	}
	if ev := buf.events("tracker_load"); len(ev) != 1 || ev[0]["moved_aside"] != st.MovedAside {
		t.Fatalf("tracker_load %v", ev)
	}
}

func TestTrackerStoreNewerVersionMovedAside(t *testing.T) {
	path := trackPath(t)
	trackFile(t, path, map[string]any{"labrea_tracker": 2, "saved": time.Now()}, `{"t":"end","n":0}`)
	tr, _, _ := trackTracker(t)
	if st := NewTrackerStore(path, tr).Load(); st.MovedAside == "" {
		t.Fatalf("a newer file was read: %+v", st)
	}
}

func TestTrackerStoreBadLineSkipped(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	now := clk.now()
	trackFile(t, path, trackHeader(now), `{"t":"adv","id":`, trackAdvLine("aaaaaaaaaaaaaaaa", "198.51.100.9", now), `{"t":"end","n":2}`)
	if st := NewTrackerStore(path, tr).Load(); st.Adversaries != 1 || st.Skipped != 1 || st.Truncated {
		t.Fatalf("load %+v", st)
	}
	if x, isNew := tr.Resolve(nil, "fp|198.51.100.9"); isNew || x.ID != "aaaaaaaaaaaaaaaa" {
		t.Fatal("the good line was not loaded")
	}
}

func TestTrackerStoreMissingTrailer(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	trackFile(t, path, trackHeader(clk.now()), trackAdvLine("aaaaaaaaaaaaaaaa", "198.51.100.9", clk.now()))
	if st := NewTrackerStore(path, tr).Load(); st.Adversaries != 1 || !st.Truncated {
		t.Fatalf("load %+v", st)
	}
}

func TestTrackerStoreSizeCap(t *testing.T) {
	defer func(n int64) { trackerFileMax = n }(trackerFileMax)
	trackerFileMax = 4096
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	var ids []string
	for i := range 100 { // lines of one length: a line that does not fit leaves no room for an older one
		a, _ := tr.Resolve(nil, fmt.Sprintf("ua:bot/%03d|198.51.100.%d", i, i+100))
		ids = append(ids, a.ID)
		clk.add(time.Second)
	}
	s := NewTrackerStore(path, tr)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if st := s.Stats(); fi.Size() > trackerFileMax || !st.Truncated || st.Adversaries == 0 || st.Adversaries >= 100 || st.Bytes != fi.Size() {
		t.Fatalf("size %d, stats %+v", fi.Size(), st)
	}
	tr2, _ := trackTrackerOn(clk)
	st := NewTrackerStore(path, tr2).Load()
	if st.Adversaries != s.Stats().Adversaries || st.Truncated || advByID(tr2, ids[99]) == nil || advByID(tr2, ids[0]) != nil {
		t.Fatalf("load %+v: the newest are not the ones kept", st)
	}
}

func TestTrackerStoreLineCap(t *testing.T) {
	defer func(n int) { trackerLineMax = n }(trackerLineMax)
	trackerLineMax = 3200
	tr, _, _ := trackTracker(t)
	path := trackPath(t)
	big := func(ip string, n int) *Adversary {
		a, _ := tr.Resolve(nil, "fp|"+ip)
		for i := range n {
			tr.Pending(a, "db", fmt.Sprintf("user%02d", i), strings.Repeat("x", 190)+fmt.Sprint(i))
		}
		return a
	}
	a := big("198.51.100.7", 8)  // about 4 KB, 2.3 KB without its pending secrets
	b := big("198.51.100.8", 20) // still too large without them
	s := NewTrackerStore(path, tr)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Adversaries != 1 || st.Skipped != 1 {
		t.Fatalf("save %+v", st)
	}
	tr2, _ := trackTrackerOn(newTrackClock())
	NewTrackerStore(path, tr2).Load()
	x := advByID(tr2, a.ID)
	if x == nil || len(x.pending) != 0 || len(x.creds) != 8 || advByID(tr2, b.ID) != nil {
		t.Fatalf("loaded %+v", x)
	}
}

func TestTrackerStoreRenameFails(t *testing.T) {
	tr, _, _ := trackTracker(t)
	tr.Resolve(nil, "fp|198.51.100.7")
	path := trackPath(t)
	if err := os.MkdirAll(filepath.Join(path, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	s := NewTrackerStore(path, tr)
	if err := s.Save(); err == nil {
		t.Fatal("saved over a folder")
	}
	if _, err := os.Stat(filepath.Join(path, "keep")); err != nil {
		t.Fatal("the folder changed")
	}
	if tmp, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tracker-*.tmp")); len(tmp) != 0 {
		t.Fatalf("temp files %v", tmp)
	}
	if s.Stats().Error == "" {
		t.Fatal("no error in the stats")
	}
}

func TestTrackerStoreSkipsUnchanged(t *testing.T) {
	tr, _, _ := trackTracker(t)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	path := trackPath(t)
	s := NewTrackerStore(path, tr)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_700_000_000, 0)
	os.Chtimes(path, old, old)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); !fi.ModTime().Equal(old) {
		t.Fatal("an unchanged tracker was written again")
	}
	tr.Advance(a, 1)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.ModTime().Equal(old) {
		t.Fatal("a change was not saved")
	}
}

func TestTrackerStoreDaySpend(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	tr.ModelCall(a)
	tr.ModelTokens(a, 500)
	clk.add(time.Hour)
	tr2, _, _ := trackReload(t, tr, path, clk)
	if tr2.dayCalls != 1 || tr2.dayTokens != 500 || tr2.ipTokens["198.51.100.7"] != 500 || tr2.ipCalls["198.51.100.7"] != 1 {
		t.Fatalf("same day: %d calls %d tokens %v", tr2.dayCalls, tr2.dayTokens, tr2.ipTokens)
	}
	clk.add(24 * time.Hour)
	tr3, _ := trackTrackerOn(clk)
	NewTrackerStore(path, tr3).Load()
	if tr3.dayCalls != 0 || tr3.dayTokens != 0 || len(tr3.ipTokens) != 0 || len(tr3.ipCalls) != 0 {
		t.Fatal("the day before's spend was restored")
	}
}

func TestTrackerStoreOperatorRecomputed(t *testing.T) {
	tr, _, clk := trackTracker(t)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	tr2, buf2, _ := trackReload(t, tr, trackPath(t), clk, netsOf(t, "198.51.100.0/24")...)
	if !viewOf(t, tr2, a.ID).Operator || !tr2.isOpID(a.ID) {
		t.Fatal("operator flag not recomputed at load")
	}
	tr2.tel.Log("probe", map[string]any{"adversary": a.ID})
	if ev := buf2.events("probe"); ev[0]["operator"] != true {
		t.Fatalf("event %v", ev[0])
	}
}

func TestTrackerStoreNotEmpty(t *testing.T) {
	tr, _, clk := trackTracker(t)
	tr.Resolve(nil, "fp|198.51.100.7")
	path := trackPath(t)
	if err := NewTrackerStore(path, tr).Save(); err != nil {
		t.Fatal(err)
	}
	tr2, _ := trackTrackerOn(clk)
	b, _ := tr2.Resolve(nil, "fp|203.0.113.9")
	if st := NewTrackerStore(path, tr2).Load(); st.Adversaries != 0 || st.Skipped != 1 {
		t.Fatalf("load %+v", st)
	}
	if v := tr2.Snapshot(); len(v) != 1 || v[0].ID != b.ID {
		t.Fatalf("snapshot %+v", v)
	}
}

// TestTrackerStoreOverlayNotKept documents the limit: an adversary's changes to the world revert.
func TestTrackerStoreOverlayNotKept(t *testing.T) {
	tr, _, clk := trackTracker(t)
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	a.Overlay.Set("users", "1", "name", "x")
	tr2, _, _ := trackReload(t, tr, trackPath(t), clk)
	if x := advByID(tr2, a.ID); x == nil {
		t.Fatal("not loaded")
	} else if _, ok := x.Overlay.Get("users", "1", "name"); ok {
		t.Fatal("the overlay was kept")
	}
}

func TestTrackerStoreLongKeySkipped(t *testing.T) {
	tr, _, clk := trackTracker(t)
	long := "ua:" + strings.Repeat("A", trackerKeyMax) + "|198.51.100.7"
	a, _ := tr.Resolve(nil, long)
	tr.BindToken(a, "tok-a-0123456789")
	tr2, _, st := trackReload(t, tr, trackPath(t), clk)
	if st.Adversaries != 1 {
		t.Fatalf("load %+v", st)
	}
	if x, isNew := tr2.Resolve([]string{"tok-a-0123456789"}, "ua:short|198.51.100.7"); isNew || x.ID != a.ID {
		t.Fatal("the short key was not kept")
	}
	x := advByID(tr2, a.ID)
	for _, k := range x.keys {
		if len(k) > trackerKeyMax {
			t.Fatal("a long key was saved")
		}
	}
}

// TestTrackerStoreSaveWhileServing saves while requests change the tracker, as the save ticker and
// the shutdown handler do; run it with -race.
func TestTrackerStoreSaveWhileServing(t *testing.T) {
	tr, _, _ := trackTracker(t)
	path := trackPath(t)
	s := NewTrackerStore(path, tr)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				a, _ := tr.Resolve(nil, fmt.Sprintf("ua:w%d-%d|198.51.100.%d", w, i%10, w+1))
				tr.Advance(a, 1+i%3)
				tr.Issue(a, "ssh", fmt.Sprintf("u%d@db01", i))
				tr.tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "db01", "cmd": "id"})
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			if err := s.Save(); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	tr2, _ := trackTrackerOn(newTrackClock())
	if st := NewTrackerStore(path, tr2).Load(); st.Adversaries != len(tr.Snapshot()) || st.Skipped != 0 || st.Truncated {
		t.Fatalf("load %+v, want %d", st, len(tr.Snapshot()))
	}
}

func TestTrackerStoreCounts(t *testing.T) {
	tr, _, clk := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "192.0.2.0/24"))
	a, _ := tr.Resolve(nil, "fp|198.51.100.7")
	tr.Resolve(nil, "ua:check|192.0.2.10") // the operator's adversary_new, counted apart
	tr.tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "db01", "cmd": "id"})
	_, want := tr.tel.Recent()
	op, since := tr.tel.OperatorCounts(), tr.tel.CountsSince()
	if want["adversary_new"] != 1 || op["adversary_new"] != 1 {
		t.Fatalf("before the save: counts %v, operator %v", want, op)
	}
	path := trackPath(t)
	if err := NewTrackerStore(path, tr).Save(); err != nil {
		t.Fatal(err)
	}
	tr2, _ := trackTrackerOn(clk)
	tr2.tel.Log("ssh_cmd", map[string]any{}) // counted before the load: added to
	if st := NewTrackerStore(path, tr2).Load(); st.Adversaries != 2 || st.Skipped != 0 {
		t.Fatalf("load %+v", st)
	}
	want["ssh_cmd"], want["tracker_load"] = 2, 1
	if _, c := tr2.tel.Recent(); jsonOf(t, c) != jsonOf(t, want) {
		t.Fatalf("counts %v, want %v", c, want)
	}
	if oc := tr2.tel.OperatorCounts(); jsonOf(t, oc) != jsonOf(t, op) {
		t.Fatalf("operator counts %v, want %v", oc, op)
	}
	if !tr2.tel.CountsSince().Equal(since) {
		t.Fatalf("since %v, want %v", tr2.tel.CountsSince(), since)
	}
}

func TestTrackerStoreNoCounts(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	now := clk.now()
	trackFile(t, path, trackHeader(now), trackAdvLine("aaaaaaaaaaaaaaaa", "198.51.100.9", now), `{"t":"end","n":1}`) // as an older La Brea wrote it
	since := tr.tel.CountsSince()
	if st := NewTrackerStore(path, tr).Load(); st.Adversaries != 1 || st.Skipped != 0 || st.Truncated {
		t.Fatalf("load %+v", st)
	}
	if _, c := tr.tel.Recent(); len(c) != 1 || c["tracker_load"] != 1 || len(tr.tel.OperatorCounts()) != 0 || !tr.tel.CountsSince().Equal(since) {
		t.Fatalf("counts %v since %v, want only tracker_load since %v", c, tr.tel.CountsSince(), since)
	}
}

func TestTrackerStoreBadCountsSkipped(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	now := clk.now()
	since := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	trackFile(t, path, trackHeader(now), `{"t":"cnt","counts":{"ssh_cmd":"many"}}`,
		map[string]any{"t": "cnt", "since": since, "counts": map[string]int{"ssh_cmd": 5}, "op": map[string]int{"probe": 2}},
		trackAdvLine("aaaaaaaaaaaaaaaa", "198.51.100.9", now), `{"t":"end","n":3}`)
	if st := NewTrackerStore(path, tr).Load(); st.Adversaries != 1 || st.Skipped != 1 || st.Truncated {
		t.Fatalf("load %+v", st)
	}
	if _, c := tr.tel.Recent(); c["ssh_cmd"] != 5 || tr.tel.OperatorCounts()["probe"] != 2 || !tr.tel.CountsSince().Equal(since) {
		t.Fatalf("counts %v, operator %v, since %v", c, tr.tel.OperatorCounts(), tr.tel.CountsSince())
	}
}

func TestTrackerStoreSavesNewCounts(t *testing.T) {
	tr, _, clk := trackTracker(t)
	tr.Resolve(nil, "fp|198.51.100.7")
	path := trackPath(t)
	s := NewTrackerStore(path, tr)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1_700_000_000, 0)
	os.Chtimes(path, old, old)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); !fi.ModTime().Equal(old) {
		t.Fatal("an unchanged tracker was written again")
	}
	gen := func() uint64 { tr.mu.Lock(); defer tr.mu.Unlock(); return tr.gen }
	g := gen()
	tr.tel.Log("probe", map[string]any{}) // a count alone
	if gen() != g {
		t.Fatal("the event changed the tracker")
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.ModTime().Equal(old) {
		t.Fatal("a new count was not saved")
	}
	tr2, _ := trackTrackerOn(clk)
	NewTrackerStore(path, tr2).Load()
	if _, c := tr2.tel.Recent(); c["probe"] != 1 {
		t.Fatalf("counts %v", c)
	}
}
