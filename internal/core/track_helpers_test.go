package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// Helpers for the track lane's tests: trackerstore_test.go, cluster_test.go, operator_test.go and
// the track tests at the end of the shared test files.

// evBuf is a telemetry writer whose events a test reads back.
type evBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (e *evBuf) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.b.Write(p)
}

// events is every event named name that was logged, or every event for "".
func (e *evBuf) events(name string) []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(e.b.Bytes()))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil && (name == "" || m["event"] == name) {
			out = append(out, m)
		}
	}
	return out
}

// trackClock is a fake clock a test moves.
type trackClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *trackClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *trackClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newTrackClock starts at a fixed time in the middle of a UTC day.
func newTrackClock() *trackClock {
	return &trackClock{t: time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)}
}

// trackTrackerOn is a tracker on clk whose telemetry the test reads, with the annotate hook that
// NewServer installs.
func trackTrackerOn(clk *trackClock) (*Tracker, *evBuf) {
	buf := &evBuf{}
	tel := NewTelemetry(buf)
	tr := NewTracker(DefaultBudget, tel)
	tr.now = clk.now
	tel.SetAnnotate(tr.annotate)
	return tr, buf
}

// trackServer is the shipped persona's server with no delay, whose telemetry the test reads.
func trackServer(t *testing.T) (*Server, *evBuf) {
	t.Helper()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	buf := &evBuf{}
	s := NewServer(p, NewTelemetry(buf))
	s.Pool = pool
	s.NoDelay = true
	return s, buf
}

func trackTracker(t *testing.T) (*Tracker, *evBuf, *trackClock) {
	t.Helper()
	clk := newTrackClock()
	tr, buf := trackTrackerOn(clk)
	return tr, buf, clk
}

// trackReload saves tr to path and loads the file into a new tracker on clk, with nets as its
// operator networks.
func trackReload(t *testing.T, tr *Tracker, path string, clk *trackClock, nets ...netip.Prefix) (*Tracker, *evBuf, TrackerLoadStats) {
	t.Helper()
	if err := NewTrackerStore(path, tr).Save(); err != nil {
		t.Fatal(err)
	}
	tr2, buf2 := trackTrackerOn(clk)
	tr2.SetOperatorNets(nets)
	st := NewTrackerStore(path, tr2).Load()
	return tr2, buf2, st
}

// trackPath is a tracker.jsonl in a new folder.
func trackPath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "tracker.jsonl")
}

// viewOf is adversary id's row in tr's snapshot.
func viewOf(t *testing.T, tr *Tracker, id string) AdversaryView {
	t.Helper()
	for _, v := range tr.Snapshot() {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("no adversary %s", id)
	return AdversaryView{}
}

// advByID is the live root adversary id of tr, nil if none.
func advByID(tr *Tracker, id string) *Adversary {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, a := range tr.keys {
		if a = root(a); a.ID == id {
			return a
		}
	}
	return nil
}

func netsOf(t *testing.T, s ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// docReportable lets the feed report the documentation addresses for one test, so that a feed test
// needs no other address.
func docReportable(t *testing.T) {
	old := specialNets
	doc := netsOf(t, "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
	specialNets = slices.DeleteFunc(slices.Clone(old), func(p netip.Prefix) bool { return slices.Contains(doc, p) })
	t.Cleanup(func() { specialNets = old })
}

// feedObjects is c's feed, decoded.
func feedObjects(t *testing.T, c *IOCs) []map[string]any {
	t.Helper()
	b, err := c.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	return checkBundle(t, b)
}

// feedGroupings is the feed's groupings by ID, revoked ones included.
func feedGroupings(objs []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, o := range objs {
		if o["type"] == "grouping" {
			out[o["id"].(string)] = o
		}
	}
	return out
}

// indicatorFor is the ID of the indicator whose pattern holds s, "" if none.
func indicatorFor(objs []map[string]any, s string) string {
	for _, o := range objs {
		if p, _ := o["pattern"].(string); o["type"] == "indicator" && o["revoked"] != true && bytes.Contains([]byte(p), []byte(s)) {
			return o["id"].(string)
		}
	}
	return ""
}

// groupRefs is a grouping's object_refs.
func groupRefs(g map[string]any) []string {
	var out []string
	l, _ := g["object_refs"].([]any)
	for _, x := range l {
		out = append(out, x.(string))
	}
	return out
}
