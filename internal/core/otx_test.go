package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const otxTestKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeOTX stands in for OTX: it records each lookup, and answers with reply (by default the pulses
// given for the address, 0 for any other).
type fakeOTX struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
	keys  []string
	reply func(w http.ResponseWriter, r *http.Request, addr string)
}

func newFakeOTX(t *testing.T, pulses map[string]int) *fakeOTX {
	t.Helper()
	f := &fakeOTX{}
	f.reply = otxPulses(pulses)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.keys = append(f.keys, r.Header.Get("X-OTX-API-KEY"))
		reply := f.reply
		f.mu.Unlock()
		addr := ""
		if p := strings.Split(r.URL.Path, "/"); len(p) == 7 && p[6] == "general" { // /api/v1/indicators/IPv4/ADDR/general
			addr = p[5]
		}
		reply(w, r, addr)
	}))
	t.Cleanup(f.Close)
	return f
}

func otxPulses(pulses map[string]int) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, addr string) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"indicator":%q,"type":"IPv4","pulse_info":{"count":%d,"pulses":[]}}`, addr, pulses[addr])
	}
}

func (f *fakeOTX) setReply(r func(http.ResponseWriter, *http.Request, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reply = r
}

func (f *fakeOTX) calls() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths), slices.Clone(f.keys)
}

// otxEnv is a feed store, a tracker and a 0-Day check that asks f, on a clock the test moves.
type otxEnv struct {
	c   *IOCs
	tr  *Tracker
	o   *OTX
	log *bytes.Buffer
	now time.Time
}

func newOTXEnv(t *testing.T, f *fakeOTX, path, key string) *otxEnv {
	t.Helper()
	e := &otxEnv{log: &bytes.Buffer{}, now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	c, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return e.now }
	tel := NewTelemetry(e.log)
	o, err := c.NewOTX(f.URL, key, "", tel)
	if err != nil {
		t.Fatal(err)
	}
	o.now, o.every = c.now, 0
	e.c, e.o = c, o
	e.tr = NewTracker(DefaultBudget, tel)
	e.tr.IOC = c
	t.Cleanup(func() {
		if key != "" && strings.Contains(e.log.String(), key) {
			t.Error("the key is in the log")
		}
	})
	return e
}

// drain makes the queued lookups, as Run does, and returns how many requests went to OTX.
func (e *otxEnv) drain() int {
	n := 0
	for {
		select {
		case id := <-e.o.queue:
			if e.o.step(context.Background(), id) {
				n++
			}
		default:
			return n
		}
	}
}

// rec is a copy of adversary id's record, or the zero record.
func (e *otxEnv) rec(id string) advIOC {
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	if r := e.c.adv[id]; r != nil {
		return *r
	}
	return advIOC{}
}

// otxIndicator is the feed's live indicator of address addr, or nil.
func otxIndicator(objs []map[string]any, addr string) map[string]any {
	for _, o := range objs {
		if p, _ := o["pattern"].(string); o["type"] == "indicator" && o["revoked"] != true && strings.Contains(p, "'"+addr+"'") {
			return o
		}
	}
	return nil
}

// otxSighting is the sighting of indicator iid, or nil.
func otxSighting(objs []map[string]any, iid any) map[string]any {
	for _, o := range objs {
		if o["type"] == "sighting" && o["sighting_of_ref"] == iid {
			return o
		}
	}
	return nil
}

// An address OTX has in no pulse makes the adversary 0-Day: its address indicator gets
// x_labrea_zero_day in a new version, and nothing else changes. An address with pulses does not.
func TestOTXZeroDay(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, map[string]int{"203.0.113.9": 3})
	e := newOTXEnv(t, f, "", otxTestKey)
	a, _ := e.tr.Resolve(nil, "fp|198.51.100.20")
	b, _ := e.tr.Resolve(nil, "fp|203.0.113.9")
	for _, x := range []*Adversary{a, b} { // a login: the feed reports their addresses
		e.c.See("ip", x.ip, "smb", x.ID, x.ip, "login", "")
	}
	if r := e.rec(a.ID); r.OTX.State != otxPending || r.OTX.Addr != "198.51.100.20" || r.ZeroDay {
		t.Fatalf("before the lookup: %+v", r)
	}
	objs := feedObjects(t, e.c)
	ind := otxIndicator(objs, "198.51.100.20")
	if ind == nil || ind["x_labrea_zero_day"] != nil {
		t.Fatalf("before the lookup: %v", ind)
	}
	sight := otxSighting(objs, ind["id"])["modified"]

	e.now = e.now.Add(time.Hour)
	if n := e.drain(); n != 2 {
		t.Fatalf("%d requests, want 2", n)
	}
	paths, keys := f.calls()
	if !slices.Equal(paths, []string{"/api/v1/indicators/IPv4/198.51.100.20/general", "/api/v1/indicators/IPv4/203.0.113.9/general"}) ||
		!slices.Equal(keys, []string{otxTestKey, otxTestKey}) {
		t.Fatalf("requests %q", paths)
	}
	if r := e.rec(a.ID); r.OTX.State != otxUnseen || r.OTX.Pulses != 0 || !r.OTX.Checked.Equal(e.now) || !r.ZeroDay {
		t.Fatalf("unseen: %+v", r)
	}
	if r := e.rec(b.ID); r.OTX.State != otxSeen || r.OTX.Pulses != 3 || r.ZeroDay {
		t.Fatalf("seen: %+v", r)
	}
	objs = feedObjects(t, e.c)
	ind = otxIndicator(objs, "198.51.100.20")
	if ind == nil || ind["x_labrea_zero_day"] != true || ind["modified"] != stixTime(e.now) {
		t.Fatalf("after the lookup: %v", ind)
	}
	if s := otxSighting(objs, ind["id"]); s["modified"] != sight {
		t.Errorf("the sighting changed: %v, was modified %v", s, sight)
	}
	for _, o := range objs {
		if o["x_labrea_zero_day"] != nil && o["id"] != ind["id"] {
			t.Errorf("another object says x_labrea_zero_day: %v", o)
		}
	}
	if l := e.log.String(); strings.Count(l, `"event":"otx_checked"`) != 2 || strings.Count(l, `"event":"zero_day"`) != 1 ||
		!strings.Contains(l, `"result":"unseen"`) || !strings.Contains(l, `"result":"seen"`) {
		t.Errorf("log: %s", l)
	}

	// Another new adversary from the address takes the result: no second request.
	c, _ := e.tr.Resolve(nil, "fp2|198.51.100.20")
	if n := e.drain(); n != 0 || !e.rec(c.ID).ZeroDay {
		t.Fatalf("%d requests, record %+v", n, e.rec(c.ID))
	}

	v := []AdversaryView{{ID: a.ID}, {ID: b.ID}, {ID: "none"}}
	e.c.fillOTX(v)
	if !v[0].ZeroDay || v[0].OTX == nil || v[0].OTX.State != otxUnseen || v[0].OTX.Addr != "198.51.100.20" ||
		v[1].ZeroDay || v[1].OTX == nil || v[1].OTX.Pulses != 3 || v[2].OTX != nil {
		t.Fatalf("status page: %+v", v)
	}
	if st := e.o.view(); !st.On || st.Source != "env" || st.Done != 2 || st.ZeroDay != 2 || st.Pending != 0 || st.Errors != 0 {
		t.Fatalf("view %+v", st)
	}

	// A merge keeps the check of the adversary merged into: a's address is a later one of b.
	e.c.merge(a.ID, b.ID)
	if r := e.rec(b.ID); r.ZeroDay || r.OTX.State != otxSeen || r.OTX.Pulses != 3 || r.OTX.Addr != "203.0.113.9" {
		t.Fatalf("merged: %+v", r)
	}
}

// A credential link merges the adversary that used it into the one it was issued to. The one that
// stays keeps its own check: a 0-Day adversary merged into it does not make it 0-Day, and a pending
// check of it ends with its own lookup. The feed and the log follow its check.
func TestOTXMergeKeepsRootCheck(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, map[string]int{"198.51.100.20": 3, "198.51.100.40": 2})
	e := newOTXEnv(t, f, "", otxTestKey)
	link := func(root, used *Adversary, user string) {
		t.Helper()
		sec := e.tr.Issue(root, "ssh", user)
		if !e.tr.CheckIssued(used, "ssh", user, sec) || e.tr.Root(used) != root {
			t.Fatalf("%s: no link", user)
		}
	}
	login := func(x *Adversary) { e.c.See("ip", x.ip, "smb", x.ID, x.ip, "login", "") }

	// The root's own lookup found pulses.
	a, _ := e.tr.Resolve(nil, "fp|198.51.100.20")
	b, _ := e.tr.Resolve(nil, "fp|203.0.113.9")
	login(a)
	login(b)
	if n := e.drain(); n != 2 || e.rec(a.ID).ZeroDay || !e.rec(b.ID).ZeroDay {
		t.Fatalf("%d requests, a %+v, b %+v", n, e.rec(a.ID), e.rec(b.ID))
	}
	if ind := otxIndicator(feedObjects(t, e.c), "203.0.113.9"); ind == nil || ind["x_labrea_zero_day"] != true {
		t.Fatalf("b before the link: %v", ind)
	}
	e.now = e.now.Add(time.Minute)
	link(a, b, "root@db01")
	if r := e.rec(a.ID); r.ZeroDay || r.OTX.State != otxSeen || r.OTX.Pulses != 3 || r.OTX.Addr != "198.51.100.20" {
		t.Fatalf("seen root after the link: %+v", r)
	}
	if r := e.rec(b.ID); r.OTX.State != "" {
		t.Fatalf("the merged record stays: %+v", r)
	}
	objs := feedObjects(t, e.c)
	for _, ip := range []string{"198.51.100.20", "203.0.113.9"} {
		if ind := otxIndicator(objs, ip); ind == nil || ind["x_labrea_zero_day"] != nil {
			t.Errorf("%s after the link: %v", ip, ind)
		}
	}
	v := []AdversaryView{{ID: a.ID}}
	e.c.fillOTX(v)
	if v[0].ZeroDay || v[0].OTX == nil || v[0].OTX.State != otxSeen || v[0].OTX.Pulses != 3 {
		t.Fatalf("status page: %+v %+v", v[0], v[0].OTX)
	}

	// The root's own lookup failed and is pending: it stays pending and ends with its own result.
	f.setReply(func(w http.ResponseWriter, r *http.Request, addr string) {
		if addr == "198.51.100.40" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		otxPulses(nil)(w, r, addr)
	})
	c, _ := e.tr.Resolve(nil, "fp|198.51.100.40")
	d, _ := e.tr.Resolve(nil, "fp|203.0.113.40")
	if n := e.drain(); n != 2 || e.rec(c.ID).OTX.State != otxPending || !e.rec(d.ID).ZeroDay {
		t.Fatalf("%d requests, c %+v, d %+v", n, e.rec(c.ID), e.rec(d.ID))
	}
	link(c, d, "root@db02")
	if r := e.rec(c.ID); r.ZeroDay || r.OTX.State != otxPending || r.OTX.Addr != "198.51.100.40" || r.OTX.Tries != 1 {
		t.Fatalf("pending root after the link: %+v", r)
	}
	f.setReply(otxPulses(map[string]int{"198.51.100.40": 2}))
	e.now = e.now.Add(otxBackoff(1))
	e.o.scan()
	if n := e.drain(); n != 1 {
		t.Fatalf("%d requests for the pending root", n)
	}
	if r := e.rec(c.ID); r.ZeroDay || r.OTX.State != otxSeen || r.OTX.Pulses != 2 {
		t.Fatalf("pending root after its lookup: %+v", r)
	}

	// The root's first contact had no check (DNS): it stays without one.
	g, _ := e.tr.Resolve(nil, "dns|198.51.100.60")
	h, _ := e.tr.Resolve(nil, "fp|203.0.113.60")
	if n := e.drain(); n != 1 || e.rec(g.ID).OTX.State != "" || !e.rec(h.ID).ZeroDay {
		t.Fatalf("%d requests, g %+v, h %+v", n, e.rec(g.ID), e.rec(h.ID))
	}
	link(g, h, "root@db03")
	if r := e.rec(g.ID); r.ZeroDay || r.OTX.State != "" {
		t.Fatalf("root with no check after the link: %+v", r)
	}

	var flagged []string
	for _, ev := range events(bytes.NewBufferString(e.log.String())) {
		if ev["event"] == "zero_day" {
			flagged = append(flagged, fmt.Sprint(ev["adversary"]))
		}
	}
	if !slices.Equal(flagged, []string{b.ID, d.ID, h.ID}) {
		t.Errorf("zero_day events for %v, want b, d and h only", flagged)
	}
}

// A failed lookup is tried again later, with a wait that doubles, and never makes the adversary
// 0-Day. Past otxGiveUp from the first failure the state is error, and no lookup follows.
func TestOTXFailures(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	e := newOTXEnv(t, f, "", otxTestKey)
	a, _ := e.tr.Resolve(nil, "fp|198.51.100.30")
	start := e.now
	for i, reply := range []func(http.ResponseWriter, *http.Request, string){
		func(w http.ResponseWriter, r *http.Request, _ string) {
			http.Error(w, "down", http.StatusInternalServerError)
		},
		func(w http.ResponseWriter, r *http.Request, _ string) { fmt.Fprint(w, `{"pulse_info":`) },
		func(w http.ResponseWriter, r *http.Request, _ string) { fmt.Fprint(w, `{"indicator":"198.51.100.30"}`) },
		func(w http.ResponseWriter, r *http.Request, _ string) { fmt.Fprint(w, `{"pulse_info":{"pulses":[]}}`) },
		func(w http.ResponseWriter, r *http.Request, _ string) { // a redirect is not followed
			w.Header().Set("Location", "https://otx.example.net/")
			w.WriteHeader(http.StatusFound)
		},
		func(w http.ResponseWriter, r *http.Request, _ string) { http.Error(w, "no", http.StatusForbidden) },
	} {
		f.setReply(reply)
		e.o.scan()
		if n := e.drain(); n != 1 {
			t.Fatalf("try %d: %d requests", i+1, n)
		}
		r := e.rec(a.ID)
		if r.OTX.State != otxPending || r.ZeroDay || r.OTX.Tries != i+1 || !r.OTX.Failed.Equal(start) || !r.OTX.Next.Equal(e.now.Add(otxBackoff(i+1))) {
			t.Fatalf("try %d: %+v", i+1, r)
		}
		e.o.scan() // not due yet
		if n := e.drain(); n != 0 {
			t.Fatalf("try %d: %d requests before the wait ended", i+1, n)
		}
		e.now = r.OTX.Next
	}
	if otxBackoff(4) != 8*time.Minute || otxBackoff(30) != otxWaitMax {
		t.Fatalf("backoff %v %v", otxBackoff(4), otxBackoff(30))
	}

	// A timeout.
	f.setReply(func(w http.ResponseWriter, r *http.Request, _ string) { <-r.Context().Done() })
	e.o.scan()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	if !e.o.step(ctx, <-e.o.queue) {
		t.Fatal("no request")
	}
	cancel()
	if r := e.rec(a.ID); r.OTX.State != otxPending || r.OTX.Tries != 7 || r.ZeroDay {
		t.Fatalf("timeout: %+v", r)
	}

	// The give-up time passes: the next failure is final.
	f.setReply(func(w http.ResponseWriter, r *http.Request, _ string) { http.Error(w, "down", http.StatusBadGateway) })
	e.now = start.Add(otxGiveUp)
	e.o.scan()
	if n := e.drain(); n != 1 {
		t.Fatalf("%d requests", n)
	}
	if r := e.rec(a.ID); r.OTX.State != otxError || r.ZeroDay || !r.OTX.Checked.Equal(e.now) || !r.OTX.Next.IsZero() {
		t.Fatalf("final: %+v", r)
	}
	f.setReply(otxPulses(nil)) // OTX would now say no pulses: there is no lookup
	e.now = e.now.Add(24 * time.Hour)
	e.o.scan()
	if n := e.drain(); n != 0 || e.rec(a.ID).ZeroDay {
		t.Fatalf("%d requests after the final error", n)
	}
	st := e.o.view()
	if st.Errors != 8 || st.Done != 0 || st.Failed != 1 || st.ZeroDay != 0 || !strings.Contains(st.LastErr, "HTTP 502") || strings.Contains(st.LastErr, otxTestKey) {
		t.Fatalf("view %+v", st)
	}
	if l := e.log.String(); !strings.Contains(l, `"final":true`) || strings.Contains(l, `"event":"zero_day"`) {
		t.Errorf("log: %s", l)
	}
}

// A 429 or a 503 pauses every lookup for its Retry-After (seconds or an HTTP date, at most
// otxWaitMax); the adversaries that wait make no request.
func TestOTXRetryAfter(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	e := newOTXEnv(t, f, "", otxTestKey)
	f.setReply(func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Retry-After", "600")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	})
	a, _ := e.tr.Resolve(nil, "fp|198.51.100.40")
	if n := e.drain(); n != 1 {
		t.Fatalf("%d requests", n)
	}
	until := e.now.Add(600 * time.Second)
	if r := e.rec(a.ID); r.OTX.State != otxPending || r.OTX.Tries != 1 || !r.OTX.Next.Equal(until) {
		t.Fatalf("429: %+v", r)
	}
	f.setReply(otxPulses(nil))
	b, _ := e.tr.Resolve(nil, "fp|198.51.100.41")
	if n := e.drain(); n != 0 {
		t.Fatalf("%d requests during the pause", n)
	}
	if r := e.rec(b.ID); r.OTX.State != otxPending || r.OTX.Tries != 0 || !r.OTX.Next.Equal(until) {
		t.Fatalf("waiting: %+v", r)
	}
	if v := e.o.view(); !v.Paused.Equal(until) || v.Pending != 2 {
		t.Fatalf("view %+v", v)
	}
	e.now = until
	e.o.scan()
	if n := e.drain(); n != 2 || !e.rec(a.ID).ZeroDay || !e.rec(b.ID).ZeroDay {
		t.Fatalf("%d requests after the pause", n)
	}

	date := e.now.Add(2 * time.Hour).Format(http.TimeFormat)
	f.setReply(func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Retry-After", date)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	})
	c, _ := e.tr.Resolve(nil, "fp|198.51.100.42")
	if n := e.drain(); n != 1 {
		t.Fatalf("%d requests", n)
	}
	if r := e.rec(c.ID); !r.OTX.Next.Equal(e.now.Add(2 * time.Hour)) {
		t.Fatalf("503: %+v", r)
	}
	for in, want := range map[string]time.Duration{"": 0, "x": 0, "-5": 0, "30": 30 * time.Second, "99999999999": otxWaitMax,
		e.now.Add(-time.Hour).Format(http.TimeFormat): 0, e.now.Add(48 * time.Hour).Format(http.TimeFormat): otxWaitMax} {
		if got := otxRetryAfter(in, e.now); got != want {
			t.Errorf("Retry-After %q: %v, want %v", in, got, want)
		}
	}
}

// No lookup for the operator, an address the feed never reports, a source that can be forged, a
// key that holds a network, or a later address of the adversary.
func TestOTXSkips(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	e := newOTXEnv(t, f, "", otxTestKey)
	e.tr.SetOperatorNets(netsOf(t, "192.0.2.0/24"))
	if err := e.c.SetIgnore("203.0.113.50,192.0.2.0/24"); err != nil { // the sensor's own address and the operator's, as main sets them
		t.Fatal(err)
	}
	if err := e.c.SetWhitelisted("203.0.113.60", true); err != nil {
		t.Fatal(err)
	}
	e.c.scanNets = netsOf(t, "198.51.100.128/25") // a scanning service's range
	op, _ := e.tr.Resolve(nil, "fp|192.0.2.5")
	for _, k := range []string{"fp|192.0.2.5", "fp|203.0.113.50", "fp|203.0.113.60", "fp|198.51.100.200",
		"fp|10.0.0.5", "fp|127.0.0.1", "fp|fe80::1", "fp|100.64.1.1", "fp|::ffff:10.1.1.1", "fp|224.0.0.1",
		"dns|198.51.100.10", "krb|198.51.100.11", "seep|acme-www/2001:db8:1:2::", "seep|acme-www/198.51.100.0/24"} {
		a, _ := e.tr.Resolve(nil, k)
		if r := e.rec(a.ID); r.OTX.State != "" {
			t.Errorf("%s: %+v", k, r.OTX)
		}
	}
	e.c.mu.Lock()
	opRec := e.c.adv[op.ID]
	e.c.mu.Unlock()
	if opRec != nil {
		t.Errorf("the operator's adversary has a record: %+v", opRec)
	}
	s, _ := e.tr.Resolve(nil, "seep|acme-www/198.51.100.12") // an IPv4 address a seep site attested
	x, _ := e.tr.Resolve(nil, "fp|203.0.113.70")
	e.tr.BindToken(x, "tok-1")
	if y, isNew := e.tr.Resolve([]string{"tok-1"}, "fp|203.0.113.71"); y != x || isNew {
		t.Fatal("the token did not find the adversary")
	}
	z, _ := e.tr.Resolve(nil, "fp|203.0.113.80")
	if err := e.c.SetWhitelisted("203.0.113.80", true); err != nil { // after it was queued
		t.Fatal(err)
	}
	if n := e.drain(); n != 2 {
		t.Fatalf("%d requests, want 2", n)
	}
	if paths, _ := f.calls(); !slices.Equal(paths, []string{"/api/v1/indicators/IPv4/198.51.100.12/general", "/api/v1/indicators/IPv4/203.0.113.70/general"}) {
		t.Fatalf("requests %q", paths)
	}
	if r := e.rec(s.ID); r.OTX.Addr != "198.51.100.12" || !r.ZeroDay {
		t.Errorf("seep: %+v", r)
	}
	if r := e.rec(z.ID); r.OTX.State != "" || r.ZeroDay {
		t.Errorf("whitelisted after it was queued: %+v", r)
	}
}

// Documentation addresses are reserved: in production the check never looks them up.
func TestOTXDocumentationAddresses(t *testing.T) {
	f := newFakeOTX(t, nil)
	e := newOTXEnv(t, f, "", otxTestKey)
	for _, ip := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1"} {
		if a, _ := e.tr.Resolve(nil, "fp|"+ip); e.rec(a.ID).OTX.State != "" {
			t.Errorf("%s: %+v", ip, e.rec(a.ID).OTX)
		}
	}
	if n := e.drain(); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// The flag and the check's state survive a restart: a 0-Day adversary stays one, with no new version
// of its indicator, and a pending lookup is made after the restart.
func TestOTXRestart(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	path := filepath.Join(t.TempDir(), "iocs.json")
	e := newOTXEnv(t, f, path, otxTestKey)
	a, _ := e.tr.Resolve(nil, "fp|198.51.100.50")
	e.c.See("ip", "198.51.100.50", "ssh", a.ID, "198.51.100.50", "login", "")
	if n := e.drain(); n != 1 || !e.rec(a.ID).ZeroDay {
		t.Fatalf("%d requests, record %+v", n, e.rec(a.ID))
	}
	ind := otxIndicator(feedObjects(t, e.c), "198.51.100.50")
	if ind["x_labrea_zero_day"] != true {
		t.Fatalf("indicator %v", ind)
	}
	b, _ := e.tr.Resolve(nil, "fp|198.51.100.51") // pending at the stop
	if err := e.c.Save(); err != nil {
		t.Fatal(err)
	}

	e2 := newOTXEnv(t, f, path, otxTestKey)
	e2.now = e.now.Add(time.Hour)
	if r := e2.rec(a.ID); !r.ZeroDay || r.OTX.State != otxUnseen {
		t.Fatalf("after the restart: %+v", r)
	}
	if r := e2.rec(b.ID); r.OTX.State != otxPending || r.OTX.Addr != "198.51.100.51" {
		t.Fatalf("pending after the restart: %+v", r)
	}
	f.setReply(otxPulses(map[string]int{"198.51.100.50": 7, "198.51.100.51": 7}))
	e2.o.scan() // as Run does at the start
	if n := e2.drain(); n != 1 {
		t.Fatalf("%d requests after the restart, want 1", n)
	}
	if r := e2.rec(b.ID); r.OTX.State != otxSeen || r.OTX.Pulses != 7 || r.ZeroDay {
		t.Fatalf("looked up after the restart: %+v", r)
	}
	if r := e2.rec(a.ID); !r.ZeroDay || r.OTX.State != otxUnseen {
		t.Fatalf("the flag changed: %+v", r)
	}
	if ind2 := otxIndicator(feedObjects(t, e2.c), "198.51.100.50"); ind2["x_labrea_zero_day"] != true || ind2["modified"] != ind["modified"] {
		t.Fatalf("indicator after the restart %v, was %v", ind2, ind)
	}
}

// A full queue leaves new adversaries pending; the scans pick each one up.
func TestOTXQueueFull(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	e := newOTXEnv(t, f, "", otxTestKey)
	e.o.queue = make(chan string, 1)
	var ids []string
	for i := 1; i <= 3; i++ {
		a, _ := e.tr.Resolve(nil, fmt.Sprintf("fp|198.51.100.%d", 70+i))
		ids = append(ids, a.ID)
	}
	if v := e.o.view(); v.QueueFull != 2 || v.Pending != 3 {
		t.Fatalf("view %+v", v)
	}
	for i := 0; i < 3; i++ {
		if n := e.drain(); n != 1 {
			t.Fatalf("round %d: %d requests", i, n)
		}
		e.o.scan()
	}
	for _, id := range ids {
		if r := e.rec(id); r.OTX.State != otxUnseen || !r.ZeroDay {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if v := e.o.view(); v.Pending != 0 || v.Done != 3 {
		t.Fatalf("view %+v", v)
	}
}

// The status page sets the key: the check is off with none, the key is kept in its file (readable
// by its user only) across a restart, an empty key field keeps it, and no reply or log line holds it.
func TestOTXSettings(t *testing.T) {
	docReportable(t)
	f := newFakeOTX(t, nil)
	var log bytes.Buffer
	tel := NewTelemetry(&log)
	c, _ := LoadIOCs("", nil)
	file := filepath.Join(t.TempDir(), "otx.json")
	o, err := c.NewOTX(f.URL, "", file, tel)
	if err != nil {
		t.Fatal(err)
	}
	o.every = 0
	tr := NewTracker(DefaultBudget, tel)
	tr.IOC = c
	const tok = "admin-token-0123456789"
	newMux := func(s *Server) *http.ServeMux {
		mux := http.NewServeMux()
		s.otxAPI(mux, func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+tok })
		return mux
	}
	mux := newMux(&Server{Tel: tel, OTX: o})
	call := func(mux *http.ServeMux, method, body, ctype string, authed bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/otx", strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if authed {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if b := rec.Body.String(); strings.Contains(b, otxTestKey) || strings.Contains(b, "otx-env-key") {
			t.Fatalf("%s %s: a key in the reply: %s", method, body, b)
		}
		return rec
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		return call(mux, "POST", body, "application/json", true)
	}
	view := func(r *httptest.ResponseRecorder) otxView {
		t.Helper()
		if r.Code != 200 {
			t.Fatalf("%d %s", r.Code, r.Body)
		}
		var v otxView
		if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	drain := func() int {
		n := 0
		for {
			select {
			case id := <-o.queue:
				if o.step(context.Background(), id) {
					n++
				}
			default:
				return n
			}
		}
	}

	// No key: off, and a new adversary is not looked up.
	if v := view(call(mux, "GET", "", "", true)); v.On || v.Source != "none" || v.KeySet || v.Env || v.File != file || v.Host != strings.TrimPrefix(f.URL, "http://") {
		t.Fatalf("no key: %+v", v)
	}
	if !strings.Contains(o.Started(), "0-Day check off: no OTX API key") {
		t.Fatalf("start line %q", o.Started())
	}
	a, _ := tr.Resolve(nil, "fp|198.51.100.60")
	if r := c.adv[a.ID]; r != nil || len(o.queue) != 0 {
		t.Fatalf("looked up with no key: %+v", r)
	}

	for _, x := range []struct {
		method, body, ctype string
		authed              bool
		code                int
	}{
		{"GET", "", "", false, 401},
		{"POST", `{"action":"save","key":"` + otxTestKey + `"}`, "application/json", false, 401},
		{"POST", "action=save&key=" + otxTestKey, "application/x-www-form-urlencoded", true, 400},
		{"POST", `{"action":"save","key":""}`, "application/json", true, 400},          // no key anywhere
		{"POST", `{"action":"save","key":"bad key\n"}`, "application/json", true, 400}, // not a key
		{"POST", `{"action":"reboot"}`, "application/json", true, 400},
	} {
		if r := call(mux, x.method, x.body, x.ctype, x.authed); r.Code != x.code {
			t.Errorf("%s %s: %d %s, want %d", x.method, x.body, r.Code, r.Body, x.code)
		}
	}
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("otx.json after refused posts: %v", err)
	}

	// Save: on with the page's key, kept in the file.
	if v := view(post(`{"action":"save","key":" ` + otxTestKey + ` "}`)); !v.On || v.Source != "admin" || !v.KeySet || v.Off || v.Saved.IsZero() {
		t.Fatalf("saved: %+v", v)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("otx.json: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), otxTestKey) {
		t.Fatalf("otx.json holds %s", b)
	}
	b, _ := tr.Resolve(nil, "fp|198.51.100.61")
	if n := drain(); n != 1 || !c.adv[b.ID].ZeroDay {
		t.Fatalf("%d requests with the key", n)
	}
	if _, keys := f.calls(); !slices.Equal(keys, []string{otxTestKey}) {
		t.Fatal("the request did not send the page's key")
	}
	if v := view(post(`{"action":"save","key":""}`)); !v.On || !v.KeySet || v.Source != "admin" {
		t.Fatalf("empty key field: %+v", v)
	}
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), otxTestKey) {
		t.Fatal("an empty key field dropped the key")
	}

	// Off: no lookup; the key stays for the next save, and the file keeps the state across a restart.
	if v := view(post(`{"action":"off"}`)); v.On || !v.Off || !v.KeySet || v.Source != "none" {
		t.Fatalf("off: %+v", v)
	}
	if x, _ := tr.Resolve(nil, "fp|198.51.100.62"); c.adv[x.ID] != nil {
		t.Fatal("looked up while off")
	}
	c2, _ := LoadIOCs("", nil)
	o2, _ := c2.NewOTX(f.URL, "", file, tel)
	if err := o2.LoadSettings(); err != nil || !o2.view().Off || o2.key() != "" || !strings.Contains(o2.Started(), "turned off on the status page") {
		t.Fatalf("restart while off: %v %+v", err, o2.view())
	}
	if v := view(post(`{"action":"save","key":""}`)); !v.On || v.Source != "admin" {
		t.Fatalf("on again: %+v", v)
	}
	c3, _ := LoadIOCs("", nil)
	o3, _ := c3.NewOTX(f.URL, "", file, tel)
	if err := o3.LoadSettings(); err != nil || o3.key() != otxTestKey || !strings.Contains(o3.Started(), "key from the status page") {
		t.Fatalf("restart: %v %+v", err, o3.view())
	}

	// Clear: the file goes, and with no $LABREA_OTX_KEY the check is off.
	if v := view(post(`{"action":"clear"}`)); v.On || v.KeySet || v.Off {
		t.Fatalf("cleared: %+v", v)
	}
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("otx.json after clear: %v", err)
	}

	// $LABREA_OTX_KEY: on from the environment; off and an empty save turn it off and on again.
	c4, _ := LoadIOCs("", nil)
	o4, err := c4.NewOTX(f.URL, "otx-env-key-0123", "", tel)
	if err != nil {
		t.Fatal(err)
	}
	mux4 := newMux(&Server{Tel: tel, OTX: o4})
	post4 := func(body string) otxView { t.Helper(); return view(call(mux4, "POST", body, "application/json", true)) }
	if v := view(call(mux4, "GET", "", "", true)); !v.On || v.Source != "env" || !v.Env || v.KeySet || v.File != "" {
		t.Fatalf("env: %+v", v)
	}
	if v := post4(`{"action":"off"}`); v.On || !v.Off {
		t.Fatalf("env off: %+v", v)
	}
	if v := post4(`{"action":"save","key":""}`); !v.On || v.Source != "env" {
		t.Fatalf("env on again: %+v", v)
	}
	if !strings.Contains(o4.Started(), "key from $LABREA_OTX_KEY") {
		t.Fatalf("start line %q", o4.Started())
	}

	// A file it cannot read is an error; the environment then applies.
	os.WriteFile(file, []byte("{"), 0o600)
	c5, _ := LoadIOCs("", nil)
	o5, _ := c5.NewOTX(f.URL, "", file, tel)
	if err := o5.LoadSettings(); err == nil || o5.key() != "" {
		t.Fatalf("a bad file: %v", err)
	}

	// Settings the check refuses at the start.
	for _, x := range [][2]string{{"http://otx.example.net", ""}, {"https://u:p@otx.example.net", ""}, {"ftp://otx.example.net", ""},
		{"https://otx.example.net", "bad key"}} {
		if _, err := c5.NewOTX(x[0], x[1], "", nil); err == nil || strings.Contains(err.Error(), "bad key") {
			t.Errorf("NewOTX %q: %v", x[0], err)
		}
	}
	if l := log.String(); strings.Contains(l, otxTestKey) || strings.Contains(l, "otx-env-key") || !strings.Contains(l, `"event":"otx_settings"`) {
		t.Errorf("log: %s", l)
	}
}

// The status page's adversaries carry the 0-Day flag and the check's state, and the page gets the
// check's own state; neither holds the key.
func TestOTXStatusPage(t *testing.T) {
	docReportable(t)
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeOTX(t, map[string]int{"203.0.113.9": 2})
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.NoDelay = true
	s.T.IOC, _ = LoadIOCs("", p)
	if s.OTX, err = s.T.IOC.NewOTX(f.URL, otxTestKey, "", s.Tel); err != nil {
		t.Fatal(err)
	}
	s.OTX.every = 0
	a, _ := s.T.Resolve(nil, "fp|198.51.100.7")
	b, _ := s.T.Resolve(nil, "fp|203.0.113.9")
	for len(s.OTX.queue) > 0 {
		s.OTX.step(context.Background(), <-s.OTX.queue)
	}
	const tok = "admin-token-0123456789"
	h := s.Admin(tok, "", &[]Listening{})
	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), otxTestKey) {
		t.Fatalf("%d: %s", rec.Code, rec.Body)
	}
	var st struct {
		Adversaries []AdversaryView
		OTX         otxView `json:"otx"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	got := map[string]AdversaryView{}
	for _, v := range st.Adversaries {
		got[v.ID] = v
	}
	if v := got[a.ID]; !v.ZeroDay || v.OTX == nil || v.OTX.State != otxUnseen || v.OTX.Addr != "198.51.100.7" || v.OTX.Checked.IsZero() {
		t.Fatalf("0-Day adversary: %+v %+v", v, v.OTX)
	}
	if v := got[b.ID]; v.ZeroDay || v.OTX == nil || v.OTX.State != otxSeen || v.OTX.Pulses != 2 {
		t.Fatalf("seen adversary: %+v %+v", v, v.OTX)
	}
	if !st.OTX.On || st.OTX.Source != "env" || st.OTX.Done != 2 || st.OTX.ZeroDay != 1 {
		t.Fatalf("otx: %+v", st.OTX)
	}
	if strings.Contains(log.String(), otxTestKey) {
		t.Fatal("the key is in the log")
	}
}
