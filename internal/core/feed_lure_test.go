package core

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// lureOf is an object's x_labrea_lure, nil when it has none.
func lureOf(o map[string]any) (out []string) {
	l, _ := o["x_labrea_lure"].([]any)
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// isAddrPattern says whether p is an address indicator's pattern: one IPv4 or IPv6 address.
func isAddrPattern(p string) bool {
	return strings.HasPrefix(p, "[ipv4-addr:value = ") || strings.HasPrefix(p, "[ipv6-addr:value = ")
}

// An address indicator says how the adversaries that showed it came in (x_labrea_lure): credential
// for a lure credential used (a lure kit's, or a lure canary's value handed to a seep client), seep
// for a client of a 404 seep site, both, or nothing for an ordinary adversary, also one that used a
// canary planted inside the world or read the lure canary's account there (it found it by scanning
// La Brea), or used a lure canary's value no live session holds. A merge keeps it, the operator's lure use adds nothing, no
// other object carries it, and the seep site's name is not in the feed.
func TestFeedLure(t *testing.T) {
	docReportable(t)
	tr, _, _ := trackTracker(t)
	c, _ := LoadIOCs("", nil)
	tr.IOC = c
	tr.LureKey, tr.Lures = testLureKey, []string{"shop"}
	tr.SetOperatorNets(netsOf(t, "192.0.2.0/24"))
	pw := LurePassword(testLureKey, "shop", "web:admin", "svc")
	seen := func(ip, ua string) *Adversary {
		a, _ := tr.Resolve(nil, "ua:"+ua+"|"+ip)
		tr.See("ip", ip, "http", a.ID, ip, "", "")
		tr.See("ua", ua, "http", a.ID, ip, "", "")
		return a
	}
	cred := seen("198.51.100.10", "EvilCred/1.0")
	if !tr.CheckIssued(cred, "web:admin", "svc", pw) { // hostile by the lure's use alone
		t.Fatal("lure credential refused")
	}
	sp := seen("198.51.100.11", "EvilSeep/1.0")
	c.setSeep(sp.ID, "acme-www")
	tr.Advance(sp, 1)
	both := seen("2001:db8:5::12", "EvilBoth/1.0")
	c.setSeep(both.ID, "acme-www")
	tr.CheckIssued(both, "web:admin", "svc", pw)
	trackHostile(tr, "203.0.113.13", "EvilPlain/1.0")
	host := trackHostile(tr, "203.0.113.14", "EvilHost/1.0")
	m := seen("203.0.113.15", "EvilMerged/1.0") // a seep adversary linked to an ordinary one
	c.setSeep(m.ID, "acme-www")
	tr.merge(host, m)
	const vcRealm, vcUser = "vcenter", "svc-vcbackup@vsphere.local"
	tr.Canary(vcRealm, vcUser, "vcenter-backup", testCanaryKey) // in a backup script on a fake file server
	tr.LureCanary("web:admin", "au_support", "seep-backoffice", testCanaryKey)
	inWorld := seen("203.0.113.16", "EvilCanary/1.0")
	if !tr.CheckIssued(inWorld, vcRealm, vcUser, tr.Issue(inWorld, vcRealm, vcUser)) {
		t.Fatal("the in-world canary refused")
	}
	if a := c.adv[inWorld.ID]; a == nil || !slices.Contains(a.Why, "lure") || a.Lured {
		t.Fatalf("the in-world canary's use: %+v, want why lure and not lured", a)
	}
	bait := seen("203.0.113.17", "EvilBait/1.0") // a seep client handed the bait file's value
	c.setSeep(bait.ID, "acme-www")
	if !tr.CheckIssued(bait, "web:admin", "au_support", tr.Issue(bait, "web:admin", "au_support")) {
		t.Fatal("the lure canary refused")
	}
	dump := seen("203.0.113.19", "EvilDump/1.0") // the same account, read inside the world (a SQL dump)
	if !tr.CheckIssued(dump, "web:admin", "au_support", tr.Issue(dump, "web:admin", "au_support")) {
		t.Fatal("the lure canary's in-world value refused")
	}
	if a := c.adv[dump.ID]; a == nil || !slices.Contains(a.Why, "lure") || a.Lured {
		t.Fatalf("the lure canary's in-world use: %+v, want why lure and not lured", a)
	}
	orphan := seen("203.0.113.18", "EvilOrphan/1.0") // a lure canary's secret no live session holds
	if !tr.CheckIssued(orphan, "web:admin", "au_support", canarySecret(testCanaryKey, "seep-backoffice")) {
		t.Fatal("the lure canary's orphan secret refused")
	}

	vers := func() map[string]string {
		v := map[string]string{}
		for _, f := range c.Feed() {
			v[f.oid] = f.pushVer()
		}
		return v
	}
	before := vers()
	op, _ := tr.Resolve(nil, "ua:check|192.0.2.10")
	tr.See("ip", "192.0.2.10", "http", op.ID, "192.0.2.10", "", "")
	if !tr.CheckIssued(op, "web:admin", "svc", pw) {
		t.Fatal("the operator's lure use refused")
	}
	if a := c.adv[op.ID]; a != nil {
		t.Errorf("the operator's lure use made a record: %+v", a)
	}
	if after := vers(); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Error("the operator's lure use changed the feed")
	}

	objs := feedObjects(t, c)
	want := map[string][]string{
		"[ipv4-addr:value = '198.51.100.10']":  {"credential"},
		"[ipv4-addr:value = '198.51.100.11']":  {"seep"},
		"[ipv6-addr:value = '2001:db8:5::12']": {"credential", "seep"},
		"[ipv4-addr:value = '203.0.113.13']":   nil,
		"[ipv4-addr:value = '203.0.113.14']":   {"seep"}, // the linked adversary is one: all it showed came in through the seep
		"[ipv4-addr:value = '203.0.113.15']":   {"seep"},
		"[ipv4-addr:value = '203.0.113.16']":   nil, // reported (a canary's use is hostile), not lured
		"[ipv4-addr:value = '203.0.113.17']":   {"credential", "seep"},
		"[ipv4-addr:value = '203.0.113.18']":   nil, // an orphan value says nothing of where it was handed out
		"[ipv4-addr:value = '203.0.113.19']":   nil, // read inside the world: not lured
	}
	got := map[string][]string{}
	for _, o := range objs {
		p, _ := o["pattern"].(string)
		if _, ok := want[p]; ok && o["type"] == "indicator" && o["revoked"] != true {
			got[p] = lureOf(o)
		}
		if _, has := o["x_labrea_lure"]; has && (o["type"] != "indicator" || !isAddrPattern(p)) {
			t.Errorf("%s %s %q carries x_labrea_lure", o["type"], o["id"], p)
		}
	}
	for p, w := range want {
		if l, ok := got[p]; !ok || !slices.Equal(l, w) {
			t.Errorf("%s: x_labrea_lure %q (in the feed: %v), want %q", p, l, ok, w)
		}
	}
	if indicatorFor(objs, "EvilCred/1.0") == "" || indicatorFor(objs, "EvilBoth/1.0") == "" {
		t.Error("a lured adversary's user agent is not reported: the check on other patterns proves nothing")
	}
	if indicatorFor(objs, "192.0.2.10") != "" {
		t.Error("the operator's address is reported")
	}
	if b := string(must(c.Bundle())); strings.Contains(b, "acme") {
		t.Error("the feed holds the seep site's name")
	}
}

// When x_labrea_lure changes with no new sighting, the indicator gets a new version (modified), and
// the push sends it again, alone; a later change sends it again too.
func TestFeedLurePush(t *testing.T) {
	docReportable(t)
	c, _ := LoadIOCs("", nil)
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	a, _ := tr.Resolve(nil, "fp|198.51.100.20")
	c.See("ip", "198.51.100.20", "smb", a.ID, "198.51.100.20", "login", "")

	var mu sync.Mutex
	got := map[string][]map[string]any{} // STIX ID -> the copies the server took
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", taxiiType)
		switch {
		case r.Method == "GET" && r.URL.Path == "/api1/":
			fmt.Fprint(w, `{"title":"Intel","versions":["application/taxii+json;version=2.1"],"max_content_length":1048576}`)
		case r.Method == "GET" && r.URL.Path == "/api1/collections/c1/":
			fmt.Fprint(w, `{"id":"c1","title":"WAF","can_read":false,"can_write":true}`)
		case r.Method == "POST" && r.URL.Path == "/api1/collections/c1/objects/":
			var env struct{ Objects []map[string]any }
			if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
				http.Error(w, `{"title":"bad envelope"}`, http.StatusBadRequest)
				return
			}
			for _, o := range env.Objects {
				got[o["id"].(string)] = append(got[o["id"].(string)], o)
			}
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(map[string]any{"id": "s1", "status": "complete", "success_count": len(env.Objects), "failure_count": 0})
		default:
			http.Error(w, `{"title":"not found"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()
	p, err := c.NewFeedPush(srv.URL+"/api1/collections/c1/", "", "", "push-token-0123")
	if err != nil {
		t.Fatal(err)
	}
	p.waits = []time.Duration{0}
	ctx := context.Background()
	sends := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, l := range got {
			n += len(l)
		}
		return n
	}
	if err := p.push(ctx); err != nil {
		t.Fatal(err)
	}
	ind := indicatorFor(feedObjects(t, c), "198.51.100.20")
	mu.Lock()
	if ind == "" || len(got[ind]) != 1 || got[ind][0]["x_labrea_lure"] != nil {
		t.Fatalf("first push: indicator %q sent as %v", ind, got[ind])
	}
	mu.Unlock()

	for i, step := range []struct {
		do   func()
		want []string
		only bool // the indicator alone goes again
	}{
		{func() { c.setSeep(a.ID, "acme-www") }, []string{"seep"}, true}, // no sighting, no new last seen
		{func() { c.flagLured(a.ID) }, []string{"credential", "seep"}, false},
	} {
		clock = clock.Add(time.Hour)
		n := sends()
		step.do()
		if err := p.push(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		l := got[ind]
		if len(l) != i+2 || l[i+1]["modified"] != stixTime(clock) || !slices.Equal(lureOf(l[i+1]), step.want) {
			t.Errorf("step %d: indicator sent %d times, last %v, want modified %s and x_labrea_lure %q", i, len(l), l[len(l)-1], stixTime(clock), step.want)
		}
		mu.Unlock()
		if sent := sends() - n; step.only && sent != 1 {
			t.Errorf("step %d: %d objects sent again, want the indicator alone", i, sent)
		}
	}
}

// Only the seep-bait plug-in's canary is a lure: its bait files are on the operator's own app. The
// other plug-ins' canaries are inside the world.
func TestLureCanaries(t *testing.T) {
	s, _ := seepBaitServer(t, "")
	s.T.mu.Lock()
	defer s.T.mu.Unlock()
	others := 0
	for k, c := range s.T.canaries {
		if c.lure != (c.name == "seep-backoffice") {
			t.Errorf("canary %s (%q): lure %v", c.name, k, c.lure)
		}
		if c.name != "seep-backoffice" {
			others++
		}
	}
	if !slices.ContainsFunc(slices.Collect(maps.Values(s.T.canaries)), func(c canary) bool { return c.name == "seep-backoffice" }) || others == 0 {
		t.Fatalf("canaries %v: want seep-backoffice and at least one other", s.T.canaries)
	}
}
