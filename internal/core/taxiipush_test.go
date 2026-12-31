package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The push sends the feed to a remote collection once, then only what changed. A refused object is
// not marked sent, a 413 halves the request, and the watermark survives a restart.
func TestFeedPush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, _ := LoadIOCs(path, nil)
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	see := func(i int) {
		ip := fmt.Sprintf("11.9.9.%d", i)
		a, _ := tr.Resolve(nil, "fp|"+ip)
		c.See("ip", ip, "http", a.ID, ip, "login", "")
		tr.Advance(a, 1)
		tr.Attack(a, []string{"T1190"})
	}
	for i := 1; i <= 3; i++ {
		see(i)
	}

	var mu sync.Mutex
	got := map[string]int{} // STIX ID -> times the server took it
	refuse, too, posts := "", 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer push-token-0123" || r.Header.Get("Accept") != taxiiType {
			http.Error(w, `{"title":"no"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", taxiiType)
		switch {
		case r.Method == "GET" && r.URL.Path == "/api1/":
			fmt.Fprint(w, `{"title":"Intel","versions":["application/taxii+json;version=2.1"],"max_content_length":10485760}`)
		case r.Method == "GET" && r.URL.Path == "/api1/collections/c1/":
			fmt.Fprint(w, `{"id":"c1","title":"Sensors","can_read":true,"can_write":true}`)
		case r.Method == "POST" && r.URL.Path == "/api1/collections/c1/objects/" && r.Header.Get("Content-Type") == taxiiType:
			if too > 0 {
				too--
				http.Error(w, `{"title":"too large"}`, http.StatusRequestEntityTooLarge)
				return
			}
			posts++
			var env struct{ Objects []map[string]any }
			if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
				http.Error(w, `{"title":"bad envelope"}`, http.StatusBadRequest)
				return
			}
			var fails []map[string]string
			for _, o := range env.Objects {
				if id := o["id"].(string); id == refuse {
					fails = append(fails, map[string]string{"id": id, "message": "rejected"})
				} else {
					got[id]++
				}
			}
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(map[string]any{"id": "s1", "status": "complete", "failure_count": len(fails), "failures": fails, "success_count": len(env.Objects) - len(fails)})
		default:
			http.Error(w, `{"title":"not found"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()
	coll := srv.URL + "/api1/collections/c1/"
	push := func(c *IOCs) *FeedPush {
		p, err := c.NewFeedPush(coll, "", "", "push-token-0123")
		if err != nil {
			t.Fatal(err)
		}
		p.waits = []time.Duration{0}
		return p
	}
	vers := func(c *IOCs) map[string]string {
		m := map[string]string{}
		for _, f := range c.Feed() {
			m[f.oid] = f.pushVer()
		}
		return m
	}
	ctx := context.Background()

	p := push(c)
	before := vers(c)
	for id := range before {
		if strings.HasPrefix(id, "indicator--") {
			refuse = id
			break
		}
	}
	too = 1
	if err := p.push(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(got) != len(before)-1 || got[refuse] != 0 || p.limit >= 10<<20 {
		t.Fatalf("first push: took %d of %d objects (refused %d), limit %d", len(got), len(before), got[refuse], p.limit)
	}
	mu.Unlock()
	if st := p.Stats(); st["pending"] != 1 || st["error"] == "" {
		t.Fatalf("health after a refusal: %v", st)
	}

	n := posts
	if err := p.push(ctx); err != nil || posts != n {
		t.Fatalf("nothing changed, yet %d posts (%v)", posts-n, err)
	}
	see(4)
	after := vers(c)
	if err := p.push(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	for id, v := range after {
		switch {
		case id == refuse:
		case before[id] == v && got[id] != 1:
			t.Errorf("%s unchanged but sent %d times", id, got[id])
		case got[id] == 0:
			t.Errorf("%s new or changed but not sent", id)
		}
	}
	mu.Unlock()

	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c2, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	n = posts
	p2 := push(c2)
	if err := p2.push(ctx); err != nil || posts != n+1 {
		t.Fatalf("after a restart: %d posts (%v)", posts-n, err)
	}
	mu.Lock()
	for id := range after {
		if id != refuse && got[id] > 2 {
			t.Errorf("%s sent again after the restart", id)
		}
	}
	mu.Unlock()

	// the operator ignores the addresses: the relationships go again, revoked; the attack-pattern stays
	c2.SetIgnore("11.9.9.0/24")
	c2.mu.Lock()
	c2.dirty()
	c2.mu.Unlock()
	if err := p2.push(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	rels, aps := 0, 0
	for id := range after {
		switch {
		case id == refuse:
		case strings.HasPrefix(id, "relationship--"):
			rels++
			if got[id] != 2 {
				t.Errorf("%s sent %d times", id, got[id])
			}
		case strings.HasPrefix(id, "attack-pattern--"):
			aps++
			if got[id] != 1 {
				t.Errorf("%s sent %d times", id, got[id])
			}
		}
	}
	if rels < 3 || aps != 1 {
		t.Errorf("%d relationships, %d attack-patterns", rels, aps)
	}
}

// With no request for pushAlive, the push reads the collection: one GET without a body, never
// objects, so a receiver can tell a quiet feed from a push that stopped. A POST resets the time.
func TestFeedPushLiveness(t *testing.T) {
	c, _ := LoadIOCs(filepath.Join(t.TempDir(), "iocs.json"), nil)
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	var mu sync.Mutex
	var reqs []string // "METHOD path", with " +body" when the request had one
	writable := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		req := r.Method + " " + r.URL.Path
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			req += " +body"
		}
		reqs = append(reqs, req)
		w.Header().Set("Content-Type", taxiiType)
		switch {
		case r.Method == "GET" && r.URL.Path == "/api1/":
			fmt.Fprint(w, `{"title":"Intel","versions":["application/taxii+json;version=2.1"]}`)
		case r.Method == "GET" && r.URL.Path == "/api1/collections/c1/":
			fmt.Fprintf(w, `{"id":"c1","title":"Sensors","can_read":false,"can_write":%v}`, writable)
		case r.Method == "POST" && r.URL.Path == "/api1/collections/c1/objects/":
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"id":"s1","status":"complete","failure_count":0}`)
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
	push := func() []string {
		t.Helper()
		mu.Lock()
		reqs = nil
		mu.Unlock()
		if err := p.push(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return reqs
	}

	push() // discovery, and the feed if it holds anything
	if got := push(); len(got) != 0 {
		t.Fatalf("nothing to send, yet %v", got)
	}
	p.talked = time.Now().Add(-pushAlive + time.Minute)
	if got := push(); len(got) != 0 {
		t.Fatalf("a minute before pushAlive: %v", got)
	}
	p.talked = time.Now().Add(-pushAlive)
	if got := push(); !slices.Equal(got, []string{"GET /api1/collections/c1/"}) {
		t.Fatalf("after pushAlive: %v, want one GET of the collection", got)
	}
	if got := push(); len(got) != 0 {
		t.Fatalf("right after the read: %v", got)
	}

	// objects to send: the POST is the sign of life, no read with it
	ip := "11.9.8.1"
	a, _ := tr.Resolve(nil, "fp|"+ip)
	c.See("ip", ip, "http", a.ID, ip, "login", "")
	tr.Advance(a, 1)
	tr.Attack(a, []string{"T1190"})
	p.talked = time.Now().Add(-pushAlive)
	if got := push(); !slices.Equal(got, []string{"POST /api1/collections/c1/objects/ +body"}) {
		t.Fatalf("with objects to send: %v", got)
	}

	// a read that fails fails the push, and the next push discovers the collection again
	mu.Lock()
	writable = false
	mu.Unlock()
	p.talked = time.Now().Add(-pushAlive)
	if err := p.push(ctx); err == nil || !strings.Contains(err.Error(), "can_write is false") || p.ready {
		t.Fatalf("can_write false: %v, ready %v", err, p.ready)
	}
}

func TestFeedPushSettings(t *testing.T) {
	c, _ := LoadIOCs("", nil)
	for _, bad := range []struct{ url, user, pass, tok string }{
		{"http://intel.example.com/api1/collections/c1/", "", "", "t"},          // clear text off loopback
		{"https://u:p@intel.example.com/api1/collections/c1/", "", "", "t"},     // credentials in the URL
		{"https://intel.example.com/api1/", "", "", "t"},                        // not a collection
		{"https://intel.example.com/api1/collections/c1/objects/", "", "", "t"}, // a collection's endpoint
		{"https://intel.example.com/api1/collections/c1/", "u", "p", "t"},       // both kinds of credential
		{"https://intel.example.com/api1/collections/c1/", "u", "", ""},         // a user without a password
	} {
		if _, err := c.NewFeedPush(bad.url, bad.user, bad.pass, bad.tok); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, ok := range []string{"https://intel.example.com/api1/collections/c1/", "http://127.0.0.1:9000/taxii2/api1/collections/c1", "http://[::1]:9000/a/collections/c1/"} {
		if p, err := c.NewFeedPush(ok, "", "", "t"); err != nil || p.root+"collections/" != p.coll[:len(p.root)+len("collections/")] {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
