package core

import (
	"cmp"
	"runtime"
	"slices"
	"strings"
	"time"

	"labrea/internal/world"
)

// advCap bounds the live adversaries the tracker holds. Each new DNS or Kerberos source makes an
// adversary, and a UDP source can be forged: without a cap a spoofed flood fills memory before the
// idle sweep. At the cap the oldest idle adversaries are forgotten to make room, and a new DNS or
// Kerberos source joins one shared adversary for its /24. A variable for the tests.
var advCap = 20000

// spoofable reports whether a fingerprint key is the DNS or Kerberos listener's, whose UDP source
// can be forged (their TCP clients share the key).
func spoofable(fpIP string) bool {
	return strings.HasPrefix(fpIP, "dns|") || strings.HasPrefix(fpIP, "krb|")
}

// newAdversaryLocked makes an adversary in a cluster of its own. Its operator flag and its ann.ops
// entry are set here, before any event of it is logged. Caller holds t.mu.
func (t *Tracker) newAdversaryLocked(id, first, ip string, created time.Time, op bool) *Adversary {
	a := &Adversary{ID: id, Overlay: &world.Overlay{}, issued: map[string]string{}, sem: make(chan struct{}, t.budget.Concurrent),
		first: first, ip: ip, created: created, operator: op}
	// an adversary dropped without Sweep (a self-test's, a replay's) still leaves the global overlay count
	runtime.AddCleanup(a, (*world.Overlay).Release, a.Overlay)
	a.cl = newCluster(id, created)
	t.nlive++
	t.gen++
	if op {
		t.ann.mu.Lock()
		t.ann.ops[id] = true
		t.ann.mu.Unlock()
	}
	return a
}

// evictLocked forgets the oldest idle adversaries to make room under advCap, a hundredth of it at a
// time: first those with nothing held open, among them first those only DNS or Kerberos made that
// got nowhere, then the longest idle. Caller holds t.mu.
func (t *Tracker) evictLocked() {
	var all []*Adversary
	seen := map[*Adversary]bool{}
	for _, a := range t.keys {
		if a = root(a); !seen[a] {
			seen[a] = true
			all = append(all, a)
		}
	}
	n := len(all) - advCap + max(advCap/100, 1)
	if n <= 0 {
		t.nlive = len(all)
		return
	}
	rank := func(a *Adversary) int {
		r := 0
		if a.open > 0 {
			r += 2
		}
		if !spoofable(a.first) || a.Stage > 0 {
			r++
		}
		return r
	}
	slices.SortFunc(all, func(x, y *Adversary) int {
		return cmp.Or(cmp.Compare(rank(x), rank(y)), x.LastSeen.Compare(y.LastSeen))
	})
	for _, a := range all[:n] {
		t.forgetLocked(a)
	}
	t.nlive = len(all) - n
	t.gen++
}

// forgetLocked drops a from the tracker as the idle sweep does: its keys, auth tokens, per-address
// entries and credentials. A connection still open on it keeps working; its next one makes a new
// adversary. Caller holds t.mu.
func (t *Tracker) forgetLocked(a *Adversary) {
	ips := map[string]bool{a.ip: true}
	for _, k := range a.keys {
		delete(t.keys, k)
		if tok, ok := strings.CutPrefix(k, "k:"); ok {
			delete(t.auth, tok)
		} else {
			ips[k[strings.LastIndexByte(k, '|')+1:]] = true
		}
	}
	a.keys = nil
	for ip := range ips {
		if l := slices.DeleteFunc(t.perIP[ip], func(x *Adversary) bool { return root(x) == a }); len(l) == 0 {
			delete(t.perIP, ip)
		} else {
			t.perIP[ip] = l
		}
	}
	for k := range a.creds {
		if o := t.cred[k]; o != nil && root(o) == a {
			delete(t.cred, k)
			i := strings.LastIndexByte(k, 0)
			if delete(t.byUser[k[:i]], k[i+1:]); len(t.byUser[k[:i]]) == 0 {
				delete(t.byUser, k[:i])
			}
		}
	}
	a.Overlay.Release() // forgotten: its bytes leave the global overlay cap
	t.ann.mu.Lock()
	delete(t.ann.ops, a.ID)
	t.ann.mu.Unlock()
}
