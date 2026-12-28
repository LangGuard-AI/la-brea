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
// idle sweep. At the cap the oldest idle adversaries are forgotten to make room, and near it
// (shareNear) a new DNS or Kerberos source joins one shared adversary for its /24. A variable for
// the tests.
var advCap = 20000

// spoofable reports whether a fingerprint key's source can be forged: the DNS or Kerberos
// listener's UDP source (their TCP clients share the key), or a seep site's attested client.
func spoofable(fpIP string) bool {
	return strings.HasPrefix(fpIP, "dns|") || strings.HasPrefix(fpIP, "krb|") || strings.HasPrefix(fpIP, "seep|")
}

// newAdversaryLocked makes an adversary in a cluster of its own. Its operator flag and its ann.ops
// and ann.seep entries are set here, before any event of it is logged. Caller holds t.mu.
func (t *Tracker) newAdversaryLocked(id, first, ip string, created time.Time, op bool) *Adversary {
	a := &Adversary{ID: id, Overlay: &world.Overlay{}, issued: map[string]string{}, sem: make(chan struct{}, t.budget.Concurrent),
		first: first, ip: ip, created: created, operator: op}
	// an adversary dropped without Sweep (a self-test's, a replay's) still leaves the global overlay count
	runtime.AddCleanup(a, (*world.Overlay).Release, a.Overlay)
	a.cl = newCluster(id, created)
	t.nlive++
	t.gen++
	if site := seepKeySite(first); op || site != "" {
		t.ann.mu.Lock()
		if op {
			t.ann.ops[id] = true
		}
		if site != "" {
			t.ann.seep[id] = site
		}
		t.ann.mu.Unlock()
	}
	return a
}

// evictBatch is how many adversaries one eviction forgets: a hundredth of advCap.
func evictBatch() int { return max(advCap/100, 1) }

// shareNear says the tracker is close enough to advCap that a new DNS or Kerberos source shares its
// /24's adversary: from one eviction batch under the cap, so an eviction does not open room that
// forged sources fill again one adversary each. Caller holds t.mu.
func (t *Tracker) shareNear() bool { return t.nlive >= advCap-evictBatch() }

// evictLocked forgets the oldest idle adversaries to make room under advCap, a hundredth of it at a
// time: first those with nothing held open; among them first those still at recon, then those past
// it; at each, first those a source that can be forged made (spoofable); in each, the longest idle
// first. Caller holds t.mu.
func (t *Tracker) evictLocked() {
	var all []*Adversary
	seen := map[*Adversary]bool{}
	for _, a := range t.keys {
		if a = root(a); !seen[a] {
			seen[a] = true
			all = append(all, a)
		}
	}
	n := len(all) - advCap + evictBatch()
	if n <= 0 {
		t.nlive = len(all)
		return
	}
	rank := func(a *Adversary) int {
		r := 0
		if a.open > 0 {
			r += 4
		}
		if a.Stage > 0 {
			r += 2
		}
		if !spoofable(a.first) {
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
			t.dropCred(k)
			i := strings.LastIndexByte(k, 0)
			if delete(t.byUser[k[:i]], k[i+1:]); len(t.byUser[k[:i]]) == 0 {
				delete(t.byUser, k[:i])
			}
		}
	}
	a.Overlay.Release() // forgotten: its bytes leave the global overlay cap
	// its ann.ops entry stays (annOpsMax): a connection still open on it logs under its ID
}

// Per-adversary key caps. Once an address has made PerIP adversaries, each new fingerprint from it
// joins the last one, and each logon binds a token: without a cap one client grows t.keys and its
// tracker.jsonl line without bound. Variables for the tests.
var (
	advFPMax  = 64  // f: keys
	advTokMax = 256 // k: keys (session and auth cookies)
)

// trimKeysLocked drops a's oldest f: keys past advFPMax, and its oldest k: keys past advTokMax,
// those with no logon behind them (t.auth) first. A dropped fingerprint resolves again through its
// address; a dropped token is a session that expired. Caller holds t.mu.
func (t *Tracker) trimKeysLocked(a *Adversary) {
	logon := func(tok string) bool { _, ok := t.auth[tok]; return ok }
	nf, nk, plain := 0, 0, 0
	for _, k := range a.keys {
		if tok, ok := strings.CutPrefix(k, "k:"); !ok {
			nf++
		} else if nk++; !logon(tok) {
			plain++
		}
	}
	if nf <= advFPMax && nk <= advTokMax {
		return
	}
	dropF, dropK := max(nf-advFPMax, 0), max(nk-advTokMax, 0)
	dropPlain := min(dropK, plain) // tokens with no logon go first, then the oldest logons
	dropAuth := dropK - dropPlain
	kept := a.keys[:0]
	for _, k := range a.keys {
		tok, isTok := strings.CutPrefix(k, "k:")
		drop := false
		switch {
		case !isTok && dropF > 0:
			dropF, drop = dropF-1, true
		case isTok && !logon(tok) && dropPlain > 0:
			dropPlain, drop = dropPlain-1, true
		case isTok && logon(tok) && dropAuth > 0:
			dropAuth, drop = dropAuth-1, true
		}
		if !drop {
			kept = append(kept, k)
			continue
		}
		if x := t.keys[k]; x != nil && root(x) == a {
			delete(t.keys, k)
			if isTok {
				delete(t.auth, tok)
			}
		}
	}
	clear(a.keys[len(kept):])
	a.keys = kept
	t.gen++
}
