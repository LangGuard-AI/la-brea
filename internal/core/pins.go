package core

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Guessed passwords are pinned per cluster (owner decision P3-24): the first guess the policy
// accepts for an account (realm and user@host) in a cluster is the account's password for every
// adversary of the cluster, until pinTTL after it was pinned; then the next accepted guess pins it
// again. An adversary in no cluster is its own scope. Adversaries in other clusters guess on their
// own, so each new tool still gets in on its own guess. A session's own pin (Tracker.pins) still
// comes first: a session keeps the password it logged on with.
const (
	pinTTL = 72 * time.Hour
	// clusterPinMax bounds the cluster pins kept, about 2 MB. Past it a new guess pins only its
	// own session, until old pins expire.
	clusterPinMax = 20000
)

type clusterPin struct {
	pw string
	at time.Time
}

// pinScope is the ID of the cluster a's root is in, or the root's own ID when it has none. Caller
// holds t.mu.
func pinScope(a *Adversary) string {
	a = root(a)
	if c := clusterRoot(a.cl); c != nil {
		return c.ID
	}
	return a.ID
}

// clusterGuess applies the cluster's pin for account key (realm\x00user) to pw, a guess the
// policy takes for a: true when the cluster has no live pin for it (pw becomes the pin) or pw is
// the pin. Caller holds t.mu.
func (t *Tracker) clusterGuess(a *Adversary, key, pw string) bool {
	now := t.now()
	ck := pinScope(a) + "\x00" + key
	if p, ok := t.cpins[ck]; ok && now.Sub(p.at) < pinTTL {
		return p.pw == pw
	}
	if t.cpins == nil {
		t.cpins = map[string]clusterPin{}
	}
	if _, ok := t.cpins[ck]; !ok && len(t.cpins) >= clusterPinMax {
		t.prunePinsLocked(now)
		if len(t.cpins) >= clusterPinMax {
			return true // the session's own pin holds it
		}
	}
	t.cpins[ck] = clusterPin{pw: pw, at: now}
	return true
}

// prunePinsLocked drops the pins older than pinTTL. Caller holds t.mu.
func (t *Tracker) prunePinsLocked(now time.Time) {
	for k, p := range t.cpins {
		if now.Sub(p.at) >= pinTTL {
			delete(t.cpins, k)
		}
	}
}

// pinRec is a cluster pin in tracker.jsonl: the guessed password in clear, as cred_tried logs it.
type pinRec struct {
	T     string    `json:"t"`     // "pin"
	Scope string    `json:"scope"` // the cluster's (or the adversary's) ID
	Key   string    `json:"key"`   // realm\x00user@host
	PW    string    `json:"pw"`
	At    time.Time `json:"at"`
}

// pinRecsLocked are the live cluster pins for a save, newest first, their strings made safe for
// JSON (encStr). Caller holds t.mu.
func (t *Tracker) pinRecsLocked(now time.Time) []*pinRec {
	var out []*pinRec
	for k, p := range t.cpins {
		scope, key, _ := strings.Cut(k, "\x00")
		if now.Sub(p.at) < pinTTL {
			out = append(out, &pinRec{T: "pin", Scope: scope, Key: encStr(key), PW: encStr(p.pw), At: p.at})
		}
	}
	slices.SortFunc(out, func(x, y *pinRec) int { return cmp.Or(y.At.Compare(x.At), cmp.Compare(x.Scope+x.Key, y.Scope+y.Key)) })
	return out
}

// loadPinsLocked restores the cluster pins a file held: those younger than pinTTL with a valid
// scope and key, at most clusterPinMax, newest first. A pin from the future (a clock set back) is
// dropped. Caller holds t.mu.
func (t *Tracker) loadPinsLocked(recs []pinRec, now time.Time, st *TrackerLoadStats) {
	slices.SortStableFunc(recs, func(x, y pinRec) int { return y.At.Compare(x.At) })
	for _, r := range recs {
		key, pw := decStr(r.Key), decStr(r.PW)
		switch {
		case !trackerIDRe.MatchString(r.Scope) || strings.Count(key, "\x00") != 1 || len(key) > 2*credMax || pw == "" || len(pw) > guessMax ||
			r.At.After(now.Add(time.Minute)):
			st.Skipped++
			continue
		case now.Sub(r.At) >= pinTTL:
			st.Expired++
			continue
		case len(t.cpins) >= clusterPinMax:
			return
		}
		if t.cpins == nil {
			t.cpins = map[string]clusterPin{}
		}
		if ck := r.Scope + "\x00" + key; t.cpins[ck].pw == "" {
			t.cpins[ck] = clusterPin{pw: pw, at: r.At}
		}
	}
}
