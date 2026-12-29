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
	pw  string
	at  time.Time
	set bool // set in a shell (SetPassword), not guessed
}

// pinScope is the ID of the cluster a's root is in, or the root's own ID when it has none. joined
// is true when other clusters joined that cluster. Caller holds t.mu.
func pinScope(a *Adversary) (scope string, joined bool) {
	a = root(a)
	if c := clusterRoot(a.cl); c != nil {
		return c.ID, len(c.Rules) > 0
	}
	return a.ID, false
}

// clusterGuess applies the cluster's pin for account key (realm\x00user) to pw, a guess the
// policy takes for a: true when the cluster has no live pin for it (pw becomes the pin) or pw is
// the pin. Caller holds t.mu.
func (t *Tracker) clusterGuess(a *Adversary, key, pw string) bool {
	now := t.now()
	scope, joined := pinScope(a)
	ck := scope + "\x00" + key
	if p, ok := t.cpins[ck]; ok && now.Sub(p.at) < pinTTL {
		return p.pw == pw
	}
	if joined {
		if p, ok := t.joinedPinLocked(scope, key, now); ok {
			return p.pw == pw
		}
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

// joinedPinLocked finds the live pins for key made in clusters that have since joined scope's
// cluster (their ID resolves to scope through ann.join), and moves the oldest to scope; the others
// are dropped. A pin of a cluster ann.join no longer resolves (past annJoinMax, or its founder
// swept and not in Members) is not found. Caller holds t.mu.
func (t *Tracker) joinedPinLocked(scope, key string, now time.Time) (clusterPin, bool) {
	var best clusterPin
	found := false
	t.ann.mu.Lock()
	for k, p := range t.cpins {
		s, rest, _ := strings.Cut(k, "\x00")
		if rest != key || s == scope || now.Sub(p.at) >= pinTTL || t.ann.clusterOf(s) != scope {
			continue
		}
		delete(t.cpins, k)
		if !found || p.at.Before(best.at) {
			best, found = p, true
		}
	}
	t.ann.mu.Unlock()
	if found {
		t.cpins[scope+"\x00"+key] = best
	}
	return best, found
}

// prunePinsLocked drops the pins older than pinTTL. Caller holds t.mu.
func (t *Tracker) prunePinsLocked(now time.Time) {
	for k, p := range t.cpins {
		if now.Sub(p.at) >= pinTTL {
			delete(t.cpins, k)
		}
	}
	for k, at := range t.setAt {
		if now.Sub(at) >= pinTTL {
			delete(t.setAt, k)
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
	Set   bool      `json:"set,omitempty"` // set in a shell
}

// pinRecsLocked are the live cluster pins for a save, newest first, their strings made safe for
// JSON (encStr). Caller holds t.mu.
func (t *Tracker) pinRecsLocked(now time.Time) []*pinRec {
	var out []*pinRec
	for k, p := range t.cpins {
		scope, key, _ := strings.Cut(k, "\x00")
		if now.Sub(p.at) < pinTTL {
			out = append(out, &pinRec{T: "pin", Scope: scope, Key: encStr(key), PW: encStr(p.pw), At: p.at, Set: p.set})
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
			t.cpins[ck] = clusterPin{pw: pw, at: r.At, set: r.Set}
			if r.Set {
				t.setLocked(key, r.At)
			}
		}
	}
}

// A key a session writes to an account's authorized_keys (keypin.go) is pinned to the session's
// root adversary: it logs on to that account on that host for whoever proves its private key, until
// pinTTL after the planter's latest write that held it. A live pin keeps its first planter: another
// adversary that writes the same public key (which anyone may copy) does not take it over. The
// logon joins the planter's cluster through the sshkey signal of the planter's latest write (which
// outlives the planter's sweep, and which trimSigs keeps while the pin lives). It does not merge
// into the planter: a public key is no proof that the planter holds its private half. When the
// planter merges into another adversary, its pins and signals go to that adversary. A write that
// takes the key out of the account's files ends the pin (UnpinKeys).
const (
	keyPinMax    = 4096 // key pins kept, about 1.5 MB in memory and in tracker.jsonl (trackerKeyPinBytes); past it a new key is not pinned until old ones expire
	keyPinAdvMax = 64   // live key pins one planter holds
	// keyPlantMax bounds the writes PlantKey remembers (planter, key and account), about 1.5 MB.
	keyPlantMax = 4 * keyPinMax
)

type keyPin struct {
	adv          string // the planter's root ID when it wrote the key
	typ, comment string
	at           time.Time
}

// keyPinKey is a pin's key: the key's SHA-256 fingerprint and user@host, the host lower-cased and
// with the world's suffix.
func (t *Tracker) keyPinKey(fp, user, host string) string {
	return fp + "\x00" + user + "@" + strings.ToLower(host) + t.suffix
}

// PlantKey records that a's root wrote key fp to user@host's authorized_keys. For an account with a
// login shell (login) it pins the key to a's root, or moves the time of the pin a's root holds, and
// records the write's sshkey signal. pinned is true when a's root holds the live pin after the write;
// it is false for an account with no login, when another planter holds the pin (it stays theirs),
// and when the pins are full or a's root holds keyPinAdvMax of them. fresh is true for a's root's
// first write of the key to the account, for its first write pinTTL or more after the last fresh one,
// and for a write that made the pin, so the write is logged once per planter, key and account in
// each pinTTL. A write PlantKey cannot remember (keyPlantMax) is fresh.
func (t *Tracker) PlantKey(a *Adversary, fp, typ, comment, user, host string, login bool) (pinned, fresh bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	now := t.now()
	k := t.keyPinKey(fp, user, host)
	fresh = t.plantedLocked(k+"\x00"+a.ID, now)
	if !login {
		return false, fresh
	}
	if p, ok := t.kpins[k]; ok && now.Sub(p.at) < pinTTL {
		if p.adv != a.ID {
			return false, fresh
		}
		p.at = now
		t.kpins[k] = p
		t.signalLocked(a, "sshkey", fp+"|"+a.ID, "") // the signal lives as long as the pin
		t.gen++
		return true, fresh
	}
	if t.kpins == nil {
		t.kpins = map[string]keyPin{}
	}
	if len(t.kpins) >= keyPinMax {
		t.pruneKeyPinsLocked(now)
	}
	n := 0
	for _, p := range t.kpins {
		if p.adv == a.ID && now.Sub(p.at) < pinTTL {
			n++
		}
	}
	if _, ok := t.kpins[k]; !ok && len(t.kpins) >= keyPinMax || n >= keyPinAdvMax {
		return false, fresh
	}
	t.kpins[k] = keyPin{adv: a.ID, typ: typ, comment: comment, at: now}
	t.signalLocked(a, "sshkey", fp+"|"+a.ID, "")
	t.gen++
	return true, true
}

// plantedLocked records a write of a key (key: the pin's key and the planter's root ID) and reports
// whether it is fresh: the first, or pinTTL or more after the last fresh one (a fixed period, so a
// planter that rewrites the key every hour is still logged once in each pinTTL). Past keyPlantMax
// writes, once the old ones are dropped, a write is not recorded and is reported as fresh.
// shortcut: kept in memory only, so after a restart a planter's next write of a key is logged
// again. Caller holds t.mu.
func (t *Tracker) plantedLocked(key string, now time.Time) bool {
	if at, ok := t.kplants[key]; ok && now.Sub(at) < pinTTL {
		return false
	}
	if t.kplants == nil {
		t.kplants = map[string]time.Time{}
	}
	if len(t.kplants) >= keyPlantMax {
		for k, at := range t.kplants {
			if now.Sub(at) >= pinTTL {
				delete(t.kplants, k)
			}
		}
		if len(t.kplants) >= keyPlantMax {
			return true
		}
	}
	t.kplants[key] = now
	return true
}

// KeyPinned reports whether a live pin holds key fp for user@host.
func (t *Tracker) KeyPinned(fp, user, host string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.kpins[t.keyPinKey(fp, user, host)]
	return ok && t.now().Sub(p.at) < pinTTL
}

// KeyLogon links a, which logged on with key fp as user@host, to the key's planter: a shows the
// planting's sshkey signal, so it joins the planter's cluster. a stays its own adversary. It gives
// the key's type and comment, and the planter while it is live (not swept, nor merged into another
// adversary since) and a is not it, of the same kind (operator or not); ok is false when no pin
// holds the key. Call it only after the key's signature was checked. shortcut: the live planter is
// found by a scan of the keys, as key logons are few.
func (t *Tracker) KeyLogon(a *Adversary, fp, user, host string) (typ, comment string, planter *Adversary, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.kpins[t.keyPinKey(fp, user, host)]
	if !ok {
		return "", "", nil, false
	}
	t.signalLocked(a, "sshkey", fp+"|"+p.adv, "")
	for _, x := range t.keys {
		if x = root(x); x.ID == p.adv {
			if a = root(a); x != a && x.operator == a.operator {
				planter = x
			}
			break
		}
	}
	return p.typ, p.comment, planter, true
}

// UnpinKeys drops the live pins a's root holds for user@host of the keys keep does not hold (by
// SHA-256 fingerprint): the planter took them out of the account's authorized_keys. The key's next
// write is a new plant. The pins of other planters stay. The sshkey signals stay until they expire.
func (t *Tracker) UnpinKeys(a *Adversary, user, host string, keep map[string]bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	acct := "\x00" + user + "@" + strings.ToLower(host) + t.suffix
	for k, p := range t.kpins {
		if fp, ok := strings.CutSuffix(k, acct); ok && p.adv == a.ID && !keep[fp] {
			delete(t.kpins, k)
			delete(t.kplants, k+"\x00"+a.ID)
			t.gen++
		}
	}
}

// mergeKeyPinsLocked gives a the key pins, their sshkey signals and the plant records of b, which
// merge folds into a (both root IDs): a writes the keys as their planter from now on, and a logon
// with one finds a. Caller holds t.mu.
func (t *Tracker) mergeKeyPinsLocked(a, b string) {
	for k, p := range t.kpins {
		if p.adv != b {
			continue
		}
		p.adv = a
		t.kpins[k] = p
		fp, _, _ := strings.Cut(k, "\x00")
		old, nk := "sshkey\x00"+fp+"|"+b, "sshkey\x00"+fp+"|"+a
		if s := t.sigs[old]; s != nil {
			if e := t.sigs[nk]; e == nil {
				s.key = fp + "|" + a
				t.sigs[nk] = s
			} else if s.last.After(e.last) {
				e.last = s.last
			}
			delete(t.sigs, old)
		}
	}
	for k, at := range t.kplants {
		if pk, ok := strings.CutSuffix(k, "\x00"+b); ok {
			delete(t.kplants, k)
			if nk := pk + "\x00" + a; t.kplants[nk].Before(at) {
				t.kplants[nk] = at
			}
		}
	}
}

// keyPinSigsLocked are the keys of the sshkey signals of the live key pins (fingerprint|planter):
// trimSigs keeps them and a save writes them first. Caller holds t.mu.
func (t *Tracker) keyPinSigsLocked(now time.Time) map[string]bool {
	out := make(map[string]bool, len(t.kpins))
	for k, p := range t.kpins {
		if now.Sub(p.at) < pinTTL {
			fp, _, _ := strings.Cut(k, "\x00")
			out[fp+"|"+p.adv] = true
		}
	}
	return out
}

// pruneKeyPinsLocked drops the key pins older than pinTTL. Caller holds t.mu.
func (t *Tracker) pruneKeyPinsLocked(now time.Time) {
	for k, p := range t.kpins {
		if now.Sub(p.at) >= pinTTL {
			delete(t.kpins, k)
		}
	}
}

// keyPinRec is a key pin in tracker.jsonl, record "kpin": a reader from before it skips the line.
type keyPinRec struct {
	T       string    `json:"t"` // "kpin"
	FP      string    `json:"fp"`
	Account string    `json:"account"` // user@host and the world's suffix
	Adv     string    `json:"adv"`     // the planter's root ID
	Type    string    `json:"type"`
	Comment string    `json:"comment,omitempty"`
	At      time.Time `json:"at"`
}

// keyPinRecsLocked are the live key pins for a save, newest first. Caller holds t.mu.
func (t *Tracker) keyPinRecsLocked(now time.Time) []*keyPinRec {
	var out []*keyPinRec
	for k, p := range t.kpins {
		fp, acct, _ := strings.Cut(k, "\x00")
		if now.Sub(p.at) < pinTTL {
			out = append(out, &keyPinRec{T: "kpin", FP: fp, Account: encStr(acct), Adv: p.adv, Type: p.typ, Comment: encStr(p.comment), At: p.at})
		}
	}
	slices.SortFunc(out, func(x, y *keyPinRec) int {
		return cmp.Or(y.At.Compare(x.At), cmp.Compare(x.FP+x.Account, y.FP+y.Account))
	})
	return out
}

// loadKeyPinsLocked restores the key pins a file held: those younger than pinTTL with a valid
// fingerprint, account and planter ID, at most keyPinMax, newest first. Caller holds t.mu.
func (t *Tracker) loadKeyPinsLocked(recs []keyPinRec, now time.Time, st *TrackerLoadStats) {
	slices.SortStableFunc(recs, func(x, y keyPinRec) int { return y.At.Compare(x.At) })
	for _, r := range recs {
		acct, comment := decStr(r.Account), decStr(r.Comment)
		switch {
		case !sshFPForm.MatchString(r.FP) || !trackerIDRe.MatchString(r.Adv) || !strings.Contains(acct, "@") || strings.Contains(acct, "\x00") ||
			len(acct) > 2*credMax || r.Type == "" || len(r.Type) > keyTypeMax || len(comment) > keyCommentMax || r.At.After(now.Add(time.Minute)):
			st.Skipped++
			continue
		case now.Sub(r.At) >= pinTTL:
			st.Expired++
			continue
		case len(t.kpins) >= keyPinMax:
			return
		}
		if t.kpins == nil {
			t.kpins = map[string]keyPin{}
		}
		if k := r.FP + "\x00" + acct; t.kpins[k].adv == "" {
			t.kpins[k] = keyPin{adv: r.Adv, typ: r.Type, comment: comment, at: r.At}
		}
	}
}
