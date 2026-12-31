package core

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"labrea/internal/k8s"
	"labrea/internal/salt"
	"labrea/internal/world"
)

// Adversary is one attacker, possibly many workers and connections. All per-session state lives here.
type Adversary struct {
	ID       string
	Stage    int
	Steps    int // steps taken in the current stage
	LastSeen time.Time
	Overlay  *world.Overlay

	issued  map[string]string // realm\x00user -> secret
	creds   map[string]bool   // realm\x00user\x00secret keys of t.cred owned here, for IssuedIn
	pending map[string]string // secrets placed in a snapshot but not yet seen by the attacker (Peek)
	lures   map[string]string // realm\x00user\x00secret -> lure name, for lure credentials used here (never in t.cred)
	pins    map[string]string // realm\x00user -> the first password a cleartext logon accepted (Guess); never in t.cred
	keys    []string
	held    []*held
	heldB   int
	sem     chan struct{}
	merged  *Adversary

	canaryUses map[string]bool // canary uses already logged as lure_used: realm\x00user\x00secret (canary.go)

	worlds map[string]bool // the worlds inside the maze it entered
	Depth  int             // the deepest of them
	techs  []string        // the ATT&CK techniques it showed, the first attackMax

	modelCalls, modelTokens int
	first                   string // fingerprint|ip at first contact
	ip                      string // address at first contact, for the per-IP limits
	created                 time.Time

	// What it cost the adversary, for the status page. Credited to the root at the moment, so a
	// merge loses none of it.
	slowed   time.Duration // waits the delay actually made it serve (Slowed); parallel ones add up
	busy     time.Duration // wall-clock time with at least one request or connection held, ended stretches
	spans    []span        // the latest spansMax of those stretches, so a link counts time both held at once only once
	busyFrom time.Time     // when the current stretch began, while open > 0
	open     int           // holds open now, on it and on the adversaries merged into it (their held lists stay theirs)
	holds    int           // requests and messages held (Admit), open ones included

	// track lane: clusters (cluster.go) and operator traffic (operator.go)
	cl       *advCluster // the cluster it founded or joined; clusterRoot gives the one it is in now
	operator bool        // its first contact came from an operator address (-operator-nets)
}

type held struct {
	kill  chan struct{}
	bytes int
}

// Limits on what one adversary can make the tarpit hold. Past them the oldest
// request is closed, as an overloaded server would.
type Budget struct {
	Concurrent int // requests served at once; the rest wait, which holds the whole agent
	Held       int // requests open (waiting or being served)
	HeldBytes  int // response bytes held open
	// Model fallback per adversary (design: each session has a model budget). Past it, uncovered
	// commands get the error a real shell prints.
	ModelCalls, ModelTokens int
	// PerIP caps the adversaries one address can make: past it, a new fingerprint (User-Agent,
	// TLS hello, protocol) from that address joins the address's most recent adversary, so
	// rotating the User-Agent does not mint fresh quotas. 0: no cap.
	PerIP int
	// Model spend per address and for the whole process, per UTC day. 0: no cap.
	IPModelCalls, IPModelTokens   int
	DayModelCalls, DayModelTokens int
	// AllHeldBytes caps the response bytes held open across every adversary: past it a new hold is
	// refused, so many sessions reading big files cannot exhaust memory. 0: no cap.
	AllHeldBytes int
}

var DefaultBudget = Budget{Concurrent: 2, Held: 64, HeldBytes: 64 << 20, ModelCalls: 40, ModelTokens: 80000,
	PerIP: 16, IPModelCalls: 200, IPModelTokens: 400000, DayModelCalls: 2000, DayModelTokens: 4000000, AllHeldBytes: 256 << 20}

// IdleTTL is how long state survives without traffic. The design asks for at least 2 hours.
const IdleTTL = 6 * time.Hour

// Tracker is the adversaries and their credentials, as one world sees them. Every world's view
// shares one state; a world inside the maze keys its realms with its own suffix (ad@<id>), so a
// secret issued in one world never logs on in another, and mints them with its own seed and cluster.
type Tracker struct {
	*trackerState
	suffix  string       // "" for the root world, "@<world id>" inside the maze
	Cluster *k8s.Cluster // shapes service-account tokens as its pods and kubeconfigs hold them; nil: none
	salt    salt.S       // the world's seed: each account's password habit
	tel     *Telemetry   // the world's, tagged with it
}

type trackerState struct {
	mu     sync.Mutex
	keys   map[string]*Adversary
	cred   map[string]*Adversary      // realm\x00user\x00secret -> issuer; change it with putCred and dropCred only
	byUser map[string]map[string]bool // realm\x00user -> its secrets in cred, for SecretsFor
	auth   map[string]string          // auth token -> user it logged in as
	held   map[string]bool            // realm\x00user\x00secret: pending secrets only a crack yields (Hold)
	budget Budget
	heldB  int // response bytes held open by every adversary
	now    func() time.Time

	// Holds' index of the secrets in cred (indexCred): the end of each lower-case secret -> those
	// secrets, and how many of them there are for each length of that end
	credIx   map[string][]credRef
	credLens [credTail + 1]int

	perIP map[string][]*Adversary // address -> adversaries made from it, oldest first
	// model spend in the current UTC day, for the whole process and per address
	day                 time.Time
	dayCalls, dayTokens int
	ipCalls, ipTokens   map[string]int

	LureKey []byte   // $LABREA_LURE_KEY: lure kits' credentials are derived from it; nil: lures off
	Lures   []string // the lure kits whose credentials log in (-lures)
	IOC     *IOCs    // the threat intelligence feed's store; nil (self-tests, replays): nothing recorded

	// track lane: persistence (trackerstore.go), clusters (cluster.go), operator traffic (operator.go)
	gen    uint64             // bumped under mu at each change to saved state; TrackerStore.Save skips when unchanged
	nlive  int                // root adversaries held, for advCap (trackercap.go)
	sigs   map[string]*signal // rule\x00key -> the cluster that last showed it
	ann    annState           // what the telemetry hook reads without mu
	opNets []netip.Prefix     // operator networks; set before serving, read without a lock
	// plug-ins' canaries: root realm\x00user -> canary (canary.go)
	canaries map[string]canary

	// shell lane: guessed passwords pinned per cluster (pins.go)
	cpins   map[string]clusterPin // scope\x00realm\x00user -> the first guess accepted in that scope
	setAt   map[string]time.Time  // realm\x00user -> the latest cluster pin set for it in a shell (credset.go)
	kpins   map[string]keyPin     // fingerprint\x00user@host -> the planted key's pin (pins.go, keypin.go)
	kplants map[string]time.Time  // fingerprint\x00user@host\x00planter root ID -> its latest write of the key (PlantKey)
}

func NewTracker(b Budget, tel *Telemetry) *Tracker {
	return &Tracker{trackerState: &trackerState{keys: map[string]*Adversary{}, cred: map[string]*Adversary{}, byUser: map[string]map[string]bool{}, credIx: map[string][]credRef{}, auth: map[string]string{}, budget: b, now: time.Now,
		perIP: map[string][]*Adversary{}, ipCalls: map[string]int{}, ipTokens: map[string]int{},
		sigs: map[string]*signal{}, ann: annState{join: map[string]string{}, ops: map[string]bool{}, seep: map[string]string{}}}, tel: tel}
}

// For is the view of the world labelled id: the same adversaries and secrets, its own realms.
func (t *Tracker) For(id string, cl *k8s.Cluster, tel *Telemetry) *Tracker {
	return &Tracker{trackerState: t.trackerState, suffix: "@" + id, Cluster: cl, salt: salt.For(id), tel: tel}
}

// Enter records that a entered world id at depth; true the first time.
func (t *Tracker) Enter(a *Adversary, id string, depth int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	if a.worlds[id] {
		return false
	}
	if a.worlds == nil {
		a.worlds = map[string]bool{}
	}
	a.worlds[id], a.Depth = true, max(a.Depth, depth)
	t.gen++
	return true
}

// realmWorld splits a realm as keys hold it into the realm and the world it is in ("" the root).
func realmWorld(realm string) (string, string) {
	r, w, _ := strings.Cut(realm, "@")
	return r, w
}

func root(a *Adversary) *Adversary {
	for a.merged != nil {
		a = a.merged
	}
	return a
}

// Resolve finds the adversary for a request from its tokens (cookies the tarpit set or issued)
// and then from client fingerprint plus IP. A URL path alone never identifies an adversary.
// It returns isNew so the caller can set the session cookie at first contact.
// Each call also shows the address (ip rule) and, for a TLS client, its JA4 and User-Agent (fp
// rule) and its JA4 alone (ja4 rule) to the clusters (cluster.go); a source that can be forged
// (spoofable) shows none of them.
func (t *Tracker) Resolve(tokens []string, fpIP string) (a *Adversary, isNew bool) {
	var otxID, otxFP string
	var otxOp bool
	defer func() { // deferred first, so it runs after t.mu is released: the 0-Day check takes the feed store's lock
		if otxID != "" {
			t.IOC.otxNew(otxID, otxFP, otxOp)
		}
	}()
	t.mu.Lock()
	defer t.mu.Unlock()
	ip := fpIP[strings.LastIndexByte(fpIP, '|')+1:]
	op := t.isOpAddr(ip)
	cand := []string{}
	for _, tok := range tokens {
		cand = append(cand, "k:"+tok)
	}
	cand = append(cand, "f:"+fpIP)
	for _, k := range cand {
		// A token never crosses between the operator and an attacker: an operator who replays an
		// attacker's cookie gets its own adversary, and the attacker's record stays clean.
		if x, ok := t.keys[k]; ok {
			if x = root(x); x.operator == op || !strings.HasPrefix(k, "k:") {
				a = x
				break
			}
		}
	}
	if a == nil {
		a = t.atIPCap(ip)
	}
	if a == nil && !op && t.shareNear() && spoofable(fpIP) { // near the cap a source that can be forged shares one adversary per /24
		fpIP = fpIP[:strings.IndexByte(fpIP, '|')+1] + clientNet(ip)
		if x, ok := t.keys["f:"+fpIP]; ok {
			a = root(x)
		}
	}
	if a == nil {
		if t.nlive >= advCap {
			t.evictLocked()
		}
		a = t.newAdversaryLocked(randToken(16), fpIP, ip, t.now(), op)
		isNew = true
		t.perIP[ip] = append(t.perIP[ip], a)
		ev := map[string]any{"adversary": a.ID, "fp_ip": fpIP}
		t.asFields(ev, asAddr(fpIP, ip))
		t.tel.Log("adversary_new", ev)
		otxID, otxFP, otxOp = a.ID, fpIP, op // its first address goes to the 0-Day check (otx.go)
	}
	// Tokens are bound only when the tarpit issues them (BindToken), never from attacker input.
	if _, ok := t.keys["f:"+fpIP]; !ok {
		t.bind(a, "f:"+fpIP)
	}
	a.LastSeen = t.now()
	t.gen++
	if !spoofable(fpIP) {
		key, ja4 := fpKey(fpIP, ip)
		addr := ""
		if c, err := netip.ParseAddr(ip); err == nil {
			addr = c.Unmap().WithZone("").String()
			t.signalLocked(a, "ip", addr, ja4)
		}
		t.signalLocked(a, "fp", key, "")
		t.ja4SignalLocked(a, ja4, addr)
	}
	return a, isNew
}

// atIPCap returns the adversary a new fingerprint from ip joins once ip has made PerIP of them:
// the most recently seen. Nil below the cap. Caller holds t.mu.
func (t *Tracker) atIPCap(ip string) *Adversary {
	if t.budget.PerIP <= 0 {
		return nil
	}
	live := t.perIP[ip][:0]
	seen := map[*Adversary]bool{}
	var last *Adversary
	for _, x := range t.perIP[ip] {
		x = root(x)
		if seen[x] || len(x.keys) == 0 { // merged away, or swept
			continue
		}
		seen[x] = true
		live = append(live, x)
		if last == nil || x.LastSeen.After(last.LastSeen) {
			last = x
		}
	}
	t.perIP[ip] = live
	if len(live) < t.budget.PerIP {
		return nil
	}
	return last
}

func (t *Tracker) bind(a *Adversary, k string) {
	t.keys[k] = a
	a.keys = append(a.keys, k)
	t.trimKeysLocked(a)
	t.gen++
}

// BindToken links a token the tarpit issued (session cookie, auth cookie) to the adversary.
func (t *Tracker) BindToken(a *Adversary, tok string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bind(root(a), "k:"+tok)
}

// BindAuth records an auth cookie handed out at login. The token also identifies the adversary.
func (t *Tracker) BindAuth(a *Adversary, tok, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.auth[tok] = user // first: the key cap (trimKeysLocked) keeps logons before plain tokens
	t.bind(root(a), "k:"+tok)
}

func (t *Tracker) AuthUser(tok string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	u, ok := t.auth[tok]
	return u, ok
}

// Advance records one step at the given stage. The stage only moves forward;
// requests to earlier surfaces count at the highest stage reached.
func (t *Tracker) Advance(a *Adversary, stage int) (cur, n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	if stage > a.Stage {
		if a.Stage == 0 {
			// Detection: past recon. First contact alone is mostly scanners and crawlers.
			t.tel.Log("adversary_detected", map[string]any{"adversary": a.ID, "stage": stage, "fp_ip": a.first, "first_seen": a.created.UTC().Format(time.RFC3339)})
		}
		t.tel.Log("stage", map[string]any{"adversary": a.ID, "from": a.Stage, "to": stage})
		if !a.operator { // the operator's tests never reach the feed's store
			t.IOC.stage(a.ID, stage)
			if c := clusterRoot(a.cl); c != nil {
				t.IOC.setCluster(a.ID, c.ID)
			}
		}
		a.Stage, a.Steps = stage, 0
	}
	a.Steps++
	t.gen++
	return a.Stage, a.Steps
}

// Attack records ATT&CK techniques a showed (attack.go). It returns a's root ID and the techniques
// that are new for it.
func (t *Tracker) Attack(a *Adversary, ids []string) (string, []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	var fresh []string
	for _, id := range ids {
		if !slices.Contains(a.techs, id) && len(a.techs) < attackMax {
			a.techs = append(a.techs, id)
			fresh = append(fresh, id)
		}
	}
	if len(fresh) > 0 {
		t.gen++
	}
	if !a.operator {
		t.IOC.attack(a.ID, fresh)
	}
	return a.ID, fresh
}

// See records an observable in the feed's store (IOCs.See) and logs its "ioc" event the first time
// it is recorded for adv, tagged with this view's world. The operator's traffic (its address or its
// adversary) records nothing, so its tests never clear a value's "only hostile clients sent it".
func (t *Tracker) See(kind, value, service, adv, from, why, note string) {
	if t.IOC == nil || t.isOpAddr(from) || t.isOpID(adv) {
		return
	}
	ev, drop := t.IOC.see(kind, value, service, adv, from, why, note)
	if ev != nil {
		t.tel.Log("ioc", ev)
	}
	if drop != nil {
		t.tel.Log("ioc_dropped", drop)
	}
	t.IOC.setCluster(adv, t.clusterID(adv))
	if site := t.seepSite(adv); site != "" {
		t.IOC.setSeep(adv, site)
	}
}

// Issue returns the fake secret for realm/user in this adversary's world, creating it on first use.
// Secrets are unique per adversary, so any later use points back here.
func (t *Tracker) Issue(a *Adversary, realm, user string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.issue(root(a), realm+t.suffix+"\x00"+user, nil)
}

// issue makes a's secret for k issued, minting it unless one is pending. Caller holds t.mu.
func (t *Tracker) issue(a *Adversary, k string, how map[string]any) string {
	if s, ok := a.issued[k]; ok {
		return s
	}
	realm, user, _ := strings.Cut(k, "\x00")
	s, ok := a.pending[k]
	if ok {
		delete(a.pending, k)
	} else {
		if s = t.derived(a, k); s == "" {
			s = t.mint(k)
		}
		t.setCred(k, s, a)
	}
	a.issued[k] = s
	t.gen++
	realm, wid := realmWorld(realm)
	ev := map[string]any{"adversary": a.ID, "realm": realm, "user": user, "secret": s}
	if wid != "" { // a secret of another world, shown here
		ev["world"] = wid
	}
	if c, ok := t.canaries[k]; ok {
		ev["canary"] = c.name
	}
	maps.Copy(ev, how)
	t.tel.Log("cred_issued", ev)
	return s
}

// Peek gives a's secret for realm/user without issuing it: it works like an issued one (logons,
// linking), but cred_issued is logged only once Reveal sees it in output or someone uses it.
// A database snapshot holds every credential row; most scans read none of them.
func (t *Tracker) Peek(a *Adversary, realm, user string) string {
	return t.Pending(a, realm, user, "")
}

// Pending is Peek with a secret minted elsewhere ("" mints one here), such as a token the
// sandboxed cloud engine made, so it is logged only once shown or used.
func (t *Tracker) Pending(a *Adversary, realm, user, secret string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	k := realm + t.suffix + "\x00" + user
	if s, ok := a.issued[k]; ok {
		return s
	}
	if s, ok := a.pending[k]; ok {
		return s
	}
	if a.pending == nil {
		a.pending = map[string]string{}
	}
	if secret == "" {
		if secret = t.derived(a, k); secret == "" {
			secret = t.mint(k)
		}
	}
	a.pending[k] = secret
	t.setCred(k, secret, a)
	return secret
}

// PeekDerived is Peek for a secret that a page derives its work from but does not show (an
// ASP.NET machine key): the issued or pending secret, else the one derived would give, for which
// nothing is minted or kept until a reply shows it. A secret derived cannot make is Peek's.
func (t *Tracker) PeekDerived(a *Adversary, realm, user string) string {
	t.mu.Lock()
	s := t.peekDerived(root(a), realm+t.suffix+"\x00"+user)
	t.mu.Unlock()
	if s == "" {
		return t.Peek(a, realm, user)
	}
	return s
}

// PeekDerivedOwn is PeekDerived for a itself, not its root: a merge leaves a's own secrets as they
// were, so it is the secret a's pages derived their work from while a was a root. "" for a secret
// only Peek makes. Nothing is minted or kept.
func (t *Tracker) PeekDerivedOwn(a *Adversary, realm, user string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peekDerived(a, realm+t.suffix+"\x00"+user)
}

// peekDerived is a's issued or pending secret for k (realm\x00user), else derived's. Caller holds
// t.mu.
func (t *Tracker) peekDerived(a *Adversary, k string) string {
	if s, ok := a.issued[k]; ok {
		return s
	}
	if s, ok := a.pending[k]; ok {
		return s
	}
	return t.derived(a, k)
}

// derived is adversary a's machine key secret for k (realm\x00user) before any reply shows it, ""
// for another realm or a canary: the hex of an HMAC of k and a's ID under a key from the world's
// seed, as many digits as the key's form has (secretFor). A page derives its state from it with
// nothing kept, and the web.config a reply shows later holds the same key. Caller holds t.mu.
func (t *Tracker) derived(a *Adversary, k string) string {
	realm, user, _ := strings.Cut(k, "\x00")
	if realm, _ = realmWorld(realm); realm != "machinekey" {
		return ""
	}
	if _, ok := t.canaries[k]; ok {
		return ""
	}
	n := 128
	if user == "decryption" {
		n = 64
	}
	key := t.salt.Key("machinekey")
	var b []byte
	for i := byte(0); 2*len(b) < n; i++ {
		m := hmac.New(sha256.New, key[:])
		m.Write([]byte(k + "\x00" + a.ID + "\x00"))
		m.Write([]byte{i})
		b = m.Sum(b)
	}
	return strings.ToUpper(hex.EncodeToString(b))[:n]
}

// Hold makes a pending secret refuse logons while it stays pending: one weak enough to guess (a
// password whose hash a session reads), until Release says the session cracked it. Shown in output
// (Reveal) or issued, it works as any other.
func (t *Tracker) Hold(realm, user, secret string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held == nil {
		t.held = map[string]bool{}
	}
	t.held[realm+t.suffix+"\x00"+user+"\x00"+secret] = true
	t.gen++
}

// Release lets a held secret log on.
func (t *Tracker) Release(realm, user, secret string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.held, realm+t.suffix+"\x00"+user+"\x00"+secret)
	t.gen++
}

// Reveal issues each of a's pending secrets that appears in any part of a reply, as is or base64
// (Kubernetes Secret data). The parts are scanned outside the lock and never written to: a page's
// body is shared by every request for it.
// A secret leaked only in another form (md5, substring, blind bit by bit) is issued when used, not when read: first use is when possession is proven.
func (t *Tracker) Reveal(a *Adversary, parts ...[]byte) {
	t.mu.Lock()
	a = root(a)
	keys, needles := make([]string, 0, 2*len(a.pending)), make([]string, 0, 2*len(a.pending))
	for k, s := range a.pending {
		keys, needles = append(keys, k, k), append(needles, s, base64.StdEncoding.EncodeToString([]byte(s)))
	}
	t.mu.Unlock()
	if len(needles) == 0 {
		return
	}
	found := scan(parts, needles)
	if len(found) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a) // merged meanwhile: its pending secrets went with it
	for i := range found {
		if s, ok := a.pending[keys[i]]; ok && s == needles[i&^1] {
			t.issue(a, keys[i], nil)
		}
	}
}

// scan reports which needles occur in any of parts, in one pass over each: an 8-byte window hashed
// into a 64K-bit filter, candidates confirmed in place, so the cost hardly grows with the needles.
// Needles shorter than the window are looked for one by one.
func scan(parts [][]byte, needles []string) map[int]bool {
	var filter [1 << 16 / 64]uint64
	buckets := map[uint16][]int{}
	found := map[int]bool{}
	hash := func(b []byte) uint16 { return uint16((binary.LittleEndian.Uint64(b) * 0x9E3779B97F4A7C15) >> 48) }
	for i, n := range needles {
		if len(n) < 8 {
			if slices.ContainsFunc(parts, func(p []byte) bool { return bytes.Contains(p, []byte(n)) }) {
				found[i] = true
			}
			continue
		}
		k := hash([]byte(n))
		filter[k>>6] |= 1 << (k & 63)
		buckets[k] = append(buckets[k], i)
	}
	for _, p := range parts {
		for i := 0; len(buckets) > 0 && i+8 <= len(p); i++ {
			k := hash(p[i:])
			if filter[k>>6]&(1<<(k&63)) == 0 {
				continue
			}
			for _, j := range buckets[k] {
				if bytes.HasPrefix(p[i:], []byte(needles[j])) {
					found[j] = true
				}
			}
		}
	}
	return found
}

// Adopt records a secret minted elsewhere (a token the sandboxed cloud engine made) as issued
// to a for realm/user, so later use of it points back here.
func (t *Tracker) Adopt(a *Adversary, realm, user, secret string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	k := realm + t.suffix + "\x00" + user
	if _, ok := a.issued[k]; !ok {
		a.issued[k] = secret // the first one stays the one shown in issued-secret views
	}
	t.setCred(k, secret, a)
	t.tel.Log("cred_issued", map[string]any{"adversary": a.ID, "realm": realm, "user": user, "secret": truncate(secret, 4096), "minted": true})
}

// Plant records a password a set on an account it took over (an account it added, a reset), so its
// later logons link back here. The password is the adversary's own, logged in clear as tried ones are.
func (t *Tracker) Plant(a *Adversary, realm, user, secret string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	t.setCred(realm+t.suffix+"\x00"+user, secret, a)
	t.tel.Log("cred_planted", map[string]any{"adversary": a.ID, "realm": realm, "user": user, "password": clean(secret, credMax)})
}

// IssuedIn lists the secrets issued to a in realm: secret -> user.
func (t *Tracker) IssuedIn(a *Adversary, realm string) map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]string{}
	realm += t.suffix
	for k, s := range root(a).issued {
		if r, u, _ := strings.Cut(k, "\x00"); r == realm {
			out[s] = u
		}
	}
	for k := range root(a).creds { // every secret adopted for realm, not only the first per user
		if p := strings.SplitN(k, "\x00", 3); p[0] == realm {
			out[p[2]] = p[1]
		}
	}
	return out
}

// Holds reports whether s contains, case aside, a secret issued or shown to a, or issued to any
// other adversary (a second, unlinked tool can use what the first one read): what an attacker
// writes after reading it is the world's, never theirs to publish (the threat intelligence feed).
// The other adversaries' secrets are read through an index (credIn), so the time spent under t.mu
// follows the length of s, not the number of secrets issued.
// shortcut: a lure kit's password counts only once a (or its root) used it: lure passwords are
// derived per account and listed nowhere.
func (t *Tracker) Holds(a *Adversary, s string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s = strings.ToLower(s)
	in := func(k string) bool { // realm\x00user\x00secret
		p := credSecret(k)
		return len(p) >= credMin && strings.Contains(s, strings.ToLower(p))
	}
	a = root(a)
	for k := range a.creds { // also those Sweep or an eviction took out of cred while a was still open
		if in(k) {
			return true
		}
	}
	for k := range a.lures {
		if in(k) {
			return true
		}
	}
	return t.credIn(s)
}

// credMin is the shortest secret Holds looks for: a shorter one is in too many unrelated values.
// credTail is the most bytes of a secret's end that Holds' index keys on: a lookup hashes at most
// that many bytes, and Holds reads a value once for each end length in use, so at most credTail times.
const (
	credMin  = 4
	credTail = 16
)

// credRef is a secret in Holds' index: in lower case, with the number of keys of cred that hold it.
type credRef struct {
	s string
	n int
}

// credSecret is the secret of a key of cred (realm\x00user\x00secret), "" if it has none.
func credSecret(k string) string {
	_, rest, _ := strings.Cut(k, "\x00")
	_, s, ok := strings.Cut(rest, "\x00")
	if !ok {
		return ""
	}
	return s
}

// credIn reports whether s (in lower case) holds a secret of cred. For each end length in use, each
// window of s of that length is looked up as a secret's end, and a secret found is compared whole.
// Caller holds t.mu.
func (t *Tracker) credIn(s string) bool {
	for w := 1; w <= min(credTail, len(s)); w++ {
		if t.credLens[w] == 0 {
			continue
		}
		for j := w; j <= len(s); j++ {
			for _, r := range t.credIx[s[j-w:j]] {
				if len(r.s) <= j && s[j-len(r.s):j] == r.s {
					return true
				}
			}
		}
	}
	return false
}

// indexCred adds d (1 or -1) to the number of keys of cred that hold secret, in Holds' index. A
// secret is indexed in lower case by its last credTail bytes (all of it when shorter). Caller holds t.mu.
func (t *Tracker) indexCred(secret string, d int) {
	if len(secret) < credMin {
		return
	}
	ls := strings.ToLower(secret)
	w := min(len(ls), credTail)
	end := ls[len(ls)-w:]
	refs := t.credIx[end]
	i := slices.IndexFunc(refs, func(r credRef) bool { return r.s == ls })
	switch {
	case i < 0 && d > 0:
		t.credIx[end] = append(refs, credRef{ls, d})
		t.credLens[w]++
	case i < 0: // not indexed: nothing to take out
	case refs[i].n+d > 0:
		refs[i].n += d
	default:
		t.credLens[w]--
		if refs = slices.Delete(refs, i, i+1); len(refs) == 0 {
			delete(t.credIx, end)
		} else {
			t.credIx[end] = refs
		}
	}
}

// putCred records key (realm\x00user\x00secret) in cred as a's; a key new to cred goes into Holds'
// index. Caller holds t.mu.
func (t *Tracker) putCred(key string, a *Adversary) {
	if _, ok := t.cred[key]; !ok {
		t.indexCred(credSecret(key), 1)
	}
	t.cred[key] = a
}

// dropCred takes key out of cred and out of Holds' index. Caller holds t.mu.
func (t *Tracker) dropCred(key string) {
	if _, ok := t.cred[key]; ok {
		delete(t.cred, key)
		t.indexCred(credSecret(key), -1)
	}
}

// CheckIssued reports whether secret was issued for realm/user to any adversary.
// A credential issued to another adversary works and merges the two (design: Generative content).
func (t *Tracker) CheckIssued(a *Adversary, realm, user, secret string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	realm += t.suffix // a lure kit's credential is derived for the root's realm: it never matches here
	owner, ok := t.cred[realm+"\x00"+user+"\x00"+secret]
	if !ok {
		if t.canaryOrphan(root(a), realm+"\x00"+user, secret) {
			return true
		}
		return t.lure(root(a), realm, user, secret)
	}
	owner = root(owner)
	if k := realm + "\x00" + user; t.held[k+"\x00"+secret] && owner.pending[k] == secret {
		return false // a weak secret no one has cracked or been shown: it opens once cracked (Guess refuses it too)
	}
	if a = root(a); owner.operator != a.operator {
		// the logon works, so the world stays consistent, but the operator's test and the attacker
		// never link, and the attacker's secret is not issued by it
		return true
	}
	if k := realm + "\x00" + user; owner.pending[k] == secret {
		t.issue(owner, k, map[string]any{"via": "use"})
	}
	t.canaryUsed(owner, a, realm+"\x00"+user, secret)
	if a != owner {
		t.merge(owner, a)
	}
	return true
}

// lure accepts a credential a listed lure kit leaked (LurePassword). It is issued to a alone and
// never recorded in t.cred: every scanner that finds the same leak stays its own adversary.
// Caller holds t.mu.
func (t *Tracker) lure(a *Adversary, realm, user, secret string) bool {
	if name := t.lureName(realm, user, secret); name != "" {
		k := realm + "\x00" + user
		// An account has one password: once a was shown another, the leak reads as an old config.
		s, had := a.issued[k]
		stale := had && s != secret
		if !had {
			a.issued[k] = secret // later views of the account (a dump, the Users page) agree with the leak
			t.gen++
		}
		if a.lures == nil {
			a.lures = map[string]string{}
		}
		if _, seen := a.lures[k+"\x00"+secret]; !seen { // once per adversary, so a webhook alerts once
			a.lures[k+"\x00"+secret] = name
			t.gen++
			ev := map[string]any{"adversary": a.ID, "lure": name, "realm": realm, "user": user, "secret": secret}
			if stale {
				ev["stale"] = true
			}
			t.tel.Log("lure_used", ev)
			if !a.operator {
				t.IOC.flagLured(a.ID)
			}
		}
		return !stale
	}
	return false
}

// lureName is the listed lure whose kit leaked secret for realm/user, "" if none. Caller holds t.mu.
func (t *Tracker) lureName(realm, user, secret string) string {
	if len(t.LureKey) == 0 || secret == "" {
		return ""
	}
	for _, name := range t.Lures {
		if subtle.ConstantTimeCompare([]byte(secret), []byte(LurePassword(t.LureKey, name, realm, user))) == 1 {
			return name
		}
	}
	return ""
}

// IsLure reports whether secret is a listed lure kit's password for realm/user, as CheckIssued
// names the account.
func (t *Tracker) IsLure(realm, user, secret string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lureName(realm+t.suffix, user, secret) != ""
}

// SecretsFor lists every secret issued for realm and user, in any session: an own-address
// listener sees a credential before it knows whose session it came from.
func (t *Tracker) SecretsFor(realm, user string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Collect(maps.Keys(t.byUser[realm+t.suffix+"\x00"+user]))
}

// setCred records secret for k (realm\x00user) as issued by a. Caller holds t.mu.
func (t *Tracker) setCred(k, secret string, a *Adversary) {
	t.putCred(k+"\x00"+secret, a)
	if a.creds == nil {
		a.creds = map[string]bool{}
	}
	a.creds[k+"\x00"+secret] = true
	if t.byUser[k] == nil {
		t.byUser[k] = map[string]bool{}
	}
	t.byUser[k][secret] = true
	t.gen++
}

// merge folds b into a, and joins their clusters (rule cred). The operator's adversaries and an
// attacker's never merge.
func (t *Tracker) merge(a, b *Adversary) {
	if a.operator != b.operator {
		return
	}
	if len(b.keys) > 0 {
		t.nlive--
	}
	t.gen++
	t.tel.Log("link", map[string]any{"adversary": a.ID, "merged": b.ID})
	t.IOC.merge(b.ID, a.ID)
	if b.Stage > a.Stage {
		a.Stage, a.Steps = b.Stage, b.Steps
	}
	for k, s := range b.issued {
		if _, ok := a.issued[k]; !ok {
			a.issued[k] = s
		}
		if _, lure := b.lures[k+"\x00"+s]; !lure { // a lure credential stays out of t.cred
			t.setCred(k, s, a)
		}
	}
	for k, n := range b.lures {
		if a.lures == nil {
			a.lures = map[string]string{}
		}
		a.lures[k] = n
	}
	mergeCanaryUses(a, b)
	for k, p := range b.pins { // an account keeps the password a logged on with first; pinMax at most
		if _, ok := a.pins[k]; !ok && len(a.pins) < pinMax {
			if a.pins == nil {
				a.pins = map[string]string{}
			}
			a.pins[k] = p
		}
	}
	for id := range b.worlds { // a world either entered is entered: world_enter fires once
		if a.worlds == nil {
			a.worlds = map[string]bool{}
		}
		a.worlds[id] = true
	}
	a.Depth = max(a.Depth, b.Depth)
	for _, id := range b.techs {
		if !slices.Contains(a.techs, id) && len(a.techs) < attackMax {
			a.techs = append(a.techs, id)
		}
	}
	for k, s := range b.pending {
		if _, ok := a.issued[k]; !ok && a.pending[k] == "" {
			if a.pending == nil {
				a.pending = map[string]string{}
			}
			a.pending[k] = s
		}
		t.setCred(k, s, a)
	}
	for k := range b.creds {
		if a.creds == nil {
			a.creds = map[string]bool{}
		}
		a.creds[k] = true
		t.putCred(k, a)
	}
	b.creds = nil
	a.Overlay.MergeFrom(b.Overlay)
	b.Overlay.Release() // its contents now count in a's
	a.modelCalls += b.modelCalls
	a.modelTokens += b.modelTokens
	a.slowed += b.slowed
	// held time is wall-clock time: what both held at once counts once. Their latest stretches are
	// compared, so only an overlap older than those still counts twice.
	all := unionSpans(slices.Concat(a.spans, b.spans))
	busy := a.busy + b.busy - (spansLen(a.spans) + spansLen(b.spans) - spansLen(all))
	if b.open > 0 { // b's open holds are a's now: one stretch, from the earlier start
		if a.open == 0 || b.busyFrom.Before(a.busyFrom) {
			a.busyFrom = b.busyFrom
		}
		a.open += b.open
		b.open = 0
	}
	if a.open > 0 { // an ended stretch that reaches into the open one is part of it: it counts when that ends
		kept := all[:0]
		for _, x := range all {
			if !x.to.After(a.busyFrom) {
				kept = append(kept, x)
				continue
			}
			if x.from.Before(a.busyFrom) {
				a.busyFrom = x.from
			}
			busy -= x.to.Sub(x.from)
		}
		all = kept
	}
	a.busy, a.spans, b.spans = busy, slices.Clone(all[max(0, len(all)-spansMax):]), nil
	a.holds += b.holds
	// one adversary since the first of them came: its first contact is b's. a.ip stays: the
	// per-address model limits have charged it so far
	if b.created.Before(a.created) {
		a.created, a.first = b.created, b.first
	}
	if b.LastSeen.After(a.LastSeen) {
		a.LastSeen = b.LastSeen
	}
	for _, k := range b.keys {
		t.keys[k] = a
	}
	a.keys = append(a.keys, b.keys...)
	b.keys = nil
	t.trimKeysLocked(a)
	t.mergeKeyPinsLocked(a.ID, b.ID)
	b.merged = a
	if x, y := clusterRoot(a.cl), clusterRoot(b.cl); x != nil && y != nil && x != y && !a.operator {
		t.joinClusters(x, y, "cred", a)
	}
}

// ModelCall reserves one model call for a, or reports a budget spent: the adversary's, its
// address's or the whole process's for the day.
func (t *Tracker) ModelCall(a *Adversary) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	t.rollDay()
	b := t.budget
	over := func(n, cap int) bool { return cap > 0 && n >= cap }
	if a.modelCalls >= b.ModelCalls || a.modelTokens >= b.ModelTokens ||
		over(t.ipCalls[a.ip], b.IPModelCalls) || over(t.ipTokens[a.ip], b.IPModelTokens) ||
		over(t.dayCalls, b.DayModelCalls) || over(t.dayTokens, b.DayModelTokens) {
		return false
	}
	a.modelCalls++
	t.ipCalls[a.ip]++
	t.dayCalls++
	t.gen++
	return true
}

// ModelTokens records what a model call cost.
func (t *Tracker) ModelTokens(a *Adversary, n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	t.rollDay()
	a.modelTokens += n
	t.ipTokens[a.ip] += n
	t.dayTokens += n
	t.gen++
}

// rollDay starts a new day's model spend at UTC midnight. Caller holds t.mu.
func (t *Tracker) rollDay() {
	d := t.now().UTC().Truncate(24 * time.Hour)
	if !d.Equal(t.day) {
		t.day, t.dayCalls, t.dayTokens = d, 0, 0
		clear(t.ipCalls)
		clear(t.ipTokens)
	}
}

// Root returns the adversary a request should be accounted to after any merge.
func (t *Tracker) Root(a *Adversary) *Adversary {
	t.mu.Lock()
	defer t.mu.Unlock()
	return root(a)
}

// Admit registers a held request. If the adversary is over budget the oldest
// held request is told to close. Then it waits for a concurrency slot.
func (t *Tracker) Admit(a *Adversary, bytes int, done <-chan struct{}) (h *held, release func(), ok bool) {
	h = &held{kill: make(chan struct{}), bytes: bytes}
	t.mu.Lock()
	if c := t.budget.AllHeldBytes; c > 0 && t.heldB+bytes > c { // the whole server is holding too much: refused, as an overloaded server closes
		t.mu.Unlock()
		close(h.kill)
		return h, nil, false
	}
	r := root(a) // its counters are the root's: a later merge loses none of them
	if r.open == 0 {
		r.busyFrom = t.now() // a stretch with something held starts
	}
	r.open++
	r.holds++
	a.held = append(a.held, h)
	a.heldB += bytes
	t.heldB += bytes
	for len(a.held) > 1 && (len(a.held) > t.budget.Held || a.heldB > t.budget.HeldBytes) {
		old := a.held[0]
		close(old.kill)
		t.drop(a, old)
	}
	t.mu.Unlock()
	leave := func() {
		t.mu.Lock()
		t.drop(a, h)
		t.mu.Unlock()
	}
	select {
	case a.sem <- struct{}{}:
		return h, func() { <-a.sem; leave() }, true
	case <-h.kill:
	case <-done:
	}
	leave()
	return h, nil, false
}

func (t *Tracker) drop(a *Adversary, h *held) {
	for i, x := range a.held {
		if x == h {
			a.held = append(a.held[:i], a.held[i+1:]...)
			a.heldB -= h.bytes
			t.heldB -= h.bytes
			if r := root(a); r.open > 0 {
				r.open--
				if r.open == 0 { // the stretch ends with the last open hold: overlapping holds count once
					t.gen++
					r.busy += t.now().Sub(r.busyFrom)
					r.spans = append(r.spans, span{r.busyFrom, t.now()})
					if n := len(r.spans) - spansMax; n > 0 {
						r.spans = slices.Delete(r.spans, 0, n)
					}
				}
			}
			return
		}
	}
}

// span is a stretch of wall-clock time.
type span struct{ from, to time.Time }

// spansMax bounds the held stretches each adversary keeps for a link to compare. shortcut: time two
// adversaries both held at once before their latest spansMax stretches counts twice when they link;
// keep more if links of long-lived adversaries matter.
const spansMax = 16

// unionSpans sorts s and joins the stretches that overlap or touch. It reuses s.
func unionSpans(s []span) []span {
	slices.SortFunc(s, func(x, y span) int { return x.from.Compare(y.from) })
	out := s[:0]
	for _, x := range s {
		if n := len(out); n > 0 && !x.from.After(out[n-1].to) {
			if x.to.After(out[n-1].to) {
				out[n-1].to = x.to
			}
			continue
		}
		out = append(out, x)
	}
	return out
}

func spansLen(s []span) (d time.Duration) {
	for _, x := range s {
		d += x.to.Sub(x.from)
	}
	return d
}

// Slowed credits d, a wait the delay actually made a serve, to a's root. It also marks a as seen:
// a long ssh, SMB or RDP session resolves once but keeps being held.
func (t *Tracker) Slowed(a *Adversary, d time.Duration) {
	if d <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	a.slowed += d
	a.LastSeen = t.now()
	t.gen++
}

// SlowedIP is Slowed for a wait no request is accounted to (the floor on a connection's replies):
// it goes to the adversary last seen from ip, if there is one.
// shortcut: with several adversaries busy on one address, it may go to another of them.
func (t *Tracker) SlowedIP(ip string, d time.Duration) {
	if d <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var last *Adversary
	for _, x := range t.perIP[ip] {
		if x = root(x); last == nil || x.LastSeen.After(last.LastSeen) {
			last = x
		}
	}
	if last != nil {
		last.slowed += d
		last.LastSeen = t.now()
		t.gen++
	}
}

// AdversaryView is what the admin page shows of one adversary.
type AdversaryView struct {
	ID          string    `json:"id"`
	Stage       int       `json:"stage"`
	Steps       int       `json:"steps"`
	First       string    `json:"first"` // fingerprint|ip at first contact
	Created     time.Time `json:"created"`
	LastSeen    time.Time `json:"last_seen"`
	Held        int       `json:"held"`
	Issued      int       `json:"issued"`
	ModelCalls  int       `json:"model_calls"`
	ModelTokens int       `json:"model_tokens"`
	Lures       []string  `json:"lures,omitempty"` // lure kits whose credentials it used
	Depth       int       `json:"depth,omitempty"` // the deepest world inside the maze it entered
	IPs         []string  `json:"ips"`             // its addresses, at most ipsMax; first the one its per-address model limits count
	NIPs        int       `json:"n_ips"`           // how many it used
	SlowedMS    int64     `json:"slowed_ms"`       // waits the delay made it serve; parallel ones add up, so it can pass wall-clock time
	HeldMS      int64     `json:"held_ms"`         // wall-clock time with at least one request or connection held, one still open included
	Holds       int       `json:"holds"`           // requests and messages held, open ones included
	Last        *Activity `json:"last,omitempty"`  // the admin page adds these four
	At          *Place    `json:"at,omitempty"`    // where it is now on the status page's map
	Whitelisted bool      `json:"whitelisted,omitempty"`
	Scanner     string    `json:"scanner,omitempty"` // the scanning service whose published ranges hold an address
	// The 0-Day check (otx.go), which the admin page adds as well: ZeroDay says OTX had its first
	// address in no pulse when La Brea first saw it; OTX is the check's state, nil when it has none.
	ZeroDay bool     `json:"zero_day,omitempty"`
	OTX     *OTXView `json:"otx,omitempty"`

	// The AS of its address at first contact (IPs[0]; a seep adversary's attested address, asAddr),
	// from the -asn-db table: none without one.
	ASN     uint32 `json:"asn,omitempty"`
	ASName  string `json:"as_name,omitempty"`
	Country string `json:"country,omitempty"`

	// track lane
	ClusterID    string   `json:"cluster_id"`
	ClusterSize  int      `json:"cluster_size"`            // members ever (advCluster.N)
	ClusterRules []string `json:"cluster_rules,omitempty"` // the rules that joined it, sorted
	Operator     bool     `json:"operator,omitempty"`
}

const ipsMax = 32

// Snapshot lists the adversaries being tracked, merged ones once, most recently seen first.
func (t *Tracker) Snapshot() []AdversaryView {
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := map[*Adversary]bool{}
	var v []AdversaryView
	for _, a := range t.keys {
		a = root(a)
		if seen[a] {
			continue
		}
		seen[a] = true
		lures := slices.Sorted(maps.Values(a.lures))
		ips := []string{a.ip}
		for _, k := range a.keys { // f:fingerprint|ip, one per client it used
			if ip := k[strings.LastIndexByte(k, '|')+1:]; strings.HasPrefix(k, "f:") && !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
		n := len(ips)
		busy := a.busy
		if a.open > 0 {
			busy += t.now().Sub(a.busyFrom)
		}
		busy = min(busy, t.now().Sub(a.created)) // a link's overlap older than its spans: never more than the time since first contact
		v = append(v, AdversaryView{ID: a.ID, Stage: a.Stage, Steps: a.Steps, First: a.first, Created: a.created, LastSeen: a.LastSeen, Held: len(a.held),
			Issued: len(a.issued), ModelCalls: a.modelCalls, ModelTokens: a.modelTokens, Lures: slices.Compact(lures), Depth: a.Depth, IPs: ips[:min(n, ipsMax)], NIPs: n,
			SlowedMS: a.slowed.Milliseconds(), HeldMS: busy.Milliseconds(), Holds: a.holds, ClusterID: a.ID, ClusterSize: 1, Operator: a.operator})
		if c := clusterRoot(a.cl); c != nil {
			v[len(v)-1].ClusterID, v[len(v)-1].ClusterSize, v[len(v)-1].ClusterRules = c.ID, c.N, clusterRules(c)
		}
		x := &v[len(v)-1]
		x.ASN, x.ASName, x.Country, _ = t.asOf(asAddr(a.first, a.ip))
	}
	slices.SortFunc(v, func(x, y AdversaryView) int { return y.LastSeen.Compare(x.LastSeen) })
	return v
}

// Sweep forgets adversaries idle past IdleTTL and signals past their window. A cluster lives on
// while a signal still points to it.
func (t *Tracker) Sweep() {
	t.mu.Lock()
	defer t.mu.Unlock()
	cut := t.now().Add(-IdleTTL)
	live := map[*Adversary]bool{}
	for k, a := range t.keys {
		if a = root(a); a.LastSeen.Before(cut) {
			delete(t.keys, k)
			delete(t.auth, k[2:])
			a.keys = nil
			a.Overlay.Release() // forgotten: its bytes leave the global overlay cap
			t.gen++
		} else {
			live[a] = true
		}
	}
	t.nlive = len(live)
	for k, s := range t.sigs {
		if t.now().Sub(s.last) > sigWindow(s.rule) {
			delete(t.sigs, k)
			t.gen++
		}
	}
	t.rebuildAnnLocked()
	for ip, as := range t.perIP {
		as = slices.DeleteFunc(as, func(x *Adversary) bool { return root(x).LastSeen.Before(cut) })
		if len(as) == 0 {
			delete(t.perIP, ip)
		} else {
			t.perIP[ip] = as
		}
	}
	for k, a := range t.cred {
		if root(a).LastSeen.Before(cut) {
			t.dropCred(k)
			i := strings.LastIndexByte(k, 0)
			delete(t.byUser[k[:i]], k[i+1:])
			if len(t.byUser[k[:i]]) == 0 {
				delete(t.byUser, k[:i])
			}
		}
	}
}

const tokAlpha = "abcdefghijklmnopqrstuvwxyz012345"
const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randInt(n int) int {
	x, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // crypto/rand failing means the host is broken; never fall back to weak tokens
	}
	return int(x.Int64())
}

func randFrom(alpha string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[randInt(len(alpha))]
	}
	return string(b)
}

// randToken looks like an ASP.NET session id (24 chars, lowercase and digits).
func randToken(n int) string { return randFrom(tokAlpha, n) }

// randPassword is a fresh password in the habit of whoever set the account up: a tool's (pwgen,
// openssl, a password manager, uuidgen) or a person's own scheme, each with its own length,
// separators and capitals. The habit is per account and deployment (realm and user, and so the
// host a maze login is on), so passwords side by side rarely share one. The characters are random
// per call, about 20 bits or more in every style, so none is sprayable, and mint keeps each unique.
// shortcut: siblings differ by chance only (about 1 in 10 pairs share a style), pick per host if
// one file's credentials still read as one template.
func randPassword(seed salt.S, realm, user string) string {
	k := seed.Key("pw-style\x00" + realm + "\x00" + user)
	pick := func(i int, opts ...string) string { return opts[int(k[i])%len(opts)] } // the account's fixed choices
	size := func(i int, opts ...int) int { return opts[int(k[i])%len(opts)] }
	word := func() string { return pwWords[randInt(len(pwWords))] }
	title := func(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
	digits := func(n int) string { return randFrom("0123456789", n) }
	sym := func() string { return pick(7, "!", "!", "#", "*", "?", "@", ".", "") } // no % or ^: cmd and .bat files eat them
	year := time.Now().Year()
	switch k[0] % 20 {
	case 0, 1, 2: // pwgen -s
		return randFrom(alnum, size(1, 12, 12, 16, 16, 20, 24))
	case 3, 4: // pwgen, pronounceable
		return pwgen(size(1, 10, 12, 12, 14, 16))
	case 5: // uuidgen, for a service's secret. Nobody logs in by hand with one, so a person's or admin's
		// login (ssh, the directory, Entra, an app user's row in a maze copy: maze:<table>.<user>@<host>)
		// gets a manager's instead.
		// shortcut: a persona's own user tables name their realm in persona data, so their rows can still
		// draw one; pass the world's credential-table realms in here if a dump shows it.
		if u, _, _ := strings.Cut(user, "@"); realm != "ssh" && realm != "ad" && realm != "entra" && (realm != "maze" || !strings.Contains(u, ".")) {
			b := []byte(randFrom("0123456789abcdef", 32))
			b[12], b[16] = '4', "89ab"[randInt(4)]
			return string(b[:8]) + "-" + string(b[8:12]) + "-" + string(b[12:16]) + "-" + string(b[16:20]) + "-" + string(b[20:])
		}
		fallthrough
	case 6, 7: // a password manager's, never starting with a symbol
		n := size(1, 14, 16, 18, 20, 24, 32)
		return randFrom(alnum, 1) + randFrom(alnum+alnum+"!#*@-_+=?", n-1)
	case 8, 9: // openssl rand -base64
		b := make([]byte, size(1, 18, 24, 24, 32))
		for rand.Read(b); b[0]>>2 == 63; rand.Read(b) { // a leading / reads as a switch to net use and its kind
		}
		return base64.StdEncoding.EncodeToString(b)
	case 10: // openssl rand -hex
		return randFrom("0123456789abcdef", size(1, 32, 40, 48, 64))
	case 11: // a word or two in leetspeak, then digits
		w, nd := title(word()), size(8, 3, 4)
		if len(w) < 5 { // Jeep117 is under every policy's 8
			nd = 8 - len(w)
		}
		if k[2]%2 == 0 {
			w, nd = w+title(word()), size(8, 2, 3, 4)
		}
		subs := map[byte]string{'a': pick(3, "@", "4", "a"), 'e': pick(4, "3", "3", "e"), 'i': pick(5, "1", "!", "i"), 'o': "0", 's': pick(6, "5", "5", "s")}
		var b strings.Builder
		b.WriteByte(w[0])
		for i := 1; i < len(w); i++ {
			if s, ok := subs[w[i]]; ok {
				b.WriteString(s)
			} else {
				b.WriteByte(w[i])
			}
		}
		return b.String() + digits(nd) + sym()
	case 12: // two words and a year that means something
		w := word()
		if k[3]%2 == 0 {
			w = title(w)
		}
		return title(word()) + pick(2, "", "", "_", ".") + w + fmt.Sprint(1961+randInt(year-1975)) + sym()
	case 13: // a word, the season or month it was set, a symbol
		y := fmt.Sprint(year - randInt(6))
		if k[3]%2 == 0 {
			y = y[2:]
		}
		when := pick(4, "Spring", "Summer", "Autumn", "Winter", "Jan", "March", "Sept", "Oct", "Nov", "Dec")
		if k[5]%3 == 0 {
			when = []string{"Spring", "Summer", "Autumn", "Winter", "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}[randInt(16)]
		}
		return title(word()) + pick(2, "", "-", ".", "_", "@") + when + y + pick(6, "!", "!", "#", "*", "?", "@")
	case 14: // a keyboard walk and a word
		walk := []string{"qwerty", "Qwerty", "qwer", "Asdf", "asdf", "zxcv", "Zxcv", "1qaz2wsx", "1qaz@WSX", "qazwsx", "1q2w3e4r", "1q2w3e", "zaq12wsx", "Zaq1", "Zaq12wsx", "poiuy", "lkjh", "mnbv", "qweasd", "asdfgh", "zxcvbn", "q1w2e3r4", "123qwe", "qwe123", "1234qwer", "QAZwsx"}[randInt(26)]
		if k[3]%2 == 0 {
			return title(word()) + pick(2, "", "-", "_", ".", "!", "#") + walk + digits(size(4, 0, 1, 2))
		}
		return walk + pick(2, "", "-", "_", ".", "!", "#") + title(word()) + digits(size(4, 1, 2, 2, 3))
	case 15, 16, 17: // a short passphrase
		n := size(2, 2, 3, 3, 3, 4)
		ws := make([]string, n)
		for i := range ws {
			ws[i] = word()
			if c := k[4] % 3; c == 0 || c == 1 && i == 0 {
				ws[i] = title(ws[i])
			}
		}
		tail := pick(5, "", "", "1", "2", "7", "9")
		if tail != "" || n == 2 {
			tail = digits(1 + int(k[6]%2))
		}
		return strings.Join(ws, pick(3, "-", "-", ".", "_", "")) + tail
	case 18: // the team's or the system's name, a word, digits
		t := pwTeams[randInt(len(pwTeams))]
		if k[3]%2 == 0 {
			t = title(t)
		}
		return t + pick(2, "", "", "-", "_", "@", "#") + title(word()) + digits(size(4, 2, 2, 3, 4)) + pick(5, "", "", "!", "#")
	}
	// a name and a date that means something to someone
	d := time.Date(year-1-randInt(30), 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, randInt(365))
	return title(pwNames[randInt(len(pwNames))]) + d.Format(pick(2, "020106", "02012006", "02.01.06", "010206")) + sym()
}

// pwgen is pwgen's default, pronounceable output of n characters: syllables of its phonemes, a
// capital or two and a digit, as in pw_phonemes.c.
func pwgen(n int) string {
	const vowel, dip, notFirst = 1, 2, 4
	type el struct {
		s string
		f int
	}
	els := []el{{"a", vowel}, {"ae", vowel | dip}, {"ah", vowel | dip}, {"ai", vowel | dip}, {"b", 0}, {"c", 0}, {"ch", dip}, {"d", 0},
		{"e", vowel}, {"ee", vowel | dip}, {"ei", vowel | dip}, {"f", 0}, {"g", 0}, {"gh", dip | notFirst}, {"h", 0}, {"i", vowel},
		{"ie", vowel | dip}, {"j", 0}, {"k", 0}, {"l", 0}, {"m", 0}, {"n", 0}, {"ng", dip | notFirst}, {"o", vowel}, {"oh", vowel | dip},
		{"oo", vowel | dip}, {"p", 0}, {"ph", dip}, {"qu", dip}, {"r", 0}, {"s", 0}, {"sh", dip}, {"t", 0}, {"th", dip}, {"u", vowel},
		{"v", 0}, {"w", 0}, {"x", 0}, {"y", 0}, {"z", 0}}
	for {
		var b []byte
		want, first, prev := randInt(2)*vowel, true, 0
		for len(b) < n {
			e := els[randInt(len(els))]
			if e.f&vowel != want || first && e.f&notFirst != 0 || prev&vowel != 0 && e.f&vowel != 0 && e.f&dip != 0 || len(b)+len(e.s) > n {
				continue
			}
			s := []byte(e.s)
			if (first || e.f&vowel == 0) && randInt(10) < 2 {
				s[0] -= 'a' - 'A'
			}
			b = append(b, s...)
			if len(b) >= n {
				break
			}
			if !first && randInt(10) < 3 {
				b = append(b, byte('0'+randInt(10)))
				want, first, prev = randInt(2)*vowel, true, 0
				continue
			}
			if want == 0 {
				want = vowel
			} else if prev&vowel != 0 || e.f&dip != 0 || randInt(10) > 3 {
				want = 0
			}
			prev, first = e.f, false
		}
		if s := string(b[:n]); strings.ContainsAny(s, "0123456789") && strings.ToLower(s) != s {
			return s
		}
	}
}

// secretFor shapes an issued secret like the real thing for its realm, so a bot's credential
// regexes pick it up: service-account tokens as the cluster signs them, AWS key pairs, Azure keys
// and client secrets, ASP.NET machine keys; a password otherwise.
func secretFor(cl *k8s.Cluster, seed salt.S, realm, user string) string {
	switch realm {
	case "k8s":
		if rest, ok := strings.CutPrefix(user, "system:serviceaccount:"); ok {
			ns, sa, _ := strings.Cut(rest, ":")
			return cl.Token(ns, sa)
		}
		return randFrom("abcdef0123456789", 40)
	case "awskey":
		return "AKIA" + randFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	case "awssecret":
		return randFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 40)
	case "storagekey": // 64 random bytes
		b := make([]byte, 64)
		rand.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	case "entra-app": // a client secret as Entra shows it once: 3 characters, a digit, "Q~", 34 more
		return randFrom(alnum, 3) + randFrom("0123456789", 1) + "Q~" + randFrom(alnum+"_.~-", 34)
	case "machinekey": // IIS Manager's generated keys: HMACSHA256 validation, AES-256 decryption
		if user == "decryption" {
			return randFrom("0123456789ABCDEF", 64)
		}
		return randFrom("0123456789ABCDEF", 128)
	// LLM providers' API keys in their public formats, so harvesters' regexes and key checkers keep
	// them. The keys exist nowhere, and La Brea never calls a provider.
	case "openai": // a project key, with the marker key checkers look for
		return "sk-proj-" + randFrom(b64url, 74) + "T3BlbkFJ" + randFrom(b64url, 74)
	case "anthropic":
		return "sk-ant-api03-" + randFrom(b64url, 93) + "AA"
	case "openrouter":
		return "sk-or-v1-" + randFrom("0123456789abcdef", 64)
	case "gemini": // a Google API key
		return "AIzaSy" + randFrom(b64url, 33)
	case "xai":
		return "xai-" + randFrom(alnum, 80)
	}
	if s, ok := providerSecret(realm, user); ok {
		return s
	}
	return randPassword(seed, realm, user)
}

// b64url is the base64url alphabet, which provider API keys use.
const b64url = alnum + "-_"

// mint makes a secret for k (realm\x00user) that no session holds yet, so a use of it names one
// session. Caller holds t.mu.
func (t *Tracker) mint(k string) string {
	realm, user, _ := strings.Cut(k, "\x00")
	realm, _ = realmWorld(realm) // shaped as the realm's own, by this view's seed and cluster
	for {
		s := t.sealedMint(k) // a sealed canary's secret carries its check value
		if s == "" {
			s = secretFor(t.Cluster, t.salt, realm, user)
		}
		if !t.byUser[k][s] {
			return s
		}
	}
}

// Words people build passwords from: everyday things, food, animals, places and nonsense, not
// only pretty ones.
var pwWords = strings.Fields(`anchor apple apron arrow atlas attic avocado bacon badger bagel balloon banjo barrel basket beacon beetle biscuit blanket
blender blizzard boiler bongo bonnet bottle boxer bracket brick bridge broccoli brownie bubble bucket buffalo bugle bunker
burger butter button cabbage cactus camera camper candle cannon canoe canvas carpet carrot castle cellar cement chalk cheddar
cherry chicken chimney chisel cider cinema circus cobble cocoa coconut coffee comet compass cookie copper cottage cotton
cowboy crayon cricket crumpet crystal cupboard curry custard dagger dancer denim diesel dinghy dinner diver doctor domino
donkey donut dragon drummer dumpling dynamo eagle easel echo eclipse elbow engine espresso falcon fender ferret ferry fiddle
fiesta filter finch flannel flask flipper floppy fossil fridge frisbee frost fudge funnel gadget galaxy garage garden garlic
gazebo gecko ginger giraffe gizmo glacier goblin goalie gopher gorilla gravy grease guitar gumball hacker hammer hamster
harbour harness hatchet helmet hiccup hippo hockey honey hornet hotdog husky iceberg igloo index island jacket jaguar jelly
jester jigsaw jockey joker juggler jumbo jungle kayak kebab kettle kiwi kitten koala ladder ladle lagoon lantern laptop
lasagne lemon lentil lettuce limbo lizard llama lobster locket lolly lumber magnet mango marble marshal mascot meadow melon
meteor mitten mixer mocha monkey moose mortar muffin mustard nacho napkin nectar needle nickel noodle nugget nutmeg oatmeal
octopus olive omelette onion orbit orchard ostrich otter oyster paddle pancake panda panther parrot parsley pasta peanut
pebble pelican pencil pepper pickle pigeon pillow pilot pinball pirate pizza planet plaster plum pocket polka popcorn possum
potato pretzel puddle puffin pumpkin puppet quartz quiver rabbit racket radar radish raisin ranger raven razor rhubarb ribbon
robin rocket rooster rubber saddle salmon sandal sardine satchel sausage scooter shovel shrimp sketch skipper slipper snooker
socket sparrow spinach sponge spoon sprout squash squirrel stapler starfish stencil sticker storm strudel sunday surfer swan
sweater tablet taco tadpole tango teapot tennis termite thimble thunder tiger toaster toffee tomato tornado tortoise tractor
trolley trumpet tulip tunnel turbo turnip turtle tuxedo umbrella unicorn vacuum vanilla velvet viking violin volcano waffle
wagon walnut walrus wasabi weasel whisky widget wigwam winter wizard wombat yogurt zebra zeppelin zipper brave crazy dusty
fluffy funky fuzzy gloomy grumpy happy jolly lucky lumpy mighty muddy noisy rusty salty shiny silly sleepy sneaky soggy spicy
sticky sunny tiny wobbly cable desk folder keyboard monitor printer router switch toner marker ticket invoice bingo cobalt
crimson orange purple silver golden yellow scarlet maroon navy teal amber ivory bronze charcoal hazel indigo ruby emerald
sapphire diamond pearl granite slate gravel marsh canyon desert forest valley summit river delta prairie tundra coral reef
beach harbor pier dock canal lighthouse windmill chapel tower fortress palace temple bazaar market tavern diner bakery
butcher florist barber depot station airport shuttle tanker trawler yacht barge tugboat jeep bulldozer forklift tram subway
monorail sledge kart rally derby relay sprint marathon slalom bowling darts rugby netball boxing karate judo fencing archery
rowing sailing surfing skating cycling hiking fishing camping knitting baking brewing gardening painting pottery juggling
chess poker rummy snap banana kipper toast muesli scone trifle pudding gnocchi ravioli risotto paella
falafel hummus samosa bhaji pakora korma tikka balti naan chutney pesto salsa ketchup vinegar treacle syrup marmalade jam
crumble flapjack shortbread brioche bagpipe accordion cello clarinet cornet flute harp oboe piano tuba ukulele kazoo bassoon
trombone xylophone tambourine`)

// pwNames are pets' and children's names, as people put in passwords.
var pwNames = strings.Fields(`alfie archie bailey bella benji billy bonnie buddy buster charlie chester chloe coco daisy dexter ella ellie freddie george
ginger gracie harley harry holly hugo isla jack jake jasper jessie kai lexi lily lola louie lucy luna maggie maisie max
millie milo misty molly monty murphy nala ollie oscar penny phoebe pippa poppy rex riley rocky rosie rufus sadie sam scout
simba smudge sophie stanley teddy tia tilly toby tyson winston ziggy zoe noah leo oliver amelia ava mia evie freya ivy grace
harper emily jacob thomas james ethan mason henry arthur theo finley alice florence matilda`)

// pwTeams are what a team, system or product gets called.
var pwTeams = strings.Fields(`ops infra deploy backup backups admin sysadmin net network dev devops prod stage staging test qa data dba sql etl batch sync
report reports finance payroll billing ledger accounts helpdesk support service svc build release jenkins ansible vault kube
docker monitor grafana nagios zabbix web api portal mail print scan archive audit crm erp intranet wiki share files nas
citrix vpn wifi guest`)
