package core

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The tracker's state across a restart: tracker.jsonl beside the seed file (and iocs.json). It is
// saved every trackerSaveEvery when something changed, and at shutdown, and read once at start.
// It is a convenience: a file La Brea cannot read is moved aside and La Brea starts empty, unlike
// the feed's store, whose loss would send wrong withdrawals.
//
// It holds issued fake secrets (canary secrets too), lure passwords used, canary uses already
// logged, pinned attacker passwords and auth tokens in clear, as the journal does, and the pins of
// the SSH keys attackers planted (fingerprints and comments, no key material). It also holds the
// telemetry's event counts, the operator's apart, and when counting began. It is written 0600; it
// never goes into the feed.
//
// Not kept: each adversary's overlay (its changes to the world: files, shell state, pods, Azure
// changes, Windows sessions), which has no serializer and spans five packages; open connections and
// held requests; the telemetry's recent events; server caches; adversaries merged into another
// (their state is the root's); configuration, which comes from the flags at each start. The
// plug-ins' canaries are registered again at each start (RegisterCanaries, before Load); the file
// keeps the name of each canary a saved session holds a secret of, never a sealing key, so a use of
// it after a restart still logs lure_used when its plug-in is no longer loaded.

const (
	trackerFile      = "tracker.jsonl" // beside iocs.json
	trackerVersion   = 1               // the header's labrea_tracker
	trackerSaveEvery = 2 * time.Minute // a crash loses at most this much
	trackerAdvMax    = 20000           // as advMax in ioc.go
	trackerSigBytes  = 8 << 20         // budget for the sig lines; the rest of the file is for adversaries
	trackerPinBytes  = 2 << 20         // budget for the cluster pin lines (newest first): 20000 short pins fit, long odd guesses do not push out adversaries
	trackerIPMMax    = 4096            // per-address model spend lines, largest spend first
	trackerKeyMax    = 2048            // a longer key (a huge User-Agent) is not saved: the client gets a new ID after a restart
	trackerMapMax    = 4096            // on load: cap of each of keys, auth, issued, creds, pending, crack
	trackerSmallMax  = 256             // on load: cap of lures and worlds
	trackerFirstMax  = 1024            // first is cut to this on save
	trackerTrailer   = 64              // room kept for the trailer under trackerFileMax

	// trackerKeyPinBytes is the budget for the key pin lines (newest first): keyPinMax pins of 1 KB
	// fit. A line is about 300 bytes; a 256-byte comment that JSON escapes makes it about 1.8 KB.
	trackerKeyPinBytes = 4 << 20
)

// Variables for the tests.
var (
	trackerFileMax int64 = 64 << 20 // 20000 adversaries at about 2.5 KB each (1 KB of it their last actions' replies), with room to spare
	trackerLineMax       = 4 << 20  // one adversary's line; more means corrupt or pathological
)

var trackerIDRe = regexp.MustCompile(`^[a-z0-5]{16}$`) // randToken(16) over tokAlpha

type trackerHeader struct {
	V         *int      `json:"labrea_tracker"`
	Saved     time.Time `json:"saved"`
	Day       time.Time `json:"day,omitzero"`
	DayCalls  int       `json:"day_calls,omitempty"`
	DayTokens int       `json:"day_tokens,omitempty"`
}

type advRec struct {
	T           string            `json:"t"` // "adv"
	ID          string            `json:"id"`
	Stage       int               `json:"stage"`
	Steps       int               `json:"steps"`
	First       string            `json:"first"`
	IP          string            `json:"ip"`
	Created     time.Time         `json:"created"`
	LastSeen    time.Time         `json:"last_seen"`
	Keys        []string          `json:"keys"`              // "f:..." and "k:..." keys, each <= trackerKeyMax
	Auth        map[string]string `json:"auth,omitempty"`    // t.auth entries for its k: tokens
	Issued      map[string]string `json:"issued,omitempty"`  // realm\x00user -> secret
	Creds       []string          `json:"creds,omitempty"`   // realm\x00user\x00secret keys of t.cred it owns
	Pending     map[string]string `json:"pending,omitempty"` // realm\x00user -> secret not yet shown
	Crack       []string          `json:"crack,omitempty"`   // its keys in t.held (secrets only a crack yields)
	Lures       map[string]string `json:"lures,omitempty"`
	Pins        map[string]string `json:"pins,omitempty"`
	Worlds      []string          `json:"worlds,omitempty"`
	Depth       int               `json:"depth,omitempty"`
	Techs       []string          `json:"techs,omitempty"`
	ModelCalls  int               `json:"model_calls,omitempty"`
	ModelTokens int               `json:"model_tokens,omitempty"`
	SlowedMS    int64             `json:"slowed_ms,omitempty"`
	BusyMS      int64             `json:"busy_ms,omitempty"` // busy, plus the open stretch up to the save
	Holds       int               `json:"holds,omitempty"`
	Cluster     string            `json:"cluster,omitempty"`     // its cluster's ID when not its own ID
	CanaryUses  []string          `json:"canary_uses,omitempty"` // realm\x00user\x00secret of each canary use lure_used logged
	Act         *actRec           `json:"act,omitempty"`         // Telemetry.ExportActivity
}

// canRec is a registered canary that a saved adversary holds a secret of (canary.go). The sealing
// key is not kept: it comes from the seed when the plug-in registers the canary again.
type canRec struct {
	T     string `json:"t"` // "can"
	Realm string `json:"realm"`
	User  string `json:"user"`
	Name  string `json:"name"`
}

type clRec struct {
	T       string         `json:"t"` // "cl"
	ID      string         `json:"id"`
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
	N       int            `json:"n"`
	Members []string       `json:"members,omitempty"`
	Rules   map[string]int `json:"rules,omitempty"`
	Joined  string         `json:"joined,omitempty"`
}

type sigRec struct {
	T       string    `json:"t"` // "sig"
	Rule    string    `json:"rule"`
	Key     string    `json:"key"`
	Cluster string    `json:"cluster"`
	Last    time.Time `json:"last"`
	Links   int       `json:"links"`
	Shared  bool      `json:"shared,omitempty"`
	JA4     []string  `json:"ja4,omitempty"`
	pinned  bool      // an sshkey signal of a live key pin: saved first
}

type ipmRec struct {
	T      string `json:"t"` // "ipm"
	IP     string `json:"ip"`
	Calls  int    `json:"calls"`
	Tokens int    `json:"tokens"`
}

// cntRec is the telemetry's event counts (Telemetry.ExportCounts): Counts and Op, the operator's
// apart, counted from Since on.
type cntRec struct {
	T      string         `json:"t"` // "cnt"
	Since  time.Time      `json:"since"`
	Counts map[string]int `json:"counts,omitempty"`
	Op     map[string]int `json:"op,omitempty"`
}

type endRec struct {
	T string `json:"t"` // "end"
	N int    `json:"n"` // record lines written
}

// TrackerStore saves the tracker to tracker.jsonl and loads it back.
type TrackerStore struct {
	path string
	t    *Tracker
	mu   sync.Mutex // one save at a time
	gen  uint64     // t.gen at the last save or load
	cgen uint64     // the telemetry's count generation at the last save

	stMu sync.Mutex
	st   TrackerStoreStats
}

// TrackerStoreStats is what the status page shows of the saved state.
type TrackerStoreStats struct {
	Path        string           `json:"path"`
	Saved       time.Time        `json:"saved,omitzero"` // the last save that worked
	Adversaries int              `json:"adversaries"`    // in it
	Bytes       int64            `json:"bytes"`
	Skipped     int              `json:"skipped,omitempty"`      // adversaries too large to save
	PinsDropped int              `json:"pins_dropped,omitempty"` // live cluster and key pins left out: past their budget or the size cap
	Truncated   bool             `json:"truncated,omitempty"`    // cut at the size cap
	Error       string           `json:"error,omitempty"`        // the last save's, cleared when one works
	Load        TrackerLoadStats `json:"load"`
}

// TrackerLoadStats is what Load read.
type TrackerLoadStats struct {
	Adversaries int       `json:"adversaries"`
	Clusters    int       `json:"clusters"`
	Signals     int       `json:"signals"`
	Expired     int       `json:"expired,omitempty"`
	Skipped     int       `json:"skipped,omitempty"`
	Truncated   bool      `json:"truncated,omitempty"`
	MovedAside  string    `json:"moved_aside,omitempty"` // the new name of a file that could not be read, "" if none
	Bytes       int64     `json:"bytes"`
	Saved       time.Time `json:"saved,omitzero"` // the header's saved time
}

func NewTrackerStore(path string, t *Tracker) *TrackerStore {
	return &TrackerStore{path: path, t: t, st: TrackerStoreStats{Path: path}}
}

// Stats is the last save's and the load's outcome.
func (s *TrackerStore) Stats() TrackerStoreStats {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	return s.st
}

// Run saves every trackerSaveEvery until stop is closed (nil: never).
func (s *TrackerStore) Run(stop <-chan struct{}) {
	tk := time.NewTicker(trackerSaveEvery)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			s.Save()
		case <-stop:
			return
		}
	}
}

// trackerSnap is a copy of what a save writes, made under t.mu.
type trackerSnap struct {
	hdr   trackerHeader
	cls   map[string]*clRec // every root cluster a kept adversary or signal points to
	advCl map[string]bool   // those a kept adversary needs (not a singleton of its own)
	sigs  []*sigRec
	ipm   []*ipmRec
	cans  []*canRec // sorted by realm and user
	advs  []*advRec // newest first
	pins  []*pinRec // shell lane: cluster pins (pins.go), newest first
	// planted SSH keys' pins (pins.go), newest first
	kpins []*keyPinRec
	cnt   *cntRec // the telemetry's event counts
}

// Save writes the tracker and the event counts to the file (a new file renamed over the old),
// unless neither changed since the last save. On an error the old file stays.
func (s *TrackerStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.t
	cnt, cgen := t.tel.ExportCounts() // takes only Telemetry.mu
	t.mu.Lock()
	if t.gen == s.gen && cgen == s.cgen {
		t.mu.Unlock()
		return nil
	}
	gen, now := t.gen, t.now()
	snap := t.saveSnapLocked(now)
	t.mu.Unlock()
	snap.cnt = cnt
	ids := make([]string, len(snap.advs))
	for i, r := range snap.advs {
		ids[i] = r.ID
	}
	acts := t.tel.ExportActivity(ids) // takes only Telemetry.mu
	for _, r := range snap.advs {
		r.Act = acts[r.ID]
	}
	n, size, skipped, dropped, truncated, err := s.write(snap)
	s.stMu.Lock()
	defer s.stMu.Unlock()
	if err != nil {
		s.st.Error = err.Error()
		log.Printf("tracker state: save: %v", err) // the OS's text, never an attacker's
		return err
	}
	s.gen, s.cgen = gen, cgen
	s.st.Saved, s.st.Adversaries, s.st.Bytes, s.st.Skipped, s.st.PinsDropped, s.st.Truncated, s.st.Error = now, n, size, skipped, dropped, truncated, ""
	return nil
}

// saveSnapLocked copies every live root adversary (newest first, at most trackerAdvMax), the
// clusters and signals they and the live signals need, and the day's model spend. Maps are copied:
// nothing points into live state. Caller holds t.mu.
func (t *Tracker) saveSnapLocked(now time.Time) *trackerSnap {
	snap := &trackerSnap{cls: map[string]*clRec{}, advCl: map[string]bool{}}
	v := trackerVersion
	snap.hdr = trackerHeader{V: &v, Saved: now.UTC()}
	cut := now.Add(-IdleTTL)
	var roots []*Adversary
	seen := map[*Adversary]bool{}
	for _, a := range t.keys {
		if a = root(a); !seen[a] && a.LastSeen.After(cut) {
			seen[a] = true
			roots = append(roots, a)
		}
	}
	slices.SortFunc(roots, func(x, y *Adversary) int { return cmp.Or(y.LastSeen.Compare(x.LastSeen), cmp.Compare(x.ID, y.ID)) })
	roots = roots[:min(len(roots), trackerAdvMax)]
	crack := map[*Adversary][]string{}
	for k := range t.held {
		if o := t.cred[k]; o != nil {
			crack[root(o)] = append(crack[root(o)], k)
		}
	}
	addCl := func(c *advCluster) {
		if snap.cls[c.ID] == nil {
			snap.cls[c.ID] = &clRec{T: "cl", ID: c.ID, First: c.First, Last: c.Last, N: c.N, Members: slices.Clone(c.Members), Rules: maps.Clone(c.Rules)}
		}
	}
	held := map[string]bool{} // realm\x00user of the canaries a kept adversary holds a secret of
	for _, a := range roots {
		r := &advRec{T: "adv", ID: a.ID, Stage: a.Stage, Steps: a.Steps, First: truncate(a.first, trackerFirstMax), IP: a.ip, Created: a.created, LastSeen: a.LastSeen,
			Issued: maps.Clone(a.issued), Creds: slices.Sorted(maps.Keys(a.creds)), Pending: maps.Clone(a.pending), Crack: slices.Sorted(slices.Values(crack[a])),
			Lures: maps.Clone(a.lures), Pins: maps.Clone(a.pins), Worlds: slices.Sorted(maps.Keys(a.worlds)), Depth: a.Depth, Techs: slices.Clone(a.techs),
			ModelCalls: a.modelCalls, ModelTokens: a.modelTokens, SlowedMS: a.slowed.Milliseconds(), Holds: a.holds,
			CanaryUses: slices.Sorted(maps.Keys(a.canaryUses))}
		for _, k := range r.Creds { // every issued or pending canary secret is in t.cred
			if i := strings.LastIndexByte(k, 0); i > 0 && len(t.canaries) > 0 && t.canaries[k[:i]].name != "" {
				held[k[:i]] = true
			}
		}
		r.Keys = savedKeys(a.keys)
		for _, k := range a.keys {
			if tok, ok := strings.CutPrefix(k, "k:"); ok {
				if u, ok := t.auth[tok]; ok {
					if r.Auth == nil {
						r.Auth = map[string]string{}
					}
					r.Auth[tok] = u
				}
			}
		}
		busy := a.busy
		if a.open > 0 {
			busy += now.Sub(a.busyFrom)
		}
		r.BusyMS = busy.Milliseconds()
		if c := clusterRoot(a.cl); c != nil {
			if c.ID != a.ID {
				r.Cluster = c.ID
			}
			if c.ID != a.ID || c.N > 1 {
				addCl(c)
				snap.advCl[c.ID] = true
				snap.cls[c.ID].Last = maxTime(snap.cls[c.ID].Last, a.LastSeen) // member activity, as the record shows it
			}
		}
		r.encode()
		snap.advs = append(snap.advs, r)
	}
	for _, k := range slices.Sorted(maps.Keys(held)) {
		realm, user, _ := strings.Cut(k, "\x00")
		snap.cans = append(snap.cans, &canRec{T: "can", Realm: realm, User: user, Name: t.canaries[k].name})
	}
	keySigs := t.keyPinSigsLocked(now)
	for _, sg := range t.sigs {
		if now.Sub(sg.last) > sigWindow(sg.rule) {
			continue
		}
		c := clusterRoot(sg.cl)
		addCl(c)
		snap.sigs = append(snap.sigs, &sigRec{T: "sig", Rule: sg.rule, Key: encStr(sg.key), Cluster: c.ID, Last: sg.last, Links: sg.links, Shared: sg.shared, JA4: slices.Clone(sg.ja4),
			pinned: sg.rule == "sshkey" && keySigs[sg.key]})
	}
	if !t.day.IsZero() {
		snap.hdr.Day, snap.hdr.DayCalls, snap.hdr.DayTokens = t.day, t.dayCalls, t.dayTokens
		ips := map[string]bool{}
		for ip := range t.ipCalls {
			ips[ip] = true
		}
		for ip := range t.ipTokens {
			ips[ip] = true
		}
		for ip := range ips {
			snap.ipm = append(snap.ipm, &ipmRec{T: "ipm", IP: ip, Calls: t.ipCalls[ip], Tokens: t.ipTokens[ip]})
		}
		slices.SortFunc(snap.ipm, func(x, y *ipmRec) int {
			return cmp.Or(cmp.Compare(y.Tokens, x.Tokens), cmp.Compare(y.Calls, x.Calls), cmp.Compare(x.IP, y.IP))
		})
		snap.ipm = snap.ipm[:min(len(snap.ipm), trackerIPMMax)]
	}
	snap.pins = t.pinRecsLocked(now) // shell lane
	snap.kpins = t.keyPinRecsLocked(now)
	return snap
}

// write writes snap to a temporary file in the folder and renames it over the file: the header,
// the event counts, then the clusters and signals (the sshkey signals of live key pins first, then
// newest first, up to trackerSigBytes or a quarter of trackerFileMax), the canaries, the model
// spend, the cluster pins (newest first, up to trackerPinBytes or a sixteenth of trackerFileMax),
// the key pins (newest first, up to trackerKeyPinBytes or an eighth of trackerFileMax) and the
// adversaries (those past recon first, newest first in each), then the trailer. The file never passes trackerFileMax: a
// line that does not fit is left out, and the next one tried. dropped counts the pins left out.
// Load reads every line before it uses any, so the order is free.
func (s *TrackerStore) write(snap *trackerSnap) (advs int, size int64, skipped, dropped int, truncated bool, err error) {
	f, err := os.CreateTemp(filepath.Dir(s.path), ".tracker-*.tmp")
	if err != nil {
		return 0, 0, 0, 0, false, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return 0, 0, 0, 0, false, err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	n := 0
	put := func(line []byte) {
		size += int64(len(line)) + 1
		bw.Write(line)
		bw.WriteByte('\n')
	}
	mustJSON := func(v any) []byte {
		b, _ := json.Marshal(v) // plain data: it cannot fail
		return b
	}
	fits := func(b []byte) bool { // the trailer always fits after it
		if size+int64(len(b))+1+trackerTrailer > trackerFileMax {
			truncated = true
			return false
		}
		return true
	}
	put(mustJSON(snap.hdr))
	if snap.cnt != nil {
		if b := mustJSON(snap.cnt); fits(b) {
			put(b)
			n++
		}
	}
	slices.SortFunc(snap.sigs, func(x, y *sigRec) int {
		if x.pinned != y.pinned { // a live key pin's signal has first claim on the budget
			if x.pinned {
				return -1
			}
			return 1
		}
		return cmp.Or(y.Last.Compare(x.Last), cmp.Compare(x.Rule+x.Key, y.Rule+y.Key))
	})
	saved := map[string]bool{}
	for _, r := range snap.advs {
		saved[r.ID] = true
	}
	var sigLines [][]byte
	need := maps.Clone(snap.advCl)
	sigB, sigMaxB := 0, min(trackerSigBytes, int(trackerFileMax/4))
	for _, r := range snap.sigs {
		b := mustJSON(r)
		if sigB += len(b) + 1; sigB > sigMaxB {
			break
		}
		sigLines = append(sigLines, b)
		// a singleton cluster comes back from its adversary's line; only another one needs its own
		if c := snap.cls[r.Cluster]; c != nil && (c.N > 1 || !saved[c.ID]) {
			need[r.Cluster] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(need)) {
		if c := snap.cls[id]; c != nil {
			if b := mustJSON(c); fits(b) {
				put(b)
				n++
			}
		}
	}
	for _, b := range sigLines {
		if fits(b) {
			put(b)
			n++
		}
	}
	for _, r := range snap.cans {
		if b := mustJSON(r); fits(b) {
			put(b)
			n++
		}
	}
	for _, r := range snap.ipm {
		if b := mustJSON(r); fits(b) {
			put(b)
			n++
		}
	}
	pinB, pinMaxB := 0, min(trackerPinBytes, int(trackerFileMax/16))
	for i, r := range snap.pins { // shell lane: cluster pins, newest first, up to their budget
		b := mustJSON(r)
		if pinB += len(b) + 1; pinB > pinMaxB {
			dropped += len(snap.pins) - i
			break
		}
		if fits(b) {
			put(b)
			n++
		} else {
			dropped++
		}
	}
	kpinB, kpinMaxB := 0, min(trackerKeyPinBytes, int(trackerFileMax/8))
	for i, r := range snap.kpins { // the key pins, newest first, up to their budget
		b := mustJSON(r)
		if kpinB += len(b) + 1; kpinB > kpinMaxB {
			dropped += len(snap.kpins) - i
			break
		}
		if fits(b) {
			put(b)
			n++
		} else {
			dropped++
		}
	}
	// those past recon first, as eviction keeps them longer: a flood of new sources must not push
	// out the adversaries that matter; newest first in each
	slices.SortStableFunc(snap.advs, func(x, y *advRec) int { return cmp.Compare(min(y.Stage, 1), min(x.Stage, 1)) })
	for _, r := range snap.advs {
		b := mustJSON(r)
		if len(b) > trackerLineMax { // without what can grow large: the adversary still keeps its ID, keys and secrets
			r.Pending, r.Act, r.Crack = nil, nil, nil
			if b = mustJSON(r); len(b) > trackerLineMax {
				skipped++
				continue
			}
		}
		if !fits(b) {
			continue // a smaller line after it may still fit
		}
		put(b)
		n++
		advs++
	}
	put(mustJSON(endRec{T: "end", N: n}))
	if err = bw.Flush(); err != nil {
		return 0, 0, 0, 0, false, err
	}
	if err = f.Sync(); err != nil {
		return 0, 0, 0, 0, false, err
	}
	if err = f.Close(); err != nil {
		return 0, 0, 0, 0, false, err
	}
	if err = os.Rename(tmp, s.path); err != nil {
		return 0, 0, 0, 0, false, err
	}
	return advs, size, skipped, dropped, truncated, nil
}

// trackerRead is what a file held, checked line by line.
type trackerRead struct {
	hdr   trackerHeader
	cls   []clRec
	sigs  []sigRec
	ipm   []ipmRec
	cans  []canRec
	advs  []advRec
	pins  []pinRec // shell lane
	kpins []keyPinRec
	cnt   *cntRec // the first good "cnt" line; nil in a file an older La Brea wrote
	ended bool
}

// read reads the file: ok false when its header is missing, broken or of another version, or the
// read failed. A bad record line counts in skipped; a line over trackerLineMax or the read limit
// ends the read (truncated).
func readTracker(r io.Reader) (out trackerRead, skipped int, truncated, ok bool) {
	sc := bufio.NewScanner(io.LimitReader(r, trackerFileMax+int64(trackerLineMax)))
	sc.Buffer(make([]byte, 64<<10), trackerLineMax)
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &out.hdr) != nil || out.hdr.V == nil || *out.hdr.V != trackerVersion {
		return out, 0, false, false
	}
	for !out.ended && sc.Scan() {
		line := sc.Bytes()
		var k struct {
			T string `json:"t"`
		}
		if json.Unmarshal(line, &k) != nil {
			skipped++
			continue
		}
		var err error
		switch k.T {
		case "adv":
			var x advRec
			if err = json.Unmarshal(line, &x); err == nil {
				out.advs = append(out.advs, x)
			}
		case "cl":
			var x clRec
			if err = json.Unmarshal(line, &x); err == nil {
				out.cls = append(out.cls, x)
			}
		case "sig":
			var x sigRec
			if err = json.Unmarshal(line, &x); err == nil {
				out.sigs = append(out.sigs, x)
			}
		case "ipm":
			var x ipmRec
			if err = json.Unmarshal(line, &x); err == nil {
				out.ipm = append(out.ipm, x)
			}
		case "can":
			var x canRec
			if err = json.Unmarshal(line, &x); err == nil && len(out.cans) < canaryMax {
				out.cans = append(out.cans, x)
			}
		case "pin": // shell lane: cluster pins (pins.go)
			var x pinRec
			if err = json.Unmarshal(line, &x); err == nil && len(out.pins) < clusterPinMax {
				out.pins = append(out.pins, x)
			}
		case "kpin": // planted SSH keys' pins (pins.go)
			var x keyPinRec
			if err = json.Unmarshal(line, &x); err == nil && len(out.kpins) < keyPinMax {
				out.kpins = append(out.kpins, x)
			}
		case "cnt": // the telemetry's event counts
			var x cntRec
			if err = json.Unmarshal(line, &x); err == nil && out.cnt == nil {
				out.cnt = &x
			}
		case "end":
			out.ended = true
		default: // a record type a later 1.x writer added
		}
		if err != nil {
			skipped++
		}
	}
	if err := sc.Err(); err != nil {
		if !errors.Is(err, bufio.ErrTooLong) {
			return out, skipped, false, false
		}
		truncated = true
	}
	return out, skipped, truncated || !out.ended, true
}

// Load reads the file into the tracker and the telemetry's event counts, before any listener
// starts. It never fails the start: a missing file leaves the tracker empty; one it cannot read is
// moved aside. It refuses a tracker that already holds adversaries. It first removes the temporary
// files of a save that was killed.
func (s *TrackerStore) Load() (st TrackerLoadStats) {
	t := s.t
	now := t.now()
	s.removeTemps()
	f, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return st
	}
	var rd trackerRead
	ok := false
	if err == nil {
		if fi, err := f.Stat(); err == nil {
			st.Bytes = fi.Size()
		}
		rd, st.Skipped, st.Truncated, ok = readTracker(f)
		f.Close()
	}
	if !ok {
		st = TrackerLoadStats{Bytes: st.Bytes, MovedAside: s.moveAside(now)}
		s.loaded(st)
		return st
	}
	st.Saved = rd.hdr.Saved
	t.mu.Lock()
	if len(t.keys) > 0 {
		t.mu.Unlock()
		st.Skipped += len(rd.advs)
		log.Printf("tracker state: %s not loaded: the tracker already holds adversaries", s.path)
		s.loaded(st)
		return st
	}
	acts := t.loadLocked(&rd, now, &st)
	s.gen = t.gen
	t.mu.Unlock()
	for id, r := range acts {
		t.tel.ImportActivity(id, r)
	}
	t.tel.ImportCounts(rd.cnt) // added to what this run counted before the load
	s.loaded(st)
	return st
}

// loaded keeps st for the status page and logs it.
func (s *TrackerStore) loaded(st TrackerLoadStats) {
	s.stMu.Lock()
	s.st.Load = st
	s.stMu.Unlock()
	ev := map[string]any{"path": s.path, "adversaries": st.Adversaries, "clusters": st.Clusters, "signals": st.Signals, "expired": st.Expired,
		"skipped": st.Skipped, "truncated": st.Truncated, "bytes": st.Bytes, "saved": st.Saved.UTC().Format(time.RFC3339)}
	if st.MovedAside != "" {
		ev["moved_aside"] = st.MovedAside
	}
	s.t.tel.Log("tracker_load", ev)
	log.Printf("tracker state: loaded %d adversaries, %d clusters, %d signals from %s (%d expired, %d skipped, truncated %v)",
		st.Adversaries, st.Clusters, st.Signals, s.path, st.Expired, st.Skipped, st.Truncated)
}

// removeTemps removes the .tracker-*.tmp files in the file's folder: a save killed before its
// rename leaves one, and it holds issued secrets. Load runs before any save, so none is in use.
func (s *TrackerStore) removeTemps() {
	dir := filepath.Dir(s.path)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if n := e.Name(); e.Type().IsRegular() && strings.HasPrefix(n, ".tracker-") && strings.HasSuffix(n, ".tmp") {
			if err := os.Remove(filepath.Join(dir, n)); err != nil {
				log.Printf("tracker state: %v", err) // the OS's text, never an attacker's
			}
		}
	}
}

// moveAside renames a file that could not be read, so that the next save does not overwrite it.
func (s *TrackerStore) moveAside(now time.Time) string {
	to := s.path + ".bad-" + strconv.FormatInt(now.Unix(), 10)
	if err := os.Rename(s.path, to); err != nil {
		log.Printf("tracker state: %s could not be read nor moved aside: %v", s.path, err)
		return ""
	}
	log.Printf("tracker state: %s could not be read: moved to %s, starting empty", s.path, to)
	return to
}

// capMap is m with at most n entries, nil when empty.
func capMap[V any](m map[string]V, n int) map[string]V {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]V, min(len(m), n))
	for k, v := range m {
		if len(out) >= n {
			break
		}
		out[k] = v
	}
	return out
}

// loadLocked rebuilds the tracker from rd: clusters, then adversaries (the first, newest, record of
// a key wins), then signals, canaries and the day's model spend. It returns each adversary's activity for the
// caller to import outside t.mu. Caller holds t.mu.
func (t *Tracker) loadLocked(rd *trackerRead, now time.Time, st *TrackerLoadStats) map[string]*actRec {
	clusters := map[string]*advCluster{}
	joined := map[*advCluster]string{}
	for _, r := range rd.cls {
		if !trackerIDRe.MatchString(r.ID) || clusters[r.ID] != nil || r.N < 1 {
			st.Skipped++
			continue
		}
		c := &advCluster{ID: r.ID, First: r.First, Last: r.Last, N: r.N, Members: r.Members[:min(len(r.Members), clusterMembersMax)], Rules: capMap(r.Rules, trackerSmallMax)}
		clusters[r.ID] = c
		if r.Joined != "" && r.Joined != r.ID {
			joined[c] = r.Joined
		}
	}
	for c, id := range joined {
		c.joined = clusters[id]
	}
	for _, c := range clusters { // a loop, or a chain past clusterHops, is cut where it closes
		seen := map[*advCluster]bool{}
		for x := c; x.joined != nil; x = x.joined {
			if seen[x.joined] || len(seen) >= clusterHops {
				x.joined = nil
				break
			}
			seen[x] = true
		}
	}
	st.Clusters = len(clusters)

	cut := now.Add(-IdleTTL)
	acts := map[string]*actRec{}
	byID := map[string]*Adversary{}
	for i := range rd.advs {
		r := &rd.advs[i]
		r.decode()
		switch {
		case !trackerIDRe.MatchString(r.ID) || byID[r.ID] != nil || r.LastSeen.After(now.Add(time.Hour)):
			st.Skipped++
			continue
		case !r.LastSeen.After(cut):
			st.Expired++
			continue
		}
		var keys []string
		for _, k := range r.Keys[max(len(r.Keys)-trackerMapMax, 0):] { // the newest: the file lists them oldest first
			if (strings.HasPrefix(k, "f:") || strings.HasPrefix(k, "k:")) && len(k) <= trackerKeyMax && t.keys[k] == nil && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			st.Skipped++
			continue
		}
		a := t.newAdversaryLocked(r.ID, truncate(r.First, trackerFirstMax), r.IP, r.Created, t.isOpAddr(r.IP))
		a.Stage, a.Steps, a.LastSeen = min(max(r.Stage, 0), 5), max(r.Steps, 0), r.LastSeen
		if r.Issued != nil {
			a.issued = capMap(r.Issued, trackerMapMax)
		}
		if a.issued == nil {
			a.issued = map[string]string{}
		}
		a.pending, a.lures, a.pins = capMap(r.Pending, trackerMapMax), capMap(r.Lures, trackerSmallMax), capMap(r.Pins, pinMax)
		for _, w := range r.Worlds[:min(len(r.Worlds), trackerSmallMax)] {
			if a.worlds == nil {
				a.worlds = map[string]bool{}
			}
			a.worlds[w] = true
		}
		a.Depth, a.techs = max(r.Depth, 0), slices.Clone(r.Techs[:min(len(r.Techs), attackMax)])
		a.modelCalls, a.modelTokens, a.holds = max(r.ModelCalls, 0), max(r.ModelTokens, 0), max(r.Holds, 0)
		a.slowed, a.busy = time.Duration(max(r.SlowedMS, 0))*time.Millisecond, time.Duration(max(r.BusyMS, 0))*time.Millisecond
		ips := []string{a.ip}
		for _, k := range keys {
			if tok, ok := strings.CutPrefix(k, "k:"); ok {
				if u, ok := r.Auth[tok]; ok {
					t.auth[tok] = u // before bind: the key cap keeps logons before plain tokens
				}
			} else if ip := k[strings.LastIndexByte(k, '|')+1:]; !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
			t.bind(a, k)
		}
		for _, ip := range ips {
			t.perIP[ip] = append(t.perIP[ip], a)
		}
		for _, c := range r.Creds[:min(len(r.Creds), trackerMapMax)] {
			if i := strings.LastIndexByte(c, 0); i > 0 && strings.Count(c, "\x00") == 2 && t.cred[c] == nil {
				t.setCred(c[:i], c[i+1:], a)
			}
		}
		for _, k := range r.Crack[:min(len(r.Crack), trackerMapMax)] {
			if t.held == nil {
				t.held = map[string]bool{}
			}
			t.held[k] = true
		}
		for _, k := range r.CanaryUses[:min(len(r.CanaryUses), canaryUsesMax)] {
			if strings.Count(k, "\x00") == 2 {
				a.useCanary(k)
			}
		}
		cid := cmp.Or(r.Cluster, r.ID)
		if c := clusters[cid]; c != nil && !a.operator { // the operator never clusters, whatever an older file says
			a.cl = clusterRoot(c)
		} else if clusters[r.ID] == nil {
			clusters[r.ID] = a.cl // a signal may point to its own cluster
		}
		byID[r.ID] = a
		if r.Act != nil {
			acts[r.ID] = r.Act
		}
	}
	for _, l := range t.perIP {
		slices.SortStableFunc(l, func(x, y *Adversary) int { return x.created.Compare(y.created) })
	}
	st.Adversaries = len(byID)

	for _, r := range rd.sigs {
		r.Key = decStr(r.Key)
		c := clusters[r.Cluster]
		switch {
		case c == nil || r.Rule == "" || r.Key == "" || len(t.sigs) >= sigMax:
			continue
		case now.Sub(r.Last) > sigWindow(r.Rule) || r.Last.After(now.Add(time.Hour)):
			st.Expired++
			continue
		}
		t.sigs[r.Rule+"\x00"+r.Key] = &signal{rule: r.Rule, key: r.Key, cl: clusterRoot(c), last: r.Last, links: min(max(r.Links, 1), sigLinkMax),
			shared: r.Shared, ja4: slices.Clone(r.JA4[:min(len(r.JA4), ipSharedJA4+1)])}
		st.Signals++
	}

	for _, r := range rd.cans { // a canary this start registered keeps its own entry (and its sealing key)
		k := r.Realm + "\x00" + r.User
		if _, ok := t.canaries[k]; ok || !canaryName.MatchString(r.Name) || strings.Contains(r.Name, "crown") || !canaryRealm.MatchString(r.Realm) || !canaryUser.MatchString(r.User) {
			continue
		}
		if t.canaries == nil {
			t.canaries = map[string]canary{}
		}
		t.canaries[k] = canary{name: r.Name}
	}

	if day := now.UTC().Truncate(24 * time.Hour); rd.hdr.Day.Equal(day) { // a restart within the day keeps the day's model budget spent
		t.day, t.dayCalls, t.dayTokens = day, max(rd.hdr.DayCalls, 0), max(rd.hdr.DayTokens, 0)
		for _, r := range rd.ipm[:min(len(rd.ipm), trackerIPMMax)] {
			if r.IP != "" {
				t.ipCalls[r.IP], t.ipTokens[r.IP] = max(r.Calls, 0), max(r.Tokens, 0)
			}
		}
	}
	t.loadPinsLocked(rd.pins, now, st) // shell lane
	t.loadKeyPinsLocked(rd.kpins, now, st)
	t.rebuildAnnLocked()
	return acts
}
