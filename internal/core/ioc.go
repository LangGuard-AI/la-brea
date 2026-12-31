package core

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"labrea/internal/world"
)

// IOCs is what attackers showed of themselves, kept for the threat intelligence feed (stix.go,
// taxii.go): their addresses, user agents and SSH clients, the programs they dropped and ran, and
// the addresses inside those programs. It sits on the serving tracker only: self-tests and replays
// make trackers of their own, so they add nothing. All methods are no-ops on nil.
type IOCs struct {
	mu       sync.Mutex
	created  time.Time
	obs      map[string]*Observable // kind\x00value
	n        map[string]int         // observables per kind, and per kind\x00source
	adv      map[string]*advIOC     // tracker root ID
	pub      map[string]*pubRec     // what the feed has published, by STIX ID
	settings string                 // what the export settings were (settingsKey)
	epoch    time.Time              // when they last changed: every object is newer than that
	path     string                 // "" keeps it in memory only
	pending  bool                   // a save is scheduled
	ver      uint64                 // bumped at each change
	pushed   map[string]string      // FeedPush's watermark: STIX ID -> version sent to pushTo
	pushTo   string                 // the remote collection the watermark is for
	saveMu   sync.Mutex
	now      func() time.Time

	buildMu sync.Mutex // one feed build at a time
	feed    []feedObj  // the last build, of the store at feedVer
	feedVer uint64
	feedAt  time.Time
	Fresh   time.Duration // a build younger than this is served even if the store changed since

	// Export settings, set before serving.
	TLP      string         // clear, green, amber, amber+strict or red
	Sensor   string         // added to the producer identity's name
	Ignore   []netip.Prefix // -feed-ignore's addresses
	IgnoreDN []string       // -feed-ignore's domain suffixes
	allow    []netip.Prefix // the operator's whitelist from the admin page, kept in the store
	ASN      *ASNTable      // nil: no AS data
	ownNets  []netip.Prefix
	ownNames []string
	ownUsers []string // the world's account names and NetBIOS domain (namesWorld)

	clusterJoins map[string]string // track lane: cluster -> the cluster it joined (joinCluster), until the next flatten

	// ioc lane (iocintel.go): new observables a full share dropped, per kind\x00source; target lists
	// already logged, per adversary\x00SHA-256; the load-time cleanups this store has had; the
	// sensor's own addresses (SetSelf); internet scanning services' ranges (scanners.txt), never
	// reported.
	drops    map[string]int
	targets  map[string]bool
	cleaned  []string
	self     []string
	scanNets []netip.Prefix

	otx *OTX // the 0-Day check (otx.go), set before serving; nil: none
}

// Observable is one value attackers showed, with when, where and by whom.
type Observable struct {
	Kind     string    `json:"kind"` // ip, ua, ssh, file, url, domain, addr, wallet, hassh, payload_sha256, rdp_cookie, ja4, hdr_fp, ssh_key, ssh_key_comment
	Value    string    `json:"value"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Count    int       `json:"count"`
	Services []string  `json:"services"`
	Advs     []string  `json:"advs"`           // tracker root IDs, the first iocAdvMax
	More     bool      `json:"more,omitempty"` // more adversaries used it than Advs holds
	Stage    int       `json:"stage"`
	Hostile  bool      `json:"hostile,omitempty"` // seen in a login attempt or with a payload
	Note     string    `json:"note,omitempty"`    // file: what it is; addresses from a payload: the program's SHA-256
	Src      string    `json:"src,omitempty"`     // who added it, for iocCaps: a client network, or an adversary
}

// advIOC is what one adversary did that makes all it used hostile.
type advIOC struct {
	Stage  int                  `json:"stage"`
	Why    []string             `json:"why,omitempty"`    // login, lure, payload
	Attack map[string]time.Time `json:"attack,omitempty"` // ATT&CK techniques it showed, the first attackMax, and when first
	CVE    map[string]time.Time `json:"cve,omitempty"`    // CVE ids it exploited (cveShown), the first cveMax, and when first
	Last   time.Time            `json:"last"`
	// Cluster is the tracker's cluster it is in, when not its own ID: the feed makes one grouping per
	// cluster. Follow clusterJoins from it for a join made since the last save.
	Cluster string `json:"cluster,omitempty"`
	// ResearchUA and OtherUA say it sent a research scanner's user agent (feed-ua.txt), or another
	// one (noteUA). ioc lane.
	ResearchUA bool `json:"research_ua,omitempty"`
	OtherUA    bool `json:"other_ua,omitempty"`
	// Seep is the site of a seep adversary (Tracker.See), or of one merged into it, for DropSeep.
	// The feed says seep (x_labrea_lure) on the addresses it showed, never the site.
	Seep string `json:"seep,omitempty"`
	// Lured says it used a credential it got through a lure: a lure kit's, or a lure canary's
	// (Canary.Lure). Why says lure then too, as it does for any canary; the feed says credential
	// (x_labrea_lure) on the addresses it showed only for Lured.
	Lured bool `json:"lured,omitempty"`
	// OTX is the 0-Day check of its first public address (otx.go). ZeroDay says OTX had that address
	// in no pulse when La Brea first saw it; it is never cleared. A merge keeps the check of the
	// adversary merged into, and drops the other one's (merge). The feed says x_labrea_zero_day on
	// the addresses it came from.
	OTX     otxState `json:"otx,omitzero"`
	ZeroDay bool     `json:"zero_day,omitempty"`
}

// iocCaps bounds each kind of observable: how many the store keeps, and how many new ones one source
// may add (a client's /24 or IPv6 /48; for what programs hold, the adversary that dropped them), so
// one flooding client cannot crowd out the rest. shortcut: past a kind's cap its oldest tenth (by
// last seen) is dropped, so a flood from many networks still can; move to a database, with
// per-source quotas over time, if a deployment fills them.
var iocCaps = map[string][2]int{"ip": {30000, 256}, "ua": {2000, 32}, "ssh": {1000, 16}, "file": {4000, 256},
	"url": {4000, 256}, "domain": {4000, 256}, "addr": {4000, 256},
	"payload_sha256": {4000, 64}, "rdp_cookie": {1000, 16}, "ja4": {2000, 16}, // track lane: the cluster signals' own kinds (cluster.go)
	"wallet": {2000, 64}, // ioc lane: cryptocurrency wallets in payloads (a miner's payout address)
	"hassh":  {1000, 16}, // shell lane: a tool's HASSH (sshhassh.go), as many as the ssh client strings
	"hdr_fp": {1000, 16}, // a tool's HTTP header-order fingerprint (hdrfp.go), as many as the HASSH values
	// planted SSH keys (keypin.go): the key's fingerprint and its comment; a share is one adversary's
	"ssh_key": {1000, 16}, "ssh_key_comment": {1000, 16},
}

// shortcut: past advMax the adversaries not hostile go first, then those no observable names, then
// the oldest; an observable keeps the first iocAdvMax adversaries only.
const (
	advMax     = 20000
	iocAdvMax  = 32
	iocSvcMax  = 16
	iocTextMax = 1024 // bytes kept of an attacker's string
)

// pubMax bounds the published-object records: revoked ones go oldest first (never in the build that
// revoked them), and a re-reported observable could then get a revoked ID back. relMax bounds the
// relationships among them, so that the live ones (indicators, groupings, relationships) stay well
// under pubMax. Variables for the tests.
var pubMax, relMax = 120000, 30000

// iocSaveEvery debounces the store's rewrite. shortcut: a crash loses up to this much; Save on
// shutdown covers a clean stop.
var iocSaveEvery = 30 * time.Second

type iocFile struct {
	Created     time.Time          `json:"created"`
	Observables []*Observable      `json:"observables"`
	Adversaries map[string]*advIOC `json:"adversaries"`
	Published   map[string]*pubRec `json:"published,omitempty"`
	Settings    string             `json:"settings,omitempty"`
	Epoch       time.Time          `json:"epoch,omitzero"`
	Pushed      map[string]string  `json:"pushed,omitempty"`
	PushTo      string             `json:"push_to,omitempty"`
	Allow       []netip.Prefix     `json:"allow,omitempty"`
	// ClusterJoins: cluster -> the cluster it joined, since the last flatten (clusterJoinsMax).
	ClusterJoins map[string]string `json:"cluster_joins,omitempty"`
	// Cleaned names the load-time cleanups this store has had (iocintel.go). ioc lane.
	Cleaned []string `json:"cleaned,omitempty"`
}

// AddOwn adds a name of a world inside the maze to the world's own, which are never reported.
// shortcut: kept in memory up to 4096 names, so after a restart a name dropped before anyone
// reaches its world again could be; persist them beside the store if that shows.
func (c *IOCs) AddOwn(name string) { c.addOwn([]string{name}, nil) }

// AddOwnUser adds an account name of a world inside the maze (a DOMAIN\ part aside), as namesWorld
// reads them.
func (c *IOCs) AddOwnUser(name string) { c.addOwn(nil, []string{name}) }

// AddOwnWorld adds a loaded world's own names, as LoadIOCs takes the root world's: its hosts' and
// domains' names, and its account names and NetBIOS domain.
func (c *IOCs) AddOwnWorld(w *world.World) {
	if c == nil || w == nil {
		return
	}
	_, names := w.Own()
	c.addOwn(names, worldUsers(w))
}

// ownMax bounds the names and the account names worlds inside the maze add (AddOwn).
const ownMax = 4096

func (c *IOCs) addOwn(names, users []string) {
	if c == nil {
		return
	}
	c.buildMu.Lock() // the feed's build reads the names outside c.mu
	defer c.buildMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSuffix(n, ".")); n != "" && !slices.Contains(c.ownNames, n) && len(c.ownNames) < ownMax {
			c.ownNames = append(c.ownNames, n)
		}
	}
	for _, u := range users {
		if _, x, ok := strings.Cut(u, `\`); ok {
			u = x
		}
		if u = strings.ToLower(u); u != "" && !slices.Contains(c.ownUsers, u) && len(c.ownUsers) < ownMax {
			c.ownUsers = append(c.ownUsers, u)
		}
	}
}

// LoadIOCs opens the store kept in path (created on the first save), or one in memory for path "".
// p gives the world's own names and addresses, which are never reported.
func LoadIOCs(path string, p *Persona) (*IOCs, error) {
	c := &IOCs{created: time.Now().UTC(), obs: map[string]*Observable{}, n: map[string]int{}, adv: map[string]*advIOC{}, pub: map[string]*pubRec{},
		pushed: map[string]string{}, path: path, now: time.Now, TLP: "white"}
	if p != nil && p.world != nil {
		c.ownNets, c.ownNames = p.world.Own()
		c.ownUsers = worldUsers(p.world)
	}
	c.cleaned = allCleaned() // a new store has nothing to clean up
	c.scanNets = scannerPrefixes()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var f iocFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err // never overwrite a store we cannot read
	}
	if !f.Created.IsZero() {
		c.created = f.Created
	}
	c.settings, c.epoch, c.pushTo, c.allow = f.Settings, f.Epoch, f.PushTo, f.Allow
	if f.Pushed != nil {
		c.pushed = f.Pushed
	}
	for _, o := range f.Observables {
		if o == nil || c.n[o.Kind] >= iocCaps[o.Kind][0] || c.obs[o.Kind+"\x00"+o.Value] != nil {
			continue
		}
		c.obs[o.Kind+"\x00"+o.Value] = o
		c.n[o.Kind]++
		c.n[o.Kind+"\x00"+o.Src]++
	}
	for id, a := range f.Adversaries {
		if a != nil && len(c.adv) < advMax {
			c.adv[id] = a
		}
	}
	if len(f.ClusterJoins) > 0 {
		c.clusterJoins = f.ClusterJoins
		c.flattenClusters()
	}
	c.cleanAtLoad(f.Cleaned)
	ids := slices.Collect(maps.Keys(f.Published)) // past pubMax, the live records first, then the newest revoked
	sort.Slice(ids, func(i, j int) bool {
		a, b := f.Published[ids[i]], f.Published[ids[j]]
		if a == nil || b == nil {
			return b == nil && a != nil
		}
		if a.Revoked.IsZero() != b.Revoked.IsZero() {
			return a.Revoked.IsZero()
		}
		return a.Revoked.After(b.Revoked)
	})
	for _, id := range ids[:min(len(ids), pubMax)] {
		if r := f.Published[id]; r != nil {
			c.pub[id] = r
		}
	}
	return c, nil
}

// clean bounds an attacker's string to n bytes of valid UTF-8 without control characters (tab aside).
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// srcNet is the network a client address stands for in iocCaps: its /24, or its /48 for IPv6.
func srcNet(a netip.Addr) string {
	a = a.Unmap()
	p, _ := a.Prefix(map[bool]int{true: 24, false: 48}[a.Is4()])
	return p.String()
}

// See records one observation of value. from is the client's address ("" for what a program holds).
// why is what makes it hostile ("" for nothing yet): a login attempt, or a payload. note describes it
// for the feed (see Observable). ev is the "ioc" event's fields the first time value is recorded for
// adv, else nil: the caller logs it (Tracker.See), with its world's tag.
func (c *IOCs) See(kind, value, service, adv, from, why, note string) (ev map[string]any) {
	ev, _ = c.see(kind, value, service, adv, from, why, note)
	return ev
}

// see is See, and drop the "ioc_dropped" event's fields when a full share dropped a new value
// (dropped): the caller logs it.
func (c *IOCs) see(kind, value, service, adv, from, why, note string) (ev, drop map[string]any) {
	lim, ok := iocCaps[kind]
	if c == nil || !ok {
		return
	}
	if kind == "ip" {
		a, err := netip.ParseAddr(value)
		if err != nil {
			return
		}
		value = a.Unmap().WithZone("").String() // one spelling per address: one indicator ID
	}
	value = clean(value, iocTextMax)
	c.mu.Lock()
	defer c.mu.Unlock()
	if kind == "ua" && adv != "" {
		c.noteUA(adv, uaClass(value) == "research")
	}
	if kind == "url" && urlOrigin(value) != value && c.ownURL(value) {
		return // a URL's path that names the world is the world's: never recorded
	}
	// A value naming the sensor (a scanner's banner, a script's target) is not the attacker's. A
	// client's own address is kept: the feed's build tells an ignored source by it (reportableIP).
	if kind != "ip" && c.holdsSelf(value) {
		return
	}
	now := c.now().UTC()
	k := kind + "\x00" + value
	o := c.obs[k]
	if o == nil {
		src := adv
		if a, err := netip.ParseAddr(from); err == nil {
			src = srcNet(a)
		} else if kind == "addr" && strings.Contains(value, ":") {
			src = adv + " dial" // an address with the port it dials (a URL's, ip:port): a share of its own, which bare ones cannot fill
		}
		if c.n[kind+"\x00"+src] >= lim[1] { // this source's share is full: what it did still counts
			if why != "" {
				c.flagLocked(adv, why)
				c.dirty()
			}
			return nil, c.dropCount(kind, src, adv, service)
		}
		if c.n[kind] >= lim[0] {
			c.trim(kind)
		}
		o = &Observable{Kind: kind, Value: value, First: now, Note: clean(note, 256), Src: src}
		c.obs[k] = o
		c.n[kind]++
		c.n[kind+"\x00"+src]++
	}
	o.Last, o.Count = now, o.Count+1
	if !slices.Contains(o.Services, service) && len(o.Services) < iocSvcMax {
		o.Services = append(o.Services, service)
	}
	if !slices.Contains(o.Advs, adv) {
		if len(o.Advs) < iocAdvMax {
			o.Advs = append(o.Advs, adv)
			ev = map[string]any{"adversary": adv, "kind": kind, "value": clean(value, 512), "service": service}
		} else {
			o.More = true
		}
	}
	if why != "" {
		o.Hostile = true
		c.flagLocked(adv, why)
	}
	if a := c.adv[adv]; a != nil {
		o.Stage = max(o.Stage, a.Stage)
	}
	if ev != nil {
		ev["feed"] = c.wouldReport(o, from)
	}
	c.dirty()
	return ev, nil
}

// wouldReport says whether the feed reports o now, for the "ioc" event: with the stage and the
// logins, lures and payloads its adversaries have so far. An adversary's first request is often a
// page view, which is not reported (yet). shortcut: an adversary that is ignored only in the
// feed's build (all its user agents a research scanner's) still shows true here. Caller holds c.mu.
func (c *IOCs) wouldReport(o *Observable, from string) bool {
	if a, err := netip.ParseAddr(from); err == nil && !c.reportableIP(a) {
		return false // its client is one the feed never reports: an ignored, inside or scanner address
	}
	stage, why := o.Stage, []string(nil)
	for _, x := range o.Advs {
		if a := c.adv[x]; a != nil {
			stage = max(stage, a.Stage)
			for _, w := range a.Why {
				if !slices.Contains(why, w) {
					why = append(why, w)
				}
			}
		}
	}
	if stage < 1 && len(why) == 0 && !o.Hostile {
		return false
	}
	_, ok := c.reportable(o, stage, why, true)
	return ok
}

// dropped reports whether a program of this SHA-256 was dropped (payloads).
func (c *IOCs) dropped(sum string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.obs["file\x00"+sum]
	return o != nil && slices.Contains(o.Services, "drop")
}

// stage records the stage an adversary reached (Tracker.Advance).
func (c *IOCs) stage(adv string, stage int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.advOf(adv); stage > a.Stage {
		a.Stage, a.Last = stage, c.now().UTC()
		c.dirty()
	}
}

// attack records ATT&CK techniques an adversary showed (Tracker.Attack), and when it first did: the
// feed's relationships are made from that, so that every build of the store gives them the same
// created. They change no indicator, so Last stays.
func (c *IOCs) attack(adv string, ids []string) {
	if c == nil || len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	for _, id := range ids {
		addAttack(c.advOf(adv), id, now)
	}
	c.dirty()
}

// addAttack adds technique id, first shown at t, to a's, up to attackMax.
func addAttack(a *advIOC, id string, t time.Time) {
	if old, ok := a.Attack[id]; ok {
		if t.Before(old) {
			a.Attack[id] = t
		}
		return
	}
	if len(a.Attack) < attackMax {
		if a.Attack == nil {
			a.Attack = map[string]time.Time{}
		}
		a.Attack[id] = t
	}
}

// flag records hostile activity of an adversary that names no observable: a lure credential used.
func (c *IOCs) flag(adv, why string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flagLocked(adv, why)
	c.dirty()
}

func (c *IOCs) flagLocked(adv, why string) {
	if a := c.advOf(adv); !slices.Contains(a.Why, why) {
		a.Why, a.Last = append(a.Why, why), c.now().UTC()
	}
}

// flagLured is flag(adv, "lure") for a credential that came in through a lure (advIOC.Lured): a
// lure kit's. A lure canary's is flagLureCanary, a canary inside the world flag alone.
func (c *IOCs) flagLured(adv string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flagLocked(adv, "lure")
	if a := c.advOf(adv); !a.Lured {
		a.Lured, a.Last = true, c.now().UTC()
	}
	c.dirty()
}

// flagLureCanary records the use of a lure canary's value (Canary.Lure) by or for adv, the adversary
// it was handed to. It is lured only when adv is a client of a 404 seep site: only the bait files
// hand the value out through a lure. The same account shows inside the world too (a SQL dump, the
// Users page), and an adversary that read it there came in by scanning La Brea. A value no live
// session holds (canaryOrphan) is credited to the adversary that used it, so it counts only when
// that one is a seep client.
func (c *IOCs) flagLureCanary(adv string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flagLocked(adv, "lure")
	if a := c.advOf(adv); a.Seep != "" && !a.Lured {
		a.Lured, a.Last = true, c.now().UTC()
	}
	c.dirty()
}

// advOf is adv's record, made if missing. Caller holds c.mu.
func (c *IOCs) advOf(adv string) *advIOC {
	a := c.adv[adv]
	if a == nil {
		if len(c.adv) >= advMax {
			c.trimAdv()
		}
		a = &advIOC{Last: c.now().UTC()}
		c.adv[adv] = a
	}
	return a
}

// setCluster records the tracker's cluster adv is in now (Tracker.See and Tracker.Advance), on
// adv's record when it has one.
func (c *IOCs) setCluster(adv, cid string) {
	if c == nil || adv == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.adv[adv]
	if a == nil {
		return
	}
	if cid == adv {
		cid = ""
	}
	if a.Cluster != cid {
		a.Cluster = cid
		c.dirty()
	}
}

// setSeep records that adv is a client of seep site (Tracker.See).
func (c *IOCs) setSeep(adv, site string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.advOf(adv); a.Seep != site {
		a.Seep = site
		c.dirty()
	}
}

// DropSeep forgets the seep adversaries of each site keep refuses, and the observables only they
// showed, so the feed sends those revoked: a removed site's key may have attested chosen addresses.
func (c *IOCs) DropSeep(keep func(site string) bool) {
	if c == nil {
		return
	}
	c.buildMu.Lock() // the feed's build reads the store outside c.mu
	defer c.buildMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	gone := func(x string) bool { a := c.adv[x]; return a != nil && a.Seep != "" && !keep(a.Seep) }
	changed := false
	for k, o := range c.obs {
		switch {
		case len(o.Advs) > 0 && !o.More && !slices.ContainsFunc(o.Advs, func(x string) bool { return !gone(x) }):
			c.n[o.Kind]--
			c.n[o.Kind+"\x00"+o.Src]--
			delete(c.obs, k)
			changed = true
		case slices.ContainsFunc(o.Advs, gone):
			o.Advs = slices.DeleteFunc(o.Advs, gone)
			changed = true
		}
	}
	for id := range c.adv {
		if gone(id) {
			delete(c.adv, id)
			changed = true
		}
	}
	if changed {
		c.feed = nil // the next request rebuilds, even within c.Fresh
		c.dirty()
	}
}

// clusterJoinsMax bounds the joins kept between flattens: past it the store flattens at once.
const clusterJoinsMax = 4096

// joinCluster records that cluster from joined cluster to (Tracker.joinClusters).
func (c *IOCs) joinCluster(from, to string) {
	if c == nil || from == to {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clusterJoins == nil {
		c.clusterJoins = map[string]string{}
	}
	c.clusterJoins[from] = to
	if len(c.clusterJoins) > clusterJoinsMax {
		c.flattenClusters()
	}
	c.dirty()
}

// clusterEnd follows joins from id, at most clusterHops.
func clusterEnd(id string, joins map[string]string) string {
	for i := 0; i < clusterHops; i++ {
		n, ok := joins[id]
		if !ok || n == id {
			break
		}
		id = n
	}
	return id
}

// flattenClusters sets each record's Cluster to the end of its chain and empties the joins, so
// that the file stays small and readable without the tracker (-feed-export). Caller holds c.mu.
func (c *IOCs) flattenClusters() {
	if len(c.clusterJoins) == 0 {
		return
	}
	for id, a := range c.adv {
		start := a.Cluster
		if start == "" {
			start = id
		}
		if end := clusterEnd(start, c.clusterJoins); end != id {
			a.Cluster = end
		} else {
			a.Cluster = ""
		}
	}
	c.clusterJoins = nil
}

// merge moves what from did to to, as the tracker merges adversaries (a link). to keeps its cluster.
func (c *IOCs) merge(from, to string) {
	if c == nil || from == to {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if f := c.adv[from]; f != nil {
		t := c.advOf(to)
		t.Stage, t.Last = max(t.Stage, f.Stage), maxTime(t.Last, f.Last)
		for _, w := range f.Why {
			if !slices.Contains(t.Why, w) {
				t.Why = append(t.Why, w)
			}
		}
		for _, id := range slices.Sorted(maps.Keys(f.Attack)) {
			addAttack(t, id, f.Attack[id])
		}
		for _, id := range slices.Sorted(maps.Keys(f.CVE)) {
			addCVE(t, id, f.CVE[id])
		}
		t.ResearchUA, t.OtherUA = t.ResearchUA || f.ResearchUA, t.OtherUA || f.OtherUA
		if t.Seep == "" { // what a seep adversary showed still came in through its site
			t.Seep = f.Seep
		}
		t.Lured = t.Lured || f.Lured
		// to keeps its own 0-Day check (of its first address), also while it is pending or when it
		// has none. from's first address is a later address of to: its result and flag go.
		delete(c.adv, from)
	}
	for _, o := range c.obs {
		if i := slices.Index(o.Advs, from); i >= 0 {
			o.Advs = slices.Delete(o.Advs, i, i+1)
			if !slices.Contains(o.Advs, to) {
				o.Advs = append(o.Advs, to)
			}
		}
	}
	c.dirty()
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// trim drops the oldest tenth of kind's observables. Caller holds c.mu.
func (c *IOCs) trim(kind string) {
	var keys []string
	for k, o := range c.obs {
		if o.Kind == kind {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return c.obs[keys[i]].Last.Before(c.obs[keys[j]].Last) })
	for _, k := range keys[:max(len(keys)/10, 1)] {
		c.n[kind]--
		c.n[kind+"\x00"+c.obs[k].Src]--
		delete(c.obs, k)
	}
}

// trimAdv drops a tenth of the adversaries: first those not hostile (only a user agent, or only the
// techniques of a recon trigger, such as a failed logon), then those no observable names (a flood of
// one-request clients), then the oldest. Caller holds c.mu.
func (c *IOCs) trimAdv() {
	c.flattenClusters()
	named := map[string]bool{}
	for _, o := range c.obs {
		for _, x := range o.Advs {
			named[x] = true
		}
	}
	hostile := func(a *advIOC) bool { return a.Stage >= 1 || len(a.Why) > 0 }
	ids := slices.Collect(maps.Keys(c.adv))
	sort.Slice(ids, func(i, j int) bool {
		a, b := c.adv[ids[i]], c.adv[ids[j]]
		if hostile(a) != hostile(b) {
			return !hostile(a)
		}
		if named[ids[i]] != named[ids[j]] {
			return !named[ids[i]]
		}
		return a.Last.Before(b.Last)
	})
	for _, k := range ids[:advMax/10] {
		delete(c.adv, k)
	}
}

// dirty notes a change and schedules a save. Caller holds c.mu.
func (c *IOCs) dirty() {
	c.ver++
	c.saveSoon()
}

// saveSoon schedules a save of a change the feed does not show (the push's watermark). Caller
// holds c.mu.
func (c *IOCs) saveSoon() {
	if c.path == "" || c.pending {
		return
	}
	c.pending = true
	time.AfterFunc(iocSaveEvery, func() {
		if err := c.Save(); err != nil {
			log.Printf("feed store: %v", err)
		}
	})
}

// Save rewrites the store's file at once (atomically: a new file renamed over the old).
func (c *IOCs) Save() error {
	if c == nil || c.path == "" {
		return nil
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	c.flattenClusters()
	f := c.snapshot()
	c.pending = false
	c.mu.Unlock()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(c.path+".tmp", c.path)
}

// snapshot copies the store, so that a save or a feed build runs without holding c.mu (the
// listeners wait on it). Caller holds c.mu. shortcut: the copy itself holds it for about 50 ms with
// every kind at its cap; make the store copy-on-write if that shows in the tarpit's latency.
func (c *IOCs) snapshot() iocFile {
	f := iocFile{Created: c.created, Observables: make([]*Observable, 0, len(c.obs)), Adversaries: make(map[string]*advIOC, len(c.adv)),
		Published: make(map[string]*pubRec, len(c.pub)), Settings: c.settings, Epoch: c.epoch, Pushed: maps.Clone(c.pushed), PushTo: c.pushTo, Allow: slices.Clone(c.allow),
		ClusterJoins: maps.Clone(c.clusterJoins), Cleaned: slices.Clone(c.cleaned)}
	for _, o := range c.obs {
		x := *o
		x.Services, x.Advs = slices.Clone(o.Services), slices.Clone(o.Advs)
		f.Observables = append(f.Observables, &x)
	}
	for id, a := range c.adv {
		x := *a
		x.Why, x.Attack, x.CVE = slices.Clone(a.Why), maps.Clone(a.Attack), maps.Clone(a.CVE)
		f.Adversaries[id] = &x
	}
	for id, r := range c.pub {
		x := *r
		f.Published[id] = &x
	}
	return f
}
