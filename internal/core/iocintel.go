package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"labrea/internal/shell"
)

// Bounds on what the IOC store keeps of its own bookkeeping. shortcut: past them the map starts
// over, so a drop count restarts and a list already logged can be logged again.
const (
	dropKeysMax    = 4096 // kind\x00source drop counters
	targetsSeenMax = 4096 // adversary\x00list target lists logged
	targetSample   = 8    // addresses a targets event shows
)

// dropCount counts a new value that src's full share of kind dropped, and answers the "ioc_dropped"
// event's fields at the 1st, 2nd, 4th, 8th... drop, else nil, so that a flood logs a few lines.
// Caller holds c.mu.
func (c *IOCs) dropCount(kind, src, adv, service string) map[string]any {
	k := kind + "\x00" + src
	if c.drops == nil || len(c.drops) >= dropKeysMax && c.drops[k] == 0 {
		c.drops = map[string]int{}
	}
	c.drops[k]++
	n := c.drops[k]
	if bits.OnesCount(uint(n)) != 1 {
		return nil
	}
	return map[string]any{"adversary": adv, "kind": kind, "src": src, "service": service, "dropped": n}
}

// firstTargets says whether adv's target list sum is not logged yet, and notes it.
func (c *IOCs) firstTargets(adv, sum string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := adv + "\x00" + sum
	if c.targets[k] {
		return false
	}
	if c.targets == nil || len(c.targets) >= targetsSeenMax {
		c.targets = map[string]bool{}
	}
	c.targets[k] = true
	return true
}

// SeeTargets logs a list of target addresses in a payload's text (noteIOCs) as one "ioc" event of
// kind targets, once per adversary and list: value is the SHA-256 of the sorted list, count its
// length (more: the text held more than were counted), sample its first addresses as written, note
// the text's SHA-256. The feed never reports a list (feed: false), nor its addresses.
func (t *Tracker) SeeTargets(adv, service, note string, list []string, more bool) {
	if t.IOC == nil || len(list) == 0 || t.isOpID(adv) {
		return
	}
	h := sha256.Sum256([]byte(strings.Join(slices.Sorted(slices.Values(list)), "\n")))
	sum := hex.EncodeToString(h[:])
	if !t.IOC.firstTargets(adv, sum) {
		return
	}
	ev := map[string]any{"adversary": adv, "kind": "targets", "value": sum, "count": len(list), "sample": slices.Clone(list[:min(len(list), targetSample)]),
		"service": service, "note": note, "feed": false}
	if more {
		ev["more"] = true
	}
	t.tel.Log("ioc", ev)
}

// Load-time cleanups of a store an older La Brea wrote. Each runs once: the store's file names
// those done (iocFile.Cleaned), and a new store is born with all of them done, so that a rule
// meant for old data never cuts what this version records.
var loadCleanups = []struct {
	name string
	run  func(c *IOCs) int // observables or records it changed
}{
	{"victim-lists", (*IOCs).cleanVictimLists},
	{"url-paths", (*IOCs).cleanURLPaths},
	{"ad-probe", (*IOCs).cleanADProbe},
}

// cleanAtLoad runs the cleanups done lists as not yet run. Caller holds c.mu or owns c.
func (c *IOCs) cleanAtLoad(done []string) {
	c.cleaned = slices.Clone(done)
	for _, x := range loadCleanups {
		if slices.Contains(c.cleaned, x.name) {
			continue
		}
		if n := x.run(c); n > 0 {
			log.Printf("feed store: cleanup %s changed %d entries", x.name, n)
		}
		c.cleaned = append(c.cleaned, x.name)
		c.ver++
		c.saveSoon()
	}
}

// allCleaned is what a new store starts with: every cleanup done, PruneOperator's too.
func allCleaned() []string {
	out := []string{operatorCleanup}
	for _, x := range loadCleanups {
		out = append(out, x.name)
	}
	return out
}

// operatorCleanup is PruneOperator's name in iocFile.Cleaned: it needs the operator's addresses,
// which LoadIOCs does not have.
const operatorCleanup = "operator"

// PruneOperator drops from the store, once, what only the operator's addresses (nets) sent: an
// older version recorded the operator's tests as adversaries. It drops the addresses in nets, the
// adversaries that only addresses in nets name, and the observables only those used. An observable
// they shared keeps its other adversaries, the highest stage of these, and its hostile flag only if
// one of these tried a login, lure or payload. Without nets it does nothing and records nothing.
// Call it before SetSelf, which drops the operator's addresses but not their adversaries.
func (c *IOCs) PruneOperator(nets []netip.Prefix) {
	if c == nil || len(nets) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Contains(c.cleaned, operatorCleanup) {
		return
	}
	if n := c.pruneOperator(nets); n > 0 {
		log.Printf("feed store: cleanup %s changed %d entries", operatorCleanup, n)
	}
	c.cleaned = append(c.cleaned, operatorCleanup)
	c.dirty()
}

// pruneOperator is PruneOperator's work. Caller holds c.mu.
func (c *IOCs) pruneOperator(nets []netip.Prefix) int {
	inNets := func(v string) bool {
		a, err := netip.ParseAddr(v)
		return err == nil && inAny(a.Unmap(), nets)
	}
	opAdv, otherAdv := map[string]bool{}, map[string]bool{}
	for _, o := range c.obs {
		if o.Kind == "ip" {
			m := otherAdv
			if inNets(o.Value) {
				m = opAdv
			}
			for _, x := range o.Advs {
				m[x] = true
			}
		}
	}
	op := func(x string) bool { return opAdv[x] && !otherAdv[x] }
	n := 0
	for k, o := range c.obs {
		switch {
		case o.Kind == "ip" && inNets(o.Value):
			c.dropObs(k)
		case !slices.ContainsFunc(o.Advs, op):
			continue
		default:
			o.Advs = slices.DeleteFunc(o.Advs, op)
			if len(o.Advs) == 0 && !o.More {
				c.dropObs(k)
			} else if !o.More { // past iocAdvMax the others are not known: keep what it has
				st, flagged := 0, false
				for _, x := range o.Advs {
					if a := c.adv[x]; a != nil {
						st, flagged = max(st, a.Stage), flagged || len(a.Why) > 0
					}
				}
				o.Stage, o.Hostile = min(o.Stage, st), o.Hostile && flagged
			}
		}
		n++
	}
	for _, x := range slices.Sorted(maps.Keys(opAdv)) {
		if op(x) && c.adv[x] != nil {
			delete(c.adv, x)
			n++
		}
	}
	return n
}

// scannerPrefixes are scannerNets' ranges (admin.go) as a list.
func scannerPrefixes() []netip.Prefix {
	return slices.SortedFunc(maps.Keys(scannerNets), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
}

// jcsString is s as a JSON string in RFC 8785 form, which an SCO's ID is made from (STIX 2.1,
// 2.9): only '"', '\' and control characters escaped, those with a short form in it.
func jcsString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// dropObs takes observable k out of the store. Caller holds c.mu.
func (c *IOCs) dropObs(k string) {
	if o := c.obs[k]; o != nil {
		c.n[o.Kind]--
		c.n[o.Kind+"\x00"+o.Src]--
		delete(c.obs, k)
	}
}

// cleanVictimLists drops the bare addresses older versions took from lists of targets in a payload's
// text (P3-2): addr observables with no port, from text or a #! script's strings (not a binary's,
// and from a source that is an adversary, not a client network), whose text or script (Note) gave
// more than targetListMin of them. As shell.BareSplit reads a text, all of them go when more than
// targetListMin are public, or none is; else only the ones that are not public. shortcut: an address
// of such a text that a dial word came before goes too; the text is gone.
func (c *IOCs) cleanVictimLists() int {
	groups := map[string][]string{}
	for k, o := range c.obs {
		if o.Kind != "addr" || o.Note == "" || strings.Contains(o.Value, ":") {
			continue
		}
		if slices.Contains(o.Services, "payload") { // a program's strings: only a script's are a text
			if f := c.obs["file\x00"+o.Note]; f == nil || !strings.HasPrefix(f.Note, "script") {
				continue
			}
		}
		if _, err := netip.ParsePrefix(o.Src); err == nil {
			continue
		}
		groups[o.Note] = append(groups[o.Note], k)
	}
	n := 0
	for _, ks := range groups {
		if len(ks) <= targetListMin {
			continue
		}
		vals := make([]string, len(ks))
		for i, k := range ks {
			vals[i] = c.obs[k].Value
		}
		rec, _ := shell.BareSplit(vals, false)
		for _, k := range ks {
			if !slices.Contains(rec, c.obs[k].Value) {
				c.dropObs(k)
				n++
			}
		}
	}
	return n
}

// adServices are the Active Directory listeners' services: older versions put a bare connection to
// one at stage 1 (ad.probe), where it is now ad.connect at stage 0.
var adServices = []string{"rdp", "smb", "ldap", "kerberos"}

// cleanADProbe resets to stage 0 the adversaries that older versions put at stage 1 for bare
// connections to Active Directory listeners: stage 1, no login, lure or payload, no ATT&CK
// technique, and named only by addresses seen on those listeners. Their addresses' stage is then
// the highest of the adversaries that remain on record. shortcut: an adversary this version put at
// stage 1 for a probe with no user (an SMB negotiate) on the same terms is reset too.
func (c *IOCs) cleanADProbe() int {
	named := map[string][]*Observable{}
	for _, o := range c.obs {
		for _, x := range o.Advs {
			named[x] = append(named[x], o)
		}
	}
	adOnly := func(o *Observable) bool {
		return o.Kind == "ip" && len(o.Services) > 0 && !slices.ContainsFunc(o.Services, func(s string) bool { return !slices.Contains(adServices, s) })
	}
	reset := map[string]bool{}
	for id, a := range c.adv {
		if a.Stage == 1 && len(a.Why) == 0 && len(a.Attack) == 0 && len(named[id]) > 0 && !slices.ContainsFunc(named[id], func(o *Observable) bool { return !adOnly(o) }) {
			a.Stage, reset[id] = 0, true
		}
	}
	for _, o := range c.obs {
		if !slices.ContainsFunc(o.Advs, func(x string) bool { return reset[x] }) {
			continue
		}
		st := 0
		for _, x := range o.Advs {
			if a := c.adv[x]; a != nil {
				st = max(st, a.Stage)
			}
		}
		o.Stage = min(o.Stage, st)
	}
	return len(reset)
}

// noteUA records on adv's record, made if missing, that it sent a research scanner's user agent or
// another one. The feed's build ignores an adversary whose user agents were all a research
// scanner's; the record holds this for every adversary, where an observable names only its first
// iocAdvMax. shortcut: the class is the one feed-ua.txt gave when the agent was seen. Caller holds
// c.mu.
func (c *IOCs) noteUA(adv string, research bool) {
	a := c.advOf(adv)
	if research && !a.ResearchUA || !research && !a.OtherUA {
		a.ResearchUA, a.OtherUA = a.ResearchUA || research, a.OtherUA || !research
		c.dirty()
	}
}

// selfMax bounds the sensor's own addresses SetSelf keeps.
const selfMax = 64

// SetSelf sets the sensor's own addresses: sensor and ignore are comma-separated lists, of which
// single addresses count. sensor is the sensor's own (-public-ip, -dns-dc-addr, the listeners' and
// the operator's), ignore is -feed-ignore's; the sensor's are kept first, so ignore's never push
// them out of the selfMax kept. A value that holds one (a scanner's SSH banner
// MGLNDD_<address>_22, a script naming its target) names the sensor, not the attacker: it is never
// recorded or reported, and SetSelf drops what the store holds of them. A client address (kind ip)
// stays: the feed's build ignores what such a source sent only while it knows the source's address,
// and SetIgnore keeps the address itself out. Call it before serving.
func (c *IOCs) SetSelf(sensor []string, ignore ...string) {
	if c == nil {
		return
	}
	var self []string
	over := 0
	for _, f := range strings.Split(strings.Join(append(slices.Clone(sensor), ignore...), ","), ",") {
		f = strings.TrimSpace(f)
		a, err := netip.ParseAddr(f)
		if p, perr := netip.ParsePrefix(f); perr == nil && p.IsSingleIP() {
			a, err = p.Addr(), nil
		}
		if a = a.Unmap().WithZone(""); err != nil || a.IsLoopback() || a.IsUnspecified() || slices.Contains(self, a.String()) {
			continue
		}
		if len(self) >= selfMax {
			over++
			continue
		}
		self = append(self, a.String())
	}
	if over > 0 {
		log.Printf("feed store: %d single addresses past the first %d are not checked in values (-feed-ignore holds too many)", over, selfMax)
	}
	c.buildMu.Lock() // the feed's build reads them outside c.mu
	defer c.buildMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.self = self
	n := 0
	for k, o := range c.obs {
		if o.Kind != "ip" && c.holdsSelf(o.Value) {
			c.dropObs(k)
			n++
		}
	}
	if n > 0 {
		log.Printf("feed store: dropped %d entries that hold the sensor's own addresses", n)
		c.dirty()
	}
}

// holdsSelf says whether v holds one of the sensor's own addresses as a whole address (not 1.2.3.45
// for 1.2.3.4). Caller holds c.mu or c.buildMu.
func (c *IOCs) holdsSelf(v string) bool {
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	hexc := func(b byte) bool { return digit(b) || b >= 'a' && b <= 'f' || b == ':' }
	for _, s := range c.self {
		v4 := !strings.Contains(s, ":")
		l := v
		if !v4 {
			l = strings.ToLower(v)
		}
		for i := 0; i < len(l); {
			j := strings.Index(l[i:], s)
			if j < 0 {
				break
			}
			j += i
			end := j + len(s)
			var before, after bool // the address goes on before or after
			if v4 {
				before = j > 0 && (digit(l[j-1]) || l[j-1] == '.')
				after = end < len(l) && (digit(l[end]) || l[end] == '.' && end+1 < len(l) && digit(l[end+1]))
			} else {
				before, after = j > 0 && hexc(l[j-1]), end < len(l) && hexc(l[end])
			}
			if !before && !after {
				return true
			}
			i = j + 1
		}
	}
	return false
}

// cleanURLPaths drops the URLs with a path that a store older than the origin-only rule may hold:
// they were kept without the filters urlPath's callers now apply (P3-28).
func (c *IOCs) cleanURLPaths() int {
	n := 0
	for k, o := range c.obs {
		if o.Kind == "url" && urlOrigin(o.Value) != o.Value {
			c.dropObs(k)
			n++
		}
	}
	return n
}
