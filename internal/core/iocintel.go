package core

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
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

// allCleaned is what a new store starts with: every cleanup done.
func allCleaned() []string {
	var out []string
	for _, x := range loadCleanups {
		out = append(out, x.name)
	}
	return out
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
// text (P3-2): addr observables with no port, from text (no "payload" program strings, and a source
// that is an adversary, not a client network), whose text (Note) gave more than targetListMin of
// them. shortcut: an address of such a text that a dial word came before goes too; the text is gone.
func (c *IOCs) cleanVictimLists() int {
	groups := map[string][]string{}
	for k, o := range c.obs {
		if o.Kind != "addr" || o.Note == "" || strings.Contains(o.Value, ":") || slices.Contains(o.Services, "payload") {
			continue
		}
		if _, err := netip.ParsePrefix(o.Src); err == nil {
			continue
		}
		groups[o.Note] = append(groups[o.Note], k)
	}
	n := 0
	for _, ks := range groups {
		if len(ks) > targetListMin {
			for _, k := range ks {
				c.dropObs(k)
				n++
			}
		}
	}
	return n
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
