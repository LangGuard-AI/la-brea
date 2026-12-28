package winshell

import (
	"maps"
	"slices"
	"unicode/utf8"

	"labrea/internal/shell"
)

// Caps on what one run, or one request of injected code (which starts many runs), reports beyond
// its output: a FOR loop runs up to maxLines command lines and injected code up to cmdTotal of
// command lines, each of which can add an uncovered unit, a process event, a target and a program
// run. Past a cap an item is left out and counted in Out.Dropped. So these lists take at most
// about 1.2 MiB of a reply (unitsBytes, eventBytes, targetsMax × targetMax, runBytes), and the
// core logs no more of them.
const (
	unitsMax   = 64        // distinct uncovered units
	unitsBytes = 128 << 10 // their bytes in all
	unitCut    = 4 << 10   // a longer unit is cut here: past shell.MaxUnit it never goes to the model anyway
	eventsMax  = 256       // endpoint events
	eventBytes = 512 << 10 // their text in all
	targetsMax = 256       // distinct outbound destinations
	targetMax  = 256       // bytes of one destination
	runsMax    = 64        // dropped programs started
	runBytes   = 256 << 10 // their command lines in all
	// Programs and archives that undone PowerShell statements wrote (Out.Undone), with their host and
	// path names in all. An entry holds no bytes: its hash, size, profile and what Inspect read
	// (bounded there). So Undone is at most undoneMax entries and undoneBytes of names.
	undoneMax   = 64
	undoneBytes = 64 << 10
)

// outKept is how far bound has checked each list of an Out, and the bytes it kept.
type outKept struct {
	units, events, targets, runs    int
	unitBytes, eventBytes, runBytes int
	undone, undoneBytes             int // Undone's entries and their names' bytes (keepUndone)
}

// keepUndone adds a write that a script's undo took back to o.Undone, for payload_drop. Past
// undoneMax entries or undoneBytes of names it is left out and counted in Dropped.
func (o *Out) keepUndone(host, p string, c shell.Change) {
	if _, ok := o.Undone[host][p]; ok {
		o.Undone[host][p] = c
		return
	}
	k := &o.kept
	if k.undone >= undoneMax || k.undoneBytes+len(host)+len(p) > undoneBytes {
		o.Dropped++
		return
	}
	if o.Undone == nil {
		o.Undone = map[string]map[string]shell.Change{}
	}
	if o.Undone[host] == nil {
		o.Undone[host] = map[string]shell.Change{}
	}
	o.Undone[host][p] = c
	k.undone, k.undoneBytes = k.undone+1, k.undoneBytes+len(host)+len(p)
}

// bound dedups o's uncovered units and targets and caps them, its events and its program runs,
// checking only what was added since it last ran. It is cheap when nothing was added.
func (o *Out) bound() {
	k := &o.kept
	if len(o.Uncovered) == k.units && len(o.Events) == k.events && len(o.Targets) == k.targets && len(o.Runs) == k.runs {
		return
	}
	units := o.Uncovered[:k.units]
	for _, u := range o.Uncovered[k.units:] {
		u = cut(u, unitCut)
		switch {
		case slices.Contains(units, u):
		case len(units) >= unitsMax || k.unitBytes+len(u) > unitsBytes:
			o.Dropped++
		default:
			units, k.unitBytes = append(units, u), k.unitBytes+len(u)
		}
	}
	o.Uncovered, k.units = units, len(units)

	events := o.Events[:k.events]
	for _, e := range o.Events[k.events:] {
		n := len(e.Kind) + len(e.Image) + len(e.Parent) + len(e.Cmdline) + len(e.Threat) + len(e.Path)
		if len(events) >= eventsMax || k.eventBytes+n > eventBytes {
			o.Dropped++
			continue
		}
		events, k.eventBytes = append(events, e), k.eventBytes+n
	}
	o.Events, k.events = events, len(events)

	targets := o.Targets[:k.targets]
	for _, t := range o.Targets[k.targets:] {
		t = cut(t, targetMax)
		switch {
		case slices.Contains(targets, t):
		case len(targets) >= targetsMax:
			o.Dropped++
		default:
			targets = append(targets, t)
		}
	}
	o.Targets, k.targets = targets, len(targets)

	runs := o.Runs[:k.runs]
	for _, r := range o.Runs[k.runs:] {
		if len(runs) >= runsMax || k.runBytes+len(r.Cmd)+len(r.Path) > runBytes {
			o.Dropped++
			continue
		}
		runs, k.runBytes = append(runs, r), k.runBytes+len(r.Cmd)+len(r.Path)
	}
	o.Runs, k.runs = runs, len(runs)
}

// merge adds a run's lists to o (a request of injected code) and bounds them.
func (o *Out) merge(r Out) {
	o.Targets = append(o.Targets, r.Targets...)
	o.Uncovered = append(o.Uncovered, r.Uncovered...)
	o.Events = append(o.Events, r.Events...)
	o.Runs = append(o.Runs, r.Runs...)
	o.Dropped += r.Dropped
	o.bound()
	for _, host := range slices.Sorted(maps.Keys(r.Undone)) {
		for _, p := range slices.Sorted(maps.Keys(r.Undone[host])) {
			o.keepUndone(host, p, r.Undone[host][p])
		}
	}
}

// cut shortens s to at most n bytes, at the start of a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// A cut unit stays longer than shell.MaxUnit, so it is never sent to the model cut short: this does
// not build if unitCut is not past it.
var _ [unitCut - shell.MaxUnit - 4]struct{}
