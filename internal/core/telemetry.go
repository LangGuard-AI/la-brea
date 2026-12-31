package core

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/outbound"
)

// Telemetry writes one JSON object per line locally, and optionally exports every event to a
// collector and posts selected events to a webhook. Sending never blocks a reply: events queue,
// and past the queue's size the newest are dropped and counted.
type Telemetry struct {
	mu   sync.Mutex
	w    io.Writer
	Tags map[string]any // added to every event, e.g. persona and sensor names
	// HookFormat shapes webhook bodies: "" or "json" (the raw event), "text" ({"text": ...} for Slack,
	// Mattermost, Google Chat and Teams incoming webhooks), "pagerduty" (Events API v2, HookKey as the
	// routing key) or "teams" (an adaptive card for a Teams Workflows webhook).
	HookFormat string
	HookKey    string

	export *sink
	hook   *sink
	hookOn map[string]bool

	recent [][]byte             // the last recentN lines, oldest first, for the admin page
	counts map[string]int       // events logged from since on, by name
	since  time.Time            // when counting began: this start, or an earlier one tracker.jsonl kept (ImportCounts)
	cntGen uint64               // changes with each count: the tracker's save sees new counts
	act    map[string]*Activity // each adversary's latest moves, by ID, for the admin page

	// track lane
	annotate atomic.Pointer[func(map[string]any)] // root only; sets cluster_id and operator (Tracker.annotate)
	opCounts map[string]int                       // operator events logged from since on, by name

	up   *Telemetry     // With's: the telemetry it logs through
	with map[string]any // and the fields it adds
}

// With is telemetry that logs through t with field k set to v in every event that has none.
func (t *Telemetry) With(k string, v any) *Telemetry {
	if t == nil {
		return nil
	}
	c := &Telemetry{up: t, with: map[string]any{k: v}}
	if t.up != nil {
		c.up = t.up
		for k2, v2 := range t.with {
			if k2 != k {
				c.with[k2] = v2
			}
		}
	}
	return c
}

const recentN = 200

func NewTelemetry(w io.Writer) *Telemetry { return &Telemetry{w: w, since: time.Now().UTC()} }

func (t *Telemetry) Log(event string, f map[string]any) {
	if t == nil {
		return
	}
	if e, _ := f["event"].(string); e != "" && e != event && f["phase"] == nil { // a caller's sub-event (RDP's connect, tls, logon) survives as phase
		f["phase"] = e
	}
	if t.up != nil {
		for k, v := range t.with {
			if _, set := f[k]; !set {
				f[k] = v
			}
		}
		t.up.Log(event, f)
		return
	}
	reply, _ := f[replyKey].(string) // the admin page's alone: out before anything else sees f
	delete(f, replyKey)
	f["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	f["event"] = event
	if fn := t.annotate.Load(); fn != nil { // track lane; before t.mu: the hook takes only its own lock
		(*fn)(f)
	}
	for k, v := range t.Tags {
		if _, set := f[k]; !set {
			f[k] = v
		}
	}
	op, _ := f["operator"].(bool)
	line, err := json.Marshal(f)
	if err != nil {
		return
	}
	t.mu.Lock()
	t.w.Write(append(line, '\n'))
	if len(t.recent) == recentN {
		t.recent = t.recent[1:]
	}
	t.recent = append(t.recent, line)
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	if op { // the operator's own traffic is counted apart
		if t.opCounts == nil {
			t.opCounts = map[string]int{}
		}
		t.opCounts[event]++
	} else {
		t.counts[event]++
	}
	t.cntGen++
	if id, _ := f["adversary"].(string); id != "" {
		t.note(id, event, f, reply)
	}
	t.mu.Unlock()
	t.export.put(line)
	if t.hookOn[event] && !op {
		t.hook.put(hookBody(t.HookFormat, t.HookKey, event, f, line))
	}
}

// SetAnnotate installs f, which adds fields to each event before it is written. Root only: a
// telemetry made With hands it to its root.
func (t *Telemetry) SetAnnotate(f func(map[string]any)) {
	for t.up != nil {
		t = t.up
	}
	if f == nil {
		t.annotate.Store(nil)
		return
	}
	t.annotate.Store(&f)
}

// OperatorCounts is the count of each operator event logged since CountsSince, copied.
func (t *Telemetry) OperatorCounts() map[string]int {
	if t == nil {
		return nil
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.opCounts)
}

// Activity is an adversary's latest moves, from its events: the last command it ran, where it
// last did anything and its last few actions.
type Activity struct {
	Cmd    string    `json:"cmd,omitempty"`     // the last command, query or web shell argument it ran
	CmdVia string    `json:"cmd_via,omitempty"` // the event that carried it: ssh_cmd, winrm_command, webshell...
	CmdOn  string    `json:"cmd_on,omitempty"`  // the host it ran on
	CmdAt  time.Time `json:"cmd_at,omitzero"`
	Where  string    `json:"where,omitempty"` // the host or service it last touched
	World  string    `json:"world,omitempty"` // the world inside the maze that was in; "" for the root world
	At     time.Time `json:"at"`
	Recent []Action  `json:"recent,omitempty"` // its last actionsN actions, oldest first

	kind  string // which field of the event named Where: host, vhost, pod, service, listener, or site
	path  []Hop  // where it has been (Path); kept out of the status list, which would carry every path on each poll
	cut   int    // places dropped from path to keep it within pathMax
	creds []Cred // the credentials it tried (Creds); out of the status list, as path is
}

// Cred is a user name and password (or NT hash) an adversary tried, as its cred_tried events logged
// it: in clear on purpose, as a tried password is an IOC (README, Credentials).
type Cred struct {
	Realm    string    `json:"realm"`
	User     string    `json:"user"`
	Password string    `json:"password,omitempty"`
	NTHash   string    `json:"nt_hash,omitempty"`
	OK       bool      `json:"ok"` // accepted at least once
	N        int       `json:"n"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

// credsN bounds the credentials kept per adversary; past it, the one tried longest ago goes.
const credsN = 64

// addCred counts c with the same realm, user and secret tried before, or adds it.
func (a *Activity) addCred(c Cred) {
	for i := range a.creds {
		x := &a.creds[i]
		if x.Realm == c.Realm && x.User == c.User && x.Password == c.Password && x.NTHash == c.NTHash {
			x.N += c.N
			x.OK = x.OK || c.OK
			if c.First.Before(x.First) {
				x.First = c.First
			}
			if c.Last.After(x.Last) {
				x.Last = c.Last
			}
			return
		}
	}
	if len(a.creds) >= credsN {
		old := 0
		for i, x := range a.creds {
			if x.Last.Before(a.creds[old].Last) {
				old = i
			}
		}
		a.creds = slices.Delete(a.creds, old, old+1)
	}
	a.creds = append(a.creds, c)
}

// Action is one thing an adversary did, for the admin page's last actions.
type Action struct {
	At    time.Time `json:"at"`
	Event string    `json:"event"`
	What  string    `json:"what,omitempty"`  // the command, "GET /uri", path or query; cut at whatMax bytes
	Reply string    `json:"reply,omitempty"` // what La Brea sent back, in replyMax bytes at most (reply.go)
	Where string    `json:"where,omitempty"` // as Activity.Where
	World string    `json:"world,omitempty"`

	svc string // a listener event's service, which the AD record logged after it names (repeatedBy)
}

// repeatedBy says whether an AD cloud record whose call is call only repeats x, the action logged
// just before it: a logon's record names its service, a share connection's the share, an LDAP
// search's the filter. A record that names an attack (kerberoast, golden ticket, psexec, svcctl
// create...) repeats nothing: it is the only event that says what was done.
func (x Action) repeatedBy(call string) bool {
	switch x.Event {
	case "ldap_search":
		return strings.HasPrefix(call, "ldap ")
	case "listener":
		return call == x.svc || x.svc == "smb" && strings.HasPrefix(call, `smb \\`)
	}
	return false
}

const (
	actionsN = 5
	whatMax  = 256
)

// notActions are events that are nothing an adversary did: noise, La Brea's own doing, state the
// page shows elsewhere, and events about no adversary. Every other event counts, so a plug-in's
// new events show without a change here.
var notActions = map[string]bool{"dns_query": true, "edr": true, "engine_error": true, "model": true, "adversary_new": true,
	"adversary_detected": true, "stage": true, "link": true, "cred_issued": true, "cred_planted": true,
	"world_load": true, "world_evict": true, "world_error": true, "whitelist": true, "ioc": true, "attack": true,
	"cluster_link": true, "cluster_shared": true, "tracker_load": true, "model_shared": true,
	"otx_checked": true, "zero_day": true}

// actionWhat is what an action shows: its command, request or target. A credential shows only its
// realm and whether it worked, never its password (the event log has it).
func actionWhat(event string, f map[string]any, str func(...string) string) string {
	var s string
	switch event {
	case "request", "internal_fetch":
		s = strings.TrimSpace(str("method") + " " + str("uri", "url"))
	case "cred_tried":
		s = "logon failed"
		if ok, _ := f["ok"].(bool); ok {
			s = "logon ok"
		}
		s = strings.TrimSpace(str("realm") + " " + s)
	case "file_rename":
		s = str("path") + " -> " + str("to")
	default:
		s = str("cmd", "cmdline", "sql", "arg", "code", "filter", "call", "path", "url", "uri", "user")
	}
	// a cut never leaves half a character; the copy keeps the event's own string (a request's URI
	// can be 32 KiB) from staying in memory behind the 256 bytes kept
	return strings.Clone(strings.ToValidUTF8(truncate(s, whatMax), ""))
}

// push adds x to the last actions. The oldest is shifted out in place, so the slice's backing array
// never keeps one that dropped out.
func (a *Activity) push(x Action) {
	if len(a.Recent) < actionsN {
		a.Recent = append(a.Recent, x)
		return
	}
	copy(a.Recent, a.Recent[1:])
	a.Recent[actionsN-1] = x
}

// Hop is one place an adversary reached, in the order it first reached them.
type Hop struct {
	World string    `json:"world,omitempty"` // the world inside the maze it is in, "" the root; for kind world, the one it was entered from
	Node  string    `json:"node"`            // lower case: a host (its first label unless an address), vhost, pod (ns/name), service, listener, "web site" or a world's ID
	Kind  string    `json:"kind"`            // host, vhost, pod, service, listener, site or world
	From  string    `json:"from,omitempty"`  // the host it came from, where La Brea knows it: an ssh hop's or forward's, a logon's service, a run's host
	Via   string    `json:"via"`             // the event that first placed it there ("reach" or "run" for Reached)
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	N     int       `json:"n"`
}

// pathMax bounds an adversary's path: the way in (path[0]) and the latest, as Overlay.Reached keeps 32.
const pathMax = 32

// hopNode is how a path names a place: in lower case, a host by its first label unless it is an
// address, and a vhost as it matched (a Host header's port and trailing dot are no other place).
func hopNode(kind, s string) string {
	if kind == "vhost" {
		return bareHost(s)
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if _, err := netip.ParseAddr(s); kind == "host" && err != nil {
		s, _, _ = strings.Cut(s, ".")
	}
	return s
}

// addHop records that the adversary reached h at now: a place it reached before only counts again;
// from, via and kind stay those of its first reach.
func (a *Activity) addHop(h Hop, now time.Time) {
	if h.From == h.Node { // a forward to localhost: it stayed where it was
		h.From = ""
	}
	for i := range a.path {
		if p := &a.path[i]; p.World == h.World && p.Node == h.Node {
			p.Last = now
			p.N++
			return
		}
	}
	if len(a.path) == pathMax { // keep the way in; drop the oldest after it
		a.path = slices.Delete(a.path, 1, 2)
		a.cut++
	}
	h.First, h.Last, h.N = now, now, 1
	h.Node, h.From = strings.Clone(h.Node), strings.Clone(h.From) // not cut from an event's longer string, which they would keep in memory
	a.path = append(a.path, h)
}

// mergePath joins two adversaries' paths: a place both reached is the first reach of it, with the
// move that made it, counted on both sides until the latest. It returns how many places it dropped
// past pathMax.
func mergePath(a, b []Hop) ([]Hop, int) {
	// each side keeps the places it reached first (a on a tie), with the other side's counts
	first := func(p, q []Hop, tieP bool) []Hop {
		var out []Hop
		for _, h := range p {
			if i := slices.IndexFunc(q, func(x Hop) bool { return x.World == h.World && x.Node == h.Node }); i >= 0 {
				o := q[i]
				if o.First.Before(h.First) || o.First.Equal(h.First) && !tieP {
					continue // the other side's copy stands for both
				}
				h.N += o.N
				h.Last = maxTime(h.Last, o.Last)
			}
			out = append(out, h)
		}
		return out
	}
	pa, pb := first(a, b, true), first(b, a, false)
	// both are in order of first reach: merge them, keeping each one's own order on equal times
	// (a logon's service and host are reached at one instant)
	out := make([]Hop, 0, len(pa)+len(pb))
	for len(pa) > 0 && len(pb) > 0 {
		if pb[0].First.Before(pa[0].First) {
			out, pb = append(out, pb[0]), pb[1:]
		} else {
			out, pa = append(out, pa[0]), pa[1:]
		}
	}
	out = append(append(out, pa...), pb...)
	if n := len(out) - pathMax; n > 0 {
		return append(out[:1], out[1+n:]...), n
	}
	return out, 0
}

// actMax bounds the adversaries Activity is kept for. shortcut: past it, those idle past IdleTTL go,
// then the longest idle; key it on the tracker's sweep if the tracker gets a cap of its own.
const actMax = 1 << 15

// note records event's place and command in adversary id's Activity, the place in its path and
// the event in its last actions, with reply or else a logon's result. Caller holds t.mu. It must
// never call into other locks: Log runs under some of them (the worlds' while one is evicted), so
// places are classified when read (admin.go).
func (t *Telemetry) note(id, event string, f map[string]any, reply string) {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, _ := f[k].(string); v != "" {
				return v
			}
		}
		return ""
	}
	a := t.act[id]
	if a == nil {
		if t.act == nil {
			t.act = map[string]*Activity{}
		}
		if len(t.act) >= actMax {
			old, cut := "", time.Now().Add(-IdleTTL)
			for k, x := range t.act {
				if x.At.Before(cut) {
					delete(t.act, k)
				} else if old == "" || x.At.Before(t.act[old].At) {
					old = k
				}
			}
			if len(t.act) >= actMax {
				delete(t.act, old)
			}
		}
		a = &Activity{}
		t.act[id] = a
	}
	now := time.Now().UTC()
	prevAt := a.At
	a.At = now
	if event == "link" { // the merged adversary's moves are this one's now
		if b := t.act[str("merged")]; b != nil && b != a {
			if b.CmdAt.After(a.CmdAt) {
				a.Cmd, a.CmdVia, a.CmdOn, a.CmdAt = b.Cmd, b.CmdVia, b.CmdOn, b.CmdAt
			}
			if b.Where != "" && b.At.After(prevAt) { // it moved last as b: that is where it is now
				a.Where, a.World, a.kind = b.Where, b.World, b.kind
			}
			var dropped int
			a.path, dropped = mergePath(a.path, b.path)
			a.cut += b.cut + dropped
			r := slices.Concat(a.Recent, b.Recent)
			slices.SortStableFunc(r, func(x, y Action) int { return x.At.Compare(y.At) })
			a.Recent = slices.Clone(r[max(0, len(r)-actionsN):]) // a copy: the actions cut off are not kept behind it
			for _, c := range b.creds {
				a.addCred(c)
			}
			delete(t.act, str("merged"))
		}
		return
	}
	world := str("world")
	if event == "world_enter" { // logged by the world entered: f["world"] is it, f["parent"] the one it came from
		a.addHop(Hop{World: str("parent"), Node: world, Kind: "world", Via: event}, now)
	}
	where, kind := "", ""
	keys := []string{"host", "vhost", "pod", "service", "listener"}
	if event == "cloud" || event == "ioc" || event == "attack" {
		// a side record of another event (an AD logon or LDAP search, a shell run's API call; what the
		// feed recorded of it): its service (ad, azure, k8s, vite...) is no place the adversary went
		keys = nil
	}
	for _, k := range keys {
		if where = str(k); where != "" {
			kind = k
			break
		}
	}
	if where == "" && event == "request" {
		where, kind = "web site", "site"
	}
	where = strings.Clone(where) // a vhost is cut from a Host header of up to 64 KiB, which it would keep in memory
	if where != "" {
		from := str("from")
		if svc := str("service"); event == "listener" && kind == "host" && svc != "" { // a logon (ssh, smb, winrm): the service, then the host behind it
			a.addHop(Hop{World: world, Node: hopNode("service", svc), Kind: "service", Via: event}, now)
			from = svc
		}
		a.addHop(Hop{World: world, Node: hopNode(kind, where), Kind: kind, From: hopNode("host", from), Via: event}, now)
		a.Where, a.World, a.kind = where, world, kind
	}
	if event == "cred_tried" {
		ok, _ := f["ok"].(bool)
		a.addCred(Cred{Realm: strings.Clone(str("realm")), User: strings.Clone(str("user")), Password: strings.Clone(str("password")),
			NTHash: strings.Clone(str("nt_hash")), OK: ok, N: 1, First: now, Last: now})
	}
	// edr events repeat a command's processes; the command's own event carries what was typed
	if c := str("cmd", "cmdline", "sql", "arg"); c != "" && event != "edr" {
		a.Cmd, a.CmdVia, a.CmdOn, a.CmdAt = strings.Clone(truncate(c, 1024)), event, where, now
	}
	// a bare connection to a listener is any scanner's; a logon or what it ran is an action. So is a
	// cloud event, except the probe a listener's connection records, and the record an AD logon,
	// share connection or LDAP search adds just after its own event, which is that action already.
	side := false
	if n := len(a.Recent); event == "cloud" {
		side = str("class") == "probe" || str("service") == "ad" && n > 0 && a.Recent[n-1].repeatedBy(str("call"))
	}
	if !notActions[event] && !side && (event != "listener" || str("user", "cmdline", "result") != "") {
		x := Action{At: now, Event: event, What: actionWhat(event, f, str), Where: where, World: world}
		if event == "listener" {
			x.svc = strings.Clone(str("service"))
			reply = cmp.Or(reply, str("result"))
		}
		x.Reply = replyText(reply, replyMax)
		a.push(x)
	}
}

// Activity is a copy of adversary id's latest moves; nil if none were logged.
func (t *Telemetry) Activity(id string) *Activity {
	if t == nil {
		return nil
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if a := t.act[id]; a != nil {
		x := *a
		x.Recent, x.path, x.creds = slices.Clone(a.Recent), nil, nil // the caller encodes it after the lock is gone
		return &x
	}
	return nil
}

// Creds is a copy of the credentials adversary id tried, the latest first; nil if it tried none.
func (t *Telemetry) Creds(id string) []Cred {
	if t == nil {
		return nil
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.act[id]
	if a == nil || len(a.creds) == 0 {
		return nil
	}
	c := slices.Clone(a.creds)
	slices.SortStableFunc(c, func(x, y Cred) int { return y.Last.Compare(x.Last) })
	return c
}

// Path is where adversary id has been: the places it reached in the order it first reached them, and
// how many were dropped to keep the first and the latest pathMax. ok is false if it logged nothing.
func (t *Telemetry) Path(id string) (hops []Hop, dropped int, ok bool) {
	if t == nil {
		return nil, 0, false
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.act[id]
	if a == nil {
		return nil, 0, false
	}
	return slices.Clone(a.path), a.cut, true
}

// Reached records that adversary id reached host, in world, from host from in t's own world: a
// run's net use, winrs, ssh or psql, which no event names. The from host goes in first if the path
// lacks it, so no place comes before the one it was reached from. It logs nothing and moves no
// Where: the adversary is still on from. Nothing happens for an adversary that logged nothing.
func (t *Telemetry) Reached(id, world, host, from string) {
	if t == nil || host == "" {
		return
	}
	own, _ := t.with["world"].(string)
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.act[id]
	if a == nil {
		return
	}
	now := time.Now().UTC()
	from = hopNode("host", from)
	if from != "" && !slices.ContainsFunc(a.path, func(h Hop) bool { return h.World == own && h.Node == from }) {
		a.addHop(Hop{World: own, Node: from, Kind: "host", Via: "run"}, now)
	}
	a.addHop(Hop{World: world, Node: hopNode("host", host), Kind: "host", From: from, Via: "reach"}, now)
}

// actRec is an adversary's Activity as tracker.jsonl keeps it (trackerstore.go). Action.svc is not
// kept: only repeatedBy of the last action reads it.
type actRec struct {
	Cmd    string    `json:"cmd,omitempty"`
	CmdVia string    `json:"cmd_via,omitempty"`
	CmdOn  string    `json:"cmd_on,omitempty"`
	CmdAt  time.Time `json:"cmd_at,omitzero"`
	Where  string    `json:"where,omitempty"`
	World  string    `json:"world,omitempty"`
	At     time.Time `json:"at,omitzero"`
	Recent []Action  `json:"recent,omitempty"`
	Kind   string    `json:"kind,omitempty"`
	Path   []Hop     `json:"path,omitempty"`
	Cut    int       `json:"cut,omitempty"`
	Creds  []Cred    `json:"creds,omitempty"`
}

// ExportActivity copies the Activity of each of ids that has one. It takes only t.mu.
func (t *Telemetry) ExportActivity(ids []string) map[string]*actRec {
	if t == nil {
		return nil
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]*actRec{}
	for _, id := range ids {
		if a := t.act[id]; a != nil {
			out[id] = &actRec{Cmd: a.Cmd, CmdVia: a.CmdVia, CmdOn: a.CmdOn, CmdAt: a.CmdAt, Where: a.Where, World: a.World, At: a.At,
				Recent: slices.Clone(a.Recent), Kind: a.kind, Path: slices.Clone(a.path), Cut: a.cut, Creds: slices.Clone(a.creds)}
		}
	}
	return out
}

// actStrMax bounds each string an imported Activity keeps; the command keeps what note keeps.
const actStrMax = 512

// ImportActivity sets adversary id's Activity from r, as ExportActivity made it, with the caps of
// note: actionsN actions, whatMax bytes each (replyMax a reply), pathMax places. Nothing is
// imported for a new adversary past actMax of them.
func (t *Telemetry) ImportActivity(id string, r *actRec) {
	if t == nil || r == nil || id == "" {
		return
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.act == nil {
		t.act = map[string]*Activity{}
	}
	if _, ok := t.act[id]; !ok && len(t.act) >= actMax {
		return
	}
	cut := func(v string, n int) string { return strings.Clone(strings.ToValidUTF8(truncate(v, n), "")) }
	s := func(v string) string { return cut(v, actStrMax) }
	a := &Activity{Cmd: cut(r.Cmd, 1024), CmdVia: s(r.CmdVia), CmdOn: s(r.CmdOn), CmdAt: r.CmdAt, Where: s(r.Where), World: s(r.World), At: r.At,
		kind: s(r.Kind), cut: max(r.Cut, 0)}
	for _, x := range r.Recent[max(0, len(r.Recent)-actionsN):] {
		a.Recent = append(a.Recent, Action{At: x.At, Event: s(x.Event), What: cut(x.What, whatMax), Reply: replyText(x.Reply, replyMax),
			Where: s(x.Where), World: s(x.World)})
	}
	p := r.Path
	if len(p) > pathMax { // keep the way in and the latest, as addHop does
		a.cut += len(p) - pathMax
		p = append(p[:1:1], p[len(p)-pathMax+1:]...)
	}
	for _, h := range p {
		a.path = append(a.path, Hop{World: s(h.World), Node: s(h.Node), Kind: s(h.Kind), From: s(h.From), Via: s(h.Via), First: h.First, Last: h.Last, N: h.N})
	}
	for _, c := range r.Creds[max(0, len(r.Creds)-credsN):] {
		a.creds = append(a.creds, Cred{Realm: s(c.Realm), User: cut(c.User, credMax), Password: cut(c.Password, credMax), NTHash: cut(c.NTHash, credMax),
			OK: c.OK, N: max(c.N, 1), First: c.First, Last: c.Last})
	}
	t.act[id] = a
}

// ExportCounts copies the event counts, the operator's apart, and when counting began, as
// tracker.jsonl keeps them; gen changes with each count. It takes only t.mu.
func (t *Telemetry) ExportCounts() (r *cntRec, gen uint64) {
	if t == nil {
		return nil, 0
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return &cntRec{T: "cnt", Since: t.since, Counts: maps.Clone(t.counts), Op: maps.Clone(t.opCounts)}, t.cntGen
}

// ImportCounts adds r's counts, as ExportCounts made them, to the counts of this run, and moves the
// start of counting back to r's. Each map takes at most trackerMapMax names of at most actStrMax
// bytes; a count that is not positive is skipped.
func (t *Telemetry) ImportCounts(r *cntRec) {
	if t == nil || r == nil {
		return
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	add := func(to, from map[string]int) map[string]int {
		for k, n := range from {
			if _, ok := to[k]; n <= 0 || k == "" || len(k) > actStrMax || (!ok && len(to) >= trackerMapMax) {
				continue
			}
			if to == nil {
				to = map[string]int{}
			}
			to[k] = max(to[k], to[k]+n) // an overflow keeps the count
		}
		return to
	}
	t.counts, t.opCounts = add(t.counts, r.Counts), add(t.opCounts, r.Op)
	if !r.Since.IsZero() && r.Since.Before(t.since) {
		t.since = r.Since.UTC()
	}
}

// CountsSince is when counting began: this start, or an earlier start whose counts tracker.jsonl
// kept.
func (t *Telemetry) CountsSince() time.Time {
	if t == nil {
		return time.Time{}
	}
	for t.up != nil {
		t = t.up
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.since
}

// Export sends every event to url as batched NDJSON (application/x-ndjson), with token as a Bearer
// token when set.
func (t *Telemetry) Export(url, token string) error {
	s, err := newSink(url, token, 500, 2*time.Second)
	t.export = s
	return err
}

// summary is an event as one line of text for chat webhooks: "La Brea adversary_detected: ip=... stage=...".
func summary(event string, f map[string]any) string {
	var b strings.Builder
	b.WriteString("La Brea " + event + ":")
	for _, k := range slices.Sorted(maps.Keys(f)) {
		if k != "ts" && k != "event" {
			fmt.Fprintf(&b, " %s=%v", k, f[k])
		}
	}
	return b.String()
}

func hookBody(format, key, event string, f map[string]any, raw []byte) []byte {
	var v any
	switch format {
	case "text":
		v = map[string]string{"text": summary(event, f)}
	case "pagerduty":
		src, _ := f["sensor"].(string)
		if src == "" {
			src = "labrea"
		}
		v = map[string]any{"routing_key": key, "event_action": "trigger", "dedup_key": fmt.Sprintf("labrea-%s-%v", event, f["adversary"]),
			"payload": map[string]any{"summary": truncate(summary(event, f), 1024), "source": src, "severity": "warning",
				"component": "labrea", "class": event, "custom_details": f}}
	case "teams":
		var facts []map[string]string
		for _, k := range slices.Sorted(maps.Keys(f)) {
			if k != "event" {
				facts = append(facts, map[string]string{"title": k, "value": truncate(fmt.Sprint(f[k]), 512)})
			}
		}
		v = map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []any{map[string]any{"type": "TextBlock", "text": "La Brea " + event, "weight": "bolder", "size": "medium"},
					map[string]any{"type": "FactSet", "facts": facts}}}}}}
	default:
		return raw
	}
	b, _ := json.Marshal(v)
	return b
}

// Webhook posts each event named in events to url, one JSON object per POST.
func (t *Telemetry) Webhook(url, token string, events []string) error {
	s, err := newSink(url, token, 1, 0)
	t.hook, t.hookOn = s, map[string]bool{}
	for _, e := range events {
		t.hookOn[e] = true
	}
	return err
}

// SignWebhook makes each webhook POST carry X-Labrea-Timestamp (Unix seconds) and
// X-Labrea-Signature: sha256=hex(HMAC-SHA256(secret, timestamp + "." + body)), so a receiver can
// reject forged or replayed alerts. Call after Webhook.
func (t *Telemetry) SignWebhook(secret string) {
	if t.hook != nil {
		t.hook.secret = []byte(secret)
	}
}

// Spool keeps batches the collector or webhook refused after three tries in dir/export and
// dir/webhook (each up to 256 MiB), and resends them oldest first every 30 s. Call after Export
// and Webhook. Delivery becomes at least once: a batch whose reply was lost is sent again.
func (t *Telemetry) Spool(dir string) error {
	return t.spoolEvery(dir, 30*time.Second)
}

func (t *Telemetry) spoolEvery(dir string, every time.Duration) error {
	for name, s := range map[string]*sink{"export": t.export, "webhook": t.hook} {
		if s == nil {
			continue
		}
		s.spool = filepath.Join(dir, name)
		if err := os.MkdirAll(s.spool, 0o700); err != nil {
			return err
		}
		old, _ := filepath.Glob(filepath.Join(s.spool, "*.*json"))
		for _, n := range old { // left by an earlier run
			if fi, err := os.Stat(n); err == nil {
				s.spooled.Add(fi.Size())
			}
		}
		go s.drain(every)
	}
	return nil
}

// Flush waits up to d for queued events to be sent.
func (t *Telemetry) Flush(d time.Duration) {
	deadline := time.Now().Add(d)
	for _, s := range []*sink{t.export, t.hook} {
		if s != nil {
			s.flush(time.Until(deadline))
		}
	}
}

type sink struct {
	url, token string
	secret     []byte // HMAC key for X-Labrea-Signature; nil sends none
	client     *http.Client
	ch         chan []byte
	batch      int
	every      time.Duration
	pending    atomic.Int64
	Dropped    atomic.Int64
	waits      []time.Duration // before each try
	spool      string          // folder for batches the collector refused; "" drops them
	spooled    atomic.Int64
	seq        atomic.Int64
	mu         sync.Mutex
	over       [][]byte // export lines the full queue spilled, waiting to fill a spool file
}

const sinkQueue = 10000

func newSink(url, token string, batch int, every time.Duration) (*sink, error) {
	c, err := outbound.Client(url, 15*time.Second)
	if err != nil {
		return nil, err
	}
	s := &sink{url: url, token: token, client: c, ch: make(chan []byte, sinkQueue), batch: batch, every: every,
		waits: []time.Duration{0, time.Second, 4 * time.Second}}
	go s.run()
	return s, nil
}

func (s *sink) put(line []byte) {
	if s == nil {
		return
	}
	select {
	case s.ch <- line:
		s.pending.Add(1)
	default:
		if s.spool != "" && s.overflow(line) {
			return
		}
		if s.Dropped.Add(1)%1000 == 1 {
			log.Printf("telemetry: %s is not keeping up; dropping events", s.url)
		}
	}
}

func (s *sink) run() {
	var buf [][]byte
	var tick <-chan time.Time
	if s.every > 0 {
		t := time.NewTicker(s.every)
		defer t.Stop()
		tick = t.C
	}
	send := func() {
		if len(buf) == 0 {
			return
		}
		body := bytes.Join(buf, []byte("\n"))
		ctype := "application/json"
		if s.batch > 1 {
			body, ctype = append(body, '\n'), "application/x-ndjson"
		}
		s.post(body, ctype)
		s.pending.Add(-int64(len(buf)))
		buf = buf[:0]
	}
	for {
		select {
		case line := <-s.ch:
			buf = append(buf, line)
			if len(buf) >= s.batch {
				send()
			}
		case <-tick:
			send()
			s.mu.Lock()
			s.spill()
			s.mu.Unlock()
		}
	}
}

// overflow spools what the full queue cannot hold: a webhook event to a file of its own, export lines
// 500 to a file (the rest at the next tick).
func (s *sink) overflow(line []byte) bool {
	if s.batch <= 1 {
		return s.save(line, "application/json")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over = append(s.over, line); len(s.over) >= 500 {
		s.spill()
	}
	return true
}

// spill writes the overflow lines as one spool file. Caller holds s.mu.
func (s *sink) spill() {
	if len(s.over) == 0 {
		return
	}
	if !s.save(append(bytes.Join(s.over, []byte("\n")), '\n'), "application/x-ndjson") {
		s.Dropped.Add(int64(len(s.over)))
	}
	s.over = nil
}

// post tries three times with backoff, then spools the batch (Spool) or drops it.
func (s *sink) post(body []byte, ctype string) {
	var last error
	for _, wait := range s.waits {
		time.Sleep(wait)
		if last = s.send(body, ctype); last == nil {
			return
		}
	}
	if s.spool != "" && s.save(body, ctype) {
		log.Printf("telemetry: %s: %v; batch spooled", s.url, last)
		return
	}
	s.Dropped.Add(int64(bytes.Count(body, []byte("\n")) + 1))
	log.Printf("telemetry: %s: %v; batch dropped", s.url, last)
}

func (s *sink) send(body []byte, ctype string) error {
	req, _ := http.NewRequest("POST", s.url, bytes.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "labrea-telemetry")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if len(s.secret) > 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		m := hmac.New(sha256.New, s.secret)
		m.Write([]byte(ts + "."))
		m.Write(body)
		req.Header.Set("X-Labrea-Timestamp", ts)
		req.Header.Set("X-Labrea-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// spoolMax bounds each sink's spool folder; past it batches are dropped as before.
const spoolMax = 256 << 20

var spoolExt = map[string]string{"application/x-ndjson": ".ndjson", "application/json": ".json"}

// save writes a batch the collector refused into the spool folder, oldest first by name.
func (s *sink) save(body []byte, ctype string) bool {
	if s.spooled.Load()+int64(len(body)) > spoolMax {
		return false
	}
	name := filepath.Join(s.spool, fmt.Sprintf("%020d-%09d%s", time.Now().UnixNano(), s.seq.Add(1), spoolExt[ctype])) // the count keeps same-instant names apart
	if err := os.WriteFile(name, body, 0o600); err != nil {
		log.Printf("telemetry: spool: %v", err)
		return false
	}
	s.spooled.Add(int64(len(body)))
	return true
}

// drain resends spooled batches oldest first every interval, stopping at the first failure.
func (s *sink) drain(every time.Duration) {
	for range time.Tick(every) {
		names, _ := filepath.Glob(filepath.Join(s.spool, "*.*json")) // sorted: names are zero-padded times
		for _, n := range names {
			body, err := os.ReadFile(n)
			if err != nil {
				continue
			}
			ctype := "application/json"
			if strings.HasSuffix(n, ".ndjson") {
				ctype = "application/x-ndjson"
			}
			if s.send(body, ctype) != nil {
				break
			}
			os.Remove(n)
			s.spooled.Add(-int64(len(body)))
		}
	}
}

func (s *sink) flush(d time.Duration) {
	end := time.Now().Add(d)
	for s.pending.Load() > 0 && time.Now().Before(end) {
		time.Sleep(50 * time.Millisecond)
	}
}

// Hash is the hex SHA-256 of s. Telemetry logs credentials in clear; Hash is for other data, such
// as a logged body (body_sha256).
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Recent returns the last logged lines, oldest first, and the count of each event since CountsSince.
func (t *Telemetry) Recent() ([]json.RawMessage, map[string]int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := make([]json.RawMessage, len(t.recent))
	for i, l := range t.recent {
		r[i] = l
	}
	return r, maps.Clone(t.counts)
}
