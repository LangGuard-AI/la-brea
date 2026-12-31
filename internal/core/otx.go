package core

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/outbound"
)

// The 0-Day check looks up the first public address of each new adversary in AlienVault OTX, once.
// When OTX has that address in no pulse, the adversary is 0-Day (advIOC.ZeroDay): the status page
// shows it, and the feed puts x_labrea_zero_day on its address indicators. The flag records what OTX
// knew when La Brea first saw the adversary, so a later pulse does not clear it.
//
// The check is on only while an OTX API key is set: $LABREA_OTX_KEY, or the key the status page
// saves (otxAPI). One goroutine (Run) makes the lookups, at most one a second, through an outbound
// client that can connect to the host of -otx-url only. A failed lookup never makes an adversary
// 0-Day. The admin page's own OTX tab is a different thing: the browser makes that lookup.

const (
	otxEvery    = time.Second      // the pause after each request to OTX
	otxQueue    = 1024             // adversaries that wait for a lookup; past it they stay pending for a scan
	otxScan     = time.Minute      // how often Run looks for pending adversaries whose lookup is due
	otxWaitMin  = time.Minute      // the wait after the first failed lookup; it doubles after each one
	otxWaitMax  = 6 * time.Hour    // the longest wait between lookups of one adversary, and the longest pause OTX can ask for
	otxGiveUp   = 24 * time.Hour   // failed lookups stop this long after the first one: the state is then error
	otxTimeout  = 20 * time.Second // one request
	otxBodyMax  = 8 << 20          // the reply holds the pulses too: a longer one is an error
	otxCacheMax = 4096             // addresses with a recent result
	otxCacheTTL = time.Hour        // a result applies to other new adversaries from the address for this long
)

// The states of the 0-Day check of one adversary (otxState.State).
const (
	otxPending = "pending" // a lookup is queued, or waits after a failure
	otxSeen    = "seen"    // OTX has the address in Pulses pulses
	otxUnseen  = "unseen"  // OTX has the address in no pulse: the adversary is 0-Day
	otxError   = "error"   // the lookups failed for otxGiveUp: no result, no flag
)

// otxState is the 0-Day check of one adversary, in its record of the feed's store (advIOC.OTX). It
// holds no pointer: the store's snapshot copies records by value.
type otxState struct {
	State   string    `json:"state,omitempty"`
	Addr    string    `json:"addr,omitempty"` // the address looked up: its first public address
	Pulses  int       `json:"pulses,omitempty"`
	Checked time.Time `json:"checked,omitzero"` // when the lookup that gave State ended
	Tries   int       `json:"tries,omitempty"`  // failed lookups
	Failed  time.Time `json:"failed,omitzero"`  // the first failed lookup: otxGiveUp counts from it
	Next    time.Time `json:"next,omitzero"`    // a pending lookup is not made before this
}

// done says that a lookup gave a result: seen or unseen.
func (s otxState) done() bool { return s.State == otxSeen || s.State == otxUnseen }

// OTXView is what the status page shows of one adversary's 0-Day check (AdversaryView.OTX).
type OTXView struct {
	State   string    `json:"state"` // pending, seen, unseen or error
	Addr    string    `json:"addr"`  // the address looked up
	Pulses  int       `json:"pulses"`
	Checked time.Time `json:"checked,omitzero"` // when the lookup that gave State ended
	Tries   int       `json:"tries,omitempty"`  // failed lookups
	Next    time.Time `json:"next,omitzero"`    // pending: the next lookup is not before this
}

// OTX is the 0-Day check. Make it with IOCs.NewOTX, and start it with Run.
type OTX struct {
	c      *IOCs
	base   string // -otx-url, without a trailing /
	client *http.Client
	tel    *Telemetry
	envKey string // $LABREA_OTX_KEY
	file   string // keeps the status page's setting (otx.json); "" keeps it in memory only
	queue  chan string
	every  time.Duration    // the pause after each request
	now    func() time.Time // a variable for the tests

	setMu sync.Mutex // one change of the setting at a time

	// What follows is under mu. A caller may hold c.mu when it takes mu, never the other way.
	mu        sync.Mutex
	saved     *savedOTX // the status page's setting; nil: envKey applies
	queued    map[string]bool
	cache     map[string]otxHit // address -> a recent result
	notBefore time.Time         // OTX asked for a pause (Retry-After)
	done      int               // lookups that gave a result
	errs      int               // lookups that failed
	full      int               // new adversaries the full queue left pending for a scan
	lastOK    time.Time
	lastErr   string
}

type otxHit struct {
	pulses int
	at     time.Time
}

// savedOTX is the status page's setting, as the file keeps it: the key, or Off.
type savedOTX struct {
	Off   bool      `json:"off,omitempty"`
	Key   string    `json:"key,omitempty"` // "" with Off false: $LABREA_OTX_KEY applies
	Saved time.Time `json:"saved"`
}

const otxKeyRule = "use letters, digits, ., _ and - only, at most 256 (an OTX API key is 64 hexadecimal digits)"

// otxKeyOK says whether k can be an OTX API key: it goes in a request header as it is.
func otxKeyOK(k string) bool {
	return k != "" && len(k) <= 256 && strings.Trim(k, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
}

// NewOTX makes the 0-Day check for this store. base is -otx-url: https, or plain http to a loopback
// address only. envKey is $LABREA_OTX_KEY ("" for none). file keeps the setting the status page
// saves ("" keeps it in memory only); LoadSettings reads it. Start the check with Run.
func (c *IOCs) NewOTX(base, envKey, file string, tel *Telemetry) (*OTX, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("-otx-url %q: want https://host", base)
	}
	if h := u.Hostname(); u.Scheme != "https" && !(u.Scheme == "http" && (h == "localhost" || addrOf(h).Unmap().IsLoopback())) {
		return nil, fmt.Errorf("-otx-url %q: use https (plain http only to a loopback address): the key must not cross the network in clear", base)
	}
	if envKey != "" && !otxKeyOK(envKey) {
		return nil, errors.New("$LABREA_OTX_KEY: " + otxKeyRule)
	}
	o := &OTX{c: c, base: strings.TrimSuffix(base, "/"), tel: tel, envKey: envKey, file: file, queue: make(chan string, otxQueue),
		every: otxEvery, now: time.Now, queued: map[string]bool{}, cache: map[string]otxHit{}}
	if o.client, err = outbound.Client(o.base, otxTimeout); err != nil {
		return nil, fmt.Errorf("-otx-url: %w", err)
	}
	c.mu.Lock()
	c.otx = o
	c.mu.Unlock()
	return o, nil
}

// LoadSettings reads the setting the status page saved, if there is a file. A file it cannot use is
// an error: $LABREA_OTX_KEY then applies.
func (o *OTX) LoadSettings() error {
	if o.file == "" {
		return nil
	}
	b, err := os.ReadFile(o.file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var sv savedOTX
	if err := json.Unmarshal(b, &sv); err != nil {
		return fmt.Errorf("%s: %w", o.file, err)
	}
	if sv.Key != "" && !otxKeyOK(sv.Key) {
		return fmt.Errorf("%s: the key: %s", o.file, otxKeyRule)
	}
	o.mu.Lock()
	o.saved = &sv
	o.mu.Unlock()
	return nil
}

// Started is the start log's line: whether the check is on, where the key comes from and where the
// lookups go. It never holds the key.
func (o *OTX) Started() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	key, src := o.keyLocked()
	switch {
	case key != "":
		from := map[string]string{"env": "$LABREA_OTX_KEY", "admin": "the status page, " + cmp.Or(o.file, "in memory")}[src]
		return fmt.Sprintf("0-Day check on: the first address of each new adversary goes to OTX at %s (key from %s)", outbound.Host(o.base), from)
	case o.saved != nil && o.saved.Off:
		return "0-Day check off: turned off on the status page (" + cmp.Or(o.file, "in memory") + ")"
	}
	return "0-Day check off: no OTX API key ($LABREA_OTX_KEY, or the status page's Settings)"
}

// keyLocked is the key in use and where it comes from: admin (the status page), env or none (none
// also when the page turned the check off). Caller holds o.mu.
func (o *OTX) keyLocked() (string, string) {
	if o.saved != nil {
		if o.saved.Off {
			return "", "none"
		}
		if o.saved.Key != "" {
			return o.saved.Key, "admin"
		}
	}
	if o.envKey != "" {
		return o.envKey, "env"
	}
	return "", "none"
}

// key is the key in use: "" when the check is off.
func (o *OTX) key() string {
	if o == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	k, _ := o.keyLocked()
	return k
}

// otxAddr is the address the 0-Day check looks up for an adversary whose first key is fpIP: its
// client address, or the IPv4 address a seep site attested for its client. There is none for a
// source that can be forged (the DNS and Kerberos listeners' keys, which their UDP clients share),
// and none for a key that holds a network (a seep client's IPv6 /64, a shared /24 or /48).
func otxAddr(fpIP string) (netip.Addr, bool) {
	if strings.HasPrefix(fpIP, "dns|") || strings.HasPrefix(fpIP, "krb|") {
		return netip.Addr{}, false
	}
	ip := fpIP[strings.LastIndexByte(fpIP, '|')+1:]
	seep := strings.HasPrefix(fpIP, "seep|")
	if seep {
		_, ip, _ = strings.Cut(ip, "/") // site/addr
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	if a = a.Unmap().WithZone(""); seep && !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// otxNew starts the 0-Day check of a new adversary (Tracker.Resolve): its record gets the address
// as pending, and the adversary goes in the queue. There is no lookup for the operator's
// adversaries, for an address the feed never reports (private, reserved, documentation, the
// sensor's own, the operator's, -feed-ignore's, whitelisted, a scanning service's), for a source
// that can be forged (otxAddr), or with the check off. A full queue leaves it pending for a scan.
func (c *IOCs) otxNew(id, fpIP string, op bool) {
	if c == nil || op {
		return
	}
	a, ok := otxAddr(fpIP)
	if !ok {
		return
	}
	c.mu.Lock()
	o := c.otx
	if o == nil || o.key() == "" || !c.reportableIP(a) {
		c.mu.Unlock()
		return
	}
	r := c.advOf(id)
	if r.OTX.State != "" {
		c.mu.Unlock()
		return
	}
	r.OTX = otxState{State: otxPending, Addr: a.String()}
	c.saveSoon() // the feed shows nothing of it yet
	c.mu.Unlock()
	if !o.enqueue(id) {
		o.mu.Lock()
		o.full++
		o.mu.Unlock()
	}
}

// enqueue puts adversary id in the queue unless it is there already. False: the queue is full.
func (o *OTX) enqueue(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.queued[id] {
		return true
	}
	select {
	case o.queue <- id:
		o.queued[id] = true
		return true
	default:
		return false
	}
}

// Run makes the lookups: a new adversary's at once, and every otxScan those still pending whose
// lookup is due (after a failed lookup, after a restart, or after the queue was full).
func (o *OTX) Run() {
	tick := time.NewTicker(otxScan)
	defer tick.Stop()
	o.scan()
	for {
		select {
		case id := <-o.queue:
			ctx, cancel := context.WithTimeout(context.Background(), otxTimeout+5*time.Second)
			sent := o.step(ctx, id)
			cancel()
			if sent {
				time.Sleep(o.every)
			}
		case <-tick.C:
			o.scan()
		}
	}
}

// scan queues the pending adversaries whose lookup is due, the longest waiting first, until the
// queue is full. With no key it does nothing: they stay pending.
func (o *OTX) scan() {
	if o.key() == "" {
		return
	}
	type due struct {
		id   string
		next time.Time
	}
	now := o.now()
	var l []due
	c := o.c
	c.mu.Lock()
	for id, r := range c.adv {
		if r.OTX.State == otxPending && !r.OTX.Next.After(now) {
			l = append(l, due{id, r.OTX.Next})
		}
	}
	c.mu.Unlock()
	slices.SortFunc(l, func(a, b due) int { return cmp.Or(a.next.Compare(b.next), cmp.Compare(a.id, b.id)) })
	for _, d := range l {
		if !o.enqueue(d.id) {
			return
		}
	}
}

// step makes the lookup of adversary id, if it is still pending and due, and records the result.
// sent says that a request went to OTX.
func (o *OTX) step(ctx context.Context, id string) (sent bool) {
	o.mu.Lock()
	delete(o.queued, id)
	key, _ := o.keyLocked()
	paused := o.notBefore
	o.mu.Unlock()
	if key == "" {
		return false // it stays pending until a key is set
	}
	now := o.now()
	c := o.c
	c.mu.Lock()
	r := c.adv[id]
	if r == nil || r.OTX.State != otxPending || r.OTX.Next.After(now) {
		c.mu.Unlock()
		return false
	}
	a, err := netip.ParseAddr(r.OTX.Addr)
	if err != nil || !c.reportableIP(a) { // whitelisted or ignored since it was queued: no lookup, no flag
		r.OTX = otxState{}
		c.saveSoon()
		c.mu.Unlock()
		return false
	}
	if paused.After(now) { // OTX asked for a pause: the next scan after it queues this one again
		r.OTX.Next = paused
		c.saveSoon()
		c.mu.Unlock()
		return false
	}
	c.mu.Unlock()
	o.mu.Lock()
	hit, ok := o.cache[a.String()]
	o.mu.Unlock()
	if ok && now.Sub(hit.at) < otxCacheTTL {
		o.record(id, a, hit.pulses, 0, nil, true)
		return false
	}
	pulses, retry, lerr := o.lookup(ctx, key, a)
	o.record(id, a, pulses, retry, lerr, false)
	return true
}

// otxHTTPErr is an OTX reply other than 200.
type otxHTTPErr int

func (e otxHTTPErr) Error() string {
	s := "OTX replied HTTP " + strconv.Itoa(int(e))
	switch int(e) {
	case http.StatusUnauthorized, http.StatusForbidden:
		s += ": OTX refused the key"
	case http.StatusTooManyRequests:
		s += ": too many requests"
	}
	return s
}

// lookup asks OTX for the pulses that have address a. retry is the pause OTX asked for with a 429 or
// a 503 (Retry-After, else otxWaitMin). Only a 200 reply with a pulse_info.count is a result.
func (o *OTX) lookup(ctx context.Context, key string, a netip.Addr) (pulses int, retry time.Duration, err error) {
	kind := "IPv4"
	if a.Is6() {
		kind = "IPv6"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", o.base+"/api/v1/indicators/"+kind+"/"+a.String()+"/general", nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("X-OTX-API-KEY", key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "labrea-otx")
	resp, err := o.client.Do(req) // its error names the URL, never a header: no key
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			retry = cmp.Or(otxRetryAfter(resp.Header.Get("Retry-After"), o.now()), otxWaitMin)
		}
		return 0, retry, otxHTTPErr(resp.StatusCode)
	}
	var v struct {
		PulseInfo *struct {
			Count *int `json:"count"`
		} `json:"pulse_info"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, otxBodyMax)).Decode(&v); err != nil {
		return 0, 0, fmt.Errorf("OTX reply: %w", err)
	}
	if v.PulseInfo == nil || v.PulseInfo.Count == nil || *v.PulseInfo.Count < 0 {
		return 0, 0, errors.New("OTX reply: no pulse_info.count")
	}
	return *v.PulseInfo.Count, 0, nil
}

// otxRetryAfter reads Retry-After: seconds, or an HTTP date. 0 for none; at most otxWaitMax.
func otxRetryAfter(s string, now time.Time) time.Duration {
	d := time.Duration(0)
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		d = time.Duration(min(max(n, 0), int(otxWaitMax/time.Second))) * time.Second
	} else if t, err := http.ParseTime(s); err == nil {
		d = t.Sub(now)
	}
	return min(max(d, 0), otxWaitMax)
}

// otxBackoff is the wait after the tries-th failed lookup of one adversary.
func otxBackoff(tries int) time.Duration {
	return min(otxWaitMin<<min(max(tries-1, 0), 16), otxWaitMax)
}

// otxErrText is a failed lookup's error for the status page and the log, with a hint when La Brea
// could not reach OTX. err never holds the key (lookup).
func otxErrText(err error, base string) string {
	s := err.Error()
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case errors.As(err, &dns):
		s += " (La Brea cannot get the address of " + outbound.Host(base) + ": on a host set up by install.sh, pin it in /etc/hosts and allow it in the firewall)"
	case errors.As(err, &op) && op.Op == "dial":
		s += " (the firewall or the security group does not let La Brea connect to " + outbound.Host(base) + ")"
	}
	return clean(s, 400)
}

// record applies the result of a lookup of address a to adversary id while it is still pending for
// a: a record trimmed, merged into another one or cleared since drops it. cached says the result
// came from another adversary's lookup of a.
func (o *OTX) record(id string, a netip.Addr, pulses int, retry time.Duration, err error, cached bool) {
	now := o.now()
	addr := a.String()
	o.mu.Lock()
	switch {
	case err != nil:
		o.errs++
		o.lastErr = otxErrText(err, o.base)
		if retry > 0 {
			o.notBefore = maxTime(o.notBefore, now.Add(retry))
		}
	case !cached:
		o.done++
		o.lastOK = now
		o.cacheLocked(addr, pulses, now)
	}
	o.mu.Unlock()

	c := o.c
	c.mu.Lock()
	r := c.adv[id]
	if r == nil || r.OTX.State != otxPending || r.OTX.Addr != addr {
		c.mu.Unlock()
		return
	}
	ev := map[string]any{"adversary": id, "addr": addr}
	zero := false
	if err == nil {
		r.OTX.State, r.OTX.Pulses, r.OTX.Checked, r.OTX.Next = otxSeen, pulses, now, time.Time{}
		if pulses == 0 { // the first result is the only one: the state is final now
			r.OTX.State = otxUnseen
			zero = !r.ZeroDay
			r.ZeroDay = true
		}
		ev["result"], ev["pulses"] = r.OTX.State, pulses
		if cached {
			ev["cached"] = true
		}
	} else {
		r.OTX.Tries++
		if r.OTX.Failed.IsZero() {
			r.OTX.Failed = now
		}
		ev["result"], ev["tries"], ev["err"] = otxError, r.OTX.Tries, truncate(otxErrText(err, o.base), 200)
		if now.Sub(r.OTX.Failed) >= otxGiveUp {
			r.OTX.State, r.OTX.Checked, r.OTX.Next = otxError, now, time.Time{}
			ev["final"] = true
		} else {
			r.OTX.Next = now.Add(max(otxBackoff(r.OTX.Tries), retry))
			ev["retry_at"] = r.OTX.Next.UTC()
		}
	}
	if zero {
		c.dirty() // its address indicators get x_labrea_zero_day: a new version of each
	} else {
		c.saveSoon()
	}
	c.mu.Unlock()
	o.tel.Log("otx_checked", ev)
	if zero {
		o.tel.Log("zero_day", map[string]any{"adversary": id, "addr": addr})
	}
}

// cacheLocked keeps a result for other new adversaries from addr. Caller holds o.mu.
func (o *OTX) cacheLocked(addr string, pulses int, now time.Time) {
	if len(o.cache) >= otxCacheMax {
		maps.DeleteFunc(o.cache, func(_ string, h otxHit) bool { return now.Sub(h.at) >= otxCacheTTL })
		if len(o.cache) >= otxCacheMax {
			clear(o.cache)
		}
	}
	o.cache[addr] = otxHit{pulses, now}
}

// fillOTX sets ZeroDay and OTX on each adversary of the status page that has a 0-Day check, under
// one lock.
func (c *IOCs) fillOTX(v []AdversaryView) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range v {
		r := c.adv[v[i].ID]
		if r == nil {
			continue
		}
		v[i].ZeroDay = r.ZeroDay
		if s := r.OTX; s.State != "" {
			v[i].OTX = &OTXView{State: s.State, Addr: s.Addr, Pulses: s.Pulses, Checked: s.Checked, Tries: s.Tries, Next: s.Next}
		}
	}
}

// otxView is what the status page shows of the 0-Day check (/api/otx, and "otx" in /api/status):
// never the key, only whether one is set and where it comes from.
type otxView struct {
	On        bool      `json:"on"`               // a key is in use: new adversaries are looked up
	Source    string    `json:"source"`           // where the key in use comes from: admin (the status page), env ($LABREA_OTX_KEY) or none
	KeySet    bool      `json:"key_set"`          // the status page saved a key
	Env       bool      `json:"env"`              // $LABREA_OTX_KEY is set
	Off       bool      `json:"off,omitempty"`    // the status page turned the check off
	Saved     time.Time `json:"saved,omitzero"`   // when the status page saved its setting
	File      string    `json:"file,omitempty"`   // where the status page's setting is kept; "" when in memory only
	Host      string    `json:"host"`             // where the lookups go (-otx-url)
	Done      int       `json:"done"`             // lookups that gave a result since the start
	Errors    int       `json:"errors"`           // lookups that failed since the start
	QueueFull int       `json:"queue_full"`       // new adversaries the full queue left pending for a later scan, since the start
	Pending   int       `json:"pending"`          // adversaries whose lookup is queued or waits after a failure
	Failed    int       `json:"failed"`           // adversaries whose lookups failed for 24 hours (state error)
	ZeroDay   int       `json:"zero_day"`         // 0-Day adversaries in the feed's store
	LastOK    time.Time `json:"last_ok,omitzero"` // the last lookup that gave a result
	LastErr   string    `json:"last_error,omitempty"`
	Paused    time.Time `json:"paused_until,omitzero"` // OTX asked for a pause until then (Retry-After)
}

func (o *OTX) view() otxView {
	var pending, failed, zero int
	c := o.c
	c.mu.Lock()
	for _, r := range c.adv {
		switch r.OTX.State {
		case otxPending:
			pending++
		case otxError:
			failed++
		}
		if r.ZeroDay {
			zero++
		}
	}
	c.mu.Unlock()
	o.mu.Lock()
	defer o.mu.Unlock()
	key, src := o.keyLocked()
	v := otxView{On: key != "", Source: src, Env: o.envKey != "", File: o.file, Host: outbound.Host(o.base), Done: o.done, Errors: o.errs,
		QueueFull: o.full, Pending: pending, Failed: failed, ZeroDay: zero, LastOK: o.lastOK, LastErr: o.lastErr}
	if o.saved != nil {
		v.KeySet, v.Off, v.Saved = o.saved.Key != "", o.saved.Off, o.saved.Saved
	}
	if o.notBefore.After(o.now()) {
		v.Paused = o.notBefore
	}
	return v
}

// otxForm is a POST to /api/otx. Action is save (turn the check on with Key; an empty Key keeps the
// key the page saved, else uses $LABREA_OTX_KEY), off (turn the check off, $LABREA_OTX_KEY set or
// not; a saved key is kept for the next save) or clear (forget the page's setting and its key:
// $LABREA_OTX_KEY applies, if it is set).
type otxForm struct {
	Action string `json:"action"`
	Key    string `json:"key"`
}

// set applies a POST to /api/otx, and keeps the setting in the file. It returns the HTTP status
// for an error. No error text holds the key.
func (o *OTX) set(f otxForm) (int, error) {
	o.setMu.Lock()
	defer o.setMu.Unlock()
	o.mu.Lock()
	cur := o.saved
	o.mu.Unlock()
	now := o.now().UTC()
	var next savedOTX
	switch f.Action {
	case "save":
		k := strings.TrimSpace(f.Key)
		if k != "" && !otxKeyOK(k) {
			return http.StatusBadRequest, errors.New("the key: " + otxKeyRule)
		}
		if k == "" && cur != nil {
			k = cur.Key
		}
		if k == "" && o.envKey == "" {
			return http.StatusBadRequest, errors.New("enter the OTX API key")
		}
		next = savedOTX{Key: k, Saved: now}
	case "off":
		next = savedOTX{Off: true, Saved: now}
		if cur != nil {
			next.Key = cur.Key
		}
	case "clear":
		if o.file != "" {
			if err := os.Remove(o.file); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return http.StatusInternalServerError, fmt.Errorf("not removed, nothing changed: %w", err)
			}
		}
		o.mu.Lock()
		o.saved = nil
		o.mu.Unlock()
		return 0, nil
	default:
		return http.StatusBadRequest, errors.New("action: want save, off or clear")
	}
	if err := o.save(next); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("not saved, nothing changed: %w", err)
	}
	o.mu.Lock()
	o.saved = &next
	o.mu.Unlock()
	return 0, nil
}

// save writes sv to the file, readable by this user only. With no file it does nothing.
func (o *OTX) save(sv savedOTX) error {
	if o.file == "" {
		return nil
	}
	b, err := json.Marshal(sv)
	if err != nil {
		return err
	}
	tmp := o.file + ".tmp"
	os.Remove(tmp) // a file left by a failed save keeps its mode: make a new one
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, o.file); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// otxAPI serves the 0-Day check's setting to the status page: GET /api/otx, and POST /api/otx
// (otxForm, JSON only: adminJSON). The key never comes back, and the log never holds it.
func (s *Server) otxAPI(mux *http.ServeMux, authed func(*http.Request) bool) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/otx", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.OTX == nil {
			http.Error(w, "the 0-Day check is not available", http.StatusNotFound)
			return
		}
		reply(w, s.OTX.view())
	})
	mux.HandleFunc("POST /api/otx", func(w http.ResponseWriter, r *http.Request) {
		var f otxForm
		if !adminJSON(w, r, authed, &f) {
			return
		}
		if s.OTX == nil {
			http.Error(w, "the 0-Day check is not available", http.StatusNotFound)
			return
		}
		if code, err := s.OTX.set(f); err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		v := s.OTX.view()
		s.Tel.Log("otx_settings", map[string]any{"action": f.Action, "on": v.On, "source": v.Source})
		reply(w, v)
	})
}
