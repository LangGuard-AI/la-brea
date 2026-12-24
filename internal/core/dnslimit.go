package core

import (
	"cmp"
	"slices"
	"sync"
	"time"
)

// The UDP DNS listener's global limit. A spoofed source makes the listener send its reply to the
// address it forged, so per-source limits alone do not stop reflection: a spoofer rotates sources.
// All sources together get dnsGlobalPerSec full replies and dnsGlobalBytesPerSec of them a second;
// past that a query gets a truncated reply (TC=1, never bigger than the query) at most
// dnsSlipPerSec a second, then none. A real resolver asks again over TCP, which cannot be spoofed.
// BIND's RRL ("slip") and Windows Server's RRL (TruncateRate) make the same choice.
const (
	dnsGlobalPerSec      = 50       // full replies a second, all sources together
	dnsGlobalBurst       = 100      // a collector's first second (bloodhound-python: tens of SRV and A lookups)
	dnsGlobalBytesPerSec = 16 << 10 // bytes of full replies a second
	dnsGlobalBytesBurst  = 32 << 10
	dnsSlipPerSec        = 25 // TC=1 replies a second once the above run out
	dnsSlipBurst         = 50
	dnsLimitEvery        = time.Minute // dns_limit summary interval
	dnsLimitIPs          = 4096        // sources counted per interval
	dnsLimitTop          = 5           // sources named in the summary
)

// bucket is a token bucket; full at its first use.
type bucket struct {
	rate, burst, tokens float64
	last                time.Time
}

// take refills the bucket for the time since its last use (none for a clock step back), then takes
// n tokens. With fewer than n it takes nothing and returns false.
func (b *bucket) take(n float64, now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = b.burst
	} else {
		b.tokens = min(b.burst, b.tokens+max(0, now.Sub(b.last).Seconds())*b.rate)
	}
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// give puts n tokens back, never past the burst.
func (b *bucket) give(n float64, now time.Time) {
	if b.last.IsZero() {
		return // never taken from: full
	}
	b.take(0, now) // refill to now first
	b.tokens = min(b.burst, b.tokens+n)
}

type dnsMode int8

const (
	dnsDrop dnsMode = iota
	dnsFull
	dnsSlip
)

// dnsLimit bounds UDP DNS replies across all sources, so spoofed sources cannot use the
// listener for reflection. TCP is not counted: it cannot be spoofed.
type dnsLimit struct {
	mu                                          sync.Mutex
	replies, bytes, slip                        bucket
	since                                       time.Time // start of the interval
	sent, sentBytes, slipped                    int
	bySource, byRate, byBytes, bySlots, byQueue int
	byParse                                     int            // datagrams that are not a query La Brea answers
	by                                          map[string]int // source -> slipped + dropped, at most dnsLimitIPs entries
}

// dnsTop is one source of a dns_limit summary.
type dnsTop struct {
	IP string `json:"ip"`
	N  int    `json:"n"`
}

func newDNSLimit() *dnsLimit {
	return newDNSLimitWith(dnsGlobalPerSec, dnsGlobalBurst, dnsGlobalBytesPerSec, dnsGlobalBytesBurst, dnsSlipPerSec, dnsSlipBurst)
}

// newDNSLimitWith is for tests: rates a second and bursts of full replies, bytes and slips.
func newDNSLimitWith(perSec, burst, bytesPerSec, bytesBurst, slipPerSec, slipBurst float64) *dnsLimit {
	return &dnsLimit{replies: bucket{rate: perSec, burst: burst}, bytes: bucket{rate: bytesPerSec, burst: bytesBurst},
		slip: bucket{rate: slipPerSec, burst: slipBurst}, since: time.Now(), by: map[string]int{}}
}

// admit runs before any work: a reply token gives dnsFull, else a slip token dnsSlip, else
// dnsDrop (counted byRate).
func (l *dnsLimit) admit(ip string, now time.Time) dnsMode {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.replies.take(1, now):
		return dnsFull
	case l.slip.take(1, now):
		return dnsSlip
	}
	l.byRate++
	l.count(ip)
	return dnsDrop
}

// size charges a full reply's bytes. Out of bytes: a slip token gives dnsSlip, else dnsDrop
// (counted byBytes).
func (l *dnsLimit) size(ip string, n int, now time.Time) dnsMode {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.bytes.take(float64(n), now):
		return dnsFull
	case l.slip.take(1, now):
		return dnsSlip
	}
	l.byBytes++
	l.count(ip)
	return dnsDrop
}

// drop counts a query dropped elsewhere: why is "source", "slots", "queue" or "parse".
func (l *dnsLimit) drop(ip, why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch why {
	case "source":
		l.bySource++
	case "slots":
		l.bySlots++
	case "queue":
		l.byQueue++
	case "parse":
		l.byParse++
	}
	l.count(ip)
}

// unparsed gives back the token admit took (mode) for a datagram the parser refused, and counts it
// as dropped (byParse): junk spends no reply budget.
func (l *dnsLimit) unparsed(ip string, mode dnsMode, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch mode {
	case dnsFull:
		l.replies.give(1, now)
	case dnsSlip:
		l.slip.give(1, now)
	}
	l.byParse++
	l.count(ip)
}

// done counts a reply queued: a full one (n bytes) or a slip.
func (l *dnsLimit) done(ip string, m dnsMode, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch m {
	case dnsFull:
		l.sent++
		l.sentBytes += n
	case dnsSlip:
		l.slipped++
		l.count(ip)
	}
}

// count adds one to ip's slipped and dropped queries; past dnsLimitIPs sources only the totals count.
func (l *dnsLimit) count(ip string) {
	if _, ok := l.by[ip]; ok || len(l.by) < dnsLimitIPs {
		l.by[ip]++
	}
}

// flush returns the interval's dns_limit fields and starts a new interval; nil when nothing
// was slipped or dropped.
func (l *dnsLimit) flush(now time.Time) map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var f map[string]any
	if dropped := l.bySource + l.byRate + l.byBytes + l.bySlots + l.byQueue + l.byParse; dropped > 0 || l.slipped > 0 {
		top := make([]dnsTop, 0, len(l.by))
		for ip, n := range l.by {
			top = append(top, dnsTop{ip, n})
		}
		slices.SortFunc(top, func(a, b dnsTop) int { return cmp.Or(b.N-a.N, cmp.Compare(a.IP, b.IP)) })
		f = map[string]any{"interval_s": int(now.Sub(l.since).Round(time.Second) / time.Second), "replies": l.sent, "bytes": l.sentBytes,
			"slipped": l.slipped, "dropped": dropped, "by_source": l.bySource, "by_rate": l.byRate, "by_bytes": l.byBytes,
			"by_slots": l.bySlots, "by_queue": l.byQueue, "by_parse": l.byParse, "sources": len(l.by), "top": top[:min(len(top), dnsLimitTop)]}
	}
	l.since = now
	l.sent, l.sentBytes, l.slipped = 0, 0, 0
	l.bySource, l.byRate, l.byBytes, l.bySlots, l.byQueue, l.byParse = 0, 0, 0, 0, 0, 0
	clear(l.by)
	return f
}

// dnsLimitLog logs dl's summary every dnsLimitEvery, and once more when done closes.
func (s *Server) dnsLimitLog(dl *dnsLimit, done <-chan struct{}) {
	t := time.NewTicker(dnsLimitEvery)
	defer t.Stop()
	for end := false; !end; {
		select {
		case <-t.C:
		case <-done:
			end = true
		}
		if f := dl.flush(time.Now()); f != nil {
			s.Tel.Log("dns_limit", f)
		}
	}
}
