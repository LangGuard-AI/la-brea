package core

import (
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"
)

// DelayParams are a plug-in's per-stage settings, in seconds. The core clamps them to Limits.
type DelayParams struct {
	Base   map[int]float64 `yaml:"base"`   // b: base delay of the stage
	Growth map[int]float64 `yaml:"growth"` // k: growth per step, multiplied by ln(1+n)
}

type Limits struct {
	DMin, DMax, BaseMax, GrowthMax, WMax, Jitter float64
}

// DMax stays under the 24 s at which ARTEX first closed a slow request (design: Progressive slowdown).
// DMin is the floor: no reply comes back sooner. labrea -floor sets it (SetFloor) before a listener starts.
var DefaultLimits = Limits{DMin: 0.75, DMax: 23, BaseMax: 5, GrowthMax: 3, WMax: 10, Jitter: 0.25}

// FloorMax is the longest floor -floor takes: past it a banner or a refusal takes longer than many
// clients wait for one.
const FloorMax = 10 * time.Second

// SetFloor makes d the floor (Dmin). It refuses a d that is 0 or less, above FloorMax, or not below Dmax.
func (l *Limits) SetFloor(d time.Duration) error {
	if d <= 0 || d > FloorMax || d.Seconds() >= l.DMax {
		return fmt.Errorf("floor %v: want more than 0s, at most %v, and below Dmax (%v)", d, FloorMax, time.Duration(l.DMax*float64(time.Second)))
	}
	l.DMin = d.Seconds()
	return nil
}

// Floor is the floor without jitter: the shortest wait of any reply.
func (l Limits) Floor() time.Duration { return l.floor(0) }

// FloorLine is the start log's line: the floor and the top its jitter reaches.
func (l Limits) FloorLine() string {
	return fmt.Sprintf("floor %v (to %v with jitter)", l.floor(0), l.floor(1))
}

// FloorFlag is labrea's -floor flag: a Go duration (750ms, 1s) that SetFloor takes.
type FloorFlag time.Duration

func (f *FloorFlag) String() string { return time.Duration(*f).String() }

func (f *FloorFlag) Set(v string) error {
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("not a duration such as 750ms or 1s")
	}
	l := DefaultLimits
	if err := l.SetFloor(d); err != nil {
		return err
	}
	*f = FloorFlag(d)
	return nil
}

// Core defaults per stage, used where a plug-in gives none.
var defaultDelay = DelayParams{
	Base:   map[int]float64{0: 0.02, 1: 0.1, 2: 0.3, 3: 0.4, 4: 0.6, 5: 0.8},
	Growth: map[int]float64{0: 0.005, 1: 0.08, 2: 0.15, 3: 0.2, 4: 0.25, 5: 0.3},
}

func clamp(x, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, x)) }

func param(m map[int]float64, def map[int]float64, stage int) float64 {
	if v, ok := m[stage]; ok {
		return v
	}
	return def[stage]
}

// Delay computes d = min(Dmax, L·w·(b + k·ln(1+n))) · (1 − J·u), and Dmin·(1 + J·u) where that is
// under Dmin. Growth is logarithmic so the cap is rarely reached; jitter is applied below the cap
// and above the floor so even capped and floored replies keep varying (a flat delay is a timing
// fingerprint). u is uniform in [0,1); load L is shared by all sessions so the whole server looks busy.
func Delay(p DelayParams, stage, n int, w, load, u float64, lim Limits) time.Duration {
	b := clamp(param(p.Base, defaultDelay.Base, stage), 0, lim.BaseMax)
	k := clamp(param(p.Growth, defaultDelay.Growth, stage), 0, lim.GrowthMax)
	w = clamp(w, 1, lim.WMax)
	d := math.Min(lim.DMax, load*w*(b+k*math.Log1p(float64(n))))
	d *= 1 - lim.Jitter*clamp(u, 0, 1)
	if d < lim.DMin {
		return lim.floor(u)
	}
	return time.Duration(d * float64(time.Second))
}

// floor is the shortest reply: Dmin·(1 + J·u), under Dmax.
func (l Limits) floor(u float64) time.Duration {
	return time.Duration(math.Min(l.DMax, l.DMin*(1+l.Jitter*clamp(u, 0, 1))) * float64(time.Second))
}

// Load turns the number of requests in flight across all sessions into L ≥ 1.
func Load(inflight int64) float64 { return 1 + 0.15*math.Log1p(float64(inflight)) }

// Floor holds every reply on ln's connections to the floor: a write or a close waits until Dmin,
// with jitter, has passed since the last read that brought data, or since the connection opened (a
// banner). A reply the scheduler held has waited that long already; this covers the rest: protocol
// greetings and errors, hang-ups, resets (SetLinger(0): a process that is down or crashed), net/http's
// own 400s, SSH's and TLS's own messages, and a full listener's refusal (refuseFull). Off with
// NoDelay.
func (s *Server) Floor(ln net.Listener) net.Listener {
	if s.NoDelay || s.Lim.DMin <= 0 {
		return ln
	}
	return floorListener{ln, s}
}

type floorListener struct {
	net.Listener
	s *Server
}

func (l floorListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return c, err
	}
	fc := &floorConn{Conn: c, s: l.s, ip: remoteIP(c)}
	fc.mark()
	return fc, nil
}

type floorConn struct {
	net.Conn
	s       *Server
	ip      string
	until   atomic.Int64 // no write or close before this, in Unix nanoseconds
	wd      atomic.Int64 // the handler's write deadline, in Unix nanoseconds; 0 is none
	now     atomic.Bool  // no more holds: reset or closed
	refused atomic.Bool  // a full listener refused it: reads end, the close waits for the floor
}

// SetDeadline and SetWriteDeadline keep the write deadline, so that Write can move it past the floor.
func (c *floorConn) SetDeadline(t time.Time) error {
	c.keep(t)
	return c.Conn.SetDeadline(t)
}

func (c *floorConn) SetWriteDeadline(t time.Time) error {
	c.keep(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *floorConn) keep(t time.Time) {
	if t.IsZero() {
		c.wd.Store(0)
	} else {
		c.wd.Store(t.UnixNano())
	}
}

// mark starts the floor afresh: a request has come in.
func (c *floorConn) mark() {
	c.until.Store(time.Now().Add(c.s.Lim.floor(rand.Float64())).UnixNano())
}

func (c *floorConn) Read(b []byte) (int, error) {
	if c.refused.Load() {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mark()
	}
	return n, err
}

// Write holds the reply to the floor. The wait does not count against the handler's write deadline: a
// request that came in before the deadline gets its reply.
func (c *floorConn) Write(b []byte) (int, error) {
	c.hold()
	return c.Conn.Write(b)
}

// hold waits until the floor has passed, as a write does.
func (c *floorConn) hold() {
	if c.now.Load() {
		return
	}
	until := time.Unix(0, c.until.Load())
	if wd := c.wd.Load(); wd > time.Now().UnixNano() && wd < until.Add(time.Second).UnixNano() {
		c.Conn.SetWriteDeadline(until.Add(time.Second))
	}
	c.s.floorUntil(c.ip, until)
}

// Close holds a hang-up as Write holds a reply: an error that ends the connection comes no sooner.
func (c *floorConn) Close() error {
	if !c.now.Swap(true) {
		c.s.floorUntil(c.ip, time.Unix(0, c.until.Load()))
	}
	return c.Conn.Close()
}

// SetLinger reaches the TCP socket, for a reset (vite, node): a process that is down, or one that
// crashed after the scheduler's hold. A reset is held as Close holds a hang-up: it comes no sooner
// than any other reply.
func (c *floorConn) SetLinger(sec int) error {
	if sec == 0 && !c.now.Swap(true) {
		c.s.floorUntil(c.ip, time.Unix(0, c.until.Load()))
	}
	if l, ok := c.Conn.(linger); ok {
		return l.SetLinger(sec)
	}
	return nil
}

type linger interface{ SetLinger(sec int) error }

// refusePen bounds the refused connections that wait out the floor at once: past it, a full
// listener's refusal closes at once, so a flood holds at most this many descriptors more than the
// listeners' caps.
var refusePen = make(chan struct{}, 256)

// refuseFull ends c, which a full listener refuses, once the floor has passed since it opened, as
// every other close: c reads nothing more, and a timer closes it, so the accept loop does not
// wait. With no floor (NoDelay), or past refusePen, it closes at once (closeNow).
func refuseFull(c net.Conn) {
	var fc *floorConn
	for x := c; fc == nil; {
		switch y := x.(type) {
		case *floorConn:
			fc = y
		case *tls.Conn:
			x = y.NetConn()
		case *iisConn:
			x = y.Conn
		case *goErrConn:
			x = y.Conn
		case *helloConn:
			x = y.Conn
		default:
			closeNow(c)
			return
		}
	}
	d := time.Until(time.Unix(0, fc.until.Load()))
	if d <= 0 || fc.now.Load() {
		closeNow(c)
		return
	}
	select {
	case refusePen <- struct{}{}:
	default:
		closeNow(c)
		return
	}
	fc.refused.Store(true)
	time.AfterFunc(d, func() {
		closeNow(c)
		<-refusePen
	})
}

// closeNow closes c without the floor's hold: a refusal past refusePen, or one whose floor has
// passed.
func closeNow(c net.Conn) error {
	for {
		switch x := c.(type) {
		case *floorConn:
			x.now.Store(true)
			return x.Conn.Close()
		case *tls.Conn:
			c = x.NetConn()
		case *iisConn:
			c = x.Conn
		case *goErrConn:
			c = x.Conn
		case *helloConn:
			if x.stored.Swap(false) {
				x.s.dropFP(x.RemoteAddr().String())
			}
			c = x.Conn
		default:
			return c.Close()
		}
	}
}

// floorUntil waits until t and credits the wait to the adversary last seen from ip.
func (s *Server) floorUntil(ip string, t time.Time) {
	if d := time.Until(t); d > 0 {
		time.Sleep(d)
		s.T.SlowedIP(ip, d)
	}
}

// udpLater caps the UDP answers waiting out the floor. It is apart from rawSlots, so that answers
// waiting hold none of the slots the TCP listeners need.
var udpLater = make(chan struct{}, 2048)

// sendLater sends a datagram's answer once the floor has passed since the datagram came in at t0.
// Past udpLater's cap the answer is dropped, as a flooded server drops one; the client asks again.
// It returns false only then: true is written now or scheduled.
func (s *Server) sendLater(pc net.PacketConn, out []byte, addr net.Addr, ip string, t0 time.Time) bool {
	d := time.Until(t0.Add(s.Lim.floor(rand.Float64())))
	if s.NoDelay || d <= 0 {
		pc.WriteTo(out, addr)
		return true
	}
	select {
	case udpLater <- struct{}{}:
	default:
		return false
	}
	time.AfterFunc(d, func() {
		defer func() { <-udpLater }()
		pc.WriteTo(out, addr)
		s.T.SlowedIP(ip, d)
	})
	return true
}
