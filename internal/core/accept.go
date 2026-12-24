package core

import (
	"errors"
	"log"
	"net"
	"sync"
	"time"
)

// A listener never stops on an accept error. A full file table (EMFILE), a handshake the client
// reset (ECONNABORTED) or a lost buffer (ENOBUFS) is retried after a short wait, which doubles up to
// a second; only a closed listener ends the loop. Without the wait, an EMFILE retry spins a CPU:
// the pending connection stays in the backlog.

const (
	acceptWaitMin     = 5 * time.Millisecond // net/http's own first wait
	acceptWaitMax     = time.Second
	acceptReportEvery = time.Minute
)

// nextWait doubles a retry wait: 0 gives acceptWaitMin, capped at acceptWaitMax.
func nextWait(w time.Duration) time.Duration {
	if w <= 0 {
		return acceptWaitMin
	}
	return min(2*w, acceptWaitMax)
}

// acceptLog reports a listener's accept errors at most once a minute.
type acceptLog struct {
	tel  *Telemetry // nil: the standard logger
	name string     // "": the listener's address, taken at the first error
	mu   sync.Mutex
	last time.Time
	n    int // errors since the last report, this one included
}

// note counts err; it logs accept_error (or a log line without tel) when the last report is a
// minute old or there was none, with the count since then.
func (a *acceptLog) note(err error, wait time.Duration, now time.Time) {
	a.mu.Lock()
	a.n++
	if !a.last.IsZero() && now.Sub(a.last) < acceptReportEvery {
		a.mu.Unlock()
		return
	}
	n, name := a.n, a.name
	a.last, a.n = now, 0
	a.mu.Unlock()
	if a.tel == nil {
		log.Printf("%s: accept: %v (%d errors since the last report, next try in %s)", name, err, n, wait)
		return
	}
	a.tel.Log("accept_error", map[string]any{"listener": name, "err": err.Error(), "count": n, "wait_ms": wait.Milliseconds()})
}

// named sets the listener's name from its address when it has none.
func (a *acceptLog) named(addr func() net.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.name == "" {
		if ad := addr(); ad != nil {
			a.name = ad.String()
		}
	}
}

// acceptNext accepts the next connection. It retries every error but net.ErrClosed, waiting
// nextWait between tries, so a full fd table or a reset handshake never ends a listener.
func acceptNext(ln net.Listener, a *acceptLog) (net.Conn, error) {
	var wait time.Duration
	for {
		c, err := ln.Accept()
		if err == nil {
			return c, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		wait = nextWait(wait)
		a.named(ln.Addr)
		a.note(err, wait, time.Now())
		time.Sleep(wait)
	}
}

// readNext reads the next datagram. Like acceptNext, it retries every error but net.ErrClosed.
func readNext(pc net.PacketConn, buf []byte, a *acceptLog) (int, net.Addr, error) {
	var wait time.Duration
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err == nil {
			return n, addr, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return 0, nil, err
		}
		wait = nextWait(wait)
		a.named(pc.LocalAddr)
		a.note(err, wait, time.Now())
		time.Sleep(wait)
	}
}

type steadyListener struct {
	net.Listener
	log *acceptLog
}

func (l steadyListener) Accept() (net.Conn, error) { return acceptNext(l.Listener, l.log) }

// Steady wraps ln so its Accept fails only when ln is closed; errors go to telemetry as
// accept_error, at most once a minute. Put it innermost, so that every wrapper and http.Server
// above it sees only net.ErrClosed.
func (s *Server) Steady(name string, ln net.Listener) net.Listener {
	return steadyListener{ln, &acceptLog{tel: s.Tel, name: name}}
}
