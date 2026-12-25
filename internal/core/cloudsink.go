package core

import (
	"context"
	"net/http"
	"sync"
	"time"

	"labrea/internal/azure"
	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"labrea/internal/winshell"
)

// cloudSinkMax bounds the cloud events one HTTP request keeps until its reply has gone: a shell run
// makes a few. Past it an event is logged at once, with no delay_ms.
const cloudSinkMax = 256

// cloudSink keeps the cloud events of the shell runs in one HTTP request (web shell, SQL injection,
// WinRM command) until the reply's hold is over, so that they are logged after it with the
// request's delay_ms (handle).
type cloudSink struct {
	mu    sync.Mutex
	evs   []sunkEvent
	delay time.Duration
	held  bool // the request got as far as its hold: delay is set
}

type sunkEvent struct {
	tel *Telemetry // the telemetry of the server whose run made it (a world's has its own)
	ev  map[string]any
}

type cloudSinkKey struct{}

// withCloudSink gives r a sink for its cloud events.
func withCloudSink(r *http.Request) (*http.Request, *cloudSink) {
	k := &cloudSink{}
	return r.WithContext(context.WithValue(r.Context(), cloudSinkKey{}, k)), k
}

func (k *cloudSink) add(tel *Telemetry, ev map[string]any) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.evs) >= cloudSinkMax {
		return false
	}
	k.evs = append(k.evs, sunkEvent{tel, ev})
	return true
}

// hold records the reply's hold, which the events get as delay_ms.
func (k *cloudSink) hold(d time.Duration) {
	k.mu.Lock()
	k.delay, k.held = d, true
	k.mu.Unlock()
}

// flush logs the events kept.
func (k *cloudSink) flush() {
	k.mu.Lock()
	evs, d, held := k.evs, k.delay, k.held
	k.evs = nil
	k.mu.Unlock()
	for _, x := range evs {
		if held {
			x.ev["delay_ms"] = d.Milliseconds()
		}
		x.tel.Log("cloud", x.ev)
	}
}

// cloudLater is cloudResults for a shell run inside an HTTP request: what the run did is kept now,
// and its cloud events carry the request's ua and fp and wait in the request's sink, to be logged
// after the reply's hold. With no sink (a caller outside handle) they are logged at once.
func (s *Server) cloudLater(r *http.Request, a *Adversary, calls []shell.Cloud, changes []*azure.Changes) {
	ua, fp := truncate(r.UserAgent(), 512), s.reqFP(r)
	k, _ := r.Context().Value(cloudSinkKey{}).(*cloudSink)
	s.cloudRun(a, calls, changes, func(ev map[string]any) {
		ev["ua"], ev["fp"] = ua, fp
		if k == nil || !k.add(s.Tel, ev) {
			s.Tel.Log("cloud", ev)
		}
	})
}

// winResultsHTTP is winResults for a run inside an HTTP request: its cloud events go through
// cloudLater.
func (s *Server) winResultsHTTP(r *http.Request, a *Adversary, from string, out *winshell.Out) {
	o := *out
	o.Cloud, o.Azure = nil, nil
	s.winResults(a, from, &o)
	s.cloudLater(r, a, out.Cloud, out.Azure)
}

// applySQLHTTP is applySQL for an injection inside an HTTP request: its cloud events go through
// cloudLater.
func (s *Server) applySQLHTTP(r *http.Request, a *Adversary, res *sqlengine.Result) {
	o := *res
	o.Cloud, o.Azure = nil, nil
	s.applySQL(a, &o)
	s.cloudLater(r, a, res.Cloud, res.Azure)
}
