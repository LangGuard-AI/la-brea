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

// done records the reply's hold d and logs the events kept: for a service that holds its own reply
// (vite, node, MCP, SSH).
func (k *cloudSink) done(d time.Duration) {
	k.hold(d)
	k.flush()
}

// cloudOut is where a run's cloud events go: k, the sink they wait in until the reply's hold, and
// fields (ua, fp), what the request event has of the client. The zero value logs them at once.
type cloudOut struct {
	k      *cloudSink
	fields map[string]any
}

// reqCloud is the cloudOut of a run inside an HTTP request: the request's sink (none outside
// handle), its ua and its fp.
func (s *Server) reqCloud(r *http.Request) cloudOut {
	k, _ := r.Context().Value(cloudSinkKey{}).(*cloudSink)
	return cloudOut{k, map[string]any{"ua": truncate(r.UserAgent(), 512), "fp": s.reqFP(r)}}
}

// cloudTo is cloudResults through o: what the run did is kept now, and its cloud events carry o's
// fields and wait in o's sink, to be logged after the reply's hold. With no sink, or past its cap,
// they are logged at once.
func (s *Server) cloudTo(o cloudOut, a *Adversary, calls []shell.Cloud, changes []*azure.Changes) {
	s.cloudRun(a, calls, changes, func(ev map[string]any) {
		for k, v := range o.fields {
			ev[k] = v
		}
		if o.k == nil || !o.k.add(s.Tel, ev) {
			s.Tel.Log("cloud", ev)
		}
	})
}

// cloudLater is cloudTo for a shell run inside an HTTP request.
func (s *Server) cloudLater(r *http.Request, a *Adversary, calls []shell.Cloud, changes []*azure.Changes) {
	s.cloudTo(s.reqCloud(r), a, calls, changes)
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
	s.applySQLTo(s.reqCloud(r), a, res)
}

// applySQLTo is applySQL with its cloud events through o.
func (s *Server) applySQLTo(o cloudOut, a *Adversary, res *sqlengine.Result) {
	c := *res
	c.Cloud, c.Azure = nil, nil
	s.applySQL(a, &c)
	s.cloudTo(o, a, res.Cloud, res.Azure)
}
