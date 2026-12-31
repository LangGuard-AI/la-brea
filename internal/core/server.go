package core

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"labrea/internal/model"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/sandbox"
	"labrea/internal/shell"
	"labrea/internal/world"
)

type Server struct {
	P       *Persona
	T       *Tracker
	Tel     *Telemetry
	Lim     Limits
	NoDelay bool
	Pool    *sandbox.Pool // parsing engines; nil means plug-ins that need one fail their tests
	Model   *model.Client // fallback for uncovered shell commands, as the flags set it; nil means off. llm() is the one in use
	Push    *FeedPush     // the feed's push to a remote TAXII collection; nil means off
	OTX     *OTX          // the 0-Day check (otx.go): each new adversary's first address looked up in OTX; nil means none
	// SSHHost and SSHPort are the host the SSH listener poses as and its port (-ssh-listen), which
	// the site's .env names; "" when this deployment serves no SSH.
	SSHHost, SSHPort string

	// ModelFile keeps the model settings the admin page saves (modelcfg.go); "" keeps them in memory
	// only. They win over Model.
	ModelFile string

	// track lane
	Store *TrackerStore // the tracker's state across restarts (tracker.jsonl); nil: off

	// the status page's Settings view
	Settings *Settings                                 // the saved settings; nil: the view has none
	Flags    *flag.FlagSet                             // the flags they set, for their help text
	Lure     func(name, host string) (*LureKit, error) // makes a lure kit for this deployment; nil: off
	Restart  func()                                    // ends the process for its supervisor to start again; nil: none

	// PublicURLs gives the base URLs at which this deployment serves host, as a lure kit names them:
	// the site's (https or http, as siteURL in cmd/labrea gives it) and each plug-in service's on its own address
	// (-plugin-listen), by name. Seep bait uses it. nil: the site on http and no service.
	PublicURLs func(host string) (site string, services map[string]string)

	// SeepAdmin is what the status page's seep sites editor needs (admin_seep.go); nil: seep is off.
	SeepAdmin *SeepAdmin

	llmSet  atomic.Pointer[modelSet] // the model client the admin page put in use; nil: Model applies
	llmMu   sync.Mutex               // one change of the model settings at a time
	llmTest sync.Mutex               // one test call from the admin page at a time

	enabled  []*Plugin
	refused  []Refusal // the plug-ins SelfTest refused
	inflight atomic.Int64
	fps      sync.Map     // remote addr -> TLS client fingerprint
	httpN    atomic.Int64 // HTTP connections open on every listener
	ntlmCh   sync.Map     // remote addr -> winrmPending: the NTLM challenge of a WinRM connection's logon
	winrmS   sync.Map     // remote addr -> *winrmSess: a WinRM connection logged on as an administrator
	krbKeys  sync.Map     // etype, salt, password -> Kerberos key (krbKey)
	remcom   sync.Map     // adversary root ID|host -> *remcomHost: the services a session made on a host, PsExec's included
	krbKeyN  atomic.Int64
	replay   sync.Map // authenticator (client, time, host) -> time seen: the acceptors' replay cache
	replayN  atomic.Int64
	tgtOnce  sync.Once
	tgtK     []byte   // this process's krbtgt key: TGTs from before a restart fail, as after a key roll
	sshTries sync.Map // host -> *authTries: the failed ssh logins its listener really received

	// shell lane
	sshOK sshOKs // the last ok ssh logon per address (honeypot_check, sshclass.go)

	// dns lane
	dnsLim *dnsLimit // tests: the UDP DNS limit; nil is newDNSLimit()
	// net lane: the TLS front (tlsfront.go) and the bad-request events (httpsys.go)
	fpsN   atomic.Int64 // entries in fps (storeFP, dropFP)
	tlsLim eventLimit   // one tls_failed, tls_only or bad_request event per address, service and reason a window
	// vb lane: the NemesIIS site's app domain per session (appdomain.go)
	apps appDomains
	// seep lane (seep.go): the sites in use, each site's share of the listener, seep_reject's limit
	seepSites atomic.Pointer[SeepSites]
	seepBy    sync.Map // site name -> *seepState
	seepLim   eventLimit
	seepMu    sync.Mutex // one edit of -seep-sites, or one reload, at a time (ReloadSeep)

	// A world inside the maze is served by a server of its own (worlds.go): top is the root
	// company's, which keeps the state that outlives the world's eviction; nil at the root.
	top    *Server
	worlds *Worlds
	desc   *worldDesc // the world's, nil at the root
}

// root is the root company's server: the one that keeps what every world shares.
func (s *Server) root() *Server {
	if s.top != nil {
		return s.top
	}
	return s
}

// wkey is a key of the root's shared state for this world: the root's keys are as they were.
func (s *Server) wkey(k string) string {
	if id := s.P.world.ID; id != "" {
		return id + "|" + k
	}
	return k
}

// ov is the session's overlay in this world.
func (s *Server) ov(a *Adversary) *world.Overlay {
	if s.top == nil {
		return a.Overlay
	}
	return a.Overlay.World(s.P.world.ID)
}

// authTries is the internet's noise at an ssh listener, which that host's auth.log shows.
// shortcut: kept in memory (the last maxTries), so a restart empties it; persist it if that shows.
type authTries struct {
	sync.Mutex
	l []shell.AuthTry
}

const maxTries = 20000

func (s *Server) tried(host string, t shell.AuthTry) {
	v, _ := s.root().sshTries.LoadOrStore(s.wkey(host), &authTries{})
	at := v.(*authTries)
	at.Lock()
	defer at.Unlock()
	if at.l = append(at.l, t); len(at.l) > maxTries {
		at.l = slices.Clone(at.l[len(at.l)-maxTries/2:])
	}
}

func (s *Server) triesAt(host string) []shell.AuthTry {
	v, ok := s.root().sshTries.Load(s.wkey(host))
	if !ok {
		return nil
	}
	at := v.(*authTries)
	at.Lock()
	defer at.Unlock()
	return slices.Clone(at.l)
}

func NewServer(p *Persona, tel *Telemetry) *Server {
	s := &Server{P: p, T: NewTracker(DefaultBudget, tel), Tel: tel, Lim: DefaultLimits, enabled: slices.Clone(p.plugins)}
	s.worlds = newWorlds(s)
	if p.world != nil {
		s.T.Cluster = p.world.Cluster
	}
	if tel != nil { // every event of an adversary gets its cluster_id, the operator's get operator
		tel.SetAnnotate(s.T.annotate)
	}
	return s
}

// Enabled lists the plug-ins currently serving.
func (s *Server) Enabled() []string {
	var n []string
	for _, p := range s.enabled {
		n = append(n, p.Name)
	}
	return n
}

// Response is what a responder produced, before delay.
type Response struct {
	Status  int
	Header  http.Header
	Body    []byte
	trigger string
	mod     *Module
	sleep   time.Duration                     // extra time the fake backend "took", e.g. pg_sleep
	inMB    float64                           // request payload the backend "processed", weighed like the reply
	own     bool                              // answered on an own-address listener: none of the web server's headers
	chunked bool                              // no Content-Length: the body goes chunked, as a streamed PHP error does
	stream  func(c net.Conn, r *bufio.Reader) // a 101's: serves the upgraded connection after the delay
	// unmatched: no module handled the request (a 404, a POST to a page), so handle reads its body
	// for telemetry and IOCs (unmatched.go)
	unmatched bool
	// api: a static module answered a call it names the method of without reading the body, so
	// handle logs its first apiBodyRead bytes as it does an unmatched body's
	api bool
}

type listenerKey struct{}

// Listener serves one of the core's own-address services (k8s-api, kubelet): only modules that
// name it answer there, with no session cookie and none of the web persona's headers.
func (s *Server) Listener(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handle(w, r.WithContext(context.WithValue(r.Context(), listenerKey{}, name)))
	})
}

func listenerOf(r *http.Request) string {
	l, _ := r.Context().Value(listenerKey{}).(string)
	return l
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handle(w, r) }

func (s *Server) handle(w http.ResponseWriter, r *http.Request) *Adversary {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	fp := "ua:" + r.UserAgent()
	if v, ok := s.fps.Load(r.RemoteAddr); ok {
		fp = "tls:" + v.(string) + "|" + fp
	}
	var tokens []string
	for _, c := range r.Cookies() {
		tokens = append(tokens, c.Value)
	}
	key, sq := fp+"|"+ip, seepOf(r)
	if sq != nil {
		key = sq.fp // its attested client, keyed apart from every direct one
	}
	a, isNew := s.T.Resolve(tokens, key)
	hd := takeHdr(r) // its header names in wire order: HTTP/1.x through the IIS rewriter only (hdrfp.go)
	r, sink := withCloudSink(r)
	defer sink.flush() // the shell runs' cloud events, once the reply's hold is over

	var resp *Response
	lis := listenerOf(r)
	vh := ""
	if lis == "" { // a plug-in's site behind the same gateway: all its own
		if sv := s.vhost(r); sv != nil {
			lis, vh = sv.Name, strings.ToLower(r.Host)
			r = r.WithContext(context.WithValue(r.Context(), listenerKey{}, lis))
		}
	}
	if lis != "" {
		resp = s.route(a, r)
		resp.own = true
		if sv := s.service(lis); sv != nil && len(sv.Headers) > 0 {
			if resp.Header == nil {
				resp.Header = http.Header{}
			}
			for k, v := range sv.Headers {
				if _, ok := resp.Header[k]; !ok {
					resp.Header[k] = []string{v} // as written: the server's own casing
				}
			}
		}
	} else if len(r.RequestURI) > s.P.Server.MaxURL {
		resp = &Response{Status: http.StatusRequestURITooLong, Body: s.P.tooLong, own: true, // HTTP.sys answers it, before IIS
			Header: http.Header{"Content-Type": {"text/html; charset=us-ascii"}, "Server": {"Microsoft-HTTPAPI/2.0"}}}
	} else {
		resp = s.route(a, r)
	}
	if sq != nil && resp.mod != nil { // a module answered: the app serves this reply
		if resp.Header == nil {
			resp.Header = http.Header{}
		}
		resp.Header.Set("Seep-Result", "hit")
	}
	came := a       // the session the request came as: the pages it posts back are its (postedState)
	a = s.T.Root(a) // a responder may have merged this adversary into another
	var body []byte
	var cut bool
	done := r.Context().Done()
	if resp.unmatched || resp.api {
		limit := int64(unmatchedRead)
		if !resp.unmatched {
			limit = apiBodyRead
		}
		body, cut = readBody(r, limit) // no responder read it: at most 8 KiB, within the body's deadline
		if r.Context().Err() != nil {
			// The read's own error (the body's deadline, a closed half) cancelled the request's
			// context. The reply still goes out, as it did when the body was not read; net/http's
			// read of the rest then fails at once (deadlineBody) and the connection closes.
			done = nil
		}
	}
	if bodyFailed(r) {
		// A responder's own read of the body (a login form) hit the deadline, a closed half or a
		// reset: its reply goes out too, where a skipped one would leave net/http's bare 200.
		done = nil
	}
	bodyDone(r) // the responder is done with the body: the delay below holds only the response
	s.T.Reveal(a, resp.Body, []byte(fmt.Sprint(resp.Header)))

	svc := lis
	if svc == "" || sq != nil { // a seep request is its site's web traffic: "seep" never reaches the feed
		svc = "http"
	}
	stage, dp, cost, tech := 0, DelayParams{}, 1.0, []string(nil)
	if m := resp.mod; m != nil {
		stage, tech = s.trigger(a, m.plugin, resp.trigger, svc)
		dp = m.plugin.Delay
		cost = max(m.Cost, 1) + (float64(len(resp.Body))/(1<<20)+resp.inMB)*m.CostPerMB
	}
	cur, n := s.T.Advance(a, stage)
	tplBody := body
	if !resp.unmatched {
		tplBody = nil
	}
	tpl := ""
	if sq == nil { // a seep adversary shows no cluster signal
		tpl = s.tplSignal(a, ip, r.Method, r.RequestURI, tplBody, stage) // the unmatched body only, nil for a matched module
		s.hdrSignal(a, ip, ip, svc, hd)
	}
	// ASP.NET issues its session cookie from pages, never from IIS's static files or error pages.
	// shortcut: a first contact that is static or a 404 is not cookie-bound; bind on the next page once the tracker can say whether it has a token.
	if isNew && lis == "" && !resp.own {
		tok := randToken(24)
		s.T.BindToken(a, tok)
		resp.Header.Add("Set-Cookie", s.P.Server.Cookie+"="+tok+aspCookie)
	}

	s.root().inflight.Add(1)
	defer s.root().inflight.Add(-1)
	var d, dd time.Duration // the whole wait; dd, the scheduler's part of it
	if !s.NoDelay {
		dd = Delay(dp, cur, n, cost, Load(s.root().inflight.Load()), rand.Float64(), s.Lim)
		d = min(dd+resp.sleep, time.Duration(s.Lim.DMax*float64(time.Second)))
	}
	sink.hold(d)
	ev := map[string]any{
		"adversary": a.ID, "ip": ip, "fp": fp, "ua": truncate(r.UserAgent(), 512), "method": r.Method, "uri": truncate(r.RequestURI, 32<<10),
		"status": resp.Status, "trigger": resp.trigger, "listener": lis, "stage": cur, "step": n, "delay_ms": d.Milliseconds(),
	}
	hd.fields(ev)
	if vh != "" {
		ev["vhost"] = truncate(vh, 256)
	}
	if sq != nil {
		ev["seep"], ev["rid"] = sq.site.name, sq.rid
		if sq.raw != "" && sq.raw != r.RequestURI {
			ev["raw_uri"] = truncate(sq.raw, 32<<10)
		}
	}
	if m := resp.mod; m != nil {
		ev["module"] = m.plugin.Name + "/" + m.Name // modules share triggers (vcenter.page)
	}
	if len(tech) > 0 {
		ev["attack"] = tech
	}
	cveField(ev, s.cveShown(a, resp.mod, tech))
	if sq == nil { // a seep request's client port is not attested, and its listener is the private one
		connFields(ev, r)
	}
	s.T.asFields(ev, ip)
	if tpl != "" {
		ev["tpl"] = tpl
	}
	if resp.unmatched || resp.api {
		s.unmatched(a, svc, r.URL.RawQuery, body, r.ContentLength, cut, ev)
	}
	if lis == "" {
		s.postedState(came, r, body, cut, ev)
	}
	out := resp.Body
	if r.Method == http.MethodHead { // net/http sends no body
		out = nil
	}
	// shortcut: logged before Admit, so a request it drops still shows the reply it would have got.
	ev[replyKey] = httpReply(resp.Status, resp.Header, replyHead(out), len(out))
	s.Tel.Log("request", ev)
	s.T.See("ip", ip, svc, a.ID, ip, "", "")
	s.T.See("ua", r.UserAgent(), svc, a.ID, ip, "", "")
	if sq != nil && !s.seepServes(sq.site.name) { // its site was removed while it ran: withdraw what it recorded
		s.T.IOC.DropSeep(s.seepServes)
	}

	h, release, ok := s.T.Admit(a, len(resp.Body), done)
	if !ok {
		select {
		case <-h.kill:
			panic(http.ErrAbortHandler) // over budget: close the connection like an overloaded server
		default:
			return a // client went away while queued
		}
	}
	defer release()
	// the time the delay really held it: less if the client leaves or the request is killed (a
	// deferred call runs on that panic too), and never the run time of its own command (resp.sleep:
	// a real server takes that too)
	var waited time.Duration
	defer func() { s.T.Slowed(a, min(waited, dd)) }()
	s.write(w, done, h, resp, d, &waited)
	return a
}

// write holds most of the delay before the first byte, then drip-feeds the body
// over the rest so the connection stays open (design: Progressive slowdown). It adds the time it
// actually waited to waited. done ends the wait: the client went away.
func (s *Server) write(w http.ResponseWriter, done <-chan struct{}, h *held, resp *Response, d time.Duration, waited *time.Duration) {
	wait := func(d time.Duration) bool {
		if d <= 0 {
			return true
		}
		t0 := time.Now()
		defer func() { *waited += time.Since(t0) }()
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-h.kill:
			panic(http.ErrAbortHandler)
		case <-done:
			return false
		}
	}
	if resp.stream != nil {
		if !wait(d) {
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n")
		resp.Header.Write(c)
		io.WriteString(c, "\r\n")
		resp.stream(c, brw.Reader)
		return
	}
	hd := w.Header()
	for k, v := range s.P.Server.Headers {
		if !resp.own {
			hd[k] = []string{v} // direct assignment keeps the persona's casing (X-AspNet-Version)
		}
	}
	for k, v := range resp.Header {
		hd[k] = v
	}
	if !resp.chunked {
		hd.Set("Content-Length", strconv.Itoa(len(resp.Body)))
	}
	first := s.firstWait(d)
	if !wait(first) {
		return
	}
	w.WriteHeader(resp.Status)
	rc := http.NewResponseController(w)
	if resp.chunked {
		rc.Flush() // committed before the body: net/http would give a short one a Content-Length
	}
	body := resp.Body
	chunk := max(256, len(body)/32)
	parts := (len(body) + chunk - 1) / chunk
	for len(body) > 0 {
		c := min(chunk, len(body))
		if _, err := w.Write(body[:c]); err != nil {
			return
		}
		rc.Flush()
		body = body[c:]
		if len(body) > 0 && !wait((d-first)/time.Duration(parts)) {
			return
		}
	}
}

// firstWait is the part of the delay d that write holds before the first byte: 60% of it, or all
// of it when 60% is under the configured floor (d under floor/0.6), so no reply starts sooner.
func (s *Server) firstWait(d time.Duration) time.Duration {
	if first := d * 6 / 10; first >= s.Lim.Floor() {
		return first
	}
	return d
}

func (s *Server) route(a *Adversary, r *http.Request) *Response {
	path, lis := r.URL.Path, listenerOf(r)
	if s.P.Server.CaseInsensitive && lis == "" {
		path = strings.ToLower(path)
	}
	if lis == "" { // vb lane: any request to the site keeps the session's app pool alive (appdomain.go)
		defer s.appTouch(a, time.Now())
	}
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Match.Listener == lis && m.matches(r.Method, path) {
				resp := s.respond(m, a, r)
				if !stateKinds[m.Respond.Kind] {
					return resp // an uploaded file or a shell's output: the attacker's bytes, as they are
				}
				return s.signState(a, r, resp)
			}
		}
	}
	if sv := s.service(lis); sv != nil && sv.notFound != nil {
		return &Response{Status: 404, Header: html(), Body: sv.notFound, unmatched: true}
	}
	if lis == "seep" { // a logon POST no module took: the credential sink (seepenv.go)
		if resp := s.seepSink(a, r); resp != nil {
			return resp
		}
	}
	if lis != "" {
		return coreMiss()
	}
	if b, ok := s.P.pages[path]; ok {
		if resp := s.verbReply(r, !static(path)); resp != nil { // a verb its handler does not take (iisverb.go)
			return resp
		}
		post := notGet(r) // a page reads no form: a POST's body is read for telemetry
		if static(path) {
			ctype := "text/css"
			switch {
			case strings.HasSuffix(path, ".js"):
				ctype = "application/javascript" // IIS 10's mapping
			case strings.HasSuffix(path, ".txt"):
				ctype = "text/plain"
			}
			return &Response{Status: 200, Header: s.staticHeader(ctype, s.P.static[strings.ToLower(path)]), Body: b, own: true, unmatched: post}
		}
		return s.signState(a, r, &Response{Status: 200, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: b, unmatched: post})
	}
	if resp := s.folder(a, r, path); resp != nil { // a folder the site has (iissite.go)
		return resp
	}
	if resp := s.favicon(r, path); resp != nil {
		return resp
	}
	return &Response{Status: 404, Header: s.iisNative(html()), Body: s.P.notFound, own: true, unmatched: true}
}

func html() http.Header { return http.Header{"Content-Type": {"text/html"}} }

// aspCookie is how ASP.NET 4.8 ends its session and forms cookies.
const aspCookie = "; path=/; HttpOnly; SameSite=Lax"

// iisNative adds the persona's server headers that IIS itself writes (not ASP.NET's), for a response
// IIS answers without the managed pipeline: static files and its own error pages.
func (s *Server) iisNative(h http.Header) http.Header {
	for k, v := range s.P.Server.Headers {
		if k != "X-AspNet-Version" && k != "Cache-Control" && k != "X-AspNetMvc-Version" {
			h[k] = []string{v}
		}
	}
	return h
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// TLSConfig records each client hello's JA4 fingerprint for the session tracker and telemetry.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{GetConfigForClient: s.helloCapture}
}

// grease says v is a GREASE value (RFC 8701), which JA4 leaves out.
func grease(v uint16) bool { return v&0x0f0f == 0x0a0a }

// helloFP is the JA4 fingerprint (FoxIO's JA4, TCP) of a client hello.
func helloFP(h *tls.ClientHelloInfo) string {
	hexList := func(vs []uint16) string {
		parts := make([]string, len(vs))
		for i, v := range vs {
			parts[i] = fmt.Sprintf("%04x", v)
		}
		return strings.Join(parts, ",")
	}
	hash12 := func(s string) string {
		if s == "" {
			return "000000000000"
		}
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])[:12]
	}
	ver := uint16(0)
	for _, v := range h.SupportedVersions {
		if !grease(v) && v > ver {
			ver = v
		}
	}
	version := map[uint16]string{tls.VersionTLS13: "13", tls.VersionTLS12: "12", tls.VersionTLS11: "11", tls.VersionTLS10: "10"}[ver]
	switch {
	case len(h.SupportedVersions) == 0:
		// Go fills the list from the legacy version when the extension is absent; it is empty only
		// for a hello below TLS 1.0
		version = "s3"
	case version == "":
		version = "00"
	}
	cs := slices.DeleteFunc(slices.Clone(h.CipherSuites), grease)
	ext := slices.DeleteFunc(slices.Clone(h.Extensions), grease)
	sni := "i"
	if slices.Contains(ext, 0) {
		sni = "d"
	}
	alpn := "00"
	if len(h.SupportedProtos) > 0 && h.SupportedProtos[0] != "" {
		p := h.SupportedProtos[0]
		if !asciiAlnum(p[0]) || !asciiAlnum(p[len(p)-1]) { // FoxIO: then the first and last characters of its hex form
			p = hex.EncodeToString([]byte(p))
		}
		alpn = string(p[0]) + string(p[len(p)-1])
	}
	slices.Sort(cs)
	var sorted []uint16
	for _, e := range ext {
		if e != 0 && e != 0x10 { // SNI and ALPN are counted but not hashed
			sorted = append(sorted, e)
		}
	}
	slices.Sort(sorted)
	c := hexList(sorted)
	var sigs []uint16
	for _, sc := range h.SignatureSchemes {
		if !grease(uint16(sc)) {
			sigs = append(sigs, uint16(sc))
		}
	}
	if len(sigs) > 0 && c != "" {
		c += "_" + hexList(sigs)
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", version, sni, min(len(cs), 99), min(len(ext), 99), alpn, hash12(hexList(cs)), hash12(c))
}

func asciiAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// MaxHTTPConns caps HTTP connections open at once across the HTTP listeners. Past it a new
// connection is closed, as a flooded server refuses (the raw listeners have serve's 512 slots).
const MaxHTTPConns = 1024

// HTTPBodyTimeout bounds how long a client may take to send a request body. The server's own
// ReadTimeout can't be used: once it passes it cancels the request, which ends held responses.
var HTTPBodyTimeout = 60 * time.Second

func (s *Server) ConnState(c net.Conn, st http.ConnState) {
	switch st {
	case http.StateNew:
		if s.httpN.Add(1) > MaxHTTPConns {
			if hc := helloOf(c); hc != nil {
				hc.active.Store(true) // refused, not a certificate grab
			}
			refuseFull(c) // in the accept loop: closed by a timer once the floor has passed
		}
	case http.StateActive: // a request's first bytes came in (HTTP/1.x), or a stream opened (HTTP/2)
		if hc := helloOf(c); hc != nil {
			hc.active.Store(true)
		}
	case http.StateClosed, http.StateHijacked:
		s.httpN.Add(-1)
		s.dropFP(c.RemoteAddr().String())
		s.ntlmCh.Delete(c.RemoteAddr().String())
		s.winrmS.Delete(c.RemoteAddr().String())
		if st == http.StateClosed {
			s.tlsOnly(c)
		}
	}
}

// MaxBodyBytes bounds the request bodies over smallBody being worked on at once, process-wide. An
// upload is read, parsed and handed to the sandbox in memory, several times its size, so many
// uploads at once (one per rotated identity) fill memory although little of each is kept. Past it
// a request waits for room, as an overloaded server is slow; the room comes back once the
// responder is done with the body, before the response is held for its delay. An urlencoded body
// takes three times its size: the body, its text and the values decoded from it (addParams) are
// held at once while the responder works, which for a percent-encoded base64 upload is all three.
// The sandbox call's own copies of a request (the line being encoded and sent) are not counted
// here: sandbox.MaxLineBytes bounds them process-wide (192 MiB), and a line too long to send is
// refused before it is built (sandbox.MaxLine).
var MaxBodyBytes int64 = 32 << 20

const (
	smallBody   = 64 << 10
	unsizedBody = 10 << 20 // a chunked body: counted as the largest upload a page takes
)

var bodies = struct {
	sync.Mutex
	used int64
	wake chan struct{}
}{wake: make(chan struct{})}

// takeBody reserves n bytes of MaxBodyBytes, waiting for room until done. One body alone always fits.
func takeBody(n int64, done <-chan struct{}) bool {
	for {
		bodies.Lock()
		if bodies.used == 0 || bodies.used+n <= MaxBodyBytes {
			bodies.used += n
			bodies.Unlock()
			return true
		}
		w := bodies.wake
		bodies.Unlock()
		select {
		case <-w:
		case <-done:
			return false
		}
	}
}

func giveBody(n int64) {
	bodies.Lock()
	bodies.used -= n
	close(bodies.wake)
	bodies.wake = make(chan struct{})
	bodies.Unlock()
}

type bodyDoneKey struct{}

// bodyDone gives back the request's room in MaxBodyBytes: its responder is done with the body.
func bodyDone(r *http.Request) {
	if f, ok := r.Context().Value(bodyDoneKey{}).(func()); ok {
		f()
	}
}

// BodyDeadline gives a request body HTTPBodyTimeout to arrive, then clears the deadline once the
// body is read, so a held response is never cut by it. A request without a body gets none: its
// connection's background read has already started. A body over smallBody also waits for room
// in MaxBodyBytes.
func BodyDeadline(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = withTLSState(r) // the TLS front's connection, which a wrapper hid from net/http (httpsys.go)
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
			h.ServeHTTP(w, r)
			return
		}
		if n := r.ContentLength; n < 0 || n > smallBody {
			if n < 0 {
				n = unsizedBody
			}
			n = min(n, MaxBodyBytes)
			if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" {
				n = min(3*n, MaxBodyBytes) // its text and the parsed form are held beside it (MaxBodyBytes)
			}
			if !takeBody(n, r.Context().Done()) {
				return // the client went away while waiting
			}
			var once sync.Once
			done := func() { once.Do(func() { giveBody(n) }) }
			defer done()
			r = r.WithContext(context.WithValue(r.Context(), bodyDoneKey{}, done))
		}
		rc := http.NewResponseController(w)
		if rc.SetReadDeadline(time.Now().Add(HTTPBodyTimeout)) == nil {
			b := &deadlineBody{ReadCloser: r.Body, rc: rc}
			r = r.WithContext(context.WithValue(r.Context(), deadlineBodyKey{}, b)) // a responder may wrap r.Body
			r.Body = b
		}
		h.ServeHTTP(w, r)
	})
}

type deadlineBodyKey struct{}

type deadlineBody struct {
	io.ReadCloser
	rc     *http.ResponseController
	done   bool
	failed bool // the read stopped short of the body's end (its deadline, a closed half, a reset): that cancelled the request's context
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !b.done { // EOF, or a limit hit: the body is over
		b.done = true
		b.failed = !errors.Is(err, io.EOF)
		// After a timeout the deadline stays past: net/http's read of the rest of the body, once
		// the handler is done, then fails at once and the connection closes, where with no
		// deadline it would wait for the client for ever.
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			b.rc.SetReadDeadline(time.Time{})
		}
	}
	return n, err
}

// bodyFailed says the request's body read stopped short of its end (BodyDeadline): its deadline,
// a closed half or a reset. The request's context is then cancelled, but the client may still
// wait for the reply.
func bodyFailed(r *http.Request) bool {
	b, ok := r.Context().Value(deadlineBodyKey{}).(*deadlineBody)
	return ok && b.failed
}
