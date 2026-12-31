package core

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// Headers injected code may not set: they would let it split, redirect or poison the reply.
var reservedHeaders = map[string]bool{"set-cookie": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"location": true, "content-encoding": true, "content-type": true, "server": true, "date": true, "trailer": true, "upgrade": true}

// reservedHeader also refuses the headers a proxy in front acts on: it would serve a file of its
// own host (X-Accel-Redirect, X-Sendfile, X-LiteSpeed-Location) or change how it sends the reply.
func reservedHeader(name string) bool {
	n := strings.ToLower(name)
	return reservedHeaders[n] || strings.HasPrefix(n, "x-accel-") || strings.HasPrefix(n, "x-sendfile") || strings.HasPrefix(n, "x-litespeed-")
}

// A NemesIIS request's body: loaders post their next stage there, which the injected code reads
// (Request.BinaryRead, Request.Form) and loads (Assembly.Load).
const (
	nemesiisRead    = 10 << 20 // body bytes read at most: the largest maxRequestLength a persona sets (10240 KB)
	nemesiisText    = 64 << 10 // body text given to the engine and to text intel
	aspMaxRequestKB = 4096     // ASP.NET's httpRuntime maxRequestLength when web.config sets none
	iisMaxContent   = 30000000 // IIS request filtering's maxAllowedContentLength when web.config sets none
)

// readNemesiisBody reads up to max bytes of a request's body, whatever its method and type, never
// past its Content-Length, within the read deadline its listener set (BodyDeadline). declared is
// Content-Length, -1 when unsized; cut says bytes were left (an unsized body that the read did not
// see end counts as cut); long says the body is longer than max (its Content-Length, or more bytes
// came). A client that expects 100-continue gets the interim reply now, as IIS sends it when the
// page reads the body; the floor holds it like any reply.
func readNemesiisBody(r *http.Request, max int64) (body []byte, declared int64, cut, long bool) {
	declared = r.ContentLength
	if r.Body == nil || r.Body == http.NoBody || declared == 0 {
		return nil, 0, false, false
	}
	if declared > 0 {
		buf := make([]byte, min(declared, max)) // the listener reserved this much (BodyDeadline)
		k, _ := io.ReadFull(r.Body, buf)
		return buf[:k], declared, declared > int64(k), declared > max
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if int64(len(body)) > max {
		return body[:max], declared, true, true
	}
	return body, declared, err != nil, false
}

// reMaxRequest finds httpRuntime's maxRequestLength (KB) in a web.config, once reXMLComment has
// taken out its comments.
var (
	reMaxRequest = regexp.MustCompile(`(?is)<httpRuntime\b[^>]*?\bmaxRequestLength\s*=\s*["']\s*(\d{1,7})\s*["']`)
	reXMLComment = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// maxRequest is the site's httpRuntime maxRequestLength in bytes, as the web.config in its folder
// root sets it in the world: ASP.NET's 4096 KB when it sets none, or a value ASP.NET refuses (over
// 2097151 KB).
// shortcut: the world's web.config, not the session's copy: a web.config the session wrote does not change it.
func (s *Server) maxRequest(root string) int64 {
	kb := int64(aspMaxRequestKB)
	w := s.P.world
	h := w.WinHost(w.Web.Host)
	if h == nil {
		return kb << 10
	}
	name := cmp.Or(strings.TrimSuffix(root, `\`), `C:\inetpub\wwwroot`) + `\web.config`
	cfg, ok := h.Files[name]
	if !ok {
		for p, d := range h.Files {
			if strings.EqualFold(p, name) {
				cfg = d
				break
			}
		}
	}
	if m := reMaxRequest.FindStringSubmatch(reXMLComment.ReplaceAllString(cfg, "")); m != nil {
		if v, err := strconv.ParseInt(m[1], 10, 64); err == nil && v <= 2097151 {
			kb = v
		}
	}
	return kb << 10
}

// nemBody is what is kept of a NemesIIS request's body once read: never its bytes.
type nemBody struct {
	declared int64      // Content-Length, -1 when unsized
	read     int        // bytes read
	cut      bool       // bytes were left unread
	sum      string     // SHA-256 of the bytes read
	exe      *shell.Exe // the sandbox's inspection, for a program
	tool     string     // the tool profile the bytes match
	text     string     // the first nemesiisText bytes, for text
	pes      []nemProg  // the programs its base64 holds (nemdecode.go)
}

// nemesiisBody inspects a body read: hashed here, its type read in the sandbox, as a drop is. Nil
// when no body was declared or sent.
func (s *Server) nemesiisBody(a *Adversary, body []byte, declared int64, cut bool) *nemBody {
	if declared == 0 && len(body) == 0 {
		return nil
	}
	sum := sha256.Sum256(body)
	nb := &nemBody{declared: declared, read: len(body), cut: cut, sum: hex.EncodeToString(sum[:]), text: bodyText(body)}
	if len(body) > 0 {
		info := s.fileInfo(a, "body", body)
		nb.exe, nb.tool = info.Exe, info.Tool
		nb.pes = s.nemesiisPEs(a, body, cut)
	}
	return nb
}

// bodyText is the start of a body that is text: valid UTF-8 (a character cut at the end aside)
// with no NUL anywhere, at most nemesiisText bytes.
func bodyText(body []byte) string {
	if len(body) == 0 || bytes.IndexByte(body, 0) >= 0 {
		return ""
	}
	t := body[:min(len(body), nemesiisText)]
	for i := 0; i < utf8.UTFMax-1 && len(t) > 0 && !utf8.Valid(t); i++ {
		t = t[:len(t)-1]
	}
	if !utf8.Valid(t) {
		return ""
	}
	return string(t)
}

// bodyKind is the engine's name for what a body is: a .NET assembly, another program, a script,
// or "" for data.
func bodyKind(exe *shell.Exe) string {
	switch {
	case exe == nil:
		return ""
	case exe.Kind == "pe" && exe.DotNet:
		return "dotnet"
	}
	return exe.Kind
}

// fields adds the body to a nemesiis event: body_len (declared, -1 when unsized, and read),
// body_sha256 of the bytes read, body_truncated, body_kind for a program, decoded for the programs
// its base64 holds, and body for text, cleaned and cut at 16 KiB, with logged_truncated (a
// program's base64 shows as its hash, and a body that is one program's base64 is not shown).
func (nb *nemBody) fields(ev map[string]any) {
	if nb == nil {
		return
	}
	ev["body_len"] = map[string]int64{"declared": nb.declared, "read": int64(nb.read)}
	ev["body_sha256"] = nb.sum
	ev["body_truncated"] = nb.cut
	if nb.exe != nil {
		ev["body_kind"] = map[string]any{"kind": nb.exe.Kind, "arch": nb.exe.Arch, "dotnet": nb.exe.DotNet}
	}
	if d := nb.decoded(); d != nil {
		ev["decoded"] = d
	}
	if nb.text != "" && !nb.wholePE() {
		ev["body"], ev["logged_truncated"] = loggedText(nb.shownText())
	}
}

// loads is the nemesiis event's record of the code's Assembly.Load calls: where the bytes came
// from, their size, SHA-256 and kind, whether the load succeeded, and the HttpRuntime.Cache key
// that held them (cache), for bytes an earlier request stored.
func (nb *nemBody) loads(ls []winshell.Load) []map[string]any {
	var out []map[string]any
	for _, l := range ls[:min(len(ls), winshell.LoadsMax)] {
		ev := map[string]any{"source": l.Source, "size": l.Size, "ok": l.OK}
		switch {
		case l.Source == "body" && l.Cache == "" && nb != nil: // this request's body
			ev["sha256"] = nb.sum
			if nb.exe != nil {
				ev["kind"], ev["dotnet"] = nb.exe.Kind, nb.exe.DotNet
			}
		case sha256Hex.MatchString(l.SHA256):
			ev["sha256"] = l.SHA256
			if l.Exe != nil {
				ev["kind"], ev["dotnet"] = l.Exe.Kind, l.Exe.DotNet
			}
		}
		if l.Cache != "" {
			ev["cache"] = clean(l.Cache, nemesiisNameMax)
		}
		out = append(out, ev)
	}
	return out
}

// nemesiisNameMax bounds a cache key or input name in an event: the engine keeps keys up to 1 KiB.
const nemesiisNameMax = 256

// nemesiisInputMax bounds an input's value in an event: enough to show a command or a key.
const nemesiisInputMax = 512

// inputs is the nemesiis event's record of the request values the code read: "source:name" (a
// header, query or form field, cookie, or param when Request("x") found it nowhere) -> the value,
// cleaned and cut at nemesiisInputMax. A value logged here may be a password: it is not masked.
func inputs(req *winshell.InjectRequest, in []winshell.Input) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, i := range in[:min(len(in), winshell.InputsMax)] {
		src := map[string]map[string]string{"header": req.Headers, "query": req.Query, "form": req.Form, "cookie": req.Cookies}[i.Source]
		name := strings.ToLower(i.Name)
		out[clean(i.Source+":"+name, nemesiisNameMax)] = clean(src[name], nemesiisInputMax)
	}
	return out
}

// inputIntel gives the header and cookie values the code read to text intel, as one text: the
// query and form are read whole already (nemesiisIntel).
func (s *Server) inputIntel(a *Adversary, service string, req *winshell.InjectRequest, in []winshell.Input) {
	var vals []string
	for _, i := range in[:min(len(in), winshell.InputsMax)] {
		src := map[string]map[string]string{"header": req.Headers, "cookie": req.Cookies}[i.Source]
		if v := src[strings.ToLower(i.Name)]; v != "" {
			vals = append(vals, v)
		}
	}
	if len(vals) > 0 {
		s.textIntel(a, service, "input", strings.Join(vals, "\n"), false)
	}
}

// invokes is the nemesiis event's record of the calls the code made on loaded assemblies (none ran).
func invokes(in []winshell.Invoke) []map[string]any {
	var out []map[string]any
	for _, v := range in[:min(len(in), winshell.InvokesMax)] {
		ev := map[string]any{"call": clean(v.Call, nemesiisNameMax)}
		if sha256Hex.MatchString(v.SHA256) {
			ev["sha256"] = v.SHA256
		}
		out = append(out, ev)
	}
	return out
}

// mb is the body's size in MiB, which the reply's cost weighs.
func (nb *nemBody) mb() float64 {
	if nb == nil {
		return 0
	}
	return float64(nb.read) / (1 << 20)
}

// winInterp is a Windows command interpreter, or a program that runs or fetches code, at the start
// of a command line.
var winInterp = regexp.MustCompile(`(?i)^(cmd|powershell|pwsh|certutil|bitsadmin|mshta|rundll32|regsvr32)(\.exe)?(\s|$)`)

// winCommandText reports whether a body's text, or the first layer it carries encoded, is a Windows
// command line: only then are ATT&CK techniques read from it. Nothing runs it.
func winCommandText(text string) bool {
	if winInterp.MatchString(strings.TrimSpace(text)) {
		return true
	}
	l := shell.DecodeLayers(text, 1)
	return len(l) > 0 && winInterp.MatchString(strings.TrimSpace(l[0]))
}

// nemesiisBodyIntel gives a body's indicators to the feed's store: a program's hash and the
// addresses in its strings, a text's addresses and the layers it carries encoded (payload_decoded).
// For a text that is a Windows command line it returns the ATT&CK techniques the command shows,
// when cmd is set (the code ran).
func (s *Server) nemesiisBodyIntel(a *Adversary, service string, nb *nemBody, cmd bool) []string {
	if nb == nil {
		return nil
	}
	// the hash of a part of a program (a body cut short) matches no sample: not a file IOC, but the
	// addresses in the part's strings are
	if sum := nb.sum; nb.exe != nil {
		if nb.cut {
			sum = ""
		}
		s.payloadIOCs(a, "nemesiis body", sum, nb.tool, nb.exe, nil)
	}
	for _, p := range nb.pes { // a program sent as base64: the decoded bytes' hash, as a load's
		sum := p.sum
		if p.cut {
			sum = ""
		}
		s.payloadIOCs(a, "nemesiis decoded", sum, p.tool, p.exe, nil)
	}
	if nb.text == "" {
		return nil
	}
	return s.textIntel(a, service, "body", nb.text, cmd && winCommandText(nb.text))
}

// vbinject answers NemesIIS requests: the sandboxed engine reads the VB.NET the path carries and
// emulates its effects (headers, output, commands, file writes). No code is compiled or run.
// shortcut: replies are hand-made until lab recordings exist, which is why the plug-in ships disabled.
func (s *Server) vbinject(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	a = s.T.Root(a)
	w := s.P.world
	req := winshell.InjectRequest{Path: r.URL.Path, Tools: s.tools(), Headers: map[string]string{}, Query: map[string]string{},
		Form: map[string]string{}, Cookies: map[string]string{}}
	for k, v := range r.Header { // bounded by the listener's MaxHeaderBytes
		req.Headers[strings.ToLower(k)] = v[0]
	}
	addParams(req.Query, r.URL.RawQuery)
	if s.P.Identity != nil {
		req.Root = s.P.Identity.WebRoot
	}
	// IIS request filtering refuses a body declared longer than maxAllowedContentLength before any
	// page or ASP.NET sees it: 404.13 with IIS's not-found page, no byte read, no engine run, and the
	// app domain untouched (a recycle is told by the next request). An unsized body is not checked.
	// shortcut: IIS's default limit only; a web.config requestLimits is not read (no persona sets one).
	if r.ContentLength > iisMaxContent {
		s.Tel.Log("nemesiis", map[string]any{"adversary": a.ID, "path": truncate(r.URL.Path, 4096), "error": "404.13",
			"body_len": map[string]int64{"declared": r.ContentLength}})
		return out(404, "probe", s.P.notFound, "text/html")
	}
	// ASP.NET refuses a body over the site's maxRequestLength: HttpException "Maximum request
	// length exceeded." and the runtime error page. A body within it fills Request.Form whole.
	// shortcut: a site whose limit is over nemesiisRead (no persona's is) refuses a body between
	// the two as well, as the bytes past the read are not seen (form_skipped "read_cap").
	limit := s.maxRequest(req.Root)
	body, declared, cut, long := readNemesiisBody(r, min(limit, nemesiisRead))
	tooLarge := ""
	switch {
	case declared > limit || long && limit <= nemesiisRead:
		tooLarge = "over_limit"
	case long:
		tooLarge = "read_cap"
	}
	formSkipped := "" // why an urlencoded body is not in Request.Form
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" {
		switch {
		case tooLarge != "":
			formSkipped = tooLarge
		case cut: // the body ended early: the page never gets a whole form
			formSkipped = "cut"
		default:
			addParams(req.Form, string(body))
		}
	}
	nb := s.nemesiisBody(a, body, declared, cut)
	if nb != nil {
		req.Body = &winshell.InjectBody{Length: max(declared, 0), Read: nb.read, Kind: bodyKind(nb.exe), Text: nb.text, SHA256: nb.sum, Exe: nb.exe}
	}
	// The body's room in MaxBodyBytes stays taken while the form is held and the engine runs: the
	// server gives it back once this returns, before the reply is held (ServeHTTP).
	// shortcut: it also stays taken while fetch and the model fallback wait, as the form is kept for
	// the run after them, so other bodies over smallBody wait that long too (a big form takes up to
	// three times its size, BodyDeadline).
	req.Headers["host"] = r.Host // Go keeps Host out of r.Header; IIS gives it as HTTP_HOST
	// Cookies as ASP.NET reads them: split at ';', cut at the first '=', the value as sent (Go's
	// parser drops a value with a backslash or a quote), the first of a name.
	for _, h := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(h, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				if _, set := req.Cookies[k]; !set {
					req.Cookies[k] = v
				}
			}
		}
	}
	req.Vars = s.iisVars(r, req.Root)
	appKey, now := s.appKey(a, strings.ToLower(w.Web.Host)), time.Now()
	var recycled bool
	req.App, recycled = s.appView(appKey, now, rs.idle)
	// appView cleared the recycle, so the first event this request logs says it: a nemesiis event
	// (404, refused body or injected) or an engine error.
	recycle := func(ev map[string]any) {
		if recycled { // the app pool had recycled: the cache was empty and Shared Sub New ran again
			ev["recycled"], recycled = true, false
		}
	}
	// mark adds to a nemesiis event what each of this request's events says: the body and a form
	// left out.
	mark := func(ev map[string]any) {
		nb.fields(ev)
		if formSkipped != "" {
			ev["form_skipped"] = formSkipped
		}
		recycle(ev)
	}
	run := func() (winshell.InjectResponse, bool) {
		var res winshell.InjectResponse
		if s.Pool == nil {
			return res, false
		}
		req.Host = s.winRunView(a, w.Web.Host)
		if err := s.Pool.Call("vbinject", req, &res); err != nil {
			ev := map[string]any{"adversary": a.ID, "engine": "vbinject", "err": err.Error()}
			recycle(ev)
			s.Tel.Log("engine_error", ev)
			return res, false
		}
		return res, true
	}
	res, ok := run()
	service := cmp.Or(listenerOf(r), "http")
	if tooLarge != "" {
		// ASP.NET checks the length before any page runs (missing pages too), so nothing the code
		// did is kept: the engine ran only to log the code. The bytes read are still inspected,
		// also when the engine failed (its engine_error says so, and the event has no signs or code).
		// shortcut: ASP.NET refuses an unsized body only when the page reads it; here always.
		ev := map[string]any{"adversary": a.ID, "path": truncate(r.URL.Path, 4096), "error": "Maximum request length exceeded."}
		outcome := "probe"
		if ok {
			ev["signs"], ev["injected"] = res.Signs, res.Injected
		}
		if ok && res.Injected {
			outcome, ev["code"] = "inject", truncate(res.Code, 4096)
			s.textIntel(a, service, "code", res.Code, false)
		}
		mark(ev)
		s.Tel.Log("nemesiis", ev)
		s.nemesiisBodyIntel(a, service, nb, false)
		resp := out(500, outcome, rs.errorPage, "text/html; charset=utf-8")
		resp.inMB = nb.mb()
		return resp
	}
	if !ok {
		return out(500, "probe", rs.errorPage, "text/html; charset=utf-8")
	}
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, w.Web.Host, s.P.world.WinHost(w.Web.Host).Addr, res.Fetch) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, w.Web.Host, res.Uncovered, s.winModel(a, w.Web.Host, winshell.HTTPConn(req.Vars))) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if !res.Injected {
		ev := map[string]any{"adversary": a.ID, "signs": res.Signs, "injected": false, "path": truncate(r.URL.Path, 4096)}
		mark(ev)
		s.Tel.Log("nemesiis", ev)
		s.nemesiisBodyIntel(a, service, nb, false)
		resp := out(404, "probe", s.P.notFound, "text/html")
		resp.inMB = nb.mb()
		return resp
	}
	s.ov(a).PutFiles(w.Web.Host, res.Changes)
	if res.App != nil {
		s.appApply(appKey, now, rs.idle, res.App)
	}
	s.payloads(a, w.Web.Host, "windows", res.Changes, res.Runs)
	s.winResultsHTTP(r, a, w.Web.Host, &res.Out)
	outcome := "inject"
	for _, e := range res.Events {
		if e.Kind == "process" && strings.HasSuffix(e.Image, `\cmd.exe`) {
			outcome = "command"
		}
	}
	if res.Class != "" {
		outcome = res.Class
	}
	tech := s.nemesiisIntel(a, m.plugin, m.trigger(outcome), service, &req, &res, nb)
	s.inputIntel(a, service, &req, res.Inputs)
	ev := map[string]any{"adversary": a.ID, "signs": res.Signs, "injected": true, "code": truncate(res.Code, 4096),
		"unparsed": res.Unparsed, "targets": res.Targets, "uncovered": logUnits(res.Uncovered), "class": res.Class, "sleep": res.Sleep,
		"cached": res.Cached, "error": truncate(res.Error, 4096), "attack": tech}
	// The engine caps targets, uncovered units and events for the whole request (winshell's
	// outcap.go: about 1.2 MiB of them at most); dropped counts what it left out.
	if res.Dropped > 0 {
		ev["dropped"] = res.Dropped
	}
	mark(ev)
	if loads := nb.loads(res.Loads); len(loads) > 0 {
		ev["loads"] = loads
	}
	if in := inputs(&req, res.Inputs); len(in) > 0 {
		ev["inputs"] = in
	}
	if inv := invokes(res.Invokes); len(inv) > 0 {
		ev["invokes"] = inv
	}
	ev[replyKey] = outReply(res.Body, "", 0) // the page the code wrote
	if res.Error != "" {                     // the server's error page, as below
		ev[replyKey] = httpReply(500, htmlHeader, replyHead(rs.errorPage), len(rs.errorPage))
	}
	s.Tel.Log("nemesiis", ev)
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": w.Web.Host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	if res.Error != "" { // a compile error or an exception the page did not catch
		resp := out(500, outcome, rs.errorPage, "text/html; charset=utf-8")
		resp.sleep = shell.SleepHold(res.Sleep)
		resp.inMB = nb.mb()
		return resp
	}
	resp := out(200, outcome, []byte(res.Body), "text/html; charset=utf-8")
	resp.inMB = nb.mb()
	for _, hv := range res.Headers {
		if reservedHeader(hv[0]) || len(resp.Header) > 32 {
			continue
		}
		v := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, hv[1])
		resp.Header.Add(hv[0], truncate(v, 1024))
	}
	resp.sleep = shell.SleepHold(res.Sleep)
	return resp
}

// iisVars are the server variables IIS 10 sets for r that injected code reads, other than the
// HTTP_* headers: the site's folder, the server, the request line and both ends of the connection.
// shortcut: written from documentation, not recorded; a name not here is logged as unparsed.
func (s *Server) iisVars(r *http.Request, root string) map[string]string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	https, remote, rport := "off", r.RemoteAddr, ""
	if r.TLS != nil {
		https = "on"
	}
	if h, p, err := net.SplitHostPort(remote); err == nil {
		remote, rport = h, p
	}
	v := map[string]string{"SERVER_SOFTWARE": "Microsoft-IIS/10.0", "SERVER_PROTOCOL": r.Proto, "REQUEST_METHOD": r.Method,
		"URL": r.URL.Path, "PATH_INFO": r.URL.Path, "SCRIPT_NAME": r.URL.Path, "QUERY_STRING": r.URL.RawQuery,
		"REMOTE_ADDR": remote, "REMOTE_HOST": remote, "SERVER_NAME": host, "SERVER_PORT": sitePort(r), "HTTPS": https}
	if rport != "" {
		v["REMOTE_PORT"] = rport
	}
	if root != "" {
		v["APPL_PHYSICAL_PATH"] = strings.TrimSuffix(root, `\`) + `\`
	}
	if h := s.P.world.WinHost(s.P.world.Web.Host); h != nil {
		v["LOCAL_ADDR"] = h.Addr
	}
	return v
}

// sitePort is the site's port that took r, as IIS's SERVER_PORT gives it: the listener's port when
// it is one of the site's (80, 443), else 80, or 443 over TLS. La Brea's own port (8080 behind
// compose's port map, a forward's none) maps to the site's. Never the Host header's port: the
// client sets it.
func sitePort(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && (a.Port == 80 || a.Port == 443) {
		return strconv.Itoa(a.Port)
	}
	if r.TLS != nil {
		return "443"
	}
	return "80"
}

// vbIntel reads what NemesIIS code sent and ran: the code and the query and form values give the
// network addresses in them (and in the layers they carry encoded) as IOCs, and each command line
// the code started gives its ATT&CK techniques too, recorded under trigger, as does a download the
// code itself calls (T1105). It returns those.
func (s *Server) vbIntel(a *Adversary, pl *Plugin, trigger, service string, req *winshell.InjectRequest, res *winshell.InjectResponse) []string {
	return s.nemesiisIntel(a, pl, trigger, service, req, res, nil)
}

// nemesiisIntel is vbIntel with the request body: it gives its indicators (nemesiisBodyIntel), and
// the bytes an Assembly.Load call took give T1620 and, for decoded bytes that are a program, a file
// IOC and the addresses in its strings.
func (s *Server) nemesiisIntel(a *Adversary, pl *Plugin, trigger, service string, req *winshell.InjectRequest, res *winshell.InjectResponse, nb *nemBody) []string {
	s.textIntel(a, service, "code", res.Code, false)
	for api, vals := range map[string]map[string]string{"query": req.Query, "form": req.Form} {
		if len(vals) > 0 { // one text per source: a form of many small values costs one scan
			s.textIntel(a, service, api, strings.Join(slices.Sorted(maps.Values(vals)), "\n"), false)
		}
	}
	var ids []string
	if strings.Contains(res.Code, "://") && winNet.MatchString(res.Code) { // the code's own download (WebClient, XMLHTTP)
		ids = []string{"T1105"}
	}
	for _, e := range res.Events {
		if line, ok := strings.CutPrefix(e.Cmdline, "cmd.exe /c "); ok && e.Kind == "process" && strings.HasSuffix(e.Parent, `\w3wp.exe`) {
			ids = mergeIDs(ids, s.textIntel(a, service, "process", line, true))
		}
	}
	if len(res.Loads) > 0 {
		ids = mergeIDs(ids, []string{"T1620"})
	}
	for _, l := range res.Loads[:min(len(res.Loads), winshell.LoadsMax)] {
		if l.Source == "code" && l.Exe != nil && sha256Hex.MatchString(l.SHA256) {
			s.payloadIOCs(a, "nemesiis load", l.SHA256, "", l.Exe, nil)
		}
	}
	// after the loads: a program the code loaded from a form field is first a load, then a decoded body part
	ids = mergeIDs(ids, s.nemesiisBodyIntel(a, service, nb, true))
	s.recordAttack(a, pl, trigger, service, ids)
	return ids
}
