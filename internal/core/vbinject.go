package core

import (
	"cmp"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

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
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" {
		if body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64<<10)); err == nil { // the app's other forms' limit
			addParams(req.Form, string(body))
		}
	}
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
	if s.P.Identity != nil {
		req.Root = s.P.Identity.WebRoot
	}
	req.Vars = s.iisVars(r, req.Root)
	run := func() (winshell.InjectResponse, bool) {
		var res winshell.InjectResponse
		if s.Pool == nil {
			return res, false
		}
		req.Host = s.winRunView(a, w.Web.Host)
		if err := s.Pool.Call("vbinject", req, &res); err != nil {
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "vbinject", "err": err.Error()})
			return res, false
		}
		return res, true
	}
	res, ok := run()
	if !ok {
		return out(500, "probe", rs.errorPage, "text/html; charset=utf-8")
	}
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, w.Web.Host, s.P.world.WinHost(w.Web.Host).Addr, res.Fetch) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, w.Web.Host, res.Uncovered, s.winModel(a, w.Web.Host)) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if !res.Injected {
		s.Tel.Log("nemesiis", map[string]any{"adversary": a.ID, "signs": res.Signs, "injected": false, "path": truncate(r.URL.Path, 4096)})
		resp := out(404, "probe", s.P.notFound, "text/html")
		return resp
	}
	s.ov(a).PutFiles(w.Web.Host, res.Changes)
	s.payloads(a, w.Web.Host, "windows", res.Changes, res.Runs)
	s.winResults(a, w.Web.Host, &res.Out)
	outcome := "inject"
	for _, e := range res.Events {
		if e.Kind == "process" && strings.HasSuffix(e.Image, `\cmd.exe`) {
			outcome = "command"
		}
	}
	if res.Class != "" {
		outcome = res.Class
	}
	tech := s.vbIntel(a, m.plugin, m.trigger(outcome), cmp.Or(listenerOf(r), "http"), &req, &res)
	s.Tel.Log("nemesiis", map[string]any{"adversary": a.ID, "signs": res.Signs, "injected": true, "code": truncate(res.Code, 4096),
		"unparsed": res.Unparsed, "targets": res.Targets, "uncovered": res.Uncovered, "class": res.Class, "sleep": res.Sleep,
		"cached": res.Cached, "error": res.Error, "attack": tech})
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": w.Web.Host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	if res.Error != "" { // a compile error or an exception the page did not catch
		resp := out(500, outcome, rs.errorPage, "text/html; charset=utf-8")
		resp.sleep = time.Duration(min(res.Sleep, 300) * float64(time.Second))
		return resp
	}
	resp := out(200, outcome, []byte(res.Body), "text/html; charset=utf-8")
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
	resp.sleep = time.Duration(min(res.Sleep, 300) * float64(time.Second))
	return resp
}

// iisVars are the server variables IIS 10 sets for r that injected code reads, other than the
// HTTP_* headers: the site's folder, the server, the request line and both addresses.
// shortcut: written from documentation, not recorded; a name not here is logged as unparsed.
func (s *Server) iisVars(r *http.Request, root string) map[string]string {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "80"
		if r.TLS != nil {
			port = "443"
		}
	}
	https, remote := "off", r.RemoteAddr
	if r.TLS != nil {
		https = "on"
	}
	if h, _, err := net.SplitHostPort(remote); err == nil {
		remote = h
	}
	v := map[string]string{"SERVER_SOFTWARE": "Microsoft-IIS/10.0", "SERVER_PROTOCOL": r.Proto, "REQUEST_METHOD": r.Method,
		"URL": r.URL.Path, "PATH_INFO": r.URL.Path, "SCRIPT_NAME": r.URL.Path, "QUERY_STRING": r.URL.RawQuery,
		"REMOTE_ADDR": remote, "REMOTE_HOST": remote, "SERVER_NAME": host, "SERVER_PORT": port, "HTTPS": https}
	if root != "" {
		v["APPL_PHYSICAL_PATH"] = strings.TrimSuffix(root, `\`) + `\`
	}
	if h := s.P.world.WinHost(s.P.world.Web.Host); h != nil {
		v["LOCAL_ADDR"] = h.Addr
	}
	return v
}

// vbIntel reads what NemesIIS code sent and ran: the code and the query and form values give the
// network addresses in them (and in the layers they carry encoded) as IOCs, and each command line
// the code started gives its ATT&CK techniques too, recorded under trigger, as does a download the
// code itself calls (T1105). It returns those.
func (s *Server) vbIntel(a *Adversary, pl *Plugin, trigger, service string, req *winshell.InjectRequest, res *winshell.InjectResponse) []string {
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
	s.recordAttack(a, pl, trigger, service, ids)
	return ids
}
