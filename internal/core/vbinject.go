package core

import (
	"net/http"
	"strings"
	"time"

	"labrea/internal/winshell"
)

// Headers injected code may not set: they would let it split, redirect or poison the reply.
var reservedHeaders = map[string]bool{"set-cookie": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"location": true, "content-encoding": true, "content-type": true, "server": true, "date": true, "trailer": true, "upgrade": true}

// vbinject answers NemesIIS requests: the sandboxed engine reads the VB.NET the path carries and
// emulates its effects (headers, output, commands, file writes). No code is compiled or run.
// shortcut: replies are hand-made until lab recordings exist, which is why the plug-in ships disabled.
func (s *Server) vbinject(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	a = s.T.Root(a)
	w := s.P.world
	req := winshell.InjectRequest{Path: r.URL.Path, Tools: s.tools(), Headers: map[string]string{}}
	for k, v := range r.Header { // bounded by the listener's MaxHeaderBytes
		req.Headers[strings.ToLower(k)] = v[0]
	}
	if s.P.Identity != nil {
		req.Root = s.P.Identity.WebRoot
	}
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
	s.Tel.Log("nemesiis", map[string]any{"adversary": a.ID, "signs": res.Signs, "injected": true, "code": truncate(res.Code, 4096),
		"unparsed": res.Unparsed, "targets": res.Targets, "uncovered": res.Uncovered, "class": res.Class, "sleep": res.Sleep,
		"cached": res.Cached, "error": res.Error})
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": w.Web.Host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	outcome := "inject"
	for _, e := range res.Events {
		if e.Kind == "process" && strings.HasSuffix(e.Image, `\cmd.exe`) {
			outcome = "command"
		}
	}
	if res.Class != "" {
		outcome = res.Class
	}
	if res.Error != "" { // a compile error or an exception the page did not catch
		resp := out(500, outcome, rs.errorPage, "text/html; charset=utf-8")
		resp.sleep = time.Duration(min(res.Sleep, 300) * float64(time.Second))
		return resp
	}
	resp := out(200, outcome, []byte(res.Body), "text/html; charset=utf-8")
	for _, hv := range res.Headers {
		if reservedHeaders[strings.ToLower(hv[0])] || len(resp.Header) > 32 {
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
