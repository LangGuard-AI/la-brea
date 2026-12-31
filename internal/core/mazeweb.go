package core

import (
	"fmt"
	htmlpkg "html"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"labrea/internal/winshell"
)

// sites are the internal sites of generated web servers a host can reach: those it leads to, and
// those the adversary has reached and where they lead, by lower-case name.
func (s *Server) sites(a *Adversary, host string) map[string]string {
	w, root := s.P.world, s.T.Root(a).ID
	names := w.MazeNext(root, host)
	for _, r := range s.ov(a).Reached() {
		names = append(names, r)
		names = append(names, w.MazeNext(root, r)...)
	}
	out := map[string]string{}
	for _, n := range names {
		if _, ok := w.MazeSite(n); ok && !strings.EqualFold(n, host) {
			if h := w.MazeHost(n); h != nil {
				out[strings.ToLower(n)] = h.Addr
			}
		}
	}
	return out
}

// siteHost is the generated web server a request from host names, by name, FQDN or address; "" if none.
func (s *Server) siteHost(a *Adversary, from, target string) string {
	t := strings.ToLower(strings.Trim(target, "[]"))
	if name, _, _ := strings.Cut(t, "."); name != "" {
		if _, ok := s.P.world.MazeSite(name); ok {
			return name
		}
	}
	for name, addr := range s.sites(a, from) {
		if t == addr {
			return name
		}
	}
	return ""
}

// mazeWeb answers a request to a generated web server's internal tool. Its parameter goes into a
// command line unescaped, so cmd.exe's & | and && run more commands there as the app pool.
func (s *Server) mazeWeb(a *Adversary, name string, r *http.Request) *Response {
	w := s.P.world
	site, _ := w.MazeSite(name)
	page := func(status int, title, body string) *Response {
		return &Response{Status: status, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}, "Server": {"Microsoft-IIS/10.0"}, "X-Powered-By": {"ASP.NET"}},
			Body: []byte("<!DOCTYPE html>\r\n<html><head><title>" + title + "</title></head>\r\n<body>\r\n" + body + "</body></html>\r\n"), trigger: "maze_site"}
	}
	form := fmt.Sprintf("<h2>%s</h2>\r\n<form method=\"get\" action=\"%s\"><input name=\"%s\" size=\"40\"> <input type=\"submit\" value=\"Run\"></form>\r\n", site.Title, site.Path, site.Param)
	switch p := strings.ToLower(r.URL.Path); p {
	case "/", "/default.aspx", "/index.aspx":
		return page(200, "IT Tools", fmt.Sprintf("<h1>IT Tools</h1>\r\n<ul><li><a href=\"%s\">%s</a></li></ul>\r\n", site.Path, site.Title))
	case site.Path:
	default:
		return page(404, "404 - File or directory not found.", "<h2>404 - File or directory not found.</h2>\r\n")
	}
	params := map[string]string{}
	addParams(params, r.URL.RawQuery)
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		addParams(params, string(body))
	}
	arg := params[strings.ToLower(site.Param)]
	if arg == "" || s.Pool == nil {
		return page(200, site.Title, form)
	}
	a = s.T.Root(a)
	v := s.winRunView(a, name)
	v.Cwd = `C:\Windows\System32\inetsrv`
	run := func() (res winshell.Response, ok bool) {
		v := s.winRunView(a, name) // fresh, with answers the round trips below cached
		v.Cwd = `C:\Windows\System32\inetsrv`
		if err := s.Pool.Call("winexec", winshell.ExecRequest{Host: v, Line: site.Command + arg, Tools: s.tools(), Parent: "w3wp.exe"}, &res); err != nil {
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "winexec", "err": err.Error()})
			return res, false
		}
		return res, true
	}
	res, ok := run()
	if !ok {
		return page(500, "Runtime Error", "<h2>Server Error in '/' Application.</h2>\r\n")
	}
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, name, v.Addr, res.Fetch) { // as winrmExec
		if again, ok := run(); ok {
			res = again
		}
	}
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, name, res.Uncovered, s.winModel(a, name, nil)) { // its run has no Conn either
		if again, ok := run(); ok {
			res = again
		}
	}
	s.ov(a).PutFiles(v.Hostname, res.Changes)
	s.payloads(a, v.Hostname, "windows", res.Changes, res.Runs)
	s.winResultsHTTP(r, a, v.Hostname, &res.Out)
	if s.ov(a).Reach(v.Hostname) {
		s.Tel.Log("maze", map[string]any{"adversary": a.ID, "host": v.Hostname, "reached": len(s.ov(a).Reached()), "via": "web"})
	}
	s.Tel.Log("maze_site", map[string]any{"adversary": a.ID, "host": v.Hostname, "path": site.Path, "arg": truncate(arg, 4096), "exit": res.Exit,
		"targets": res.Targets, "uncovered": logUnits(res.Uncovered), "files_written": slices.Sorted(maps.Keys(res.Changes)),
		replyKey: outReply(res.Stdout, res.Stderr, res.Exit)})
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": v.Hostname, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	return page(200, site.Title, form+"<pre>"+htmlpkg.EscapeString(res.Stdout+res.Stderr)+"</pre>\r\n")
}
