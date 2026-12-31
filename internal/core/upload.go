package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"labrea/internal/proto"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// customer is the session's KYC folder name, stable for the adversary.
func customer(a *Adversary) string {
	f := fnv.New32a()
	f.Write([]byte(a.ID))
	return fmt.Sprintf("CUS-%06d", 100000+f.Sum32()%900000)
}

// formFile reads a multipart request's first file part within limit.
func formFile(r *http.Request, limit int) (name string, data []byte, err error) {
	r.Body = http.MaxBytesReader(nil, r.Body, int64(limit))
	if err := r.ParseMultipartForm(int64(limit)); err != nil {
		return "", nil, err
	}
	for _, fhs := range r.MultipartForm.File {
		if len(fhs) == 0 {
			continue
		}
		f, err := fhs[0].Open()
		if err != nil {
			return "", nil, err
		}
		defer f.Close()
		data, err = io.ReadAll(f)
		// Browsers on Windows may send a full path; ASP.NET's FileName keeps it, Path.GetFileName drops it.
		n := fhs[0].Filename
		n = n[strings.LastIndexAny(n, `\/`)+1:]
		return n, data, err
	}
	return "", nil, nil
}

var errTooLarge = errors.New("Maximum request length exceeded.")

// upload is the KYC document page with a case-sensitive deny list: .aspx is refused, .ASHX is not.
// Accepted files go into the session's overlay on the web host, never to disk, and never run.
func (s *Server) upload(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	a = s.T.Root(a)
	render := func(outcome string, data map[string]any) *Response {
		data["Customer"] = customer(a)
		var b bytes.Buffer
		rs.tmpl.Execute(&b, data)
		return out(200, outcome, b.Bytes(), "text/html; charset=utf-8")
	}
	if r.Method != http.MethodPost {
		return render("view", map[string]any{})
	}
	if r.ContentLength > int64(rs.MaxBytes) {
		return out(500, "view", rs.errorPage, "text/html; charset=utf-8")
	}
	name, data, err := formFile(r, rs.MaxBytes)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return out(500, "view", rs.errorPage, "text/html; charset=utf-8")
		}
		return render("view", map[string]any{"Message": "Please select a document to upload."})
	}
	if name == "" {
		return render("view", map[string]any{"Message": "Please select a document to upload."})
	}
	ev := map[string]any{"adversary": a.ID, "name": truncate(name, 256), "size": len(data)}
	for _, d := range rs.Deny {
		if strings.HasSuffix(name, d) {
			ev["accepted"] = false
			s.Tel.Log("upload", ev)
			return render("reject", map[string]any{"Message": "Invalid file type. Allowed documents: PDF, JPG, PNG."})
		}
	}
	w := s.P.world
	dir := w.Web.UploadDir + `\` + customer(a)
	inf := s.fileInfo(a, name, data)
	file := dir + `\` + name
	if len(inf.Data) > s.ov(a).QuotaLeft() {
		return out(500, "accept", rs.errorPage, "text/html; charset=utf-8")
	}
	inf.Mtime = time.Now().Unix()
	ch := map[string]shell.Change{file: inf}
	if _, _, ok := s.winHostView(a, w.Web.Host).Stat(dir); !ok {
		ch[dir] = shell.Change{Dir: true, Mtime: inf.Mtime}
	}
	s.ov(a).PutFiles(w.Web.Host, ch)
	ev["accepted"], ev["sha256"], ev["tool"], ev["path"] = true, inf.SHA256, inf.Tool, file
	s.Tel.Log("upload", ev)
	s.payloads(a, w.Web.Host, "windows", ch, nil)
	if ext := strings.ToLower(path.Ext(name)); inf.Exe == nil && s.handler(ext) { // a web shell
		h := sha256.Sum256(data)
		s.T.See("file", hex.EncodeToString(h[:]), "drop", a.ID, "", "payload", "server-side script "+ext)
	}
	resp := render("accept", map[string]any{"Saved": name, "URL": w.Web.UploadURL + "/" + customer(a) + "/" + url.PathEscape(name)})
	resp.inMB = float64(len(data)) / (1 << 20)
	return resp
}

// tools are the tool profiles every loaded webshell module defines; uploads and injected code share them.
func (s *Server) tools() []winshell.Tool {
	var t []winshell.Tool
	for _, pl := range s.P.plugins {
		t = append(t, pl.Tools...)
		for _, x := range pl.Modules {
			t = append(t, x.Respond.Tools...)
		}
	}
	return t
}

// handler reports an extension a loaded webshell module runs as a handler.
func (s *Server) handler(ext string) bool {
	for _, pl := range s.P.plugins {
		for _, x := range pl.Modules {
			if slices.Contains(x.Respond.Executable, ext) {
				return true
			}
		}
	}
	return false
}

var staticTypes = map[string]string{".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif",
	".pdf": "application/pdf", ".txt": "text/plain", ".htm": "text/html", ".html": "text/html", ".xml": "text/xml"}

// webshell answers a request for a file the session uploaded: handlers go to the sandboxed
// Windows engine, other files are static. Nothing the attacker uploaded is ever served to another session.
func (s *Server) webshell(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	a = s.T.Root(a)
	w := s.P.world
	notFound := func() *Response {
		return &Response{Status: 404, Header: s.iisNative(html()), Body: s.P.notFound, own: true}
	}
	rel := r.URL.Path
	if len(rel) < len(w.Web.UploadURL) || !strings.EqualFold(rel[:len(w.Web.UploadURL)], w.Web.UploadURL) {
		return notFound()
	}
	h := s.winHostView(a, w.Web.Host)
	file := h.Abs(w.Web.UploadDir + strings.ReplaceAll(rel[len(w.Web.UploadURL):], "/", `\`))
	if !strings.HasPrefix(strings.ToLower(file), strings.ToLower(w.Web.UploadDir)+`\`) {
		return notFound()
	}
	canon, dir, ok := h.Stat(file)
	if !ok || dir {
		return notFound()
	}
	ext := strings.ToLower(path.Ext(canon))
	switch {
	case slices.Contains(rs.Hidden, ext):
		return notFound()
	case slices.Contains(rs.Broken, ext):
		return out(500, "static", rs.errorPage, "text/html; charset=utf-8")
	case !slices.Contains(rs.Executable, ext):
		// Static file: kept text is served back to its uploader; binaries are not kept, so the
		// same number of zero bytes stands in (the tarpit never hosts a payload).
		inf := h.Info[canon]
		body := []byte(h.Files[canon])
		if len(body) == 0 && inf.Size > 0 { // a run view keeps a file's text in Files only
			body = make([]byte, min(inf.Size, int64(rs.MaxBytes)))
		}
		ct := staticTypes[ext]
		if ct == "" {
			ct = "application/octet-stream"
		}
		return out(200, "static", body, ct)
	}

	req := winshell.Request{Path: canon, Method: r.Method, Params: map[string]string{}, Tools: s.tools()}
	addParams(req.Params, r.URL.RawQuery)
	if r.Method == http.MethodPost {
		if r.ContentLength > int64(rs.MaxBytes) {
			return out(500, "call", rs.errorPage, "text/html; charset=utf-8")
		}
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch ct {
		case "multipart/form-data":
			_, data, err := formFile(r, rs.MaxBytes)
			if err != nil {
				return out(500, "call", rs.errorPage, "text/html; charset=utf-8")
			}
			req.File = data
			for k, v := range r.MultipartForm.Value {
				if _, set := req.Params[strings.ToLower(k)]; !set && len(v) > 0 {
					req.Params[strings.ToLower(k)] = v[0]
				}
			}
		default:
			body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, int64(rs.MaxBytes)))
			if err != nil {
				return out(500, "call", rs.errorPage, "text/html; charset=utf-8")
			}
			req.Body = body
			if ct == "application/x-www-form-urlencoded" {
				addParams(req.Params, string(body))
			}
		}
	}
	run := func() (winshell.Response, bool) {
		var res winshell.Response
		if s.Pool == nil {
			return res, false
		}
		req.Host = s.winRunView(a, w.Web.Host)
		req.Host.Conn = winshell.HTTPConn(s.iisVars(r, "")) // netstat shows the request's own connection
		if err := s.Pool.Call("win", req, &res); err != nil {
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "win", "err": err.Error()})
			return res, false
		}
		return res, true
	}
	res, ok := run()
	if !ok {
		return out(500, "call", rs.errorPage, "text/html; charset=utf-8")
	}
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, w.Web.Host, s.P.world.WinHost(w.Web.Host).Addr, res.Fetch) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, w.Web.Host, res.Uncovered, s.winModel(a, w.Web.Host, winshell.HTTPConn(s.iisVars(r, "")))) {
		if again, ok := run(); ok {
			res = again
		}
	}
	s.ov(a).PutFiles(w.Web.Host, res.Changes)
	s.payloads(a, w.Web.Host, "windows", res.Changes, res.Runs)
	s.winResultsHTTP(r, a, w.Web.Host, &res.Out)
	reply := outReply(res.Body, "", res.Exit) // a command's output is the body
	if res.Status == 500 {                    // the server's error page, for the exception the handler threw
		reply = httpReply(500, htmlHeader, replyHead(rs.errorPage), len(rs.errorPage))
	}
	s.Tel.Log("webshell", map[string]any{"adversary": a.ID, "host": strings.ToLower(w.Web.Host), "path": canon, "role": res.Handler.Role, "params": res.Handler.Params,
		"arg": truncate(res.Arg, 4096), "status": res.Status, "error": res.Error, "targets": res.Targets, "uncovered": logUnits(res.Uncovered),
		"class": res.Class, "files_written": slices.Sorted(maps.Keys(res.Changes)), "sleep": res.Sleep, replyKey: reply})
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": w.Web.Host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	outcome := "call"
	if res.Class != "" {
		outcome = res.Class
	}
	var resp *Response
	if res.Status == 500 {
		resp = out(500, outcome, rs.errorPage, "text/html; charset=utf-8")
	} else {
		resp = out(res.Status, outcome, []byte(res.Body), res.ContentType+"; charset=utf-8")
	}
	resp.sleep = shell.SleepHold(res.Sleep)
	resp.inMB = float64(len(req.Body)+len(req.File)) / (1 << 20)
	return resp
}

// aspMaxKeys is ASP.NET's aspnet:MaxHttpCollectionKeys default: the most names one collection (a
// query string, a form) holds. ASP.NET throws past it; here the later names are left out.
const aspMaxKeys = 1000

// addParams adds query-string style pairs, keeping the first value of each name, names lower-cased,
// decoded as ASP.NET decodes them (aspUnescape). One call adds at most aspMaxKeys names, whose keys
// and values together are at most twice the size of raw (a byte that is not UTF-8 becomes U+FFFD).
func addParams(dst map[string]string, raw string) {
	added := 0
	for raw != "" && added < aspMaxKeys {
		var part string
		part, raw, _ = strings.Cut(raw, "&")
		k, v, _ := strings.Cut(part, "=")
		uk := strings.ToLower(aspUnescape(k))
		if _, set := dst[uk]; uk == "" || set {
			continue
		}
		dst[uk] = aspUnescape(v)
		added++
	}
}

// aspUnescape decodes a query or form value as ASP.NET's HttpUtility.UrlDecode does: '+' is a
// space, %XX and %uXXXX are decoded, and an escape that is not valid stays as sent (dir%20%TEMP%
// is "dir %TEMP%").
func aspUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	unhex := func(t string) (uint64, bool) {
		n, err := strconv.ParseUint(t, 16, 32)
		return n, err == nil && !strings.ContainsAny(t, "+-")
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			b = append(b, ' ')
			continue
		}
		if c == '%' && i+6 <= len(s) && s[i+1] == 'u' {
			if n, ok := unhex(s[i+2 : i+6]); ok {
				b, i = utf8.AppendRune(b, rune(n)), i+5
				continue
			}
		}
		if c == '%' && i+3 <= len(s) {
			if n, ok := unhex(s[i+1 : i+3]); ok {
				b, i = append(b, byte(n)), i+2
				continue
			}
		}
		b = append(b, c)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

var issuedRef = regexp.MustCompile(`\$\{issued:([\w.-]+):([\w.$:@-]+)\}`)

// issueIn replaces each ${issued:realm:user} in d with the secret issued to a.
func (s *Server) issueIn(a *Adversary, d string) string {
	if !strings.Contains(d, "${issued:") {
		return d
	}
	return shell.RenderKeys(issuedRef.ReplaceAllStringFunc(d, func(m string) string {
		g := issuedRef.FindStringSubmatch(m)
		return s.T.Peek(a, g[1], g[2]) // issued once a response shows it (ServeHTTP)
	}))
}

// winHostView is a world Windows host with this adversary's changes and answers on it. Files may
// name credentials as ${issued:realm:user}; each session sees its own issued secret there.
func (s *Server) winHostView(a *Adversary, name string) *winshell.Host {
	w := s.P.world
	h := w.MazeHost(name) // a generated member server, already a copy
	if base := w.WinHost(name); base != nil {
		h = base.Clone()
	}
	if h == nil {
		return nil
	}
	crumbs, logons := w.MazeCrumbs(s.T.Root(a).ID, h)
	maps.Copy(h.Files, crumbs)
	h.Logons = append(slices.Clone(h.Logons), logons...)
	h.Peers = maps.Clone(h.Peers) // Clone shares the map with the world's host: this session's maze peers are its own
	maps.Copy(h.Peers, w.MazePeers(s.T.Root(a).ID, h.Hostname))
	h.Ports = w.PeerPorts(h.Peers) // curl.exe, Test-NetConnection and the rest answer from a peer's chosen set
	for p, d := range h.Files {
		h.Files[p] = s.issueIn(a, d)
	}
	h.Apply(s.ov(a).Files(name))
	h.User, h.Egress, h.Quota, h.Answers = h.Users[0].Name, s.P.Egress, s.ov(a).QuotaLeft(), s.winAnswers(a, name, h.Users[0].Name)
	if w.AD != nil {
		h.DNSView = w.DNS()
	}
	if d := w.MazeDomain(name); d != nil { // a generated DC answers from its own child domain
		h.Dom = d.View(func(t string) string { return s.issueIn(a, t) })
	} else if ad := s.P.world.AD; ad != nil && !slices.ContainsFunc(ad.DCs, func(d string) bool { return strings.EqualFold(d, name) }) {
		nt := proto.NTHash(s.T.Peek(a, localAdminRealm, "administrator")) // one password on every member server: no LAPS
		h.LocalNT = hex.EncodeToString(nt[:])
	}
	return h
}

const localAdminRealm = "local-admin"

// winRunView is winHostView plus what a command run needs to reach the domain: the domain as this
// session sees it, the other Windows hosts and the logon session.
// Every other Windows host is sent with each run: it costs little at the shipped world's size.
func (s *Server) winRunView(a *Adversary, name string) *winshell.Host {
	h := s.winHostView(a, name)
	h.Tenant = s.tenantView(a, strings.ToLower(name))
	w := s.P.world
	if w.AD == nil {
		return h
	}
	h.Sites = s.sites(a, name)
	h.Dom = w.AD.View(func(d string) string { return s.issueIn(a, d) })
	h.Sess = s.ov(a).WinSession()
	h.Remotes = map[string]*winshell.Host{}
	names := []string{}
	for _, o := range w.WinHosts {
		names = append(names, o.Hostname)
	}
	// the maze: hosts this one leads to, and those the adversary has reached and where they lead
	root := s.T.Root(a).ID
	names = append(names, w.MazeNext(root, name)...)
	for _, r := range s.ov(a).Reached() {
		names = append(names, r)
		names = append(names, w.MazeNext(root, r)...)
	}
	for _, n := range names {
		k := strings.ToLower(n)
		if _, ok := h.Remotes[k]; ok || strings.EqualFold(n, name) {
			continue
		}
		if v := s.winHostView(a, n); v != nil {
			h.Remotes[k] = v
		}
	}
	for _, k := range append(slices.Sorted(maps.Keys(h.Remotes)), strings.ToLower(name)) {
		if !isDC(w.AD, k) && w.MazeDomain(k) == nil && !slices.ContainsFunc(h.Dom.Computers, func(c string) bool { return strings.EqualFold(c, k) }) {
			h.Dom.Computers = append(h.Dom.Computers, strings.ToUpper(k))
			h.Dom.RIDs[k] = w.HostRID(k) // a generated host's (the world's hosts have theirs already)
		}
		if u := w.MazeAdmin(k); u != nil && h.Dom.User(u.Name) == nil {
			d := winshell.Domain{Users: []winshell.DomainUser{*u}}
			h.Dom.Users = append(h.Dom.Users, d.View(func(t string) string { return s.issueIn(a, t) }).Users[0])
		}
	}
	return h
}

// winResults keeps what a run on host from did beyond it: writes on other hosts, the hosts it
// reached (for the adversary's path), the logon session, and domain actions for the
// active-directory plug-in. The programs a PowerShell script wrote before it went to the model
// are logged as dropped, though its undo took them back from the hosts. The caller logged the
// run's program runs first, so a run of one whose hash was not yet known as dropped gets its
// IOCs here.
func (s *Server) winResults(a *Adversary, from string, out *winshell.Out) {
	fresh := map[string]bool{}
	for host, ch := range out.Undone {
		for _, c := range ch {
			if c.SHA256 != "" && !s.T.IOC.dropped(c.SHA256) {
				fresh[c.SHA256] = true
			}
		}
		s.payloads(a, host, "windows", ch, nil)
	}
	for _, r := range out.Runs {
		if r.Tool == "" && fresh[r.SHA256] {
			s.payloadIOCs(a, "run", r.SHA256, r.Tool, r.Exe, r.Dial)
		}
	}
	for host, ch := range out.Remote {
		if wh := s.P.world.WinHost(host); wh != nil {
			s.ov(a).PutFiles(wh.Hostname, ch)
			s.payloads(a, wh.Hostname, "windows", ch, nil)
		} else if mh := s.P.world.MazeHost(host); mh != nil {
			s.ov(a).PutFiles(mh.Hostname, ch)
			s.payloads(a, mh.Hostname, "windows", ch, nil)
		}
	}
	for _, r := range out.Reached {
		s.Tel.Reached(s.T.Root(a).ID, s.P.world.ID, r, from) // named hosts too, which no event names
		if s.P.world.WinHost(r) == nil && s.P.world.MazeHost(r) != nil && s.ov(a).Reach(strings.ToUpper(r)) {
			s.Tel.Log("maze", map[string]any{"adversary": s.T.Root(a).ID, "host": strings.ToUpper(r), "reached": len(s.ov(a).Reached())})
		}
	}
	if out.Session != nil {
		s.ov(a).PutWinSession(out.Session)
	}
	s.cloudResults(a, out.Cloud, out.Azure)
}

// winModel is the model for host as the run sees it; conn is the connection the run came in on
// (nil if none), which the model's netstat lists as the emulator's does.
func (s *Server) winModel(a *Adversary, host string, conn *winshell.Conn) hostModel {
	h := s.winHostView(a, host)
	if h != nil {
		h.Conn = conn
	}
	return winModelOf(h)
}

func winModelOf(h *winshell.Host) hostModel {
	m := hostModel{
		prompt: func(u string) (string, string, bool) { return winshell.Prompt(h, u) },
		parse:  func(u, reply string) (shell.Answer, bool) { return winshell.ParseAnswer(h, u, reply) },
		tokens: winshell.ReplyTokens,
	}
	if h != nil { // the host's own name and the folder the prompt names, for the shared answers' second guard
		m.host, m.cwd = h.Hostname, h.Cwd
		if len(h.Users) > 0 {
			m.account = h.Users[0].Name
		}
		if c := h.Conn; c != nil {
			// The prompt lists the request's connection with the client's address and port, which change
			// from call to call: the shared answers' key leaves the client out, and an answer that holds
			// the client's address stays in its session.
			row := c.Local + " to " + c.Remote + " (PID "
			m.stable = func(user string) string { return strings.Replace(user, row, c.Local+" to the client (PID ", 1) }
			m.peer = c.Remote[:max(strings.LastIndexByte(c.Remote, ':'), 0)]
		}
	}
	return m
}

func isDC(ad *winshell.Domain, name string) bool {
	return slices.ContainsFunc(ad.DCs, func(d string) bool { return strings.EqualFold(d, name) })
}

// payloads logs the programs a run dropped and the ones it ran: hash, size, type, profile and the
// indicators read from their bytes. The bytes themselves are never logged or served.
// fileInfo is winshell.FileInfo read in a sandbox child, as every parse of attacker bytes is;
// without one the file keeps only its size and hash.
func (s *Server) fileInfo(a *Adversary, name string, data []byte) shell.Change {
	var c shell.Change
	if s.Pool != nil {
		err := s.Pool.Call("fileinfo", winshell.InfoRequest{Tools: s.tools(), Name: name, Data: data}, &c)
		if err == nil {
			return c
		}
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "fileinfo", "err": err.Error()})
	}
	sum := sha256.Sum256(data)
	return shell.Change{Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

func (s *Server) payloads(a *Adversary, host, os string, files map[string]shell.Change, runs []shell.ProgRun) {
	if os == "linux" {
		s.persistWrites(a, host, files)
	}
	s.scriptDrops(a, host, os, files)
	for p, c := range files {
		if c.Gone || c.Exe == nil && !archive(p, c) {
			continue
		}
		// A kept text with no hash is hashed here. One with a hash (an upload, or a Windows text whose
		// bytes that are not UTF-8 read as U+FFFD) has the hash and size of the bytes written.
		size, sum := c.Size, c.SHA256
		if c.Data != "" && sum == "" {
			h := sha256.Sum256([]byte(c.Data))
			size, sum = int64(len(c.Data)), hex.EncodeToString(h[:])
		}
		tool := c.Tool
		if tool == "" && c.Data != "" {
			tool = shell.MatchTool(s.tools(), os, path.Base(strings.ReplaceAll(p, `\`, "/")), []byte(c.Data), sum)
		}
		s.Tel.Log("payload_drop", map[string]any{"adversary": a.ID, "host": strings.ToLower(host), "path": p, "sha256": sum,
			"size": size, "exe": c.Exe, "tool": tool})
		s.payloadIOCs(a, "drop", sum, tool, c.Exe, nil)
	}
	for _, r := range runs {
		on := host
		if r.Host != "" {
			on = r.Host
		}
		s.Tel.Log("payload_run", map[string]any{"adversary": a.ID, "host": strings.ToLower(on), "path": r.Path, "cmd": r.Cmd,
			"pid": r.PID, "background": r.Background, "sha256": r.SHA256, "size": r.Size, "exe": r.Exe, "tool": r.Tool})
		// A run is the attacker's when its bytes were dropped, or it is a profiled tool (a script piped
		// to sh is never written); a host's own program or script run where it lies is the world's.
		if !strings.HasPrefix(r.Tool, "sys:") && (r.Tool != "" || s.T.IOC.dropped(r.SHA256)) {
			s.payloadIOCs(a, "run", r.SHA256, r.Tool, r.Exe, r.Dial)
		}
	}
}

// archive reports an archive an attacker uploaded: a binary whose bytes were not kept (an upload or
// an SMB write), by its name. shortcut: Linux shell writes are left out, as they mix attacker bytes
// with copies of the world's own files (cp, tar); read the magic in the sandbox if archives go missed.
func archive(name string, c shell.Change) bool {
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(name, `\`, "/")))
	return c.SHA256 != "" && c.Data == "" && slices.Contains([]string{".zip", ".7z", ".rar", ".gz", ".tgz", ".tar", ".xz", ".bz2", ".jar", ".cab"}, ext)
}

// payloadIOCs feeds a dropped or run program to the feed's store: its hash, and the network
// indicators read from its bytes or its command line, which the attacker controls: URLs as their
// origin and as their path without user info, query and fragment, host names without their port,
// wallets, and none holding a secret the session was given.
func (s *Server) payloadIOCs(a *Adversary, how, sum, tool string, exe *shell.Exe, dial []string) {
	adv := s.T.Root(a).ID
	note := "archive"
	if exe != nil {
		note = strings.TrimSpace(exe.Kind + " " + exe.Arch)
	}
	if tool != "" {
		note += ", La Brea's " + tool + " profile"
	}
	if sum != "" { // "": a part of a program, whose hash matches no sample
		s.T.See("file", sum, how, adv, "", "payload", note)
	}
	see := func(kind, v string) {
		if v != "" && !holdsIssued(s.T, a, v) {
			s.T.See(kind, v, "payload", adv, "", "", sum)
		}
	}
	if exe != nil {
		for _, u := range exe.URLs {
			see("url", urlOrigin(u))
			see("url", urlPath(u))
		}
		for _, h := range exe.Hosts {
			h, _, _ = strings.Cut(h, ":")
			see("domain", h)
		}
		dial = append(dial, exe.IPs...)
		seeWallets(s.T, a, exe, "payload", adv, sum)
	}
	for _, d := range dial {
		see("addr", d)
	}
}
