package core

import (
	"fmt"
	htmlpkg "html"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// IIS answers a request for one of the site's folders itself when no page or module takes it. The
// site has the folders the persona names (server.folders: an install's aspnet_client), those above
// its pages, its upload folder, and those its modules on the web answer under. Without its trailing
// slash a folder gets IIS's courtesy redirect; with it, its directory listing where browsing is on
// (server.browse), else IIS's 403 page (server.forbidden).
// shortcut: these replies follow IIS 10's documented behaviour; record them in a lab (IMPROVEMENTS).

// folder answers a GET or HEAD of a folder the site has. nil: path is no such folder.
func (s *Server) folder(a *Adversary, r *http.Request, path string) *Response {
	dir, slash := strings.CutSuffix(path, "/")
	if dir == "" || notGet(r) || !s.isFolder(dir) {
		return nil
	}
	switch {
	case !slash:
		return s.moved(r)
	case s.P.browse[dir]:
		return s.listing(a, r, dir)
	case s.P.forbidden != nil:
		return &Response{Status: http.StatusForbidden, Header: s.iisNative(html()), Body: s.P.forbidden, own: true, unmatched: true}
	}
	return nil
}

// folders are the site's folders known by name: the persona's, and those above the paths its
// modules on the web answer. Keys have no trailing slash, as route matches paths.
func (s *Server) folders() map[string]bool {
	out := map[string]bool{}
	maps.Copy(out, s.P.folders)
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Match.Listener != "" || m.Match.Path == "" {
				continue
			}
			for d := path.Dir(m.Match.Path); d != "/" && d != "."; d = path.Dir(d) {
				out[d] = true
			}
		}
	}
	return out
}

// isFolder reports whether dir is a folder the site has: one known by name, or one whose default
// document a module on the web answers (the back office's login).
func (s *Server) isFolder(dir string) bool {
	if s.folders()[dir] {
		return true
	}
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Match.Listener == "" && m.matches(http.MethodGet, dir+"/") {
				return true
			}
		}
	}
	return false
}

// moved is IIS's courtesy redirect to the folder with its trailing slash. Location is absolute: the
// host the client named or, when it named none (HTTP/1.0), the server's own address, as IIS gives it.
func (s *Server) moved(r *http.Request) *Response {
	scheme, host := "http", r.Host
	if r.TLS != nil {
		scheme = "https"
	}
	if host == "" {
		host = s.P.world.WebAddr
	}
	loc := scheme + "://" + host + r.URL.EscapedPath() + "/"
	body := "<head ><title>Document Moved</title></head>\n<body><h1>Object Moved</h1>This document may be found <a HREF=\"" + htmlpkg.EscapeString(loc) + "\">here</a></body>"
	h := s.iisNative(http.Header{"Content-Type": {"text/html; charset=UTF-8"}, "Location": {loc}})
	return &Response{Status: http.StatusMovedPermanently, Header: h, Body: []byte(body), own: true, unmatched: true}
}

// listing is IIS's directory listing of dir: its folders and the files its modules serve, each with
// its date, time and size. A dump's size is this session's copy's, with its secrets peeked, not
// issued: a listing shows no password.
func (s *Server) listing(a *Adversary, r *http.Request, dir string) *Response {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = s.P.world.WebAddr
	}
	type entry struct {
		name string
		dir  bool
		size int
		at   time.Time
	}
	var es []entry
	for d := range s.folders() {
		if path.Dir(d) == dir {
			es = append(es, entry{name: path.Base(d), dir: true, at: s.fileTime("")})
		}
	}
	peek := func(realm, user string) string { return s.T.Peek(a, realm, user) }
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Match.Listener != "" || m.Match.Path == "" || path.Dir(m.Match.Path) != dir {
				continue
			}
			e := entry{name: path.Base(m.Match.Path), at: s.fileTime(path.Base(m.Match.Path))}
			switch m.Respond.Kind {
			case "dump":
				e.size = len(s.P.world.Dump(m.Respond.Tables, peek))
			case "static":
				e.size = len(m.Respond.body)
			default:
				continue // no file of a fixed size
			}
			es = append(es, e)
		}
	}
	slices.SortFunc(es, func(x, y entry) int { return strings.Compare(x.name, y.name) })
	asked := r.URL.Path // with its trailing slash, as the client wrote it
	href := func(p string) string { return htmlpkg.EscapeString((&url.URL{Path: p}).EscapedPath()) }
	up := path.Dir(strings.TrimSuffix(asked, "/"))
	if up != "/" {
		up += "/"
	}
	title := htmlpkg.EscapeString(host + " - " + asked)
	var b strings.Builder
	fmt.Fprintf(&b, "<html><head><title>%s</title></head><body><H1>%s</H1><hr>\r\n\r\n<pre><A HREF=\"%s\">[To Parent Directory]</A><br><br>", title, title, href(up))
	for _, e := range es {
		size, link := fmt.Sprintf("%12d", e.size), asked+e.name
		if e.dir {
			size, link = htmlpkg.EscapeString(fmt.Sprintf("%12s", "<dir>")), link+"/"
		}
		fmt.Fprintf(&b, "%10s  %8s %s <A HREF=\"%s\">%s</A><br>", e.at.Format("1/2/2006"), e.at.Format("3:04 PM"), size, href(link), htmlpkg.EscapeString(e.name))
	}
	b.WriteString("</pre><hr></body></html>\r\n")
	h := s.iisNative(http.Header{"Content-Type": {"text/html; charset=UTF-8"}})
	return &Response{Status: 200, Header: h, Body: []byte(b.String()), own: true, unmatched: true}
}

var reFileDate = regexp.MustCompile(`20\d\d-[01]\d-[0-3]\d`)

// fileTime is when a file in a listing was written. One named for its day (a nightly dump) was
// written early that morning; any other came with the site's last deploy.
func (s *Server) fileTime(name string) time.Time {
	if d, err := time.Parse("2006-01-02", reFileDate.FindString(name)); err == nil {
		k := s.salt().Key("listing\x00" + name)
		return d.Add(2*time.Hour + time.Duration(17+int(k[0])%40)*time.Minute)
	}
	if t := s.P.siteTime(); !t.IsZero() {
		return t
	}
	return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
}

// siteTime is when the site was last deployed: its newest static file's time on the web server.
func (p *Persona) siteTime() time.Time {
	var t time.Time
	for _, x := range p.static {
		if x.After(t) {
			t = x
		}
	}
	return t
}

// staticHeader is what IIS's static file handler sends with a file of type ctype written at t.
func (s *Server) staticHeader(ctype string, t time.Time) http.Header {
	h := s.iisNative(http.Header{"Content-Type": {ctype}, "Accept-Ranges": {"bytes"}})
	if !t.IsZero() {
		h.Set("Last-Modified", t.UTC().Format(http.TimeFormat))
		h["ETag"] = []string{fmt.Sprintf(`"%x:0"`, t.UnixNano()/100+116444736000000000)}
	}
	return h
}

// envFile is the dotenv file a front-end build left in the site's root, read as a lure kit's env
// (lureEnv): the same settings in every session, and this session's own issued passwords for the
// account its plug-in's login module names, at the back office and, where this deployment serves
// SSH, on the SSH listener's host. It names hosts by their short internal names, never by a name in
// the company's domain. IIS serves it as a static file.
// shortcut: stock IIS may answer 404.3 for .env without a mimeMap; confirm in a lab (IMPROVEMENTS).
func (s *Server) envFile(m *Module, a *Adversary, out outFn) *Response {
	lm := m.plugin.lureLogin()
	t := s.P.world.Table(lm.Respond.Table)
	k := &LureKit{Name: "site", Realm: t.Credential.Realm, User: lm.Respond.LureUser,
		LoginURL: "http://" + strings.ToLower(s.P.world.Web.Host) + lm.Respond.Login}
	k.Pass = s.T.Issue(a, k.Realm, k.User)
	if s.SSHHost != "" {
		if u, err := s.P.sshLogin(s.SSHHost); err == nil {
			k.Host, k.SSHPort, k.SSHUser = strings.ToLower(s.SSHHost), s.SSHPort, u
			k.SSHPass = s.T.Issue(a, "ssh", u+"@"+k.Host) // the SSH listener's realm and user (sshConn)
		}
	}
	key := s.salt().Key("site env")
	resp := out(200, "", []byte(s.P.lureEnv(key[:], k)), "text/plain")
	resp.Header, resp.own = s.staticHeader("text/plain", s.P.siteTime()), true
	return resp
}

// lureLogin is the plug-in's login module that names the account a leak gives away (lure_user).
func (pl *Plugin) lureLogin() *Module {
	for _, m := range pl.Modules {
		if r := m.Respond; r.Kind == "login" && r.LureUser != "" && r.Login != "" {
			return m
		}
	}
	return nil
}

// loadFolders reads the site's folders and its 403 page: server.folders, server.browse and
// server.forbidden, the folders above its pages, and its upload folder.
func (p *Persona) loadFolders() error {
	if f := p.Server.Forbidden; f != "" {
		b, err := p.read(filepath.Join(p.dir, f))
		if err != nil {
			return err
		}
		p.forbidden = b
	}
	for _, f := range slices.Concat(p.Server.Folders, p.Server.Browse) {
		if !strings.HasPrefix(f, "/") {
			return fmt.Errorf("server: folder %q does not start with /", f)
		}
	}
	p.folders, p.browse = map[string]bool{}, map[string]bool{}
	for _, f := range p.Server.Folders {
		p.addFolder(f)
	}
	for pg := range p.pages {
		p.addFolder(path.Dir(pg))
	}
	if p.world.Web.UploadURL != "" {
		p.addFolder(p.world.Web.UploadURL)
	}
	for _, f := range p.Server.Browse {
		p.browse[p.folderKey(f)] = true
	}
	return nil
}

// addFolder records dir and every folder above it as folders the site has.
func (p *Persona) addFolder(dir string) {
	for d := p.folderKey(dir); d != ""; d = d[:strings.LastIndex(d, "/")] {
		p.folders[d] = true
	}
}

// folderKey is a folder's path as route matches it: no trailing slash, and lower case on a
// case-insensitive site. "" for the root or a path not from the root.
func (p *Persona) folderKey(dir string) string {
	if !strings.HasPrefix(dir, "/") {
		return ""
	}
	if p.Server.CaseInsensitive {
		dir = strings.ToLower(dir)
	}
	return strings.TrimRight(dir, "/")
}
