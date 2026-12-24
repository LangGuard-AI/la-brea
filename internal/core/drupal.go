package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"labrea/internal/drupal"
	"labrea/internal/salt"
	"labrea/internal/shell"
)

// DrupalSpec is a drupal respond's CMS: Drupal behind nginx, as the lab recorded it. JSON:API is
// answered by the drupal engine (the parser sandbox) and composed from recorded resource objects;
// every other page is a recording, chosen by who is logged in.
type DrupalSpec struct {
	Site         string   `yaml:"site"`          // the content (site.yaml)
	Recordings   []string `yaml:"recordings"`    // folders of NNN-name.http, each one browser session in order
	RecordedHost string   `yaml:"recorded_host"` // the site's name in the recordings
	DraftHost    string   `yaml:"draft_host"`    // a host the content names; each session's maze host replaces it
	DraftPath    string   `yaml:"draft_path"`    // a folder the content names on it; that host's account's home replaces it
	Reuse        string   `yaml:"reuse"`         // the editor whose password is also his ssh password: on the service host and the maze host
	Weak         []string `yaml:"weak"`          // accounts whose passwords are weak (crackable); the rest are strong

	host      string // the service's world host
	vhost     string // its first name, when a request's Host is no name
	recHost   string // RecordedHost as the rewriter renamed it
	draft     string
	draftPath string
	site      []byte                 // site.yaml as JSON: each session decodes its own copy
	users     map[string]drupal.User // lower-case name -> user: Drupal's user names match in any case
	objs      *drupal.Objects
	pages     map[string]*drupal.Exchange // "uid METHOD path" -> recording
	login     map[string]*drupal.Exchange // the login forms' answers, the token routes', the password reset's
	resetName map[string]string           // a reset message page's key -> the name it was recorded for
	resetFor  string                      // while loading: the name the last reset request named
	sessions  sync.Map                    // sid -> uid
	states    sync.Map                    // adversary ID -> *drupalState
}

type drupalState struct {
	sync.Mutex
	cache     drupal.Cache
	site      *drupal.Site
	weak      map[string]string      // name -> its weak password: held (Tracker.Hold) until the session cracks it
	held      [][3]string            // realm, user, secret of the held ones
	hashed    map[string]string      // name -> the password its hash is of
	passQ     int                    // JSON:API requests whose filter or sort read a password hash
	cracked   bool                   // passQ reached drupalCrack: the weak passwords log on
	seen404   [2]bool                // anonymous, editor: the 404 page's sub-request is in the dynamic cache
	fails     []time.Time            // failed logins: the address's flood window
	userFails map[string][]time.Time // name -> its failed logins: the account's flood window
	notes     map[string]string      // anonymous sid -> the name its password reset named, shown once
	maze      string
	home      string   // the maze host's account's home: where the draft says the data room is
	key       [32]byte // CSRF tokens: the recorded ones map through it
}

const (
	// drupalCrack is how many filters or sorts on pass a session runs before its weak passwords log
	// on. Each request leaks at most a bit of a bcrypt hash per account; reading enough of one to
	// crack (its salt and a few digest characters) takes well over a hundred, a spray of guesses none.
	drupalCrack = 96
	// Drupal's flood control (user.flood): failed logins per address an hour, per account six hours.
	floodIP, floodIPWindow     = 50, time.Hour
	floodUser, floodUserWindow = 5, 6 * time.Hour
)

// drupalHashing bounds the bcrypt work new sessions can stack.
var drupalHashing = make(chan struct{}, 2)

func (d *DrupalSpec) prepare(p *Persona, pl *Plugin, sv *Service) error {
	d.host = sv.Host
	if len(sv.VHosts) == 0 || !slices.ContainsFunc(pl.Hosts, func(h *shell.Host) bool { return h.Hostname == d.host }) {
		return fmt.Errorf("drupal needs a service with vhosts on one of the plug-in's hosts")
	}
	d.vhost = sv.VHosts[0]
	// Names only: the IIS site's path renames are not Drupal's (/admin stays /admin).
	names := func(s string) string {
		if p.gen == nil || p.gen.Names == nil {
			return s
		}
		return string(p.gen.Names([]byte(s)))
	}
	own := drupalIDs(salt.For(p.world.ID))
	text := func(s string) string { return own(names(s)) }
	d.recHost, d.draft, d.draftPath = names(d.RecordedHost), names(d.DraftHost), names(d.DraftPath)
	if d.recHost == "" || d.draft == "" || d.Reuse == "" || len(d.Recordings) == 0 {
		return fmt.Errorf("drupal needs site, recordings, recorded_host, draft_host and reuse")
	}
	b, err := os.ReadFile(filepath.Join(pl.dir, d.Site)) // not p.read: content, not a persona template
	if err != nil {
		return err
	}
	var site drupal.Site
	if err := yaml.Unmarshal([]byte(text(string(b))), &site); err != nil {
		return fmt.Errorf("%s: %w", d.Site, err)
	}
	d.users = map[string]drupal.User{}
	for _, u := range site.Users {
		if u.UID != 0 {
			d.users[strings.ToLower(u.Name)] = u
		}
	}
	if _, ok := d.users[strings.ToLower(d.Reuse)]; !ok {
		return fmt.Errorf("drupal reuse %q is no user of the site", d.Reuse)
	}
	if d.site, err = json.Marshal(&site); err != nil {
		return err
	}
	back := time.Duration(0) // when this deployment's composer wrote core's files: before the lab's day
	if seed := salt.For(p.world.ID); seed.Active() {
		k := seed.Key("drupal files")
		back = time.Duration(86400+binary.BigEndian.Uint32(k[:4])%(19*86400)) * time.Second
	}
	d.objs, d.pages, d.login, d.resetName = &drupal.Objects{}, map[string]*drupal.Exchange{}, map[string]*drupal.Exchange{}, map[string]string{}
	for _, dir := range d.Recordings {
		files, _ := filepath.Glob(filepath.Join(pl.dir, dir, "*.http"))
		sort.Strings(files)
		var xs []*drupal.Exchange
		for _, f := range files {
			raw, err := os.ReadFile(f) // not p.read: a recording is not a persona template
			if err != nil {
				return err
			}
			x, err := drupal.ParseExchange(string(raw))
			if err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			// renamed after parsing: a chunked body's sizes are the recorded bytes'
			x.Target, x.ReqBody = text(x.Target), text(x.ReqBody)
			if x.Get("X-Generator") != "" {
				x.Body = text(x.Body)
				for i := range x.Header {
					x.Header[i].Value = text(x.Header[i].Value)
				}
			} else { // nginx's own: core's files and its error pages, the same on every site
				restamp(x, back)
			}
			xs = append(xs, x)
		}
		if len(xs) == 0 {
			return fmt.Errorf("drupal: no recordings in %s", dir)
		}
		for i, v := range drupal.Viewers(xs) {
			d.add(v, xs[i])
		}
	}
	for _, k := range []string{"wrong", "unknown", "blocked", "empty", "flood-user", "flood-ip", "json:wrong", "json:ok", "json:bad",
		"token:0", "token:user", "status:0", "status:user", "reset-post", "0 GET /node/999", "0 GET /.env", "0 GET /CHANGELOG.txt", "0 GET /wp-login.php"} {
		if d.login[k] == nil && d.pages[k] == nil {
			return fmt.Errorf("drupal recordings lack %q", k)
		}
	}
	if d.objs.Entry == "" {
		return fmt.Errorf("drupal recordings lack the JSON:API entry point")
	}
	return nil
}

var (
	anyUUID   = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	permsHash = regexp.MustCompile(`"permissionsHash":"[0-9a-f]{64}"`)
	nginxETag = regexp.MustCompile(`^"([0-9a-f]+)-([0-9a-f]+)"$`)
)

// drupalIDs remaps what a Drupal site makes up for itself at install (its entities' and config's
// UUIDs, the permissions hash its private key signs) per deployment, keyed so every recording
// and the content agree. The lengths stay. Without a deployment seed it changes nothing.
func drupalIDs(seed salt.S) func(string) string {
	if !seed.Active() {
		return func(s string) string { return s }
	}
	k := seed.Key("drupal site")
	mac := func(s string) []byte { h := hmac.New(sha256.New, k[:]); h.Write([]byte(s)); return h.Sum(nil) }
	return func(s string) string {
		s = anyUUID.ReplaceAllStringFunc(s, func(u string) string {
			b := mac("uuid" + u)
			b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
			return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		})
		return permsHash.ReplaceAllStringFunc(s, func(m string) string {
			return `"permissionsHash":"` + hex.EncodeToString(mac("perm"+m[19:83])) + `"`
		})
	}
}

// restamp moves a static file's time (Last-Modified and nginx's ETag, mtime-size) back by back.
func restamp(x *drupal.Exchange, back time.Duration) {
	m := nginxETag.FindStringSubmatch(x.Get("ETag"))
	t, err := http.ParseTime(x.Get("Last-Modified"))
	if m == nil || err != nil || back == 0 {
		return
	}
	t = t.Add(-back)
	for i := range x.Header {
		switch strings.ToLower(x.Header[i].Name) {
		case "etag":
			x.Header[i].Value = fmt.Sprintf(`"%x-%s"`, t.Unix(), m[2])
		case "last-modified":
			x.Header[i].Value = t.UTC().Format(http.TimeFormat)
		}
	}
}

// add files one recorded exchange: a JSON:API document's objects, a login form's answer, or a page.
func (d *DrupalSpec) add(viewer int, x *drupal.Exchange) {
	p, q, _ := strings.Cut(x.Target, "?")
	file := func(k string) {
		if d.login[k] == nil {
			d.login[k] = x
		}
	}
	switch {
	case isJSONAPI(p):
		if x.Status != 200 {
			return
		}
		if strings.TrimRight(p, "/") == "/jsonapi" {
			if viewer == 0 && d.objs.Entry == "" {
				d.objs.Entry = x.Body
			}
			return
		}
		d.objs.AddDocument(viewer, x.Body)
		return
	case p == "/session/token" || p == "/user/login_status":
		who := "0"
		if viewer != 0 {
			who = "user"
		}
		file(strings.TrimPrefix(path.Base(p), "login_") + ":" + who)
		return
	case x.Method == "POST" && p == "/user/login" && jsonFormat(q):
		file(jsonLoginKey(x))
		return
	case x.Method == "POST" && p == "/user/login":
		form, _ := url.ParseQuery(x.ReqBody)
		k := "wrong"
		switch {
		case x.Status == 303:
			if m := uidPath.FindStringSubmatch(x.Get("Location")); m != nil {
				k = "ok:" + m[1]
			}
		case x.Status == 403 && strings.Contains(x.Body, "failed login attempts for this account"):
			k = "flood-user"
		case x.Status == 403 && strings.Contains(x.Body, "from your IP address"):
			k = "flood-ip"
		case form.Get("name") == "" || form.Get("pass") == "":
			k = "empty"
		case strings.Contains(x.Body, "has not been activated or is blocked"):
			k = "blocked"
		case d.users[strings.ToLower(form.Get("name"))].UID == 0:
			k = "unknown"
		}
		file(k)
		return
	case x.Method == "POST" && p == "/user/password":
		form, _ := url.ParseQuery(x.ReqBody)
		d.resetFor = form.Get("name")
		file("reset-post")
		return
	case viewer == 0 && x.ReqHeader.Get("Cookie") != "" && strings.Contains(x.Body, "is a valid account, an email will be sent"):
		if d.login["reset:"+p] == nil {
			d.resetName["reset:"+p] = d.resetFor
		}
		file("reset:" + p)
		return
	}
	if viewer == 0 && x.Status == 404 && p != "/node/999" && x.Get("X-Generator") != "" && strings.HasPrefix(x.Get("Content-Type"), "text/html") {
		return // drupal404 answers every path Drupal does not know, through its caches as the lab's do
	}
	k := strconv.Itoa(viewer) + " " + x.Method + " " + p
	if jsonFormat(q) {
		k += "?_format=json"
	}
	if d.pages[k] == nil {
		d.pages[k] = x
	}
}

// jsonFormat reports whether a query asks for Drupal's json format.
func jsonFormat(rawQuery string) bool {
	q, _ := url.ParseQuery(rawQuery)
	return q.Get("_format") == "json"
}

// jsonLoginKey names a recorded JSON login's answer by what it says.
func jsonLoginKey(x *drupal.Exchange) string {
	b := x.Body
	switch {
	case x.Status == 200:
		return "json:ok"
	case x.Status == 500:
		return "json:bad"
	case strings.Contains(b, "only be accessed by anonymous"):
		return "json:anon-only"
	case strings.Contains(b, "flood"):
		return "json:flood-ip"
	case strings.Contains(b, "blocked"):
		return "json:blocked"
	case strings.Contains(b, "Missing credentials.name"):
		return "json:missing-name"
	case strings.Contains(b, "Missing credentials.pass"):
		return "json:missing-pass"
	case strings.Contains(b, "Missing credentials"):
		return "json:missing"
	}
	return "json:wrong"
}

var uidPath = regexp.MustCompile(`/user/(\d+)\?check_logged_in=1$`)

func isJSONAPI(p string) bool {
	return len(p) >= 8 && strings.EqualFold(p[:8], "/jsonapi") && (len(p) == 8 || p[8] == '/')
}

// state is a's CMS: its accounts' passwords (weak ones from the words people use, held until the
// session cracks them), the draft's host the session's own maze host.
func (d *DrupalSpec) state(s *Server, a *Adversary) *drupalState {
	if x, ok := d.states.Load(a.ID); ok {
		return x.(*drupalState)
	}
	st := &drupalState{hashed: map[string]string{}, weak: map[string]string{}, userFails: map[string][]time.Time{}, notes: map[string]string{}}
	rand.Read(st.key[:])
	var site drupal.Site
	json.Unmarshal(d.site, &site)
	st.site = &site
	w := s.P.world
	if next := w.MazeNext(a.ID, d.host); len(next) > 0 {
		st.maze = next[0]
		site.Replace(d.draft, st.maze)
		if login, _, ok := w.MazeLogin(st.maze); ok && d.draftPath != "" {
			if h := w.MazeLinux(st.maze); h != nil && h.Account(login) != nil {
				st.home = h.Account(login).Home
				site.Replace(d.draftPath, st.home)
			}
		}
	}
	// Minted again by a racing first request, Pending hands back the same secrets.
	for _, u := range d.users {
		if slices.Contains(d.Weak, u.Name) {
			st.weak[u.Name] = d.weak(s, a, st, u.Name)
		}
	}
	x, _ := d.states.LoadOrStore(a.ID, st)
	return x.(*drupalState)
}

// weak issues name's password, pending and held: a word and a year. The reused account's is also his
// ssh password on the CMS host, and the one he gave the account on the maze host the draft names.
// shortcut: an ssh logon tried on the CMS host before the session reached the CMS gets a strong
// password there (Peek), which the CMS then shares; mint through a tracker hook if that matters.
func (d *DrupalSpec) weak(s *Server, a *Adversary, st *drupalState, name string) string {
	taken := func(pw string) bool {
		return slices.Contains(s.T.SecretsFor("drupal", name), pw) || (name == d.Reuse && slices.Contains(s.T.SecretsFor("ssh", name+"@"+d.host), pw))
	}
	chosen := weakPassword(taken)
	pw := chosen
	hold := func(realm, user string) {
		if got := s.T.Pending(a, realm, user, pw); got != chosen {
			pw = got // a strong one it already had: unguessable, nothing to hold
			return
		}
		s.T.Hold(realm, user, pw)
		st.held = append(st.held, [3]string{realm, user, pw})
	}
	if name == d.Reuse {
		hold("ssh", name+"@"+d.host)
		if login, _, ok := s.P.world.MazeLogin(st.maze); ok {
			hold("ssh", login+"@"+st.maze)
		}
	}
	hold("drupal", name)
	return pw
}

// weakPassword is a password a person picks and a cracker's rules find: a word, a year, maybe a
// mark. One no session holds yet, so its use names the session.
func weakPassword(taken func(string) bool) string {
	for i := 0; i < 4096; i++ {
		w := pwWords[randInt(len(pwWords))]
		pw := strings.ToUpper(w[:1]) + w[1:] + strconv.Itoa(2019+randInt(8)) + []string{"", "!", "1", "!!"}[randInt(4)]
		if i > 64 {
			pw += strconv.Itoa(randInt(100))
		}
		if !taken(pw) {
			return pw
		}
	}
	return randPassword(salt.For(""), "drupal", "") // every likely one taken: a person's stronger one
}

// password is name's password in a's session: weak and held, or strong and issued only if shown.
func (d *DrupalSpec) password(s *Server, a *Adversary, st *drupalState, name string) string {
	if pw, ok := st.weak[name]; ok {
		return pw
	}
	return s.T.Peek(a, "drupal", name)
}

// hashes fills the session's site with its accounts' password hashes, bcrypt as Drupal stores them,
// and reports whether it hashed any. The caller holds st. Only a request whose filter or sort reads
// pass needs them: hashing is slow on purpose.
func (d *DrupalSpec) hashes(s *Server, a *Adversary, st *drupalState) bool {
	filled := false
	for i := range st.site.Users {
		u := &st.site.Users[i]
		if u.UID == 0 {
			continue
		}
		pw := d.password(s, a, st, u.Name)
		if st.hashed[u.Name] == pw && u.Pass != nil {
			continue
		}
		drupalHashing <- struct{}{}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 10)
		<-drupalHashing
		if err != nil {
			continue
		}
		hs := "$2y$" + string(h[4:]) // PHP's password_hash spelling
		u.Pass, st.hashed[u.Name], filled = &hs, pw, true
	}
	return filled
}

// readsPass reports whether any filter or sort path names the pass field.
func readsPass(paths []string) bool {
	return slices.ContainsFunc(paths, func(p string) bool { return slices.Contains(strings.Split(p, "."), "pass") })
}

// content is the session's own text in a recorded page or resource object: its maze host where the
// draft names the lab's, and that host's account's home for the data room.
func (d *DrupalSpec) content(st *drupalState) func(string) string {
	return func(s string) string {
		if st.maze == "" {
			return s
		}
		s = strings.ReplaceAll(s, d.draft, st.maze)
		if st.home != "" {
			s = strings.ReplaceAll(s, strings.ReplaceAll(d.draftPath, "/", `\/`), strings.ReplaceAll(st.home, "/", `\/`))
			s = strings.ReplaceAll(s, d.draftPath, st.home)
		}
		return s
	}
}

// drupalViewer is the uid a's session cookie is logged in as, 0 for none, and the cookie's sid.
func (d *DrupalSpec) viewer(r *http.Request, name string) (int, string) {
	c, err := r.Cookie(name)
	if err != nil {
		return 0, ""
	}
	if v, ok := d.sessions.Load(c.Value); ok {
		return v.(int), c.Value
	}
	return 0, ""
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,252})(:[0-9]{1,5})?$`)

// siteHost is the name the request used, as Drupal reflects it; one that is no plain host name is
// the site's own.
func (d *DrupalSpec) siteHost(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if !hostName.MatchString(h) {
		return d.vhost
	}
	return h
}

// sessionName is Drupal's cookie name for host: SESS (SSESS over https) and a hash of the cookie domain.
func sessionName(host string, secure bool) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	sum := sha256.Sum256([]byte(strings.TrimPrefix(host, ".")))
	if secure {
		return "SSESS" + hex.EncodeToString(sum[:])[:32]
	}
	return "SESS" + hex.EncodeToString(sum[:])[:32]
}

// drupalReq is one request's view of the site: the name and scheme it used, its session cookie.
type drupalReq struct {
	host, scheme, cookie string
	secure               bool
}

// setCookie is Drupal's session cookie for sid, as PHP writes it.
func (q drupalReq) setCookie(sid string) string {
	exp := time.Now().Add(2000000 * time.Second).UTC().Format(http.TimeFormat)
	sec := ""
	if q.secure {
		sec = "; secure"
	}
	return q.cookie + "=" + sid + "; expires=" + exp + "; Max-Age=2000000; path=/" + cookieDomain(q.host) + sec + "; HttpOnly; SameSite=Lax"
}

func (s *Server) drupal(m *Module, a *Adversary, r *http.Request) *Response {
	d := m.Respond.Drupal
	a = s.T.Root(a)
	st := d.state(s, a)
	q := drupalReq{host: d.siteHost(r), scheme: "http://", secure: r.TLS != nil}
	if q.secure {
		q.scheme = "https://"
	}
	q.cookie = sessionName(q.host, q.secure)
	viewer, sid := d.viewer(r, q.cookie)
	p := r.URL.Path
	asJSON := jsonFormat(r.URL.RawQuery)
	ev := map[string]any{"adversary": a.ID, "method": r.Method, "uri": truncate(r.RequestURI, 4096)}
	if viewer != 0 {
		ev["viewer"] = viewer
	}
	var resp *Response
	outcome := "probe"
	switch {
	case isJSONAPI(p):
		resp, outcome = s.drupalAPI(d, a, st, r, viewer, q, ev)
	case p == "/user/login" && r.Method == "POST" && asJSON:
		resp, outcome = s.drupalJSONLogin(d, a, st, r, viewer, q, ev)
	case p == "/user/login" && r.Method == "POST" && viewer == 0:
		resp, outcome = s.drupalLogin(d, a, st, r, q, ev)
	case p == "/user/password" && r.Method == "POST" && viewer == 0:
		resp, outcome = s.drupalReset(d, a, st, r, q, ev)
	case (p == "/session/token" || p == "/user/login_status" && asJSON) && r.Method == "GET":
		resp = d.token(st, p, viewer, sid, q)
	case p == "/user/logout/confirm" && r.Method == "POST" && viewer != 0:
		d.sessions.Delete(sid)
		x := d.pages[strconv.Itoa(viewer)+" POST /user/logout/confirm"]
		if x == nil {
			x = d.pages["0 GET /user/logout/confirm"] // anonymous: a redirect home
		}
		resp = d.page(st, x, q, nil)
		resp.Header["Set-Cookie"] = []string{q.cookie + "=deleted; expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; path=/" + cookieDomain(q.host) + "; HttpOnly"}
		ev["logout"] = true
	default:
		if viewer == 0 && r.Method == "GET" {
			resp = d.resetMessage(st, r, q)
		}
		if resp == nil {
			resp = d.htmlPage(st, r, viewer, q)
		}
		if viewer != 0 {
			outcome = "editor"
		}
	}
	resp.trigger, resp.mod = m.trigger(outcome), m
	ev["status"], ev["trigger"] = resp.Status, resp.trigger
	if ids := m.plugin.Attack[resp.trigger]; len(ids) > 0 { // recorded when handle fires the trigger
		ev["attack"] = ids
	}
	s.Tel.Log("drupal", ev)
	return resp
}

func hostOnly(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

// cookieDomain is the session cookie's domain attribute as SessionConfiguration sets it: only for a
// name of three or more labels, never an address.
func cookieDomain(host string) string {
	h := hostOnly(host)
	if strings.Count(h, ".") < 2 || net.ParseIP(h) != nil {
		return ""
	}
	return "; domain=." + h
}

// drupalAPI answers JSON:API: the engine evaluates the request against the session's content, the
// core writes the recorded objects it names.
func (s *Server) drupalAPI(d *DrupalSpec, a *Adversary, st *drupalState, r *http.Request, viewer int, q drupalReq, ev map[string]any) (*Response, string) {
	target := r.RequestURI
	if !strings.HasPrefix(target, "/") {
		target = r.URL.RequestURI()
	}
	if s.Pool == nil {
		return &Response{Status: 502, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(nginx502)}, "probe"
	}
	st.Lock()
	call := func() (res drupal.Result, err error) {
		err = s.Pool.Call("drupal", drupal.Request{Method: r.Method, Target: target, Viewer: viewer, Site: st.site}, &res)
		return res, err
	}
	res, err := call()
	if err == nil && readsPass(res.Paths) && d.hashes(s, a, st) {
		res, err = call() // the first answer read no hashes
	}
	if err != nil {
		st.Unlock()
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "drupal", "err": err.Error()})
		return &Response{Status: 502, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(nginx502)}, "probe"
	}
	if res.Err == nil && readsPass(res.Paths) {
		if st.passQ++; st.passQ >= drupalCrack && !st.cracked {
			st.cracked, ev["cracked"] = true, true
			for _, h := range st.held {
				s.T.Release(h[0], h[1], h[2])
			}
		}
	}
	var rep drupal.Reply
	if res.Doc != "notfound" {
		rep = d.objs.Respond(res, viewer, q.scheme+q.host, "http://"+d.recHost, r.Method, q.scheme+q.host+target, &st.cache, d.content(st)) // the page cache keys the whole URL
	}
	st.Unlock()
	ev["class"], ev["doc"] = res.Class, res.Doc
	if res.Doc != "entry" && res.Doc != "notfound" {
		ev["matched"] = res.Matched
	}
	if len(res.Paths) > 0 {
		var ps []string
		for _, p := range res.Paths {
			ps = append(ps, truncate(p, 256))
		}
		ev["paths"] = ps
	}
	if res.Doc == "notfound" {
		return d.drupal404(st, r, viewer, q), "probe"
	}
	h := http.Header{}
	for _, l := range rep.Header {
		h[l.Name] = append(h[l.Name], l.Value) // as Drupal spells them (Content-language)
	}
	return &Response{Status: rep.Status, Header: h, Body: []byte(rep.Body), chunked: rep.Chunked}, res.Class
}

// nginx502 is nginx's page when PHP-FPM does not answer.
const nginx502 = "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"

// flood reports whether Drupal's flood control blocks a's logins: from its address, and for the
// account name ("" for none). The caller holds st.
func (st *drupalState) flood(name string, now time.Time) (ip, user bool) {
	recent := func(ts []time.Time, w time.Duration) []time.Time {
		return slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) > w })
	}
	st.fails = recent(st.fails, floodIPWindow)
	if name != "" {
		st.userFails[name] = recent(st.userFails[name], floodUserWindow)
	}
	return len(st.fails) >= floodIP, name != "" && len(st.userFails[name]) >= floodUser
}

// failed registers a failed login, for the account name if it is one.
func (st *drupalState) failed(name string, now time.Time) {
	st.fails = append(st.fails, now)
	if name != "" {
		st.userFails[name] = append(st.userFails[name], now)
	}
}

// logon is a login attempt's outcome before the form's or the JSON route's answer is chosen: the
// account named (any case) and its key (ok:<uid>, wrong, unknown, blocked, flood-ip, flood-user).
// guessed says an uncommon guess logged on (Guess).
func (s *Server) drupalLogon(d *DrupalSpec, a *Adversary, st *drupalState, name, pass string, userFlood bool) (u drupal.User, k string, guessed bool) {
	u, known := d.users[strings.ToLower(name)]
	now := time.Now()
	st.Lock()
	ipBlocked, userBlocked := st.flood(u.Name, now)
	st.Unlock()
	k = "wrong"
	switch {
	case known && u.Status == 0:
		k = "blocked"
	case ipBlocked:
		k = "flood-ip"
	case known && userFlood && userBlocked:
		k = "flood-user"
	case !known:
		k = "unknown"
	case d.login["ok:"+strconv.Itoa(u.UID)] == nil: // no recorded session to serve it (the admin)
	default:
		d.password(s, a, st, u.Name) // the account's password exists before anyone tries it
		var ok bool
		if ok, guessed = s.passwordLogon(a, "drupal", u.Name, u.Name, pass, true, func() bool { return s.T.CheckIssued(a, "drupal", u.Name, pass) }); ok {
			k = "ok:" + strconv.Itoa(u.UID)
		}
	}
	st.Lock()
	switch {
	case k == "wrong" || k == "unknown":
		st.failed(u.Name, now)
	case strings.HasPrefix(k, "ok:"):
		delete(st.userFails, u.Name) // a logon clears the account's flood
	}
	st.Unlock()
	ev := credEvent(a.ID, "drupal", name, pass, strings.HasPrefix(k, "ok:"))
	s.hideLure(ev, pass)
	if guessed {
		ev["guessed"] = true
	}
	s.Tel.Log("cred_tried", ev)
	return u, k, guessed
}

// drupalLogin is the login form's submission: a password this session (or another) was issued logs
// on; the name is echoed as Drupal echoes it.
func (s *Server) drupalLogin(d *DrupalSpec, a *Adversary, st *drupalState, r *http.Request, q drupalReq, ev map[string]any) (*Response, string) {
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		return d.htmlPage(st, r, 0, q), "fail"
	}
	name, pass := r.PostForm.Get("name"), r.PostForm.Get("pass")
	if r.PostForm.Get("form_id") != "user_login_form" {
		return d.htmlPage(st, r, 0, q), "probe"
	}
	k, u, guessed := "empty", drupal.User{}, false
	if strings.TrimSpace(name) != "" && pass != "" {
		u, k, guessed = s.drupalLogon(d, a, st, name, pass, true)
	}
	ev["login"] = k
	x := d.login[k]
	if x == nil {
		x = d.login["wrong"]
	}
	if !strings.HasPrefix(k, "ok:") {
		var recName string
		if f, err := url.ParseQuery(x.ReqBody); err == nil {
			recName = f.Get("name")
		}
		echo := []rune(name)
		echo = echo[:min(len(echo), 60)]
		return d.page(st, x, q, func(b string) string {
			if recName == "" {
				return b
			}
			b = strings.ReplaceAll(b, `name="name" value="`+recName+`"`, `name="name" value="`+phpEscape(string(echo))+`"`)
			return strings.ReplaceAll(b, `<em class="placeholder">`+recName+`</em>`, `<em class="placeholder">`+phpEscape(string(echo))+`</em>`)
		}), "fail"
	}
	sid := randFrom("0123456789abcdefghijklmnopqrstuv", 26)
	d.sessions.Store(sid, u.UID)
	s.T.BindToken(a, sid)
	resp := d.page(st, x, q, nil)
	resp.Header["Set-Cookie"] = []string{q.setCookie(sid)}
	return resp, map[bool]string{true: "guessed", false: "login"}[guessed]
}

var jsonLoggedIn = regexp.MustCompile(`^\{"current_user":\{"uid":"\d+","name":"(?:[^"\\]|\\.)*"\},"csrf_token":"[^"]*","logout_token":"[^"]*"\}$`)

// drupalJSONLogin is user.login.http (POST /user/login?_format=json), which JSON:API's serialization
// brings: the same accounts and flood as the form, Drupal's JSON answers.
func (s *Server) drupalJSONLogin(d *DrupalSpec, a *Adversary, st *drupalState, r *http.Request, viewer int, q drupalReq, ev map[string]any) (*Response, string) {
	var cred struct {
		Name *string `json:"name"`
		Pass *string `json:"pass"`
	}
	k, u, guessed := "json:anon-only", drupal.User{}, false
	if viewer == 0 {
		b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64<<10))
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case err != nil || ct != "application/json" || json.Unmarshal(b, &cred) != nil:
			k = "json:bad" // the serializer throws: a 500
		case cred.Name == nil && cred.Pass == nil:
			k = "json:missing"
		case cred.Name == nil:
			k = "json:missing-name"
		case cred.Pass == nil:
			k = "json:missing-pass"
		default:
			var lk string
			u, lk, guessed = s.drupalLogon(d, a, st, *cred.Name, *cred.Pass, false) // measured: no account flood here
			k = "json:" + map[string]string{"blocked": "blocked", "flood-ip": "flood-ip"}[lk]
			if strings.HasPrefix(lk, "ok:") {
				k = "json:ok"
			} else if k == "json:" {
				k = "json:wrong"
			}
		}
	}
	ev["login"] = k
	x := d.login[k]
	if x == nil {
		x = d.login["json:wrong"]
	}
	if k != "json:ok" {
		return d.page(st, x, q, nil), map[bool]string{true: "probe", false: "fail"}[k == "json:bad" || k == "json:anon-only"]
	}
	sid := randFrom("0123456789abcdefghijklmnopqrstuv", 26)
	d.sessions.Store(sid, u.UID)
	s.T.BindToken(a, sid)
	resp := d.page(st, x, q, nil)
	if jsonLoggedIn.Match(resp.Body) {
		name, _ := json.Marshal(u.Name)
		resp.Body = []byte(fmt.Sprintf(`{"current_user":{"uid":"%d","name":%s},"csrf_token":"%s","logout_token":"%s"}`,
			u.UID, strings.ReplaceAll(string(name), "/", `\/`), st.token("rest", sid), st.token("logout", sid)))
	}
	resp.Header["Set-Cookie"] = []string{q.setCookie(sid)}
	return resp, map[bool]string{true: "guessed", false: "login"}[guessed]
}

// token is the session's CSRF token for purpose: stable for the session, like Drupal's.
func (st *drupalState) token(purpose, sid string) string {
	mac := hmac.New(sha256.New, st.key[:])
	mac.Write([]byte(purpose + "\x00" + sid))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:43]
}

// token answers /session/token and /user/login_status: anonymous, a fresh token each time (no
// session holds it), logged in the session's own.
func (d *DrupalSpec) token(st *drupalState, p string, viewer int, sid string, q drupalReq) *Response {
	who := "0"
	if viewer != 0 {
		who = "user"
	}
	k := "status:" + who
	if p == "/session/token" {
		k = "token:" + who
	}
	resp := d.page(st, d.login[k], q, nil)
	if p == "/session/token" {
		var b [32]byte
		rand.Read(b[:])
		resp.Body = []byte(base64.RawURLEncoding.EncodeToString(b[:]))
		if viewer != 0 {
			resp.Body = []byte(st.token("rest", sid))
		}
	}
	return resp
}

// drupalReset is the password reset form's submission: Drupal says the same for any name, on the
// next page, so it starts an anonymous session to carry the message.
func (s *Server) drupalReset(d *DrupalSpec, a *Adversary, st *drupalState, r *http.Request, q drupalReq, ev map[string]any) (*Response, string) {
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		return d.htmlPage(st, r, 0, q), "probe"
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if r.PostForm.Get("form_id") != "user_pass" || name == "" { // shortcut: the empty form's error is not recorded; it renders the form again
		return d.htmlPage(st, r, 0, q), "probe"
	}
	sid := randFrom("0123456789abcdefghijklmnopqrstuv", 26)
	st.Lock()
	if len(st.notes) >= 16 {
		clear(st.notes)
	}
	st.notes[sid] = name
	st.Unlock()
	s.T.BindToken(a, sid)
	ev["reset_user"] = clean(name, credMax) // a user name, logged in clear as cred_tried's are
	resp := d.page(st, d.login["reset-post"], q, nil)
	resp.Header["Set-Cookie"] = []string{q.setCookie(sid)}
	return resp, "fail"
}

// resetMessage is the page after a password reset, with its message, if r carries the session the
// reset started; nil for any other request. The message shows once.
// shortcut: only the front page and the login form were recorded with it; another page drops it.
func (d *DrupalSpec) resetMessage(st *drupalState, r *http.Request, q drupalReq) *Response {
	c, err := r.Cookie(q.cookie)
	if err != nil {
		return nil
	}
	st.Lock()
	name, ok := st.notes[c.Value]
	delete(st.notes, c.Value)
	st.Unlock()
	k := "reset:" + path.Clean("/"+r.URL.Path)
	if !ok || d.login[k] == nil {
		return nil
	}
	echo := []rune(name)
	echo = echo[:min(len(echo), 254)]
	rec := d.resetName[k]
	return d.page(st, d.login[k], q, func(b string) string {
		return strings.ReplaceAll(b, `<em class="placeholder">`+rec+`</em>`, `<em class="placeholder">`+phpEscape(string(echo))+`</em>`)
	})
}

// phpEscape is Html::escape: htmlspecialchars with ENT_QUOTES.
func phpEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;").Replace(s)
}

var staticExt = regexp.MustCompile(`(?i)\.(txt|log)$`)

// htmlPage is a page as Drupal behind nginx serves it: the viewer's recording of the path, nginx's
// own rules for files, Drupal's 404 for the rest.
func (d *DrupalSpec) htmlPage(st *drupalState, r *http.Request, viewer int, q drupalReq) *Response {
	p := path.Clean("/" + r.URL.Path)
	if jsonFormat(r.URL.RawQuery) {
		p += "?_format=json"
	}
	method := r.Method
	if method == "HEAD" || method == "POST" { // a POST to a page that is no form renders it
		method = "GET"
	}
	v := strconv.Itoa(viewer)
	if x := d.pages[v+" "+method+" "+p]; x != nil {
		return d.cached(st, r, viewer, q, x)
	}
	if x := d.pages["0 "+method+" "+p]; x != nil && (x.Get("X-Generator") == "" || viewer == 0) {
		return d.cached(st, r, viewer, q, x) // nginx's own answer, the same for everyone
	}
	switch {
	case strings.Contains(p, "/."): // location ~ (^|/)\. { return 403; }
		return d.page(st, d.pages["0 GET /.env"], q, nil)
	case staticExt.MatchString(p): // location ~* \.(txt|log)$ { deny all; }
		return d.page(st, d.pages["0 GET /CHANGELOG.txt"], q, nil)
	case strings.HasSuffix(strings.ToLower(p), ".php"): // no such script: try_files =404
		return d.page(st, d.pages["0 GET /wp-login.php"], q, nil)
	}
	return d.drupal404(st, r, viewer, q)
}

// drupal404 is Drupal's page not found, as the viewer sees it: the page cache serves an anonymous
// one again, and after the first the dynamic cache holds its sub-request (per viewer kind).
func (d *DrupalSpec) drupal404(st *drupalState, r *http.Request, viewer int, q drupalReq) *Response {
	x := d.pages["0 GET /node/999"]
	if viewer != 0 {
		if e := d.pages[strconv.Itoa(viewer)+" GET /admin/nosuch"]; e != nil {
			x = e
		}
	}
	resp := d.cached(st, r, viewer, q, x)
	st.Lock()
	seen := st.seen404[min(viewer, 1)]
	st.seen404[min(viewer, 1)] = true
	st.Unlock()
	from, to := "sub-request: HIT", "sub-request: MISS"
	if seen {
		from, to = to, from
	}
	for i, v := range resp.Header["X-Drupal-Dynamic-Cache"] {
		resp.Header["X-Drupal-Dynamic-Cache"][i] = strings.Replace(v, from, to, 1)
	}
	return resp
}

// cached serves an anonymous page through the session's page cache, as Drupal's would: the same
// bytes again, marked a hit.
func (d *DrupalSpec) cached(st *drupalState, r *http.Request, viewer int, q drupalReq, x *drupal.Exchange) *Response {
	if viewer != 0 || r.Method != "GET" || x.Get("X-Drupal-Cache") != "MISS" {
		return d.page(st, x, q, nil)
	}
	uri := q.scheme + q.host + r.RequestURI
	st.Lock()
	rep, ok := st.cache.Get(uri)
	st.Unlock()
	if ok {
		return fromReply(rep)
	}
	resp := d.page(st, x, q, nil)
	rep = drupal.Reply{Status: resp.Status, Body: string(resp.Body), Chunked: resp.chunked}
	for _, l := range x.Header {
		if v := resp.Header[l.Name]; len(v) > 0 {
			rep.Header = append(rep.Header, drupal.HeaderLine{Name: l.Name, Value: v[0]})
		}
	}
	st.Lock()
	st.cache.Put(uri, rep)
	st.Unlock()
	return resp
}

func fromReply(rep drupal.Reply) *Response {
	h := http.Header{}
	for _, l := range rep.Header {
		h[l.Name] = append(h[l.Name], l.Value)
	}
	return &Response{Status: rep.Status, Header: h, Body: []byte(rep.Body), chunked: rep.Chunked}
}

var (
	buildID   = regexp.MustCompile(`form-[A-Za-z0-9_-]{43}`)
	csrfToken = regexp.MustCompile(`(token=|contextual-token="|theme_token":"|name="form_token" value=")([A-Za-z0-9_-]{43})`)
	dashes    = regexp.MustCompile(`-+`)
)

// page is recording x as this session gets it: the request's scheme and host, the session's own
// content, new form build IDs, the session's own CSRF tokens; edit changes the body further.
func (d *DrupalSpec) page(st *drupalState, x *drupal.Exchange, q drupalReq, edit func(string) string) *Response {
	site := strings.NewReplacer("http://"+d.recHost, q.scheme+q.host, `http:\/\/`+d.recHost, strings.ReplaceAll(q.scheme, "/", `\/`)+q.host, d.recHost, q.host)
	h := http.Header{}
	for _, l := range x.Header {
		switch strings.ToLower(l.Name) {
		case "server", "date", "connection", "content-length", "transfer-encoding", "set-cookie":
			continue
		}
		h[l.Name] = append(h[l.Name], site.Replace(l.Value))
	}
	body := x.Body
	if x.Get("X-Generator") != "" {
		body = d.content(st)(body)
	}
	body = site.Replace(body)
	if edit != nil {
		body = edit(body)
	}
	// form_build_id is new each time a form is built; its selector spells it in lower case
	ids := map[string]string{}
	for _, id := range buildID.FindAllString(body, -1) {
		if _, ok := ids[id]; !ok && strings.Contains(body, `value="`+id+`"`) {
			var b [32]byte
			rand.Read(b[:])
			ids[id] = "form-" + base64.RawURLEncoding.EncodeToString(b[:])
		}
	}
	for old, nu := range ids {
		body = strings.ReplaceAll(body, old, nu)
		body = strings.ReplaceAll(body, selector(old), selector(nu))
	}
	body = csrfToken.ReplaceAllStringFunc(body, func(m string) string {
		i := len(m) - 43
		mac := hmac.New(sha256.New, st.key[:])
		mac.Write([]byte(m[i:]))
		return m[:i] + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:43]
	})
	return &Response{Status: x.Status, Header: h, Body: []byte(body), chunked: x.Chunked}
}

// selector is Html::getId's spelling of a form build ID (data-drupal-selector).
func selector(id string) string {
	return dashes.ReplaceAllString(strings.ReplaceAll(strings.ToLower(id), "_", "-"), "-")
}
