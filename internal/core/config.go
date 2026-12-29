package core

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	ttemplate "text/template"
	"time"

	"gopkg.in/yaml.v3"

	"labrea/internal/shell"
	"labrea/internal/winshell"
	"labrea/internal/world"
)

// Persona is one environment: server profile, enabled plug-ins, base world, egress profile.
// Personas give no delay parameters (design: Schema).
type Persona struct {
	Name    string            `yaml:"name"`
	Server  ServerProfile     `yaml:"server"`
	Vars    map[string]string `yaml:"vars"`
	Plugins []string          `yaml:"plugins"`
	World   string            `yaml:"world"`
	Egress  string            `yaml:"egress"` // timeout | refused | dns
	// Identity is what a deployment seed varies, so no two deployments are the same company.
	Identity *world.Identity `yaml:"identity"`

	dir       string
	world     *world.World
	plugins   []*Plugin
	pages     map[string][]byte
	notFound  []byte
	tooLong   []byte
	forbidden []byte               // IIS's 403 page; nil without server.forbidden
	folders   map[string]bool      // the site's folders the persona knows (loadFolders), as route matches paths
	browse    map[string]bool      // those with directory browsing on
	rw        func([]byte) []byte  // the identity rewrite; nil reads files as written
	ch        *world.Choices       // the persona's per-deployment choices in its files
	static    map[string]time.Time // generated static files -> their time on the web server's disk
	gen       *world.Generated
	ownPaths  []string // plug-in folders whose product has its own paths (paths: own)
	path      string   // the persona file and plug-in folder it was loaded from: worlds inside the maze load them again
	pluginDir string
	icon      []byte // the site's favicon.ico (favicon.go); nil without a brand
}

// Generated is what the deployment seed made of the persona's identity; nil without one.
func (p *Persona) Generated() *world.Generated { return p.gen }

// PublicZone is what the operator publishes for the company's domain (labrea -dns-records).
func (p *Persona) PublicZone(pub string) string { return p.world.PublicZone(pub) }

// read returns a persona or plug-in file as this deployment has it: its choices made, then rewritten.
func (p *Persona) read(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		b, err = p.ch.Expand(path, b)
	}
	if rw := p.rwFor(path); err == nil && rw != nil {
		b = rw(b)
	}
	return b, err
}

// rwFor is the rewrite for a persona or plug-in file. A plug-in whose product is not the persona's
// site (paths: own) keeps its paths: they are that product's, not the site's renamed ones.
func (p *Persona) rwFor(path string) func([]byte) []byte {
	for _, dir := range p.ownPaths {
		if strings.HasPrefix(path, dir+string(filepath.Separator)) && p.gen != nil {
			return p.gen.Names
		}
	}
	return p.rw
}

func (p *Persona) decode(path string, v any) error {
	b, err := p.read(path)
	if err != nil {
		return err
	}
	return decodeBytes(path, b, v)
}

type ServerProfile struct {
	Headers    map[string]string `yaml:"headers"`
	MaxURL     int               `yaml:"max_url"`
	Cookie     string            `yaml:"cookie"`
	Pages      map[string]string `yaml:"pages"` // path -> file
	NotFound   string            `yaml:"not_found"`
	URLTooLong string            `yaml:"url_too_long"`
	// Forbidden is IIS's 403 page, for a folder the site has with no default document and no
	// directory browsing (iissite.go); unset, such a folder answers as a missing page.
	Forbidden string `yaml:"forbidden"`
	// Folders are folders the site has besides those its pages and modules answer under (an IIS
	// install's aspnet_client); each brings the folders above it.
	Folders []string `yaml:"folders"`
	// Browse are folders with IIS directory browsing on.
	Browse []string `yaml:"browse"`
	// CaseInsensitive matches paths the way IIS does. Regex matchers add (?i) themselves.
	CaseInsensitive bool `yaml:"case_insensitive"`
}

// Plugin is one attack type, one web service product, or kinds of host in the maze. Data only.
type Plugin struct {
	Name     string `yaml:"name"`
	Category string `yaml:"category"` // attack-type | web-service | hosts
	// Paths "own": the plug-in's product has its own URL paths, which the identity rewrite leaves as
	// they are (the persona site's path renames are for the site's pages).
	Paths    string         `yaml:"paths"`
	Delay    DelayParams    `yaml:"delay"`
	StageMap map[string]int `yaml:"stage_map"`
	// Attack maps triggers to the MITRE ATT&CK techniques they show (attack.go); a trigger it
	// leaves out shows none.
	Attack  map[string][]string `yaml:"attack"`
	Modules []*Module           `yaml:"modules"`
	Tests   []Test              `yaml:"tests"`
	// Maze are kinds of generated host the plug-in adds to the persona's maze, as world.yaml's maze
	// roles; a template may be a class (linux, windows) where a plug-in cannot know host names.
	Maze []world.MazeRole `yaml:"maze"`
	// Hosts are named Linux hosts the plug-in adds to the world, in world.yaml's hosts schema.
	Hosts []*shell.Host `yaml:"hosts"`
	// Trees copy folders of the plug-in onto its hosts (a project checkout).
	Trees []Tree `yaml:"trees"`
	// Crumbs are text the plug-in adds to world hosts' files, leading to its hosts: host -> path ->
	// text, appended to a file the host has.
	Crumbs map[string]map[string]string `yaml:"crumbs"`
	// Tools are profiles for programs an adversary drops on a host, Linux or Windows.
	Tools []winshell.Tool `yaml:"tools"`
	// Services are network services the plug-in runs on world hosts (service.go).
	Services []*Service `yaml:"services"`
	// Public are names in the company's domain the plug-in adds to the world's dns.public.
	Public []world.PublicName `yaml:"public"`
	// Records are static records the plug-in adds to the AD zone (world dns.records): name -> address.
	Records map[string]string `yaml:"dns_records"`
	// AD are domain accounts and group memberships the plug-in adds to active_directory.
	AD  world.PluggedAD `yaml:"active_directory"`
	dir string

	// Canaries are credentials the plug-in plants, each session its own copy (canary.go).
	Canaries []Canary `yaml:"canaries"`
}

// Tree is a plug-in folder copied onto one of its hosts, owned by a user, with the umask-0002
// modes a user's checkout has.
type Tree struct {
	From     string   `yaml:"from"`     // folder in the plug-in
	Host     string   `yaml:"host"`     // one of the plug-in's hosts
	To       string   `yaml:"to"`       // where it goes
	Owner    string   `yaml:"owner"`    // user and group
	Verbatim []string `yaml:"verbatim"` // files the persona's names are not rewritten in (hashes, lockfiles)
	System   bool     `yaml:"system"`   // a package's files (0755 folders, 0644 files), not a user's checkout
}

type Module struct {
	Name      string  `yaml:"name"`
	CVE       string  `yaml:"cve"`
	Match     Match   `yaml:"match"`
	Respond   Respond `yaml:"respond"`
	Trigger   string  `yaml:"trigger"`
	Cost      float64 `yaml:"cost"`
	CostPerMB float64 `yaml:"cost_per_mb"`
	plugin    *Plugin
	re        *regexp.Regexp
	cves      []string // CVE's ids (cveIDs); an exploit's events carry them (cveShown)
}

type Match struct {
	Listener  string   `yaml:"listener"`
	Methods   []string `yaml:"methods"`
	Path      string   `yaml:"path"`
	PathRegex string   `yaml:"path_regex"`
}

// Respond configures one core responder. Kinds and the outcomes each can emit:
var outcomes = map[string][]string{
	"static": {""},
	"dump":   {""},
	"login":  {"view", "fail", "success", "guessed"}, // guessed: an uncommon guess logged on (Guess)
	"page":   {"", "denied"},
	"sql":    {"view", "inject", "program"},
	"upload": {"view", "reject", "accept"},
	// webshell: a request to an uploaded file; discover and lateral are how far its commands went.
	"webshell": {"static", "call", "discover", "lateral"},
	// vbinject: NemesIIS. probe has the signs but no breakout; inject ran no command; loader called
	// Assembly.Load (and ran no command that went further).
	"vbinject": {"probe", "inject", "command", "discover", "lateral", "loader"},
	// k8s: the cluster's API server or a kubelet. probe is unauthenticated or unanswered, denied is
	// RBAC's 403, read is any other answer; discover, lateral and deep are how far a request reached.
	"k8s": {"probe", "denied", "read", "discover", "lateral", "deep"},
	// winrm: WS-Management on the web host's address. probe is any request without a valid logon.
	"winrm": {"probe", "lateral"},
	// vite: a Vite dev server on a plug-in host. exploit reached an options evaluation, command ran a
	// program or touched files; discover and lateral are how far the commands went.
	"vite": {"probe", "exploit", "command", "discover", "lateral"},
	// node: a Node.js 26.15.0 JSON API (node.go). exploit is CVE-2026-143945's input or the public
	// PoC's probes and chain, command a script that ran a program; discover and lateral as vite's.
	"node": {"probe", "exploit", "command", "discover", "lateral"},
	// drupal: the newsroom CMS. enum read JSON:API, oracle filtered it, smuggle filtered through the
	// target_id path; fail, login and guessed (an uncommon guess logged on) are the login form; editor
	// a page a logged-in editor sees.
	"drupal": {"probe", "enum", "oracle", "smuggle", "fail", "login", "guessed", "editor"},
	// vmdir: vCenter's directory over LDAP (vcenter.go). exploit is an operation on a token a failed
	// SASL bind left on the connection; create an entry added, command another write, secrets a
	// search that returned secrets; discover a dump or an enumeration of groups and tenants.
	"vmdir": {"probe", "exploit", "create", "command", "secrets", "discover"},
	// vcenter: the vSphere Client's and the REST API's logons and inventory. fail is a refused
	// logon, login one that worked, guessed one an uncommon guess passed, discover an inventory read
	// with its session; page a file the landing page links (the VMCA root's download.zip).
	"vcenter": {"probe", "fail", "login", "guessed", "discover", "page"},
	// env: a dotenv file at the site's root that leaks the login its plug-in's login module names
	// (lure_user), with each session's own issued passwords (iissite.go).
	"env": {""},
	// redirect: a retired login address that sends the client on to the back office's login.
	"redirect": {""},
	// seep-env: a bait seep site's settings file, relayed by its app (seepenv.go). It leaks the
	// account its plug-in's sealed canary names, with each session's own issued password.
	"seep-env": {""},
}

// listeners are the core's own-address services besides the web server; a module names one, or a
// service of its plug-in, to answer there instead of on the web.
var listeners = map[string]bool{"": true, "k8s-api": true, "kubelet": true, "winrm": true, "seep": true}

type Respond struct {
	Kind        string              `yaml:"kind"`
	Status      int                 `yaml:"status"`
	ContentType string              `yaml:"content_type"`
	BodyFile    string              `yaml:"body_file"`
	Tables      []string            `yaml:"tables"`     // dump
	Table       string              `yaml:"table"`      // login: credential table
	UserField   string              `yaml:"user_field"` // login
	PassField   string              `yaml:"pass_field"` // login
	Template    string              `yaml:"template"`   // login, page
	Success     string              `yaml:"success"`    // login: redirect after login
	AuthCookie  string              `yaml:"auth_cookie"`
	Login       string              `yaml:"login"`      // page: where unauthenticated requests go; login: its own address, for lure kits; redirect: where it sends
	LureUser    string              `yaml:"lure_user"`  // login: the integration account in table a lure kit leaks (labrea -lure)
	Pages       map[string]PageSpec `yaml:"pages"`      // page: name -> content
	Param       string              `yaml:"param"`      // sql: query-string parameter the app concatenates
	Query       string              `yaml:"query"`      // sql: the app's SQL, with {input} where the parameter goes
	Deny        []string            `yaml:"deny"`       // upload: rejected name endings, matched case-sensitively like the flawed filter
	MaxBytes    int                 `yaml:"max_bytes"`  // upload, webshell: request body limit (ASP.NET maxRequestLength)
	ErrorFile   string              `yaml:"error_file"` // upload, webshell: the runtime error page for unhandled exceptions; sql: the 500 page a database error shows, if any
	Executable  []string            `yaml:"executable"` // webshell: extensions IIS runs as handlers
	Hidden      []string            `yaml:"hidden"`     // webshell: extensions request filtering hides (404)
	Broken      []string            `yaml:"broken"`     // webshell: extensions whose handler fails to compile an upload (500)
	Tools       []winshell.Tool     `yaml:"tools"`      // webshell: profiles for known post-exploitation programs
	Vite        *ViteSpec           `yaml:"vite"`       // vite: the dev server
	Node        *NodeSpec           `yaml:"node"`       // node: the JSON API
	Drupal      *DrupalSpec         `yaml:"drupal"`     // drupal: the CMS
	VMDir       *VMDirSpec          `yaml:"vmdir"`      // vmdir: the vCenter directory
	VCenter     *VCenterWeb         `yaml:"vcenter"`    // vcenter: which of vCenter's web front ends
	// IdleTimeout is vbinject's app pool idle time-out (a Go duration; IIS's default, 20m, when
	// empty; 0 turns it off): a session idle longer than it finds its app domain recycled.
	IdleTimeout string `yaml:"idle_timeout"`
	idle        time.Duration
	errorPage   []byte
	body        []byte
	tmpl        *template.Template
	errTmpl     *ttemplate.Template // sql: error_file, as text/template so the runtime's closing comments survive; values go through html
}

type PageSpec struct {
	Title   string   `yaml:"title"`
	Table   string   `yaml:"table"`
	Columns []string `yaml:"columns"`
}

type Test struct {
	Name     string   `yaml:"name"`
	Requires []string `yaml:"requires"`
	Steps    []Step   `yaml:"steps"`
}

type Step struct {
	Logon   *TestLogon        `yaml:"logon"` // instead of request: a logon to an own-address listener
	Request TestRequest       `yaml:"request"`
	Expect  TestExpect        `yaml:"expect"`
	Capture map[string]string `yaml:"capture"` // name -> regex (group 1 if present)
}

type TestRequest struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Form    map[string]string `yaml:"form"`
	Cookies bool              `yaml:"cookies"` // send cookies set by earlier steps
	Upload  *TestUpload       `yaml:"upload"`  // send one file as multipart/form-data
	// Listener sends the request to one of the core's own-address listeners, or a service of the
	// plug-in (by its name), instead of the web.
	Listener string            `yaml:"listener"`
	Header   map[string]string `yaml:"header"`
	Body     string            `yaml:"body"` // raw request body
	// From and UserAgent stand for another client (a second worker of the same run); default
	// 192.0.2.10 and curl.
	From      string `yaml:"from"`
	UserAgent string `yaml:"user_agent"`
}

// TestLogon is a client logon to the domain listeners: service smb, kerberos, winrm or rdp.
type TestLogon struct {
	Service  string `yaml:"service"`
	User     string `yaml:"user"`
	Domain   string `yaml:"domain"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
}

type TestUpload struct {
	Name string `yaml:"name"`
	Data string `yaml:"data"`
}

type TestExpect struct {
	Status      int               `yaml:"status"`
	Contains    []string          `yaml:"contains"`
	NotContains []string          `yaml:"not_contains"`
	Header      map[string]string `yaml:"header"`
	BodyEquals  string            `yaml:"body_equals"`
	Stage       *int              `yaml:"stage"`
	OK          *bool             `yaml:"ok"` // logon steps: whether it worked
}

// static reports whether IIS's static file handler serves path, not ASP.NET.
func static(path string) bool {
	return strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".txt")
}

func decodeStrict(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return decodeBytes(path, b, v)
}

func decodeBytes(path string, b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

var varRe = regexp.MustCompile(`\$\{(\w+)\}`)

var htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

// expand replaces ${name} from vars; unknown names are an error so typos fail at load.
func expand(s string, vars map[string]string) (string, error) {
	var missing string
	out := varRe.ReplaceAllStringFunc(s, func(m string) string {
		k := varRe.FindStringSubmatch(m)[1]
		v, ok := vars[k]
		if !ok {
			missing = k
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("unknown variable ${%s}", missing)
	}
	return out, nil
}

// EnablePlugins are plug-ins the operator turns on beside the persona's own list (-enable-plugins):
// names, or "all" for every plug-in in the plug-in folder.
var EnablePlugins []string

// LoadPersona reads a persona, its world and its plug-ins (from pluginDir/<name>/plugin.yaml), as
// the operator's flags make it.
func LoadPersona(path, pluginDir string) (*Persona, error) {
	return LoadPersonaWith(path, pluginDir, world.RootOpts())
}

// LoadPersonaWith is LoadPersona as the world o: the root, or a world inside the maze.
func LoadPersonaWith(path, pluginDir string, o world.Opts) (*Persona, error) {
	ch, err := world.LoadChoices(filepath.Dir(path), o)
	if err != nil {
		return nil, err
	}
	p := &Persona{dir: filepath.Dir(path), ch: ch}
	if err := p.decode(path, p); err != nil {
		return nil, err
	}
	if p.Server.MaxURL <= 0 || p.Server.Cookie == "" || p.Server.NotFound == "" || p.Server.URLTooLong == "" {
		return nil, fmt.Errorf("%s: server needs max_url, cookie, not_found and url_too_long", path)
	}
	switch p.Egress {
	case "timeout", "refused", "dns":
	default:
		return nil, fmt.Errorf("%s: egress must be timeout, refused or dns", path)
	}
	wpath := filepath.Join(p.dir, p.World)
	wraw, err := p.read(wpath) // no rewrite yet: the rewrite is made from it
	if err != nil {
		return nil, err
	}
	praw, err := p.read(path) // its vars name the company's files too: the backup's date moves with the world's
	if err != nil {
		return nil, err
	}
	if p.rw, p.gen, err = p.Identity.Rewriter(slices.Concat(wraw, praw), o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p.rw != nil { // the persona file names the company too (vars, page titles)
		q := &Persona{dir: p.dir, rw: p.rw, gen: p.gen, ch: p.ch}
		if err := q.decode(path, q); err != nil {
			return nil, err
		}
		q.Name, p = p.Name, q
		wraw = p.rw(wraw)
	}
	if o.ID == "" && o.ChildTLD == "" {
		o.ChildTLD = childTLD(p)
	}
	for _, n := range EnablePlugins {
		more := []string{n}
		if n == "all" {
			all, _ := filepath.Glob(filepath.Join(pluginDir, "*", "plugin.yaml")) // sorted
			more = more[:0]
			for _, f := range all {
				more = append(more, filepath.Base(filepath.Dir(f)))
			}
		}
		for _, m := range more {
			if !slices.Contains(p.Plugins, m) {
				p.Plugins = append(p.Plugins, m)
			}
		}
	}
	// Plug-ins are read before the world: their maze roles are kinds of host the world builds.
	add := world.Plugged{Crumbs: map[string]map[string]string{}, Opts: o}
	add.AD.Users = slices.Clone(o.AddUsers)
	canaries := map[string]bool{} // every plug-in's canaries, checked together
	for _, name := range p.Plugins {
		pl, err := readPlugin(filepath.Join(pluginDir, name), p)
		if err != nil {
			return nil, err
		}
		if err := pl.checkCanaries(filepath.Join(pl.dir, "plugin.yaml"), canaries); err != nil {
			return nil, err
		}
		for _, r := range pl.Maze {
			r.From = filepath.Join(pl.dir, "plugin.yaml")
			if b, _ := yaml.Marshal(&r.Host); r.Gateway != nil {
				if err := checkWorldRefs(r.From, string(b)); err != nil {
					return nil, err
				}
			}
			add.Roles = append(add.Roles, r)
		}
		if err := pl.plant(p); err != nil {
			return nil, err
		}
		add.Hosts, add.Public = append(add.Hosts, pl.Hosts...), append(add.Public, pl.Public...)
		add.AD.Users = append(add.AD.Users, pl.AD.Users...)
		for g, us := range pl.AD.Groups {
			if add.AD.Groups == nil {
				add.AD.Groups = map[string][]string{}
			}
			add.AD.Groups[g] = append(add.AD.Groups[g], us...)
		}
		for n, addr := range pl.Records {
			if add.Records == nil {
				add.Records = map[string]string{}
			}
			if _, dup := add.Records[n]; dup {
				return nil, fmt.Errorf("%s: two plug-ins add dns record %s", path, n)
			}
			add.Records[n] = addr
		}
		for h, files := range pl.Crumbs {
			if add.Crumbs[h] == nil {
				add.Crumbs[h] = map[string]string{}
			}
			for f, d := range files {
				add.Crumbs[h][f] += d
			}
		}
		p.plugins = append(p.plugins, pl)
	}
	if p.world, err = world.ParseWith(wpath, wraw, add); err != nil {
		return nil, err
	}
	if p.gen != nil {
		p.gen.World = p.world.Chosen
	}
	if cl := p.world.Cluster; cl != nil { // a kubeconfig on a host trusts the cluster's own CA
		if _, _, err := kubeCA(cl); err != nil {
			return nil, err
		}
		data := base64.StdEncoding.EncodeToString([]byte(cl.CA))
		for _, h := range p.world.Hosts {
			for f, d := range h.Files {
				h.Files[f] = strings.ReplaceAll(d, "${k3s:ca}", data)
			}
		}
	}
	read := func(f string) ([]byte, error) { return p.read(filepath.Join(p.dir, f)) }
	if p.notFound, err = read(p.Server.NotFound); err != nil {
		return nil, err
	}
	if p.tooLong, err = read(p.Server.URLTooLong); err != nil {
		return nil, err
	}
	p.pages, p.static = map[string][]byte{}, map[string]time.Time{}
	onDisk := map[string]string{}
	for path, f := range p.Server.Pages {
		b, err := read(f)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(b)) == 0 { // a page this deployment's site does not have
			continue
		}
		if static(path) {
			if h := p.world.WinHost(p.world.Web.Host); h != nil && p.Identity != nil && p.Identity.WebRoot != "" {
				disk := p.Identity.WebRoot + strings.ReplaceAll(path, "/", `\`)
				h.Files[disk] = string(b) // the same file on the web server's disk
				onDisk[strings.ToLower(path)] = disk
			}
		}
		if p.Server.CaseInsensitive {
			path = strings.ToLower(path)
		}
		p.pages[path] = b
	}
	for path, disk := range onDisk { // after every file is in: the host indexes its files on first lookup
		if e, ok := p.world.WinHost(p.world.Web.Host).Lookup(disk); ok {
			p.static[path] = e.MTime
		}
	}
	if err := p.loadFolders(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, pl := range p.plugins {
		if err := pl.prepare(p); err != nil {
			return nil, err
		}
	}
	if err := checkServices(p.plugins); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.path, p.pluginDir = path, pluginDir
	p.icon = p.siteIcon()
	return p, nil
}

// loadPlugin reads a plug-in for a persona already loaded; its maze roles are not added.
func loadPlugin(dir string, p *Persona) (*Plugin, error) {
	pl, err := readPlugin(dir, p)
	if err == nil {
		err = pl.prepare(p)
	}
	return pl, err
}

// readPlugin reads and checks a plug-in's file; its modules need the world (prepare).
func readPlugin(dir string, p *Persona) (*Plugin, error) {
	pl := &Plugin{dir: dir}
	file := filepath.Join(dir, "plugin.yaml")
	if err := p.decode(file, pl); err != nil {
		return nil, err
	}
	if pl.Paths == "own" && !slices.Contains(p.ownPaths, dir) {
		p.ownPaths = append(p.ownPaths, dir)
		return readPlugin(dir, p)
	}
	if pl.Paths != "" && pl.Paths != "own" {
		return nil, fmt.Errorf("%s: paths must be own or unset", file)
	}
	if pl.Name != filepath.Base(dir) {
		return nil, fmt.Errorf("%s: name %q does not match its folder", file, pl.Name)
	}
	if pl.Category != "attack-type" && pl.Category != "web-service" && pl.Category != "hosts" {
		return nil, fmt.Errorf("%s: category must be attack-type, web-service or hosts", file)
	}
	for trig, st := range pl.StageMap {
		if st < 0 || st > 5 {
			return nil, fmt.Errorf("%s: trigger %s maps to stage %d; stages are 0 to 5", file, trig, st)
		}
	}
	if err := pl.checkAttack(file); err != nil {
		return nil, err
	}
	for _, t := range pl.Tools {
		if err := t.Check(); err != nil {
			return nil, fmt.Errorf("%s tool %s: %w", file, t.Name, err)
		}
	}
	return pl, nil
}

func (pl *Plugin) prepare(p *Persona) error {
	if err := pl.prepareServices(p); err != nil {
		return err
	}
	for _, m := range pl.Modules {
		m.plugin = pl
		if err := m.prepare(p); err != nil {
			return fmt.Errorf("%s module %s: %w", filepath.Join(pl.dir, "plugin.yaml"), m.Name, err)
		}
	}
	return nil
}

func (m *Module) prepare(p *Persona) error {
	var err error
	if m.Match.Path, err = expand(m.Match.Path, p.Vars); err != nil {
		return err
	}
	if p.Server.CaseInsensitive && m.Match.Listener != "seep" { // route() keeps a seep app's paths as sent
		m.Match.Path = strings.ToLower(m.Match.Path)
	}
	if (m.Match.Path == "") == (m.Match.PathRegex == "") {
		return fmt.Errorf("match needs exactly one of path or path_regex")
	}
	if m.Match.Listener == "seep" && (m.Match.PathRegex != "" || len(m.Match.Methods) == 0) { // a site's manifest lists exact (method, path) pairs
		return fmt.Errorf("a module on the seep listener needs path and methods")
	}
	if m.Match.Listener == "seep" && m.Respond.Kind != "seep-env" { // the app serves only a bait site's files, never other content
		return fmt.Errorf("only respond kind seep-env answers on the seep listener")
	}
	if m.Match.PathRegex != "" {
		if m.re, err = regexp.Compile(m.Match.PathRegex); err != nil {
			return err
		}
	}
	if m.cves, err = cveIDs(m.CVE); err != nil {
		return err
	}
	var sv *Service
	for _, x := range m.plugin.Services {
		if x.Name == m.Match.Listener {
			sv = x
		}
	}
	if !listeners[m.Match.Listener] && sv == nil {
		return fmt.Errorf("unknown listener %q", m.Match.Listener)
	}
	r := &m.Respond
	outs, ok := outcomes[r.Kind]
	if !ok {
		return fmt.Errorf("unknown respond kind %q", r.Kind)
	}
	for _, o := range outs {
		t := m.trigger(o)
		if _, ok := m.plugin.StageMap[t]; !ok {
			return fmt.Errorf("trigger %q has no entry in stage_map", t)
		}
	}
	for _, f := range []*string{&r.Success, &r.Login} {
		if *f, err = expand(*f, p.Vars); err != nil {
			return err
		}
	}
	if r.BodyFile != "" {
		if r.body, err = p.read(filepath.Join(m.plugin.dir, r.BodyFile)); err != nil {
			return err
		}
	}
	if r.Template != "" {
		// html/template escapes every value, so world content can't inject script (design: sanitized output).
		var t []byte
		if t, err = p.read(filepath.Join(m.plugin.dir, r.Template)); err == nil {
			// html/template drops HTML comments, but a real server sends the page's (the master's
			// section comments) as written: keep each as written, outside the escaper.
			var cmts []string
			src := htmlComment.ReplaceAllStringFunc(string(t), func(c string) string {
				if strings.Contains(c, "{{") {
					return c // an action in a comment must still run
				}
				cmts = append(cmts, c)
				return fmt.Sprintf("{{htmlComment %d}}", len(cmts)-1)
			})
			r.tmpl, err = template.New(r.Template).Funcs(template.FuncMap{"htmlComment": func(i int) template.HTML { return template.HTML(cmts[i]) }}).Parse(src)
		}
		if err != nil {
			return err
		}
	}
	w := p.world
	need := func(cond bool, msg string) {
		if err == nil && !cond {
			err = fmt.Errorf("%s", msg)
		}
	}
	switch r.Kind {
	case "static":
		need(r.body != nil, "static needs body_file")
	case "env":
		need(m.Match.Listener == "" && m.plugin.lureLogin() != nil, "env answers on the web and needs a login module in its plug-in that names a lure_user")
	case "redirect":
		need(m.Match.Listener == "" && strings.HasPrefix(r.Login, "/"), "redirect answers on the web and needs login, a path")
	case "seep-env":
		need(m.Match.Listener == "seep" && seepBaitPath(m.Match.Path) &&
			!slices.ContainsFunc(m.Match.Methods, func(x string) bool { return !strings.EqualFold(x, "GET") && !strings.EqualFold(x, "HEAD") }),
			"seep-env answers on listener seep, for GET and HEAD only, at a dotenv path of the lure kit's (/.env, /.env.bak, ...) or /config.json, /config/default.json or /config/production.json")
		need(slices.ContainsFunc(m.plugin.Canaries, func(c Canary) bool { return c.Sealed }), "seep-env needs a sealed canary in its plug-in: the back-office account its files give away")
	case "dump":
		need(len(r.Tables) > 0, "dump needs tables")
		for _, t := range r.Tables {
			need(w.Table(t) != nil, "dump table "+t+" not in world")
		}
	case "login":
		t := w.Table(r.Table)
		need(t != nil && t.Credential != nil, "login table must be a credential table in the world")
		need(r.UserField != "" && r.PassField != "" && r.tmpl != nil && r.Success != "" && r.AuthCookie != "", "login needs user_field, pass_field, template, success and auth_cookie")
	case "sql":
		need(r.Param != "" && strings.Count(r.Query, "{input}") == 1 && r.tmpl != nil, "sql needs param, template and a query with one {input}")
		need(w.DB.Banner != "" && w.DB.User != "", "sql needs the world's db banner and user")
		if r.ErrorFile != "" && err == nil {
			var t []byte
			if t, err = p.read(filepath.Join(m.plugin.dir, r.ErrorFile)); err == nil {
				r.errTmpl, err = ttemplate.New(r.ErrorFile).Parse(string(t))
			}
		}
	case "k8s":
		need(w.Cluster != nil, "k8s needs the world's cluster")
		need(m.Match.Listener == "k8s-api" || m.Match.Listener == "kubelet", "k8s answers on listener k8s-api or kubelet")
	case "vite":
		need(sv != nil && sv.Engine == "vite" && r.Vite != nil, "vite answers on a service of engine vite and needs a vite block")
		if err == nil {
			err = r.Vite.prepare(p, m.plugin, sv)
		}
	case "node":
		need(sv != nil && sv.Engine == "node" && r.Node != nil, "node answers on a service of engine node and needs a node block")
		if err == nil {
			err = r.Node.prepare(p, m.plugin, sv)
		}
	case "drupal":
		need(sv != nil && sv.Engine == "http" && r.Drupal != nil, "drupal answers on a service of engine http and needs a drupal block")
		if err == nil {
			err = r.Drupal.prepare(p, m.plugin, sv)
		}
	case "vmdir":
		need(sv != nil && sv.Engine == "vmdir" && r.VMDir != nil, "vmdir answers on a service of engine vmdir and needs a vmdir block")
		if err == nil {
			err = r.VMDir.prepare(p, m.plugin, sv)
		}
	case "vcenter":
		need(sv != nil && sv.Engine == "http" && r.VCenter != nil && m.plugin.vmdir() != nil, "vcenter answers on an http service of a plug-in with a vmdir module, and needs a vcenter block")
		if err == nil {
			err = r.VCenter.prepare(p, m.plugin)
		}
	case "winrm":
		need(w.AD != nil && w.Web.Host != "", "winrm needs the world's active_directory and web block")
		need(m.Match.Listener == "winrm", "winrm answers on listener winrm")
	case "vbinject":
		need(w.Web.Host != "" && r.ErrorFile != "", "vbinject needs the world's web block and error_file")
		if r.ErrorFile != "" && err == nil {
			r.errorPage, err = p.read(filepath.Join(m.plugin.dir, r.ErrorFile))
		}
		r.idle = appIdleDefault
		if r.IdleTimeout != "" && err == nil {
			r.idle, err = time.ParseDuration(r.IdleTimeout)
			need(err != nil || r.idle >= 0, "vbinject idle_timeout must not be negative")
		}
	case "upload", "webshell":
		need(w.Web.Host != "", r.Kind+" needs the world's web block")
		need(r.MaxBytes > 0 && r.ErrorFile != "", r.Kind+" needs max_bytes and error_file")
		if r.ErrorFile != "" && err == nil {
			r.errorPage, err = p.read(filepath.Join(m.plugin.dir, r.ErrorFile))
		}
		if r.Kind == "upload" {
			need(r.tmpl != nil && len(r.Deny) > 0, "upload needs template and deny")
		} else {
			need(len(r.Executable) > 0, "webshell needs executable")
			for _, t := range r.Tools {
				if e := t.Check(); e != nil && err == nil {
					err = fmt.Errorf("tool %s: %w", t.Name, e)
				}
			}
		}
	case "page":
		need(r.tmpl != nil && r.Login != "" && r.AuthCookie != "", "page needs template, login and auth_cookie")
		for name, ps := range r.Pages {
			if ps.Table == "" {
				continue
			}
			t := w.Table(ps.Table)
			need(t != nil, "page "+name+": table "+ps.Table+" not in world")
			for _, c := range ps.Columns {
				need(t != nil && t.Col(c) >= 0, "page "+name+": column "+c+" not in "+ps.Table)
			}
		}
	}
	return err
}

func (m *Module) trigger(outcome string) string {
	if outcome == "" {
		return m.Trigger
	}
	return m.Trigger + "." + outcome
}

func (m *Module) matches(method, path string) bool {
	if len(m.Match.Methods) > 0 {
		ok := false
		for _, mm := range m.Match.Methods {
			ok = ok || strings.EqualFold(mm, method)
		}
		if !ok {
			return false
		}
	}
	if m.re != nil {
		return m.re.MatchString(path)
	}
	return m.Match.Path == path
}
