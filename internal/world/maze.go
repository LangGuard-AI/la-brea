package world

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// The maze: member servers generated on demand from the persona's own Windows hosts, so lateral
// movement never runs out. A generated host's name, address, admin account and content follow from
// its name alone; which hosts it leads to, and how its files give them away, follow from the
// adversary too. Every credential is a ${issued:...} template, so the tracker mints it per session.

// mazeName is a generated host's pattern name: a template's prefix and a two-digit number from 02,
// as real fleets number theirs (01 is the persona's own host). Some go by a themed name instead (themes.go).
var mazeName = regexp.MustCompile(`^(.*?)(\d{2})$`)

// mazeFmt is the pattern name of the generated host of kind prefix numbered n.
func mazeFmt(prefix string, n int) string { return fmt.Sprintf("%s%02d", prefix, n) }

// mazeNamed is the name the generated host of kind prefix numbered n goes by: its pattern name, or a themed one.
func (w *World) mazeNamed(prefix string, n int) string {
	s := mazeFmt(prefix, n)
	if t := w.maze.themed[strings.ToLower(s)]; t != "" {
		return t
	}
	return s
}

type maze struct {
	kinds    []*mazeKind
	gates    []*mazeKind // gateway kinds: no loop over kinds sees them, so they move no route or themed name
	mu       sync.Mutex
	cache    map[string]*winshell.Host
	linCache map[string]*shell.Host
	themed   map[string]string // a lower-case pattern name -> the themed name its host goes by
	pattern  map[string]string // and back: a lower-case themed name -> its pattern name
}

// mazeKind is one kind of generated host: a role in the persona's maze, built from one of its
// servers with the role's own fields laid over it, named by a prefix and a two-digit number.
type mazeKind struct {
	prefix  string         // upper case for Windows, lower for Linux, e.g. PAY-SQL-PRD or bwp-git
	code    string         // the middle of its admin account: svc_<code><n>
	role    string         // e.g. sql, files, git
	tier    int            // importance: hosts lead to kinds at most one tier above their own
	win     *winshell.Host // the Windows template, or
	lin     *linTemplate   // the Linux one
	raw     []byte         // the template as the persona gives it
	overlay []byte         // the role's host fields
	db      bool           // runs a copy of the persona's PostgreSQL
	data    []string       // generated content: customers, cards, source
	repos   []string       // source repository names
	dbs     []string       // database names
	dc      bool           // a domain controller of a child domain named from domains
	domains []string
	near    []string // the persona's own hosts it stands beside
	gate    *Gateway // a gateway kind's far side
	marks   map[int]procMark
}

// MazeVocab is the company's own words on generated hosts: its teams, chat channels, on-call
// schedules and Jira project keys, what its developers commit, its currency and card merchants.
type MazeVocab struct {
	Teams     []string `yaml:"teams"`
	Channels  []string `yaml:"channels"`
	Oncall    []string `yaml:"oncall"`
	Tickets   []string `yaml:"tickets"`
	Currency  string   `yaml:"currency"`
	Commits   []string `yaml:"commits"`
	Merchants []string `yaml:"merchants"`
}

// MazeRole is a persona's maze role: what a kind of generated host is built from and called.
type MazeRole struct {
	Role     string    `yaml:"role"`
	Template string    `yaml:"template"`  // a Windows member server or Linux server of the persona, or a class: linux, windows (mazeClass)
	Tier     int       `yaml:"tier"`      // 1 ordinary ... 3 high-value data
	Names    []string  `yaml:"names"`     // name prefixes; a number follows, e.g. PAY-SQL-PRD → PAY-SQL-PRD07
	Postgres bool      `yaml:"postgres"`  // a copy of the persona database's PostgreSQL runs on it
	Data     []string  `yaml:"data"`      // generated content: customers, cards (tables, or exports and dumps), source (repositories)
	Repos    []string  `yaml:"repos"`     // repository names for source
	DBs      []string  `yaml:"databases"` // what a postgres copy's database may be called, e.g. ledger (a suffix may follow)
	DC       bool      `yaml:"dc"`        // a domain controller of a generated child domain; the template must be a DC
	Domains  []string  `yaml:"domains"`   // child domain labels, e.g. payments → payments.<forest>
	Host     yaml.Node `yaml:"host"`      // host fields laid over the template's: files, procs, listen
	Near     []string  `yaml:"near"`      // the persona's own hosts whose files lead to its first name first (their standby, their git server); none: any named the company's way
	Gateway  *Gateway  `yaml:"gateway"`   // its hosts lead into another company: a world inside the maze
	From     string    `yaml:"-"`         // the plug-in file that adds it, for errors
	marks    map[int]procMark
}

// Gateway makes a Linux role's hosts the way into another company, the same persona loaded again
// under a seed of its own (core/worlds.go). Every host of the role leads to the one far side.
type Gateway struct {
	Story string   `yaml:"story"` // what the far side is to this company, e.g. subsidiary, reseller
	From  []string `yaml:"from"`  // the maze roles whose generated hosts lead to one
	Rate  int      `yaml:"rate"`  // in how many of those hosts' next hosts per hundred, per adversary
	// AD is the far side's forest: local (<brand>.local), corp (the persona's own, under its
	// domain) or either (the seed picks).
	AD string `yaml:"ad"`
	// Account is this company's account on the far side, {parent} its initials: ad:<name> (a domain
	// account) or ssh:<name> (a login on the far side's own host of this role, where its pushes land).
	Account     string `yaml:"account"`
	NeedsDomain bool   `yaml:"needs_domain"` // drawn only when the operator gives -domain-tld (an independent company)

	Role  string   `yaml:"-"`
	Kinds []string `yaml:"-"` // its kinds' name prefixes, lower case
	tier  int
}

// mazeClass is the persona host a plug-in's role builds from, since a plug-in cannot know the
// persona's host names: linux is its first Linux server, windows its first member server other
// than the web host (or the web host if it has no other). "" if the persona has none.
func (w *World) mazeClass(class string, lins map[string]*linTemplate, skip map[string]bool) string {
	switch class {
	case "linux":
		for _, h := range w.Hosts {
			if lins[strings.ToLower(h.Hostname)] != nil {
				return h.Hostname
			}
		}
	case "windows":
		web := ""
		for _, h := range w.WinHosts {
			if skip[strings.ToLower(h.Hostname)] {
				continue
			}
			if !strings.EqualFold(h.Hostname, w.Web.Host) {
				return h.Hostname
			}
			web = h.Hostname
		}
		return web
	}
	return ""
}

// initMaze builds the maze's kinds: the persona's maze roles, or one kind per Windows member
// server (not DCs, not CA hosts) and Linux server if it gives none, and the enabled plug-ins' roles
// (extra). raw holds each host as loaded.
func (w *World) initMaze(raw, linRaw map[string][]byte, extra []MazeRole) error {
	skip := map[string]bool{}
	if d := w.AD; d != nil {
		for _, n := range d.DCs {
			skip[strings.ToLower(n)] = true
		}
		if d.CA != nil {
			skip[strings.ToLower(d.CA.Host)] = true
		}
	}
	m := &maze{cache: map[string]*winshell.Host{}, linCache: map[string]*shell.Host{}}
	lins := map[string]*linTemplate{}
	for _, h := range w.Hosts {
		login := ""
		for _, u := range h.Users {
			if u.UID >= 1000 && login == "" && strings.HasSuffix(u.Shell, "sh") {
				login = u.Name
			}
		}
		if linRaw[h.Hostname] != nil && login != "" {
			lins[strings.ToLower(h.Hostname)] = &linTemplate{host: h, raw: linRaw[h.Hostname], login: login}
		}
	}
	add := func(r MazeRole, prefix string) error {
		k := &mazeKind{role: r.Role, tier: max(r.Tier, 1), db: r.Postgres, data: r.Data, repos: r.Repos, dbs: r.DBs, dc: r.DC, domains: r.Domains, near: r.Near, gate: r.Gateway, marks: r.marks}
		for _, d := range r.Data {
			if d != "customers" && d != "cards" && d != "source" {
				return fmt.Errorf("maze role %s: unknown data %q", r.Role, d)
			}
		}
		if w.WinHost(r.Template) == nil && lins[strings.ToLower(r.Template)] == nil {
			if c := w.mazeClass(r.Template, lins, skip); c != "" {
				r.Template = c
			}
		}
		if h := w.WinHost(r.Template); h != nil && (r.DC && w.isDC(h.Hostname) || !r.DC && !skip[strings.ToLower(h.Hostname)]) {
			k.win, k.raw, k.prefix = h, raw[h.Hostname], strings.ToUpper(prefix)
		} else if t := lins[strings.ToLower(r.Template)]; t != nil {
			k.lin, k.raw, k.prefix = t, t.raw, strings.ToLower(prefix)
		} else {
			return fmt.Errorf("maze role %s: template %q is not a member server or Linux server of the persona, nor a class it has (linux, windows)", r.Role, r.Template)
		}
		if k.prefix == "" || mazeName.MatchString(k.prefix) && slices.ContainsFunc(w.WinHosts, func(h *winshell.Host) bool { return strings.EqualFold(h.Hostname, prefix) }) {
			return fmt.Errorf("maze role %s: bad name %q", r.Role, prefix)
		}
		if slices.ContainsFunc(slices.Concat(m.kinds, m.gates), func(o *mazeKind) bool { return strings.EqualFold(o.prefix, k.prefix) }) {
			return fmt.Errorf("maze role %s: name %q used twice", r.Role, prefix)
		}
		if r.Host.Kind != 0 {
			var err error
			if k.overlay, err = yaml.Marshal(&r.Host); err != nil {
				return err
			}
			// The role's fields replace the template's (its file server's shares are not the SQL server's);
			// its users and groups are added to the template's (a service's account, and the login stays).
			var base, over map[string]any
			if yaml.Unmarshal(k.raw, &base) != nil || yaml.Unmarshal(k.overlay, &over) != nil {
				return fmt.Errorf("maze role %s: host must be a mapping", r.Role)
			}
			for f, v := range over {
				if b, ok := base[f].([]any); ok && (f == "users" || f == "groups") {
					if o, ok := v.([]any); ok {
						v = append(b, o...)
					}
				}
				base[f] = v
			}
			if k.raw, err = yaml.Marshal(base); err != nil {
				return err
			}
			var check any = &shell.Host{}
			if k.win != nil {
				check = &winshell.Host{}
			}
			dec := yaml.NewDecoder(strings.NewReader(string(k.overlay)))
			dec.KnownFields(true)
			if err := dec.Decode(check); err != nil {
				return fmt.Errorf("maze role %s: host: %w", r.Role, err)
			}
		}
		if g := k.gate; g != nil {
			if k.lin == nil || len(g.From) == 0 || g.Rate < 1 || g.Rate > 100 || g.Story == "" || !slices.Contains([]string{"", "local", "corp", "either"}, g.AD) ||
				!strings.HasPrefix(g.Account, "ad:") && !strings.HasPrefix(g.Account, "ssh:") {
				return fmt.Errorf("maze role %s: a gateway needs a Linux template, story, from, a rate of 1-100, ad local, corp or either, and an ad: or ssh: account", r.Role)
			}
			if w.childTLD == "" || Reserved("x."+w.childTLD) || g.NeedsDomain && PublicTLD == "" {
				return nil // a far side's domain must be one the operator holds: without one the role has no hosts
			}
			g.Role, g.Kinds, g.tier = r.Role, append(g.Kinds, k.prefix), k.tier
			k.code = strings.ToLower(strings.Map(func(r rune) rune { // its whole prefix: no maze kind's code
				if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
					return r
				}
				return -1
			}, k.prefix))
			m.gates = append(m.gates, k)
			return nil
		}
		m.kinds = append(m.kinds, k)
		return nil
	}
	roles := w.Maze
	if len(roles) == 0 { // the persona's own servers, each its own kind
		for _, h := range w.WinHosts {
			if !skip[strings.ToLower(h.Hostname)] {
				roles = append(roles, MazeRole{Role: mazeRole(strings.TrimRight(h.Hostname, "0123456789")), Template: h.Hostname, Names: []string{strings.TrimRight(h.Hostname, "0123456789")}})
			}
		}
		for _, h := range w.Hosts {
			if lins[strings.ToLower(h.Hostname)] != nil {
				roles = append(roles, MazeRole{Role: mazeRole(strings.TrimRight(h.Hostname, "0123456789")), Template: h.Hostname, Names: []string{strings.TrimRight(h.Hostname, "0123456789")},
					Postgres: h.Hostname == w.DB.Host})
			}
		}
	}
	own := len(roles)
	roles = append(roles, extra...)
	budget := maxMarks
	for j := range roles { // once per role, before its names make kinds of it
		if roles[j].Host.Kind == 0 || roles[j].marks != nil {
			continue
		}
		m, err := takeHostMarks(&roles[j].Host, false, &budget)
		if err != nil {
			err = fmt.Errorf("maze role %s: host: %w", roles[j].Role, err)
			if roles[j].From != "" {
				err = fmt.Errorf("%s: %w", roles[j].From, err)
			}
			return err
		}
		roles[j].marks = m.procs
	}
	for j, r := range roles {
		strict := len(w.Maze) > 0 || j >= own // a default kind the persona never asked for may fail quietly
		var err error
		if len(r.Names) == 0 {
			err = fmt.Errorf("maze role %s: no names", r.Role)
		}
		for i, n := range r.Names {
			if n == "" || strings.TrimRight(n, "0123456789") == "" {
				continue
			}
			if i > 0 {
				r.Near = nil // beside the persona's hosts under its first name, the company's own way of naming
			}
			if err = add(r, n); err != nil {
				break
			}
		}
		if err != nil && r.From != "" {
			return fmt.Errorf("%s: %w", r.From, err)
		}
		if err != nil && strict {
			return err
		}
	}
	// Admin accounts are svc_ and the prefix's last word, or the whole prefix where two share one.
	for _, k := range m.kinds {
		k.code = mazeRole(k.prefix)
		for _, o := range m.kinds {
			if o != k && o.win != nil && k.win != nil && mazeRole(o.prefix) == k.code {
				k.code = strings.Map(func(r rune) rune {
					if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
						return r
					}
					return -1
				}, strings.ToLower(k.prefix))
				break
			}
		}
	}
	v := &w.MazeVocab // each deployment's hosts use a share of each list
	for _, l := range []*[]string{&v.Teams, &v.Channels, &v.Oncall, &v.Commits, &v.Merchants} {
		if len(*l) > 5 {
			*l = sample(w, *l, len(*l)*2/3, "vocab "+strings.Join(*l, ","))
		}
	}
	if err := w.themeMaze(m); err != nil {
		return err
	}
	if w.AD != nil && slices.ContainsFunc(m.kinds, func(k *mazeKind) bool { return k.win != nil }) {
		w.maze = m
	} else if len(extra) > 0 { // an enabled plug-in's hosts would silently not exist
		return fmt.Errorf("%s: maze role %s: the persona has no maze (it needs active_directory and a Windows member server)", extra[0].From, extra[0].Role)
	}
	return nil
}

// mazeHash mixes well: FNV gives near-equal values for names that differ in one trailing digit.
func (w *World) mazeHash(parts ...string) uint64 {
	f := sha256.New()
	w.salt().Mix(f)
	for _, p := range parts {
		f.Write([]byte(strings.ToLower(p)))
		f.Write([]byte{0})
	}
	return binary.BigEndian.Uint64(f.Sum(nil))
}

// mazeKindOf splits a generated host's name into its kind and number; ok is false for any other
// name, and for the pattern name of a host that goes by a themed one.
func (w *World) mazeKindOf(name string) (k *mazeKind, n int, ok bool) {
	if w.maze == nil {
		return nil, 0, false
	}
	name, _, _ = strings.Cut(name, ".")
	if p, themed := w.maze.pattern[strings.ToLower(name)]; themed {
		name = p
	} else if w.maze.themed[strings.ToLower(name)] != "" {
		return nil, 0, false
	}
	return w.mazePattern(name)
}

// MazeRoleInfo is one maze role as the status page's map shows it.
type MazeRoleInfo struct {
	Role    string `json:"role"`
	Tier    int    `json:"tier"`
	Windows bool   `json:"windows,omitempty"`
	DC      bool   `json:"dc,omitempty"`
	Story   string `json:"story,omitempty"` // a gateway role's: what its far side is to the company
}

// MazeRoles lists the maze's roles, one entry each: its kinds' roles, then its gateways'. Nil
// without a maze. It reads the kinds as loaded, so a plug-in's roles are in it and a gateway role
// with no hosts (no domain for its far side) is not.
func (w *World) MazeRoles() []MazeRoleInfo {
	if w.maze == nil {
		return nil
	}
	var out []MazeRoleInfo
	seen := map[string]bool{}
	for _, k := range slices.Concat(w.maze.kinds, w.maze.gates) {
		if seen[k.role] {
			continue
		}
		seen[k.role] = true
		r := MazeRoleInfo{Role: k.role, Tier: k.tier, Windows: k.win != nil, DC: k.dc}
		if k.gate != nil {
			r.Story = k.gate.Story
		}
		out = append(out, r)
	}
	return out
}

// MazePlace is the role and tier of the generated host name (any case, or its FQDN); ok is false
// for any other name. It only reads what the load built, so it is safe from any goroutine.
func (w *World) MazePlace(name string) (role string, tier int, ok bool) {
	k, _, ok := w.mazeKindOf(name)
	if !ok {
		return "", 0, false
	}
	return k.role, k.tier, true
}

// mazePattern is mazeKindOf for a pattern name, whatever name its host goes by.
func (w *World) mazePattern(name string) (k *mazeKind, n int, ok bool) {
	m := mazeName.FindStringSubmatch(strings.ToUpper(name))
	if m == nil || m[2] < "02" || w.WinHost(name) != nil || w.Host(name) != nil {
		return nil, 0, false
	}
	for _, k := range slices.Concat(w.maze.kinds, w.maze.gates) {
		if strings.ToUpper(k.prefix) == m[1] {
			n, _ = strconv.Atoi(m[2])
			return k, n, true
		}
	}
	return nil, 0, false
}

// mazeParse is mazeKindOf for generated Windows hosts.
func (w *World) mazeParse(name string) (k *mazeKind, n int, ok bool) {
	k, n, ok = w.mazeKindOf(name)
	return k, n, ok && k.win != nil
}

// mazeSvc is how this deployment names the accounts that administer generated hosts, around the
// template's role code and number: svc_web07, svc-web07, web07_svc, sa_web07 or adm-web07.
// Unseeded (tests) it is always the first.
var mazeSvc = [][2]string{{"svc_", ""}, {"svc-", ""}, {"", "_svc"}, {"sa_", ""}, {"adm-", ""}}

func (w *World) mazeSvcPattern() [2]string {
	if !w.salt().Active() {
		return mazeSvc[0]
	}
	return mazeSvc[w.mazeHash("maze svc account pattern")%uint64(len(mazeSvc))]
}

// MazeUser is the domain account that administers a generated host: the deployment's pattern
// around the template's role and number, e.g. svc_web07 for BWP-WEB07. Its password is issued per session.
func (w *World) MazeUser(name string) *winshell.DomainUser {
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	name, _, _ = strings.Cut(name, "@")
	pat := w.mazeSvcPattern()
	rest, ok := strings.CutPrefix(strings.ToLower(name), pat[0])
	rest, ok2 := strings.CutSuffix(rest, pat[1])
	if !ok || !ok2 || w.maze == nil {
		return nil
	}
	for _, k := range slices.Concat(w.maze.kinds, w.maze.gates) {
		if num, ok := strings.CutPrefix(rest, k.code); ok && k.win != nil {
			if k2, n, ok := w.mazePattern(k.prefix + num); ok && k2 == k {
				u := pat[0] + rest + pat[1]
				return &winshell.DomainUser{Name: u, RID: 20000 + int(w.mazeHash(k.prefix)%50)*1000 + n, Full: "Service " + strings.ToUpper(k.code) + num,
					Groups: []string{"Domain Users"}, Password: "${issued:ad:" + u + "}"}
			}
		}
	}
	return nil
}

// MazeAdmin is the domain account that administers the generated host, nil for any other host.
func (w *World) MazeAdmin(host string) *winshell.DomainUser {
	if k, n, ok := w.mazeParse(host); ok {
		pat := w.mazeSvcPattern()
		return w.MazeUser(fmt.Sprintf("%s%s%02d%s", pat[0], k.code, n, pat[1]))
	}
	return nil
}

// mazeRole is a template prefix's last word, lower-cased: BWP-WEB → web.
func mazeRole(prefix string) string {
	return strings.ToLower(prefix[strings.LastIndexAny(prefix, "-_")+1:])
}

// MazeHost is the generated Windows host of that name, nil if the name is not one; the copy is the caller's.
func (w *World) MazeHost(name string) *winshell.Host {
	if h := w.mazeHostShared(name); h != nil {
		return h.Clone()
	}
	return nil
}

// mazeHostShared is MazeHost's cached host itself, for reading only.
func (w *World) mazeHostShared(name string) *winshell.Host {
	k, n, ok := w.mazeParse(name)
	if !ok {
		return nil
	}
	name = w.mazeNamed(k.prefix, n)
	m := w.maze
	m.mu.Lock()
	h, ok := m.cache[name]
	m.mu.Unlock()
	if !ok || h.Addr != w.mazeAddrOf(name) { // built before it was given away, at an address another host took since
		h = w.mazeBuild(k, name)
		if h == nil {
			return nil
		}
		m.mu.Lock()
		if len(m.cache) >= 512 { // the cache starts over when full: hosts rebuild from their seed, so this only bounds memory
			m.cache = map[string]*winshell.Host{}
		}
		m.cache[name] = h
		m.mu.Unlock()
	}
	return h
}

func (w *World) mazeBuild(k *mazeKind, name string) *winshell.Host {
	t, h := k.win, &winshell.Host{World: w.ID}
	if yaml.Unmarshal(k.raw, h) != nil {
		return nil
	}
	if s := w.salt(); s.Active() && len(k.marks) > 0 { // the role's optional services, rolled for this copy
		dropWin(h, k.marks, s, "maze\x00"+strings.ToLower(name), nil, nil)
	}
	old := t.Hostname
	h.Hostname, h.Addr = name, w.mazeAddrOf(name)
	h.Gateway = mazeGateway(t, h.Addr)
	h.Logons, h.Saved = nil, nil // whoever is logged on to the template is not on its copies
	nb := strings.ToUpper(w.AD.NetBIOS) + `\`
	h.Procs = slices.DeleteFunc(h.Procs, func(p winshell.Proc) bool { return strings.HasPrefix(strings.ToUpper(p.User), nb) })
	u := w.MazeAdmin(name)
	h.Admins = []string{"Administrator", nb + "Domain Admins", nb + u.Name}
	if d := w.MazeDomain(name); d != nil { // a child domain's DC: its own admins, and the forest root's
		h.Domain, h.DNSDomain = d.NetBIOS, d.DNS
		h.Admins = []string{"Administrator", d.NetBIOS + `\Domain Admins`, nb + "Enterprise Admins", nb + u.Name}
	}
	h.Private = nil
	files := map[string]string{}
	for p, d := range h.Files {
		if strings.Contains(d, "${issued:") && !strings.Contains(d, "${issued:maze:") {
			continue // the template's own secrets lead to the template's own neighbours
		}
		files[replaceFold(strings.ReplaceAll(p, "${host}", name), old, name)] = replaceFold(strings.ReplaceAll(d, "${host}", name), old, name)
	}
	h.Files = files
	for i, d := range h.Dirs {
		h.Dirs[i] = strings.ReplaceAll(d, "${host}", name)
	}
	for p, d := range w.mazeContent(k, name, nil) {
		h.Files[p] = d
		h.Dirs = append(h.Dirs, p[:strings.LastIndexByte(p, '\\')])
	}
	h.InstallDate = fmt.Sprintf("202%d-%02d-%02d", 2+w.mazeHash(name, "y")%3, 1+w.mazeHash(name, "m")%12, 1+w.mazeHash(name, "d")%28)
	h.UptimeD = 1 + int(w.mazeHash(name, "up")%60)
	h.Peers = map[string]string{}
	for k, v := range t.Peers {
		h.Peers[k] = v
	}
	h.Peers[strings.ToLower(old)] = t.Addr
	h.Web = t.Web
	w.winExtras(h, "maze\x00"+strings.ToLower(name), k.dc, 4*w.salt().Offset(name, 256))
	if h.Fill() != nil {
		return nil
	}
	return h
}

// mazeSubnet is the subnet a generated host's template sits in (at least a /16), its gateway, and
// the host's canonical lower-case name; ok is false for any other name.
func (w *World) mazeSubnet(name string) (key string, p netip.Prefix, gw string, ok bool) {
	k, n, ok := w.mazeKindOf(name)
	if !ok {
		return "", p, "", false
	}
	var addr string
	var prefix int
	if k.win != nil {
		addr, prefix, gw = k.win.Addr, k.win.Prefix, k.win.Gateway
	} else {
		addr, prefix = k.lin.host.Addr, k.lin.host.Prefix
	}
	if prefix == 0 {
		prefix = 24
	}
	p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", addr, max(prefix, 16)))
	return strings.ToLower(w.mazeNamed(k.prefix, n)), p.Masked(), gw, err == nil
}

func v4u(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func u4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// mazeAddrOf is a generated host's address, "" for any other name: the one the registry keeps for
// it once it is given away, else the first free one it would be given.
func (w *World) mazeAddrOf(name string) string {
	r := &w.dns
	r.mu.Lock()
	defer r.mu.Unlock()
	w.loadHosts()
	if key, _, _, ok := w.mazeSubnet(name); ok && r.names[key] != "" {
		return r.names[key]
	}
	return w.mazeAlloc(name)
}

// mazeAlloc places a generated host in its template's subnet, by its name, clear of the persona's
// own addresses and of every generated host the registry holds; r.mu is held. Names no one was
// given get the address they would be given now. shortcut: that address is not reserved, so a
// guessed name's host can move if another takes its place before it is given away; reserve built
// hosts' addresses too if adversaries reach hosts by guessed names often.
func (w *World) mazeAlloc(name string) string {
	_, p, gw, ok := w.mazeSubnet(name)
	if !ok {
		return ""
	}
	used := w.mazeUsed(gw)
	// A full subnet spills into the next ones of the template's /16, as a company adds a subnet; the
	// /16 holds far more than dnsHostsMax, so the end of the search is never reached.
	// shortcut: the added subnets exist only in their hosts (no persona host routes or ARPs them);
	// give them their own gateway host and routes if adversaries map subnets from the persona's hosts.
	size := uint64(1) << (32 - p.Bits())
	n := uint64(1) << (p.Bits() - 16)
	base16 := v4u(p.Addr()) &^ 0xffff
	first := uint64(v4u(p.Addr())-base16) / size
	for j := uint64(0); j < n; j++ {
		base := base16 + uint32((first+j)%n*size)
		for i := uint64(0); i < 64+size-30; i++ {
			var off uint64
			if i < 64 {
				parts := []string{name, strconv.FormatUint(i, 10)}
				if j > 0 {
					parts = append(parts, strconv.FormatUint(j, 10))
				}
				off = 20 + w.mazeHash(parts...)%(size-30)
			} else {
				off = 20 + (i - 64) // every place in turn, once the hashed ones are taken
			}
			if s := u4(base + uint32(off)).String(); !used[s] && !w.dns.taken[s] {
				return s
			}
		}
	}
	return p.Addr().String()
}

// mazeUsed are the addresses no generated host takes: the persona's own, and gw.
func (w *World) mazeUsed(gw string) map[string]bool {
	used := map[string]bool{gw: true}
	for _, h := range w.WinHosts {
		used[h.Addr] = true
	}
	for _, h := range w.Hosts {
		used[h.Addr] = true
	}
	for _, a := range w.DNSConf.Records { // names an admin (or a plug-in) put in DNS: ESXi hosts, appliances
		used[a] = true
	}
	return used
}

// mazeGateway is a generated Windows host's gateway: its template's, or where it spilled into
// another subnet, the same place in that one.
func mazeGateway(t *winshell.Host, addr string) string {
	p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", t.Addr, max(cmp.Or(t.Prefix, 24), 16)))
	g, err2 := netip.ParseAddr(t.Gateway)
	a, err3 := netip.ParseAddr(addr)
	if err != nil || err2 != nil || err3 != nil || p.Contains(a) {
		return t.Gateway
	}
	mask := ^uint32(0) << (32 - p.Bits())
	return u4(v4u(a)&mask | v4u(g)&^mask).String()
}

// MazeNext are the generated hosts a host's files lead an adversary to, from the adversary and the
// host alone, so every route to a host finds the same ones: one or two beside a persona host, named
// the company's way and numbered as a small company's are; two from a generated host.
func (w *World) MazeNext(adversary, host string) []string {
	if w.maze == nil || w.isDC(host) {
		return nil
	}
	// Kinds at most one tier above the host's own; the first is reachable with the host's own
	// tools (winrs from Windows, ssh from Linux), so the way on is always at hand.
	tier, win := 1, w.WinHost(host) != nil
	k0, _, generated := w.mazeKindOf(host)
	if generated {
		tier, win = k0.tier, k0.win != nil
	}
	var all, same, anySame []string
	for _, k := range w.maze.kinds {
		if (k.win != nil) == win {
			anySame = append(anySame, k.prefix)
		}
		if k.tier > tier+1 {
			continue
		}
		all = append(all, k.prefix)
		if (k.win != nil) == win {
			same = append(same, k.prefix)
		}
	}
	if len(same) == 0 {
		same = anySame
	}
	if len(same) == 0 {
		same = all
	}
	n, nums := 2, 38 // most fleets stay small: 02-39
	if !generated {
		if near := w.mazeNear(host, win); len(near) > 0 {
			all, same = near, near
		}
		n, nums = 1+int(w.mazeHash(adversary, host, "n")%3/2), 8 // a small company's: 02-09
	}
	var out []string
	for i := 0; len(out) < n && i < 16; i++ {
		x := w.mazeHash(adversary, host, strconv.Itoa(i))
		pool := all
		if len(out) == 0 {
			pool = same
		}
		kind := pool[x%uint64(len(pool))]
		name := w.mazeNamed(kind, 2+int((x>>8)%uint64(nums)))
		twin := !generated && len(pool) > len(out) && slices.ContainsFunc(out, func(o string) bool { k, _, _ := w.mazeKindOf(o); return k != nil && strings.EqualFold(k.prefix, kind) }) // a small company has one of each
		if !twin && !strings.EqualFold(name, host) && !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, name) }) {
			out = append(out, name)
		}
	}
	if generated {
		out = append(out, w.mazeGates(adversary, host, k0)...)
	}
	reg := out
	for _, n := range out { // a backup host's rsync log names its database host's address: that host exists too
		if k, _, ok := w.mazeKindOf(n); ok {
			if s := w.mazeBackupSrc(k, n); s != "" {
				reg = append(slices.Clip(reg), s)
			}
		}
	}
	w.registerHosts(reg) // given away: in the zone from now on, for everyone
	return out
}

// mazeNear are the kinds a persona host leads to first: those the persona puts beside it, or else
// those of its own system named as it is (bwp-db01's company prefix bwp-).
func (w *World) mazeNear(host string, win bool) []string {
	host, _, _ = strings.Cut(host, ".")
	var near, named []string
	co, _, ok := strings.Cut(strings.ToLower(host), "-")
	for _, k := range w.maze.kinds {
		if slices.ContainsFunc(k.near, func(n string) bool { return strings.EqualFold(n, host) }) {
			near = append(near, k.prefix)
		}
		if ok && (k.win != nil) == win && strings.HasPrefix(strings.ToLower(k.prefix), co+"-") {
			named = append(named, k.prefix)
		}
	}
	if len(near) > 0 {
		return near
	}
	return named
}

func (w *World) isDC(host string) bool {
	return w.AD != nil && slices.ContainsFunc(w.AD.DCs, func(d string) bool { return strings.EqualFold(d, host) })
}

// MazeCrumbs are what on host gives away each next host and its admin: a script, an agent config, a
// scheduled task or an admin's note with the password, or the admin logged on (mimikatz gives the hash), chosen per adversary.
func (w *World) MazeCrumbs(adversary string, h *winshell.Host) (files map[string]string, logons []string) {
	out := mazeNextFiles(h.Files, w.MazeNext(adversary, h.Hostname))
	for _, next := range w.MazeNext(adversary, h.Hostname) {
		dns := w.mazeDNS(next)
		u := w.MazeAdmin(next)
		if u == nil {
			if _, _, ok := w.MazeLogin(next); ok {
				w.mazeWinToLinux(w.mazeHash(adversary, h.Hostname, next, "kind"), next, out)
			}
			continue
		}
		low, pw, acct := strings.ToLower(next), u.Password, w.mazeAccount(next, u)
		x := w.mazeHash(adversary, h.Hostname, next, "kind")
		if _, ok := w.MazeSite(next); ok && w.mazeHash(adversary, h.Hostname, next, "web")%3 == 0 { // the way in is its web tool, not an account
			p, d := w.mazeSiteCrumb(x, next)
			out[p] += d
			continue
		}
		vendor := []string{"BackupAgent", "DeployAgent", "PatchRunner", "LogShipper"}[x>>4%4]
		kinds := uint64(5)
		if w.MazeAdmin(h.Hostname) != nil {
			kinds = 6 // a generated host is reached as its admin, so mimikatz runs there
		}
		switch x % kinds {
		case 5:
			logons = append(logons, u.Name)
		case 0:
			out[`C:\Scripts\sync-`+low+`.bat`] = "@echo off\r\nrem nightly copy to " + next + "\r\nnet use \\\\" + low + "\\C$ /user:" + acct + " " + pw +
				"\r\nrobocopy D:\\Data \\\\" + low + "\\C$\\Data /MIR /R:1 /W:5 /LOG:C:\\Scripts\\sync-" + low + ".log\r\nnet use \\\\" + low + "\\C$ /delete\r\n"
		case 1:
			out[`C:\ProgramData\`+vendor+`\agent.config`] = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<agent>\r\n  <server host=\"" + low + "." + dns +
				"\" port=\"5985\" />\r\n  <credential user=\"" + acct + "\" password=\"" + pw + "\" />\r\n  <schedule interval=\"3600\" />\r\n</agent>\r\n"
		case 2:
			out[`C:\Windows\System32\Tasks\`+vendor+` `+next] = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <Principals>\r\n    <Principal id=\"Author\">\r\n      <UserId>" +
				acct + "</UserId>\r\n      <LogonType>Password</LogonType>\r\n    </Principal>\r\n  </Principals>\r\n  <Actions Context=\"Author\">\r\n    <Exec>\r\n      <Command>C:\\Tools\\PsExec64.exe</Command>\r\n      <Arguments>\\\\" +
				low + " -u " + acct + " -p " + pw + " -accepteula C:\\Windows\\Temp\\" + strings.ToLower(vendor) + ".cmd</Arguments>\r\n    </Exec>\r\n  </Actions>\r\n</Task>\r\n"
		case 3:
			job := "Clear-RecycleBin -Force; Remove-Item C:\\Windows\\Temp\\* -Recurse -Force -ErrorAction SilentlyContinue"
			if _, web := w.MazeSite(next); web { // IIS only where it serves the role's site
				job = "Clear-RecycleBin -Force; Restart-Service W3SVC"
			}
			out[`C:\Scripts\Maintain-`+next+`.ps1`] = "# weekly maintenance on " + next + "\r\n$pw = ConvertTo-SecureString '" + pw + "' -AsPlainText -Force\r\n$cred = New-Object System.Management.Automation.PSCredential('" + acct +
				"', $pw)\r\nInvoke-Command -ComputerName " + low + " -Credential $cred -ScriptBlock { " + job + " }\r\n"
		default:
			out[`C:\Users\Public\Documents\`+low+`-handover.txt`] = next + " (" + w.mazeAddrOf(next) + ")\r\nadmin: " + acct + "\r\npass: " + pw + "\r\nrdp or winrm, ask before rebooting\r\n"
		}
	}
	return out, logons
}

// mazeNextFiles are a host's files that name ${next}, each line naming it written once per next
// host, so a role's own config (a monitoring server's targets) names where its crumbs lead.
func mazeNextFiles(files map[string]string, next []string) map[string]string {
	out := map[string]string{}
	for p, d := range files {
		if !strings.Contains(d, "${next}") {
			continue
		}
		var b strings.Builder
		for _, l := range strings.SplitAfter(d, "\n") {
			if !strings.Contains(l, "${next}") {
				b.WriteString(l)
				continue
			}
			for _, n := range next {
				b.WriteString(strings.ReplaceAll(l, "${next}", strings.ToLower(n)))
			}
		}
		out[p] = b.String()
	}
	return out
}

// MazePeers maps each next host's lower-case name to its address, for a host's ARP, DNS and net view.
func (w *World) MazePeers(adversary, host string) map[string]string {
	out := map[string]string{}
	for _, n := range w.MazeNext(adversary, host) {
		out[strings.ToLower(n)] = w.mazeAddrOf(n)
	}
	return out
}

// replaceFold replaces old in any case where it stands as a word of letters and digits: a template
// renamed orac in its own paths, not the orac in -ErrorAction.
func replaceFold(s, old, new string) string {
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	var b strings.Builder
	low, lold := strings.ToLower(s), strings.ToLower(old)
	done := 0
	for i := 0; old != ""; {
		k := strings.Index(low[i:], lold)
		if k < 0 {
			break
		}
		i += k
		j := i + len(lold)
		if (i == 0 || !alnum(low[i-1])) && (j == len(low) || !alnum(low[j])) {
			b.WriteString(s[done:i] + new)
			done = j
		}
		i = j
	}
	b.WriteString(s[done:])
	return b.String()
}
