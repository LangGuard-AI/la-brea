// Package world holds a persona's base world and the per-session overlay on top of it.
// The base world is shared by every session; whatever an attacker changes lives in an Overlay.
package world

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"labrea/internal/azure"
	"labrea/internal/k8s"
	"labrea/internal/salt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"labrea/internal/shell"
	"labrea/internal/winshell"

	"gopkg.in/yaml.v3"
)

type World struct {
	Seed      int64            `yaml:"seed"`
	Domain    string           `yaml:"domain"`
	Hostname  string           `yaml:"hostname"`
	WebAddr   string           `yaml:"web_addr"`
	Hosts     []*shell.Host    `yaml:"hosts"`
	WinHosts  []*winshell.Host `yaml:"windows_hosts"`
	AD        *winshell.Domain `yaml:"active_directory"`
	Web       WebHost          `yaml:"web"`
	DB        DBHost           `yaml:"db"`
	DBName    string           `yaml:"db_name"`
	DBVersion string           `yaml:"db_version"`
	Tables    []*Table         `yaml:"tables"`
	Cluster   *k8s.Cluster     `yaml:"cluster"`
	Tenant    *azure.Tenant    `yaml:"tenant"`
	Maze      []MazeRole       `yaml:"maze"` // kinds of generated host; none: copies of the persona's servers
	MazeVocab MazeVocab        `yaml:"maze_vocab"`
	HostNames HostNames        `yaml:"host_names"` // themed server names (themes.go)
	DNSConf   DNSConf          `yaml:"dns"`
	Bulk      []BulkFile       `yaml:"bulk"` // generated exports (bulk.go)
	// ID is the world's: "" for the persona's own company, else the label of a world inside the
	// maze, whose seed every value the world derives comes from.
	ID        string `yaml:"-"`
	hostsFile string
	pins      map[string]Pin
	childTLD  string
	maze      *maze
	dns       dnsReg
	marks     map[string]*hostMarks // the file's optional markers, by lower-case host name
	plugged   map[string]bool       // lower-case names of the hosts plug-ins add: fixed, as their products ship
	varied    map[string]*hostVar
	dropped   []string // optional hosts the seed left out
	pods      []string // pods it added
	Chosen    []string `yaml:"-"` // what the seed made of the hosts and services, a line a host, for labrea -identity
}

// Opts are what makes one load of a persona one world. The root world's come from the operator's
// flags (RootOpts); a child world's follow from its parent (core/worlds.go).
type Opts struct {
	ID        string // "" for the root world
	TLD       string // what the company's domain ends in; "" takes one of the persona's TLDs
	DNSZone   string // the AD domain in place of the persona's (labrea -dns-zone)
	Phone     string // the number the site shows; "" shows none
	HostsFile string // the registry of generated hosts given away (DNSHostsFile); "" keeps it in memory
	ADLocal   bool   // the AD domain is <brand>.local, a legacy forest's, not the persona's own
	Avoid     Avoid  // the neighbouring worlds' names and nets, which this one's differ from
	// Pins are generated hosts placed before the world loads, where another world's files already
	// name them: lower-case name -> where (a reseller's relay, at the address its partner pushes to).
	Pins map[string]Pin
	// ChildTLD is what the worlds inside this one's maze end their domains in; "" (or a reserved
	// name) draws no gateway to any.
	ChildTLD string
	AddUsers []winshell.DomainUser // domain accounts another world has here (its migration account)
	// Keep are hosts that stay whatever their markers say: another world's files name them (a
	// gateway's far side: its DC, web, file and database hosts, core/worlds.go).
	Keep []string
}

// Avoid are what the worlds next to one use: its brand word, initials and nets differ from all of them.
type Avoid struct{ Brands, Initials, Nets []string }

// Pin is where a pinned generated host is, and the account another world logs on to it with ("" none).
type Pin struct{ Addr, User string }

// Salt is the world's seed.
func (o Opts) Salt() salt.S { return salt.For(o.ID) }

// RootOpts are the persona's own company's, from the operator's flags.
func RootOpts() Opts {
	return Opts{TLD: PublicTLD, DNSZone: DNSZone, Phone: Phone, HostsFile: DNSHostsFile}
}

func (w *World) salt() salt.S { return salt.For(w.ID) }

// WebHost is the public web server: which Windows host it is and where uploads land.
type WebHost struct {
	Host      string `yaml:"host"`
	UploadDir string `yaml:"upload_dir"` // e.g. C:\inetpub\bwpay\uploads\kyc
	UploadURL string `yaml:"upload_url"` // the URL path that maps to UploadDir, e.g. /uploads/kyc
}

// DBHost is the database server behind the web app: the server's settings, on one of the world's hosts.
type DBHost struct {
	Host       string   `yaml:"host"` // name of the world host it runs on
	Banner     string   `yaml:"banner"`
	User       string   `yaml:"user"`
	OSUser     string   `yaml:"os_user"`
	DataDir    string   `yaml:"data_dir"`
	Extensions []string `yaml:"extensions"`
}

type Table struct {
	Name       string      `yaml:"name"`
	Columns    []string    `yaml:"columns"`
	Types      []string    `yaml:"types"`
	Rows       [][]string  `yaml:"rows"`
	Generate   int         `yaml:"generate"` // extra rows built from the seed
	Credential *Credential `yaml:"credential"`
}

// Credential marks a table whose secret column is filled per session with issued fake secrets.
type Credential struct {
	Realm        string `yaml:"realm"`
	UserColumn   string `yaml:"user_column"`
	SecretColumn string `yaml:"secret_column"`
}

func Load(path string) (*World, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := LoadChoices(filepath.Dir(path), RootOpts())
	if err == nil {
		b, err = c.Expand(path, b)
	}
	if err != nil {
		return nil, err
	}
	return Parse(path, b)
}

// Parse reads a world file's text; path names it in errors. extra are maze roles the enabled plug-ins add.
func Parse(path string, b []byte, extra ...MazeRole) (*World, error) {
	return ParseWith(path, b, Plugged{Roles: extra, Opts: RootOpts()})
}

// Plugged is what enabled plug-ins add to the world: named Linux hosts, text added to world hosts'
// files (crumbs that lead to those hosts), and maze roles.
type Plugged struct {
	Hosts  []*shell.Host
	Crumbs map[string]map[string]string // host -> path -> text, appended to the file if it has one
	Roles  []MazeRole
	Public []PublicName // names in the company's domain, added to dns.public
	// Records are static records in the AD zone (dns.records); AD adds domain accounts and
	// group memberships (group -> existing accounts) to active_directory.
	Records map[string]string
	AD      PluggedAD
	Opts    Opts // the world this load is
}

// PluggedAD is what a plug-in adds to the domain.
type PluggedAD struct {
	Users  []winshell.DomainUser `yaml:"users"`
	Groups map[string][]string   `yaml:"groups"`
}

// publicLabel is a name under the company's domain: one or more DNS labels.
var publicLabel = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ParseWith is Parse with what plug-ins add.
func ParseWith(path string, b []byte, add Plugged) (*World, error) {
	var err error
	extra := add.Roles
	b, marks, err := takeMarks(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	w := &World{ID: add.Opts.ID, hostsFile: add.Opts.HostsFile, pins: add.Opts.Pins, childTLD: add.Opts.ChildTLD, marks: marks, plugged: map[string]bool{}}
	if err := dec.Decode(w); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, h := range add.Hosts {
		if w.Host(h.Hostname) != nil || w.WinHost(h.Hostname) != nil {
			return nil, fmt.Errorf("%s: a plug-in adds host %s, which the world has", path, h.Hostname)
		}
		w.Hosts = append(w.Hosts, h)
		w.plugged[strings.ToLower(h.Hostname)] = true
	}
	for _, pn := range add.Public {
		if !publicLabel.MatchString(pn.Name) || w.hostAddr(pn.Host) == "" || slices.ContainsFunc(w.DNSConf.Public, func(o PublicName) bool { return strings.EqualFold(o.Name, pn.Name) }) {
			return nil, fmt.Errorf("%s: a plug-in's public name %q needs labels of its own under the domain and a world host (%q)", path, pn.Name, pn.Host)
		}
		w.DNSConf.Public = append(w.DNSConf.Public, pn)
	}
	for _, name := range slices.Sorted(maps.Keys(add.Records)) {
		if _, ok := w.DNSConf.Records[name]; ok || !publicLabel.MatchString(name) {
			return nil, fmt.Errorf("%s: a plug-in's dns record %q needs a name of its own", path, name)
		}
		if w.DNSConf.Records == nil {
			w.DNSConf.Records = map[string]string{}
		}
		w.DNSConf.Records[name] = add.Records[name]
	}
	if len(add.AD.Users) > 0 || len(add.AD.Groups) > 0 {
		if w.AD == nil {
			return nil, fmt.Errorf("%s: a plug-in adds domain accounts, but the world has no active_directory", path)
		}
		for _, u := range add.AD.Users {
			if slices.ContainsFunc(w.AD.Users, func(o winshell.DomainUser) bool { return strings.EqualFold(o.Name, u.Name) || o.RID == u.RID }) {
				return nil, fmt.Errorf("%s: a plug-in's domain account %s (RID %d) is the world's", path, u.Name, u.RID)
			}
			w.AD.Users = append(w.AD.Users, u)
		}
		for _, g := range slices.Sorted(maps.Keys(add.AD.Groups)) {
			for _, name := range add.AD.Groups[g] {
				i := slices.IndexFunc(w.AD.Users, func(o winshell.DomainUser) bool { return strings.EqualFold(o.Name, name) })
				if i < 0 {
					return nil, fmt.Errorf("%s: a plug-in puts %s in %s, but the domain has no such account", path, name, g)
				}
				if !slices.Contains(w.AD.Users[i].Groups, g) {
					w.AD.Users[i].Groups = append(w.AD.Users[i].Groups, g)
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(add.Crumbs)) {
		files := map[string]string{}
		if h := w.Host(name); h != nil {
			if h.Files == nil {
				h.Files = files
			}
			files = h.Files
		} else if h := w.WinHost(name); h != nil {
			if h.Files == nil {
				h.Files = files
			}
			files = h.Files
		} else {
			return nil, fmt.Errorf("%s: a plug-in leaves crumbs on %s, which is not a world host", path, name)
		}
		for p, d := range add.Crumbs[name] {
			files[p] += d
		}
		if m := w.marks[strings.ToLower(name)]; m != nil {
			m.chance = 0 // a plug-in's crumbs lead from it: it stays
		}
	}
	for _, name := range add.Opts.Keep {
		if m := w.marks[strings.ToLower(name)]; m != nil {
			m.chance = 0 // another world's files name it: it stays
		}
	}
	for _, h := range w.Hosts { // every value a host derives is its world's
		h.World = w.ID
	}
	for _, h := range w.WinHosts {
		h.World = w.ID
	}
	if w.Cluster != nil {
		w.Cluster.World = w.ID
	}
	if w.Tenant != nil {
		w.Tenant.World = w.ID
	}
	w.varyHosts()
	w.jitter()
	podHosts := map[string]bool{}
	if c := w.Cluster; c != nil {
		if err := c.Check(); err != nil {
			return nil, fmt.Errorf("%s: cluster: %w", path, err)
		}
		for _, p := range c.Pods {
			if p.Host == "" {
				continue // no shell: exec answers that the container has none
			}
			if w.Host(p.Host) == nil || w.Host(p.Host).Account(p.User) == nil {
				return nil, fmt.Errorf("%s: pod %s: host %q with user %q must be in hosts", path, p.Name, p.Host, p.User)
			}
			podHosts[p.Host] = true
		}
	}
	peers := map[string]string{strings.ToLower(w.Hostname): w.WebAddr}
	for _, h := range w.Hosts {
		if !podHosts[h.Hostname] { // containers are not in the office's /etc/hosts
			peers[h.Hostname] = h.Addr
		}
	}
	if w.Tenant != nil {
		if err := w.Tenant.Check(); err != nil {
			return nil, fmt.Errorf("%s: tenant: %w", path, err)
		}
	}
	if w.Cluster != nil {
		for _, n := range w.Cluster.Nodes {
			peers[n.Name] = n.Addr
		}
	}
	for _, h := range w.WinHosts {
		peers[strings.ToLower(h.Hostname)] = h.Addr
	}
	raws := map[string][]byte{}
	for _, h := range w.WinHosts {
		if raws[h.Hostname], err = yaml.Marshal(h); err != nil {
			return nil, err
		}
	}
	w.varyExtras(false, podHosts)
	for _, h := range w.WinHosts {
		h.Peers, h.Web = map[string]string{}, strings.ToLower(w.Hostname)
		for n, a := range peers {
			if n != strings.ToLower(h.Hostname) {
				h.Peers[n] = a
			}
		}
		if err := h.Fill(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if d := w.AD; d != nil {
		hosts := slices.Clone(d.DCs)
		if d.CA != nil {
			hosts = append(hosts, d.CA.Host)
		}
		for _, n := range hosts {
			if w.WinHost(n) == nil {
				return nil, fmt.Errorf("%s: active_directory names %q, which is not in windows_hosts", path, n)
			}
		}
		assignRIDs(d, w.WinHosts)
	}
	linRaws := map[string][]byte{}
	for _, h := range w.Hosts {
		if !podHosts[h.Hostname] {
			if linRaws[h.Hostname], err = yaml.Marshal(h); err != nil {
				return nil, err
			}
		}
	}
	w.varyExtras(true, podHosts)
	if err := w.initMaze(raws, linRaws, extra); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if w.Web.Host != "" {
		wh := w.WinHost(w.Web.Host)
		if wh == nil || w.Web.UploadDir == "" || w.Web.UploadURL == "" {
			return nil, fmt.Errorf("%s: web.host must name a windows host, with upload_dir and upload_url", path)
		}
		if wh.Addr != w.WebAddr {
			return nil, fmt.Errorf("%s: web host %s has addr %s but web_addr is %s", path, wh.Hostname, wh.Addr, w.WebAddr)
		}
	}
	for _, h := range w.Hosts {
		if w.AD != nil {
			h.Domains, h.Resolvers = []string{strings.ToLower(w.AD.DNS)}, w.dcAddrs()
		}
		h.Peers, h.Web = map[string]string{}, strings.ToLower(w.Hostname)
		for n, a := range peers {
			if n != h.Hostname {
				h.Peers[n] = a
				if w.WinHost(n) == nil {
					h.SSHPeers = append(h.SSHPeers, n)
				}
			}
		}
		slices.Sort(h.SSHPeers) // from a map: unsorted, known_hosts and the like came out in a new order each start
		if err := h.Fill(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if db := w.Host(w.DB.Host); db == nil {
		return nil, fmt.Errorf("%s: db.host %q is not in hosts", path, w.DB.Host)
	} else if db.Account(w.DB.OSUser) == nil {
		return nil, fmt.Errorf("%s: db.os_user %q is not a user on %s", path, w.DB.OSUser, db.Hostname)
	}
	for _, t := range w.Tables {
		if len(t.Types) != len(t.Columns) {
			return nil, fmt.Errorf("table %s: %d columns but %d types", t.Name, len(t.Columns), len(t.Types))
		}
		for i, r := range t.Rows {
			if len(r) != len(t.Columns) {
				return nil, fmt.Errorf("table %s row %d: %d values for %d columns", t.Name, i, len(r), len(t.Columns))
			}
		}
		if c := t.Credential; c != nil && (t.Col(c.UserColumn) < 0 || t.Col(c.SecretColumn) < 0) {
			return nil, fmt.Errorf("table %s: credential columns not found", t.Name)
		}
		w.generate(t)
	}
	if err := w.placeBulk(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	w.Chosen = w.report()
	return w, nil
}

func (w *World) Host(name string) *shell.Host {
	for _, h := range w.Hosts {
		if h.Hostname == name {
			return h
		}
	}
	return nil
}

func (w *World) WinHost(name string) *winshell.Host {
	for _, h := range w.WinHosts {
		if strings.EqualFold(h.Hostname, name) {
			return h
		}
	}
	return nil
}

// assignRIDs gives each computer account of the domain its RID: the DCs first, then the other
// Windows hosts in the world's order, from 1000 up, past the RIDs of its users. Then each group of
// the users that has no well-known RID, in the users' order. The order is the world file's, so
// the RIDs are the same on each start.
func assignRIDs(d *winshell.Domain, hosts []*winshell.Host) {
	taken := map[int]bool{}
	for _, u := range d.Users {
		taken[u.RID] = true
	}
	names := slices.Clone(d.DCs)
	for _, h := range hosts {
		names = append(names, h.Hostname)
	}
	d.RIDs = map[string]int{}
	rid := 1000
	for _, n := range names {
		k := strings.ToLower(n)
		if _, ok := d.RIDs[k]; ok {
			continue
		}
		for taken[rid] {
			rid++
		}
		d.RIDs[k], rid = rid, rid+1
	}
	d.GroupRIDs = map[string]int{}
	for _, u := range d.Users {
		for _, g := range u.Groups {
			k := strings.ToLower(g)
			if _, ok := d.GroupRIDs[k]; ok || winshell.WellKnownGroup(g) {
				continue
			}
			for taken[rid] {
				rid++
			}
			d.GroupRIDs[k], rid = rid, rid+1
		}
	}
}

// HostRID is the RID of the computer account of a Windows host in the domain: a world host's from
// the load (Domain.RIDs), a generated member server's from its name, clear of the RIDs of the
// persona's accounts and the maze admins (20000-69999). It is 0 for a name that is neither.
// LDAP, LSA and the shell all take a computer's RID from here.
func (w *World) HostRID(name string) int {
	if w.AD == nil {
		return 0
	}
	if rid, ok := w.AD.RIDs[strings.ToLower(name)]; ok {
		return rid
	}
	if k, _, ok := w.mazeParse(name); !ok || k.dc || w.mazeHostShared(name) == nil {
		return 0 // a generated DC is in its own child domain
	}
	h := fnv.New32a()
	w.salt().Mix(h)
	h.Write([]byte(strings.ToUpper(name)))
	return 70000 + int(h.Sum32()%20000)
}

func (w *World) Table(name string) *Table {
	for _, t := range w.Tables {
		if t.Name == name {
			return t
		}
	}
	return nil
}

func (t *Table) Col(name string) int {
	for i, c := range t.Columns {
		if c == name {
			return i
		}
	}
	return -1
}

// Null is how the overlay stores an SQL NULL a session wrote (no world cell holds it).
const Null = "\x00NULL"

// View returns the table as one session sees it: rows the session inserted appended, overlay
// edits applied, and credential secrets replaced by the secret issued to that session.
// keys[i] identifies row i for overlay edits: the base row's first column, or "+n" for inserted rows.
func (t *Table) View(ov *Overlay, issue func(realm, user string) string) (rows [][]string, keys []string) {
	ui, si := -1, -1
	if t.Credential != nil {
		ui, si = t.Col(t.Credential.UserColumn), t.Col(t.Credential.SecretColumn)
	}
	for _, r := range t.Rows {
		row := append([]string(nil), r...)
		if si >= 0 && issue != nil {
			row[si] = issue(t.Credential.Realm, row[ui])
		}
		rows, keys = append(rows, row), append(keys, r[0])
	}
	for i, r := range ov.extraRows(t.Name) {
		rows, keys = append(rows, r), append(keys, fmt.Sprintf("+%d", i))
	}
	var outRows [][]string
	var outKeys []string
	for i, row := range rows {
		if _, gone := ov.Get(t.Name, keys[i], ""); gone { // DELETE marks the row with the empty column
			continue
		}
		for c := range row {
			if v, ok := ov.Get(t.Name, keys[i], t.Columns[c]); ok {
				row[c] = v
			}
		}
		outRows, outKeys = append(outRows, row), append(outKeys, keys[i])
	}
	return outRows, outKeys
}

var first = []string{"Amara", "Owen", "Priya", "Tomasz", "Leila", "Callum", "Ines", "Kwame", "Freya", "Dmitri", "Noor", "Elliot", "Sofia", "Rahim", "Maeve", "Jonas"}
var last = []string{"Ashby", "Eze", "Sorensen", "Brennan", "Castell", "Moreau", "Achterberg", "Sandoval", "Whitcombe", "Ferreira", "Nakamura", "Doyle", "Petrov", "Abara", "Kerrigan", "Vale"}

// generate appends seeded rows. Values are invented: phone numbers use the
// Ofcom range reserved for drama (07700 900000-900999), emails the persona domain.
func (w *World) generate(t *Table) {
	h := fnv.New64a()
	w.salt().Mix(h)
	h.Write([]byte(t.Name))
	rng := rand.New(rand.NewSource(w.Seed ^ int64(h.Sum64())))
	start := len(t.Rows)
	for i := 0; i < t.Generate; i++ {
		fn, ln := first[rng.Intn(len(first))], last[rng.Intn(len(last))]
		row := make([]string, len(t.Columns))
		for c, name := range t.Columns {
			switch name {
			case "id":
				row[c] = fmt.Sprint(start + i + 1)
			case "full_name", "name":
				row[c] = fn + " " + ln
			case "email":
				row[c] = fmt.Sprintf("%s.%s%d@%s", strings.ToLower(fn), strings.ToLower(ln), rng.Intn(90)+10, w.Domain)
			case "phone":
				row[c] = fmt.Sprintf("+44 7700 900%03d", rng.Intn(1000))
			case "kyc_status":
				row[c] = []string{"verified", "verified", "verified", "pending", "rejected"}[rng.Intn(5)]
			case "balance", "amount":
				row[c] = fmt.Sprintf("%d.%02d", rng.Intn(48000), rng.Intn(100))
			case "created_at":
				row[c] = fmt.Sprintf("2026-%02d-%02d %02d:%02d:%02d", rng.Intn(11)+1, rng.Intn(28)+1, rng.Intn(24), rng.Intn(60), rng.Intn(60))
			case "reference":
				row[c] = fmt.Sprintf("TRK%08d", rng.Intn(1e8))
			}
		}
		t.Rows = append(t.Rows, row)
	}
}

// Overlay holds one session's changes to the world: cell edits, inserted rows and the
// session's own (scratch) tables. Its size is capped (design: Overlay limits).
type Overlay struct {
	mu      sync.Mutex
	cells   map[string]string
	extra   map[string][][]string
	scratch []*Scratch
	files   map[string]map[string]shell.Change // host -> path
	answers map[string]map[string]shell.Answer // host -> command
	pods    map[string]*k8s.Pod                // ns/name -> pod the session created; nil for one it deleted
	azure   []*azure.Changes                   // tenant changes, in order
	winSess *winshell.Session                  // the logon session on the web host: mapped drives, tickets
	reached []string                           // generated hosts the session has connected to, in order
	bytes   int
	logins  map[string][]shell.Login // host -> the session's own terminal logins, in order
	worlds  map[string]*Overlay      // the session's changes in each world inside the maze
	up      *Overlay                 // the session's own overlay, whose quota a world's overlay spends
}

// Scratch is a table the attacker created or changed: on the persona database, or with Host on a
// generated database host. Nil cells are SQL NULL.
type Scratch struct {
	Host     string
	Name     string
	Columns  []string
	Types    []string
	Rows     [][]*string
	PKey     []string // the primary key its CREATE TABLE gave, and the key's name
	PKeyName string
}

// OverlayCap bounds what one session can make the tarpit store.
const OverlayCap = 8 << 20

// GlobalOverlayCap bounds what all sessions together can make the tarpit store. Past it every
// session's quota is spent (a full disk), so rotating identities cannot exhaust memory.
var GlobalOverlayCap int64 = 128 << 20

var overlayTotal atomic.Int64

// OverlayTotal is what all live overlays hold.
func OverlayTotal() int64 { return overlayTotal.Load() }

// grow changes the overlay's size by d. Caller holds o.mu (a world's overlay locks its session's after its own).
func (o *Overlay) grow(d int) {
	o.bytes += d
	if o.up != nil {
		o.up.mu.Lock()
		o.up.grow(d)
		o.up.mu.Unlock()
		return
	}
	overlayTotal.Add(int64(d))
}

// maxWorldOverlays bounds the worlds one session keeps changes in.
const maxWorldOverlays = 16

// World is the session's overlay in the world inside the maze labelled id, made on first use; it
// spends this overlay's quota. shortcut: past maxWorldOverlays worlds a session's changes in the next
// ones last one request; keep the most recent ones instead if sessions go that deep.
func (o *Overlay) World(id string) *Overlay {
	o.mu.Lock()
	defer o.mu.Unlock()
	if c := o.worlds[id]; c != nil {
		return c
	}
	c := &Overlay{up: o}
	if len(o.worlds) < maxWorldOverlays {
		if o.worlds == nil {
			o.worlds = map[string]*Overlay{}
		}
		o.worlds[id] = c
	}
	return c
}

// Release takes the overlay out of the global count: its session was forgotten or merged.
// Later changes count again.
func (o *Overlay) Release() {
	o.mu.Lock()
	defer o.mu.Unlock()
	overlayTotal.Add(-int64(o.bytes))
	o.bytes = 0
}

func key(table, row, col string) string { return table + "\x00" + row + "\x00" + col }

func (s *Scratch) size() int {
	n := 64
	for _, r := range s.Rows {
		for _, c := range r {
			n += 8
			if c != nil {
				n += len(*c)
			}
		}
	}
	return n
}

// QuotaLeft is how many more bytes this overlay may hold.
func (o *Overlay) QuotaLeft() int {
	if o.up != nil {
		return o.up.QuotaLeft()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return int(max(0, min(int64(OverlayCap-o.bytes), GlobalOverlayCap-overlayTotal.Load())))
}

func (o *Overlay) Set(table, row, col, v string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cells == nil {
		o.cells = map[string]string{}
	}
	k := key(table, row, col)
	o.grow(len(v) - len(o.cells[k]))
	if _, ok := o.cells[k]; !ok {
		o.grow(len(k))
	}
	o.cells[k] = v
}

func (o *Overlay) Get(table, row, col string) (string, bool) {
	if o == nil {
		return "", false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.cells[key(table, row, col)]
	return v, ok
}

func (o *Overlay) AddRow(table string, row []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.extra == nil {
		o.extra = map[string][][]string{}
	}
	o.extra[table] = append(o.extra[table], row)
	for _, c := range row {
		o.grow(len(c) + 8)
	}
}

func (o *Overlay) extraRows(table string) [][]string {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var out [][]string
	for _, r := range o.extra[table] {
		out = append(out, append([]string(nil), r...))
	}
	return out
}

// PutScratch stores (or replaces) a scratch table.
func (o *Overlay) PutScratch(s *Scratch) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, old := range o.scratch {
		if old.Name == s.Name && old.Host == s.Host {
			o.grow(s.size() - old.size())
			o.scratch[i] = s
			return
		}
	}
	o.grow(s.size())
	o.scratch = append(o.scratch, s)
}

func (o *Overlay) DropScratch(host, name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, s := range o.scratch {
		if s.Name == name && s.Host == host {
			o.grow(-(s.size()))
			o.scratch = append(o.scratch[:i], o.scratch[i+1:]...)
			return
		}
	}
}

// ScratchTables are the persona database's; HostScratch(host) a generated host's.
func (o *Overlay) ScratchTables() []*Scratch { return o.HostScratch("") }

func (o *Overlay) HostScratch(host string) []*Scratch {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []*Scratch
	for _, s := range o.scratch {
		if s.Host == host {
			out = append(out, s)
		}
	}
	return out
}

// PutFiles keeps a run's file changes on host.
func (o *Overlay) PutFiles(host string, ch map[string]shell.Change) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.files == nil {
		o.files = map[string]map[string]shell.Change{}
	}
	if o.files[host] == nil {
		o.files[host] = map[string]shell.Change{}
	}
	for p, c := range ch {
		o.grow(len(c.Data) + len(p) - len(o.files[host][p].Data))
		o.files[host][p] = c
	}
}

// PutPods keeps the session's pod creations and deletions.
// At most 64 pod changes per session: session state travels with each request, so it is bounded.
func (o *Overlay) PutPods(ch map[string]*k8s.Pod) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.pods == nil {
		o.pods = map[string]*k8s.Pod{}
	}
	for k, p := range ch {
		if _, ok := o.pods[k]; ok || len(o.pods) < 64 {
			o.pods[k] = p
		}
	}
}

// PutAzure keeps the session's tenant changes.
// At most 256 change sets per session: session state travels with each request, so it is bounded.
func (o *Overlay) PutAzure(ch *azure.Changes) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.azure) < 256 {
		o.azure = append(o.azure, ch)
	}
}

// PutWinSession keeps the web host's logon session as the last run left it.
func (o *Overlay) PutWinSession(s *winshell.Session) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.winSess = s
}

// WinSession is the web host's logon session; nil before the first domain action.
func (o *Overlay) WinSession() *winshell.Session {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.winSess
}

// Azure is the session's tenant changes, oldest first.
func (o *Overlay) Azure() []*azure.Changes {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.azure)
}

// Pods is the session's pod changes.
func (o *Overlay) Pods() map[string]*k8s.Pod {
	o.mu.Lock()
	defer o.mu.Unlock()
	return maps.Clone(o.pods)
}

// Files is the session's changes to host's files.
func (o *Overlay) Files(host string) map[string]shell.Change {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string]shell.Change, len(o.files[host]))
	for p, c := range o.files[host] {
		out[p] = c
	}
	return out
}

// PutAnswer caches a model-rendered output so the command prints the same thing next time.
func (o *Overlay) PutAnswer(host, cmd string, a shell.Answer) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.answers == nil {
		o.answers = map[string]map[string]shell.Answer{}
	}
	if o.answers[host] == nil {
		o.answers[host] = map[string]shell.Answer{}
	}
	if old, ok := o.answers[host][cmd]; ok {
		o.grow(-answerSize(cmd, old))
	}
	o.answers[host][cmd] = a
	o.grow(answerSize(cmd, a))
}

// answerSize is what a cached answer counts against the overlay cap: the command, the output and
// the files it writes (a Windows answer: at most 4 of 4 KiB) and its connection.
func answerSize(cmd string, a shell.Answer) int {
	n := len(cmd) + len(a.Stdout) + len(a.Conn)
	for p, d := range a.Writes {
		n += len(p) + len(d)
	}
	return n
}

// MarkAnswer caches an empty answer for cmd unless one is there, in one step: false if one was.
func (o *Overlay) MarkAnswer(host, cmd string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.answers[host][cmd]; ok {
		return false
	}
	if o.answers == nil {
		o.answers = map[string]map[string]shell.Answer{}
	}
	if o.answers[host] == nil {
		o.answers[host] = map[string]shell.Answer{}
	}
	o.answers[host][cmd] = shell.Answer{}
	o.grow(len(cmd))
	return true
}

// DropAnswer removes cmd's cached answer.
func (o *Overlay) DropAnswer(host, cmd string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if a, ok := o.answers[host][cmd]; ok {
		delete(o.answers[host], cmd)
		o.grow(-answerSize(cmd, a))
	}
}

func (o *Overlay) Answers(host string) map[string]shell.Answer {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string]shell.Answer, len(o.answers[host]))
	for k, v := range o.answers[host] {
		out[k] = v
	}
	return out
}

// Reach records a generated host the session connected to; false if it already had.
func (o *Overlay) Reach(host string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if slices.Contains(o.reached, host) {
		return false
	}
	o.reached = append(o.reached, host)
	return true
}

// Reached are the generated hosts the session connected to, the last 32: runs see those and where they lead.
// Older ones drop out of reach for winrs and net use: every reached host travels with each run, so the list is bounded.
func (o *Overlay) Reached() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.reached[max(0, len(o.reached)-32):])
}

// maxLogins bounds the logins a session keeps per host; the oldest go first.
const maxLogins = 100

// PutLogin keeps a terminal login on host, or its end: the same account, port and time.
func (o *Overlay) PutLogin(host string, l shell.Login) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.logins == nil {
		o.logins = map[string][]shell.Login{}
	}
	ls := slices.Clone(o.logins[host])
	if i := slices.IndexFunc(ls, func(x shell.Login) bool { return x.User == l.User && x.Port == l.Port && x.In == l.In }); i >= 0 {
		ls[i].Out = max(ls[i].Out, l.Out)
	} else {
		ls = append(ls, l)
		slices.SortStableFunc(ls, func(a, b shell.Login) int { return int(a.In - b.In) })
	}
	o.logins[host] = ls[max(0, len(ls)-maxLogins):]
}

// Logins are the session's terminal logins on host, in order.
func (o *Overlay) Logins(host string) []shell.Login {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.logins[host])
}

// MergeFrom copies what this overlay doesn't already have from other.
func (o *Overlay) MergeFrom(other *Overlay) {
	other.mu.Lock()
	cells := make(map[string]string, len(other.cells))
	for k, v := range other.cells {
		cells[k] = v
	}
	extra := other.extra
	scratch := append([]*Scratch(nil), other.scratch...)
	files, answers, pods, az, ws := other.files, other.answers, maps.Clone(other.pods), slices.Clone(other.azure), other.winSess
	reached := slices.Clone(other.reached)
	logins := maps.Clone(other.logins)
	worlds := maps.Clone(other.worlds)
	other.mu.Unlock()
	for id, c := range worlds {
		o.World(id).MergeFrom(c)
	}
	for _, r := range reached {
		o.Reach(r)
	}
	for host, ls := range logins {
		for _, l := range ls {
			o.PutLogin(host, l)
		}
	}
	if o.WinSession() == nil && ws != nil {
		o.PutWinSession(ws)
	}
	for _, c := range az {
		o.PutAzure(c)
	}
	mine := o.Pods()
	for k := range mine {
		delete(pods, k)
	}
	o.PutPods(pods)
	for host, ch := range files {
		mine := o.Files(host)
		for p, c := range ch {
			if _, ok := mine[p]; !ok {
				o.PutFiles(host, map[string]shell.Change{p: c})
			}
		}
	}
	for host, as := range answers {
		mine := o.Answers(host)
		for k, a := range as {
			if _, ok := mine[k]; !ok {
				o.PutAnswer(host, k, a)
			}
		}
	}
	for k, v := range cells {
		p := strings.SplitN(k, "\x00", 3)
		if _, exists := o.Get(p[0], p[1], p[2]); !exists {
			o.Set(p[0], p[1], p[2], v)
		}
	}
	for t, rows := range extra {
		for _, r := range rows {
			o.AddRow(t, r)
		}
	}
	o.mu.Lock()
	have := map[[2]string]bool{}
	for _, s := range o.scratch {
		have[[2]string{s.Host, s.Name}] = true
	}
	o.mu.Unlock()
	for _, s := range scratch {
		if !have[[2]string{s.Host, s.Name}] {
			o.PutScratch(s)
		}
	}
}

// dcAddrs are the DCs' addresses: every member's DNS servers.
func (w *World) dcAddrs() []string {
	var out []string
	for _, n := range w.AD.DCs {
		if h := w.WinHost(n); h != nil {
			out = append(out, h.Addr)
		}
	}
	return out
}

// Own is what the world calls its own, which the threat intelligence feed never reports: the /16 of
// each host's address (the maze places its hosts there too), its domains and its hosts' names.
func (w *World) Own() (nets []netip.Prefix, names []string) {
	addrs := []string{w.WebAddr}
	for _, h := range w.Hosts {
		addrs, names = append(addrs, h.Addr), append(names, h.Hostname)
	}
	for _, h := range w.WinHosts {
		addrs, names = append(addrs, h.Addr), append(names, h.Hostname)
	}
	if w.Cluster != nil {
		for _, n := range w.Cluster.Nodes {
			addrs, names = append(addrs, n.Addr), append(names, n.Name)
		}
	}
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil {
			if p, _ := a.Prefix(16); !slices.Contains(nets, p) {
				nets = append(nets, p)
			}
		}
	}
	names = append(names, w.Domain)
	if w.AD != nil {
		names = append(names, w.AD.DNS)
	}
	if w.Tenant != nil {
		names = append(names, w.Tenant.Domain)
	}
	for i := range names {
		names[i] = strings.ToLower(strings.TrimSuffix(names[i], "."))
	}
	return nets, slices.DeleteFunc(names, func(n string) bool { return n == "" })
}
