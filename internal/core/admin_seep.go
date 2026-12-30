package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	seepjs "labrea/clients/node/seep"
)

// seepSiteView is one -seep-sites line on the status page.
type seepSiteView struct {
	Site    string     `json:"site"` // NAME@GEN
	Profile string     `json:"profile"`
	State   string     `json:"state"`
	Bait    int        `json:"bait"`              // the bait files its manifest lists now
	Health  *time.Time `json:"health,omitempty"`  // its app's last health check (any generation of the site)
	Package string     `json:"package,omitempty"` // that check's User-Agent: labrea-seep/VERSION
}

// seepView is the 404 seep card's data: the package to download and the seep sites in use. on says
// that the seep listener is on (-seep-listen); with it, sites_file and port are -seep-sites and the
// listener's port, which the card's steps name when the file lists no site.
func (s *Server) seepView() map[string]any {
	file, _, err := seepjs.Tarball()
	v := map[string]any{"file": file, "version": seepjs.Version(), "on": false, "sites": []seepSiteView{}}
	if err != nil {
		v["error"] = err.Error()
	}
	g := s.seepSites.Load()
	if g == nil {
		return v
	}
	sites := make([]seepSiteView, 0, len(g.list))
	for _, x := range g.list {
		r := seepSiteView{Site: x.name + "@" + strconv.Itoa(x.gen), Profile: x.profile, State: x.state, Bait: len(s.seepManifest(x))}
		if t, pkg := s.SeepHealth(x.name); !t.IsZero() {
			t = t.UTC()
			r.Health, r.Package = &t, pkg
		}
		sites = append(sites, r)
	}
	slices.SortFunc(sites, func(a, b seepSiteView) int { return strings.Compare(a.Site, b.Site) })
	v["on"], v["sites"] = true, sites
	if s.Flags != nil {
		if f := s.Flags.Lookup("seep-sites"); f != nil {
			v["sites_file"] = f.Value.String()
		}
		if f := s.Flags.Lookup("seep-listen"); f != nil {
			if _, port, err := net.SplitHostPort(f.Value.String()); err == nil {
				v["port"] = port
			}
		}
	}
	return v
}

// SeepAdmin is what the status page's seep sites editor needs. main.go sets it with -seep-listen.
type SeepAdmin struct {
	Sites    string         // -seep-sites
	Dir      string         // beside -seed-file: each site's kit
	Key      []byte         // the root key of the site keys
	Ops      []netip.Prefix // the operator's nets, which no site may overlap
	Endpoint string         // the IP:PORT the sites' apps connect to, for the kits it makes
	Port     string         // -seep-listen's port, which the security group opens
	// Reload reads -seep-sites again and puts its sites in use: LoadSeep, the feed's ignore list,
	// then SetSeepSites. It changes nothing when it fails. SIGHUP and the editor run it, one at a
	// time (ReloadSeep).
	Reload func() (*SeepSites, error)
}

// ReloadSeep reloads -seep-sites, as SIGHUP does, never at the same time as an edit from the page.
func (s *Server) ReloadSeep() (*SeepSites, error) {
	s.seepMu.Lock()
	defer s.seepMu.Unlock()
	return s.SeepAdmin.Reload()
}

// seepLineView is one line of -seep-sites as the editor shows it.
type seepLineView struct {
	Site      string   `json:"site"` // NAME@GEN
	Name      string   `json:"name"`
	Gen       int      `json:"gen"`
	Profile   string   `json:"profile"`
	Addrs     []string `json:"addrs"`
	Domains   []string `json:"domains"`
	Dedicated bool     `json:"dedicated"`
	Mode      string   `json:"mode"`  // on, hold-only or off
	Kit       bool     `json:"kit"`   // its kit is beside -seed-file
	Allow     []string `json:"allow"` // the commands that let each of its addresses reach the seep port
}

// hasKit says whether site id's kit (certificate, key and site file) is beside -seed-file.
func (a *SeepAdmin) hasKit(id string) bool {
	crt, key, site := seepFiles(a.Dir, id)
	for _, f := range []string{crt, key, site} {
		if _, err := os.Stat(f); err != nil {
			return false
		}
	}
	return true
}

// lastKit is the highest generation of site name that has a kit file beside -seed-file, 0 when none.
// A new generation, or a site added again after its removal, comes after it: a key the page made
// once is never given out again.
func (a *SeepAdmin) lastKit(name string) int {
	ents, _ := os.ReadDir(a.Dir)
	n := 0
	for _, e := range ents {
		id, ok := strings.CutPrefix(e.Name(), "seep-")
		id = strings.TrimSuffix(id, filepath.Ext(id))
		if nm, gen, idOK := seepID(id); ok && idOK && nm == name && gen > n {
			n = gen
		}
	}
	return n
}

// seepAllow is the AWS CLI command that lets p reach the seep listener's port: an ingress rule of
// the tarpit interface's security group.
func seepAllow(p netip.Prefix, port string) string {
	const cmd = "aws ec2 authorize-security-group-ingress --group-id <security group of the tarpit interface> "
	if p.Addr().Is4() {
		return cmd + "--protocol tcp --port " + port + " --cidr " + p.String()
	}
	return cmd + "--ip-permissions 'IpProtocol=tcp,FromPort=" + port + ",ToPort=" + port + ",Ipv6Ranges=[{CidrIpv6=" + p.String() + "}]'"
}

func (a *SeepAdmin) lineView(x *seepSite) seepLineView {
	id := x.name + "@" + strconv.Itoa(x.gen)
	l := seepLineView{Site: id, Name: x.name, Gen: x.gen, Profile: x.profile, Domains: x.domains, Dedicated: x.wide, Mode: x.state, Kit: a.hasKit(id)}
	for _, p := range x.nets {
		addr := p.String()
		if p.IsSingleIP() {
			addr = p.Addr().String()
		}
		l.Addrs = append(l.Addrs, addr)
		l.Allow = append(l.Allow, seepAllow(p, a.Port))
	}
	return l
}

// seepWritable says why La Brea cannot write a new sites file beside path (nil when it can): it
// makes a file there and deletes it, as the editor's atomic write does.
func seepWritable(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".seep-sites-*")
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return fmt.Errorf("%s: %w", filepath.Dir(path), pe.Err) // not the random name it tried
		}
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// writeSeepSites puts b in path at once: a new file beside it (mode 0600) renamed over it, so a
// reload never reads half a file.
func writeSeepSites(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".seep-sites-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// seepSitesView is GET /api/seep/sites: the lines of -seep-sites as the file holds them, whether La
// Brea can write it (why, when not), the endpoint new kits name and the seep port.
func (s *Server) seepSitesView() map[string]any {
	a := s.SeepAdmin
	v := map[string]any{"file": a.Sites, "endpoint": a.Endpoint, "port": a.Port, "writable": true, "sites": []seepLineView{}}
	// endpoint_ok: SeepKit takes it. Under Docker with no -public-ip, -seep-listen is 0.0.0.0:9443,
	// which no app can connect to, so the kits need -seep-endpoint.
	ep, err := netip.ParseAddrPort(a.Endpoint)
	v["endpoint_ok"] = err == nil && ep.Port() != 0 && !ep.Addr().IsUnspecified()
	if err := seepWritable(a.Sites); err != nil {
		v["writable"], v["why"] = false, err.Error()
	}
	b, err := os.ReadFile(a.Sites)
	var g *SeepSites
	if err == nil {
		g, err = parseSeepSites(string(b), a.Key, a.Ops)
	}
	if err != nil {
		v["error"] = err.Error()
		return v
	}
	lines := make([]seepLineView, 0, len(g.list))
	for _, x := range g.list {
		lines = append(lines, a.lineView(x))
	}
	v["sites"] = lines
	return v
}

// seepEdit is one change of -seep-sites from the status page.
type seepEdit struct {
	Action    string `json:"action"`  // add, change, remove, or generation: a new generation of site
	Site      string `json:"site"`    // change, remove and generation: the line's NAME@GEN
	Name      string `json:"name"`    // add: the new site's name
	Profile   string `json:"profile"` // add and change: quiet or bait
	Addrs     string `json:"addrs"`   // add and change: the egress addresses, comma separated
	Domains   string `json:"domains"` // add and change: the public domains, comma separated
	Dedicated bool   `json:"dedicated"`
	Mode      string `json:"mode"` // add and change: on (or ""), hold-only or off
}

// line is the sites file line of site id with e's fields. It checks only what a line needs to hold
// one site, so that no value adds a line: parseSeepSites checks the rest.
func (e *seepEdit) line(id string) (string, error) {
	if e.Profile != "quiet" && e.Profile != "bait" {
		return "", fmt.Errorf("profile %q: give quiet or bait", e.Profile)
	}
	list := func(s string) string {
		return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }), ",")
	}
	addrs, domains := list(e.Addrs), list(e.Domains)
	switch {
	case addrs == "":
		return "", errors.New("give the site's egress addresses")
	case domains == "":
		return "", errors.New("give the site's domains")
	}
	f := []string{id, e.Profile, addrs, domains}
	if e.Dedicated {
		f = append(f, "dedicated")
	}
	switch e.Mode {
	case "", "on":
	case "hold-only", "off":
		f = append(f, e.Mode)
	default:
		return "", fmt.Errorf("state %q: give on, hold-only or off", e.Mode)
	}
	return strings.Join(f, " "), nil
}

// apply makes e in text, a sites file: comment lines and the other lines stay as they are. It returns
// the new text and the NAME@GEN the change is about. A new site gets the generation after any it had
// (lastKit); a new generation goes after the site's last line, and the old ones stay, as a rotation
// needs (docs/node-lure-design.md, section 5). A site in a rotation gets no new generation: the
// listener presents its oldest generation's certificate, which an app given the two newest kits
// would not trust.
func (a *SeepAdmin) apply(text string, e *seepEdit) (string, string, error) {
	var lines []string
	if text != "" {
		lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	at, last, gens, n := -1, map[string]int{}, map[string]int{}, map[string]int{} // e.Site's line; each name's last line, highest generation and lines
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if name, gen, ok := seepID(f[0]); ok {
			last[name], gens[name] = i, max(gens[name], gen)
			n[name]++
			if f[0] == e.Site {
				at = i
			}
		}
	}
	next := func(name string) string { return name + "@" + strconv.Itoa(max(gens[name], a.lastKit(name))+1) }
	join := func() string {
		if len(lines) == 0 {
			return ""
		}
		return strings.Join(lines, "\n") + "\n"
	}
	switch e.Action {
	case "add":
		if !LureName.MatchString(e.Name) {
			return "", "", fmt.Errorf("name %q: use lowercase letters, digits and -", e.Name)
		}
		if _, ok := last[e.Name]; ok {
			return "", "", fmt.Errorf("%s is listed already: change it, or make a new generation", e.Name)
		}
		id := next(e.Name)
		l, err := e.line(id)
		if err != nil {
			return "", "", err
		}
		lines = append(lines, l)
		return join(), id, nil
	case "change", "remove", "generation":
	default:
		return "", "", fmt.Errorf("action %q: give add, change, remove or generation", e.Action)
	}
	if at < 0 {
		return "", "", fmt.Errorf("%q is not in %s", e.Site, a.Sites)
	}
	switch e.Action {
	case "change":
		l, err := e.line(e.Site)
		if err != nil {
			return "", "", err
		}
		lines[at] = l
	case "remove":
		lines = slices.Delete(lines, at, at+1)
	case "generation":
		name, _, _ := seepID(e.Site)
		if n[name] > 1 {
			return "", "", fmt.Errorf("%s has more than one generation: when its app runs with the newest kit, remove the older ones, then make a new generation", name)
		}
		id := next(name)
		lines = slices.Insert(lines, last[name]+1, id+" "+strings.Join(strings.Fields(lines[at])[1:], " "))
		return join(), id, nil
	}
	return join(), e.Site, nil
}

// editSeep makes e in -seep-sites and puts the result in use: it builds the new file, checks it as
// LoadSeep does, makes each missing kit, writes the file at once and reloads it. When the reload
// fails it puts the old file back. It returns the NAME@GEN the change is about.
func (s *Server) editSeep(e *seepEdit) (string, error) {
	a := s.SeepAdmin
	s.seepMu.Lock()
	defer s.seepMu.Unlock()
	if err := seepWritable(a.Sites); err != nil {
		return "", fmt.Errorf("La Brea cannot write %s: %w", a.Sites, err)
	}
	old, err := os.ReadFile(a.Sites)
	if err != nil {
		return "", err
	}
	text, id, err := a.apply(string(old), e)
	if err != nil {
		return "", err
	}
	g, err := parseSeepSites(text, a.Key, a.Ops)
	if err != nil {
		return "", err
	}
	for _, x := range g.list {
		if xid := x.name + "@" + strconv.Itoa(x.gen); !a.hasKit(xid) {
			if _, err := SeepKit(a.Key, xid, a.Endpoint, a.Dir); err != nil {
				return "", err
			}
			log.Printf("status page: made the kit of seep site %s", xid)
		}
	}
	if err := writeSeepSites(a.Sites, []byte(text)); err != nil {
		return "", err
	}
	if _, err := a.Reload(); err != nil {
		if e2 := writeSeepSites(a.Sites, old); e2 != nil {
			return "", fmt.Errorf("%v; and %s could not be put back: %v", err, a.Sites, e2)
		}
		return "", fmt.Errorf("%w (%s is back as it was, and the sites in use stay)", err, a.Sites)
	}
	return id, nil
}

// seepAPI serves the 404 seep card: GET /api/seep, and GET /api/seep/package, the package as an npm
// tarball for npm install ./FILE. With seep on, also the sites editor: GET and POST /api/seep/sites,
// and GET /api/seep/kit?site=NAME@GEN, a site's kit. Each call needs the admin token as every other
// call does; the POST takes JSON only (adminJSON).
func (s *Server) seepAPI(mux *http.ServeMux, authed func(*http.Request) bool) {
	mux.HandleFunc("GET /api/seep", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.seepView())
	})
	mux.HandleFunc("GET /api/seep/package", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		file, data, err := seepjs.Tarball()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("status page: %s downloaded", file)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`) // seepjs checks the name and version: letters, digits, . _ -
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
	})
	const off = "seep is off: set -seep-listen in Settings, Seep, then restart"
	mux.HandleFunc("GET /api/seep/sites", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.SeepAdmin == nil {
			http.Error(w, off, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.seepSitesView())
	})
	// POST {"action": "add", "name": "shop", "profile": "quiet", "addrs": "198.51.100.7", "domains":
	// "shop.example.com", "dedicated": false, "mode": "on"}; change takes "site" for "name", remove and
	// generation "site" alone. The answer is GET's, with done, the NAME@GEN the change is about.
	mux.HandleFunc("POST /api/seep/sites", func(w http.ResponseWriter, r *http.Request) {
		var e seepEdit
		if !adminJSON(w, r, authed, &e) {
			return
		}
		if s.SeepAdmin == nil {
			http.Error(w, off, http.StatusServiceUnavailable)
			return
		}
		id, err := s.editSeep(&e)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("status page: seep site %s: %s, from %s", id, e.Action, r.RemoteAddr)
		v := s.seepSitesView()
		v["done"] = id
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("GET /api/seep/kit", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		name, gen, ok := seepID(r.URL.Query().Get("site"))
		if !ok {
			http.Error(w, "give site=NAME@GEN", http.StatusBadRequest)
			return
		}
		id := name + "@" + strconv.Itoa(gen) // from the parsed name and number: no path from the request
		g := s.seepSites.Load()
		if s.SeepAdmin == nil || g == nil || g.byID[id] == nil {
			http.Error(w, "no seep site "+id+" in use", http.StatusNotFound)
			return
		}
		_, _, file := seepFiles(s.SeepAdmin.Dir, id)
		b, err := os.ReadFile(file)
		if err != nil {
			http.Error(w, "the kit of "+id+" cannot be read: "+err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("status page: kit of seep site %s downloaded, from %s", id, r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="seep-`+id+`.json"`) // LureName and a number
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	})
}
