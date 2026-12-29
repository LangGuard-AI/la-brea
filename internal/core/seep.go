package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/world"
)

// A seep site is a customer web app whose route misses a package relays to La Brea over the private
// seep listener (docs/node-lure-design.md). The app signs each relay with K_site, a key derived from
// $LABREA_SEEP_KEY, and La Brea takes the client address it attests only from the site's own egress
// addresses.

// SeepKeyMin is the shortest $LABREA_SEEP_KEY accepted.
const SeepKeyMin = 32

const (
	seepHealthPath = "/.seep/health"
	seepSkew       = 30 // seconds a Seep-Auth ts may be off La Brea's clock, either way
)

// seepSite is one NAME@GEN line of -seep-sites.
type seepSite struct {
	name    string
	gen     int
	profile string // quiet or bait
	state   string // on, hold-only or off: what the health check tells the app to do
	nets    []netip.Prefix
	wide    bool // the line has dedicated: its addresses may be prefixes
	domains []string
	key     []byte           // K_site
	cert    *tls.Certificate // the listener's certificate for it (LoadSeep)
}

// SeepSites is one load of -seep-sites. It never changes: a reload builds a new one.
type SeepSites struct {
	list []*seepSite
	byID map[string]*seepSite // by NAME@GEN
}

// seepSiteKey is K_site, the key site@gen signs with: lureRand's derivation under its own label.
func seepSiteKey(root []byte, site string, gen int) []byte {
	m := hmac.New(sha256.New, root)
	m.Write([]byte("labrea-seep"))
	for _, p := range []string{site, strconv.Itoa(gen)} {
		m.Write([]byte{0})
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// seepDecimal parses s, a decimal with no sign and no leading zero.
func seepDecimal(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0 && strconv.Itoa(n) == s
}

// seepID splits a site ID, NAME@GEN.
func seepID(id string) (string, int, bool) {
	name, g, _ := strings.Cut(id, "@")
	gen, ok := seepDecimal(g)
	return name, gen, ok && LureName.MatchString(name)
}

// netsOverlap says whether any of a overlaps any of b.
func netsOverlap(a, b []netip.Prefix) bool {
	return slices.ContainsFunc(a, func(p netip.Prefix) bool { return slices.ContainsFunc(b, p.Overlaps) })
}

// LoadSeepSites reads -seep-sites: one site per line, "NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN]
// [dedicated] [hold-only|off]", for example "acme-www@3 quiet 198.51.100.7 acme.example.com". PROFILE
// is quiet or bait; bait needs -domain-tld (world.PublicTLD). An address is one host unless the line
// has dedicated. hold-only or off is the state the health check gives the app (on when neither is
// there). Two generations of a site may share addresses; sites of other names may not, nor may a
// site share one with ops, the operator's nets.
func LoadSeepSites(path string, root []byte, ops []netip.Prefix) (*SeepSites, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseSeepSites(string(b), root, ops)
}

// LoadSeep is LoadSeepSites with each site's listener certificate, read from dir, where -seep-kit
// wrote it.
func LoadSeep(path, dir string, root []byte, ops []netip.Prefix) (*SeepSites, error) {
	g, err := LoadSeepSites(path, root, ops)
	if err != nil {
		return nil, err
	}
	for id, s := range g.byID {
		crt, key, _ := seepFiles(dir, id)
		c, err := tls.LoadX509KeyPair(crt, key)
		if err != nil {
			return nil, fmt.Errorf("-seep-sites %s: %w (make its kit with -seep-kit %s)", id, err, id)
		}
		s.cert = &c
	}
	return g, nil
}

// String lists the sites, NAME@GEN, for the log.
func (g *SeepSites) String() string {
	if len(g.byID) == 0 {
		return "none"
	}
	return strings.Join(slices.Sorted(maps.Keys(g.byID)), ", ")
}

// cert is the listener's certificate for site name: its oldest generation's, as an app part way
// through a rotation trusts only the old one.
func (g *SeepSites) cert(name string) *tls.Certificate {
	var o *seepSite
	for _, s := range g.list {
		if s.name == name && (o == nil || s.gen < o.gen) {
			o = s
		}
	}
	if o == nil {
		return nil
	}
	return o.cert
}

func parseSeepSites(text string, root []byte, ops []netip.Prefix) (*SeepSites, error) {
	g := &SeepSites{byID: map[string]*seepSite{}}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		bad := func(format string, a ...any) (*SeepSites, error) {
			return nil, fmt.Errorf("-seep-sites line %d: %s", i+1, fmt.Sprintf(format, a...))
		}
		name, gen, ok := seepID(f[0])
		if len(f) < 4 || len(f) > 6 {
			return bad("give NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off]")
		}
		dedicated, state := false, "on"
		for _, x := range f[4:] {
			switch {
			case x == "dedicated" && !dedicated:
				dedicated = true
			case (x == "hold-only" || x == "off") && state == "on":
				state = x
			default:
				return bad("%q: after the domains give dedicated, and hold-only or off, once each", x)
			}
		}
		switch {
		case !ok:
			return bad("%q: give NAME@GEN, a name of lowercase letters, digits and - and a generation number", f[0])
		case g.byID[f[0]] != nil:
			return bad("%s is listed twice", f[0])
		case f[1] != "quiet" && f[1] != "bait":
			return bad("profile %q: give quiet or bait", f[1])
		case f[1] == "bait" && world.PublicTLD == "":
			return bad("%s: profile bait needs -domain-tld: without it the persona's domain can belong to someone else", f[0])
		}
		nets, names, err := hostList(strings.Split(f[2], ","))
		if err != nil || len(names) > 0 || len(nets) == 0 {
			return bad("%q: give addresses", f[2])
		}
		for _, p := range nets {
			if p.Bits() < p.Addr().BitLen() && !dedicated {
				return bad("%s: one address (/32 or /128) only, unless the line has dedicated", p)
			}
		}
		dnets, domains, err := hostList(strings.Split(f[3], ","))
		if err != nil || len(dnets) > 0 || len(domains) == 0 {
			return bad("%q: give domains", f[3])
		}
		for _, o := range g.list {
			if o.name != name && netsOverlap(nets, o.nets) {
				return bad("%s's addresses overlap %s@%d's", f[0], o.name, o.gen)
			}
		}
		if netsOverlap(nets, ops) {
			return bad("%s's addresses overlap -operator-nets", f[0])
		}
		s := &seepSite{name: name, gen: gen, profile: f[1], state: state, nets: nets, wide: dedicated, domains: domains, key: seepSiteKey(root, name, gen)}
		g.list = append(g.list, s)
		g.byID[f[0]] = s
	}
	return g, nil
}

// has says whether a is one of s's addresses.
func (s *seepSite) has(a netip.Addr) bool { return inAny(a.Unmap(), s.nets) }

// peerSite is the name of the site whose addresses hold a, "" when none does. Sites of other names
// never share an address, so there is at most one.
func (g *SeepSites) peerSite(a netip.Addr) string {
	for _, s := range g.list {
		if s.has(a) {
			return s.name
		}
	}
	return ""
}

// seepAuth is a verified Seep-Auth header.
type seepAuth struct {
	site *seepSite
	rid  string
	ip   netip.Addr // the attested client; not valid on a health request
	bs   string
	raw  string // the raw target the app got, "" when it is the target sent
}

// seepCanonical is the string a Seep-Auth sig signs. v holds the header's site, gen, ts, rid, ip,
// bs and raw, as sent.
func seepCanonical(v []string, method, target string) string {
	return "seep-v1\n" + strings.Join(v, "\n") + "\n" + method + "\n" + target
}

func seepMAC(key []byte, canonical string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(canonical))
	return m.Sum(nil)
}

// seepASCII says whether s is a target as the app sends one: bytes 0x21-0x7E only.
func seepASCII(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e }) < 0
}

// seepIP parses an attested address: the canonical text (no IPv4-mapped form, no zone) of a global
// address.
func seepIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.String() == s && !a.Is4In6() && a.Zone() == "" &&
		a.IsGlobalUnicast() && !a.IsPrivate() && !inAny(a, specialNets)
}

// verify checks r's Seep-Auth header from peer, the TCP peer, at now. When the check fails it
// returns the seep_reject reason: auth, peer, skew, sig or ip.
func (g *SeepSites) verify(r *http.Request, peer netip.Addr, now time.Time) (*seepAuth, string) {
	hs := r.Header.Values("Seep-Auth")
	if len(hs) != 1 || !seepASCII(r.RequestURI) {
		return nil, "auth"
	}
	f := strings.Split(hs[0], ";")
	keys := [...]string{"v1", "site", "gen", "ts", "rid", "ip", "bs", "raw", "sig"}
	if len(f) != len(keys) || f[0] != keys[0] {
		return nil, "auth"
	}
	for i := 1; i < len(f); i++ {
		k, v, ok := strings.Cut(f[i], "=")
		if !ok || k != keys[i] {
			return nil, "auth"
		}
		f[i] = v
	}
	s := g.byID[f[1]+"@"+f[2]] // a name never holds @, and byID's generations are canonical
	ts, tsOK := seepDecimal(f[3])
	rid, ridErr := base64.RawURLEncoding.DecodeString(f[4])
	sig, sigErr := base64.RawURLEncoding.DecodeString(f[8])
	a := &seepAuth{site: s, rid: f[4], bs: f[6]}
	if f[7] != "-" {
		b, err := base64.RawURLEncoding.DecodeString(f[7])
		if err != nil || !seepASCII(string(b)) {
			return nil, "auth"
		}
		a.raw = string(b)
	}
	health := r.Method == http.MethodGet && r.RequestURI == seepHealthPath
	switch {
	case s == nil || !tsOK || ridErr != nil || len(rid) != 16 || sigErr != nil || len(sig) != sha256.Size ||
		a.bs != "raw" && a.bs != "rebuilt" && a.bs != "none" || health && (f[5] != "-" || f[7] != "-"):
		return nil, "auth"
	case !s.has(peer):
		return nil, "peer"
	case now.Unix()-int64(ts) > seepSkew || int64(ts)-now.Unix() > seepSkew:
		return nil, "skew"
	case !hmac.Equal(sig, seepMAC(s.key, seepCanonical(f[1:8], r.Method, r.RequestURI))):
		return nil, "sig"
	case health:
		return a, ""
	}
	var ok bool
	if a.ip, ok = seepIP(f[5]); !ok || g.peerSite(a.ip) != "" {
		return nil, "ip"
	}
	return a, ""
}

// seepFP is the Resolve key of the client a attests at site: its IPv4 address or IPv6 /64. The
// last | field is no socket address, so the key never meets a direct client's.
func seepFP(site string, a netip.Addr) string {
	if a.Is6() {
		a = netip.PrefixFrom(a, 64).Masked().Addr()
	}
	return "seep|" + site + "/" + a.String()
}

// seepPrefixFP keys a site's budget of new adversaries in a's /24 (IPv6 /48), and is the Resolve
// key new addresses there share once it is spent.
func seepPrefixFP(site string, a netip.Addr) string {
	bits := 24
	if a.Is6() {
		bits = 48
	}
	return "seep|" + site + "/" + netip.PrefixFrom(a, bits).Masked().String()
}

// seepFiles are the paths of site id's (NAME@GEN) certificate, key and site file in dir.
func seepFiles(dir, id string) (crt, key, site string) {
	b := filepath.Join(dir, "seep-"+id)
	return b + ".crt", b + ".key", b + ".json"
}

// seepPin is the pin the app checks: base64 of the SHA-256 of the certificate's public key info.
func seepPin(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(h[:])
}

// SeepKit writes site id's (NAME@GEN) kit into dir: the seep listener's certificate and key for it,
// made once and then kept, and the site file the customer app is set up from (K_site, the
// certificate, its pin and the endpoint, an IP:PORT). It returns the site file's path.
func SeepKit(root []byte, id, endpoint, dir string) (string, error) {
	name, gen, ok := seepID(id)
	if !ok {
		return "", fmt.Errorf("-seep-kit %q: give NAME@GEN, such as acme-www@1", id)
	}
	ep, err := netip.ParseAddrPort(endpoint)
	if err != nil || ep.Port() == 0 || ep.Addr().Zone() != "" || ep.Addr().IsUnspecified() {
		return "", fmt.Errorf("-seep-endpoint %q: give the IP:PORT the app connects to", endpoint)
	}
	ip := ep.Addr().Unmap()
	crt, key, site := seepFiles(dir, id)
	var leaf *x509.Certificate
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil {
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return "", err
		}
		if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(ip.AsSlice()) {
			return "", fmt.Errorf("%s is for another endpoint: make a new generation", crt)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	} else if leaf, err = seepCert(crt, key, id, ip); err != nil {
		return "", err
	}
	type endpointJSON struct {
		Host string `json:"host"`
		Port uint16 `json:"port"`
	}
	b, err := json.MarshalIndent(struct {
		Site     string       `json:"site"`
		Gen      int          `json:"gen"`
		Key      string       `json:"key"`
		Endpoint endpointJSON `json:"endpoint"`
		CA       string       `json:"ca"`
		Pin      string       `json:"pin"`
	}{name, gen, base64.RawURLEncoding.EncodeToString(seepSiteKey(root, name, gen)), endpointJSON{ip.String(), ep.Port()},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})), seepPin(leaf)}, "", "  ")
	if err != nil {
		return "", err
	}
	return site, os.WriteFile(site, append(b, '\n'), 0o600)
}

// seepCert makes site id's certificate: a self-signed ECDSA P-256 leaf for ip. CA:FALSE and a CN of
// its own per NAME@GEN let every TLS stack take it, and old and new generations side by side, as
// trust anchors.
func seepCert(crt, key, id string, ip netip.Addr) (*x509.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), // an hour back for the app host's clock
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{ip.AsSlice()}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// SeepKeyFile is the root key's file beside -seed-file, for when $LABREA_SEEP_KEY is not set.
const SeepKeyFile = "seep.key"

// SeepRootKey is the root key of the seep site keys: env, $LABREA_SEEP_KEY, when it is set (it wins
// over the file), else the key in dir's seep.key. With create (the service), a missing seep.key is
// made: random, mode 0600. An offline mode (-seep-kit, -feed-export) never makes it: run as root, it
// would leave a file the service cannot read. note is a line for the log, "" for none; it never
// holds the key.
func SeepRootKey(env, dir string, create bool) (key []byte, note string, err error) {
	path := filepath.Join(dir, SeepKeyFile)
	if env != "" {
		if len(env) < SeepKeyMin {
			return nil, "", fmt.Errorf("seep sites need $LABREA_SEEP_KEY, at least %d characters", SeepKeyMin)
		}
		if _, err := os.Stat(path); err == nil {
			note = "seep: $LABREA_SEEP_KEY is set, so " + path + " is not used"
		}
		return []byte(env), note, nil
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && create:
		r := make([]byte, 32)
		rand.Read(r) // never fails: it ends the process instead
		k := hex.EncodeToString(r)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, "", err
		}
		_, err = f.WriteString(k + "\n")
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			os.Remove(path)
			return nil, "", err
		}
		return []byte(k), "seep: made the root key of the site keys, " + path + ": keep it, as every site key comes from it", nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, "", fmt.Errorf("seep sites need $LABREA_SEEP_KEY (at least %d characters) or %s, which La Brea makes at its first start with -seep-listen", SeepKeyMin, path)
	case err != nil:
		return nil, "", err
	}
	k := strings.TrimSpace(string(b))
	if len(k) < SeepKeyMin {
		return nil, "", fmt.Errorf("%s: at least %d characters", path, SeepKeyMin)
	}
	return []byte(k), "", nil
}

// SeepSitesHeader opens a sites file that La Brea or install.sh makes.
const SeepSitesHeader = "# seep sites, one per line: NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off] (aws.md, Seep sites)\n" +
	"# the status page edits this file (Settings, 404 seep). After an edit by hand, send La Brea SIGHUP:\n" +
	"# sudo kill -HUP \"$(systemctl show -p MainPID --value labrea)\", or docker compose kill -s HUP labrea\n"

// SeepSitesFile is -seep-sites when -seep-listen has none: seep-sites in dir. With create (the
// service), a missing file is made (mode 0600, with SeepSitesHeader), and made says it was. An
// offline mode never makes it, as SeepRootKey never makes seep.key.
func SeepSitesFile(dir string, create bool) (path string, made bool, err error) {
	path = filepath.Join(dir, "seep-sites")
	if !create {
		return path, false, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return path, false, nil
	}
	if err != nil {
		return "", false, err
	}
	_, err = f.WriteString(SeepSitesHeader)
	if e := f.Close(); err == nil {
		err = e
	}
	return path, err == nil, err
}

// Limits of the seep listener, per site: all its generations share them.
const (
	seepInFlight = 64  // requests in flight; more wait for a slot
	seepNetNew   = 16  // new adversaries one /24 (IPv6 /48) makes in an hour; its next addresses share one
	seepNew      = 256 // new adversaries in an hour; past them a new source gets cap
)

// seepHeaders are the request headers a seep request keeps, so that no cookie or trace header
// reaches Resolve or a module.
var seepHeaders = map[string]bool{"User-Agent": true, "Accept": true, "Accept-Language": true, "Content-Type": true, "Content-Length": true}

// seepState is a site's share of the seep listener. A reload keeps it.
type seepState struct {
	slots  chan struct{} // requests in flight
	mu     sync.Mutex
	hour   time.Time      // when the budget's hour began
	n      int            // new adversaries in it
	nets   map[string]int // and per /24 or /48 (seepPrefixFP)
	health time.Time      // the app's last health check
	pkg    string         // its User-Agent there: the package and its version
}

func (s *Server) seepState(site string) *seepState {
	v, ok := s.seepBy.Load(site)
	if !ok {
		v, _ = s.seepBy.LoadOrStore(site, &seepState{slots: make(chan struct{}, seepInFlight)})
	}
	return v.(*seepState)
}

// seepReq is a verified seep request as handle sees it: its header, and the key it resolves to.
type seepReq struct {
	*seepAuth
	fp string
}

type seepKey struct{}

func seepOf(r *http.Request) *seepReq {
	q, _ := r.Context().Value(seepKey{}).(*seepReq)
	return q
}

// seepKeySite is the site of a seep key (seepFP, seepPrefixFP), "" for any other key.
func seepKeySite(fpIP string) string {
	rest, ok := strings.CutPrefix(fpIP, "seep|")
	if !ok {
		return ""
	}
	site, _, _ := strings.Cut(rest, "/")
	return site
}

// Ignore lists the sites' addresses and domains for IOCs.SetIgnore: the feed never reports them.
func (g *SeepSites) Ignore() string {
	var l []string
	for _, s := range g.list {
		for _, p := range s.nets {
			l = append(l, p.String())
		}
		l = append(l, s.domains...)
	}
	slices.Sort(l)
	return strings.Join(slices.Compact(l), ",")
}

// SetSeepSites puts g in use on the seep listener, at start and at each SIGHUP. The feed withdraws
// what only the seep adversaries of a site g does not list showed.
func (s *Server) SetSeepSites(g *SeepSites) {
	s.seepSites.Store(g)
	s.T.IOC.DropSeep(s.seepServes)
	s.seepBaitCheck(g)
}

// seepServes says whether the sites in use list a generation of site.
func (s *Server) seepServes(site string) bool {
	g := s.seepSites.Load()
	return g != nil && slices.ContainsFunc(g.list, func(x *seepSite) bool { return x.name == site })
}

// SeepHealth is site's last health check and the User-Agent it came with, for the status page.
func (s *Server) SeepHealth(site string) (time.Time, string) {
	st := s.seepState(site)
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.health, st.pkg
}

// seepReject logs a seep_reject event, one per peer, site and reason a window. site is the peer's
// (peerSite), not the one a header names.
func (s *Server) seepReject(peer, site, why string) {
	ok, held := s.seepLim.allowN(peer+"|"+site+"|"+why, time.Now())
	if !ok {
		return
	}
	ev := map[string]any{"peer": peer, "site": site, "reason": why}
	if held > 0 {
		ev["suppressed"] = held
	}
	s.Tel.Log("seep_reject", ev)
}

// known says whether fpIP resolves to an adversary already.
func (t *Tracker) known(fpIP string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.keys["f:"+fpIP] != nil
}

// budget is the Resolve key of site's client ip. A new one counts against the site's hour: past
// seepNetNew in its /24 (/48) it shares that network's key, and past seepNew it gets "".
func (st *seepState) budget(t *Tracker, site string, ip netip.Addr, now time.Time) string {
	fp := seepFP(site, ip)
	if t.known(fp) {
		return fp
	}
	if pfx := seepPrefixFP(site, ip); t.known(pfx) { // it may have joined it in an earlier hour
		return pfx
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.Sub(st.hour) >= time.Hour {
		st.hour, st.n, st.nets = now, 0, map[string]int{}
	}
	pfx := seepPrefixFP(site, ip)
	if st.nets[pfx] >= seepNetNew {
		if fp = pfx; t.known(fp) {
			return fp
		}
	}
	if st.n >= seepNew {
		return ""
	}
	st.n++
	st.nets[pfx]++
	return fp
}

// Seep serves the seep listener: the route misses that seep sites relay. A request that fails a
// check gets 401, or 404 once its site's budget of new adversaries is spent, and makes no adversary
// and no request event. A health check gets the listener's settings. Any other request is served as
// the site's web traffic from the client it attests.
func (s *Server) Seep() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := s.seepSites.Load()
		if g == nil {
			g = &SeepSites{}
		}
		ap, _ := netip.ParseAddrPort(r.RemoteAddr)
		peer := ap.Addr().Unmap()
		a, why := g.verify(r, peer, time.Now())
		if why != "" {
			s.seepReject(peer.String(), g.peerSite(peer), why)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		st := s.seepState(a.site.name)
		if !a.ip.IsValid() {
			s.seepHealth(w, r, st, a.site)
			return
		}
		select {
		case st.slots <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		defer func() { <-st.slots }() // deferred before handle, which aborts a killed request with a panic
		fp := seepFP(a.site.name, a.ip)
		if !s.T.isOpAddr(strings.TrimPrefix(fp, "seep|")) { // as Resolve checks it; the operator's tests spend no budget and never share a key
			if fp = st.budget(s.T, a.site.name, a.ip, time.Now()); fp == "" {
				s.seepReject(peer.String(), a.site.name, "cap")
				http.NotFound(w, r)
				return
			}
		}
		for k := range r.Header {
			if !seepHeaders[k] {
				delete(r.Header, k)
			}
		}
		r.RemoteAddr = net.JoinHostPort(a.ip.String(), "0")
		ctx := context.WithValue(r.Context(), listenerKey{}, "seep")
		s.handle(w, r.WithContext(context.WithValue(ctx, seepKey{}, &seepReq{a, fp})))
	})
}

// seepHealthReply is the health check's JSON, its fields in this order.
type seepHealthReply struct {
	Protocol   string         `json:"protocol"`
	State      string         `json:"state"`
	FloorMS    int64          `json:"floor_ms"`
	Jitter     float64        `json:"jitter"`
	Time       int64          `json:"time"`
	Manifest   []seepManifest `json:"manifest"`
	UserFields []string       `json:"user_fields"`
	PassFields []string       `json:"pass_fields"`
}

// seepHealth answers a site's health check with what its app needs to hold and relay misses as La
// Brea does: the site's state, the floor, its bait manifest (empty on a quiet site) and the
// credential field names the sinks look for (seepenv.go).
func (s *Server) seepHealth(w http.ResponseWriter, r *http.Request, st *seepState, site *seepSite) {
	now := time.Now()
	st.mu.Lock()
	st.health, st.pkg = now, truncate(r.UserAgent(), 256)
	st.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(seepHealthReply{Protocol: "v1", State: site.state, FloorMS: s.Lim.Floor().Milliseconds(), Jitter: s.Lim.Jitter,
		Time: now.Unix(), Manifest: s.seepManifest(site), UserFields: seepUserFields, PassFields: seepPassFields})
}

// The seep listener's connections, per site (all its generations) and per peer address. Their total,
// sites x seepSiteConns, counts apart from MaxHTTPConns.
const (
	seepSiteConns = 64
	seepPeerConns = 16
)

// seepGate passes a connection on only from a site's address, within the caps. It refuses before
// TLS: a peer outside the sites gets no byte, and the close after the floor.
type seepGate struct {
	net.Listener
	s            *Server
	mu           sync.Mutex
	sites, peers map[string]int // open connections
}

func (l *seepGate) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		peer := ap.Addr().Unmap()
		site, why := l.s.seepSites.Load().peerSite(peer), "peer"
		if site != "" {
			why = l.take(site, peer.String())
		}
		if why == "" {
			return &seepConn{Conn: c, gate: l, site: site, peer: peer.String()}, nil
		}
		l.s.seepReject(peer.String(), site, why)
		if l.s.NoDelay {
			c.Close()
			continue
		}
		fc := &floorConn{Conn: c, s: l.s, ip: peer.String()}
		fc.mark()
		refuseFull(fc) // closed by a timer once the floor has passed; at once past refusePen
	}
}

// take counts a connection from peer to site, or says why the caps refuse it.
func (l *seepGate) take(site, peer string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sites[site] >= seepSiteConns || l.peers[peer] >= seepPeerConns {
		return "conns"
	}
	l.sites[site]++
	l.peers[peer]++
	return ""
}

// seepConn is a connection the gate passed; its close gives its place back.
type seepConn struct {
	net.Conn
	gate       *seepGate
	site, peer string
	once       sync.Once
}

func (c *seepConn) Close() error {
	c.once.Do(func() {
		c.gate.mu.Lock()
		c.gate.sites[c.site]--
		c.gate.peers[c.peer]--
		c.gate.mu.Unlock()
	})
	return c.Conn.Close()
}

// ServeSeep serves the seep listener on ln until ln closes: the gate, TLS 1.3 with the certificate
// of the peer's site (the app connects by address and sends no SNI), then the floor. The floor sits
// above TLS, so the app's handshake is not held but every reply is; net/http, which then sees no
// *tls.Conn, speaks HTTP/1.1 only.
func (s *Server) ServeSeep(ln net.Listener) error {
	s.seepSites.CompareAndSwap(nil, &SeepSites{})
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c, ok := h.Conn.(*seepConn); ok {
			if crt := s.seepSites.Load().cert(c.site); crt != nil {
				return crt, nil
			}
		}
		return nil, errors.New("seep: no certificate for the peer's site") // removed since its connection opened
	}}
	gate := &seepGate{Listener: s.Steady("seep", ln), s: s, sites: map[string]int{}, peers: map[string]int{}}
	srv := &http.Server{Handler: BodyDeadline(s.Seep()), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 300 * time.Second, MaxHeaderBytes: 64 << 10}
	return srv.Serve(s.Floor(tls.NewListener(gate, cfg)))
}
