package core

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Event fields from data La Brea already holds: the sensor's name (-sensor), the CVE ids of the
// plug-in rule a request exploited, the client's port and the listener's address of a request, and
// the AS and country of the client's address from the -asn-db table.

// SensorMax is the longest -sensor name, in bytes.
const SensorMax = 64

// SensorFlag is labrea's -sensor flag: this sensor's name, put on every telemetry event (sensor) and
// in the threat intelligence feed's identity name. Empty, the default, puts it nowhere.
type SensorFlag string

func (f *SensorFlag) String() string { return string(*f) }

func (f *SensorFlag) Set(v string) error {
	if err := CheckSensor(v); err != nil {
		return err
	}
	*f = SensorFlag(v)
	return nil
}

// CheckSensor checks a sensor name: at most SensorMax bytes of UTF-8, printable characters only,
// and no space at either end. Empty is allowed: no name.
func CheckSensor(v string) error {
	switch {
	case len(v) > SensorMax:
		return fmt.Errorf("at most %d bytes", SensorMax)
	case !utf8.ValidString(v):
		return errors.New("not UTF-8")
	case strings.TrimSpace(v) != v:
		return errors.New("a space at the start or the end")
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("%U is not a printable character", r)
		}
	}
	return nil
}

// cveRE is a CVE id: the year and a sequence number of 4 digits or more.
var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// cveMax bounds the CVE ids the feed's store keeps for one adversary.
const cveMax = 16

// cveIDs reads a module's cve: one or more CVE ids, separated by commas or spaces, in any case.
func cveIDs(s string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		id := strings.ToUpper(f)
		if !cveRE.MatchString(id) {
			return nil, fmt.Errorf("cve %q is not a CVE id such as CVE-2026-12345", f)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// cveShown is the CVE ids of module m that a request exploited: the module's own, when the
// trigger's ATT&CK techniques hold T1190 (Exploit Public-Facing Application), as the plug-ins map
// their exploit triggers. A request that only reaches the product (a page, a probe) shows none. The
// ids are recorded for the adversary's feed record (Tracker.CVE).
func (s *Server) cveShown(a *Adversary, m *Module, tech []string) []string {
	if m == nil || len(m.cves) == 0 || !slices.Contains(tech, "T1190") {
		return nil
	}
	s.T.CVE(a, m.cves)
	return m.cves
}

// cveField puts ids on ev as cve, a list as attack is.
func cveField(ev map[string]any, ids []string) {
	if len(ids) > 0 {
		ev["cve"] = ids
	}
}

// CVE records CVE ids an adversary exploited (cveShown) in the feed's store. The operator's tests
// record none.
func (t *Tracker) CVE(a *Adversary, ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if a = root(a); !a.operator {
		t.IOC.cve(a.ID, ids)
	}
}

// cve records CVE ids an adversary exploited (Tracker.CVE), and when it first did, as attack does
// for techniques: the feed's vulnerabilities and their relationships are made from them. The store
// changes only for a new id.
func (c *IOCs) cve(adv string, ids []string) {
	if c == nil || len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a, now, changed := c.advOf(adv), c.now().UTC(), false
	for _, id := range ids {
		changed = addCVE(a, id, now) || changed
	}
	if changed {
		c.dirty()
	}
}

// addCVE adds CVE id, first exploited at t, to a's, up to cveMax; it says whether a's changed.
func addCVE(a *advIOC, id string, t time.Time) bool {
	if old, ok := a.CVE[id]; ok {
		if t.Before(old) {
			a.CVE[id] = t
			return true
		}
		return false
	}
	if len(a.CVE) >= cveMax {
		return false
	}
	if a.CVE == nil {
		a.CVE = map[string]time.Time{}
	}
	a.CVE[id] = t
	return true
}

// connFields puts the client's port (src_port) and the address and port of the listener a request
// came in on (dst_ip, dst_port) on ev; ip already has the client's address. A request with no
// listener address of its own (one forwarded through an SSH session) has no dst fields.
func connFields(ev map[string]any, r *http.Request) {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && ap.Port() != 0 {
		ev["src_port"] = int(ap.Port())
	}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(la.String()); err == nil && ap.Port() != 0 && !ap.Addr().IsUnspecified() {
			ev["dst_ip"], ev["dst_port"] = ap.Addr().Unmap().String(), int(ap.Port())
		}
	}
}

// asOf is the AS of address ip in the -asn-db table: its number, holder and country (empty when the
// table has none). ok is false with no table, or no row that holds ip. Nothing is looked up online.
func (t *Tracker) asOf(ip string) (as uint32, name, country string, ok bool) {
	a, err := netip.ParseAddr(ip)
	if t == nil || t.IOC == nil || err != nil {
		return 0, "", "", false
	}
	return t.IOC.ASN.Lookup(a)
}

// asAddr is the address whose AS an adversary's events and status page row show: ip, the address of
// its first contact, or for a seep adversary (first is a seep key) the client address its site
// attested (an IPv6 /64, or the /24 or /48 that new addresses share past the site's budget, by its
// first address).
func asAddr(first, ip string) string {
	rest, ok := strings.CutPrefix(first, "seep|")
	if !ok {
		return ip
	}
	return listedAddr(rest)
}

// listedAddr is the address whose AS the status page shows for an entry of AdversaryView.IPs: the
// entry itself, or for a seep client (SITE/ADDR or SITE/PREFIX) the address after the site. A prefix
// (a seep site's shared /24 or /48, or a forgeable source's) counts by its first address.
func listedAddr(ip string) string {
	if _, err := netip.ParseAddr(ip); err == nil {
		return ip
	}
	if site, rest, ok := strings.Cut(ip, "/"); ok && !strings.ContainsAny(site, ".:") { // a site name has no . or :
		ip = rest
	}
	if p, err := netip.ParsePrefix(ip); err == nil {
		return p.Addr().String()
	}
	return ip
}

// asFields puts the AS of address ip on ev: asn (its number), as_name and country, each when the
// table has it.
func (t *Tracker) asFields(ev map[string]any, ip string) {
	as, name, cc, ok := t.asOf(ip)
	if !ok {
		return
	}
	ev["asn"] = as
	if name != "" {
		ev["as_name"] = name
	}
	if cc != "" {
		ev["country"] = cc
	}
}
