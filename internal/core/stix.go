package core

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"labrea/internal/salt"
	"labrea/internal/world"
)

// The threat intelligence feed as STIX 2.1: an identity for this sensor, the TLP marking, and per
// reported observable an indicator and its sighting (plus the address and its autonomous system as
// SCOs), and a grouping per adversary, with an attack-pattern per ATT&CK technique it showed and a
// relationship from each of its indicators to each (indicates), and a vulnerability per CVE it
// exploited with a relationship from each of its indicators to each (related-to: STIX 2.1 defines
// no indicator-to-vulnerability type). Which observables are reported, and why, is in reportable.

// stixSCONS is the namespace STIX 2.1 (2.9) gives SCOs' deterministic IDs; labreaNS is La Brea's own,
// under which each deployment's seed makes the namespace of its indicators, sightings and groupings,
// so a re-export updates them, and two sensors never share an ID.
var (
	stixSCONS = mustUUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
	labreaNS  = mustUUID("b6fcdce6-7108-4942-b074-8b39ae4247b7")
)

func mustUUID(s string) (u [16]byte) {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		panic(s)
	}
	copy(u[:], b)
	return u
}

// uuid5 is RFC 9562's name-based UUID (SHA-1).
func uuid5(ns [16]byte, name string) (u [16]byte) {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	copy(u[:], h.Sum(nil))
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return u
}

func fmtUUID(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// scoID is an SCO's deterministic ID: UUIDv5 of its ID-contributing properties as canonical JSON
// (RFC 8785). The only ones here are an address's value and an AS's number, which need no escaping.
func scoID(typ, canon string) string { return typ + "--" + fmtUUID(uuid5(stixSCONS, canon)) }

// TLP markings. white (or clear), green, amber and red are STIX 2.1's own TLP marking definitions (7.2.1.4):
// every STIX 2.1 consumer knows their fixed IDs, the OASIS validator checks them, and OpenCTI gives
// its TLP 2.0 markings the same IDs. amber+strict exists only in TLP 2.0, so it is the OASIS TLP 2.0
// extension's marking (cti-stix-common-objects), which MISP and OpenCTI also read.
var tlps = map[string]map[string]any{
	"white": tlp1("613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
	"clear": tlp1("613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"), // TLP 2.0's name for white
	"green": tlp1("34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
	"amber": tlp1("f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
	"red":   tlp1("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
	"amber+strict": {"type": "marking-definition", "spec_version": "2.1", "id": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
		"created": "2022-10-01T00:00:00.000Z", "name": "TLP:AMBER+STRICT", "extensions": map[string]any{
			"extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d": map[string]any{"extension_type": "property-extension", "tlp_2_0": "amber+strict"}}},
}

func tlp1(id, color string) map[string]any {
	return map[string]any{"type": "marking-definition", "spec_version": "2.1", "id": "marking-definition--" + id, "created": "2017-01-20T00:00:00.000Z",
		"definition_type": "tlp", "name": "TLP:" + strings.ToUpper(color), "definition": map[string]any{"tlp": color}}
}

// SetTLP sets the feed's marking: white (clear), green, amber, amber+strict or red.
func (c *IOCs) SetTLP(s string) error {
	if tlps[strings.ToLower(s)] == nil {
		return fmt.Errorf("-feed-tlp %q: use white (or clear), green, amber, amber+strict or red", s)
	}
	c.TLP = strings.ToLower(s)
	if c.TLP == "clear" { // one marking, one settings key: switching names must not re-version the feed
		c.TLP = "white"
	}
	return nil
}

// SetIgnore reads -feed-ignore: comma-separated addresses or CIDRs, and domain suffixes.
func (c *IOCs) SetIgnore(s string) error {
	nets, names, err := hostList(strings.Split(s, ","))
	if err != nil {
		return fmt.Errorf("-feed-ignore: %w", err)
	}
	c.buildMu.Lock() // a SIGHUP adds seep sites while the feed may build
	defer c.buildMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range nets { // each SIGHUP sends every site again
		if !slices.Contains(c.Ignore, n) {
			c.Ignore = append(c.Ignore, n)
		}
	}
	for _, n := range names {
		if !slices.Contains(c.IgnoreDN, n) {
			c.IgnoreDN = append(c.IgnoreDN, n)
		}
	}
	return nil
}

// Whitelist is the operator's whitelist, as the admin page edits it.
func (c *IOCs) Whitelist() []netip.Prefix {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.allow)
}

// Whitelisted says whether the operator whitelisted any of ips, on the admin page or with -feed-ignore.
func (c *IOCs) Whitelisted(ips []string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(ips, func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		return err == nil && (inAny(a.Unmap(), c.Ignore) || inAny(a.Unmap(), c.allow))
	})
}

// SetWhitelisted puts an address or CIDR on the whitelist, or takes it off. The feed reports nothing
// seen only from a whitelisted address, and withdraws what it reported (as for -feed-ignore).
func (c *IOCs) SetWhitelisted(entry string, on bool) error {
	nets, names, err := hostList([]string{entry})
	if err != nil || len(names) > 0 || len(nets) != 1 {
		return fmt.Errorf("%q: give an IP address or a CIDR", entry)
	}
	p := nets[0]
	if p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
		return fmt.Errorf("%s is too broad: it would withdraw most of the feed", p)
	}
	c.buildMu.Lock() // the feed's build reads the list outside c.mu
	defer c.buildMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch i := slices.Index(c.allow, p); {
	case on && i < 0 && len(c.allow) >= 4096:
		return fmt.Errorf("the whitelist holds 4096 entries: use CIDRs")
	case on && i < 0:
		c.allow = append(c.allow, p)
	case !on && i >= 0:
		c.allow = slices.Delete(c.allow, i, i+1)
	default:
		return nil
	}
	c.feed = nil // the next request rebuilds, even within c.Fresh
	c.dirty()
	return nil
}

// hostList reads addresses, CIDRs and domain suffixes ("" and # comments aside).
func hostList(l []string) (nets []netip.Prefix, names []string, err error) {
	for _, f := range l {
		f = strings.ToLower(strings.TrimSpace(f))
		if p, err := netip.ParsePrefix(f); err == nil {
			nets = append(nets, p.Masked())
		} else if a, err := netip.ParseAddr(f); err == nil {
			nets = append(nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else if f = strings.Trim(strings.TrimPrefix(f, "*"), "."); f != "" && f[0] != '#' {
			if strings.Trim(f, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
				return nil, nil, fmt.Errorf("%q: give an address, a CIDR or a domain suffix", f)
			}
			names = append(names, f)
		}
	}
	return nets, names, nil
}

// benignNets and benignNames are well-known infrastructure (feed-benign.txt) that programs name for
// reasons of their own: never reported from a program's strings.
//
//go:embed feed-benign.txt
var benignFile string

var benignNets, benignNames, _ = hostList(strings.Split(benignFile, "\n"))

// specialNets are the IANA special-purpose blocks netip's own tests (private, loopback, link-local,
// multicast) leave out: documentation, shared and benchmarking space, translation and relay prefixes,
// and IPv6's deprecated IPv4-compatible and site-local ones.
var specialNets = func() (ps []netip.Prefix) {
	for _, s := range strings.Fields(`0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24
		192.88.99.0/24 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
		::/96 ::ffff:0:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16 3fff::/20 5f00::/16 fec0::/10`) {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// reportableIP: a public address, none of the world's own, none the operator ignores, none of an
// internet scanning service's published ranges (scanners.txt).
func (c *IOCs) reportableIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !inAny(a, specialNets) && !inAny(a, c.ownNets) && !inAny(a, c.Ignore) && !inAny(a, c.allow) &&
		!inAny(a, c.scanNets)
}

// reportableHost says whether a host a program names is reported: an address as reportableIP says,
// a name not reserved, ignored or well known, and neither holding any of the world's names. A name
// ending in a number is an address in another spelling (127.1, 0x7f.0.0.1): never.
func (c *IOCs) reportableHost(h string) bool {
	h = strings.ToLower(strings.TrimRight(h, "."))
	if a, err := netip.ParseAddr(h); err == nil {
		return c.reportableIP(a) && !inAny(a.Unmap(), benignNets)
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if !strings.Contains(h, ".") || strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") || world.Reserved(h) {
		return false
	}
	under := func(l []string) bool {
		return slices.ContainsFunc(l, func(s string) bool { return h == s || strings.HasSuffix(h, "."+s) })
	}
	// shortcut: the world's domains and host names anywhere in the name (an exfiltration label, a
	// look-alike) and the secrets issued to the session (payloadIOCs) are caught; its other strings,
	// such as user names, are not. Check against the world's vocabulary if one reaches the feed.
	labels := "." + h + "."
	own := slices.ContainsFunc(c.ownNames, func(s string) bool { return strings.Contains(labels, "."+s+".") })
	return !own && !under(c.IgnoreDN) && !under(benignNames)
}

//go:embed feed-ua.txt
var uaTokenFile string

var uaTokens = func() (t [][2]string) {
	for _, l := range strings.Split(uaTokenFile, "\n") {
		if cls, tok, ok := strings.Cut(strings.TrimSpace(l), " "); ok && !strings.HasPrefix(cls, "#") {
			t = append(t, [2]string{cls, strings.ToLower(tok)})
		}
	}
	return t
}()

// uaClass is "research", "attack" or "client" for a string naming a token of feed-ua.txt, "" for none.
func uaClass(v string) string {
	l := strings.ToLower(v)
	for _, t := range uaTokens {
		if strings.Contains(l, t[1]) {
			return t[0]
		}
	}
	return ""
}

// browserUA is a well-formed mainstream browser's user agent: Chrome, Edge, Opera, Safari, Firefox,
// Samsung Internet, Yandex and the like on a desktop or phone, whose vendor tokens come in either order
// around Chrome/ and Safari/. Such a string is never an indicator on its own: scanners spoof them.
var browserUA = func() *regexp.Regexp {
	const vendor = `(Version|Chrome|CriOS|FxiOS|EdgiOS|Edg|EdgA|OPR|Vivaldi|YaBrowser|Yowser|SamsungBrowser|UCBrowser|HuaweiBrowser|MiuiBrowser|GSA|DuckDuckGo)/[0-9A-Za-z.]+`
	return regexp.MustCompile(`^Mozilla/5\.0 \((Windows|Macintosh|X11|Linux|Android|iPhone|iPad)[^()]{0,200}\) ` +
		`(AppleWebKit/[0-9.]+\+? \(KHTML, like Gecko\)( ` + vendor + `){0,4}( Mobile(/[0-9A-Za-z]+)?)? Safari/[0-9.]+( ` + vendor + `){0,3}` +
		`|Gecko/[0-9.]+ Firefox/[0-9.]+)$`)
}()

// sshMainstream is a mainstream OpenSSH or PuTTY build's identification string.
var sshMainstream = regexp.MustCompile(`^SSH-2\.0-(OpenSSH_(for_Windows_)?[0-9][0-9A-Za-z.]*|PuTTY_[0-9A-Za-z_.-]+)( [ -~]{1,200})?$`)

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hasshHex  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ja4Form   = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
)

// clientFPs are the client fingerprints the feed reports as a custom property of software (STIX
// 2.1, 11.1): STIX 2.1 has no SSH, TLS fingerprint, RDP or header-order object, and what each value marks is the
// client's software, as an SSH client's identification string (software:name) does. The SSH keys
// attackers plant are reported the same way: STIX 2.1 has no SSH key object, and the key marks the
// attacker's tooling.
var clientFPs = map[string]struct {
	prop, name, what string
	conf             int
}{
	"hassh": {"x_labrea_hassh", "Unusual SSH client HASSH ", "HASSH (MD5 of the key exchange, cipher, MAC and compression lists an SSH client offers) " +
		"of login attempts at a La Brea sensor: a tool's own, not an SSH library's default nor that of the mainstream OpenSSH or PuTTY build its identification string claims", 50},
	"ja4": {"x_labrea_ja4", "RDP client TLS fingerprint ", "JA4 fingerprint of the TLS client hello of an RDP client at a La Brea sensor that sent a rare RDP cookie", 40},
	"rdp_cookie": {"x_labrea_rdp_cookie", "Unusual RDP cookie ", "RDP cookie (mstshash=, the user name an RDP client sends in its first packet) of a client at a La Brea sensor, " +
		"not one that brute-force tools and people send alike", 40},
	"hdr_fp": {"x_labrea_hdr_fp", "Unusual HTTP header order ", "HTTP header-order fingerprint (La Brea's hf1 format: method, header count, Cookie and Referer flags, " +
		"and the SHA-256 of the header names in wire order) of a client at a La Brea sensor whose User-Agent claims a browser that cannot send those headers, " +
		"and whose order is not an HTTP library's default", 30},
	"ssh_key": {"x_labrea_ssh_key", "Planted SSH key ", "SHA-256 fingerprint (as ssh-keygen -l prints it) of an SSH public key an attacker wrote to an account's " +
		"authorized_keys on a La Brea sensor's emulated host, for persistence", 80},
	"ssh_key_comment": {"x_labrea_ssh_key_comment", "Planted SSH key comment ", "Comment of an SSH public key an attacker wrote to an account's " +
		"authorized_keys on a La Brea sensor's emulated host, for persistence; attacker-written, as the key's tool or owner set it", 40},
}

// rdpCookieCut is the length mstsc cuts the user name in its cookie to.
const rdpCookieCut = 9

// namesWorld says whether an RDP cookie names the world: it holds one of the world's host or domain
// names or its NetBIOS domain, or it is one of its account names (after a DOMAIN\ part too), whole
// or cut as mstsc cuts it. Caller holds c.mu or c.buildMu.
func (c *IOCs) namesWorld(v string) bool {
	l := strings.ToLower(v)
	_, user, _ := strings.Cut(l, `\`)
	cut := func(n string) bool { return len(l) == rdpCookieCut && strings.HasPrefix(n, l) }
	return slices.ContainsFunc(c.ownNames, func(n string) bool { return n != "" && (strings.Contains(l, n) || cut(n)) }) ||
		slices.ContainsFunc(c.ownUsers, func(n string) bool {
			return n != "" && (l == n || user == n || cut(n) || strings.HasPrefix(l, n+`\`))
		})
}

// NamesWorld is namesWorld for the rdp cluster rule, so the rule and the feed check one list.
// False on nil.
func (c *IOCs) NamesWorld(v string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.namesWorld(v)
}

// worldUsers are the world's account names and its NetBIOS domain, lower case (namesWorld).
func worldUsers(w *world.World) (out []string) {
	add := func(n string) {
		if _, u, ok := strings.Cut(n, `\`); ok {
			n = u
		}
		if n = strings.ToLower(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if w.AD != nil {
		add(w.AD.NetBIOS)
		for _, u := range w.AD.Users {
			add(u.Name)
		}
	}
	for _, h := range w.Hosts {
		for _, u := range h.Users {
			add(u.Name)
		}
	}
	for _, h := range w.WinHosts {
		for _, u := range h.Users {
			add(u.Name)
		}
	}
	return out
}

// quote is s as a STIX pattern string literal (STIX 2.1, 9.3): quoted, with ' and \ escaped.
func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func stixTime(t time.Time) string {
	return t.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")
}

var stageNames = []string{"recon", "attack attempts", "code execution", "credentials and discovery", "lateral movement", "domain and high-value data"}

// indicatorTTL is how long an address indicator stays valid after it was last seen; durableTTL is
// that of a file hash or a client string, which outlive an address. shortcut: fixed decays; score
// them by stage and recurrence if consumers ask.
const (
	indicatorTTL = 30 * 24 * time.Hour
	durableTTL   = 365 * 24 * time.Hour
)

// indicator is what the feed says of one observable.
type indicator struct {
	name, desc, pattern string
	types               []string
	conf                int
	ttl                 time.Duration // valid_until: last seen plus this
}

// reportable decides whether a hostile observable is reported, and how. stage and why are its
// adversaries'; onlyHostile says every adversary that used it is hostile.
func (c *IOCs) reportable(o *Observable, stage int, why []string, onlyHostile bool) (indicator, bool) {
	v := o.Value
	svc := slices.Sorted(slices.Values(o.Services))
	seen := fmt.Sprintf(" Seen on %s; highest stage reached %d (%s).", strings.Join(svc, ", "), stage, stageNames[min(max(stage, 0), len(stageNames)-1)])
	if len(why) > 0 {
		var did []string
		for _, w := range slices.Sorted(slices.Values(why)) {
			did = append(did, map[string]string{"login": "login attempts", "lure": "a leaked lure credential", "payload": "payloads dropped"}[w])
		}
		seen += " Its sessions showed " + strings.Join(did, ", ") + "."
	}
	short := v
	if len(short) > 96 {
		short = clean(short, 96) + "..."
	}
	if o.Kind != "ip" && c.holdsSelf(v) { // a store from before SetSelf may hold one; a client address is reportableIP's
		return indicator{}, false
	}
	switch o.Kind {
	case "ip":
		a, err := netip.ParseAddr(v)
		if err != nil || !c.reportableIP(a) {
			return indicator{}, false
		}
		typ := "ipv4-addr"
		if a.Is6() {
			typ = "ipv6-addr"
		}
		conf := 60
		if stage >= 2 {
			conf = 75
		}
		if stage >= 3 || slices.Contains(why, "payload") || slices.Contains(why, "lure") {
			conf = 85
		}
		desc := "Source address of hostile activity at a La Brea sensor (a tarpit: no real service was at risk)." + seen
		if as, name, cc, ok := c.ASN.Lookup(a); ok {
			desc += fmt.Sprintf(" AS%d %s", as, name)
			if cc != "" {
				desc += " (" + cc + ")"
			}
			desc += "."
		}
		return indicator{"Attacking address " + v, desc, "[" + typ + ":value = " + quote(v) + "]", []string{"malicious-activity"}, conf, indicatorTTL}, true
	case "ua":
		var what string
		ind := indicator{types: []string{"anomalous-activity"}, ttl: durableTTL}
		switch cls := uaClass(v); {
		case v == "" || cls == "research" || cls == "client":
			return indicator{}, false // none says nothing; a research scanner's is no attacker's; a client library's is context (build)
		case cls == "attack":
			what, ind.types, ind.conf = "an attack tool's", []string{"malicious-activity"}, 70
		case strings.ContainsRune(v, utf8.RuneError) || len(v) >= iocTextMax:
			what, ind.conf = "malformed", 35
		case !browserUA.MatchString(v) && onlyHostile:
			what, ind.conf = "not a browser's, and used only by hostile clients", 30
		default:
			return indicator{}, false
		}
		ind.name = "Unusual User-Agent " + strconv.Quote(short)
		ind.desc = "HTTP User-Agent of hostile clients at a La Brea sensor: " + what + "." + seen
		ind.pattern = "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = " + quote(v) + "]"
		return ind, true
	case "ssh":
		if sshMainstream.MatchString(v) {
			return indicator{}, false
		}
		ind := indicator{types: []string{"anomalous-activity"}, conf: 50, ttl: durableTTL}
		if uaClass(v) == "attack" {
			ind.types, ind.conf = []string{"malicious-activity"}, 70
		}
		ind.name = "Unusual SSH client " + strconv.Quote(short)
		// STIX 2.1 has no SSH object or network-traffic extension; the identification string names
		// the client's software (RFC 4253, 4.2), so it is a software object's name.
		ind.desc = "SSH client identification string of login attempts at a La Brea sensor, not a mainstream OpenSSH or PuTTY build; written as software:name, as STIX 2.1 has no SSH object." + seen
		ind.pattern = "[software:name = " + quote(v) + "]"
		return ind, true
	case "file":
		if !sha256Hex.MatchString(v) {
			return indicator{}, false
		}
		how := map[string]string{"drop": "dropped", "run": "ran"}
		var did []string
		for _, s := range svc {
			did = append(did, how[s])
		}
		desc := fmt.Sprintf("SHA-256 of a file (%s) an attacker %s on a La Brea sensor's emulated host; the sensor never executes what it is given.", o.Note, strings.Join(did, " and "))
		return indicator{"Attacker file " + v[:16], desc, "[file:hashes.'SHA-256' = '" + v + "']", []string{"malicious-activity"}, 80, durableTTL}, true
	case "payload_sha256": // cluster.go payloadSum: only a request with an encoded run of 512 or more characters has one
		if !sha256Hex.MatchString(v) {
			return indicator{}, false
		}
		desc := "SHA-256 of an HTTP request a hostile client sent to a La Brea sensor: its target, a line feed, then its body, as sent (" + o.Note + "). " +
			"The request carries an encoded payload of 512 or more characters, which one campaign's tool sends unchanged from every address." + seen
		return indicator{"Attack request " + v[:16], desc, "[artifact:hashes.'SHA-256' = '" + v + "']", []string{"malicious-activity"}, 60, durableTTL}, true
	case "hassh", "ja4", "rdp_cookie", "hdr_fp": // recorded for rare values only (hasshRare, rdpSignal, hdrReq.rare); the checks here hold for any store
		switch {
		case o.Kind == "hassh" && (!hasshHex.MatchString(v) || sshGenericHASSH[v]),
			o.Kind == "ja4" && !ja4Form.MatchString(v),
			o.Kind == "hdr_fp" && !hdrFPForm.MatchString(v),
			o.Kind == "rdp_cookie" && (rdpCommon[strings.ToLower(v)] || len(v) > rdpCookieMax || c.namesWorld(v)):
			return indicator{}, false
		}
		f := clientFPs[o.Kind]
		ind := indicator{name: f.name + strconv.Quote(short), types: []string{"anomalous-activity"}, conf: f.conf, ttl: durableTTL}
		ind.desc = f.what + "; written as a custom property of software (" + f.prop + "), as STIX 2.1 has no object for it." + seen
		ind.pattern = "[software:" + f.prop + " = " + quote(v) + "]"
		return ind, true
	case "ssh_key", "ssh_key_comment": // keys written to authorized_keys (plantKeys)
		if o.Kind == "ssh_key" && !sshFPForm.MatchString(v) || o.Kind == "ssh_key_comment" && (v == "" || len(v) > keyCommentMax || c.namesWorld(v)) {
			return indicator{}, false
		}
		f := clientFPs[o.Kind]
		ind := indicator{name: f.name + strconv.Quote(short), types: []string{"malicious-activity"}, conf: f.conf, ttl: durableTTL}
		ind.desc = f.what + "; written as a custom property of software (" + f.prop + "), as STIX 2.1 has no object for it." + seen
		ind.pattern = "[software:" + f.prop + " = " + quote(v) + "]"
		return ind, true
	case "wallet":
		if len(v) < 26 || len(v) > 128 || strings.Trim(v, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") != "" {
			return indicator{}, false
		}
		// STIX 2.1 has no wallet object: cryptocurrency-wallet is the type OpenCTI gives it.
		ind := indicator{name: "Cryptocurrency wallet " + strconv.Quote(short), types: []string{"unknown"}, conf: 15, ttl: durableTTL,
			pattern: "[cryptocurrency-wallet:value = " + quote(v) + "]"}
		ind.desc = "Cryptocurrency wallet address found in a payload an attacker ran or dropped on a La Brea sensor (SHA-256 " + o.Note + "). " +
			"It is attacker-written and unverified: it may be a decoy or someone else's. Low confidence."
		if o.Hostile {
			ind.types, ind.conf = []string{"malicious-activity"}, 50
			ind.desc = "Cryptocurrency wallet address next to a mining pool or stratum setting in a payload an attacker ran or dropped on a La Brea sensor (SHA-256 " +
				o.Note + "): a cryptominer's payout address. The sensor never runs the miner."
		}
		return ind, true
	case "url", "domain", "addr":
		host, port, pattern := v, "", ""
		switch o.Kind {
		case "url":
			u, err := url.Parse(v)
			if err != nil || urlOrigin(v) != v && (urlPath(v) != v || c.ownURL(v)) { // an origin, or a URL with a path but no user info, query or fragment
				return indicator{}, false
			}
			host, pattern = u.Hostname(), "[url:value = "+quote(v)+"]"
		case "domain":
			if strings.Contains(v, ":") {
				return indicator{}, false
			}
			pattern = "[domain-name:value = " + quote(v) + "]"
		case "addr":
			host, port, _ = strings.Cut(v, ":")
			a, err := netip.ParseAddr(host)
			if err != nil || !a.Is4() {
				return indicator{}, false
			}
			pattern = "[ipv4-addr:value = " + quote(host) + "]"
			if port != "" {
				n, err := strconv.Atoi(port)
				if err != nil || n < 1 || n > 65535 {
					return indicator{}, false
				}
				pattern = fmt.Sprintf("[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = %s AND network-traffic:dst_port = %d]", quote(host), n)
			}
		}
		if !c.reportableHost(host) {
			return indicator{}, false
		}
		desc := "Network indicator found in the strings of a program an attacker dropped on a La Brea sensor (SHA-256 " + o.Note + "). " +
			"It is attacker-controlled and unverified: the program never ran, and it may be a decoy or someone else's address. Low confidence."
		if !slices.Contains(svc, "payload") { // payloadIntel: a command an exploit ran, and its decoded layers
			desc = "Network indicator found in a command an attacker ran through an exploit of a La Brea sensor (SHA-256 of its text " + o.Note + "). " +
				"It is attacker-controlled and unverified: the sensor never connects to it, and it may be a decoy or someone else's address. Low confidence."
		}
		return indicator{"Address in an attacker's program " + strconv.Quote(short), desc, pattern, []string{"unknown"}, 15, indicatorTTL}, true
	}
	return indicator{}, false
}

// urlOrigin is a URL cut to its scheme, host and port, "" for one without a host. The feed records
// it, and urlPath when the URL has a path.
func urlOrigin(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme+"://"+u.Host) + "/"
}

// urlPath is a URL without its user info, query and fragment, "" for one without a host or without
// a path past "/": the file a payload fetches (/ps/ball_b64.ps1). User info and the query are free
// text an attacker wrote, which may hold credentials or world data they read; the path may too, so
// the callers drop a URL that holds a secret issued to the session (Tracker.Holds) and the store one
// that names the world (ownURL).
func urlPath(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Path == "" || u.Path == "/" {
		return ""
	}
	return strings.ToLower(u.Scheme+"://"+u.Host) + u.EscapedPath()
}

// ownURL says whether a URL names the world: its host is one of the world's addresses, or it holds
// one of the world's names. Caller holds c.mu or c.buildMu (AddOwn takes both).
func (c *IOCs) ownURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil {
		return true
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && inAny(a.Unmap(), c.ownNets) {
		return true
	}
	l := strings.ToLower(v)
	return slices.ContainsFunc(c.ownNames, func(n string) bool { return n != "" && strings.Contains(l, n) })
}

// feedObj is one STIX object as sent, and when it took its current form (TAXII's date_added).
type feedObj struct {
	raw            json.RawMessage
	oid, otyp, ver string
	added          time.Time
}

func newObj(m map[string]any, added time.Time) feedObj {
	b, _ := json.Marshal(m) // strings, numbers and lists of them
	v, _ := m["modified"].(string)
	if v == "" {
		v, _ = m["created"].(string)
	}
	return feedObj{b, m["id"].(string), m["type"].(string), v, added}
}

func (f feedObj) id() string  { return f.oid }
func (f feedObj) typ() string { return f.otyp }

// version is TAXII's version of the object: modified, else created, else date_added.
func (f feedObj) version() string {
	if f.ver != "" {
		return f.ver
	}
	return stixTime(f.added)
}

// pubRec is an indicator (with its sighting), a grouping or a relationship the feed has sent: enough
// to send it again, revoked, once it leaves the feed (an address now ignored, an observable trimmed,
// an adversary merged into another). STIX allows no version after a revoked one, so an observable
// reported again gets a new ID. An attack-pattern or a vulnerability is kept too, for when it was
// first sent; it describes a technique or a flaw, not an attacker, so this build never revokes it.
type pubRec struct {
	Type    string    `json:"t"`
	Name    string    `json:"n"` // what its ID is made from
	Pattern string    `json:"p,omitempty"`
	Refs    string    `json:"s,omitempty"`   // a grouping's object_refs, hashed: a member that leaves makes a new version
	Source  string    `json:"src,omitempty"` // a relationship's source_ref
	Target  string    `json:"dst,omitempty"` // and target_ref
	Rel     string    `json:"rel,omitempty"` // and relationship_type when not indicates
	Created time.Time `json:"c"`
	Changed time.Time `json:"m,omitzero"` // a grouping's last change of members, an indicator's of x_labrea_lure or x_labrea_zero_day; when the feed first sent a relationship or an attack-pattern
	Revoked time.Time `json:"r,omitzero"`
	Lure    string    `json:"l,omitempty"` // an indicator's x_labrea_lure, comma-joined: a change makes a new version
	ZeroDay bool      `json:"z,omitempty"` // an indicator's x_labrea_zero_day: a change makes a new version
}

// lureKinds is an address indicator's x_labrea_lure: how the adversaries that showed the address
// came in. "credential": one used a credential it got through a lure (advIOC.Lured: a lure kit's, or
// a lure canary's, as in a seep bait file), not one planted inside the world, which why also counts
// as lure; "seep": one is a client of a 404 seep site (its site's name never goes into the feed).
// Sorted, nil for neither and for every other pattern. The operator's adversaries are never flagged
// and record no seep (Tracker.See), so they add nothing.
func lureKinds(pattern string, lured, seep bool) (out []string) {
	if !strings.HasPrefix(pattern, "[ipv4-addr:value = ") && !strings.HasPrefix(pattern, "[ipv6-addr:value = ") {
		return nil
	}
	if lured {
		out = append(out, "credential")
	}
	if seep {
		out = append(out, "seep")
	}
	return out
}

// feedFormat changes with what the feed says of an observable, so that each object is sent again as a
// new version.
const feedFormat = "3"

// settingsKey is what the export settings make every object say: its marking, its producer, its AS.
func (c *IOCs) settingsKey() string {
	return strings.Join([]string{feedFormat, c.TLP, c.Sensor, c.ASN.Sum()}, "\x00")
}

// ns is this deployment's namespace for the feed's own objects.
func (c *IOCs) ns() [16]byte {
	k := salt.Key("stix-feed")
	return uuid5(labreaNS, hex.EncodeToString(k[:]))
}

// CollectionID is the TAXII collection's ID: fixed for a deployment's seed.
func (c *IOCs) CollectionID() string { return fmtUUID(uuid5(c.ns(), "collection")) }

// Feed is the feed's objects, sorted by date_added then ID. It is built from a copy of the store, one
// build at a time, outside the lock the listeners take; a build is served again until the store
// changes, and for c.Fresh even then, so that a client paging through the feed does not rebuild it
// for every page.
func (c *IOCs) Feed() []feedObj {
	if c == nil {
		return nil
	}
	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	c.mu.Lock()
	now := c.now().UTC()
	if k := c.settingsKey(); k != c.settings {
		if c.settings != "" { // every object now says something else: a new version of each
			c.epoch = now
		}
		c.settings, c.feed = k, nil
		c.dirty()
	}
	if c.feed != nil && (c.feedVer == c.ver || now.Sub(c.feedAt) < c.Fresh) {
		defer c.mu.Unlock()
		return c.feed
	}
	snap, ver := c.snapshot(), c.ver
	c.mu.Unlock()
	out, changed := c.build(snap, now)
	c.mu.Lock()
	defer c.mu.Unlock()
	same := c.ver == ver
	if changed {
		c.pub = snap.Published
		c.dirty()
	}
	c.feed, c.feedAt, c.feedVer = out, now, ver
	if same {
		c.feedVer = c.ver // the build is of the store as it stands, its records of what it sent included
	}
	return out
}

// build makes the feed's objects from a copy of the store, and brings its records of what the feed
// sent (s.Published) up to date; changed says they changed.
func (c *IOCs) build(s iocFile, now time.Time) (out []feedObj, changed bool) {
	ns := c.ns()
	id := func(typ, name string) string { return typ + "--" + fmtUUID(uuid5(ns, typ+"\x00"+name)) }
	pub := s.Published
	live := func(typ, name string) (string, string) { // name's ID and what it is made from: never a revoked one
		for n, g := name, 1; ; g++ {
			if r := pub[id(typ, n)]; r == nil || r.Revoked.IsZero() {
				return id(typ, n), n
			}
			n = name + "\x00" + strconv.Itoa(g)
		}
	}
	at := func(t time.Time) time.Time { return maxTime(t, s.Epoch) } // no version is older than the settings it shows
	add := func(m map[string]any, added time.Time) { out = append(out, newObj(m, added)) }
	who := "La Brea sensor"
	if c.Sensor != "" {
		who += " " + clean(c.Sensor, 64)
	}
	tlp := tlps[c.TLP]
	if tlp == nil {
		tlp = tlps["white"]
	}
	marks := []string{tlp["id"].(string)}
	ident := id("identity", "La Brea sensor") // the name aside: -sensor renames the producer, not its objects' created_by_ref
	add(tlp, at(s.Created))
	add(map[string]any{"type": "identity", "spec_version": "2.1", "id": ident, "created": stixTime(s.Created), "modified": stixTime(at(s.Created)),
		"name": who, "identity_class": "system", "object_marking_refs": marks}, at(s.Created))

	// An adversary is hostile past recon or once it tried a login, used a lure or dropped a payload.
	// One seen only from addresses the feed never reports (the operator's ignored scanners, inside
	// networks, the world's own) is never reported: what it sent is the operator's, or no attacker's.
	ign, other := map[string]bool{}, map[string]bool{}
	for _, o := range s.Observables {
		if a, err := netip.ParseAddr(o.Value); o.Kind == "ip" && err == nil {
			m := other
			if !c.reportableIP(a) {
				m = ign
			}
			for _, x := range o.Advs {
				m[x] = true
			}
		}
	}
	// One whose user agents all name a research scanner (feed-ua.txt) and that tried no login, lure or
	// payload is no attacker either. Its record says so (noteUA); the user agents' observables add what
	// a record made before noteUA (an older store, or one trimmed and made again) does not hold.
	research, otherUA := map[string]bool{}, map[string]bool{}
	for _, o := range s.Observables {
		if o.Kind == "ua" {
			m := otherUA
			if uaClass(o.Value) == "research" {
				m = research
			}
			for _, x := range o.Advs {
				m[x] = true
			}
		}
	}
	ignored := func(x string) bool {
		a := s.Adversaries[x]
		res, oth := research[x] || a != nil && a.ResearchUA, otherUA[x] || a != nil && a.OtherUA
		return ign[x] && !other[x] || res && !oth && (a == nil || len(a.Why) == 0)
	}
	hostile := func(x string) bool {
		a := s.Adversaries[x]
		return a != nil && (a.Stage >= 1 || len(a.Why) > 0) && !ignored(x)
	}

	slices.SortFunc(s.Observables, func(a, b *Observable) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value)) })
	type indRef struct {
		id, name   string    // its ID and what it is made from
		first, mod time.Time // its created and its date_added
	}
	sent := map[string]bool{}       // IDs of the objects pub records that are in this build
	groups := map[string][]string{} // cluster -> its hostile members' objects
	inds := map[string][]indRef{}   // adversary -> its indicators
	gtime := map[string][2]time.Time{}
	// One grouping per cluster of the tracker (cluster.go): cl is the cluster an adversary is in,
	// from its record and the joins since the last flatten. A singleton's cluster is its own ID.
	cl := func(x string) string {
		c := x
		if a := s.Adversaries[x]; a != nil && a.Cluster != "" {
			c = a.Cluster
		}
		return clusterEnd(c, s.ClusterJoins)
	}
	ctime := map[string][2]time.Time{}      // cluster -> first and last time of its objects
	members := map[string]map[string]bool{} // cluster -> its hostile members with objects
	member := func(x string) string {
		c := cl(x)
		if members[c] == nil {
			members[c] = map[string]bool{}
		}
		members[c][x] = true
		return c
	}
	asAdded := map[string]int{} // autonomous-system ID -> its index in out
	type clientUA struct {
		o   *Observable
		mod time.Time
	}
	var clients []clientUA // hostile clients' scripting-library user agents
	for _, o := range s.Observables {
		stage, mod, why, seep, lured, zd := o.Stage, o.Last, []string(nil), false, false, false
		some, all, allIgn := false, len(o.Advs) > 0 && !o.More, len(o.Advs) > 0
		for _, x := range o.Advs {
			if a := s.Adversaries[x]; a != nil {
				stage, mod = max(stage, a.Stage), maxTime(mod, a.Last)
				for _, w := range a.Why {
					if !slices.Contains(why, w) {
						why = append(why, w)
					}
				}
				seep, lured = seep || a.Seep != "", lured || a.Lured
				zd = zd || a.ZeroDay
			}
			h := hostile(x)
			some, all, allIgn = some || h, all && h, allIgn && ignored(x)
		}
		if !some && !(o.Hostile && !allIgn) {
			continue
		}
		if o.Kind == "ua" && uaClass(o.Value) == "client" && !c.holdsSelf(o.Value) {
			clients = append(clients, clientUA{o, at(mod)}) // context, after the indicators
			continue
		}
		ind, ok := c.reportable(o, stage, why, all)
		if !ok {
			continue
		}
		mod = at(mod)
		iid, name := live("indicator", o.Kind+"\x00"+o.Value)
		sent[iid] = true
		lure := lureKinds(ind.pattern, lured, seep)
		// x_labrea_zero_day: an address a 0-Day adversary came from (otx.go). An address in a program
		// (kind addr) is not one: OTX never looked it up.
		zero := zd && o.Kind == "ip"
		r := pub[iid]
		if r == nil || r.Pattern != ind.pattern {
			r, changed = &pubRec{Type: "indicator", Name: name, Pattern: ind.pattern, Created: o.First, Lure: strings.Join(lure, ","), ZeroDay: zero}, true
			pub[iid] = r
		} else if l := strings.Join(lure, ","); r.Lure != l || r.ZeroDay != zero { // a lured or 0-Day adversary came or left: a new version, which the push sends
			r.Lure, r.ZeroDay, r.Changed, changed = l, zero, now, true
		}
		imod := maxTime(mod, at(r.Changed))
		im := map[string]any{"type": "indicator", "spec_version": "2.1", "id": iid, "created": stixTime(o.First), "modified": stixTime(imod),
			"created_by_ref": ident, "name": ind.name, "description": ind.desc, "indicator_types": ind.types, "pattern": ind.pattern,
			"pattern_type": "stix", "pattern_version": "2.1", "valid_from": stixTime(o.First), "valid_until": stixTime(o.Last.Add(ind.ttl)),
			"confidence": ind.conf, "object_marking_refs": marks}
		if len(lure) > 0 {
			im["x_labrea_lure"] = lure
		}
		if zero {
			im["x_labrea_zero_day"] = true
		}
		add(im, imod)
		add(map[string]any{"type": "sighting", "spec_version": "2.1", "id": id("sighting", name), "created": stixTime(o.First), "modified": stixTime(mod),
			"created_by_ref": ident, "first_seen": stixTime(o.First), "last_seen": stixTime(o.Last), "count": min(o.Count, 999999999),
			"sighting_of_ref": iid, "where_sighted_refs": []string{ident}, "object_marking_refs": marks}, mod)
		refs := []string{iid}
		if o.Kind == "ip" {
			a, _ := netip.ParseAddr(o.Value)
			typ := map[bool]string{true: "ipv4-addr", false: "ipv6-addr"}[a.Is4()]
			sco := map[string]any{"type": typ, "spec_version": "2.1", "id": scoID(typ, `{"value":"`+o.Value+`"}`), "value": o.Value, "object_marking_refs": marks}
			if as, name, _, ok := c.ASN.Lookup(a); ok {
				asID := scoID("autonomous-system", fmt.Sprintf(`{"number":%d}`, as))
				sco["belongs_to_refs"] = []string{asID}
				if i, ok := asAdded[asID]; ok { // sent again with each address that names it
					out[i].added = maxTime(out[i].added, mod)
				} else {
					asAdded[asID] = len(out)
					add(map[string]any{"type": "autonomous-system", "spec_version": "2.1", "id": asID, "number": as, "name": name, "object_marking_refs": marks}, mod)
				}
			}
			add(sco, mod)
			refs = append(refs, sco["id"].(string))
		}
		for _, x := range o.Advs {
			if hostile(x) {
				c := member(x)
				groups[c] = append(groups[c], refs...)
				inds[x] = append(inds[x], indRef{iid, name, o.First, mod})
				t := gtime[x]
				if t[0].IsZero() || o.First.Before(t[0]) {
					t[0] = o.First
				}
				gtime[x] = [2]time.Time{t[0], maxTime(t[1], mod)}
				ct := ctime[c]
				if ct[0].IsZero() || o.First.Before(ct[0]) {
					ct[0] = o.First
				}
				ctime[c] = [2]time.Time{ct[0], maxTime(ct[1], mod)}
			}
		}
	}

	// A scripting library's user agent (python-requests, undici) tells nothing on its own: legitimate
	// tools send it too. It goes out as context only: a software object (STIX 2.1 has no user-agent
	// object; the feed writes SSH client strings as software too) in the groupings of the hostile
	// adversaries that sent it, when they have one.
	for _, u := range clients {
		sid := scoID("software", `{"name":`+jcsString(u.o.Value)+`}`)
		used := false
		for _, x := range u.o.Advs {
			if g := cl(x); hostile(x) && len(groups[g]) > 0 && !slices.Contains(groups[g], sid) {
				groups[g], used = append(groups[g], sid), true
			}
		}
		if used {
			add(map[string]any{"type": "software", "spec_version": "2.1", "id": sid, "name": u.o.Value, "object_marking_refs": marks}, u.mod)
		}
	}

	// The ATT&CK techniques a hostile adversary showed (attack.go): an attack-pattern each, which each
	// of the adversary's indicators indicates. An adversary with no indicator reported has nothing to
	// link them to, so its techniques are left out. Their created times come from the store, so that
	// every build of it (the server's, -feed-export's) gives them the same: a relationship's is when
	// its indicator and its adversary's technique were both first seen, an attack-pattern's the
	// earliest of an adversary that showed it. These may be older than a TAXII client's last poll
	// (a merge or room under relMax makes new ones from old records), so their date_added is never
	// older than the build that first sent them (pubRec.Changed); a relationship also goes out again
	// with its indicator, as an autonomous system does with its addresses. An attack-pattern's
	// date_added stays, so it comes before every relationship to it. Past relMax relationships, the
	// adversaries first seen last get none (their groupings still list the attack-patterns). The CVE
	// ids an adversary exploited (cveShown) are vulnerabilities in the same way, each of its
	// indicators related-to each.
	type relRec struct {
		src, dst, name, rel string
		at, added           time.Time
	}
	type apRec struct {
		name string
		at   time.Time
	}
	rels, aps, vuls := map[string]*relRec{}, map[string]*apRec{}, map[string]*apRec{}
	advs := slices.Collect(maps.Keys(inds))
	slices.SortFunc(advs, func(a, b string) int { return cmp.Or(gtime[a][0].Compare(gtime[b][0]), cmp.Compare(a, b)) })
	for _, x := range advs {
		att := s.Adversaries[x].Attack
		for _, t := range slices.Sorted(maps.Keys(att)) {
			if _, ok := techniques[t]; !ok {
				continue // a store from a build that knew more
			}
			apid, apName := live("attack-pattern", t)
			when := maxTime(gtime[x][0], att[t])
			if p := aps[apid]; p == nil {
				aps[apid] = &apRec{apName, when}
			} else {
				p.at = minTime(p.at, when)
			}
			groups[cl(x)] = append(groups[cl(x)], apid)
			for _, in := range inds[x] {
				rid, name := live("relationship", in.name+"\x00"+apName)
				when := maxTime(in.first, att[t])
				switch r := rels[rid]; {
				case r == nil && len(rels) >= relMax:
					continue
				case r == nil:
					rels[rid] = &relRec{in.id, apid, name, "", when, in.mod}
				default: // an indicator two adversaries share
					r.at = minTime(r.at, when)
				}
				groups[cl(x)] = append(groups[cl(x)], rid)
			}
		}
		cves := s.Adversaries[x].CVE
		for _, cv := range slices.Sorted(maps.Keys(cves)) {
			if !cveRE.MatchString(cv) {
				continue // not one cveShown records: an edited store
			}
			vid, vName := live("vulnerability", cv)
			when := maxTime(gtime[x][0], cves[cv])
			if p := vuls[vid]; p == nil {
				vuls[vid] = &apRec{vName, when}
			} else {
				p.at = minTime(p.at, when)
			}
			groups[cl(x)] = append(groups[cl(x)], vid)
			for _, in := range inds[x] {
				rid, name := live("relationship", in.name+"\x00"+vName)
				when := maxTime(in.first, cves[cv])
				switch r := rels[rid]; {
				case r == nil && len(rels) >= relMax:
					continue
				case r == nil:
					rels[rid] = &relRec{in.id, vid, name, "related-to", when, in.mod}
				default:
					r.at = minTime(r.at, when)
				}
				groups[cl(x)] = append(groups[cl(x)], rid)
			}
		}
	}
	for rid, x := range rels {
		sent[rid] = true
		r := pub[rid]
		if r == nil {
			r = &pubRec{Type: "relationship", Name: x.name, Source: x.src, Target: x.dst, Rel: x.rel, Created: x.at, Changed: now}
			pub[rid], changed = r, true
		}
		add(map[string]any{"type": "relationship", "spec_version": "2.1", "id": rid, "created": stixTime(r.Created), "modified": stixTime(at(r.Created)),
			"created_by_ref": ident, "relationship_type": cmp.Or(r.Rel, "indicates"), "source_ref": r.Source, "target_ref": r.Target, "object_marking_refs": marks},
			maxTime(at(r.Created), maxTime(x.added, r.Changed)))
	}
	for apid, x := range aps {
		if pub[apid] == nil {
			pub[apid], changed = &pubRec{Type: "attack-pattern", Name: x.name, Created: x.at, Changed: now}, true
		}
	}
	for vid, x := range vuls {
		if pub[vid] == nil {
			pub[vid], changed = &pubRec{Type: "vulnerability", Name: x.name, Created: x.at, Changed: now}, true
		}
	}
	for x, r := range pub { // once sent, a vulnerability stays, as an attack-pattern does
		if r.Type != "vulnerability" || !r.Revoked.IsZero() {
			continue
		}
		sent[x] = true
		cv, _, _ := strings.Cut(r.Name, "\x00")
		add(map[string]any{"type": "vulnerability", "spec_version": "2.1", "id": x, "created": stixTime(r.Created), "modified": stixTime(at(r.Created)),
			"created_by_ref": ident, "name": cv, "description": "Exploited against an emulation of the product at a La Brea sensor (no real service was at risk).",
			"external_references": []map[string]any{{"source_name": "cve", "external_id": cv}}, "object_marking_refs": marks}, at(maxTime(r.Created, r.Changed)))
	}
	for x, r := range pub { // once sent, an attack-pattern stays: consumers may hold relationships to it
		if r.Type != "attack-pattern" || !r.Revoked.IsZero() {
			continue // one an older build revoked goes out revoked below; live gave its technique a new ID
		}
		sent[x] = true
		tid, _, _ := strings.Cut(r.Name, "\x00")
		t := techniques[tid]
		name := cmp.Or(t.Name, tid)
		var phases []map[string]any
		for _, p := range t.Tactics {
			phases = append(phases, map[string]any{"kill_chain_name": "mitre-attack", "phase_name": p})
		}
		m := map[string]any{"type": "attack-pattern", "spec_version": "2.1", "id": x, "created": stixTime(r.Created), "modified": stixTime(at(r.Created)),
			"created_by_ref": ident, "name": name, "description": "MITRE ATT&CK technique " + tid + ": " + name + ".",
			"external_references": []map[string]any{{"source_name": "mitre-attack", "external_id": tid, "url": attackURL(tid)}}, "object_marking_refs": marks}
		if len(phases) > 0 {
			m["kill_chain_phases"] = phases
		}
		add(m, at(maxTime(r.Created, r.Changed)))
	}

	for x, refs := range groups { // x is a cluster
		gid, name := live("grouping", x)
		sent[gid] = true
		t := ctime[x]
		refs = slices.Compact(slices.Sorted(slices.Values(refs)))
		h := sha1.Sum([]byte(strings.Join(refs, ",")))
		r := pub[gid]
		if r == nil { // created stays what it was first sent as, whatever leaves the grouping since
			r = &pubRec{Type: "grouping", Name: name, Created: t[0]}
			pub[gid] = r
		}
		if sum := hex.EncodeToString(h[:]); r.Refs != sum {
			if r.Refs != "" { // a member left or joined: a new version; the first takes its members' time, as indicators do
				r.Changed = now
			}
			r.Refs, changed = sum, true
		}
		mod := maxTime(maxTime(t[1], r.Created), at(r.Changed))
		desc := "What one adversary La Brea tracked used: the addresses, clients and programs its sessions, cookies and credentials link."
		if len(members[x]) > 1 {
			desc = "What a group of related adversaries La Brea tracked used: the addresses, clients and programs that one address, one payload, one client fingerprint or one credential link."
		}
		add(map[string]any{"type": "grouping", "spec_version": "2.1", "id": gid, "created": stixTime(r.Created), "modified": stixTime(mod),
			"created_by_ref": ident, "name": "Adversary " + gid[len("grouping--"):][:8], "context": "suspicious-activity", "object_refs": refs,
			"description": desc, "object_marking_refs": marks}, mod)
	}

	// What the feed sent and no longer holds goes out again revoked, so that consumers drop it.
	var gone []string
	for x, r := range pub {
		if !sent[x] {
			if r.Revoked.IsZero() {
				r.Revoked, changed = now, true
			}
			gone = append(gone, x)
		}
	}
	sort.Slice(gone, func(i, j int) bool { // oldest first; a relationship before the indicator it names
		a, b := pub[gone[i]], pub[gone[j]]
		if !a.Revoked.Equal(b.Revoked) {
			return a.Revoked.Before(b.Revoked)
		}
		return a.Type == "relationship" && b.Type != "relationship"
	})
	for len(pub) > pubMax && len(gone) > 0 && pub[gone[0]].Revoked.Before(now) { // never one this build revoked: its withdrawal goes out first
		delete(pub, gone[0])
		gone, changed = gone[1:], true
	}
	for _, x := range gone {
		r := pub[x]
		if r.Type == "relationship" && (r.Source == "" || r.Target == "") {
			continue // an older build kept no refs: it sent it revoked already
		}
		m := map[string]any{"type": r.Type, "spec_version": "2.1", "id": x, "created": stixTime(r.Created), "modified": stixTime(r.Revoked),
			"created_by_ref": ident, "revoked": true, "object_marking_refs": marks}
		switch r.Type {
		case "indicator":
			sm := maps.Clone(m)
			sm["type"], sm["id"], sm["sighting_of_ref"] = "sighting", id("sighting", r.Name), x
			m["pattern"], m["pattern_type"], m["pattern_version"], m["valid_from"] = r.Pattern, "stix", "2.1", stixTime(r.Created)
			m["name"], m["description"] = "Withdrawn indicator", "This La Brea sensor no longer reports this: the operator ignores it now, or it aged out of the sensor's store."
			add(sm, r.Revoked)
		case "relationship":
			m["relationship_type"], m["source_ref"], m["target_ref"] = cmp.Or(r.Rel, "indicates"), r.Source, r.Target
		case "attack-pattern": // only one a build from before attack-patterns revoked, taking it for a grouping
			tid, _, _ := strings.Cut(r.Name, "\x00")
			m["name"] = cmp.Or(techniques[tid].Name, tid)
		default:
			m["context"], m["object_refs"] = "suspicious-activity", []string{ident}
		}
		add(m, r.Revoked)
	}
	for i := range out { // TAXII compares the times it shows, which are to the millisecond
		out[i].added = out[i].added.UTC().Truncate(time.Millisecond)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].added.Equal(out[j].added) {
			return out[i].added.Before(out[j].added)
		}
		return out[i].id() < out[j].id()
	})
	return out, changed
}

// Bundle is the feed as one STIX 2.1 bundle.
func (c *IOCs) Bundle() ([]byte, error) {
	var b bytes.Buffer
	err := writeBundle(&b, c.Feed())
	return b.Bytes(), err
}

// writeBundle writes objs as one STIX 2.1 bundle, an object at a time.
func writeBundle(w io.Writer, objs []feedObj) error {
	var u [16]byte
	rand.Read(u[:])
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, `{"type":"bundle","id":"bundle--%s","objects":[`, fmtUUID(u))
	for i, f := range objs {
		if i > 0 {
			bw.WriteByte(',')
		}
		bw.Write(f.raw)
	}
	bw.WriteString("]}")
	return bw.Flush()
}
