package world

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Identity names what makes a persona one company, so each deployment can be a different one: with
// a deployment seed set, every file the persona loads (its world, pages and plug-ins) is rewritten
// with generated replacements before parsing. The world file's own SIDs, GUIDs, reference numbers
// and dates are remapped too, wherever they appear, and so are Ofcom drama-range phone numbers.
type Identity struct {
	Brand    string   `yaml:"brand"`    // a two-part word, e.g. Brindlewood (Brindle + wood); replaced in every case, inside words too
	Initials string   `yaml:"initials"` // the brand parts' initials and what follows them, e.g. bwp (b, w, then p for Pay)
	Partners []string `yaml:"partners"` // other companies' names, e.g. a supplier
	People   []string `yaml:"people"`   // "First Last" of each employee; also matched as f.last and first.last
	Nets     []string `yaml:"nets"`     // IPv4 prefixes the persona's addresses use, e.g. "10.20."
	// Paths are the site's own path segments and what each is for (track, upload, verify, admin,
	// uploads, backups, assets): each becomes a name real sites use for that, in links, redirects,
	// the site's folder on disk (WebRoot) and code-behind class names alike.
	Paths   map[string]string `yaml:"paths"`
	WebRoot string            `yaml:"web_root"` // the site's folder, e.g. C:\inetpub\bwpay
	// TLDs are the public suffixes a company like this one registers its name under; each
	// deployment without -domain-tld takes one (repeat one to weight it). Never a reserved name.
	TLDs []string `yaml:"tlds"`
}

// Generated holds what a seed turned an identity into, for the operator (labrea -identity).
type Generated struct {
	Brand, Initials string
	Partners        map[string]string
	People          map[string]string
	Nets            map[string]string
	Hosts           map[string]string // the persona's servers that go by a themed name (themes.go)
	DateShift       int               // days moved back (negative: forward)
	Paths           map[string]string
	Domain          string // the company's own domain
	TLDChosen       bool   // its TLD came from the persona's list, not -domain-tld: the name may be someone else's
	AD              string // the AD (internal DNS) domain
	// World is the hosts and services the seed chose (World.Chosen), a line a host.
	World []string
	// Names is the rewrite without the site's path renames: for another server's own files and
	// recordings (a CMS's /admin is Drupal's, not the IIS site's).
	Names func([]byte) []byte `yaml:"-" json:"-"`
}

// Warning is what the operator must know about the domain before publishing anything for it, "" if nothing.
func (g *Generated) Warning(seedFile bool) string {
	if g != nil && Reserved(g.Domain) {
		return "warning: " + g.Domain + " is a reserved name, which gives the tarpit away: add tlds: to the persona's identity, or pass -domain-tld"
	}
	if g == nil || !g.TLDChosen {
		return ""
	}
	w := "warning: " + g.Domain + " was made up for this deployment and may be registered by someone else: register it, or pass -domain-tld for a domain you hold"
	if !seedFile {
		w += "; without -seed-file it changes every start"
	}
	return w
}

// pathPools are names ASP.NET sites use for each kind of page or folder; a page keeps .aspx.
var pathPools = map[string][]string{
	"track":   {"Track", "TrackPayment", "PaymentStatus", "TransferStatus", "Status", "Tracking"},
	"upload":  {"Upload", "UploadDocuments", "Documents", "DocumentUpload", "Submit"},
	"verify":  {"kyc", "verify", "verification", "identity", "onboarding", "compliance"},
	"admin":   {"admin", "administrator", "backoffice", "staff", "manage", "management", "adminpanel"},
	"uploads": {"uploads", "upload", "files", "documents", "userfiles", "attachments"},
	"backups": {"backups", "backup", "bak", "dumps", "archive", "old"},
	"assets":  {"Content", "Styles", "assets", "css", "static"},
}

var (
	brandHead = []string{"Alder", "Ash", "Bracken", "Calder", "Copper", "Elder", "Fallow", "Fern", "Gorse", "Harrow", "Hazel", "Heron",
		"Kestrel", "Lark", "Linden", "Marl", "Merrow", "Moss", "Otter", "Pell", "Quill", "Raven", "Rowan", "Sedge", "Sorrel", "Tarn",
		"Teal", "Thorn", "Umber", "Wren", "Yarrow", "Ember", "Gannet", "Hollin", "Juniper", "Larch"}
	brandTail = []string{"wood", "gate", "field", "brook", "ford", "mere", "stone", "worth", "ley", "combe", "dale", "holm",
		"wick", "haven", "more", "bridge", "croft", "bury", "hurst", "shaw"}
	firstNames = []string{"Amara", "Ben", "Chidi", "Dana", "Eilidh", "Farah", "Gareth", "Hana", "Imran", "Jess", "Kofi", "Lena",
		"Marcus", "Niamh", "Olu", "Pavel", "Rhys", "Saanvi", "Tom", "Uma", "Viktor", "Wen", "Yusuf", "Zara", "Aled", "Bethan",
		"Ciaran", "Deepa", "Emeka", "Fiona", "Gwen", "Hamza", "Isla", "Jonah", "Kiran", "Lucy", "Mateo", "Nadia", "Oscar", "Ruth"}
	lastNames = []string{"Ahmed", "Barker", "Clarke", "Dempsey", "Evans", "Fraser", "Gill", "Holloway", "Iyer", "Jarvis", "Kaur",
		"Lawson", "Mbeki", "Novak", "Ogden", "Pryce", "Quinn", "Rahman", "Shaw", "Tanaka", "Underwood", "Varga", "Walsh", "Yeo",
		"Zielinski", "Ansah", "Bose", "Corrigan", "Dunmore", "Elliott", "Farrow", "Grieve", "Haig", "Ibbotson", "Kearney", "Lomax",
		"Mensah", "Nwosu", "Okonjo", "Pereira", "Rees", "Sutton", "Teague", "Wilde"}
	reGUID  = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reSID   = regexp.MustCompile(`S-1-5-21-\d+-\d+-\d+`)
	reDate  = regexp.MustCompile(`(?:\b|_)(20\d\d-[01]\d-[0-3]\d)(?:\b|T)`) // in a file name too (bwpay_2026-11-28.sql), and ISO 8601's 2026-12-11T09:14:00Z
	reRef   = regexp.MustCompile(`\b[A-Z]{1,4}-\d{4,}\b`)
	rePhone = regexp.MustCompile(`(7946 ?0|07700 ?900)(\d{3})\b`)
	reIPish = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){1,3}\.?`)
	notRef  = map[string]bool{"CVE": true, "KB": true, "ISO": true, "RFC": true, "PCI": true, "TLS": true, "SHA": true, "UTF": true}
)

// Rewriter turns this identity into a function that rewrites file text, and reports what it
// generated. worldText is the raw world and persona files: GUIDs, dates and references found in it are the
// company's own, and only those are remapped (an API version or a well-known GUID elsewhere is not).
// With no deployment seed it returns nil: files load as written.
// PublicTLD, when set, ends the company's own domain in it instead of the persona's reserved .example:
// for an operator who has registered the name labrea -identity prints. Unregistered, a real-looking
// name could lead attackers to whoever owns it.
var PublicTLD string

// Phone is the company's switchboard number as the operator gives it: a number they answer, never an
// invented one, which could be a real person's. Empty (the default), the site shows no phone number.
var Phone string

// DNSZone, when set, is the AD (internal DNS) domain in place of the persona's: a subdomain of the
// company's domain the operator delegates to La Brea's DNS listener (labrea -dns-zone).
var DNSZone string

var reDomain = regexp.MustCompile(`(?m)^domain: *([a-z0-9-]+)\.example\b`)

// reADDomain is the world file's AD domain (active_directory's dns:).
var reADDomain = regexp.MustCompile(`(?m)^active_directory:\n(?:  .*\n)*?  dns: *([a-z0-9.-]+)\s*$`)

// reserved are names no deployment's domain may end in: RFC 2606 and 6761's, and example.com/net/org.
var reserved = []string{"example", "test", "invalid", "localhost", "local", "example.com", "example.net", "example.org"}

// Reserved reports whether a domain ends in a reserved name, which would give the tarpit away.
func Reserved(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	return slices.ContainsFunc(reserved, func(r string) bool { return d == r || strings.HasSuffix(d, "."+r) })
}

func (id *Identity) Rewriter(worldText []byte, o Opts) (func([]byte) []byte, *Generated, error) {
	s := o.Salt()
	if id == nil || !s.Active() {
		return nil, nil, nil
	}
	key := s.Key("identity")
	rng := mrand.New(mrand.NewChaCha8(key))
	g := &Generated{Partners: map[string]string{}, People: map[string]string{}, Nets: map[string]string{}}
	type sub struct {
		re  *regexp.Regexp
		fix func(m []string) string
	}
	var subs []sub
	// renamed servers first: their old names hold the initials the brand rule rewrites
	hosts, err := ownHostNames(worldText, s)
	if err != nil {
		return nil, nil, fmt.Errorf("host_names: %w", err)
	}
	g.Hosts = hosts
	for _, old := range slices.Sorted(maps.Keys(hosts)) {
		to := hosts[old]
		subs = append(subs, sub{regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(old) + `\b`), func(m []string) string { return likeCase(m[0], to) }})
	}
	avoidIni := map[string]bool{}
	for _, i := range o.Avoid.Initials {
		avoidIni[strings.ToLower(i)] = true
	}
	word := func(old string, used map[string]bool, rest string) (string, string) { // a brand word unlike old and the ones used
		for {
			h, t := brandHead[rng.IntN(len(brandHead))], brandTail[rng.IntN(len(brandTail))]
			if w := h + t; !strings.EqualFold(w, old) && !used[w] && !avoidIni[strings.ToLower(h[:1]+t[:1])+rest] {
				used[w] = true
				return w, strings.ToLower(h[:1] + t[:1])
			}
		}
	}
	used := map[string]bool{}
	for _, b := range o.Avoid.Brands {
		used[b] = true
	}
	tld := strings.ToLower(strings.Trim(o.TLD, "."))
	if tld == "" && len(id.TLDs) > 0 {
		k := s.Key("identity tld")
		tld, g.TLDChosen = strings.ToLower(id.TLDs[binary.BigEndian.Uint64(k[:])%uint64(len(id.TLDs))]), true
	}
	if Reserved("x." + tld) {
		return nil, nil, fmt.Errorf("identity: %q is a reserved TLD", tld)
	}
	m := reDomain.FindSubmatch(worldText)
	if m != nil && tld != "" { // before the brand rule renames its label
		label := regexp.QuoteMeta(string(m[1]))
		subs = append(subs, sub{regexp.MustCompile(`(?i)\b(` + label + `)\.example\b`), func(m []string) string { return m[1] + "." + tld }},
			sub{regexp.MustCompile(`(?i)\b(DC=` + label + `,DC=)example\b`), func(m []string) string { return m[1] + strings.ReplaceAll(tld, ".", ",DC=") }})
	}
	if id.Brand != "" {
		if len(id.Initials) < 2 {
			return nil, nil, fmt.Errorf("identity: initials needs the brand parts' two initials")
		}
		var ini string
		g.Brand, ini = word(id.Brand, used, strings.ToLower(id.Initials[2:]))
		g.Initials = ini + strings.ToLower(id.Initials[2:])
		subs = append(subs, sub{anyCase(id.Brand), func(m []string) string { return likeCase(m[0], g.Brand) }},
			sub{anyCase(id.Initials), func(m []string) string { return likeCase(m[0], g.Initials) }})
	}
	for _, p := range id.Partners {
		n, _ := word(p, used, "\x00") // a partner's initials are no one's
		g.Partners[p] = n
		subs = append(subs, sub{anyCase(p), func(m []string) string { return likeCase(m[0], n) }})
	}
	var initialForms, nameForms []sub
	usedName := map[string]bool{} // the originals too, so no rule renames another's output
	for _, p := range id.People {
		f, l, _ := strings.Cut(p, " ")
		usedName[f], usedName[l] = true, true
	}
	for _, p := range id.People {
		f, l, ok := strings.Cut(p, " ")
		if !ok {
			return nil, nil, fmt.Errorf("identity: person %q is not \"First Last\"", p)
		}
		pick := func(from []string) string {
			for {
				if n := from[rng.IntN(len(from))]; !usedName[n] {
					usedName[n] = true
					return n
				}
			}
		}
		nf, nl := pick(firstNames), pick(lastNames)
		g.People[p] = nf + " " + nl
		// f.last and F. Last before the names themselves; a surname shared by two people maps once.
		initialForms = append(initialForms, sub{regexp.MustCompile(`(?i)\b(` + regexp.QuoteMeta(f[:1]) + `)(\.\s?)(` + regexp.QuoteMeta(l) + `)\b`),
			func(m []string) string { return likeCase(m[1], nf[:1]) + m[2] + likeCase(m[3], nl) }})
		nameForms = append(nameForms, sub{regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(f) + `\b`), func(m []string) string { return likeCase(m[0], nf) }},
			sub{regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(l) + `\b`), func(m []string) string { return likeCase(m[0], nl) }})
	}
	subs = append(subs, initialForms...)
	subs = append(subs, nameForms...)
	taken := map[string]string{}
	for i, n := range o.Avoid.Nets {
		taken["avoid"+strconv.Itoa(i)] = n
	}
	for _, n := range id.Nets {
		to, err := newNet(n, rng, taken)
		taken[n] = to
		if err != nil {
			return nil, nil, err
		}
		g.Nets[n] = to
	}

	g.Paths = map[string]string{}
	for _, seg := range slices.Sorted(maps.Keys(id.Paths)) {
		pool := pathPools[id.Paths[seg]]
		if pool == nil {
			return nil, nil, fmt.Errorf("identity: path %s: role %q is not one of track, upload, verify, admin, uploads, backups, assets", seg, id.Paths[seg])
		}
		base, ext := strings.CutSuffix(seg, ".aspx")
		for {
			n := pool[rng.IntN(len(pool))]
			taken := slices.ContainsFunc(slices.Collect(maps.Values(g.Paths)), func(v string) bool { return strings.EqualFold(strings.TrimSuffix(v, ".aspx"), n) })
			if !taken && !strings.EqualFold(n, base) {
				if ext {
					n += ".aspx"
				}
				g.Paths[strings.ToLower(seg)] = segCase(base, n)
				break
			}
		}
	}
	nets := slices.Sorted(maps.Keys(g.Nets))
	slices.SortStableFunc(nets, func(a, b string) int { return len(b) - len(a) }) // longest prefix first

	// Values the world file holds, remapped by a keyed hash so each maps the same way in every file.
	mac := func(s string) []byte { h := hmac.New(sha256.New, key[:]); h.Write([]byte(s)); return h.Sum(nil) }
	own := func(re *regexp.Regexp) map[string]bool {
		m := map[string]bool{}
		for _, s := range re.FindAllString(hideEscapes(string(worldText)), -1) {
			m[strings.TrimPrefix(strings.ToLower(s), "_")] = true
		}
		return m
	}
	guids, refs, dates := own(reGUID), own(reRef), map[string]bool{}
	for _, m := range reDate.FindAllStringSubmatch(hideEscapes(string(worldText)), -1) {
		dates[m[1]] = true
	}
	// the world's own today is its newest date not after now (the last day of its logs): every date
	// moves by the same days so that day is the day it runs, and the logs end today as the shell's clock says.
	// shortcut: weekdays written in prose keep the persona's calendar; shift them too if a persona runs far from its own today.
	now := time.Now().UTC().Truncate(24 * time.Hour)
	var today time.Time
	for d := range dates {
		if t, err := time.Parse("2006-01-02", d); err == nil && !t.After(now) && t.After(today) {
			today = t
		}
	}
	if !today.IsZero() {
		g.DateShift = -int(now.Sub(today).Hours() / 24)
	}
	fixed := []sub{
		{reGUID, func(m []string) string {
			if !guids[strings.ToLower(m[0])] {
				return m[0]
			}
			b := mac("guid" + strings.ToLower(m[0]))
			b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
			s := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
			if m[0] != strings.ToLower(m[0]) {
				s = strings.ToUpper(s)
			}
			return s
		}},
		{reSID, func(m []string) string {
			b := mac("sid" + m[0])
			return fmt.Sprintf("S-1-5-21-%d-%d-%d", binary.BigEndian.Uint32(b)|1<<30, binary.BigEndian.Uint32(b[4:])|1<<30, binary.BigEndian.Uint32(b[8:])|1<<30)
		}},
		{reDate, func(m []string) string {
			t, err := time.Parse("2006-01-02", m[1])
			if err != nil || !dates[m[1]] {
				return m[0]
			}
			return strings.Replace(m[0], m[1], t.AddDate(0, 0, -g.DateShift).Format("2006-01-02"), 1)
		}},
		{reRef, func(m []string) string {
			p, d, _ := strings.Cut(m[0], "-")
			if notRef[p] || !refs[strings.ToLower(m[0])] {
				return m[0]
			}
			return p + "-" + digits(mac("ref"+m[0]), len(d))
		}},
		{rePhone, func(m []string) string { return m[1] + digits(mac("tel"+m[2]), 3) }},
		{reIPish, func(m []string) string {
			for _, from := range nets {
				if strings.HasPrefix(m[0], from) {
					return g.Nets[from] + m[0][len(from):]
				}
			}
			return m[0]
		}},
	}
	subs = append(fixed, subs...)
	var root *regexp.Regexp
	if id.WebRoot != "" {
		parts := strings.Split(strings.ReplaceAll(id.WebRoot, "/", `\`), `\`)
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		root = regexp.MustCompile(`(?i)` + strings.Join(parts, `\\{1,2}`) + `((?:\\{1,2}[\w.$-]+)+)`)
	}
	mk := func(paths bool) func([]byte) []byte {
		return func(b []byte) []byte {
			s := hideEscapes(string(b))
			if paths {
				s = renamePaths(s, g.Paths, root)
			}
			for _, x := range subs {
				s = x.re.ReplaceAllStringFunc(s, func(m string) string { return x.fix(x.re.FindStringSubmatch(m)) })
			}
			return []byte(showEscapes.Replace(s))
		}
	}
	rw := mk(true)
	g.Names = mk(false)
	if m != nil {
		g.Domain = strings.ToLower(string(rw(m[0][len("domain:"):])))
		g.Domain = strings.TrimSpace(g.Domain)
	}
	if ad := reADDomain.FindSubmatch(worldText); ad != nil {
		g.AD = strings.ToLower(string(rw(ad[1])))
	}
	z := zoneName(o.DNSZone, g.Domain)
	if o.ADLocal && g.AD != "" {
		z = strings.ToLower(g.Brand) + ".local"
	}
	if z != "" && z != g.AD {
		if !o.ADLocal && (g.Domain == "" || g.AD == "" || !strings.HasSuffix(z, "."+g.Domain) || !reZone.MatchString(z)) {
			return nil, nil, fmt.Errorf("-dns-zone %s: must be a subdomain of the company's domain %s (e.g. corp.%s, or just corp): a parent of your own would show whose tarpit this is to anyone who looks it up", o.DNSZone, g.Domain, g.Domain)
		}
		dn := func(d string) string { return "DC=" + strings.ReplaceAll(d, ".", ",DC=") }
		old, oldDN, to, toDN := regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(g.AD)+`\b`), regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(dn(g.AD))+`\b`), z, dn(z)
		g.AD = z
		zone := func(inner func([]byte) []byte) func([]byte) []byte {
			return func(b []byte) []byte {
				b = old.ReplaceAllFunc(inner(b), func(m []byte) []byte { return []byte(likeCase(string(m), to)) })
				return oldDN.ReplaceAllFunc(b, func(m []byte) []byte { return []byte(toDN) })
			}
		}
		rw, g.Names = zone(rw), zone(g.Names)
	}
	return rw, g, nil
}

// zoneName is -dns-zone's value as a name. Labels are relative to the company's domain (corp, or
// corp.uk-west), since the domain is not known before the deployment's seed is made; a name already
// in the domain stays; one naming the company under another suffix (the domain before -domain-tld
// changed it) takes the domain's. Only a name ending in a dot is taken as written, and refused if
// it is not in the domain.
func zoneName(v, domain string) string {
	z := strings.ToLower(strings.TrimSpace(v))
	if z == "" || domain == "" || strings.HasSuffix(z, ".") || z == domain || strings.HasSuffix(z, "."+domain) {
		return strings.TrimSuffix(z, ".")
	}
	label, _, _ := strings.Cut(domain, ".")
	if i := strings.Index("."+z+".", "."+label+"."); i >= 0 {
		z = strings.TrimSuffix(z[:i], ".")
	}
	if z == "" {
		return domain
	}
	return z + "." + domain
}

var reZone = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]+(\.[a-z0-9-]+)*$`)

func anyCase(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + regexp.QuoteMeta(s)) }

// likeCase writes to in the case pattern of from: UPPER, lower, or Title.
func likeCase(from, to string) string {
	switch {
	case strings.ToUpper(from) == from && strings.ToLower(from) != from:
		return strings.ToUpper(to)
	case strings.ToLower(from) == from:
		return strings.ToLower(to)
	}
	r := []rune(strings.ToLower(to))
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

// digits is n decimal digits from b, the first not 0.
func digits(b []byte, n int) string {
	v := binary.BigEndian.Uint64(b)
	s := strconv.FormatUint(v, 10)
	for len(s) < n {
		s += s
	}
	s = s[:n]
	if s[0] == '0' {
		s = "7" + s[1:]
	}
	return s
}

// newNet moves the prefix's last octet within its private range, clear of the others taken and of
// k3s's own 10.42/10.43.
func newNet(prefix string, rng *mrand.Rand, taken map[string]string) (string, error) {
	p := strings.Split(strings.TrimSuffix(prefix, "."), ".")
	if len(p) < 2 || len(p) > 3 {
		return "", fmt.Errorf("identity: net %q is not like 10.20. or 192.168.5.", prefix)
	}
	lo, hi := 1, 254
	switch {
	case p[0] == "172" && len(p) == 2:
		lo, hi = 16, 31
	case p[0] == "192" && len(p) == 2:
		return "", fmt.Errorf("identity: net %q: give 192.168 prefixes with three octets", prefix)
	}
	in := func(s string) bool {
		for _, v := range taken {
			if v == s {
				return true
			}
		}
		return false
	}
	for {
		o := lo + rng.IntN(hi-lo+1)
		if p[0] == "10" && len(p) == 2 && (o == 42 || o == 43) {
			continue
		}
		q := slices.Clone(p)
		q[len(q)-1] = strconv.Itoa(o)
		if s := strings.Join(q, ".") + "."; s != prefix && !in(s) {
			return s, nil
		}
	}
}

// hideEscapes turns the \n, \r and \t escapes of quoted YAML into \x01-wrapped placeholders, so a
// word right after one ("\nCUS-104417") starts at a word boundary. An escaped backslash stays as is.
func hideEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if c := s[i+1]; c == 'n' || c == 'r' || c == 't' {
				b.WriteString("\x01" + string(c) + "\x01")
			} else {
				b.WriteString(s[i : i+2])
			}
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var showEscapes = strings.NewReplacer("\x01n\x01", `\n`, "\x01r\x01", `\r`, "\x01t\x01", `\t`)

// jitter moves what a persona fixes per host (process IDs, uptime, memory) by seeded amounts, so
// a deployment does not show the persona's own numbers. Each host's processes shift together,
// keeping parents, sockets and pid files in step.
func (w *World) jitter() {
	s := w.salt()
	if !s.Active() {
		return
	}
	for _, h := range w.WinHosts {
		k := s.Key("jitter\x00" + strings.ToLower(h.Hostname))
		d := 4 * s.Offset(h.Hostname, 256) // with the base processes (winshell.Fill), so they keep their order
		for i := range h.Procs {
			h.Procs[i].PID += d
			if m := h.Procs[i].MemK; m > 0 {
				h.Procs[i].MemK = m * (90 + int(k[2+i%28])%21) / 100
			}
		}
		for i := range h.Listen {
			if h.Listen[i].PID > 4 {
				h.Listen[i].PID += d
			}
		}
		for i := range h.Services {
			h.Services[i].PID += d
		}
		h.UptimeD += int(k[30] % 30)
	}
	for _, h := range w.Hosts {
		d := s.Offset(h.Hostname, 400) // as the base processes (shell.Fill)
		own := map[int]int{}
		for _, p := range h.Procs {
			own[p.PID] = p.PID + d
		}
		for i := range h.Procs {
			h.Procs[i].PID = own[h.Procs[i].PID]
			if n, ok := own[h.Procs[i].PPID]; ok {
				h.Procs[i].PPID = n
			}
		}
		for i := range h.Listen {
			if n, ok := own[h.Listen[i].PID]; ok {
				h.Listen[i].PID = n
			}
		}
		for f, c := range h.Files {
			first, rest, _ := strings.Cut(c, "\n")
			if n, err := strconv.Atoi(first); err == nil && strings.HasSuffix(f, ".pid") && own[n] != 0 {
				h.Files[f] = strconv.Itoa(own[n]) + "\n" + rest
			}
		}
		for k, v := range h.Env { // a service's parent pids (PG_GRANDPARENT_PID) sit with the processes they started
			if n, err := strconv.Atoi(v); err == nil && strings.HasSuffix(k, "_PID") {
				h.Env[k] = strconv.Itoa(n + d)
			}
		}
	}
}

// segCase gives a pool name the original segment's case when that was all lower or all upper (an
// attacker's /BACKUPS/ request), else the pool's own: PaymentStatus, Styles, css.
func segCase(from, to string) string {
	switch {
	case strings.ToLower(from) == from:
		return strings.ToLower(to)
	case strings.ToUpper(from) == from:
		return strings.ToUpper(to)
	}
	return to
}

var (
	reURLPath = regexp.MustCompile(`(?:/|%2[fF])[\w.-]+(?:(?:/|%2[fF])[\w.-]*)*`)
	rePage    = regexp.MustCompile(`(?i)\b[\w-]+\.aspx`)
	reWebNS   = regexp.MustCompile(`\.Web((?:\.[A-Za-z]\w*)+)`)
	reASPCls  = regexp.MustCompile(`\bASP\.(\w+)_aspx\b`) // the class ASP.NET compiles a page's markup into
	reSep     = regexp.MustCompile(`/|%2[fF]|\\{1,2}`)
)

// renamePaths renames the site's own path segments in s: in URL paths from the site root (a path
// whose first segment is not the site's, like /run/kyc or /var/backups, is left alone), in paths
// under the site's folder on disk, in bare page names (Track.aspx.cs) and in code-behind class names.
func renamePaths(s string, m map[string]string, root *regexp.Regexp) string {
	if len(m) == 0 {
		return s
	}
	walk := func(p string) string { // renames the leading run of the site's own segments
		seps := reSep.FindAllStringIndex(p, -1)
		var b strings.Builder
		last := 0
		for i, sp := range seps {
			end := len(p)
			if i+1 < len(seps) {
				end = seps[i+1][0]
			}
			seg := p[sp[1]:end]
			to, ok := m[strings.ToLower(seg)]
			if !ok {
				break
			}
			b.WriteString(p[last:sp[1]] + segCase(seg, to))
			last = end
		}
		return b.String() + p[last:]
	}
	var out strings.Builder
	last := 0
	for _, ix := range reURLPath.FindAllStringIndex(s, -1) {
		if ix[0] > 0 {
			if c := s[ix[0]-1]; c != '.' && c != '~' && (c == '_' || c == '-' || c == '%' || c == ':' || c == '\\' || c == '/' ||
				c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				continue
			}
		}
		out.WriteString(s[last:ix[0]] + walk(s[ix[0]:ix[1]]))
		last = ix[1]
	}
	s = out.String() + s[last:]
	if root != nil {
		s = root.ReplaceAllStringFunc(s, func(x string) string {
			i := root.FindStringSubmatchIndex(x)
			return x[:i[2]] + walk(x[i[2]:])
		})
	}
	s = rePage.ReplaceAllStringFunc(s, func(x string) string {
		if to, ok := m[strings.ToLower(x)]; ok {
			return segCase(x, to)
		}
		return x
	})
	s = reASPCls.ReplaceAllStringFunc(s, func(x string) string {
		if to, ok := m[strings.ToLower(x[4:len(x)-5])+".aspx"]; ok {
			return "ASP." + strings.ToLower(strings.TrimSuffix(to, ".aspx")) + "_aspx"
		}
		return x
	})
	return reWebNS.ReplaceAllStringFunc(s, func(x string) string {
		parts := strings.Split(x, ".")
		for i, p := range parts {
			for k, to := range m {
				if strings.EqualFold(strings.TrimSuffix(k, ".aspx"), p) {
					parts[i] = strings.ToUpper(to[:1]) + strings.TrimSuffix(to[1:], ".aspx")
				}
			}
		}
		return strings.Join(parts, ".")
	})
}
