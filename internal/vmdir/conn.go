package vmdir

import (
	"bytes"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/proto"
)

// Texts vmdir puts in diagnosticMessage, from Lightwave's source (middle-layer/bind.c, add.c,
// include/vmacl.h). The two SASL ones are in the lab recordings; vCenter's closed build may word the
// others differently.
const (
	diagStepFailed  = "(%d)(SASL step failed.)"
	diagStartFailed = "(%d)(SASL start failed.)"
	diagBadMech     = "Invalid or unsupported sasl mechanism"
	diagBadState    = "(Invalid sasl mechanism or state.)"
	diagSimple      = "Simple bind not allowed"
	diagNotBound    = "Not bind/authenticate yet"
	diagDenied      = "Insufficient access, access denied"
)

// Result codes (RFC 4511).
const (
	codeSuccess      = 0
	codeProtocol     = 2
	codeSizeLimit    = 4
	codeAuthMethod   = 7
	codeInProgress   = 14
	codeNoSuchObject = 32
	codeInvalidCreds = 49
	codeAccess       = 50
	codeUnwilling    = 53
	codeNonLeaf      = 66
	codeExists       = 68
	codeOther        = 80
)

// Secrets are a session's own values, from the core.
type Secrets interface {
	// Password is the account's password in this session.
	Password(upn string) string
	// Salt is the account's SRP salt: fixed for the account, as a stored verifier's is.
	Salt(upn string) []byte
	// Value expands a placeholder of the directory (${sts-key}, ${sts-chain}, ${krb}) on entry e.
	Value(kind string, e *Entry) [][]byte
	// Check reports whether password is the account's (a simple bind over LDAPS).
	Check(upn, password string) bool
}

// Config is what the plug-in says of its vmdir.
type Config struct {
	Group   Group
	Patched bool // a fixed build: a failed bind leaves nothing on the connection
	// ServerB makes the step-1 reply's B for verifier v; nil draws a fresh one (tests pin it).
	ServerB func(v *big.Int) []byte
	Now     func() time.Time
}

// Conn is one LDAP connection's state.
type Conn struct {
	D     *Dir
	Cfg   *Config
	LDAPS bool
	// S and Sec are the session's, set before each message (a merge can change the session).
	S   *Session
	Sec Secrets

	srp     *srpState // a SASL SRP exchange past its first step
	who     string    // DN whose token the connection holds; "" anonymous
	planted bool      // who came from a failed bind (the bug)
}

type srpState struct {
	mech string
	dn   string
	upn  string
}

// Cred is a password the session set on an account.
type Cred struct{ UPN, Password string }

// Result is what one message did.
type Result struct {
	Out   []byte // the replies, in order
	Close bool
	// Class is how far it went: probe, exploit (an operation on a planted token), create (an entry
	// added), command (another write), secrets (a search that returned secrets), discover (dumps,
	// group and tenant enumeration).
	Class string
	Ev    map[string]any // telemetry fields; never a password
	Set   []Cred         // passwords set by this message
}

// Who is the DN whose token the connection holds and whether a failed bind planted it.
func (c *Conn) Who() (string, bool) { return c.who, c.planted }

// Handle answers one message. The caller holds c.S.
func (c *Conn) Handle(m *proto.LDAPMsg) Result {
	r := Result{Class: "probe", Ev: map[string]any{"op": m.Op, "id": m.ID}}
	res := func(code int, matched, diag string, extra []byte) {
		r.Out = append(r.Out, proto.LDAPResult(m.ID, m.ReplyTag, byte(code), []byte(matched), []byte(diag), extra, nil)...)
		r.Ev["code"] = code
	}
	switch m.Op {
	case "unbind":
		r.Close = true
	case "abandon":
	case "bind":
		c.bind(m, &r, res)
	case "search":
		c.search(m, &r, res)
	case "write":
		c.write(m, &r, res)
	case "extended":
		r.Ev["oid"] = trunc(m.ExtOID, 128)
		res(codeProtocol, "", "", nil)
	default:
		r.Close = true
	}
	if c.who != "" {
		r.Ev["as"], r.Ev["planted"] = c.who, c.planted
	}
	return r
}

func (c *Conn) bind(m *proto.LDAPMsg, r *Result, res func(int, string, string, []byte)) {
	b := m.Bind
	r.Ev["auth"], r.Ev["name"] = b.Auth, trunc(b.Name, 256)
	if b.Auth != "sasl" {
		c.srp = nil
		if b.Auth != "simple" {
			res(codeAuthMethod, "", "", nil)
			return
		}
		c.who, c.planted = "", false // the connection is anonymous again, whatever follows
		switch {
		case b.Password != "" && !c.LDAPS:
			res(codeUnwilling, "", diagSimple, nil)
		case b.Name == "" && b.Password == "":
			res(codeSuccess, "", "", nil)
		default:
			e := c.D.lookup(c.S, Norm(b.Name))
			if e == nil || b.Password == "" || !c.Sec.Check(e.First("userPrincipalName"), b.Password) {
				res(codeInvalidCreds, "", "", nil)
				return
			}
			c.who, r.Ev["result"] = e.DN, "ok"
			r.Class = "discover" // a password that works here was taken from somewhere else in the world
			res(codeSuccess, "", "", nil)
		}
		return
	}
	r.Ev["mech"] = trunc(b.Mech, 64)
	fail := func(code int, diag string) {
		c.srp = nil
		res(code, "", fmt.Sprintf(diag, code), nil)
	}
	if !strings.EqualFold(b.Mech, "SRP") && !strings.EqualFold(b.Mech, "GSSAPI") {
		c.srp = nil
		res(codeAuthMethod, "", diagBadMech, nil)
		return
	}
	if c.srp == nil { // a new SASL session
		if strings.EqualFold(b.Mech, "GSSAPI") { // no Kerberos for vsphere.local reaches it from outside
			fail(codeInvalidCreds, diagStartFailed)
			return
		}
		if b.SRP == nil || b.SRP.Start == nil {
			fail(codeOther, diagStartFailed)
			return
		}
		u := b.SRP.Start.U
		r.Ev["claim"] = trunc(u, 256)
		e := c.D.ByUPN(c.S, u)
		if e == nil || e.Get("vmwSRPSecret") == nil {
			r.Ev["result"] = "no_user"
			fail(codeInvalidCreds, diagStartFailed)
			return
		}
		upn := e.First("userPrincipalName")
		salt := c.Sec.Salt(upn)
		v := c.Cfg.Group.Verifier(salt, upn, c.Sec.Password(upn))
		mk := c.Cfg.ServerB
		if mk == nil {
			mk = c.Cfg.Group.B
		}
		c.srp = &srpState{mech: b.Mech, dn: e.DN, upn: upn}
		r.Ev["result"] = "challenge"
		res(codeInProgress, "", "", proto.LDAPSASLCreds(c.Cfg.Group.Start(salt, mk(v))))
		return
	}
	st := c.srp
	r.Ev["claim"] = trunc(st.upn, 256)
	if !strings.EqualFold(st.mech, b.Mech) {
		c.srp = nil
		res(codeUnwilling, "", diagBadState, nil)
		return
	}
	if b.SRP == nil || b.SRP.Step == nil || new(big.Int).Mod(new(big.Int).SetBytes(b.SRP.Step.A), c.Cfg.Group.N).Sign() == 0 {
		fail(codeOther, diagStepFailed)
		return
	}
	// shortcut: the proof is never checked, so a client that knows the session's password fails as
	// a guesser does; check M1 (srp.c CalculateM1) if anyone cracks a verifier and tries it here.
	r.Ev["result"] = "bad_proof"
	r.Ev["m1_zero"] = len(bytes.Trim(b.SRP.Step.M1, "\x00")) == 0
	if !c.Cfg.Patched { // the bug: the failed bind's access info stays on the connection
		c.who, c.planted = st.dn, true
		r.Ev["result"] = "planted"
	}
	fail(codeInvalidCreds, diagStepFailed)
}

// operational attributes come back only when asked for by name, or by "+" (all operational) or "-"
// (everything, as vCenter's own dump tools ask).
var operational = map[string]bool{"createtimestamp": true, "modifytimestamp": true, "creatorsname": true, "modifiersname": true,
	"vmwsrpsecret": true, "ntsecuritydescriptor": true, "usnchanged": true, "usncreated": true, "memberof": true,
	"krbprincipalkey": true, "objectguid": true, "vmwstsprivatekey": true, "userpassword": true, "vmwstspassword": true, "vmwststenantkey": true}

// sensitive attributes are secrets: an administrator's token reads them by name (or "-"), "+" does not.
var sensitive = map[string]bool{"vmwsrpsecret": true, "krbprincipalkey": true, "vmwstsprivatekey": true, "userpassword": true,
	"ntsecuritydescriptor": true, "vmwstspassword": true, "vmwststenantkey": true}

// placeholder is a directory value the session's Secrets give: ${srp}, ${pwhash}, ${krb}, ${sts-key},
// ${sts-chain}, ${vmca}, ${tenant-key}, ${issued:REALM:USER}, ${aes:KIND} (KIND's value under the tenant key).
// Only the installed directory's own and setPassword's are expanded (Dir.trusted); one a client
// writes is its own text.
var placeholder = regexp.MustCompile(`^\$\{([a-z0-9:._@-]+)\}$`)

// pwhashTok and srpTok are the values setPassword stores: trusted by every Dir.
var pwhashTok, srpTok = []byte("${pwhash}"), []byte("${srp}")

func (c *Conn) admin() bool {
	return c.who != "" && c.D.InGroup(c.S, "cn=Administrators,cn=Builtin,"+c.D.Base, c.who)
}

func (c *Conn) search(m *proto.LDAPMsg, r *Result, res func(int, string, string, []byte)) {
	q := m.Search
	base := Norm(q.Base)
	r.Ev["base"], r.Ev["scope"], r.Ev["filter"], r.Ev["attrs"] = trunc(q.Base, 512), q.Scope, trunc(q.Filter.String(), 1024), q.Attrs
	if base == "" {
		if q.Scope == 0 && match(c.D.Root, q.Filter) {
			r.Out = append(r.Out, proto.LDAPEntry(m.ID, "", c.pick(c.D.Root, q, false))...)
		}
		res(codeSuccess, "", "", nil)
		return
	}
	if c.who == "" { // vmdir leaves out what an anonymous caller may not read: everything but the DSE
		r.Ev["entries"] = 0
		res(codeSuccess, "", "", nil)
		return
	}
	if c.planted {
		r.Class = "exploit"
	} else {
		r.Class = "discover"
	}
	if c.D.lookup(c.S, base) == nil {
		res(codeNoSuchObject, "", "", nil)
		return
	}
	admin := c.admin()
	n, secrets := 0, []string{}
	for _, e := range c.D.all(c.S) {
		en := Norm(e.DN)
		switch {
		case q.Scope == 0 && en != base, q.Scope == 1 && Parent(en) != base, q.Scope == 2 && !under(en, base):
			continue
		}
		e = c.withMemberOf(e, q)
		if !match(e, q.Filter) {
			continue
		}
		if q.SizeLimit > 0 && n >= q.SizeLimit {
			r.Ev["entries"] = n
			res(codeSizeLimit, "", "", nil)
			return
		}
		attrs := c.pick(e, q, admin)
		for _, a := range attrs {
			if sensitive[strings.ToLower(a.Name)] && len(a.Vals) > 0 {
				secrets = append(secrets, a.Name+" "+trunc(e.DN, 256))
			}
		}
		r.Out = append(r.Out, proto.LDAPEntry(m.ID, e.DN, attrs)...)
		n++
	}
	r.Ev["entries"] = n
	if len(secrets) > 0 {
		r.Ev["secrets"], r.Class = secrets, "secrets"
	} else if q.Scope == 2 && (base == c.D.Base || strings.Contains(base, "cn=services")) || q.Filter.String() != "(objectClass=*)" && strings.Contains(strings.ToLower(q.Filter.String()), "member") ||
		strings.Contains(base, "cn=tenants") || strings.Contains(base, "cn=identityproviders") {
		r.Class = "discover"
	}
	res(codeSuccess, "", "", nil)
}

// withMemberOf adds the computed memberOf when the search names it.
func (c *Conn) withMemberOf(e *Entry, q *proto.LDAPSearch) *Entry {
	want := false
	for _, a := range q.Attrs {
		want = want || strings.EqualFold(a, "memberOf") || a == "+"
	}
	if !want || e.Get("memberOf") != nil {
		return e
	}
	var of [][]byte
	for _, g := range c.D.all(c.S) {
		if g.has("member", e.DN) {
			of = append(of, []byte(g.DN))
		}
	}
	if of == nil {
		return e
	}
	x := e.clone()
	x.Attrs = append(x.Attrs, proto.LDAPAttr{Name: "memberOf", Vals: of})
	return x
}

// pick is the entry's attributes a search asked for, with the session's secrets in place.
func (c *Conn) pick(e *Entry, q *proto.LDAPSearch, admin bool) []proto.LDAPAttr {
	all, ops, every := len(q.Attrs) == 0, false, false
	named := map[string]bool{}
	for _, a := range q.Attrs {
		switch a {
		case "*":
			all = true
		case "+":
			ops = true
		case "-":
			every = true
		default:
			named[strings.ToLower(a)] = true
		}
	}
	var out []proto.LDAPAttr
	for _, a := range e.Attrs {
		l := strings.ToLower(a.Name)
		if sensitive[l] && !admin && e != c.D.Root {
			continue
		}
		if !named[l] && !every && !(operational[l] && ops && !sensitive[l]) && !(!operational[l] && all) {
			continue
		}
		var vals [][]byte
		for _, v := range a.Vals {
			if p := placeholder.FindSubmatch(v); p != nil && c.D.trusted(v) {
				vals = append(vals, c.Sec.Value(string(p[1]), e)...)
				continue
			}
			vals = append(vals, v)
		}
		if q.TypesOnly {
			vals = nil
		}
		out = append(out, proto.LDAPAttr{Name: a.Name, Vals: vals})
	}
	return out
}

// match evaluates a search filter on an entry.
func match(e *Entry, f *proto.LDAPFilter) bool {
	if f == nil {
		return true
	}
	switch f.Op {
	case "and":
		for _, x := range f.Subs {
			if !match(e, x) {
				return false
			}
		}
		return true
	case "or":
		for _, x := range f.Subs {
			if match(e, x) {
				return true
			}
		}
		return false
	case "not":
		return len(f.Subs) == 1 && !match(e, f.Subs[0])
	}
	a := e.Get(f.Attr)
	if a == nil {
		return false
	}
	if f.Op == "present" {
		return true
	}
	want := strings.ToLower(string(f.Value))
	for _, v := range a.Vals {
		got := strings.ToLower(string(v))
		switch f.Op {
		case "eq", "approx":
			if got == want || strings.EqualFold(f.Attr, "member") && Norm(got) == Norm(want) {
				return true
			}
		case "ge", "le":
			gi, e1 := strconv.ParseInt(got, 10, 64)
			wi, e2 := strconv.ParseInt(want, 10, 64)
			cmp := strings.Compare(got, want)
			if e1 == nil && e2 == nil {
				cmp = big.NewInt(gi).Cmp(big.NewInt(wi))
			}
			if f.Op == "ge" && cmp >= 0 || f.Op == "le" && cmp <= 0 {
				return true
			}
		case "sub":
			if !strings.HasPrefix(got, strings.ToLower(string(f.Initial))) {
				continue
			}
			rest := got[len(f.Initial):]
			ok := true
			for _, x := range f.Any {
				i := strings.Index(rest, strings.ToLower(string(x)))
				if i < 0 {
					ok = false
					break
				}
				rest = rest[i+len(x):]
			}
			if ok && strings.HasSuffix(rest, strings.ToLower(string(f.Final))) {
				return true
			}
		}
	}
	return false
}

func (c *Conn) write(m *proto.LDAPMsg, r *Result, res func(int, string, string, []byte)) {
	dn := Norm(m.DN)
	r.Ev["write"], r.Ev["dn"] = m.Write, trunc(m.DN, 512)
	switch {
	case c.who == "":
		res(codeAccess, "", diagNotBound, nil)
		return
	case !c.admin():
		res(codeAccess, "", diagDenied, nil)
		return
	}
	r.Class = "command"
	if m.Write == "add" {
		r.Class = "create"
	}
	now := c.Cfg.Now
	if now == nil {
		now = time.Now
	}
	stamp := now().UTC().Format("20060102150405.0Z")
	switch m.Write {
	case "add":
		switch p := Parent(dn); {
		case dn == "" || c.D.lookup(c.S, dn) != nil:
			res(codeExists, "", "", nil)
			return
		case p == "" || c.D.lookup(c.S, p) == nil:
			res(codeNoSuchObject, "", "", nil)
			return
		case len(c.S.added) >= maxAdded:
			res(codeUnwilling, "", "", nil)
			return
		}
		e := &Entry{DN: m.DN}
		var set []Cred
		for _, a := range m.Attrs {
			if strings.EqualFold(a.Name, "userPassword") {
				continue
			}
			if x := e.Get(a.Name); x != nil {
				x.Vals = append(x.Vals, a.Vals...)
			} else {
				e.Attrs = append(e.Attrs, proto.LDAPAttr{Name: a.Name, Vals: a.Vals})
			}
		}
		e.Attrs = append(e.Attrs, proto.LDAPAttr{Name: "creatorsName", Vals: [][]byte{[]byte(c.who)}}, proto.LDAPAttr{Name: "modifiersName", Vals: [][]byte{[]byte(c.who)}},
			proto.LDAPAttr{Name: "createTimeStamp", Vals: [][]byte{[]byte(stamp)}}, proto.LDAPAttr{Name: "modifyTimeStamp", Vals: [][]byte{[]byte(stamp)}})
		for _, a := range m.Attrs {
			if strings.EqualFold(a.Name, "userPassword") && len(a.Vals) > 0 {
				set = c.setPassword(e, string(a.Vals[0]), set)
			}
		}
		if !c.S.keep(dn, e) {
			res(codeUnwilling, "", "", nil)
			return
		}
		c.record(set, r)
		if _, installed := c.D.idx[dn]; !installed && !slices.Contains(c.S.added, dn) {
			c.S.added = append(c.S.added, dn)
		}
		r.Ev["objectclass"] = e.First("objectClass")
	case "modify":
		cur := c.D.lookup(c.S, dn)
		if cur == nil {
			res(codeNoSuchObject, "", "", nil)
			return
		}
		e := cur.clone()
		var changed []string
		var set []Cred
		for _, ch := range m.Changes {
			changed = append(changed, []string{"add", "delete", "replace"}[min(max(ch.Op, 0), 2)]+" "+ch.Attr.Name)
			if strings.EqualFold(ch.Attr.Name, "userPassword") {
				if ch.Op != 1 && len(ch.Attr.Vals) > 0 {
					set = c.setPassword(e, string(ch.Attr.Vals[0]), set)
				}
				continue
			}
			x := e.Get(ch.Attr.Name)
			switch ch.Op {
			case 0:
				if x == nil {
					e.Attrs = append(e.Attrs, proto.LDAPAttr{Name: ch.Attr.Name})
					x = &e.Attrs[len(e.Attrs)-1]
				}
				x.Vals = append(x.Vals, ch.Attr.Vals...)
			case 1:
				if x != nil {
					keep := x.Vals[:0:0]
					for _, v := range x.Vals {
						drop := len(ch.Attr.Vals) == 0
						for _, d := range ch.Attr.Vals {
							drop = drop || Norm(string(v)) == Norm(string(d))
						}
						if !drop {
							keep = append(keep, v)
						}
					}
					x.Vals = keep
				}
			case 2:
				if x == nil {
					e.Attrs = append(e.Attrs, proto.LDAPAttr{Name: ch.Attr.Name})
					x = &e.Attrs[len(e.Attrs)-1]
				}
				x.Vals = ch.Attr.Vals
			}
		}
		e.Attrs = dropEmpty(e.Attrs)
		if x := e.Get("modifiersName"); x != nil {
			x.Vals = [][]byte{[]byte(c.who)}
		}
		if !c.S.keep(dn, e) {
			res(codeUnwilling, "", "", nil)
			return
		}
		c.record(set, r)
		r.Ev["changes"] = changed
		if strings.HasPrefix(dn, "cn=administrators,") {
			r.Ev["admins"] = true
		}
	case "delete":
		if c.D.lookup(c.S, dn) == nil {
			res(codeNoSuchObject, "", "", nil)
			return
		}
		for _, e := range c.D.all(c.S) {
			if Parent(Norm(e.DN)) == dn {
				res(codeNonLeaf, "", "", nil)
				return
			}
		}
		c.S.keep(dn, nil)
	default: // moddn, compare
		res(codeUnwilling, "", "", nil)
		return
	}
	res(codeSuccess, "", "", nil)
}

// setPassword gives e the hash and SRP secret vmdir computes from a password the session set, and
// adds the password to set; record keeps it once the write is accepted.
func (c *Conn) setPassword(e *Entry, pw string, set []Cred) []Cred {
	upn := e.First("userPrincipalName")
	if upn == "" {
		return set
	}
	for _, a := range []proto.LDAPAttr{{Name: "userPassword", Vals: [][]byte{pwhashTok}}, {Name: "vmwSRPSecret", Vals: [][]byte{srpTok}}} {
		if x := e.Get(a.Name); x == nil {
			e.Attrs = append(e.Attrs, a)
		} else if !slices.ContainsFunc(x.Vals, c.D.trusted) { // a client's own text there gives way to the computed value
			x.Vals = a.Vals
		}
	}
	return append(set, Cred{UPN: strings.ToLower(upn), Password: pw})
}

func (c *Conn) record(set []Cred, r *Result) {
	for _, cr := range set {
		c.S.Passwords[cr.UPN] = cr.Password
		r.Set = append(r.Set, cr)
	}
}

func dropEmpty(as []proto.LDAPAttr) []proto.LDAPAttr {
	out := as[:0]
	for _, a := range as {
		if len(a.Vals) > 0 {
			out = append(out, a)
		}
	}
	return out
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// SRPSecret is vmwSRPSecret for an account in a session: its verifier, with its fixed salt.
func (c *Config) SRPSecret(sec Secrets, upn string) []byte {
	salt := sec.Salt(upn)
	return Secret(c.Group.Verifier(salt, upn, sec.Password(upn)), salt)
}
