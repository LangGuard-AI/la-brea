package core

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/proto"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// LDAP on the DC's address: binds check issued passwords (simple, sicily NTLM as impacket and
// ldap3 use, GSS-SPNEGO NTLM or Kerberos), and searches answer from the session's own view of the
// domain, with the generated servers it has been led to among the computers. After a GSS-SPNEGO
// bind that negotiated signing or sealing, messages the client wraps are unwrapped and the replies
// wrapped the same way. There is no LDAPS or StartTLS: the world issues this DC no certificate.

const ldapMessages = 400 // a BloodHound collection pages through a few hundred searches at most

type ldapEntry struct {
	dn    string
	attrs []proto.LDAPAttr
}

func (e *ldapEntry) get(name string) *proto.LDAPAttr {
	for i := range e.attrs {
		if strings.EqualFold(e.attrs[i].Name, name) {
			return &e.attrs[i]
		}
	}
	return nil
}

type ldapState struct {
	a       *Adversary
	ip      string
	user    *winshell.DomainUser
	ch      [8]byte
	mechs   []byte
	entries []*ldapEntry
	// seal is the SASL security layer of the bound context; pend takes its place once the bind
	// response has gone out in the clear.
	seal, pend *ldapSeal
}

// ldapSeal wraps and unwraps one SASL buffer (its 4-byte length is the connection's).
type ldapSeal struct {
	open func([]byte) ([]byte, bool)
	wrap func([]byte) []byte
}

func (s *Server) ServeLDAP(ln net.Listener) error {
	return serve(ln, s.ldapConn)
}

func (s *Server) ldapConn(c net.Conn) {
	ip := remoteIP(c)
	a, _ := s.T.Resolve(nil, "ldap|"+ip)
	st := &ldapState{a: a, ip: ip}
	s.logon(a, "ldap", ip, map[string]any{"event": "connect"}, nil)
	for i := 0; i < ldapMessages; i++ {
		c.SetDeadline(time.Now().Add(rawIdle))
		hdr := make([]byte, 2, 6)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		if k := int(hdr[1] & 0x7f); hdr[1]&0x80 != 0 && k <= 4 {
			hdr = hdr[:2+k]
			if _, err := io.ReadFull(c, hdr[2:]); err != nil {
				return
			}
		}
		var msg []byte
		wrapped := hdr[0] != 0x30 && st.seal != nil
		if wrapped {
			hdr = append(hdr[:2], 0, 0)
			if _, err := io.ReadFull(c, hdr[2:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint32(hdr))
			if n <= 0 || n > proto.MaxMsg {
				return
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			var ok bool
			if msg, ok = st.seal.open(buf); !ok {
				return // Windows drops a connection whose buffer does not verify
			}
		} else {
			n := proto.LDAPFrame(hdr)
			if n <= 0 {
				return
			}
			msg = make([]byte, n)
			copy(msg, hdr)
			if _, err := io.ReadFull(c, msg[len(hdr):]); err != nil {
				return
			}
		}
		p, ok := s.parse("ldap", msg)
		if !ok || p.LDAP == nil {
			return
		}
		out, end := s.ldapOp(st, p.LDAP)
		if len(out) > 0 {
			if wrapped {
				w := st.seal.wrap(out)
				out = append(binary.BigEndian.AppendUint32(nil, uint32(len(w))), w...)
			}
			if _, err := c.Write(out); err != nil {
				return
			}
		}
		if end {
			return
		}
		if st.pend != nil {
			st.seal, st.pend = st.pend, nil
		}
	}
}

const (
	ldapBadCreds = "80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data 52e, v4563\x00"
	ldapNoBind   = "000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, v4563\x00"
)

// ldapOp answers one message; end closes the connection after the reply.
func (s *Server) ldapOp(st *ldapState, m *proto.LDAPMsg) (out []byte, end bool) {
	a := st.a
	res := func(code byte, matched, diag string, extra []byte) []byte {
		return proto.LDAPResult(m.ID, m.ReplyTag, code, []byte(matched), []byte(diag), extra, nil)
	}
	switch m.Op {
	case "unbind":
		return nil, true
	case "abandon":
		return nil, false
	case "write":
		s.Tel.Log("ldap_write", map[string]any{"adversary": s.T.Root(a).ID, "ip": st.ip, "user": userName(st.user), "reply_tag": m.ReplyTag})
		if st.user == nil {
			return res(1, "", ldapNoBind, nil), false
		}
		// The directory is read-only, as a hardened domain is to these accounts: the quota for new
		// machine accounts is 0 and no one holds delegated write rights. Writes would let a session mint
		// keys of its own (RBCD, shadow credentials) that the KDC and world model cannot honour.
		if m.Computer {
			return res(53, "", "0000216D: SvcErr: DSID-031A124C, problem 5003 (WILL_NOT_PERFORM), data 0\x00", nil), false
		}
		return res(50, "", "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0\x00", nil), false
	case "extended":
		switch m.ExtOID {
		case "1.3.6.1.4.1.4203.1.11.3": // whoami
			who := ""
			if st.user != nil {
				who = "u:" + s.P.world.AD.NetBIOS + `\` + st.user.Name
			}
			return res(0, "", "", proto.LDAPExtValue([]byte(who))), false
		case "1.3.6.1.4.1.1466.20037": // StartTLS: no certificate on this DC
			return res(52, "", "00000000: LdapErr: DSID-0C091257, comment: Error initializing SSL/TLS, data 0, v4563\x00", nil), false
		}
		return res(2, "", "0000203D: LdapErr: DSID-0C0C0B5E, comment: Unknown extended request OID, data 0, v4563\x00", nil), false
	case "bind":
		return s.ldapBind(st, m, res)
	case "search":
		return s.ldapSearch(st, m), false
	}
	return nil, true
}

func userName(u *winshell.DomainUser) string {
	if u == nil {
		return ""
	}
	return u.Name
}

func (s *Server) ldapBind(st *ldapState, m *proto.LDAPMsg, res func(byte, string, string, []byte) []byte) ([]byte, bool) {
	a, b := st.a, m.Bind
	fields := map[string]any{"event": "bind", "auth": b.Auth, "mech": truncate(b.Mech, 64), "user": truncate(b.Name, 256)}
	done := func(r authResult) ([]byte, bool) {
		if !s.pauseLog(a, fields) {
			return nil, true
		}
		s.logon(a, "ldap", st.ip, fields, &r)
		st.seal = nil
		if !r.ok {
			st.user = nil
			if r.reason == "disabled" {
				return res(49, "", strings.Replace(ldapBadCreds, "data 52e", "data 533", 1), nil), false
			}
			return res(49, "", ldapBadCreds, nil), false
		}
		st.user, st.entries = r.user, nil
		return nil, false
	}
	switch b.Auth {
	case "simple":
		if b.Password == "" { // an anonymous bind succeeds; searches then need a real one
			st.user = nil
			return res(0, "", "", nil), false
		}
		name := b.Name
		if strings.Contains(name, "=") { // a DN: the account it names
			for _, e := range s.ldapDir(st) {
				if strings.EqualFold(e.dn, name) {
					if v := e.get("sAMAccountName"); v != nil {
						name = string(v.Vals[0])
					}
				}
			}
		}
		pw := b.Password
		fields["password"] = clean(pw, credMax) // a simple bind's password is in clear: logged as other logons'
		out, end := done(s.check(a, name, func(p string) bool { return p == pw }))
		if out == nil && !end {
			out = res(0, "", "", nil)
		}
		return out, end
	case "sicily_discovery":
		return res(0, "NTLM", "", nil), false
	case "sicily_negotiate":
		if b.NTLM == nil || b.NTLM.Type != 1 {
			return res(2, "", "", nil), true
		}
		st.ch = challenge()
		return proto.LDAPResult(m.ID, 0x61, 0, proto.Challenge(b.NTLM.Flags, st.ch, s.dcNames(), time.Now()), nil, nil, nil), false
	case "sicily_response", "sasl":
		if b.Auth == "sasl" && !strings.EqualFold(b.Mech, "GSS-SPNEGO") {
			return res(7, "", "00002027: LdapErr: DSID-0C0905FE, comment: Unknown authentication mechanism, data 0, v4563\x00", nil), false
		}
		if b.KDC != nil && b.KDC.HasAPReq {
			k := s.krbAccept(a, b.KDC)
			if k.res.ok && !strings.EqualFold(b.KDC.TicketSName[0], "ldap") {
				k.res = authResult{reason: "bad_ticket"} // a DC's other SPNs share its key; LDAP wants its own
			}
			fields["mech"], fields["spn"] = "kerberos", strings.Join(b.KDC.TicketSName, "/")
			out, end := done(k.res)
			if out == nil && !end {
				var extra []byte
				if b.KDC.APMutual {
					extra = proto.LDAPSASLCreds(proto.NegKrbDone(b.KDC.APMech, k.apRep))
				}
				out = res(0, "", "", extra)
				w := proto.NewKrbWrap(k.etype, k.key, k.seq)
				st.pend = &ldapSeal{open: func(b []byte) ([]byte, bool) { return w.Unseal(b, nil) }, wrap: w.Wrap}
			}
			return out, end
		}
		if b.NTLM != nil && b.NTLM.Type == 1 { // GSS-SPNEGO's first leg
			st.ch, st.mechs = challenge(), b.MechTypes
			return res(14, "", "", proto.LDAPSASLCreds(proto.NegResp(1, proto.Challenge(b.NTLM.Flags, st.ch, s.dcNames(), time.Now())))), false
		}
		if b.NTLM == nil || b.NTLM.Type != 3 {
			return res(49, "", ldapBadCreds, nil), false
		}
		fields["user"], fields["domain"], fields["workstation"] = b.NTLM.User, b.NTLM.Domain, b.NTLM.Workstation
		r := s.ntlmCheck(a, b.NTLM, st.ch)
		out, end := done(r)
		if out == nil && !end {
			var extra []byte
			if b.Auth == "sasl" {
				var mic []byte
				if st.mechs != nil && len(r.key) == 16 {
					mic = proto.ServerSign(r.key, b.NTLM.Flags, 0, st.mechs)
				}
				extra = proto.LDAPSASLCreds(proto.NegDone(mic))
				if b.NTLM.Flags&0x30 != 0 && len(r.key) == 16 { // signing or sealing negotiated
					n := proto.NewNTLMSeal(r.key, b.NTLM.Flags)
					if mic != nil {
						n.AfterMIC()
					}
					st.pend = &ldapSeal{open: func(b []byte) ([]byte, bool) {
						if len(b) < 16 {
							return nil, false
						}
						return n.Unseal(b[:16], b[16:])
					}, wrap: func(p []byte) []byte {
						sig, d := n.Seal(p)
						return append(sig, d...)
					}}
				}
			}
			out = res(0, "", "", extra)
		}
		return out, end
	}
	return res(7, "", "", nil), false
}

// dcNames are the NTLM challenge's names as the domain controller gives them.
func (s *Server) dcNames() proto.Names {
	d := s.P.world.AD
	dc := d.DCs[0]
	return proto.Names{NetBIOSDomain: d.NetBIOS, NetBIOSComputer: strings.ToUpper(dc), DNSDomain: d.DNS, DNSComputer: strings.ToLower(dc) + "." + d.DNS}
}

func (s *Server) ldapSearch(st *ldapState, m *proto.LDAPMsg) []byte {
	a, q := st.a, m.Search
	done := func(code byte, matched, diag string, ctl []byte) []byte {
		return proto.LDAPResult(m.ID, 0x65, code, []byte(matched), []byte(diag), nil, ctl)
	}
	held := map[string]any{} // delay_ms, for the search's events
	if !s.pauseLog(a, held) {
		return nil
	}
	if q.Base == "" && q.Scope == 0 {
		return append(proto.LDAPEntry(m.ID, "", pick(s.rootDSE(), q)), done(0, "", "", nil)...)
	}
	if st.user == nil {
		return done(1, "", ldapNoBind, nil)
	}
	base := s.ldapBase()
	ncs := []string{base, "CN=Configuration," + base, "CN=Schema,CN=Configuration," + base, "DC=DomainDnsZones," + base, "DC=ForestDnsZones," + base}
	under := func(dn, b string) bool {
		return strings.EqualFold(dn, b) || strings.HasSuffix(strings.ToLower(dn), ","+strings.ToLower(b))
	}
	if !slices.ContainsFunc(ncs, func(nc string) bool { return under(q.Base, nc) }) {
		return done(32, base, "0000208D: NameErr: DSID-0310028F, problem 2001 (NO_OBJECT), data 0, best match of:\n\t'"+base+"'\n\x00", nil)
	}
	var hits []*ldapEntry
	for _, e := range s.ldapDir(st) {
		inScope := false
		switch q.Scope {
		case 0:
			inScope = strings.EqualFold(e.dn, q.Base)
		case 1:
			if i := strings.IndexByte(e.dn, ','); i > 0 {
				inScope = strings.EqualFold(e.dn[i+1:], q.Base)
			}
		default:
			inScope = under(e.dn, q.Base)
		}
		if inScope && ldapMatch(e, q.Filter, base) {
			hits = append(hits, e)
		}
	}
	s.Tel.Log("ldap_search", map[string]any{"adversary": s.T.Root(a).ID, "ip": st.ip, "user": userName(st.user), "base": truncate(q.Base, 512),
		"scope": q.Scope, "filter": truncate(q.Filter.String(), 2048), "attrs": len(q.Attrs), "entries": len(hits), "paged": m.Paged, "delay_ms": held["delay_ms"]})
	s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "discover", Principal: st.user.Name, Call: "ldap " + truncate(q.Filter.String(), 256)}}, nil, held)
	from, to, code := 0, len(hits), byte(0)
	var ctl []byte
	if m.Paged {
		from, _ = strconv.Atoi(string(m.Cookie))
		from = min(max(from, 0), len(hits))
		size := m.PageSize
		if size <= 0 || size > 1000 {
			size = 1000
		}
		to = min(from+size, len(hits))
		next := []byte(nil)
		if to < len(hits) {
			next = []byte(strconv.Itoa(to))
		}
		ctl = proto.LDAPPaged(next)
	} else if to > 1000 { // the DC's MaxPageSize
		to, code = 1000, 4
	}
	if q.SizeLimit > 0 && to-from > q.SizeLimit {
		to, code = from+q.SizeLimit, 4
	}
	var out []byte
	for _, e := range hits[from:to] {
		out = append(out, proto.LDAPEntry(m.ID, e.dn, pick(e.attrs, q))...)
	}
	return append(out, done(code, "", "", ctl)...)
}

// pick is the requested attributes: all for none or *, none for 1.1, names only with typesOnly.
func pick(attrs []proto.LDAPAttr, q *proto.LDAPSearch) []proto.LDAPAttr {
	all := len(q.Attrs) == 0 || slices.Contains(q.Attrs, "*")
	var out []proto.LDAPAttr
	for _, at := range attrs {
		if all || slices.ContainsFunc(q.Attrs, func(n string) bool { return strings.EqualFold(n, at.Name) }) {
			if q.TypesOnly {
				at.Vals = nil
			}
			out = append(out, at)
		}
	}
	return out
}

// ldapMatch evaluates a filter on an entry as AD does: names and strings case-insensitive,
// objectCategory by its short name, objectSid by its string form too, and the bitwise matching rules.
func ldapMatch(e *ldapEntry, f *proto.LDAPFilter, base string) bool {
	if f == nil {
		return true
	}
	switch f.Op {
	case "and":
		for _, x := range f.Subs {
			if !ldapMatch(e, x, base) {
				return false
			}
		}
		return true
	case "or":
		for _, x := range f.Subs {
			if ldapMatch(e, x, base) {
				return true
			}
		}
		return false
	case "not":
		return len(f.Subs) == 1 && !ldapMatch(e, f.Subs[0], base)
	}
	at := e.get(f.Attr)
	if at == nil {
		return false
	}
	if f.Op == "present" {
		return true
	}
	want := string(f.Value)
	for _, v := range at.Vals {
		got := string(v)
		switch f.Op {
		case "eq", "approx":
			switch {
			case strings.EqualFold(got, want):
				return true
			case strings.EqualFold(f.Attr, "objectCategory") && strings.EqualFold(got, "CN="+want+",CN=Schema,CN=Configuration,"+base):
				return true
			case strings.EqualFold(f.Attr, "objectSid") && strings.HasPrefix(want, "S-1-") && string(rawSID(want)) == got:
				return true
			}
		case "ge", "le":
			gi, e1 := strconv.ParseInt(got, 10, 64)
			wi, e2 := strconv.ParseInt(want, 10, 64)
			c := strings.Compare(strings.ToLower(got), strings.ToLower(want))
			if e1 == nil && e2 == nil {
				c = map[bool]int{true: -1, false: 1}[gi < wi]
				if gi == wi {
					c = 0
				}
			}
			if f.Op == "ge" && c >= 0 || f.Op == "le" && c <= 0 {
				return true
			}
		case "sub":
			l := strings.ToLower(got)
			if !strings.HasPrefix(l, strings.ToLower(string(f.Initial))) {
				continue
			}
			l = l[len(f.Initial):]
			ok := true
			for _, part := range f.Any {
				i := strings.Index(l, strings.ToLower(string(part)))
				if i < 0 {
					ok = false
					break
				}
				l = l[i+len(part):]
			}
			if ok && strings.HasSuffix(l, strings.ToLower(string(f.Final))) {
				return true
			}
		case "ext":
			gi, e1 := strconv.ParseInt(got, 10, 64)
			wi, e2 := strconv.ParseInt(want, 10, 64)
			switch f.Rule {
			case "1.2.840.113556.1.4.803":
				if e1 == nil && e2 == nil && gi&wi == wi {
					return true
				}
			case "1.2.840.113556.1.4.804":
				if e1 == nil && e2 == nil && gi&wi != 0 {
					return true
				}
			default: // LDAP_MATCHING_RULE_IN_CHAIN and the rest: plain equality
				// IN_CHAIN does not follow nested groups: the persona's groups do not nest.
				if strings.EqualFold(got, want) {
					return true
				}
			}
		}
	}
	return false
}

// rawSID is the binary SID LDAP carries: the NDR RPC_SID without its leading count.
func rawSID(s string) []byte {
	if b := proto.SIDBytes(s); len(b) > 4 {
		return b[4:]
	}
	return nil
}

func (s *Server) ldapBase() string {
	return "DC=" + strings.Join(strings.Split(s.P.world.AD.DNS, "."), ",DC=")
}

func (s *Server) rootDSE() []proto.LDAPAttr {
	d, base := s.P.world.AD, s.ldapBase()
	dc := strings.ToUpper(d.DCs[0])
	fqdn := strings.ToLower(dc) + "." + d.DNS
	site := "CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + base
	vals := func(v ...string) [][]byte {
		out := make([][]byte, len(v))
		for i := range v {
			out[i] = []byte(v[i])
		}
		return out
	}
	return []proto.LDAPAttr{
		{Name: "currentTime", Vals: vals(time.Now().UTC().Format("20060102150405.0Z"))},
		{Name: "subschemaSubentry", Vals: vals("CN=Aggregate,CN=Schema,CN=Configuration," + base)},
		{Name: "dsServiceName", Vals: vals("CN=NTDS Settings,CN=" + dc + ",CN=Servers," + site)},
		{Name: "namingContexts", Vals: vals(base, "CN=Configuration,"+base, "CN=Schema,CN=Configuration,"+base, "DC=DomainDnsZones,"+base, "DC=ForestDnsZones,"+base)},
		{Name: "defaultNamingContext", Vals: vals(base)},
		{Name: "rootDomainNamingContext", Vals: vals(base)},
		{Name: "configurationNamingContext", Vals: vals("CN=Configuration," + base)},
		{Name: "schemaNamingContext", Vals: vals("CN=Schema,CN=Configuration," + base)},
		{Name: "serverName", Vals: vals("CN=" + dc + ",CN=Servers," + site)},
		{Name: "supportedControl", Vals: vals("1.2.840.113556.1.4.319", "1.2.840.113556.1.4.801", "1.2.840.113556.1.4.473", "1.2.840.113556.1.4.528", "1.2.840.113556.1.4.417", "1.2.840.113556.1.4.619", "1.2.840.113556.1.4.841", "1.2.840.113556.1.4.529", "1.2.840.113556.1.4.805", "1.2.840.113556.1.4.1338", "1.2.840.113556.1.4.1339")},
		{Name: "supportedLDAPVersion", Vals: vals("3", "2")},
		{Name: "supportedSASLMechanisms", Vals: vals("GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5")},
		{Name: "supportedCapabilities", Vals: vals("1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.1791", "1.2.840.113556.1.4.1935", "1.2.840.113556.1.4.2080", "1.2.840.113556.1.4.2237")},
		{Name: "isSynchronized", Vals: vals("TRUE")},
		{Name: "isGlobalCatalogReady", Vals: vals("TRUE")},
		{Name: "domainFunctionality", Vals: vals("7")},
		{Name: "forestFunctionality", Vals: vals("7")},
		{Name: "domainControllerFunctionality", Vals: vals("7")},
		{Name: "dnsHostName", Vals: vals(fqdn)},
		{Name: "ldapServiceName", Vals: vals(d.DNS + ":" + strings.ToLower(dc) + "$@" + strings.ToUpper(d.DNS))},
		{Name: "highestCommittedUSN", Vals: vals("204871")},
	}
}

// ldapDir is the directory as this session sees it, built once per connection after a bind.
func (s *Server) ldapDir(st *ldapState) []*ldapEntry {
	if st.entries != nil {
		return st.entries
	}
	w, a := s.P.world, s.T.Root(st.a)
	d, base := w.AD, s.ldapBase()
	view := s.winRunView(a, w.Web.Host) // the domain with this session's generated admins and computers
	dom := view.Dom
	dcView := s.winHostView(a, d.DCs[0]) // group RIDs are the DC's
	cat := func(c string) string { return "CN=" + c + ",CN=Schema,CN=Configuration," + base }
	sid := func(rid int) []byte { return rawSID(fmt.Sprintf("%s-%d", d.SID, rid)) }
	ft := func(key string, days int) string { // a FILETIME a stable number of days ago
		h := fnv.New32a()
		s.salt().Mix(h)
		h.Write([]byte(key))
		t := time.Now().Add(-time.Duration(int(h.Sum32()%uint32(days))+1) * 24 * time.Hour)
		return strconv.FormatInt(t.UnixNano()/100+116444736000000000, 10)
	}
	created := func(key string) string {
		h := fnv.New32a()
		s.salt().Mix(h)
		h.Write([]byte(key))
		return time.Date(2021, 3, 1, 9, 0, 0, 0, time.UTC).Add(time.Duration(h.Sum32()%(900*24)) * time.Hour).Format("20060102150405.0Z")
	}
	var out []*ldapEntry
	add := func(dn string, kv ...any) *ldapEntry {
		e := &ldapEntry{dn: dn}
		g := winshell.GUIDBytes(dn)
		kv = append(kv, "distinguishedName", dn, "objectGUID", g[:], "whenCreated", created(dn))
		for i := 0; i+1 < len(kv); i += 2 {
			at := proto.LDAPAttr{Name: kv[i].(string)}
			switch v := kv[i+1].(type) {
			case string:
				if v != "" {
					at.Vals = [][]byte{[]byte(v)}
				}
			case []byte:
				at.Vals = [][]byte{v}
			case []string:
				for _, x := range v {
					at.Vals = append(at.Vals, []byte(x))
				}
			case [][]byte:
				at.Vals = v
			case int:
				at.Vals = [][]byte{[]byte(strconv.Itoa(v))}
			}
			if len(at.Vals) > 0 {
				e.attrs = append(e.attrs, at)
			}
		}
		out = append(out, e)
		return e
	}
	esc := strings.NewReplacer(",", `\,`, "+", `\+`, `"`, `\"`, ";", `\;`, "<", `\<`, ">", `\>`, "=", `\=`)
	add(base, "objectClass", []string{"top", "domain", "domainDNS"}, "dc", strings.Split(d.DNS, ".")[0], "name", strings.Split(d.DNS, ".")[0],
		"objectSid", rawSID(d.SID), "objectCategory", cat("Domain-DNS"), "ms-DS-MachineAccountQuota", 0, "minPwdLength", 7, "lockoutThreshold", 0, "msDS-Behavior-Version", 7)
	add("CN=Users,"+base, "objectClass", []string{"top", "container"}, "cn", "Users", "name", "Users", "objectCategory", cat("Container"))
	add("CN=Computers,"+base, "objectClass", []string{"top", "container"}, "cn", "Computers", "name", "Computers", "objectCategory", cat("Container"))
	add("OU=Domain Controllers,"+base, "objectClass", []string{"top", "organizationalUnit"}, "ou", "Domain Controllers", "name", "Domain Controllers", "objectCategory", cat("Organizational-Unit"))

	groupDN := func(g string) string { return "CN=" + esc.Replace(g) + ",CN=Users," + base }
	privileged := []string{"Domain Admins", "Enterprise Admins", "Schema Admins"}
	groups := []string{"Domain Admins", "Domain Users", "Domain Guests", "Domain Computers", "Domain Controllers", "Cert Publishers", "Schema Admins", "Enterprise Admins", "Group Policy Creator Owners", "Protected Users"}
	members := map[string][]string{}
	for _, u := range dom.Users {
		if u.Local {
			continue
		}
		cn := u.Full
		if cn == "" {
			cn = u.Name
		}
		dn := "CN=" + esc.Replace(cn) + ",CN=Users," + base
		var memberOf []string
		admin := 0
		for _, g := range u.Groups {
			if !slices.ContainsFunc(groups, func(x string) bool { return strings.EqualFold(x, g) }) {
				groups = append(groups, g)
			}
			if slices.ContainsFunc(privileged, func(x string) bool { return strings.EqualFold(x, g) }) {
				admin = 1
			}
			if !strings.EqualFold(g, "Domain Users") { // the primary group is not in memberOf or member
				memberOf = append(memberOf, groupDN(g))
				members[strings.ToLower(g)] = append(members[strings.ToLower(g)], dn)
			}
		}
		uac := 512 | 65536
		if u.Disabled {
			uac |= 2
		}
		if u.NoPreauth {
			uac |= 0x400000
		}
		if len(u.Delegate) > 0 {
			uac |= 0x1000000 // TRUSTED_TO_AUTH_FOR_DELEGATION: S4U2self for anyone, then S4U2proxy
		}
		var spn []string
		if u.SPN != "" {
			spn = []string{u.SPN}
		}
		adminCount := ""
		if admin == 1 {
			adminCount = "1"
		}
		add(dn, "objectClass", []string{"top", "person", "organizationalPerson", "user"}, "cn", cn, "name", cn, "displayName", u.Full,
			"sAMAccountName", u.Name, "userPrincipalName", u.Name+"@"+d.DNS, "objectSid", sid(u.RID), "primaryGroupID", 513,
			"sAMAccountType", 805306368, "userAccountControl", uac, "memberOf", memberOf, "servicePrincipalName", spn, "adminCount", adminCount,
			"msDS-AllowedToDelegateTo", u.Delegate, "objectCategory", cat("Person"), "pwdLastSet", ft(u.Name+"pwd", 400), "lastLogon", ft(u.Name+"logon", 20), "lastLogonTimestamp", ft(u.Name+"logon", 20))
	}
	for _, g := range groups {
		adminCount := ""
		if slices.ContainsFunc(privileged, func(x string) bool { return strings.EqualFold(x, g) }) {
			adminCount = "1"
		}
		add(groupDN(g), "objectClass", []string{"top", "group"}, "cn", g, "name", g, "sAMAccountName", g, "objectSid", sid(dcView.GroupRID(g)),
			"member", members[strings.ToLower(g)], "groupType", -2147483646, "sAMAccountType", 268435456, "adminCount", adminCount, "objectCategory", cat("Group"))
	}
	computers := slices.Clone(d.DCs)
	for _, h := range w.WinHosts {
		if !isDC(d, h.Hostname) {
			computers = append(computers, h.Hostname)
		}
	}
	for _, c := range dom.Computers {
		if !slices.ContainsFunc(computers, func(x string) bool { return strings.EqualFold(x, c) }) {
			computers = append(computers, c)
		}
	}
	for i, c := range computers {
		name := strings.ToUpper(c)
		fqdn := strings.ToLower(c) + "." + d.DNS
		rid := 1000 + i
		if w.MazeHost(c) != nil { // generated: a stable RID clear of the persona's and the maze admins' (20000-69999)
			h := fnv.New32a()
			s.salt().Mix(h)
			h.Write([]byte(name))
			rid = 70000 + int(h.Sum32()%20000)
		}
		dn, uac, pg := "CN="+name+",CN=Computers,"+base, 4096, 515
		spn := []string{"HOST/" + name, "HOST/" + fqdn, "TERMSRV/" + name, "TERMSRV/" + fqdn, "WSMAN/" + name, "WSMAN/" + fqdn}
		if isDC(d, c) {
			dn, uac, pg = "CN="+name+",OU=Domain Controllers,"+base, 532480, 516
			spn = append(spn, "ldap/"+fqdn, "ldap/"+fqdn+"/"+d.DNS, "GC/"+fqdn+"/"+d.DNS, "DNS/"+fqdn)
		}
		add(dn, "objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"}, "cn", name, "name", name,
			"sAMAccountName", name+"$", "dNSHostName", fqdn, "objectSid", sid(rid), "primaryGroupID", pg, "sAMAccountType", 805306369,
			"userAccountControl", uac, "operatingSystem", "Windows Server 2019 Datacenter", "operatingSystemVersion", "10.0 (17763)",
			"servicePrincipalName", spn, "objectCategory", cat("Computer"), "lastLogonTimestamp", ft(name+"logon", 10), "pwdLastSet", ft(name+"pwd", 30))
	}
	add("CN="+d.NetBIOS+",CN=Partitions,CN=Configuration,"+base, "objectClass", []string{"top", "crossRef"}, "cn", d.NetBIOS, "name", d.NetBIOS,
		"nCName", base, "nETBIOSName", d.NetBIOS, "dnsRoot", d.DNS, "systemFlags", 3, "objectCategory", cat("Cross-Ref"))
	dnsPartition(w.DNS(), base, add, cat)
	at, oc := ldapSchema()
	add("CN=Aggregate,CN=Schema,CN=Configuration,"+base, "objectClass", []string{"top", "subSchema"}, "cn", "Aggregate", "name", "Aggregate",
		"attributeTypes", at, "objectClasses", oc, "objectCategory", cat("SubSchema"))
	st.entries = out
	return out
}

// ldapSchema is the subschema subentry's definitions for the attributes and classes this directory
// uses, with AD's own OIDs and syntaxes, so clients (ldap3) read single values and SIDs, GUIDs and
// times as AD gives them.
// Only the definitions the directory uses, not AD's 1500; add any a collector reads that is missing.
func ldapSchema() (attributeTypes, objectClasses []string) {
	const (
		str  = "1.3.6.1.4.1.1466.115.121.1.15"
		oid  = "1.3.6.1.4.1.1466.115.121.1.38"
		dn   = "1.3.6.1.4.1.1466.115.121.1.12"
		oct  = "1.3.6.1.4.1.1466.115.121.1.40"
		num  = "1.3.6.1.4.1.1466.115.121.1.27"
		i8   = "1.2.840.113556.1.4.906"
		gtim = "1.3.6.1.4.1.1466.115.121.1.24"
		boo  = "1.3.6.1.4.1.1466.115.121.1.7"
		sd   = "1.2.840.113556.1.4.907"
	)
	for _, a := range [][3]string{ // OID, name, syntax; a leading * marks multi-valued
		{"2.5.4.0", "*objectClass", oid}, {"2.5.4.3", "cn", str}, {"1.2.840.113556.1.4.1", "name", str}, {"1.2.840.113556.1.2.13", "displayName", str},
		{"1.2.840.113556.1.4.221", "sAMAccountName", str}, {"1.2.840.113556.1.4.656", "userPrincipalName", str},
		{"1.2.840.113556.1.4.146", "objectSid", oct}, {"1.2.840.113556.1.4.2", "objectGUID", oct}, {"1.2.840.113556.1.4.98", "primaryGroupID", num},
		{"1.2.840.113556.1.4.302", "sAMAccountType", num}, {"1.2.840.113556.1.4.8", "userAccountControl", num}, {"1.2.840.113556.1.2.102", "*memberOf", dn},
		{"2.5.4.31", "*member", dn}, {"1.2.840.113556.1.4.771", "*servicePrincipalName", str}, {"1.2.840.113556.1.4.1787", "*msDS-AllowedToDelegateTo", str}, {"1.2.840.113556.1.4.150", "adminCount", num},
		{"1.2.840.113556.1.4.782", "objectCategory", dn}, {"1.2.840.113556.1.4.96", "pwdLastSet", i8}, {"1.2.840.113556.1.4.52", "lastLogon", i8},
		{"1.2.840.113556.1.4.1696", "lastLogonTimestamp", i8}, {"2.5.4.49", "distinguishedName", dn}, {"1.2.840.113556.1.2.2", "whenCreated", gtim},
		{"1.2.840.113556.1.4.619", "dNSHostName", str}, {"1.2.840.113556.1.4.363", "operatingSystem", str}, {"1.2.840.113556.1.4.364", "operatingSystemVersion", str},
		{"1.2.840.113556.1.4.750", "groupType", num}, {"0.9.2342.19200300.100.1.25", "dc", str}, {"2.5.4.11", "*ou", str},
		{"1.2.840.113556.1.4.1411", "ms-DS-MachineAccountQuota", num}, {"1.2.840.113556.1.4.78", "minPwdLength", num}, {"1.2.840.113556.1.4.73", "lockoutThreshold", num},
		{"1.2.840.113556.1.4.913", "*attributeTypes", oid}, {"2.5.21.6", "*objectClasses", oid},
		// read by collectors (BloodHound) though this directory gives few of them values
		{"2.5.4.13", "*description", str}, {"1.2.840.113556.1.4.44", "homeDirectory", str}, {"1.2.840.113556.1.2.48", "isDeleted", boo},
		{"0.9.2342.19200300.100.1.3", "mail", str}, {"1.2.840.113556.1.4.2182", "msDS-AllowedToActOnBehalfOfOtherIdentity", sd},
		{"1.2.840.113556.1.4.2200", "msDS-GroupMSAMembership", sd}, {"1.2.840.113556.1.4.1787", "*msDS-AllowedToDelegateTo", str},
		{"1.2.840.113556.1.2.281", "nTSecurityDescriptor", sd}, {"1.2.840.113556.1.4.365", "operatingSystemServicePack", str},
		{"1.2.840.113556.1.4.609", "*sIDHistory", oct}, {"1.2.840.113556.1.4.62", "scriptPath", str}, {"2.5.4.12", "title", str},
		{"1.2.840.113556.1.4.90", "unicodePwd", oct}, {"1.2.840.113556.1.4.1910", "*unixUserPassword", oct}, {"2.5.4.35", "*userPassword", oct},
		{"1.2.840.113556.1.4.148", "schemaIDGUID", oct}, {"1.2.840.113556.1.4.894", "gPCFileSysPath", str}, {"1.2.840.113556.1.4.891", "gPLink", str},
		{"1.2.840.113556.1.4.892", "gPOptions", num}, {"1.2.840.113556.1.4.868", "isCriticalSystemObject", boo}, {"1.2.840.113556.1.4.511", "flatName", str},
		{"1.2.840.113556.1.4.667", "securityIdentifier", oct}, {"1.2.840.113556.1.4.470", "trustAttributes", num}, {"1.2.840.113556.1.4.132", "trustDirection", num},
		{"1.2.840.113556.1.4.136", "trustType", num}, {"1.2.840.113556.1.4.139", "profilePath", str}, {"1.2.840.113556.1.2.16", "nCName", dn},
		{"1.2.840.113556.1.4.87", "nETBIOSName", str}, {"1.2.840.113556.1.4.375", "systemFlags", num}, {"1.2.840.113556.1.2.460", "lDAPDisplayName", str},
		{"1.2.840.113556.1.2.3", "whenChanged", gtim}, {"1.2.840.113556.1.4.28", "dnsRoot", str}, {"1.2.840.113556.1.4.1459", "msDS-Behavior-Version", num},
		{"1.2.840.113556.1.4.382", "*dnsRecord", oct}, {"1.2.840.113556.1.4.1414", "dNSTombstoned", boo},
	} {
		name, single := strings.CutPrefix(a[1], "*")
		d := "( " + a[0] + " NAME '" + name + "' SYNTAX '" + a[2] + "'"
		if !single {
			d += " SINGLE-VALUE"
		}
		attributeTypes = append(attributeTypes, d+" )")
	}
	objectClasses = []string{
		"( 2.5.6.0 NAME 'top' ABSTRACT MUST (objectClass ) )",
		"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST (cn ) )",
		"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL )",
		"( 1.2.840.113556.1.5.9 NAME 'user' SUP organizationalPerson STRUCTURAL )",
		"( 1.2.840.113556.1.3.30 NAME 'computer' SUP user STRUCTURAL )",
		"( 1.2.840.113556.1.5.8 NAME 'group' SUP top STRUCTURAL MUST (groupType ) )",
		"( 1.2.840.113556.1.5.67 NAME 'domainDNS' SUP domain STRUCTURAL )",
		"( 0.9.2342.19200300.100.4.13 NAME 'domain' SUP top STRUCTURAL MUST (dc ) )",
		"( 1.2.840.113556.1.3.23 NAME 'container' SUP top STRUCTURAL MUST (cn ) )",
		"( 2.5.6.5 NAME 'organizationalUnit' SUP top STRUCTURAL MUST (ou ) )",
		"( 2.5.20.1 NAME 'subSchema' SUP top STRUCTURAL )",
		"( 1.2.840.113556.1.3.11 NAME 'crossRef' SUP top STRUCTURAL MUST (cn $ nCName $ dnsRoot ) )",
		"( 1.2.840.113556.1.5.20 NAME 'leaf' SUP top ABSTRACT )",
		"( 1.2.840.113556.1.5.34 NAME 'trustedDomain' SUP leaf STRUCTURAL )",
		"( 1.2.840.113556.1.5.157 NAME 'groupPolicyContainer' SUP container STRUCTURAL )",
		"( 1.2.840.113556.1.5.264 NAME 'msDS-ManagedServiceAccount' SUP computer STRUCTURAL )",
		"( 1.2.840.113556.1.5.282 NAME 'msDS-GroupManagedServiceAccount' SUP computer STRUCTURAL )",
		"( 1.2.840.113556.1.5.76 NAME 'foreignSecurityPrincipal' SUP top STRUCTURAL )",
		"( 1.2.840.113556.1.3.13 NAME 'classSchema' SUP top STRUCTURAL )",
		"( 1.2.840.113556.1.3.14 NAME 'attributeSchema' SUP top STRUCTURAL )",
		"( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP user STRUCTURAL )",
		"( 1.2.840.113556.1.5.85 NAME 'dnsZone' SUP top STRUCTURAL MUST (dc ) )",
		"( 1.2.840.113556.1.5.86 NAME 'dnsNode' SUP top STRUCTURAL MUST (dc ) )",
	}
	return attributeTypes, objectClasses
}
