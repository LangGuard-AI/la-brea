package proto

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
)

// LDAPMsg is one LDAPMessage (RFC 4511) with its operation's fields.
type LDAPMsg struct {
	ID       int64       `json:"id"`
	Op       string      `json:"op"` // bind, unbind, search, extended, abandon, write (add, modify, delete, moddn, compare)
	ReplyTag byte        `json:"reply_tag,omitempty"`
	Bind     *LDAPBind   `json:"bind,omitempty"`
	Search   *LDAPSearch `json:"search,omitempty"`
	ExtOID   string      `json:"ext_oid,omitempty"`
	Paged    bool        `json:"paged,omitempty"` // the paged results control (1.2.840.113556.1.4.319)
	PageSize int         `json:"page_size,omitempty"`
	Cookie   []byte      `json:"cookie,omitempty"`
	Controls []string    `json:"controls,omitempty"`     // every control's OID
	Computer bool        `json:"add_computer,omitempty"` // an add of a computer object (addcomputer.py's LDAPS method)
	// Write is a write's operation (add, modify, delete, moddn, compare) and DN its target; an add's
	// entry is in Attrs, a modify's changes in Changes.
	Write   string       `json:"write,omitempty"`
	DN      string       `json:"dn,omitempty"`
	Attrs   []LDAPAttr   `json:"attrs,omitempty"`
	Changes []LDAPChange `json:"changes,omitempty"`
}

// LDAPChange is one change of a ModifyRequest: op 0 add, 1 delete, 2 replace.
type LDAPChange struct {
	Op   int      `json:"op"`
	Attr LDAPAttr `json:"attr"`
}

// LDAPBind is a BindRequest: simple, SASL or Microsoft's sicily NTLM.
type LDAPBind struct {
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Auth     string `json:"auth"` // simple, sasl, sicily_discovery, sicily_negotiate, sicily_response
	Password string `json:"password,omitempty"`
	Mech     string `json:"mech,omitempty"`
	NTLM     *NTLM  `json:"ntlm,omitempty"` // in sicily, or SPNEGO in GSS-SPNEGO
	SPNEGO   bool   `json:"spnego,omitempty"`
	// MechTypes is a GSS-SPNEGO token's MechTypeList, signed by the final mechListMIC.
	MechTypes []byte  `json:"mech_types,omitempty"`
	KDC       *KDCReq `json:"kerberos,omitempty"` // a GSS-SPNEGO Kerberos AP-REQ
	// SRP is a SASL SRP bind's credentials (cyrus-sasl's buffers), read both ways: the server
	// knows which step it is at.
	SRP *SRPCreds `json:"srp,omitempty"`
}

// LDAPSearch is a SearchRequest.
type LDAPSearch struct {
	Base      string      `json:"base"`
	Scope     int         `json:"scope"` // 0 base, 1 one level, 2 subtree
	SizeLimit int         `json:"size_limit"`
	TypesOnly bool        `json:"types_only"`
	Filter    *LDAPFilter `json:"filter"`
	Attrs     []string    `json:"attrs"`
}

// LDAPFilter is one node of a search filter; values are bytes (SIDs and GUIDs are binary).
type LDAPFilter struct {
	Op      string        `json:"op"` // and, or, not, eq, sub, ge, le, present, approx, ext
	Attr    string        `json:"attr,omitempty"`
	Value   []byte        `json:"value,omitempty"`
	Rule    string        `json:"rule,omitempty"` // extensible match's matching rule OID
	Subs    []*LDAPFilter `json:"subs,omitempty"`
	Initial []byte        `json:"initial,omitempty"`
	Any     [][]byte      `json:"any,omitempty"`
	Final   []byte        `json:"final,omitempty"`
}

const ldapPagedOID = "1.2.840.113556.1.4.319"

func parseLDAP(b []byte) (*LDAPMsg, bool) {
	env, _, err := readTLV(b)
	if err != nil || env.Tag != 0x30 {
		return nil, false
	}
	kids, err := children(env.Body)
	if err != nil || len(kids) < 2 {
		return nil, false
	}
	id, ok := derInt(kids[0])
	if !ok {
		return nil, false
	}
	m := &LDAPMsg{ID: id}
	op := kids[1]
	switch op.Tag {
	case 0x60:
		m.Op, m.ReplyTag = "bind", 0x61
		m.Bind, ok = parseBind(op.Body)
	case 0x42:
		m.Op, ok = "unbind", true
	case 0x63:
		m.Op, m.ReplyTag = "search", 0x65
		m.Search, ok = parseSearch(op.Body)
	case 0x50:
		m.Op, ok = "abandon", true
	case 0x77:
		m.Op, m.ReplyTag = "extended", 0x78
		if f, err := children(op.Body); err == nil && len(f) > 0 && f[0].Tag == 0x80 {
			m.ExtOID, ok = string(f[0].Body), true
		}
	case 0x66, 0x68, 0x4a, 0x6c, 0x6e: // modify, add, delete, moddn, compare: answered with the matching reply
		m.Op, m.ReplyTag, ok = "write", op.Tag+1, true
		m.Write = map[byte]string{0x66: "modify", 0x68: "add", 0x4a: "delete", 0x6c: "moddn", 0x6e: "compare"}[op.Tag]
		if op.Tag == 0x4a {
			m.DN = string(op.Body)
		}
		if f, err := children(op.Body); op.Tag == 0x68 && err == nil && len(f) == 2 {
			m.DN = string(f[0].Body)
			attrs, _ := children(f[1].Body)
			for _, a := range attrs {
				if at, ok := parseAttr(a); ok {
					m.Attrs = append(m.Attrs, at)
				}
				if kv, err := children(a.Body); err == nil && len(kv) == 2 && strings.EqualFold(string(kv[0].Body), "objectClass") {
					m.Computer = m.Computer || bytes.Contains(bytes.ToLower(kv[1].Body), []byte("computer"))
				}
			}
		}
		if f, err := children(op.Body); op.Tag == 0x66 && err == nil && len(f) == 2 {
			m.DN = string(f[0].Body)
			chs, _ := children(f[1].Body)
			for _, c := range chs {
				if p, err := children(c.Body); err == nil && len(p) == 2 && len(p[0].Body) == 1 {
					if at, ok := parseAttr(p[1]); ok {
						m.Changes = append(m.Changes, LDAPChange{Op: int(p[0].Body[0]), Attr: at})
					}
				}
			}
		}
		if f, err := children(op.Body); (op.Tag == 0x6c || op.Tag == 0x6e) && err == nil && len(f) > 0 {
			m.DN = string(f[0].Body)
		}
	default:
		return nil, false
	}
	if !ok {
		return nil, false
	}
	if len(kids) > 2 && kids[2].Tag == 0xa0 {
		ctrls, err := children(kids[2].Body)
		if err != nil {
			return nil, false
		}
		for _, c := range ctrls {
			f, err := children(c.Body)
			if err != nil || len(f) == 0 || f[0].Tag != 0x04 {
				return nil, false
			}
			oid := string(f[0].Body)
			m.Controls = append(m.Controls, oid)
			if oid != ldapPagedOID {
				continue
			}
			val := f[len(f)-1]
			if val.Tag != 0x04 {
				continue
			}
			pv, _, err := readTLV(val.Body)
			if err != nil {
				continue
			}
			if p, err := children(pv.Body); err == nil && len(p) == 2 {
				n, _ := derInt(p[0])
				m.Paged, m.PageSize, m.Cookie = true, int(min(max(n, 0), 1<<20)), p[1].Body
			}
		}
	}
	return m, true
}

func parseBind(b []byte) (*LDAPBind, bool) {
	f, err := children(b)
	if err != nil || len(f) < 3 || f[1].Tag != 0x04 {
		return nil, false
	}
	v, _ := derInt(f[0])
	bd := &LDAPBind{Version: int(v), Name: string(f[1].Body)}
	switch a := f[2]; a.Tag {
	case 0x80:
		bd.Auth, bd.Password = "simple", string(a.Body)
	case 0xa3:
		s, err := children(a.Body)
		if err != nil || len(s) == 0 || s[0].Tag != 0x04 {
			return nil, false
		}
		bd.Auth, bd.Mech = "sasl", string(s[0].Body)
		if len(s) > 1 && strings.EqualFold(bd.Mech, "SRP") {
			bd.SRP = parseSRP(s[1].Body)
		}
		if len(s) > 1 {
			if t := findNTLM(s[1].Body); t != nil {
				bd.NTLM, _ = parseNTLM(t)
			}
			bd.SPNEGO, bd.MechTypes = isSPNEGO(s[1].Body), mechTypes(s[1].Body)
			if ap, mech := gssKrbToken(s[1].Body); ap != nil && bd.NTLM == nil {
				bd.KDC = &KDCReq{APMech: mech}
				bd.KDC.apReq(ap)
			}
		}
	case 0x89:
		bd.Auth = "sicily_discovery"
	case 0x8a, 0x8b:
		bd.Auth = map[byte]string{0x8a: "sicily_negotiate", 0x8b: "sicily_response"}[a.Tag]
		bd.NTLM, _ = parseNTLM(a.Body)
	default:
		return nil, false
	}
	return bd, true
}

func parseSearch(b []byte) (*LDAPSearch, bool) {
	f, err := children(b)
	if err != nil || len(f) < 8 || f[0].Tag != 0x04 || f[7].Tag != 0x30 {
		return nil, false
	}
	s := &LDAPSearch{Base: string(f[0].Body)}
	if len(f[1].Body) == 1 {
		s.Scope = int(f[1].Body[0])
	}
	n, _ := derInt(f[3])
	s.SizeLimit = int(min(max(n, 0), 1<<20))
	s.TypesOnly = len(f[5].Body) == 1 && f[5].Body[0] != 0
	var ok bool
	if s.Filter, ok = parseFilter(f[6], 0); !ok {
		return nil, false
	}
	attrs, err := children(f[7].Body)
	if err != nil {
		return nil, false
	}
	for _, a := range attrs {
		s.Attrs = append(s.Attrs, string(a.Body))
	}
	return s, true
}

func parseFilter(t tlv, depth int) (*LDAPFilter, bool) {
	if depth > 32 {
		return nil, false
	}
	switch t.Tag {
	case 0xa0, 0xa1:
		kids, err := children(t.Body)
		if err != nil {
			return nil, false
		}
		f := &LDAPFilter{Op: map[byte]string{0xa0: "and", 0xa1: "or"}[t.Tag]}
		for _, k := range kids {
			sub, ok := parseFilter(k, depth+1)
			if !ok {
				return nil, false
			}
			f.Subs = append(f.Subs, sub)
		}
		return f, true
	case 0xa2:
		in, _, err := readTLV(t.Body)
		if err != nil {
			return nil, false
		}
		sub, ok := parseFilter(in, depth+1)
		return &LDAPFilter{Op: "not", Subs: []*LDAPFilter{sub}}, ok
	case 0xa3, 0xa5, 0xa6, 0xa8:
		kids, err := children(t.Body)
		if err != nil || len(kids) != 2 {
			return nil, false
		}
		op := map[byte]string{0xa3: "eq", 0xa5: "ge", 0xa6: "le", 0xa8: "approx"}[t.Tag]
		return &LDAPFilter{Op: op, Attr: string(kids[0].Body), Value: kids[1].Body}, true
	case 0xa4:
		kids, err := children(t.Body)
		if err != nil || len(kids) != 2 {
			return nil, false
		}
		parts, err := children(kids[1].Body)
		if err != nil {
			return nil, false
		}
		f := &LDAPFilter{Op: "sub", Attr: string(kids[0].Body)}
		for _, p := range parts {
			switch p.Tag {
			case 0x80:
				f.Initial = p.Body
			case 0x81:
				f.Any = append(f.Any, p.Body)
			case 0x82:
				f.Final = p.Body
			}
		}
		return f, true
	case 0x87:
		return &LDAPFilter{Op: "present", Attr: string(t.Body)}, true
	case 0xa9:
		kids, err := children(t.Body)
		if err != nil {
			return nil, false
		}
		f := &LDAPFilter{Op: "ext"}
		for _, k := range kids {
			switch k.Tag {
			case 0x81:
				f.Rule = string(k.Body)
			case 0x82:
				f.Attr = string(k.Body)
			case 0x83:
				f.Value = k.Body
			}
		}
		return f, true
	}
	return nil, false
}

// String renders the filter in RFC 4515 form, for telemetry.
func (f *LDAPFilter) String() string {
	if f == nil {
		return ""
	}
	esc := func(b []byte) string {
		var s strings.Builder
		for _, c := range b {
			if c < 0x20 || c >= 0x7f || c == '*' || c == '(' || c == ')' || c == '\\' {
				s.WriteString("\\" + strconv.FormatUint(uint64(c)|0x100, 16)[1:])
			} else {
				s.WriteByte(c)
			}
		}
		return s.String()
	}
	switch f.Op {
	case "and", "or", "not":
		s := "(" + map[string]string{"and": "&", "or": "|", "not": "!"}[f.Op]
		for _, x := range f.Subs {
			s += x.String()
		}
		return s + ")"
	case "present":
		return "(" + f.Attr + "=*)"
	case "sub":
		s := "(" + f.Attr + "=" + esc(f.Initial) + "*"
		for _, a := range f.Any {
			s += esc(a) + "*"
		}
		return s + esc(f.Final) + ")"
	case "ext":
		return "(" + f.Attr + ":" + f.Rule + ":=" + esc(f.Value) + ")"
	}
	return "(" + f.Attr + map[string]string{"eq": "=", "ge": ">=", "le": "<=", "approx": "~="}[f.Op] + esc(f.Value) + ")"
}

// ---- replies ----

// LDAPAttr is one attribute of an entry.
type LDAPAttr struct {
	Name string   `json:"name"`
	Vals [][]byte `json:"vals"`
}

// parseAttr reads a PartialAttribute { type, SET OF value }.
func parseAttr(t tlv) (LDAPAttr, bool) {
	kv, err := children(t.Body)
	if err != nil || len(kv) != 2 || kv[0].Tag != 0x04 {
		return LDAPAttr{}, false
	}
	vals, err := children(kv[1].Body)
	if err != nil {
		return LDAPAttr{}, false
	}
	a := LDAPAttr{Name: string(kv[0].Body)}
	for _, v := range vals {
		a.Vals = append(a.Vals, v.Body)
	}
	return a, true
}

// LDAPResult is an LDAPResult-shaped reply (BindResponse, SearchResultDone, ...), with extra
// fields after the diagnostic message (serverSaslCreds, responseName) and optional controls.
func LDAPResult(id int64, tag byte, code byte, matched, diag []byte, extra []byte, controls []byte) []byte {
	parts := [][]byte{intDER(id), der(tag, enumerated(code), octets(matched), octets(diag), extra)}
	if controls != nil {
		parts = append(parts, controls)
	}
	return seq(parts...)
}

// LDAPEntry is a SearchResultEntry.
func LDAPEntry(id int64, dn string, attrs []LDAPAttr) []byte {
	var list [][]byte
	for _, a := range attrs {
		var vals [][]byte
		for _, v := range a.Vals {
			vals = append(vals, octets(v))
		}
		list = append(list, seq(octets([]byte(a.Name)), der(0x31, vals...)))
	}
	return seq(intDER(id), der(0x64, octets([]byte(dn)), seq(list...)))
}

// LDAPPaged is the paged results control for a SearchResultDone: an empty cookie ends the search.
func LDAPPaged(cookie []byte) []byte {
	return ctx(0, seq(octets([]byte(ldapPagedOID)), octets(seq(intDER(0), octets(cookie)))))
}

// LDAPSASLCreds is a BindResponse's serverSaslCreds [7].
func LDAPSASLCreds(b []byte) []byte { return der(0x87, b) }

// LDAPExtValue is an ExtendedResponse's responseValue [11].
func LDAPExtValue(b []byte) []byte { return der(0x8b, b) }

// LDAPFrame is the length of the LDAPMessage at the start of b, read from its header; 0 if more
// bytes are needed, -1 if b cannot start one.
func LDAPFrame(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	if b[0] != 0x30 {
		return -1
	}
	n, i := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 {
			return -1
		}
		if len(b) < 2+k {
			return 0
		}
		var buf [4]byte
		copy(buf[4-k:], b[2:2+k])
		n, i = int(binary.BigEndian.Uint32(buf[:])), 2+k
	}
	if n < 0 || n > MaxMsg {
		return -1
	}
	return i + n
}
