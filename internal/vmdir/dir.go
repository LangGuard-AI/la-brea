// Package vmdir answers LDAP as vCenter's VMware Directory Service (vmdir, Lightwave's) answers it,
// with CVE-2026-123903: a SASL SRP bind that fails at its second step leaves the claimed account's
// access token on the connection, so later operations run as that account although the bind said 49.
//
// It works on messages internal/proto parsed in the sandbox, against a directory the plug-in ships as
// LDIF and a per-session overlay of what the session added, changed or deleted. Nothing is run: the
// emulation keeps entries and answers searches. Per-session secrets (the accounts' passwords, the STS
// signing key, Kerberos keys) come from the core through Secrets.
package vmdir

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"

	"labrea/internal/proto"
)

// Entry is one directory object.
type Entry struct {
	DN    string
	Attrs []proto.LDAPAttr
}

// Get is the attribute name (any case), nil if the entry lacks it.
func (e *Entry) Get(name string) *proto.LDAPAttr {
	for i := range e.Attrs {
		if strings.EqualFold(e.Attrs[i].Name, name) {
			return &e.Attrs[i]
		}
	}
	return nil
}

// First is the attribute's first value as text, "" if none.
func (e *Entry) First(name string) string {
	if a := e.Get(name); a != nil && len(a.Vals) > 0 {
		return string(a.Vals[0])
	}
	return ""
}

func (e *Entry) clone() *Entry {
	c := &Entry{DN: e.DN, Attrs: make([]proto.LDAPAttr, len(e.Attrs))}
	for i, a := range e.Attrs {
		c.Attrs[i] = proto.LDAPAttr{Name: a.Name, Vals: slices.Clone(a.Vals)}
	}
	return c
}

// has reports whether the attribute holds v (case-insensitive, as directory strings compare).
func (e *Entry) has(name, v string) bool {
	if a := e.Get(name); a != nil {
		for _, x := range a.Vals {
			if strings.EqualFold(string(x), v) || strings.EqualFold(name, "member") && Norm(string(x)) == Norm(v) {
				return true
			}
		}
	}
	return false
}

// Norm is a DN as vmdir compares it: lower case, no spaces around separators.
func Norm(dn string) string {
	var out []string
	for _, rdn := range split(dn) {
		k, v, _ := strings.Cut(rdn, "=")
		out = append(out, strings.ToLower(strings.TrimSpace(k))+"="+strings.ToLower(strings.TrimSpace(v)))
	}
	return strings.Join(out, ",")
}

// split cuts a DN into RDNs at commas not escaped with a backslash.
func split(dn string) []string {
	if strings.TrimSpace(dn) == "" {
		return nil
	}
	var out []string
	start, esc := 0, false
	for i := 0; i < len(dn); i++ {
		switch {
		case esc:
			esc = false
		case dn[i] == '\\':
			esc = true
		case dn[i] == ',':
			out, start = append(out, dn[start:i]), i+1
		}
	}
	return append(out, dn[start:])
}

// Parent is the DN of the entry's parent, "" for a top entry.
func Parent(norm string) string {
	r := split(norm)
	if len(r) < 2 {
		return ""
	}
	return strings.Join(r[1:], ",")
}

// under reports whether norm is base or below it.
func under(norm, base string) bool {
	return base == "" || norm == base || strings.HasSuffix(norm, ","+base)
}

// Dir is the directory as installed: the plug-in's entries, and the root DSE (the entry with an empty DN).
type Dir struct {
	Root    *Entry
	Base    string // the domain's naming context, normalized
	entries []*Entry
	idx     map[string]int
	tok     map[*byte]bool // the placeholder values the plug-in wrote, by their bytes' address
}

// trusted reports whether v is a placeholder the plug-in wrote (or setPassword stores), not a
// client's text: only those are expanded.
func (d *Dir) trusted(v []byte) bool { return len(v) > 0 && d.tok[&v[0]] }

// ParseLDIF reads the plug-in's directory: entries separated by blank lines, "attr: value" or
// "attr:: base64", continuation lines starting with a space, # comments. The first entry under no
// other is the naming context.
func ParseLDIF(b []byte) (*Dir, error) {
	d := &Dir{idx: map[string]int{}, tok: map[*byte]bool{&pwhashTok[0]: true, &srpTok[0]: true}}
	var cur *Entry
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(l, " ") && len(lines) > 0 {
			lines[len(lines)-1] += l[1:]
			continue
		}
		lines = append(lines, l)
	}
	flush := func() error {
		if cur == nil {
			return nil
		}
		n := Norm(cur.DN)
		if cur.DN == "" {
			d.Root = cur
		} else {
			if _, dup := d.idx[n]; dup {
				return fmt.Errorf("ldif: %s twice", cur.DN)
			}
			if p := Parent(n); p != "" && d.Base != "" {
				if _, ok := d.idx[p]; !ok {
					return fmt.Errorf("ldif: %s comes before its parent", cur.DN)
				}
			}
			if d.Base == "" {
				d.Base = n
			}
			d.idx[n] = len(d.entries)
			d.entries = append(d.entries, cur)
		}
		cur = nil
		return nil
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.TrimSpace(l) == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("ldif: bad line %q", l)
		}
		val := []byte(strings.TrimPrefix(v, " "))
		if strings.HasPrefix(v, ":") {
			var err error
			if val, err = base64.StdEncoding.DecodeString(strings.TrimSpace(v[1:])); err != nil {
				return nil, fmt.Errorf("ldif: %s: %w", k, err)
			}
		}
		if placeholder.Match(val) {
			d.tok[&val[0]] = true
		}
		if strings.EqualFold(k, "dn") {
			if cur != nil {
				return nil, fmt.Errorf("ldif: dn %s without a blank line before it", val)
			}
			cur = &Entry{DN: string(val)}
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("ldif: %q before a dn", l)
		}
		if a := cur.Get(k); a != nil {
			a.Vals = append(a.Vals, val)
		} else {
			cur.Attrs = append(cur.Attrs, proto.LDAPAttr{Name: k, Vals: [][]byte{val}})
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if d.Root == nil || d.Base == "" {
		return nil, fmt.Errorf("ldif: needs the root DSE (dn with no value) and the naming context")
	}
	return d, nil
}

// Session is one session's directory: what it added, changed and deleted, over the installed one.
type Session struct {
	mu    sync.Mutex
	over  map[string]*Entry // normalized DN -> the entry as the session has it; nil when deleted
	added []string          // DNs the session added, in order
	held  int               // bytes in over
	// Passwords are those the session set (an added user's, a reset): UPN (lower case) -> password.
	Passwords map[string]string
}

// maxAdded bounds what one session can add, maxHeld the bytes its changed entries hold and maxVals
// one attribute's values. shortcut: past them writes fail as a full disk would; raise them if a real
// run comes near.
const maxAdded, maxHeld, maxVals = 2000, 8 << 20, 5000

// size is an entry's bytes, and whether an attribute has more than maxVals values.
func size(e *Entry) (n int, many bool) {
	if e == nil {
		return 0, false
	}
	n = len(e.DN)
	for _, a := range e.Attrs {
		n += len(a.Name)
		many = many || len(a.Vals) > maxVals
		for _, v := range a.Vals {
			n += len(v)
		}
	}
	return n, many
}

// keep puts e (nil: deleted) at norm in the session's directory, unless that is more than a session may hold.
func (s *Session) keep(norm string, e *Entry) bool {
	old, _ := size(s.over[norm])
	n, many := size(e)
	if many || s.held-old+n > maxHeld {
		return false
	}
	s.held += n - old
	s.over[norm] = e
	return true
}

func NewSession() *Session {
	return &Session{over: map[string]*Entry{}, Passwords: map[string]string{}}
}

// Lock and Unlock hold the session for one message: the session's connections share it.
func (s *Session) Lock()   { s.mu.Lock() }
func (s *Session) Unlock() { s.mu.Unlock() }

// lookup is the entry at norm as the session sees it.
func (d *Dir) lookup(s *Session, norm string) *Entry {
	if e, ok := s.over[norm]; ok {
		return e
	}
	if i, ok := d.idx[norm]; ok {
		return d.entries[i]
	}
	return nil
}

// Lookup is the entry at dn as the session sees it, nil if none. The caller holds the session.
func (d *Dir) Lookup(s *Session, dn string) *Entry { return d.lookup(s, Norm(dn)) }

// all is every entry the session sees, installed ones first.
func (d *Dir) all(s *Session) []*Entry {
	out := make([]*Entry, 0, len(d.entries)+len(s.added))
	for _, e := range d.entries {
		if x, ok := s.over[Norm(e.DN)]; ok {
			if x != nil {
				out = append(out, x)
			}
			continue
		}
		out = append(out, e)
	}
	for _, n := range s.added {
		if x := s.over[n]; x != nil {
			out = append(out, x)
		}
	}
	return out
}

// ByUPN is the entry whose userPrincipalName is upn (any case), nil if none. The caller holds the session.
func (d *Dir) ByUPN(s *Session, upn string) *Entry {
	for _, e := range d.all(s) {
		if e.has("userPrincipalName", upn) {
			return e
		}
	}
	return nil
}

// InGroup reports whether dn is a member of the group at group as the session sees it.
func (d *Dir) InGroup(s *Session, group, dn string) bool {
	g := d.lookup(s, Norm(group))
	return g != nil && dn != "" && g.has("member", dn)
}
