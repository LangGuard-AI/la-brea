// Package dnsz is the world's DNS data and the one resolver over it: the zones the domain
// controllers hold, looked up the same way by the DNS listener, by nslookup on Windows hosts and by
// dig, host, getent and the rest on Linux hosts. It holds plain data (it crosses into the shell
// sandbox as JSON) and parses nothing an attacker sends.
package dnsz

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Record types.
const (
	A     = 1
	NS    = 2
	CNAME = 5
	SOA   = 6
	PTR   = 12
	MX    = 15
	TXT   = 16
	AAAA  = 28
	SRV   = 33
	OPT   = 41
	AXFR  = 252
	IXFR  = 251
	ANY   = 255
)

// TypeName is a type's mnemonic as dig and nslookup print it.
var TypeName = map[uint16]string{A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA", PTR: "PTR", MX: "MX", TXT: "TXT", AAAA: "AAAA", SRV: "SRV", ANY: "ANY", AXFR: "AXFR", IXFR: "IXFR"}

// TypeOf is the type a mnemonic names (dig -t, nslookup -type=), 0 if none.
func TypeOf(s string) uint16 {
	s = strings.ToUpper(s)
	for t, n := range TypeName {
		if n == s {
			return t
		}
	}
	if v, ok := strings.CutPrefix(s, "TYPE"); ok {
		n, _ := strconv.Atoi(v)
		return uint16(n)
	}
	return 0
}

// RR is one record. Data is its value as a zone file writes it: an address; a name (NS, CNAME,
// PTR); "pref name" (MX); "prio weight port target" (SRV); "mname rname serial refresh retry
// expire minimum" (SOA); the text (TXT). Names have no trailing dot.
type RR struct {
	Name string `json:"n"`
	Type uint16 `json:"t"`
	TTL  uint32 `json:"l"`
	Data string `json:"d"`
}

// Zone is one zone a server is authoritative for; its first record is the SOA.
type Zone struct {
	Origin string `json:"o"`
	RRs    []RR   `json:"r"`
	// Forwarded: names on the internet the server's forwarders answer (recorded answers, never a
	// lookup), not a zone it holds: its answers are not authoritative and it gives them only to its own clients.
	Forwarded bool `json:"f,omitempty"`
}

// View is what one server answers: its zones. Names are matched case-insensitively.
type View struct {
	Zones []*Zone `json:"z"`
}

// Rcodes.
const (
	NoError  = 0
	FormErr  = 1
	ServFail = 2
	NXDomain = 3
	NotImp   = 4
	Refused  = 5
)

// Answer is a lookup's outcome. Zone is "" when no zone holds the name (the server would recurse).
type Answer struct {
	Rcode      int
	Answer     []RR
	Authority  []RR
	Additional []RR // the addresses of the names SRV, NS and MX answers give, as Windows adds them
	Zone       string
	Forwarded  bool // the zone is a forwarded one: not authoritative
}

func lower(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// zoneOf is the zone with the longest origin the name is in.
func (v *View) zoneOf(name string) *Zone {
	var best *Zone
	for _, z := range v.Zones {
		o := lower(z.Origin)
		if (name == o || strings.HasSuffix(name, "."+o)) && (best == nil || len(o) > len(best.Origin)) {
			best = z
		}
	}
	return best
}

// Lookup answers name and type as the zones' server does: records (a CNAME followed within its
// zones), NODATA for a name that exists (an empty non-terminal too) without that type, NXDOMAIN for
// one that does not, with the zone's SOA as authority in both.
func (v *View) Lookup(name string, qtype uint16) Answer {
	name = lower(name)
	z := v.zoneOf(name)
	if z == nil {
		return Answer{}
	}
	out := Answer{Zone: z.Origin, Forwarded: z.Forwarded}
	for hop := 0; hop < 8; hop++ {
		exists, cname := false, ""
		for _, r := range z.RRs {
			n := lower(r.Name)
			if n != name {
				if strings.HasSuffix(n, "."+name) {
					exists = true
				}
				continue
			}
			exists = true
			if r.Type == qtype || qtype == ANY {
				out.Answer = append(out.Answer, r)
			} else if r.Type == CNAME {
				cname = r.Data
				out.Answer = append(out.Answer, r)
			}
		}
		if cname == "" || qtype == CNAME || qtype == ANY {
			if !exists && len(out.Answer) == 0 {
				out.Rcode = NXDomain
			}
			break
		}
		name = lower(cname)
		if z = v.zoneOf(name); z == nil {
			return out // the target is outside: the client chases it
		}
	}
	if len(out.Answer) == 0 || out.Answer[len(out.Answer)-1].Type == CNAME && qtype != CNAME && qtype != ANY {
		out.Authority = []RR{v.soa(z)}
	}
	seen := map[string]bool{}
	for _, r := range out.Answer {
		var target string
		switch f := strings.Fields(r.Data); r.Type {
		case NS:
			target = r.Data
		case SRV, MX:
			target = f[len(f)-1]
		}
		if t := lower(target); t != "" && !seen[t] && v.zoneOf(t) != nil {
			seen[t] = true
			for _, a := range v.Lookup(t, A).Answer {
				if a.Type == A {
					out.Additional = append(out.Additional, a)
				}
			}
		}
	}
	return out
}

func (v *View) soa(z *Zone) RR {
	s := z.RRs[0]
	f := strings.Fields(s.Data)
	if len(f) == 7 { // a negative answer's SOA lives as long as the shorter of its TTL and minimum (RFC 2308)
		if m, err := strconv.ParseUint(f[6], 10, 32); err == nil && uint32(m) < s.TTL {
			s.TTL = uint32(m)
		}
	}
	return s
}

// Addrs are the A records a name resolves to (after CNAMEs), and the CNAME chain's names.
func (v *View) Addrs(name string) (addrs []string, aliases []string, a Answer) {
	a = v.Lookup(name, A)
	for _, r := range a.Answer {
		switch r.Type {
		case A:
			addrs = append(addrs, r.Data)
		case CNAME:
			aliases = append(aliases, r.Name)
		}
	}
	return addrs, aliases, a
}

// Canonical is the name a CNAME chain ends at.
func Canonical(name string, ans []RR) string {
	for _, r := range ans {
		if r.Type == CNAME && strings.EqualFold(lower(r.Name), lower(name)) {
			name = r.Data
		}
	}
	return name
}

// ReverseName is the in-addr.arpa name of an IPv4 address, "" for anything else.
func ReverseName(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return ""
	}
	b := a.As4()
	return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0])) + ".in-addr.arpa"
}

// Sort orders a zone's records as a zone file lists them: the SOA, then by name and type.
func (z *Zone) Sort() {
	slices.SortStableFunc(z.RRs[1:], func(a, b RR) int {
		if c := strings.Compare(lower(a.Name), lower(b.Name)); c != 0 {
			return c
		}
		return int(a.Type) - int(b.Type)
	})
}

// Question is what a reply copies from its query: the question's bytes (from offset 12) and
// where each of its labels starts in them, which the reply's names point back to so they keep the
// query's letter case.
type Question struct {
	ID     uint16
	Flags  uint16
	Raw    []byte // the question section as sent: name, type, class
	Labels []int  // offsets of the name's labels within Raw
	Name   string // lower case
	EDNS   bool   // the query carried an OPT record
	DO     bool   // its DNSSEC OK bit, which the reply's OPT record echoes (RFC 3225)
}

// Reply is a reply's flags and sections.
type Reply struct {
	Rcode      int
	AA, RA     bool
	Answer     []RR
	Authority  []RR
	Additional []RR
	EDNSSize   uint16 // the UDP size the server's OPT record advertises when the query had one
	BadVers    bool   // the query's EDNS version is not 0: BADVERS
	Max        int    // the reply's size bound: past it, records go and TC is set (UDP)
}

// Encode writes the reply to q.
func Encode(q *Question, r Reply) []byte {
	build := func(ans, auth, add []RR) []byte {
		b := make([]byte, 12, 512)
		binary.BigEndian.PutUint16(b, q.ID)
		rcode := r.Rcode
		if r.BadVers {
			rcode = 0 // BADVERS is 16: 0 here, 1 in the OPT record's extended rcode
		}
		f := uint16(0x8000) | q.Flags&0x7910 | uint16(rcode&0xf) // QR, the opcode, RD and CD echoed
		if r.AA {
			f |= 0x0400
		}
		if r.RA {
			f |= 0x0080
		}
		binary.BigEndian.PutUint16(b[2:], f)
		binary.BigEndian.PutUint16(b[4:], 1)
		binary.BigEndian.PutUint16(b[6:], uint16(len(ans)))
		binary.BigEndian.PutUint16(b[8:], uint16(len(auth)))
		binary.BigEndian.PutUint16(b[10:], uint16(len(add)))
		b = append(b, q.Raw...)
		names := map[string]int{}
		for _, off := range q.Labels { // the question's name and each of its suffixes
			if s := suffix(q.Name, q.Raw, off); s != "" {
				names[s] = 12 + off
			}
		}
		for _, x := range slices.Concat(ans, auth, add) {
			b = appendName(b, x.Name, names, true)
			b = binary.BigEndian.AppendUint16(b, x.Type)
			b = append(b, 0, 1)
			b = binary.BigEndian.AppendUint32(b, x.TTL)
			at := len(b)
			b = append(b, 0, 0)
			b = appendData(b, x, names)
			binary.BigEndian.PutUint16(b[at:], uint16(len(b)-at-2))
		}
		if q.EDNS {
			binary.BigEndian.PutUint16(b[10:], uint16(len(add)+1))
			ext, do := byte(0), byte(0)
			if r.BadVers {
				ext = 1
			}
			if q.DO {
				do = 0x80
			}
			b = append(b, 0, 0, OPT)
			b = binary.BigEndian.AppendUint16(b, r.EDNSSize)
			b = append(b, ext, 0, do, 0, 0, 0)
		}
		return b
	}
	b := build(r.Answer, r.Authority, r.Additional)
	if r.Max > 0 && len(b) > r.Max { // the additional records go first; TC only if the rest does not fit (RFC 2181 9)
		if b = build(r.Answer, r.Authority, nil); len(b) > r.Max {
			b = build(nil, nil, nil)
			b[2] |= 0x02 // TC: the client asks again over TCP
		}
	}
	return b
}

// suffix is the lower-case name from the label at off in the question's name.
func suffix(name string, raw []byte, off int) string {
	n := 0
	for _, o := range rawLabels(raw) {
		if o == off {
			return strings.Join(strings.Split(name, ".")[n:], ".")
		}
		n++
	}
	return ""
}

func rawLabels(raw []byte) []int {
	var out []int
	for i := 0; i < len(raw) && raw[i] != 0 && raw[i] < 64; i += int(raw[i]) + 1 {
		out = append(out, i)
	}
	return out
}

func appendName(b []byte, name string, names map[string]int, compress bool) []byte {
	name = strings.TrimSuffix(name, ".")
	for name != "" {
		key := strings.ToLower(name)
		if off, ok := names[key]; ok && compress {
			return append(b, 0xc0|byte(off>>8), byte(off))
		}
		if len(b) < 0x3fff {
			names[key] = len(b)
		}
		l, rest, _ := strings.Cut(name, ".")
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
		name = rest
	}
	return append(b, 0)
}

func appendData(b []byte, r RR, names map[string]int) []byte {
	f := strings.Fields(r.Data)
	u16 := func(s string) uint16 { n, _ := strconv.ParseUint(s, 10, 16); return uint16(n) }
	u32 := func(s string) uint32 { n, _ := strconv.ParseUint(s, 10, 32); return uint32(n) }
	switch r.Type {
	case A:
		a, _ := netip.ParseAddr(r.Data)
		ip := a.As4()
		return append(b, ip[:]...)
	case NS, CNAME, PTR:
		return appendName(b, r.Data, names, true)
	case MX:
		if len(f) == 2 {
			b = binary.BigEndian.AppendUint16(b, u16(f[0]))
			return appendName(b, f[1], names, true)
		}
	case SRV:
		if len(f) == 4 {
			for _, x := range f[:3] {
				b = binary.BigEndian.AppendUint16(b, u16(x))
			}
			return appendName(b, f[3], names, false) // RFC 2782: the target is not compressed
		}
	case SOA:
		if len(f) == 7 {
			b = appendName(b, f[0], names, true)
			b = appendName(b, f[1], names, true)
			for _, x := range f[2:] {
				b = binary.BigEndian.AppendUint32(b, u32(x))
			}
		}
	case TXT:
		s := r.Data
		for len(s) > 255 {
			b = append(b, 255)
			b, s = append(b, s[:255]...), s[255:]
		}
		b = append(b, byte(len(s)))
		return append(b, s...)
	}
	return b
}

// ZoneFile writes records in BIND zone-file syntax, names relative to origin where they are in it.
// note, if set, is a comment written after the record of that index.
func ZoneFile(origin string, rrs []RR, note map[int]string) string {
	var b strings.Builder
	origin = lower(origin)
	b.WriteString("$ORIGIN " + origin + ".\n")
	rel := func(n string) string {
		n = strings.TrimSuffix(n, ".")
		switch l := strings.ToLower(n); {
		case l == origin:
			return "@"
		case strings.HasSuffix(l, "."+origin):
			return n[:len(n)-len(origin)-1]
		}
		return n + "."
	}
	for i, r := range rrs {
		data := r.Data
		switch r.Type {
		case NS, CNAME, PTR:
			data = rel(data)
		case MX, SRV:
			f := strings.Fields(data)
			f[len(f)-1] = rel(f[len(f)-1])
			data = strings.Join(f, " ")
		case TXT:
			data = strconv.Quote(data)
		}
		fmt.Fprintf(&b, "%-24s %-6d IN  %-5s %s", rel(r.Name), r.TTL, TypeName[r.Type], data)
		if n := note[i]; n != "" {
			b.WriteString("  ; " + n)
		}
		b.WriteString("\n")
	}
	return b.String()
}
