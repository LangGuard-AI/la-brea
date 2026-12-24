package proto

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNSQuery is a DNS request's single question.
type DNSQuery struct {
	ID    uint16 `json:"id"`
	Flags uint16 `json:"flags"`
	Name  string `json:"name"` // lower-case, no trailing dot
	Type  uint16 `json:"type"`
	Class uint16 `json:"class"`
	End   int    `json:"end"` // where the question ends, for the reply to copy it
	// Labels are where the name's labels start, counted from the question (offset 12), so a reply's
	// names can point back at them and keep the query's letter case (resolvers' 0x20 check).
	Labels []int `json:"labels,omitempty"`
	// An EDNS OPT record in the additional section: its version and the client's UDP size.
	EDNS    bool   `json:"edns,omitempty"`
	EDNSVer uint8  `json:"edns_ver,omitempty"`
	DO      bool   `json:"do,omitempty"` // DNSSEC OK
	UDPSize uint16 `json:"udp_size,omitempty"`
	// The OPT record's options: they tell resolvers and tools apart, and ECS names the end client's
	// network, which is the attacker's and not its resolver's.
	Opts   []uint16 `json:"opts,omitempty"`   // EDNS option codes, in order, at most dnsOptsMax
	ECS    string   `json:"ecs,omitempty"`    // EDNS Client Subnet (RFC 7871) as a prefix, or "invalid"
	Cookie bool     `json:"cookie,omitempty"` // a DNS COOKIE option (RFC 7873)
	NSID   bool     `json:"nsid,omitempty"`   // an NSID request (RFC 5001)
}

const (
	dnsOptsMax  = 16 // option codes kept
	dnsOptsScan = 64 // options read at most
)

func parseDNS(b []byte) (*DNSQuery, bool) {
	if len(b) < 17 || binary.BigEndian.Uint16(b[4:]) != 1 || b[2]&0x80 != 0 {
		return nil, false // one question, and a query, not a response
	}
	q := &DNSQuery{ID: binary.BigEndian.Uint16(b), Flags: binary.BigEndian.Uint16(b[2:])}
	var labels []string
	i, n := 12, 0
	for {
		if i >= len(b) {
			return nil, false
		}
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(b) { // compression pointers have no place in a question
			return nil, false
		}
		if n += l + 1; n > 255 {
			return nil, false
		}
		q.Labels = append(q.Labels, i-1-12)
		// a dot inside a label is written \046, so the name's dots stay its label boundaries
		labels = append(labels, strings.ReplaceAll(strings.ToLower(string(b[i:i+l])), ".", `\046`))
		i += l
	}
	if i+4 > len(b) {
		return nil, false
	}
	q.Name, q.Type, q.Class, q.End = strings.Join(labels, "."), binary.BigEndian.Uint16(b[i:]), binary.BigEndian.Uint16(b[i+2:]), i+4
	// An OPT record (root name, type 41) as the only record past the question: EDNS.
	if i = q.End; binary.BigEndian.Uint16(b[6:]) == 0 && binary.BigEndian.Uint16(b[8:]) == 0 && binary.BigEndian.Uint16(b[10:]) == 1 &&
		i+11 <= len(b) && b[i] == 0 && binary.BigEndian.Uint16(b[i+1:]) == 41 && i+11+int(binary.BigEndian.Uint16(b[i+9:])) <= len(b) {
		q.EDNS, q.UDPSize, q.EDNSVer, q.DO = true, binary.BigEndian.Uint16(b[i+3:]), b[i+6], b[i+7]&0x80 != 0
		q.options(b[i+11 : i+11+int(binary.BigEndian.Uint16(b[i+9:]))])
	}
	return q, true
}

// options reads the OPT record's RDATA: code, length and data per option, at most dnsOptsScan of
// them. It stops at an option that runs past the end; the ones before it stay.
func (q *DNSQuery) options(rd []byte) {
	for range dnsOptsScan {
		if len(rd) < 4 {
			return
		}
		code, l := binary.BigEndian.Uint16(rd), int(binary.BigEndian.Uint16(rd[2:]))
		if 4+l > len(rd) {
			return
		}
		data := rd[4 : 4+l]
		rd = rd[4+l:]
		if len(q.Opts) < dnsOptsMax {
			q.Opts = append(q.Opts, code)
		}
		switch code {
		case 3:
			q.NSID = true
		case 8:
			q.ECS = ecs(data)
		case 10:
			q.Cookie = true
		}
	}
}

// ecs is an EDNS Client Subnet option's network as a prefix (198.51.100.0/24), or "invalid".
// Address bits past the source prefix length are masked.
func ecs(d []byte) string {
	if len(d) < 4 {
		return "invalid"
	}
	src, addr := int(d[2]), d[4:]
	if len(addr) != (src+7)/8 {
		return "invalid"
	}
	var a netip.Addr
	switch binary.BigEndian.Uint16(d) {
	case 1:
		if src > 32 {
			return "invalid"
		}
		var b [4]byte
		copy(b[:], addr)
		a = netip.AddrFrom4(b)
	case 2:
		if src > 128 {
			return "invalid"
		}
		var b [16]byte
		copy(b[:], addr)
		a = netip.AddrFrom16(b)
	default:
		return "invalid"
	}
	p, err := a.Prefix(src)
	if err != nil {
		return "invalid"
	}
	return p.String()
}
