package proto

import (
	"encoding/binary"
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
}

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
	}
	return q, true
}
