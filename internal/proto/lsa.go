package proto

import (
	"encoding/binary"
	"strconv"
	"strings"
)

// maxSIDs bounds one LsarLookupSids request (Windows allows 20480; impacket sends 1000 at a time).
const maxSIDs = 4096

// parseSIDs reads LsarLookupSids' SID enumeration buffer after the 20-byte policy handle.
func parseSIDs(stub []byte) []string {
	le := binary.LittleEndian
	if len(stub) < 32 || le.Uint32(stub[24:]) == 0 {
		return nil
	}
	n := int(le.Uint32(stub[20:]))
	if n > maxSIDs || int(le.Uint32(stub[28:])) != n || 32+4*n > len(stub) {
		return nil
	}
	at := 32 + 4*n // the [unique] pointers, then each SID
	var out []string
	for i := 0; i < n; i++ {
		if le.Uint32(stub[32+4*i:]) == 0 {
			out = append(out, "")
			continue
		}
		s, next := readSID(stub, at)
		if next < 0 {
			return out
		}
		out, at = append(out, s), next
	}
	return out
}

// readSID reads an NDR RPC_SID (conformance count, then the SID) at at.
func readSID(b []byte, at int) (string, int) {
	if at+12 > len(b) {
		return "", -1
	}
	n := int(b[at+5])
	if n > 15 || int(binary.LittleEndian.Uint32(b[at:])) != n || at+12+4*n > len(b) {
		return "", -1
	}
	var auth uint64
	for _, c := range b[at+6 : at+12] {
		auth = auth<<8 | uint64(c)
	}
	s := "S-" + strconv.Itoa(int(b[at+4])) + "-" + strconv.FormatUint(auth, 10)
	for i := 0; i < n; i++ {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[at+12+4*i:])), 10)
	}
	return s, at + 12 + 4*n
}

// SIDBytes is an NDR RPC_SID for "S-1-5-21-..."; nil if s is not a SID.
func SIDBytes(s string) []byte {
	p := strings.Split(s, "-")
	if len(p) < 3 || p[0] != "S" || len(p) > 18 {
		return nil
	}
	rev, err1 := strconv.ParseUint(p[1], 10, 8)
	auth, err2 := strconv.ParseUint(p[2], 10, 48)
	if err1 != nil || err2 != nil {
		return nil
	}
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(p)-3))
	b = append(b, byte(rev), byte(len(p)-3), byte(auth>>40), byte(auth>>32), byte(auth>>24), byte(auth>>16), byte(auth>>8), byte(auth))
	for _, v := range p[3:] {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return nil
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	return b
}

// ndrw writes NDR with [unique] referent ids.
type ndrw struct {
	b   []byte
	ref uint32
}

func (w *ndrw) u32(v uint32) { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *ndrw) ptr() {
	w.ref += 4
	w.u32(0x20000 + w.ref)
}

// ustr writes an RPC_UNICODE_STRING's header; its buffer follows later with ustrBody.
func (w *ndrw) ustr(s string) {
	n := uint16(len(u16le(s)))
	w.b = binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(w.b, n), n)
	if s == "" {
		w.u32(0)
		return
	}
	w.ptr()
}

func (w *ndrw) ustrBody(s string) {
	if s == "" {
		return
	}
	u := u16le(s)
	w.u32(uint32(len(u) / 2))
	w.u32(0)
	w.u32(uint32(len(u) / 2))
	w.b = append(w.b, u...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

// PolicyDomain answers LsarQueryInformationPolicy(2) at level 3 (primary domain) or 5 (account domain).
func PolicyDomain(r *RPC, name, sid string) []byte {
	w := &ndrw{}
	w.ptr()
	w.u32(uint32(r.Info))
	w.ustr(name)
	w.ptr()
	w.ustrBody(name)
	w.b = append(w.b, SIDBytes(sid)...)
	w.u32(0)
	return RPCReply(r, w.b)
}

// LSAName is one LsarLookupSids answer: Use 8 (SidTypeUnknown) leaves the SID unmapped.
type LSAName struct {
	Use    uint16
	Name   string
	Domain int // index into the referenced domains, -1 when unmapped
}

// LookupSids answers LsarLookupSids: the referenced domains (name and SID pairs), one name per SID asked.
func LookupSids(r *RPC, domains [][2]string, names []LSAName) []byte {
	w := &ndrw{}
	mapped := uint32(0)
	for _, n := range names {
		if n.Use != 8 {
			mapped++
		}
	}
	w.ptr()
	w.u32(uint32(len(domains)))
	w.ptr()
	w.u32(32)
	w.u32(uint32(len(domains)))
	for _, d := range domains {
		w.ustr(d[0])
		w.ptr()
	}
	for _, d := range domains {
		w.ustrBody(d[0])
		w.b = append(w.b, SIDBytes(d[1])...)
	}
	w.u32(uint32(len(names)))
	w.ptr()
	w.u32(uint32(len(names)))
	for _, n := range names {
		w.b = binary.LittleEndian.AppendUint16(w.b, n.Use)
		w.b = append(w.b, 0, 0)
		w.ustr(n.Name)
		w.u32(uint32(int32(n.Domain)))
	}
	for _, n := range names {
		w.ustrBody(n.Name)
	}
	w.u32(mapped)
	switch {
	case mapped == 0:
		w.u32(0xC0000073) // STATUS_NONE_MAPPED
	case int(mapped) < len(names):
		w.u32(0x00000107) // STATUS_SOME_NOT_MAPPED
	default:
		w.u32(0)
	}
	return RPCReply(r, w.b)
}

// Fragment splits a response PDU into fragments of at most max bytes, as a server with that max_xmit_frag sends it.
func Fragment(pdu []byte, max int) []byte {
	if len(pdu) <= max || len(pdu) < 24 || pdu[2] != 2 {
		return pdu
	}
	hdr, stub := pdu[:24], pdu[24:]
	var out []byte
	for i := 0; i < len(stub); i += max - 24 {
		part := stub[i:min(i+max-24, len(stub))]
		h := append([]byte(nil), hdr...)
		h[3] = 0
		if i == 0 {
			h[3] |= 1
		}
		if i+len(part) == len(stub) {
			h[3] |= 2
		}
		binary.LittleEndian.PutUint16(h[8:], uint16(24+len(part)))
		binary.LittleEndian.PutUint32(h[16:], uint32(len(stub)-i)) // alloc hint: what is left
		out = append(append(out, h...), part...)
	}
	return out
}
