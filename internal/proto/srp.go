package proto

import "encoding/binary"

// SASL SRP as cyrus-sasl's srp plug-in frames it (plugins/srp.c MakeBuffer/UnBuffer): every
// message is a u32 length and then items, mpi a u16 length and big-endian bytes, os a u8 length
// and bytes, utf8 a u16 length and text. The length must be the rest exactly, with nothing after
// the last item.

// SRPCreds is a client's SRP message read as either step: the server knows which it expects.
type SRPCreds struct {
	Start *SRPStart `json:"start,omitempty"`
	Step  *SRPStep  `json:"step,omitempty"`
}

// SRPStart is the client's first message: { utf8(U) utf8(I) utf8(sid) os(cn) }.
type SRPStart struct {
	U   string `json:"u"`
	I   string `json:"i"`
	SID string `json:"sid"`
	CN  []byte `json:"cn"`
}

// SRPStep is its second: { mpi(A) os(M1) utf8(o) os(cIV) }.
type SRPStep struct {
	A   []byte `json:"a"`
	M1  []byte `json:"m1"`
	O   string `json:"o"`
	CIV []byte `json:"civ"`
}

// srpBuf reads one SRP buffer of the item kinds in f (m, o, s, and c one raw byte); nil if it does not fit exactly.
func srpBuf(b []byte, f string) [][]byte {
	if len(b) < 4 || int64(binary.BigEndian.Uint32(b)) != int64(len(b)-4) {
		return nil
	}
	b = b[4:]
	var out [][]byte
	for _, k := range f {
		n, hdr := 0, 2
		switch {
		case k == 'c' && len(b) >= 1:
			n, hdr = 1, 0
		case k == 'o' && len(b) >= 1:
			n, hdr = int(b[0]), 1
		case k != 'o' && len(b) >= 2:
			n = int(binary.BigEndian.Uint16(b))
		default:
			return nil
		}
		if len(b)-hdr < n {
			return nil
		}
		out, b = append(out, b[hdr:hdr+n]), b[hdr+n:]
	}
	if len(b) != 0 {
		return nil
	}
	return out
}

func parseSRP(b []byte) *SRPCreds {
	c := &SRPCreds{}
	if p := srpBuf(b, "ssso"); p != nil {
		c.Start = &SRPStart{U: string(p[0]), I: string(p[1]), SID: string(p[2]), CN: p[3]}
	}
	if p := srpBuf(b, "moso"); p != nil {
		c.Step = &SRPStep{A: p[0], M1: p[1], O: string(p[2]), CIV: p[3]}
	}
	return c
}

// SRPBuffer frames items as cyrus-sasl's MakeBuffer does; kinds are m, o, s (and c, one byte, raw).
func SRPBuffer(kinds string, items ...[]byte) []byte {
	var body []byte
	for i, k := range kinds {
		switch k {
		case 'o':
			body = append(append(body, byte(len(items[i]))), items[i]...)
		case 'c':
			body = append(body, items[i]...)
		default:
			body = append(binary.BigEndian.AppendUint16(body, uint16(len(items[i]))), items[i]...)
		}
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// ParseSRPBuffer reads a buffer of trusted data (a recorded server message, a stored secret).
func ParseSRPBuffer(b []byte, kinds string) [][]byte { return srpBuf(b, kinds) }
