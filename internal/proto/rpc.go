package proto

import (
	"bytes"
	"encoding/binary"
)

// DCERPC over the srvsvc named pipe: enough for NetrShareEnum, which share enumeration
// (net view, smbclient -L, NetExec --shares) calls.

// RPC is one parsed DCERPC connection-oriented PDU.
type RPC struct {
	Type      byte     `json:"type"` // 0 request, 11 bind, 14 alter context
	CallID    uint32   `json:"call_id"`
	Contexts  []RPCCtx `json:"contexts,omitempty"`
	ContextID uint16   `json:"context_id,omitempty"`
	Opnum     uint16   `json:"opnum,omitempty"`
	Level     uint32   `json:"level,omitempty"` // NetrShareEnum's info level
	// svcctl: the context handle a call starts with, and CreateServiceW/OpenServiceW's names.
	Handle  [20]byte `json:"handle"`
	Service string   `json:"service,omitempty"`
	BinPath string   `json:"bin_path,omitempty"`
	// lsarpc: QueryInformationPolicy's info class and LookupSids' SIDs.
	Info uint16   `json:"info,omitempty"`
	SIDs []string `json:"sids,omitempty"`
	// samr: OpenUser's RID (34), OpenDomain's SID (7, in SIDs) and LookupDomain's name (5, in Service);
	// winreg: the key, value or file name after the handle (6, 15, 17, 20, in Service).
	RID uint32 `json:"rid,omitempty"`
	// Flags are the PDU's PFC flags; Frag is a request fragment's stub when the call spans several PDUs.
	Flags byte   `json:"flags,omitempty"`
	Frag  []byte `json:"frag,omitempty"`
}

// RPCCtx is one presentation context a bind offers; NDR is true if it offers 32-bit NDR.
type RPCCtx struct {
	ID  uint16 `json:"id"`
	NDR bool   `json:"ndr"`
}

const (
	RPCRequest = 0
	RPCBind    = 11
	RPCAlter   = 14
)

var ndrSyntax = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0}

func parseRPC(b []byte) *RPC {
	if len(b) < 16 || b[0] != 5 || b[1] != 0 || b[4]&0x10 == 0 { // little-endian only
		return nil
	}
	if fl := int(binary.LittleEndian.Uint16(b[8:])); fl >= 16 && fl <= len(b) {
		b = b[:fl]
	}
	r := &RPC{Type: b[2], CallID: binary.LittleEndian.Uint32(b[12:]), Flags: b[3]}
	switch r.Type {
	case RPCBind, RPCAlter:
		if len(b) < 28 {
			return nil
		}
		at := 28
		for i := 0; i < int(b[24]) && at+24 <= len(b); i++ {
			c := RPCCtx{ID: binary.LittleEndian.Uint16(b[at:])}
			n := int(b[at+2])
			at += 24
			for j := 0; j < n && at+20 <= len(b); j++ {
				c.NDR = c.NDR || bytes.Equal(b[at:at+20], ndrSyntax)
				at += 20
			}
			r.Contexts = append(r.Contexts, c)
		}
	case RPCRequest:
		if len(b) < 24 {
			return nil
		}
		r.ContextID, r.Opnum = binary.LittleEndian.Uint16(b[20:]), binary.LittleEndian.Uint16(b[22:])
		stub := b[24:]
		if b[3]&0x80 != 0 { // object UUID present
			stub = b[min(40, len(b)):]
		}
		// NetrShareEnum: [unique] ServerName, then the info level.
		at := 4
		if len(stub) >= 16 && binary.LittleEndian.Uint32(stub) != 0 {
			at = 16 + 2*int(binary.LittleEndian.Uint32(stub[12:])&0xffff)
			at = (at + 3) &^ 3
		}
		if at+4 <= len(stub) {
			r.Level = binary.LittleEndian.Uint32(stub[at:])
		}
		if r.Flags&3 != 3 {
			r.Frag = append([]byte(nil), stub...)
			return r
		}
		if len(stub) >= 20 {
			copy(r.Handle[:], stub)
		}
		if len(stub) >= 22 {
			r.Info = binary.LittleEndian.Uint16(stub[20:])
		}
		if r.Opnum == 15 {
			r.SIDs = parseSIDs(stub)
		}
		if r.Opnum == 34 && len(stub) >= 28 {
			r.RID = binary.LittleEndian.Uint32(stub[24:])
		}
		if r.Opnum == 7 {
			if sid, next := readSID(stub, 24); next > 0 {
				r.SIDs = []string{sid}
			}
		}
		if r.Opnum == 5 || r.Opnum == 6 || r.Opnum == 15 || r.Opnum == 17 || r.Opnum == 20 { // handle, then an RPC_UNICODE_STRING
			r.Service, _ = ndrString(stub, 28)
		}
		// svcctl CreateServiceW (12) and OpenServiceW (16): handle, then [ref] service name.
		if r.Opnum == 12 || r.Opnum == 16 {
			at := 20
			r.Service, at = ndrString(stub, at)
			if r.Opnum == 12 && at > 0 && at+4 <= len(stub) {
				if binary.LittleEndian.Uint32(stub[at:]) != 0 { // [unique] display name
					_, at = ndrString(stub, at+4)
				} else {
					at += 4
				}
				if at > 0 {
					r.BinPath, _ = ndrString(stub, at+16) // access, type, start type, error control
				}
			}
		}
	}
	return r
}

// ndrString reads a conformant varying UTF-16 string at at; next is the 4-aligned offset after it, -1 if it does not fit.
func ndrString(b []byte, at int) (s string, next int) {
	if at < 0 || at+12 > len(b) {
		return "", -1
	}
	n := int(binary.LittleEndian.Uint32(b[at+8:]))
	if n > 4096 || at+12+2*n > len(b) {
		return "", -1
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[at+12+2*i:])
	}
	if n > 0 && u[n-1] == 0 {
		u = u[:n-1]
	}
	return string(utf16Decode(u)), (at + 12 + 2*n + 3) &^ 3
}

// RPCReply is a response PDU carrying stub for request r.
func RPCReply(r *RPC, stub []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(stub)))
	b = binary.LittleEndian.AppendUint16(b, r.ContextID)
	return rpcHeader(2, r.CallID, append(append(b, 0, 0), stub...))
}

func rpcHeader(ptype byte, callID uint32, body []byte) []byte {
	h := []byte{5, 0, ptype, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(h[8:], uint16(16+len(body)))
	binary.LittleEndian.PutUint32(h[12:], callID)
	return append(h, body...)
}

// BindAck accepts a bind's NDR contexts on pipe (e.g. `\PIPE\srvsvc`) and rejects the rest.
func BindAck(r *RPC, pipe string) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16(le.AppendUint16(nil, 4280), 4280)
	b = le.AppendUint32(b, 0x12f5)
	if r.Type == RPCAlter {
		b = le.AppendUint16(b, 0)
	} else {
		b = le.AppendUint16(b, uint16(len(pipe)+1))
		b = append(append(b, pipe...), 0)
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, byte(len(r.Contexts)), 0, 0, 0)
	for _, c := range r.Contexts {
		if c.NDR {
			b = append(append(b, 0, 0, 0, 0), ndrSyntax...)
		} else {
			b = append(append(b, 2, 0, 2, 0), make([]byte, 20)...) // provider rejection: proposed transfer syntaxes not supported
		}
	}
	t := byte(12)
	if r.Type == RPCAlter {
		t = 15
	}
	return rpcHeader(t, r.CallID, b)
}

// RPCFault answers a request the pipe does not serve (nca_s_op_rng_error).
func RPCFault(r *RPC) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[4:], r.ContextID)
	binary.LittleEndian.PutUint32(b[8:], 0x1c010002)
	return rpcHeader(3, r.CallID, b)
}

// Share is one entry of a NetrShareEnum reply.
type Share struct {
	Name, Remark string
	Type         uint32
}

// ShareEnum answers NetrShareEnum at level 1 with shares; other levels get ERROR_INVALID_LEVEL.
func ShareEnum(r *RPC, shares []Share) []byte {
	le := binary.LittleEndian
	var s []byte
	str := func(v string) {
		u := u16le(v + "\x00")
		s = le.AppendUint32(le.AppendUint32(le.AppendUint32(s, uint32(len(u)/2)), 0), uint32(len(u)/2))
		s = append(s, u...)
		for len(s)%4 != 0 {
			s = append(s, 0)
		}
	}
	if r.Level != 1 {
		s = le.AppendUint32(le.AppendUint32(s, r.Level), r.Level)
		s = le.AppendUint32(s, 0)                     // null container
		s = le.AppendUint32(le.AppendUint32(s, 0), 0) // total entries, null resume handle
		s = le.AppendUint32(s, 124)
	} else {
		ref := uint32(0x20000)
		next := func() uint32 { ref += 4; return ref }
		s = le.AppendUint32(le.AppendUint32(s, 1), 1)
		s = le.AppendUint32(s, next())
		s = le.AppendUint32(le.AppendUint32(s, uint32(len(shares))), next())
		s = le.AppendUint32(s, uint32(len(shares)))
		for _, sh := range shares {
			s = le.AppendUint32(s, next())
			s = le.AppendUint32(s, sh.Type)
			s = le.AppendUint32(s, next())
		}
		for _, sh := range shares {
			str(sh.Name)
			str(sh.Remark)
		}
		s = le.AppendUint32(s, uint32(len(shares)))
		s = le.AppendUint32(le.AppendUint32(s, next()), 0) // resume handle
		s = le.AppendUint32(s, 0)
	}
	return RPCReply(r, s)
}
