package proto

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"slices"
	"time"
)

// SMB is one parsed SMB message (the NetBIOS session header already removed by the core).
type SMB struct {
	SMB1Negotiate bool     `json:"smb1_negotiate,omitempty"` // an SMB1 NEGOTIATE that offers SMB2
	Command       uint16   `json:"command"`
	MessageID     uint64   `json:"message_id"`
	SessionID     uint64   `json:"session_id"`
	Credits       uint16   `json:"credits"`
	Dialects      []uint16 `json:"dialects,omitempty"`
	Caps          uint32   `json:"caps,omitempty"`    // NEGOTIATE: the client's capabilities
	Ciphers       []uint16 `json:"ciphers,omitempty"` // NEGOTIATE 3.1.1: encryption ciphers offered
	SHA512        bool     `json:"sha512,omitempty"`  // NEGOTIATE 3.1.1: SHA-512 preauth integrity offered
	Signed        bool     `json:"signed,omitempty"`
	Path          string   `json:"path,omitempty"` // TREE_CONNECT
	Token         []byte   `json:"token,omitempty"`
	SPNEGO        bool     `json:"spnego,omitempty"`
	MechTypes     []byte   `json:"mech_types,omitempty"` // a NegTokenInit's MechTypeList, signed by the final mechListMIC
	APReq         *KDCReq  `json:"ap_req,omitempty"`     // a Kerberos AP-REQ mech token
	NTLM          *NTLM    `json:"ntlm,omitempty"`

	TreeID      uint32   `json:"tree_id,omitempty"`
	Related     bool     `json:"related,omitempty"` // a compound member using the previous file id
	FileID      [16]byte `json:"file_id"`
	Name        string   `json:"name,omitempty"` // CREATE file name, QUERY_DIRECTORY pattern
	Access      uint32   `json:"access,omitempty"`
	Disposition uint32   `json:"disposition,omitempty"`
	Options     uint32   `json:"options,omitempty"`
	InfoType    byte     `json:"info_type,omitempty"`
	Class       byte     `json:"class,omitempty"` // QUERY_DIRECTORY / QUERY_INFO information class
	Flags       byte     `json:"flags,omitempty"` // QUERY_DIRECTORY flags
	Length      uint32   `json:"length,omitempty"`
	Offset      uint64   `json:"offset,omitempty"`
	CtlCode     uint32   `json:"ctl_code,omitempty"`
	Data        []byte   `json:"data,omitempty"` // WRITE data, IOCTL input
	RPC         *RPC     `json:"rpc,omitempty"`  // a DCERPC PDU in Data
	Next        *SMB     `json:"next,omitempty"` // the next command of a compound request
	raw         []byte   // the message as sent, for its signature
}

const (
	SMBNegotiate    = 0
	SMBSessionSetup = 1
	SMBLogoff       = 2
	SMBTreeConnect  = 3
	SMBTreeDisc     = 4
	SMBCreate       = 5
	SMBClose        = 6
	SMBFlush        = 7
	SMBRead         = 8
	SMBWrite        = 9
	SMBIoctl        = 11
	SMBEcho         = 13
	SMBQueryDir     = 14
	SMBQueryInfo    = 16
	SMBSetInfo      = 17

	StatusSuccess         = 0
	StatusMoreProcessing  = 0xC0000016
	StatusLogonFailure    = 0xC000006D
	StatusAccessDenied    = 0xC0000022
	StatusNotSupported    = 0xC00000BB
	StatusInvalidParam    = 0xC000000D
	StatusUserSessionGone = 0xC0000203
	StatusNoMoreFiles     = 0x80000006
	StatusInvalidClass    = 0xC0000003
	StatusEndOfFile       = 0xC0000011
	StatusNoSuchFile      = 0xC000000F
	StatusNameInvalid     = 0xC0000033
	StatusNameNotFound    = 0xC0000034
	StatusNameCollision   = 0xC0000035
	StatusPathNotFound    = 0xC000003A
	StatusDiskFull        = 0xC000007F
	StatusFileIsDir       = 0xC00000BA
	StatusBadNetworkName  = 0xC00000CC
	StatusNotDir          = 0xC0000103
	StatusFileClosed      = 0xC0000128
	StatusNetworkNameGone = 0xC00000C9
)

func parseSMB(b []byte) (*SMB, bool) { return parseSMBn(b, 0) }

func parseSMBn(b []byte, depth int) (*SMB, bool) {
	if len(b) >= 4 && bytes.Equal(b[:4], []byte("\xffSMB")) {
		if len(b) > 4 && b[4] == 0x72 && bytes.Contains(b, []byte("SMB 2.")) {
			return &SMB{SMB1Negotiate: true}, true
		}
		return nil, false
	}
	if len(b) < 64 || !bytes.Equal(b[:4], []byte("\xfeSMB")) {
		return nil, false
	}
	m := &SMB{Command: binary.LittleEndian.Uint16(b[12:]), Credits: binary.LittleEndian.Uint16(b[14:]),
		MessageID: binary.LittleEndian.Uint64(b[24:]), SessionID: binary.LittleEndian.Uint64(b[40:]),
		TreeID: binary.LittleEndian.Uint32(b[36:]), Related: binary.LittleEndian.Uint32(b[16:])&4 != 0,
		Signed: binary.LittleEndian.Uint32(b[16:])&8 != 0}
	end := len(b)
	if next := int(binary.LittleEndian.Uint32(b[20:])); next >= 64 && next%8 == 0 && next < len(b) && depth < 16 {
		end = next
		if m.Next, _ = parseSMBn(b[next:], depth+1); m.Next == nil {
			return nil, false
		}
	}
	m.raw = b[:end]
	body := b[64:end]
	u16 := func(at int) uint16 {
		if at+2 > len(body) {
			return 0
		}
		return binary.LittleEndian.Uint16(body[at:])
	}
	u32 := func(at int) uint32 {
		if at+4 > len(body) {
			return 0
		}
		return binary.LittleEndian.Uint32(body[at:])
	}
	fid := func(at int) {
		if at+16 <= len(body) {
			copy(m.FileID[:], body[at:])
		}
	}
	str := func(p []byte) string {
		u := make([]uint16, len(p)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(p[2*i:])
		}
		return string(utf16Decode(u))
	}
	buf := func(offAt, lenAt int) []byte {
		if len(body) < lenAt+2 || len(body) < offAt+2 {
			return nil
		}
		o, l := int(binary.LittleEndian.Uint16(body[offAt:]))-64, int(binary.LittleEndian.Uint16(body[lenAt:]))
		if o < 0 || o > len(body) || l > len(body)-o {
			return nil
		}
		return body[o : o+l]
	}
	switch m.Command {
	case SMBNegotiate:
		if len(body) < 36 {
			return nil, false
		}
		n := int(binary.LittleEndian.Uint16(body[2:]))
		m.Caps = u32(8)
		for i := 0; i < n && 36+2*i+2 <= len(body) && i < 64; i++ {
			m.Dialects = append(m.Dialects, binary.LittleEndian.Uint16(body[36+2*i:]))
		}
		// 3.1.1 negotiate contexts: type, length, 4 reserved, data; each 8-byte aligned.
		at, cnt := int(u32(28))-64, int(u16(32))
		for i := 0; i < cnt && i < 16 && at >= 0 && at+8 <= len(body); i++ {
			typ, l := u16(at), int(u16(at+2))
			if at+8+l > len(body) {
				break
			}
			d := body[at+8 : at+8+l]
			switch {
			case typ == 1 && len(d) >= 4: // preauth integrity: hash algorithm count, salt length, algorithms
				for j := 0; j < int(binary.LittleEndian.Uint16(d)) && 4+2*j+2 <= len(d); j++ {
					m.SHA512 = m.SHA512 || binary.LittleEndian.Uint16(d[4+2*j:]) == 1
				}
			case typ == 2 && len(d) >= 2: // encryption capabilities
				for j := 0; j < int(binary.LittleEndian.Uint16(d)) && 2+2*j+2 <= len(d) && j < 16; j++ {
					m.Ciphers = append(m.Ciphers, binary.LittleEndian.Uint16(d[2+2*j:]))
				}
			}
			at = (at + 8 + l + 7) &^ 7
		}
	case SMBSessionSetup:
		m.Token = append([]byte(nil), buf(12, 14)...)
		m.SPNEGO = isSPNEGO(m.Token)
		m.MechTypes = mechTypes(m.Token)
		if ap, mech := krbMechToken(m.Token); ap != nil {
			m.APReq = &KDCReq{APMech: mech}
			m.APReq.apReq(ap)
		}
		if t := findNTLM(m.Token); t != nil {
			m.NTLM, _ = parseNTLM(t)
		}
	case SMBTreeConnect:
		m.Path = str(buf(4, 6))
	case SMBCreate:
		m.Access, m.Disposition, m.Options = u32(24), u32(36), u32(40)
		m.Name = str(buf(44, 46))
	case SMBClose, SMBFlush:
		fid(8)
	case SMBRead, SMBWrite:
		m.Length, m.Offset = u32(4), uint64(u32(8))|uint64(u32(12))<<32
		fid(16)
		if m.Command == SMBWrite {
			if o := int(u16(2)) - 64; o >= 0 && o <= len(body) && int(m.Length) <= len(body)-o {
				m.Data = append([]byte(nil), body[o:o+int(m.Length)]...)
				m.RPC = parseRPC(m.Data)
			} else {
				return nil, false
			}
		}
	case SMBIoctl:
		m.CtlCode, m.Length = u32(4), u32(44)
		fid(8)
		if o, l := int(u32(24))-64, int(u32(28)); o >= 0 && o <= len(body) && l >= 0 && l <= len(body)-o {
			m.Data = append([]byte(nil), body[o:o+l]...)
			m.RPC = parseRPC(m.Data)
		}
	case SMBQueryDir:
		if len(body) > 3 {
			m.Class, m.Flags = body[2], body[3]
		}
		fid(8)
		m.Name, m.Length = str(buf(24, 26)), u32(28)
	case SMBSetInfo:
		if len(body) > 3 {
			m.InfoType, m.Class = body[2], body[3]
		}
		if len(body) >= 12 { // BufferLength is 32 bits here
			o, l := int(binary.LittleEndian.Uint16(body[8:]))-64, int(binary.LittleEndian.Uint32(body[4:]))
			if o >= 0 && o <= len(body) && l >= 0 && l <= len(body)-o {
				m.Data = append([]byte(nil), body[o:o+l]...)
			}
		}
		fid(16)
	case SMBQueryInfo:
		if len(body) > 3 {
			m.InfoType, m.Class = body[2], body[3]
		}
		m.Length = u32(4)
		fid(24)
	}
	return m, true
}

// SMBServer holds what the core keeps per connection to answer like Windows Server 2019.
type SMBServer struct {
	GUID    [16]byte
	Started time.Time
	Dialect uint16

	caps       uint32
	conn, sess [64]byte // 3.1.1 preauth integrity hashes of the connection and the session setup
	signKey    []byte
	cipher     uint16 // 2: AES-128-GCM negotiated
	in, out    []byte // encryption keys: client to server, server to client
}

func (s *SMBServer) header(m *SMB, status uint32, sessID uint64) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[6:], 1) // credit charge
	binary.LittleEndian.PutUint32(h[8:], status)
	binary.LittleEndian.PutUint16(h[12:], m.Command)
	binary.LittleEndian.PutUint16(h[14:], max(m.Credits, 1))
	binary.LittleEndian.PutUint32(h[16:], 1) // SERVER_TO_REDIR
	binary.LittleEndian.PutUint64(h[24:], m.MessageID)
	binary.LittleEndian.PutUint32(h[32:], 0xfeff) // process id
	binary.LittleEndian.PutUint32(h[36:], m.TreeID)
	binary.LittleEndian.PutUint64(h[40:], sessID)
	if m.Related {
		h[16] |= 4
	}
	return h
}

// Negotiate answers an SMB1 or SMB2 NEGOTIATE; ok is false when no dialect is shared. raw is the
// request as sent, for the 3.1.1 preauth integrity hash.
func (s *SMBServer) Negotiate(m *SMB, raw []byte, now time.Time) (out []byte, ok bool) {
	d := uint16(0)
	if m.SMB1Negotiate {
		d = 0x02ff
	} else {
		for _, x := range m.Dialects {
			if (x == 0x0202 || x == 0x0210 || x == 0x0300 || x == 0x0302 || x == 0x0311 && m.SHA512) && x > d {
				d = x
			}
		}
		if d == 0 {
			return s.Error(m, StatusNotSupported, 0), false
		}
	}
	s.Dialect = d
	sec := NegHints()
	b := make([]byte, 64)
	binary.LittleEndian.PutUint16(b[0:], 65)
	binary.LittleEndian.PutUint16(b[2:], 1) // signing enabled, not required
	binary.LittleEndian.PutUint16(b[4:], d)
	copy(b[8:], s.GUID[:])
	s.caps = 0x7 // DFS, leasing, large MTU
	if d >= 0x0300 {
		s.caps |= m.Caps & (0x08 | 0x20) // multi-channel, directory leasing: only when the client offers them, as Windows does
	}
	binary.LittleEndian.PutUint32(b[24:], s.caps)
	binary.LittleEndian.PutUint32(b[28:], 61440) // under proto.MaxMsg, so a full WRITE fits one message
	binary.LittleEndian.PutUint32(b[32:], 61440)
	binary.LittleEndian.PutUint32(b[36:], 61440)
	binary.LittleEndian.PutUint64(b[40:], filetime(now))
	binary.LittleEndian.PutUint64(b[48:], filetime(s.Started))
	binary.LittleEndian.PutUint16(b[56:], 128)
	binary.LittleEndian.PutUint16(b[58:], uint16(len(sec)))
	hm := *m
	hm.Command, hm.Credits = SMBNegotiate, 1
	out = append(append(s.header(&hm, 0, 0), b...), sec...)
	if d == 0x0311 {
		ctx := func(typ uint16, data []byte) {
			for len(out)%8 != 0 {
				out = append(out, 0)
			}
			out = binary.LittleEndian.AppendUint16(out, typ)
			out = binary.LittleEndian.AppendUint16(out, uint16(len(data)))
			out = append(append(out, 0, 0, 0, 0), data...)
		}
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
		binary.LittleEndian.PutUint32(out[64+60:], uint32(len(out)))
		ctx(1, append([]byte{1, 0, 32, 0, 1, 0}, randBytes(32)...)) // SHA-512 with a 32-byte salt
		n := uint16(1)
		if slices.Contains(m.Ciphers, 2) { // AES-128-GCM, never required
			// A client offering only AES-128-CCM gets no cipher (Windows would pick CCM): SMB 3.1.1 clients offer GCM too.
			ctx(2, []byte{1, 0, 2, 0})
			s.cipher = 2
			n++
		}
		binary.LittleEndian.PutUint16(out[64+6:], n)
		s.conn = sha512.Sum512(append(make([]byte, 64), raw...))
		s.conn = sha512.Sum512(append(s.conn[:], out...))
	}
	return out, true
}

// SessionSetup answers a SESSION_SETUP with a status and the server's security token. raw is the
// request as sent; key is the session key of a successful logon, from which the reply is signed.
func (s *SMBServer) SessionSetup(m *SMB, raw []byte, status uint32, sessID uint64, token, key []byte) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b[0:], 9)
	if token != nil {
		binary.LittleEndian.PutUint16(b[4:], 72)
		binary.LittleEndian.PutUint16(b[6:], uint16(len(token)))
	}
	if status != StatusSuccess && status != StatusMoreProcessing {
		return s.Error(m, status, sessID)
	}
	if m.SessionID == 0 {
		s.sess = s.conn
	}
	s.sess = sha512.Sum512(append(s.sess[:], raw...))
	out := append(append(s.header(m, status, sessID), b...), token...)
	if status == StatusMoreProcessing {
		s.sess = sha512.Sum512(append(s.sess[:], out...))
		return out
	}
	s.setKey(key)
	s.Sign(out)
	return out
}

// Simple answers LOGOFF and ECHO.
func (s *SMBServer) Simple(m *SMB, sessID uint64) []byte {
	return append(s.header(m, 0, sessID), 4, 0, 0, 0)
}

// Error is an SMB2 ERROR response.
func (s *SMBServer) Error(m *SMB, status uint32, sessID uint64) []byte {
	return append(s.header(m, status, sessID), 9, 0, 0, 0, 0, 0, 0, 0, 0)
}
