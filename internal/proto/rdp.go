package proto

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

func utf16Decode(u []uint16) []rune { return utf16.Decode(u) }

// X224 is a parsed X.224 Connection Request (in its TPKT).
type X224 struct {
	Cookie    string `json:"cookie,omitempty"` // mstshash=user
	Protocols uint32 `json:"protocols"`        // requested: 1 TLS, 2 CredSSP, 8 CredSSP with early authorization
	HasNeg    bool   `json:"has_neg"`
}

func parseX224(b []byte) (*X224, bool) {
	if len(b) < 11 || b[0] != 3 || b[5] != 0xe0 {
		return nil, false
	}
	x := &X224{}
	rest := b[11:]
	if i := bytes.Index(rest, []byte("\r\n")); bytes.HasPrefix(rest, []byte("Cookie: ")) && i > 0 {
		x.Cookie = string(rest[8:i])
		rest = rest[i+2:]
	}
	if len(rest) >= 8 && rest[0] == 1 {
		x.HasNeg, x.Protocols = true, binary.LittleEndian.Uint32(rest[4:])
	}
	return x, true
}

// ConnectionConfirm answers a request: the security protocol chosen, or failure code 5
// (HYBRID_REQUIRED_BY_SERVER) when the client cannot do network level authentication.
func ConnectionConfirm(x *X224) (out []byte, ok bool) {
	neg := []byte{2, 0x1f, 8, 0}
	proto := uint32(2)
	switch {
	case x.Protocols&8 != 0:
		proto = 8
	case x.Protocols&2 != 0:
	default:
		neg, proto = []byte{3, 0, 8, 0}, 5
	}
	neg = binary.LittleEndian.AppendUint32(neg, proto)
	tpdu := append([]byte{6 + 8, 0xd0, 0, 0, 0x12, 0x34, 0}, neg...)
	return append([]byte{3, 0, 0, byte(4 + len(tpdu))}, tpdu...), neg[0] == 2
}

// TSRequest is a parsed CredSSP message.
type TSRequest struct {
	Version int64   `json:"version"`
	Token   []byte  `json:"token,omitempty"`
	SPNEGO  bool    `json:"spnego,omitempty"`
	NTLM    *NTLM   `json:"ntlm,omitempty"`
	KDC     *KDCReq `json:"kerberos,omitempty"` // a Kerberos AP-REQ in the SPNEGO token
	// PubKeyAuth and AuthInfo are sealed with the NTLM or Kerberos context: the TLS key binding and the TSCredentials.
	PubKeyAuth []byte `json:"pub_key_auth,omitempty"`
	AuthInfo   []byte `json:"auth_info,omitempty"`
	Nonce      []byte `json:"nonce,omitempty"` // version 5+: mixed into the key binding hashes
}

func parseTSRequest(b []byte) (*TSRequest, bool) {
	s, _, err := readTLV(b)
	if err != nil || s.Tag != 0x30 {
		return nil, false
	}
	kids, err := children(s.Body)
	if err != nil {
		return nil, false
	}
	r := &TSRequest{}
	if v, ok := field(kids, 0); ok {
		r.Version, _ = derInt(v)
	}
	if nd, ok := field(kids, 1); ok { // SEQUENCE OF SEQUENCE { [0] OCTET STRING }
		if items, err := children(nd.Body); err == nil && len(items) > 0 {
			if ik, err := children(items[0].Body); err == nil {
				if tok, ok := field(ik, 0); ok {
					r.Token = append([]byte(nil), tok.Body...)
				}
			}
		}
	}
	for tag, dst := range map[int]*[]byte{2: &r.AuthInfo, 3: &r.PubKeyAuth, 5: &r.Nonce} {
		if v, ok := field(kids, tag); ok && v.Tag == 0x04 {
			*dst = append([]byte(nil), v.Body...)
		}
	}
	r.SPNEGO = isSPNEGO(r.Token)
	if t := findNTLM(r.Token); t != nil {
		r.NTLM, _ = parseNTLM(t)
	} else if ap, mech := gssKrbToken(r.Token); ap != nil {
		r.KDC = &KDCReq{APMech: mech}
		r.KDC.apReq(ap)
	}
	return r, true
}

// TSChallenge carries the server's NTLM token back in a TSRequest.
func TSChallenge(version int64, token []byte) []byte {
	return seq(ctx(0, intDER(min(version, 6))), ctx(1, seq(seq(ctx(0, octets(token))))))
}

// TSError reports a failed logon (an NTSTATUS) to a version 3+ client.
func TSError(version int64, status uint32) []byte {
	return seq(ctx(0, intDER(min(version, 6))), ctx(4, intDER(int64(status))))
}

// TSPubKey is the server's half of the CredSSP key binding.
func TSPubKey(version int64, pubKeyAuth []byte) []byte {
	return seq(ctx(0, intDER(min(version, 6))), ctx(3, octets(pubKeyAuth)))
}

// TSCreds is a decrypted TSCredentials: password credentials (type 1), or the type alone.
type TSCreds struct {
	Type     int64  `json:"type"`
	Domain   string `json:"domain,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

func parseTSCreds(b []byte) (*TSCreds, bool) {
	s, _, err := readTLV(b)
	if err != nil || s.Tag != 0x30 {
		return nil, false
	}
	kids, err := children(s.Body)
	if err != nil {
		return nil, false
	}
	c := &TSCreds{}
	if v, ok := field(kids, 0); ok {
		c.Type, _ = derInt(v)
	}
	o, ok := field(kids, 1)
	if !ok || c.Type != 1 || o.Tag != 0x04 {
		return c, true
	}
	ps, _, err := readTLV(o.Body)
	if err != nil || ps.Tag != 0x30 {
		return c, true
	}
	pk, err := children(ps.Body)
	if err != nil {
		return c, true
	}
	for tag, dst := range map[int]*string{0: &c.Domain, 1: &c.User, 2: &c.Password} {
		if v, ok := field(pk, tag); ok && v.Tag == 0x04 {
			*dst = utf16Str(v.Body)
		}
	}
	return c, true
}

// MCS is one client message after CredSSP: an MCS Connect-Initial (with its static channel count),
// a domain PDU, or the Client Info PDU sent on the I/O channel.
type MCS struct {
	Kind     string `json:"kind"` // connect, erect, attach, join, info, disconnect, data, other
	Channels int    `json:"channels,omitempty"`
	Channel  uint16 `json:"channel,omitempty"` // a join's channel
	Domain   string `json:"domain,omitempty"`  // Client Info PDU
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

func parseMCS(b []byte) (*MCS, bool) {
	if len(b) < 8 || b[0] != 3 || b[4] != 2 || b[5] != 0xf0 { // TPKT, X.224 Data
		return nil, false
	}
	d := b[7:]
	m := &MCS{Kind: "other"}
	if len(d) >= 2 && d[0] == 0x7f && d[1] == 0x65 { // Connect-Initial: count CS_NET's channels
		if i := bytes.Index(d, []byte("Duca")); i >= 0 {
			u := d[i+4:]
			if len(u) > 0 && u[0]&0x80 != 0 {
				u = u[min(2, len(u)):]
			} else if len(u) > 0 {
				u = u[1:]
			}
			for len(u) >= 4 {
				typ, n := binary.LittleEndian.Uint16(u), int(binary.LittleEndian.Uint16(u[2:]))
				if n < 4 || n > len(u) {
					break
				}
				if typ == 0xc003 && n >= 8 {
					m.Channels = min(int(binary.LittleEndian.Uint32(u[4:])), 31)
				}
				u = u[n:]
			}
		}
		m.Kind = "connect"
		return m, true
	}
	if len(d) == 0 {
		return m, true
	}
	switch d[0] >> 2 {
	case 1:
		m.Kind = "erect"
	case 8:
		m.Kind = "disconnect"
	case 10:
		m.Kind = "attach"
	case 14:
		m.Kind = "join"
		if len(d) >= 5 {
			m.Channel = binary.BigEndian.Uint16(d[3:])
		}
	case 25: // Send Data Request: initiator, channel, flags, PER length, then the security header
		m.Kind = "data"
		if len(d) < 7 {
			break
		}
		p := d[6:]
		if p[0]&0x80 != 0 {
			p = p[min(2, len(p)):]
		} else {
			p = p[1:]
		}
		if len(p) >= 4 && binary.LittleEndian.Uint16(p)&0x40 != 0 { // SEC_INFO_PKT
			m.Kind = "info"
			m.Domain, m.User, m.Password = clientInfo(p[4:])
		}
	}
	return m, true
}

// clientInfo reads TS_INFO_PACKET's domain, user name and password (Unicode, as every current client sends).
func clientInfo(p []byte) (domain, user, password string) {
	if len(p) < 18 {
		return
	}
	lens := []int{int(binary.LittleEndian.Uint16(p[8:])), int(binary.LittleEndian.Uint16(p[10:])), int(binary.LittleEndian.Uint16(p[12:]))}
	at := 18
	var out [3]string
	for i, n := range lens {
		if at+n > len(p) {
			return
		}
		out[i] = utf16Str(p[at : at+n])
		at += n + 2 // each string has a null terminator its length leaves out
	}
	return out[0], out[1], out[2]
}

func utf16Str(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// RDP server messages after CredSSP, each in a TPKT and X.224 Data TPDU. The server is user 1002,
// the I/O channel 1003, static channels from 1004, the client user 1007.
func x224Data(d []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{3, 0}, uint16(7+len(d))), append([]byte{2, 0xf0, 0x80}, d...)...)
}

func perLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{0x80 | byte(n>>8), byte(n)}
}

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

// MCSConnectResponse answers a Connect-Initial: TLS-secured (no RDP encryption), the I/O channel and
// one id per static channel.
func MCSConnectResponse(channels int, protocols uint32) []byte {
	le := binary.LittleEndian
	core := le.AppendUint32(le.AppendUint32(le.AppendUint32([]byte{0x01, 0x0c, 16, 0}, 0x00080004), protocols), 0)
	sec := le.AppendUint32(le.AppendUint32([]byte{0x02, 0x0c, 12, 0}, 0), 0)
	netLen := 8 + 2*channels + 2*(channels&1)
	net := le.AppendUint16(le.AppendUint16([]byte{0x03, 0x0c, byte(netLen), 0}, 1003), uint16(channels))
	for i := 0; i < channels; i++ {
		net = le.AppendUint16(net, uint16(1004+i))
	}
	if channels&1 == 1 {
		net = append(net, 0, 0)
	}
	user := append(append(core, sec...), net...)
	gcc := append([]byte{0, 5, 0, 0x14, 0x7c, 0, 1, 0x2a, 0x14, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0, 'M', 'c', 'D', 'n'}, perLen(len(user))...)
	gcc = append(gcc, user...)
	params := []byte{0x30, 0x1a, 2, 1, 34, 2, 1, 3, 2, 1, 0, 2, 1, 1, 2, 1, 0, 2, 1, 1, 2, 3, 0, 0xff, 0xf8, 2, 1, 2}
	body := append(append([]byte{0x0a, 1, 0, 2, 1, 0}, params...), 0x04)
	body = append(append(body, berLen(len(gcc))...), gcc...)
	return x224Data(append(append([]byte{0x7f, 0x66}, berLen(len(body))...), body...))
}

// MCSAttachUserConfirm gives the client user id 1007.
func MCSAttachUserConfirm() []byte { return x224Data([]byte{0x2e, 0, 0, 6}) }

// MCSChannelJoinConfirm grants a channel join.
func MCSChannelJoinConfirm(ch uint16) []byte {
	return x224Data(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{0x3e, 0, 0, 6}, ch), ch))
}

// RDPSetErrorInfo is the Set Error Info PDU on the I/O channel; clients show its reason when the
// server disconnects next.
func RDPSetErrorInfo(code uint32) []byte {
	le := binary.LittleEndian
	pdu := le.AppendUint16(le.AppendUint16(le.AppendUint16(nil, 22), 0x17), 1002) // share control: length, data PDU, source
	pdu = le.AppendUint32(pdu, 0x103ea)                                           // share id
	pdu = append(pdu, 0, 1)                                                       // pad, stream id
	pdu = le.AppendUint16(pdu, 4)                                                 // uncompressed length
	pdu = append(pdu, 0x2f, 0, 0, 0)                                              // PDUTYPE2_SET_ERROR_INFO_PDU, no compression
	pdu = le.AppendUint32(pdu, code)
	d := append(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{0x68}, 1), 1003), 0x70)
	return x224Data(append(append(d, perLen(len(pdu))...), pdu...))
}

// MCSDisconnect is the Disconnect Provider Ultimatum (user requested).
func MCSDisconnect() []byte { return x224Data([]byte{0x21, 0x80}) }
