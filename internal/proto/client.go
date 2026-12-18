package proto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"strconv"
	"strings"
	"time"
)

// Client-side messages, for tests and the replay harness: what impacket or kinit would send.

// ClientNegotiate is an NTLM NEGOTIATE message.
func ClientNegotiate() []byte {
	b := append([]byte{}, ntlmSig...)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 0xe2088297)
	return append(b, make([]byte, 16)...)
}

// ClientAuthenticate answers a CHALLENGE message (found anywhere in chal) with an NTLMv2 response
// for the NT hash.
func ClientAuthenticate(chal []byte, user, domain string, ntHash [16]byte) []byte {
	b, _ := ClientAuthenticateKey(chal, user, domain, ntHash)
	return b
}

// ClientAuthenticateKey is ClientAuthenticate with a random session key sent by KEY_EXCH, returned.
func ClientAuthenticateKey(chal []byte, user, domain string, ntHash [16]byte) ([]byte, []byte) {
	m := findNTLM(chal)
	var sc [8]byte
	var info []byte
	if len(m) >= 48 {
		copy(sc[:], m[24:32])
		l, o := int(binary.LittleEndian.Uint16(m[40:])), int(binary.LittleEndian.Uint32(m[44:]))
		if o >= 0 && o+l <= len(m) {
			info = m[o : o+l]
		}
	}
	k := hmac.New(md5.New, ntHash[:])
	k.Write(utf16le(strings.ToUpper(user) + domain))
	owf := k.Sum(nil)
	blob := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	blob = binary.LittleEndian.AppendUint64(blob, filetime(time.Now()))
	blob = append(blob, randBytes(8)...)
	blob = append(append(append(blob, 0, 0, 0, 0), info...), 0, 0, 0, 0)
	h := hmac.New(md5.New, owf)
	h.Write(sc[:])
	h.Write(blob)
	nt := append(h.Sum(nil), blob...)
	sk := randBytes(16)
	bk := hmac.New(md5.New, owf)
	bk.Write(nt[:16])
	rc, _ := rc4.NewCipher(bk.Sum(nil))
	ek := make([]byte, 16)
	rc.XORKeyStream(ek, sk)
	d, u, w := utf16le(domain), utf16le(user), utf16le("KALI")
	off := 64
	b := append([]byte{}, ntlmSig...)
	b = binary.LittleEndian.AppendUint32(b, 3)
	b = fieldDesc(b, 0, off) // LM
	b = fieldDesc(b, len(nt), off)
	b = fieldDesc(b, len(d), off+len(nt))
	b = fieldDesc(b, len(u), off+len(nt)+len(d))
	b = fieldDesc(b, len(w), off+len(nt)+len(d)+len(u))
	b = fieldDesc(b, len(ek), off+len(nt)+len(d)+len(u)+len(w))
	b = binary.LittleEndian.AppendUint32(b, 0xe2088215)
	return bytes.Join([][]byte{b, nt, d, u, w, ek}, nil), sk
}

// SMB2Request wraps a body in an SMB2 header for a command.
func SMB2Request(cmd uint16, msgID, sessID uint64, body []byte) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 31)
	binary.LittleEndian.PutUint64(h[24:], msgID)
	binary.LittleEndian.PutUint64(h[40:], sessID)
	return append(h, body...)
}

// SMB2Negotiate is a NEGOTIATE body offering 2.0.2, 2.1 and 3.0.
func SMB2Negotiate() []byte {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], 3)
	binary.LittleEndian.PutUint16(b[4:], 1)
	return append(b, 0x02, 0x02, 0x10, 0x02, 0x00, 0x03)
}

// SMB2SessionSetup is a SESSION_SETUP body carrying a security token.
func SMB2SessionSetup(token []byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], 25)
	binary.LittleEndian.PutUint16(b[12:], 64+24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
	return append(b, token...)
}

// ASReq is an AS-REQ for user@realm; with password set it carries PA-ENC-TIMESTAMP in etype.
func ASReq(user, realm, password string, etype int, nonce uint32) []byte {
	realm = strings.ToUpper(realm)
	now := time.Now()
	var padata [][]byte
	if password != "" {
		ts := seq(ctx(0, genTime(now)), ctx(1, intDER(int64(now.Nanosecond()/1000))))
		enc := seq(ctx(0, intDER(int64(etype))), ctx(2, octets(Encrypt(etype, Key(etype, password, Salt(realm, user)), 1, ts))))
		padata = append(padata, seq(ctx(1, intDER(2)), ctx(2, octets(enc))))
	}
	body := seq(ctx(0, bitString(0x40810010)), ctx(1, principalName(1, user)), ctx(2, genStr(realm)),
		ctx(3, principalName(2, "krbtgt", realm)), ctx(5, genTime(now.Add(24*time.Hour))), ctx(7, intDER(int64(nonce))),
		ctx(8, seq(intDER(ETypeAES256), intDER(ETypeAES128), intDER(ETypeRC4))))
	parts := [][]byte{ctx(1, intDER(5)), ctx(2, intDER(10))}
	if padata != nil {
		parts = append(parts, ctx(3, seq(padata...)))
	}
	return app(10, seq(append(parts, ctx(4, body))...))
}

// SMB2TreeConnect is a TREE_CONNECT body for a UNC path.
func SMB2TreeConnect(path string) []byte {
	p := u16le(path)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b[0:], 9)
	binary.LittleEndian.PutUint16(b[4:], 64+8)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(p)))
	return append(b, p...)
}

// SMB2Create is a CREATE body opening name relative to the share.
func SMB2Create(name string, access, disposition, options uint32) []byte {
	p := u16le(name)
	b := make([]byte, 56)
	binary.LittleEndian.PutUint16(b[0:], 57)
	binary.LittleEndian.PutUint32(b[24:], access)
	binary.LittleEndian.PutUint32(b[32:], 7) // share read, write, delete
	binary.LittleEndian.PutUint32(b[36:], disposition)
	binary.LittleEndian.PutUint32(b[40:], options)
	binary.LittleEndian.PutUint16(b[44:], 64+56)
	binary.LittleEndian.PutUint16(b[46:], uint16(len(p)))
	return append(b, append(p, 0)...)
}

// SMB2QueryDir is a QUERY_DIRECTORY body for pattern in class.
func SMB2QueryDir(fid [16]byte, class byte, pattern string) []byte {
	p := u16le(pattern)
	b := make([]byte, 32)
	binary.LittleEndian.PutUint16(b[0:], 33)
	b[2] = class
	copy(b[8:], fid[:])
	binary.LittleEndian.PutUint16(b[24:], 64+32)
	binary.LittleEndian.PutUint16(b[26:], uint16(len(p)))
	binary.LittleEndian.PutUint32(b[28:], 65536)
	return append(b, p...)
}

// SMB2Read is a READ body.
func SMB2Read(fid [16]byte, length uint32, offset uint64) []byte {
	b := make([]byte, 49)
	binary.LittleEndian.PutUint16(b[0:], 49)
	binary.LittleEndian.PutUint32(b[4:], length)
	binary.LittleEndian.PutUint64(b[8:], offset)
	copy(b[16:], fid[:])
	return b
}

// SMB2Write is a WRITE body.
func SMB2Write(fid [16]byte, offset uint64, data []byte) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint16(b[0:], 49)
	binary.LittleEndian.PutUint16(b[2:], 64+48)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(data)))
	binary.LittleEndian.PutUint64(b[8:], offset)
	copy(b[16:], fid[:])
	return append(b, data...)
}

// SMB2SetInfo is a SET_INFO body for a file information class.
func SMB2SetInfo(fid [16]byte, class byte, data []byte) []byte {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint16(b[0:], 33)
	b[2], b[3] = 1, class
	binary.LittleEndian.PutUint32(b[4:], uint32(len(data)))
	binary.LittleEndian.PutUint16(b[8:], 64+32)
	copy(b[16:], fid[:])
	return append(b, data...)
}

// SMB2QueryInfo is a QUERY_INFO body: infoType 1 file, 2 volume, 3 security.
func SMB2QueryInfo(fid [16]byte, infoType, class byte, length uint32) []byte {
	b := make([]byte, 40)
	binary.LittleEndian.PutUint16(b[0:], 41)
	b[2], b[3] = infoType, class
	binary.LittleEndian.PutUint32(b[4:], length)
	binary.LittleEndian.PutUint32(b[16:], 7) // owner, group, DACL
	copy(b[24:], fid[:])
	return b
}

// SMB2Close is a CLOSE body.
func SMB2Close(fid [16]byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], 24)
	copy(b[8:], fid[:])
	return b
}

// SrvsvcBind is a DCERPC bind for srvsvc over NDR.
func SrvsvcBind(callID uint32) []byte {
	return rpcBind(callID, []byte{0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0})
}

// SvcctlBind is a DCERPC bind for svcctl (367abb81-9844-35f1-ad32-98f038001003 v2.0).
func SvcctlBind(callID uint32) []byte {
	return rpcBind(callID, []byte{0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3, 2, 0, 0, 0})
}

func rpcBind(callID uint32, iface []byte) []byte {
	b := []byte{0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0}
	return rpcHeader(RPCBind, callID, append(append(b, iface...), ndrSyntax...))
}

// RPCCall is a request PDU for opnum carrying an NDR stub.
func RPCCall(callID uint32, opnum uint16, stub []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(stub)))
	return rpcHeader(RPCRequest, callID, append(binary.LittleEndian.AppendUint16(append(b, 0, 0), opnum), stub...))
}

// NDRString is a conformant varying NUL-terminated UTF-16 string, padded to 4 bytes.
func NDRString(s string) []byte {
	le := binary.LittleEndian
	u := u16le(s + "\x00")
	b := le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, uint32(len(u)/2)), 0), uint32(len(u)/2))
	b = append(b, u...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// SrvsvcShareEnum is a NetrShareEnum request at level 1 for server.
func SrvsvcShareEnum(callID uint32, server string) []byte {
	le := binary.LittleEndian
	s := append(le.AppendUint32(nil, 0x20000), NDRString(server)...)
	s = le.AppendUint32(le.AppendUint32(s, 1), 1)
	s = le.AppendUint32(le.AppendUint32(le.AppendUint32(s, 0x20004), 0), 0)
	s = le.AppendUint32(le.AppendUint32(s, 0xffffffff), 0)
	return RPCCall(callID, 15, s)
}

// X224Request is an RDP Connection Request with a mstshash cookie asking for protocols.
func X224Request(cookie string, protocols uint32) []byte {
	p := append([]byte("Cookie: mstshash="+cookie+"\r\n"), 1, 0, 8, 0)
	p = binary.LittleEndian.AppendUint32(p, protocols)
	tpdu := append([]byte{byte(6 + len(p)), 0xe0, 0, 0, 0, 0, 0}, p...)
	return append([]byte{3, 0, byte((4 + len(tpdu)) >> 8), byte(4 + len(tpdu))}, tpdu...)
}

// NewNTLMClientSeal is the client's side of NTLMSeal: Seal for requests, Unseal for replies.
func NewNTLMClientSeal(sessionKey []byte, flags uint32) *NTLMSeal {
	n := NewNTLMSeal(sessionKey, flags)
	n.cSign, n.sSign, n.cSeal, n.sSeal = n.sSign, n.cSign, n.sSeal, n.cSeal
	return n
}

// LsaLookupSids is an LsarLookupSids request (one PDU, unfragmented) translating sids at level 1.
func LsaLookupSids(callID uint32, handle [20]byte, sids []string) []byte {
	le := binary.LittleEndian
	b := append(handle[:], 0, 0, 0, 0)
	le.PutUint32(b[20:], uint32(len(sids)))
	b = le.AppendUint32(le.AppendUint32(b, 0x20000), uint32(len(sids)))
	for i := range sids {
		b = le.AppendUint32(b, 0x20004+4*uint32(i))
	}
	for _, s := range sids {
		b = append(b, SIDBytes(s)...)
	}
	b = le.AppendUint32(le.AppendUint32(b, 0), 0)               // no translated names
	b = le.AppendUint32(append(le.AppendUint16(b, 1), 0, 0), 0) // level 1, padding, mapped count
	return RPCCall(callID, 15, b)
}

// SPNEGOKerberos is a SESSION_SETUP token carrying an AP-REQ for ticket (as a Kerberos SMB client
// sends it): GSS-wrapped, with an authenticator subkey and, if mutual, a request for the AP-REP.
func SPNEGOKerberos(ticket []byte, sessEType int, sessKey []byte, user, realm string, subKey []byte, mutual bool) []byte {
	now := time.Now()
	auth := app(2, seq(ctx(0, intDER(5)), ctx(1, genStr(strings.ToUpper(realm))), ctx(2, principalName(1, user)),
		ctx(4, intDER(int64(now.Nanosecond()/1000))), ctx(5, genTime(now)), ctx(6, seq(ctx(0, intDER(int64(sessEType))), ctx(1, octets(subKey))))))
	opts := uint32(0)
	if mutual {
		opts = 0x20000000
	}
	apReq := app(14, seq(ctx(0, intDER(5)), ctx(1, intDER(14)), ctx(2, bitString(opts)), ctx(3, ticket),
		ctx(4, seq(ctx(0, intDER(int64(sessEType))), ctx(2, octets(Encrypt(sessEType, sessKey, 11, auth)))))))
	return app(0, oidSPNEGO, ctx(0, seq(ctx(0, seq(oidMSKrb5, oidKrb5)), ctx(2, octets(app(0, oidKrb5, []byte{1, 0}, apReq))))))
}

// ---- LDAP client messages, for tests and the self-test ----

// LDAPBindSimple is a simple BindRequest.
func LDAPBindSimple(id int64, name, password string) []byte {
	return seq(intDER(id), der(0x60, intDER(3), octets([]byte(name)), der(0x80, []byte(password))))
}

// LDAPBindSicily is a sicily BindRequest: tag 0x89 discovery, 0x8a negotiate, 0x8b response, with an NTLM message.
func LDAPBindSicily(id int64, tag byte, ntlm []byte) []byte {
	return seq(intDER(id), der(0x60, intDER(3), octets(nil), der(tag, ntlm)))
}

// LDAPBindSASL is a SASL BindRequest with a mechanism's credentials.
func LDAPBindSASL(id int64, mech string, creds []byte) []byte {
	return seq(intDER(id), der(0x60, intDER(3), octets(nil), der(0xa3, append(octets([]byte(mech)), octets(creds)...))))
}

// LDAPSearchReq is a SearchRequest with an encoded filter, optionally with the paged results control.
func LDAPSearchReq(id int64, base string, scope byte, filter []byte, attrs []string, pageSize int, cookie []byte) []byte {
	var al [][]byte
	for _, a := range attrs {
		al = append(al, octets([]byte(a)))
	}
	parts := [][]byte{intDER(id), der(0x63, octets([]byte(base)), enumerated(scope), enumerated(0), intDER(0), intDER(0), der(0x01, []byte{0}), filter, seq(al...))}
	if pageSize > 0 {
		parts = append(parts, ctx(0, seq(octets([]byte(ldapPagedOID)), octets(seq(intDER(int64(pageSize)), octets(cookie))))))
	}
	return seq(parts...)
}

func LDAPEq(attr, val string) []byte { return der(0xa3, octets([]byte(attr)), octets([]byte(val))) }
func LDAPPresent(attr string) []byte { return der(0x87, []byte(attr)) }
func LDAPAnd(fs ...[]byte) []byte    { return der(0xa0, fs...) }
func LDAPOr(fs ...[]byte) []byte     { return der(0xa1, fs...) }
func LDAPBitAnd(attr string, v int) []byte {
	return der(0xa9, der(0x81, []byte("1.2.840.113556.1.4.803")), der(0x82, []byte(attr)), der(0x83, []byte(strconv.Itoa(v))))
}

// LDAPAddReq is an AddRequest.
func LDAPAddReq(id int64, dn string, attrs []LDAPAttr) []byte {
	return seq(intDER(id), der(0x68, octets([]byte(dn)), seq(ldapAttrList(attrs)...)))
}

// LDAPModifyReq is a ModifyRequest.
func LDAPModifyReq(id int64, dn string, changes []LDAPChange) []byte {
	var cs [][]byte
	for _, c := range changes {
		cs = append(cs, seq(enumerated(byte(c.Op)), ldapAttrList([]LDAPAttr{c.Attr})[0]))
	}
	return seq(intDER(id), der(0x66, octets([]byte(dn)), seq(cs...)))
}

// LDAPDelReq is a DelRequest.
func LDAPDelReq(id int64, dn string) []byte { return seq(intDER(id), der(0x4a, []byte(dn))) }

func ldapAttrList(attrs []LDAPAttr) [][]byte {
	var list [][]byte
	for _, a := range attrs {
		var vals [][]byte
		for _, v := range a.Vals {
			vals = append(vals, octets(v))
		}
		list = append(list, seq(octets([]byte(a.Name)), der(0x31, vals...)))
	}
	return list
}
