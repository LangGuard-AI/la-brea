package proto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"strings"
	"time"
	"unicode/utf16"
)

var ntlmSig = []byte("NTLMSSP\x00")

// NTLM is a parsed NEGOTIATE (1) or AUTHENTICATE (3) message.
type NTLM struct {
	Type        int    `json:"type"`
	Flags       uint32 `json:"flags"`
	User        string `json:"user,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Workstation string `json:"workstation,omitempty"`
	NTResp      []byte `json:"nt_resp,omitempty"`
	EncKey      []byte `json:"enc_key,omitempty"` // EncryptedRandomSessionKey, with KEY_EXCH
}

// findNTLM returns the NTLM message inside b (raw, or wrapped in SPNEGO); nil if there is none.
// The rest of b after the signature is kept: NTLM fields are offsets from the signature.
func findNTLM(b []byte) []byte {
	if i := bytes.Index(b, ntlmSig); i >= 0 {
		return b[i:]
	}
	return nil
}

func parseNTLM(b []byte) (*NTLM, bool) {
	if len(b) < 12 || !bytes.Equal(b[:8], ntlmSig) {
		return nil, false
	}
	m := &NTLM{Type: int(binary.LittleEndian.Uint32(b[8:]))}
	switch m.Type {
	case 1:
		if len(b) >= 16 {
			m.Flags = binary.LittleEndian.Uint32(b[12:])
		}
		return m, true
	case 3:
		if len(b) < 64 {
			return nil, false
		}
		m.Flags = binary.LittleEndian.Uint32(b[60:])
		get := func(off int) []byte {
			l, o := int(binary.LittleEndian.Uint16(b[off:])), int(binary.LittleEndian.Uint32(b[off+4:]))
			if o < 0 || l > len(b) || o > len(b)-l {
				return nil
			}
			return b[o : o+l]
		}
		str := func(off int) string {
			v := get(off)
			if m.Flags&flagUnicode == 0 {
				return string(v)
			}
			u := make([]uint16, len(v)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(v[2*i:])
			}
			return string(utf16.Decode(u))
		}
		m.NTResp = append([]byte(nil), get(20)...)
		m.Domain, m.User, m.Workstation = str(28), str(36), str(44)
		m.EncKey = append([]byte(nil), get(52)...)
		return m, true
	}
	return nil, false
}

const (
	flagUnicode     = 0x00000001
	flagReqTarget   = 0x00000004
	flagSign        = 0x00000010
	flagSeal        = 0x00000020
	flagNTLM        = 0x00000200
	flagAlwaysSign  = 0x00008000
	flagTargetDom   = 0x00010000
	flagESS         = 0x00080000
	flagTargetInfo  = 0x00800000
	flagVersion     = 0x02000000
	flag128         = 0x20000000
	flagKeyExch     = 0x40000000
	flag56          = 0x80000000
	mirroredFlags   = flagSign | flagSeal | flagKeyExch | flag128 | flag56
	challengeFlags  = flagUnicode | flagReqTarget | flagNTLM | flagAlwaysSign | flagTargetDom | flagESS | flagTargetInfo | flagVersion
	windows2019Vers = "\x0a\x00\x63\x45\x00\x00\x00\x0f" // 10.0.17763, NTLMSSP revision 15
)

// Names are how a server names itself in NTLM and Kerberos.
type Names struct {
	NetBIOSDomain, NetBIOSComputer, DNSDomain, DNSComputer string
}

func filetime(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }

// Challenge builds a CHALLENGE message answering the client's NEGOTIATE flags.
func Challenge(clientFlags uint32, challenge [8]byte, n Names, now time.Time) []byte {
	av := func(id uint16, v []byte) []byte {
		b := binary.LittleEndian.AppendUint16(nil, id)
		return append(binary.LittleEndian.AppendUint16(b, uint16(len(v))), v...)
	}
	ts := binary.LittleEndian.AppendUint64(nil, filetime(now))
	info := bytes.Join([][]byte{av(2, utf16le(n.NetBIOSDomain)), av(1, utf16le(n.NetBIOSComputer)), av(4, utf16le(n.DNSDomain)),
		av(3, utf16le(n.DNSComputer)), av(5, utf16le(n.DNSDomain)), av(7, ts), av(0, nil)}, nil)
	target := utf16le(n.NetBIOSDomain)
	flags := challengeFlags | clientFlags&mirroredFlags
	b := append([]byte{}, ntlmSig...)
	b = binary.LittleEndian.AppendUint32(b, 2)
	b = fieldDesc(b, len(target), 56)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, challenge[:]...)
	b = append(b, make([]byte, 8)...)
	b = fieldDesc(b, len(info), 56+len(target))
	b = append(b, windows2019Vers...)
	return append(append(b, target...), info...)
}

func fieldDesc(b []byte, l, off int) []byte {
	b = binary.LittleEndian.AppendUint16(b, uint16(l))
	b = binary.LittleEndian.AppendUint16(b, uint16(l))
	return binary.LittleEndian.AppendUint32(b, uint32(off))
}

// SessionKeyV2 is the NTLMv2 session key a verified AUTHENTICATE carries: the session base key,
// or with KEY_EXCH the client's random key RC4-encrypted under it.
func SessionKeyV2(ntHash [16]byte, user, domain string, ntResp, encKey []byte, flags uint32) []byte {
	k := hmac.New(md5.New, ntHash[:])
	k.Write(utf16le(strings.ToUpper(user) + domain))
	h := hmac.New(md5.New, k.Sum(nil))
	h.Write(ntResp[:16])
	base := h.Sum(nil)
	if flags&flagKeyExch == 0 || len(encKey) != 16 {
		return base
	}
	c, _ := rc4.NewCipher(base)
	out := make([]byte, 16)
	c.XORKeyStream(out, encKey)
	return out
}

// ServerSign is the NTLMSSP signature (with extended session security) the server puts on its
// message number seq, e.g. the SPNEGO mechListMIC over the client's mechTypes.
func ServerSign(sessionKey []byte, flags uint32, seq uint32, msg []byte) []byte {
	key := func(magic string) []byte {
		s := md5.Sum(append(append([]byte(nil), sessionKey...), magic...))
		return s[:]
	}
	h := hmac.New(md5.New, key("session key to server-to-client signing key magic constant\x00"))
	h.Write(binary.LittleEndian.AppendUint32(nil, seq))
	h.Write(msg)
	sum := h.Sum(nil)[:8]
	if flags&flagKeyExch != 0 {
		c, _ := rc4.NewCipher(key("session key to server-to-client sealing key magic constant\x00"))
		c.XORKeyStream(sum, sum)
	}
	return binary.LittleEndian.AppendUint32(append([]byte{1, 0, 0, 0}, sum...), seq)
}

// VerifyV2 checks an NTLMv2 response against the NT hash of a candidate password.
// NTLMv1 and LM responses never verify: Windows Server 2019 refuses them by default.
func VerifyV2(ntHash [16]byte, user, domain string, challenge [8]byte, ntResp []byte) bool {
	if len(ntResp) < 16+28 {
		return false
	}
	k := hmac.New(md5.New, ntHash[:])
	k.Write(utf16le(strings.ToUpper(user) + domain))
	owf := k.Sum(nil)
	m := hmac.New(md5.New, owf)
	m.Write(challenge[:])
	m.Write(ntResp[16:])
	return hmac.Equal(m.Sum(nil), ntResp[:16])
}
