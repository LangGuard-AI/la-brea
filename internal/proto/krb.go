package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"strings"
	"time"
)

// KDCReq is a parsed AS-REQ (10) or TGS-REQ (12).
type KDCReq struct {
	MsgType int      `json:"msg_type"`
	CName   []string `json:"cname,omitempty"`
	Realm   string   `json:"realm"`
	SName   []string `json:"sname,omitempty"`
	Nonce   uint32   `json:"nonce"`
	ETypes  []int    `json:"etypes,omitempty"`
	Till    string   `json:"till,omitempty"`
	RTime   string   `json:"rtime,omitempty"`
	// PA-ENC-TIMESTAMP, if the client sent pre-authentication
	PAEType  int    `json:"pa_etype,omitempty"`
	PACipher []byte `json:"pa_cipher,omitempty"`
	HasAPReq bool   `json:"has_ap_req,omitempty"` // a TGS-REQ's PA-TGS-REQ
	// its AP-REQ: the presented ticket's enc-part and the authenticator
	TicketSName  []string `json:"ticket_sname,omitempty"`
	TicketEType  int      `json:"ticket_etype,omitempty"`
	TicketCipher []byte   `json:"ticket_cipher,omitempty"`
	AuthEType    int      `json:"auth_etype,omitempty"`
	AuthCipher   []byte   `json:"auth_cipher,omitempty"`
	APMutual     bool     `json:"ap_mutual,omitempty"` // ap-options mutual-required
	APMech       []byte   `json:"ap_mech,omitempty"`   // the SPNEGO mech an SMB AP-REQ came under
	// S4U: PA-FOR-USER's user (S4U2self), and for S4U2proxy (cname-in-addl-tkt) the additional ticket
	ForUser    []string `json:"for_user,omitempty"`
	S4UProxy   bool     `json:"s4u_proxy,omitempty"`
	AddlEType  int      `json:"addl_etype,omitempty"`
	AddlCipher []byte   `json:"addl_cipher,omitempty"`
}

func principal(t tlv) []string {
	kids, err := children(t.Body)
	if err != nil {
		return nil
	}
	names, ok := field(kids, 1)
	if !ok {
		return nil
	}
	parts, err := children(names.Body)
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range parts {
		out = append(out, string(p.Body))
	}
	return out
}

func parseKDCReq(b []byte) (*KDCReq, bool) {
	outer, _, err := readTLV(b)
	if err != nil || (outer.Tag != 0x6a && outer.Tag != 0x6c) {
		return nil, false
	}
	s, _, err := readTLV(outer.Body)
	if err != nil || s.Tag != 0x30 {
		return nil, false
	}
	kids, err := children(s.Body)
	if err != nil {
		return nil, false
	}
	r := &KDCReq{MsgType: int(outer.Tag & 0x1f)}
	if pa, ok := field(kids, 3); ok {
		items, _ := children(pa.Body)
		for _, it := range items {
			pk, err := children(it.Body)
			if err != nil {
				continue
			}
			typ, _ := field(pk, 1)
			val, _ := field(pk, 2)
			n, _ := derInt(typ)
			switch n {
			case 2: // PA-ENC-TIMESTAMP: EncryptedData
				if ed, _, err := readTLV(val.Body); err == nil {
					ek, _ := children(ed.Body)
					et, _ := field(ek, 0)
					c, _ := field(ek, 2)
					e, _ := derInt(et)
					r.PAEType, r.PACipher = int(e), append([]byte(nil), c.Body...)
				}
			case 1:
				r.apReq(val.Body)
			case 129: // PA-FOR-USER: its checksum binds it to the TGT's session key, which the requester holds anyway
				if fu, _, err := readTLV(val.Body); err == nil {
					if fk, err := children(fu.Body); err == nil {
						if un, ok := field(fk, 0); ok {
							r.ForUser = principal(un)
						}
					}
				}
			}
		}
	}
	body, ok := field(kids, 4)
	if !ok || body.Tag != 0x30 {
		return nil, false
	}
	bk, err := children(body.Body)
	if err != nil {
		return nil, false
	}
	if t, ok := field(bk, 0); ok && t.Tag == 0x03 && len(t.Body) > 2 {
		r.S4UProxy = t.Body[2]&0x02 != 0 // kdc-options bit 14, cname-in-addl-tkt
	}
	if t, ok := field(bk, 1); ok {
		r.CName = principal(t)
	}
	if t, ok := field(bk, 2); ok {
		r.Realm = string(t.Body)
	}
	if t, ok := field(bk, 3); ok {
		r.SName = principal(t)
	}
	if t, ok := field(bk, 5); ok {
		r.Till = string(t.Body)
	}
	if t, ok := field(bk, 6); ok {
		r.RTime = string(t.Body)
	}
	if t, ok := field(bk, 7); ok {
		n, _ := derInt(t)
		r.Nonce = uint32(n)
	}
	if t, ok := field(bk, 11); ok { // additional-tickets: the first one's enc-part
		if tks, err := children(t.Body); err == nil && len(tks) > 0 && tks[0].Tag == 0x61 {
			if ts, _, err := readTLV(tks[0].Body); err == nil {
				tk, _ := children(ts.Body)
				if ed, ok := field(tk, 3); ok {
					r.AddlEType, r.AddlCipher = encData(ed)
				}
			}
		}
	}
	if t, ok := field(bk, 8); ok {
		ets, _ := children(t.Body)
		for _, e := range ets {
			if n, ok := derInt(e); ok && len(r.ETypes) < 32 {
				r.ETypes = append(r.ETypes, int(n))
			}
		}
	}
	return r, true
}

// ---- crypto (RFC 3961, 3962, 4757) ----

const (
	ETypeAES128 = 17
	ETypeAES256 = 18
	ETypeRC4    = 23
)

// Key derives a user's long-term key for an encryption type; salt is the realm plus the user name.
func Key(etype int, password, salt string) []byte {
	switch etype {
	case ETypeRC4:
		h := NTHash(password)
		return h[:]
	case ETypeAES128, ETypeAES256:
		n := 16
		if etype == ETypeAES256 {
			n = 32
		}
		return aesKey(password, salt, 4096, n)
	}
	return nil
}

func aesKey(password, salt string, iter, n int) []byte {
	tk, _ := pbkdf2.Key(sha1.New, password, []byte(salt), iter, n)
	return dk(tk, []byte("kerberos"))
}

// nfold is RFC 3961's n-fold of in to n bytes.
func nfold(in []byte, n int) []byte {
	inBits := len(in) * 8
	l := lcm(len(in), n)
	buf := make([]byte, l)
	for i := 0; i < l/len(in); i++ {
		// copy i: in rotated right by 13*i bits
		rot := 13 * i
		for j := 0; j < len(in)*8; j++ {
			src := ((j-rot)%inBits + inBits) % inBits
			if in[src/8]>>(7-src%8)&1 == 1 {
				pos := i*len(in)*8 + j
				buf[pos/8] |= 1 << (7 - pos%8)
			}
		}
	}
	out := make([]byte, n)
	for off := 0; off < l; off += n {
		carry := 0
		for k := n - 1; k >= 0; k-- {
			s := int(out[k]) + int(buf[off+k]) + carry
			out[k], carry = byte(s), s>>8
		}
		for k := n - 1; carry != 0 && k >= 0; k-- {
			s := int(out[k]) + carry
			out[k], carry = byte(s), s>>8
		}
	}
	return out
}

func lcm(a, b int) int {
	g, x := a, b
	for x != 0 {
		g, x = x, g%x
	}
	return a / g * b
}

// dk is DK(key, constant) for the AES types: DR's output is the key (random-to-key is identity).
func dk(key, constant []byte) []byte {
	blk, _ := aes.NewCipher(key)
	in := nfold(constant, 16)
	var out []byte
	for len(out) < len(key) {
		next := make([]byte, 16)
		blk.Encrypt(next, in)
		out = append(out, next...)
		in = next
	}
	return out[:len(key)]
}

func usageConst(usage uint32, kind byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, usage), kind)
}

// Decrypt opens EncryptedData's cipher with key; ok is false when the integrity check fails,
// which is how a wrong password shows.
func Decrypt(etype int, key []byte, usage uint32, c []byte) (plain []byte, ok bool) {
	switch etype {
	case ETypeRC4:
		if len(c) < 24 {
			return nil, false
		}
		k1 := hmacMD5(key, binary.LittleEndian.AppendUint32(nil, rc4Usage(usage)))
		k3 := hmacMD5(k1, c[:16])
		p := make([]byte, len(c)-16)
		r, _ := rc4.NewCipher(k3)
		r.XORKeyStream(p, c[16:])
		if !hmac.Equal(hmacMD5(k1, p), c[:16]) {
			return nil, false
		}
		return p[8:], true
	case ETypeAES128, ETypeAES256:
		if len(key) == 0 || len(c) < 16+12 {
			return nil, false
		}
		ke, ki := dk(key, usageConst(usage, 0xaa)), dk(key, usageConst(usage, 0x55))
		p, err := ctsDecrypt(ke, c[:len(c)-12])
		if err != nil {
			return nil, false
		}
		m := hmac.New(sha1.New, ki)
		m.Write(p)
		if !hmac.Equal(m.Sum(nil)[:12], c[len(c)-12:]) {
			return nil, false
		}
		return p[16:], true
	}
	return nil, false
}

// Encrypt is Decrypt's inverse, with a random confounder.
func Encrypt(etype int, key []byte, usage uint32, plain []byte) []byte {
	switch etype {
	case ETypeRC4:
		k1 := hmacMD5(key, binary.LittleEndian.AppendUint32(nil, rc4Usage(usage)))
		p := append(randBytes(8), plain...)
		sum := hmacMD5(k1, p)
		k3 := hmacMD5(k1, sum)
		r, _ := rc4.NewCipher(k3)
		out := make([]byte, len(p))
		r.XORKeyStream(out, p)
		return append(sum, out...)
	default:
		ke, ki := dk(key, usageConst(usage, 0xaa)), dk(key, usageConst(usage, 0x55))
		p := append(randBytes(16), plain...)
		m := hmac.New(sha1.New, ki)
		m.Write(p)
		return append(ctsEncrypt(ke, p), m.Sum(nil)[:12]...)
	}
}

// rc4Usage maps RFC 4120 key usages to RFC 4757's message types.
func rc4Usage(u uint32) uint32 {
	switch u {
	case 3:
		return 8
	case 9:
		return 8
	case 23:
		return 13
	}
	return u
}

func hmacMD5(k, msg []byte) []byte {
	m := hmac.New(md5.New, k)
	m.Write(msg)
	return m.Sum(nil)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func ctsEncrypt(key, p []byte) []byte {
	blk, _ := aes.NewCipher(key)
	iv := make([]byte, 16)
	if len(p) == 16 {
		out := make([]byte, 16)
		blk.Encrypt(out, p)
		return out
	}
	padded := append(append([]byte{}, p...), make([]byte, (16-len(p)%16)%16)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
	n := len(out)
	// swap the last two blocks, then drop the padding from what is now last
	last, prev := append([]byte{}, out[n-16:]...), append([]byte{}, out[n-32:n-16]...)
	copy(out[n-32:], last)
	copy(out[n-16:], prev)
	return out[:len(p)]
}

type ctsErr struct{}

func (ctsErr) Error() string { return "cts: short input" }

func ctsDecrypt(key, c []byte) ([]byte, error) {
	if len(c) < 16 {
		return nil, ctsErr{}
	}
	blk, _ := aes.NewCipher(key)
	if len(c) == 16 {
		out := make([]byte, 16)
		blk.Decrypt(out, c)
		return out, nil
	}
	m := len(c) % 16
	if m == 0 {
		m = 16
	}
	full := len(c) - m - 16 // bytes before the second-to-last block
	out := make([]byte, len(c))
	prev := make([]byte, 16)
	if full > 0 {
		cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(out[:full], c[:full])
		copy(prev, c[full-16:full])
	}
	cn1, cn := c[full:full+16], c[full+16:]
	d := make([]byte, 16)
	blk.Decrypt(d, cn1)
	for i := 0; i < m; i++ {
		out[full+16+i] = d[i] ^ cn[i]
	}
	cprev := append(append([]byte{}, cn...), d[m:]...)
	blk.Decrypt(out[full:full+16], cprev)
	for i := 0; i < 16; i++ {
		out[full+i] ^= prev[i]
	}
	return out, nil
}

// ---- messages ----

// Salt is the AES salt Windows uses: the upper-case realm and the account name as stored.
func Salt(realm, user string) string { return strings.ToUpper(realm) + user }

func principalName(typ int64, names ...string) []byte {
	var s [][]byte
	for _, n := range names {
		s = append(s, genStr(n))
	}
	return seq(ctx(0, intDER(typ)), ctx(1, seq(s...)))
}

const (
	ErrCPrincipalUnknown = 6
	ErrClientRevoked     = 18
	ErrPreauthFailed     = 24
	ErrPreauthRequired   = 25
	ErrETypeNoSupp       = 14
	ErrSPrincipalUnknown = 7
	ErrAPModified        = 41
	ErrSkew              = 37
)

// KRBError builds a KRB-ERROR. For PREAUTH_REQUIRED, etypes and salt go into ETYPE-INFO2.
func KRBError(code int, realm string, sname []string, now time.Time, etypes []int, salt string) []byte {
	parts := [][]byte{ctx(0, intDER(5)), ctx(1, intDER(30)), ctx(4, genTime(now)), ctx(5, intDER(int64(now.Nanosecond()/1000))),
		ctx(6, intDER(int64(code))), ctx(9, genStr(strings.ToUpper(realm))), ctx(10, principalName(2, sname...))}
	if code == ErrPreauthRequired {
		var info [][]byte
		for _, e := range etypes {
			entry := [][]byte{ctx(0, intDER(int64(e)))}
			if e != ETypeRC4 {
				entry = append(entry, ctx(1, genStr(salt)))
			}
			info = append(info, seq(entry...))
		}
		pa := func(t int64, v []byte) []byte { return seq(ctx(1, intDER(t)), ctx(2, octets(v))) }
		methods := seq(pa(19, seq(info...)), pa(2, nil), pa(16, nil), pa(15, nil))
		parts = append(parts, ctx(12, octets(methods)))
	}
	return app(30, seq(parts...))
}

// forwardable, renewable, initial, pre-authent. Windows also sets 0x00010000 (enc-pa-rep)
// and sends a checksum of the request; MIT clients reject the flag without the checksum.
const ticketFlags = 0x40e00000

// PATimestamp reads patimestamp from a decrypted PA-ENC-TS-ENC: the first GeneralizedTime
// ([0] KerberosTime, always "YYYYMMDDHHMMSSZ" in Kerberos).
func PATimestamp(plain []byte) (time.Time, bool) {
	for i := 0; i+17 <= len(plain); i++ {
		if plain[i] == 0x18 && plain[i+1] == 15 {
			t, err := time.Parse("20060102150405Z", string(plain[i+2:i+17]))
			return t, err == nil
		}
	}
	return time.Time{}, false
}
