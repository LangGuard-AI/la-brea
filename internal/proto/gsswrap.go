package proto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"sync"
)

// KrbWrap is RFC 4121 per-message sealing for one Kerberos-authenticated WinRM connection, as
// gss_wrap_iov makes it for WinRM: confidentiality, EC 0 and RRC 28, so the header a body carries
// is the 16-byte token header and the first 44 bytes of the rotated ciphertext. RC4 session keys
// use the RFC 4757 token instead (rc4Unseal, rc4Seal). A client that only signs (LDAP signing
// without sealing) gets signed replies back.
type KrbWrap struct {
	mu     sync.Mutex
	etype  int
	key    []byte
	sentBy byte // 0x04 when the acceptor sent a subkey; this side never does
	seq    uint64
	integ  bool // the client's last token was signed, not sealed
}

const krbRRC = 28

// NewKrbWrap sets up sealing with the context key (the initiator's subkey, else the ticket's
// session key) and the acceptor's first sequence number, as its AP-REP announced.
func NewKrbWrap(etype int, key []byte, acceptorSeq uint32) *KrbWrap {
	return &KrbWrap{etype: etype, key: key, seq: uint64(acceptorSeq)}
}

// Unseal opens a wrap token from the initiator: hdr is the token header and the start of the rotated
// ciphertext, data the rest.
func (w *KrbWrap) Unseal(hdr, data []byte) ([]byte, bool) {
	if w.etype == ETypeRC4 {
		return w.rc4Unseal(hdr, data)
	}
	if w.etype != ETypeAES256 && w.etype != ETypeAES128 || len(hdr) < 16 || hdr[0] != 5 || hdr[1] != 4 || hdr[2]&1 != 0 || hdr[3] != 0xff {
		return nil, false
	}
	ec, rrc := int(binary.BigEndian.Uint16(hdr[4:])), int(binary.BigEndian.Uint16(hdr[6:]))
	blob := append(append([]byte(nil), hdr[16:]...), data...)
	if len(blob) == 0 {
		return nil, false
	}
	rrc %= len(blob)
	blob = append(blob[rrc:], blob[:rrc]...) // undo the right rotation
	if hdr[2]&2 == 0 {                       // signed only: the plain text, then the checksum over it and the header
		if ec != 12 || len(blob) < 12 {
			return nil, false
		}
		p := blob[:len(blob)-12]
		if !hmac.Equal(w.mic(25, p, hdr[:16]), blob[len(p):]) {
			return nil, false
		}
		w.integ = true
		return p, true
	}
	p, ok := Decrypt(w.etype, w.key, 24, blob)
	if !ok || len(p) < 16+ec {
		return nil, false
	}
	copyHdr := p[len(p)-16:]
	if !bytes.Equal(copyHdr[:6], hdr[:6]) || !bytes.Equal(copyHdr[8:16], hdr[8:16]) {
		return nil, false
	}
	w.integ = false
	return p[:len(p)-16-ec], true
}

// mic is the RFC 4121 checksum of a signed-only token: HMAC-SHA1-96 with the usage's Kc over the
// data and the header with EC and RRC zeroed.
func (w *KrbWrap) mic(usage uint32, p, hdr []byte) []byte {
	h := hmac.New(sha1.New, dk(w.key, usageConst(usage, 0x99)))
	h.Write(p)
	h.Write(hdr[:4])
	h.Write([]byte{0, 0, 0, 0})
	h.Write(hdr[8:16])
	return h.Sum(nil)[:12]
}

// Seal seals a message for the initiator.
func (w *KrbWrap) Seal(plain []byte) (hdr, data []byte) {
	w.mu.Lock()
	seq := w.seq
	w.seq++
	w.mu.Unlock()
	if w.etype == ETypeRC4 {
		return w.rc4Seal(uint32(seq), plain)
	}
	if w.integ {
		tok := binary.BigEndian.AppendUint64([]byte{5, 4, 0x01 | w.sentBy, 0xff, 0, 12, 0, 0}, seq)
		return tok, append(append([]byte(nil), plain...), w.mic(23, plain, tok)...)
	}
	tok := []byte{5, 4, 0x03 | w.sentBy, 0xff, 0, 0, 0, 0} // sent by acceptor, sealed; EC 0, RRC 0 in the encrypted copy
	tok = binary.BigEndian.AppendUint64(tok, seq)
	enc := Encrypt(w.etype, w.key, 22, append(append([]byte(nil), plain...), tok...))
	rot := append(append([]byte(nil), enc[len(enc)-krbRRC:]...), enc[:len(enc)-krbRRC]...)
	binary.BigEndian.PutUint16(tok[6:], krbRRC)
	cut := len(rot) - len(plain)
	return append(tok, rot[:cut]...), rot[cut:]
}

// rc4Unseal takes the token after its GSS framing (whatever length that names: LDAP's covers the
// data too); hdr and data may split the rest anywhere after the token.
func (w *KrbWrap) rc4Unseal(hdr, data []byte) ([]byte, bool) {
	if len(hdr) > 2 && hdr[0] == 0x60 {
		n := 2
		if hdr[1]&0x80 != 0 {
			n += int(hdr[1] & 0x7f)
		}
		if len(hdr) < n+11 || !bytes.Equal(hdr[n:n+11], rc4Frame[2:]) {
			return nil, false
		}
		hdr = hdr[n+11:]
	}
	rest := append(append([]byte(nil), hdr...), data...)
	if len(rest) < 32 || !bytes.Equal(rest[:4], rc4Tok[:4]) || !bytes.Equal(rest[6:8], rc4Tok[6:]) {
		return nil, false
	}
	tok, integ := rest[:32], rest[4] == 0xff && rest[5] == 0xff
	if !integ && !bytes.Equal(tok[4:6], rc4Tok[4:6]) {
		return nil, false
	}
	seq := make([]byte, 8)
	w.rc4SeqCipher(tok[16:24]).XORKeyStream(seq, tok[8:16])
	if !bytes.Equal(seq[4:], []byte{0, 0, 0, 0}) { // sent by the initiator
		return nil, false
	}
	conf, p := append([]byte(nil), tok[24:32]...), append([]byte(nil), rest[32:]...)
	if !integ {
		_, crypt := w.rc4Keys(tok, seq, nil, nil)
		crypt.XORKeyStream(conf, conf)
		crypt.XORKeyStream(p, p)
	}
	if sum, _ := w.rc4Keys(tok, seq, conf, p); !hmac.Equal(sum, tok[16:24]) {
		return nil, false
	}
	// RFC 1964 padding is 1 to 8 bytes of its length; impacket leaves it out when the data is
	// already a multiple of 8, and neither SOAP nor BER ends in such a run.
	if n := len(p); n > 0 && p[n-1] >= 1 && p[n-1] <= 8 && int(p[n-1]) <= n && bytes.Count(p[n-int(p[n-1]):], p[n-1:]) == int(p[n-1]) {
		p = p[:n-int(p[n-1])]
	}
	w.integ = integ
	return p, true
}

// RFC 4757 wrap token: the GSS framing, then TOK_ID 02 01, SGN_ALG HMAC, SEAL_ALG RC4 (ffff when
// only signed), filler, the encrypted sequence number, the checksum and the confounder.
var (
	rc4Frame = []byte{0x60, 0x2b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
	rc4Tok   = []byte{0x02, 0x01, 0x11, 0x00, 0x10, 0x00, 0xff, 0xff}
)

// rc4Keys gives the checksum over the token header, confounder and data, and the data cipher for
// the plain sequence number.
func (w *KrbWrap) rc4Keys(tok, seq, conf, data []byte) (cksum []byte, crypt *rc4.Cipher) {
	sum := md5.Sum(append(append(append([]byte{13, 0, 0, 0}, tok[:8]...), conf...), data...))
	cksum = hmacMD5(hmacMD5(w.key, []byte("signaturekey\x00")), sum[:])[:8]
	local := make([]byte, len(w.key))
	for i, b := range w.key {
		local[i] = b ^ 0xf0
	}
	crypt, _ = rc4.NewCipher(hmacMD5(hmacMD5(local, []byte{0, 0, 0, 0}), seq[:4]))
	return cksum, crypt
}

func (w *KrbWrap) rc4SeqCipher(cksum []byte) *rc4.Cipher {
	c, _ := rc4.NewCipher(hmacMD5(hmacMD5(w.key, []byte{0, 0, 0, 0}), cksum))
	return c
}

func (w *KrbWrap) rc4Seal(seq uint32, plain []byte) (hdr, data []byte) {
	tok := append([]byte(nil), rc4Tok...)
	if w.integ {
		tok[4], tok[5] = 0xff, 0xff
	}
	s := binary.BigEndian.AppendUint32(nil, seq)
	s = append(s, 0xff, 0xff, 0xff, 0xff) // sent by the acceptor
	conf := make([]byte, 8)
	rand.Read(conf)
	data = append(append([]byte(nil), plain...), 1) // RC4 is a stream cipher: one byte of padding
	cksum, crypt := w.rc4Keys(tok, s, conf, data)
	if !w.integ {
		crypt.XORKeyStream(conf, conf)
		crypt.XORKeyStream(data, data)
	}
	w.rc4SeqCipher(cksum).XORKeyStream(s, s)
	hdr = append(append(append(append(append([]byte(nil), rc4Frame...), tok...), s...), cksum...), conf...)
	return hdr, data
}

// Wrap seals a message as one gss_wrap token, as SASL (LDAP) carries it: an RC4 token's framing
// then covers the data too.
func (w *KrbWrap) Wrap(plain []byte) []byte {
	h, d := w.Seal(plain)
	if w.etype == ETypeRC4 {
		return der(0x60, append(h[2:], d...))
	}
	return append(h, d...)
}
