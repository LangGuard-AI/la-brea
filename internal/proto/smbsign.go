package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// SMB2 signing: HMAC-SHA256 for 2.x, AES-128-CMAC for 3.x, keys from the SP800-108 KDF.

func (s *SMBServer) setKey(key []byte) {
	switch {
	case len(key) == 0:
		s.signKey = nil
	case s.Dialect < 0x0300:
		s.signKey = append([]byte(nil), key...)
	case s.Dialect == 0x0311:
		s.signKey = smbKDF(key, "SMBSigningKey\x00", s.sess[:])
		if s.cipher == 2 {
			s.in, s.out = smbKDF(key, "SMBC2SCipherKey\x00", s.sess[:]), smbKDF(key, "SMBS2CCipherKey\x00", s.sess[:])
		}
	default:
		s.signKey = smbKDF(key, "SMB2AESCMAC\x00", []byte("SmbSign\x00"))
	}
}

// Sign signs one reply in place once the session has a key; it does nothing before.
func (s *SMBServer) Sign(msg []byte) {
	if s.signKey == nil || len(msg) < 64 {
		return
	}
	msg[16] |= 8
	clear(msg[48:64])
	var sig []byte
	if s.Dialect < 0x0300 {
		h := hmac.New(sha256.New, s.signKey)
		h.Write(msg)
		sig = h.Sum(nil)
	} else {
		sig = cmac(s.signKey, msg)
	}
	copy(msg[48:64], sig)
}

// Verify checks a signed request's signature; before the session has a key there is nothing to check.
func (s *SMBServer) Verify(m *SMB) bool {
	if s.signKey == nil || len(m.raw) < 64 {
		return true
	}
	msg := append([]byte(nil), m.raw...)
	want := append([]byte(nil), msg[48:64]...)
	s.Sign(msg)
	return hmac.Equal(msg[48:64], want)
}

// ValidateNegotiate is the FSCTL_VALIDATE_NEGOTIATE_INFO reply: what the NEGOTIATE reply said.
func (s *SMBServer) ValidateNegotiate() []byte {
	b := binary.LittleEndian.AppendUint32(nil, s.caps)
	b = append(b, s.GUID[:]...)
	return binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(b, 1), s.Dialect)
}

// Encrypted reports whether msg is an SMB2 TRANSFORM message.
func Encrypted(msg []byte) bool { return len(msg) >= 4 && string(msg[:4]) == "\xfdSMB" }

// Decrypt opens a TRANSFORM message with the session's AES-128-GCM key; ok is false if it does not open.
func (s *SMBServer) Decrypt(msg []byte) ([]byte, bool) {
	if len(msg) < 52+64 || s.in == nil {
		return nil, false
	}
	g := smbGCM(s.in)
	plain, err := g.Open(nil, msg[20:32], append(append([]byte(nil), msg[52:]...), msg[4:20]...), msg[20:52])
	return plain, err == nil
}

// Encrypt wraps a reply to an encrypted request in a TRANSFORM message.
func (s *SMBServer) Encrypt(out []byte, sessID uint64) []byte {
	h := make([]byte, 52)
	copy(h, "\xfdSMB")
	copy(h[20:32], randBytes(12))
	binary.LittleEndian.PutUint32(h[36:], uint32(len(out)))
	binary.LittleEndian.PutUint16(h[42:], 1)
	binary.LittleEndian.PutUint64(h[44:], sessID)
	sealed := smbGCM(s.out).Seal(nil, h[20:32], out, h[20:52])
	copy(h[4:20], sealed[len(sealed)-16:])
	return append(h, sealed[:len(sealed)-16]...)
}

func smbGCM(key []byte) cipher.AEAD {
	c, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(c)
	return g
}

func smbKDF(key []byte, label string, context []byte) []byte {
	h := hmac.New(sha256.New, key[:min(16, len(key))])
	h.Write([]byte{0, 0, 0, 1})
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write(context)
	h.Write([]byte{0, 0, 0, 128})
	return h.Sum(nil)[:16]
}

// cmac is AES-CMAC (RFC 4493).
func cmac(key, msg []byte) []byte {
	c, _ := aes.NewCipher(key)
	dbl := func(b []byte) []byte {
		o := make([]byte, 16)
		for i := 0; i < 16; i++ {
			o[i] = b[i] << 1
			if i < 15 {
				o[i] |= b[i+1] >> 7
			}
		}
		if b[0]&0x80 != 0 {
			o[15] ^= 0x87
		}
		return o
	}
	l := make([]byte, 16)
	c.Encrypt(l, l)
	k1 := dbl(l)
	n := max(1, (len(msg)+15)/16)
	last := make([]byte, 16)
	k := k1
	if len(msg) == 0 || len(msg)%16 != 0 {
		k = dbl(k1)
		r := copy(last, msg[(n-1)*16:])
		last[r] = 0x80
	} else {
		copy(last, msg[(n-1)*16:])
	}
	x := make([]byte, 16)
	for i := 0; i < n; i++ {
		blk := last
		if i < n-1 {
			blk = msg[16*i : 16*i+16]
		}
		for j := range x {
			x[j] ^= blk[j]
			if i == n-1 {
				x[j] ^= k[j]
			}
		}
		c.Encrypt(x, x)
	}
	return x
}
