package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// TestKrbWrap seals as an initiator would (usage 24, RRC 28) and opens the acceptor's reply the same
// way back; the layout was checked against impacket's GSSAPI_AES256.
func TestKrbWrap(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	w := NewKrbWrap(ETypeAES256, key, 100)
	msg := []byte("<s:Envelope>request</s:Envelope>")
	tok := binary.BigEndian.AppendUint64([]byte{5, 4, 6, 0xff, 0, 0, 0, 0}, 42)
	enc := Encrypt(ETypeAES256, key, 24, append(append([]byte(nil), msg...), tok...))
	rot := append(append([]byte(nil), enc[len(enc)-28:]...), enc[:len(enc)-28]...)
	hdr := append(append([]byte(nil), tok[:6]...), 0, 28)
	hdr = append(append(hdr, tok[8:]...), rot[:44]...)
	if p, ok := w.Unseal(hdr, rot[44:]); !ok || !bytes.Equal(p, msg) {
		t.Fatalf("unseal: %v %q", ok, p)
	}
	rot[50] ^= 1
	if _, ok := w.Unseal(hdr, rot[44:]); ok {
		t.Fatal("a tampered token opened")
	}

	h, d := w.Seal([]byte("reply"))
	if len(h) != 60 || h[2] != 3 || binary.BigEndian.Uint64(h[8:]) != 100 {
		t.Fatalf("header %x", h)
	}
	blob := append(append([]byte(nil), h[16:]...), d...)
	blob = append(blob[28:], blob[:28]...)
	p, ok := Decrypt(ETypeAES256, key, 22, blob)
	if !ok || string(p[:5]) != "reply" {
		t.Fatalf("seal: %v %q", ok, p)
	}
}

// TestKrbWrapRC4 opens an RFC 4757 token impacket's GSSAPI_RC4 made (initiator, sequence 7) and
// checks the reply length; the reply was decrypted by hand with the RFC 4757 keys.
func TestKrbWrapRC4(t *testing.T) {
	key := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	w := NewKrbWrap(ETypeRC4, key, 100)
	hdr, _ := hex.DecodeString("602b06092a864886f712010202020111001000ffff115a59d5965820d31958ed8b2907fc5c9913c839e5e37f74")
	data, _ := hex.DecodeString("df4bedf7415edf92b85e6828fc1b41c5375b6240057e2edfb19be1f4fae9780516076f665212509a")
	if p, ok := w.Unseal(hdr, data); !ok || string(p) != "<s:Envelope>request body</s:Envelope>" {
		t.Fatalf("unseal: %v %q", ok, p)
	}
	data[3] ^= 1
	if _, ok := w.Unseal(hdr, data); ok {
		t.Fatal("a tampered token opened")
	}
	h, d := w.Seal([]byte("reply"))
	if len(h) != 45 || len(d) != 6 {
		t.Fatalf("sizes %d %d", len(h), len(d))
	}
}
