package winshell

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// TestSAMHive checks what secretsdump relies on: the Lsa class names give back the boot key, and an
// account's V entry decrypts (AES, then the RID's DES keys) to its NT hash. impacket and regipy read the whole hive.
func TestSAMHive(t *testing.T) {
	h := &Host{Hostname: "BWP-WEB01", Local: []string{"Administrator", "bwplocal", "Guest"}, LocalNT: "00112233445566778899aabbccddeeff"}
	c := h.BootKeyClasses()
	s, _ := hex.DecodeString(strings.Join(c[:], ""))
	var boot []byte
	for _, i := range bootKeyOrder {
		boot = append(boot, s[i])
	}
	if hex.EncodeToString(boot) != h.seedHex("syskey", 32) {
		t.Fatalf("boot key %x", boot)
	}
	hive := h.SAMHive()
	if string(hive[:4]) != "regf" || len(hive)%4096 != 0 || string(hive[4096:4100]) != "hbin" {
		t.Fatal("not a hive")
	}
	samKey := h.seedBytes("samkey")
	for _, u := range h.LocalAccounts() {
		v := samV(u, samKey[:], h.seedBytes("salt"))
		le := binary.LittleEndian
		at := 0xCC + int(le.Uint32(v[0xA8:]))
		e := v[at : at+int(le.Uint32(v[0xAC:]))]
		b, _ := aes.NewCipher(samKey[:])
		obf := make([]byte, 32)
		cipher.NewCBCDecrypter(b, e[8:24]).CryptBlocks(obf, e[24:])
		k1, k2 := ridKeys(uint32(u.RID))
		var nt [16]byte
		k1.Decrypt(nt[:8], obf[:8])
		k2.Decrypt(nt[8:], obf[8:16])
		if nt != u.NT {
			t.Errorf("%s: %x, want %x", u.Name, nt, u.NT)
		}
	}
	if u := h.LocalAccounts(); u[0].RID != 500 || hex.EncodeToString(u[0].NT[:]) != h.LocalNT || u[1].NT != emptyNT || u[2].Name != "bwplocal" || u[2].RID != 1000 {
		t.Errorf("accounts %+v", u)
	}
}

// TestRegistryKeys checks the keys and values remote registry and the SYSTEM hive serve, and that an
// LSA secret decrypts as secretsdump decrypts it (checked against impacket 0.13's secretsdump LOCAL).
func TestRegistryKeys(t *testing.T) {
	h := &Host{Hostname: "BWP-WEB01", DNSDomain: "corp.example", LocalNT: "00"}
	if k, _ := h.RegKey(`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Skew1`); k == nil || k.Class() != h.BootKeyClasses()[1] {
		t.Fatal("Skew1 class")
	}
	if k, _ := h.RegKey(`hklm\system\currentcontrolset\control\lsa`); k == nil {
		t.Fatal("lsa")
	} else if typ, v, ok := k.Value("nolmhash"); !ok || typ != 4 || v[0] != 1 {
		t.Fatal("NoLmHash")
	}
	if k, denied := h.RegKey(`hklm\sam\sam\domains`); k != nil || !denied {
		t.Fatal("SAM subkeys are SYSTEM's")
	}
	secret := []byte("machine password bytes")
	rec := h.lsaSecret([]byte("k"), secret, "x")
	d := sha256.New()
	d.Write([]byte("k"))
	for range 1000 {
		d.Write(rec[28:60])
	}
	b, _ := aes.NewCipher(d.Sum(nil))
	plain := make([]byte, len(rec)-60)
	for i := 0; i < len(plain); i += 16 {
		b.Decrypt(plain[i:i+16], rec[60+i:76+i])
	}
	if n := binary.LittleEndian.Uint32(plain); string(plain[16:16+n]) != string(secret) {
		t.Fatalf("%q", plain)
	}
	if len(h.MachineSecret()) != 240 || h.MachineNT() == (&Host{Hostname: "BWP-WEB01", LocalNT: "01"}).MachineNT() {
		t.Fatal("machine secret is per session")
	}
}
