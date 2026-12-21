package winshell

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"labrea/internal/salt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"labrea/internal/proto"
	"labrea/internal/shell"
)

// LocalAccount is one account of a host's SAM.
type LocalAccount struct {
	RID      int
	Name     string
	Comment  string
	Disabled bool
	NT       [16]byte
}

var localComments = map[int]string{
	500: "Built-in account for administering the computer/domain",
	501: "Built-in account for guest access to the computer/domain",
	503: "A user account managed by the system.",
	504: "A user account managed and used by the system for Windows Defender Application Guard scenarios.",
}

// emptyNT is the NT hash of the empty password.
var emptyNT = [16]byte{0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0}

// seedHex is n stable hex digits for seed on this host.
func (h *Host) seedHex(seed string, n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		k := salt.For(h.World).Key("hive")
		sum := sha256.Sum256(fmt.Append(k[:], strings.ToLower(h.Hostname), "\x00", seed, i))
		b.WriteString(hex.EncodeToString(sum[:]))
	}
	return b.String()[:n]
}

func (h *Host) seedBytes(seed string) (k [16]byte) {
	hex.Decode(k[:], []byte(h.seedHex(seed, 32)))
	return k
}

// LocalAccounts are the host's local users with their RIDs: the built-in ones keep theirs, the rest count from 1000.
func (h *Host) LocalAccounts() []LocalAccount {
	names := h.Local
	if len(names) == 0 {
		names = []string{"Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"}
	}
	var out []LocalAccount
	next := 1000
	for _, n := range names {
		u := LocalAccount{Name: n, RID: -1}
		for rid, name := range localAccounts {
			if strings.EqualFold(name, n) {
				u.RID = rid
			}
		}
		if u.RID < 0 {
			u.RID, next = next, next+1
		}
		u.Comment, u.Disabled = localComments[u.RID], u.RID == 501 || u.RID == 503 || u.RID == 504
		switch {
		case u.RID == 500 && h.LocalNT != "": // the session's own, shared by the member servers: it logs on to each
			hex.Decode(u.NT[:], []byte(h.LocalNT))
		case u.RID == 501 || u.RID == 503:
			u.NT = emptyNT
		default:
			u.NT = h.seedBytes(fmt.Sprint("nt", u.RID))
		}
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b LocalAccount) int { return a.RID - b.RID })
	return out
}

// bootKeyOrder is how the boot key's bytes are scrambled across the Lsa JD, Skew1, GBG and Data class names.
var bootKeyOrder = [16]int{8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7}

// BootKeyClasses are the class names of Lsa\JD, Skew1, GBG and Data, which hold the boot key (mimikatz's SysKey).
func (h *Host) BootKeyClasses() [4]string {
	key := h.seedBytes("syskey")
	var s [16]byte
	for i, j := range bootKeyOrder {
		s[j] = key[i]
	}
	var out [4]string
	for i := range out {
		out[i] = hex.EncodeToString(s[4*i : 4*i+4])
	}
	return out
}

// SAMHive is the host's SAM as RegSaveKey writes it: the domain key encrypted with the boot key, each
// account's NT hash under it, AES style as Windows 10 1607 and Server 2016 on store them.
func (h *Host) SAMHive() []byte {
	boot, samKey := h.seedBytes("syskey"), h.seedBytes("samkey")
	f := make([]byte, 0x68)
	binary.LittleEndian.PutUint32(f, 3)
	binary.LittleEndian.PutUint32(f[0x48:], 1000+uint32(len(h.Local))) // NextRid
	binary.LittleEndian.PutUint16(f[0x50:], 7)                         // MinPasswordLength
	binary.LittleEndian.PutUint16(f[0x52:], 24)                        // PasswordHistoryLength
	binary.LittleEndian.PutUint32(f[0x58:], 1)                         // ServerState
	binary.LittleEndian.PutUint16(f[0x5C:], 3)                         // ServerRole
	salt := h.seedBytes("samsalt")
	chk := h.seedBytes("samchk")
	key0 := binary.LittleEndian.AppendUint32(nil, 2)
	key0 = binary.LittleEndian.AppendUint32(key0, 0x40)
	key0 = binary.LittleEndian.AppendUint32(key0, 0x10) // checksum length
	key0 = binary.LittleEndian.AppendUint32(key0, 0x20) // data length
	key0 = append(key0, salt[:]...)
	key0 = append(key0, aesCBC(boot[:], salt[:], append(samKey[:], chk[:]...))...)
	f = append(f, key0...)

	users := &regKey{name: "Users"}
	names := &regKey{name: "Names"}
	for _, u := range h.LocalAccounts() {
		k := fmt.Sprintf("%08X", u.RID)
		uf := make([]byte, 0x50)
		binary.LittleEndian.PutUint16(uf, 2)
		binary.LittleEndian.PutUint32(uf[0x30:], uint32(u.RID))
		binary.LittleEndian.PutUint32(uf[0x34:], 513)
		acb := uint16(0x210) // normal account, password never expires
		if u.Disabled {
			acb |= 1
		}
		binary.LittleEndian.PutUint16(uf[0x38:], acb)
		users.subs = append(users.subs, &regKey{name: k, values: []regVal{{name: "F", typ: 3, data: uf}, {name: "V", typ: 3, data: samV(u, samKey[:], h.seedBytes("ntsalt"+k))}}})
		names.subs = append(names.subs, &regKey{name: u.Name, values: []regVal{{typ: uint32(u.RID)}}})
	}
	users.subs = append(users.subs, names)
	// V ends with the machine SID, which secretsdump prints accounts under.
	v := append(make([]byte, 0x14), proto.SIDBytes(h.MachineSID())[4:]...)
	account := &regKey{name: "Account", values: []regVal{{name: "F", typ: 3, data: f}, {name: "V", typ: 3, data: v}}, subs: []*regKey{
		{name: "Aliases"}, {name: "Groups"}, users}}
	admins := []string{h.MachineSID() + "-500"}
	if h.Dom != nil && h.Dom.SID != "" {
		admins = append(admins, h.Dom.SID+"-512")
	}
	aliases := &regKey{name: "Aliases", subs: []*regKey{{name: "00000220", values: []regVal{{name: "C", typ: 3,
		data: aliasC("Administrators", "Administrators have complete and unrestricted access to the computer/domain", admins)}}}, {name: "Members"}, {name: "Names"}}}
	root := &regKey{name: "ROOT", subs: []*regKey{{name: "SAM", subs: []*regKey{{name: "Domains", subs: []*regKey{account, {name: "Builtin", subs: []*regKey{aliases}}}}, {name: "RXACT"}}}}}
	return regf(root, `\SystemRoot\System32\Config\SAM`)
}

// aliasC is a built-in alias's C value: a 0x34-byte header of offsets into the data that follows,
// which holds the name, the comment and the members' SIDs.
func aliasC(name, comment string, members []string) []byte {
	le := binary.LittleEndian
	pad := func(b []byte) []byte { return append(b, make([]byte, (4-len(b)%4)%4)...) }
	data := pad(utf16le(name))
	commentAt := len(data)
	data = pad(append(data, utf16le(comment)...))
	usersAt := len(data)
	for _, m := range members {
		data = append(data, proto.SIDBytes(m)[4:]...)
	}
	hdr := make([]byte, 0x34)
	le.PutUint32(hdr[0x10:], 0)
	le.PutUint32(hdr[0x14:], uint32(2*len([]rune(name))))
	le.PutUint32(hdr[0x1C:], uint32(commentAt))
	le.PutUint32(hdr[0x20:], uint32(2*len([]rune(comment))))
	le.PutUint32(hdr[0x28:], uint32(usersAt))
	le.PutUint32(hdr[0x30:], uint32(len(members)))
	return append(hdr, data...)
}

// SecurityHive is the SECURITY hive as RegSaveKey writes it: the LSA key under the boot key
// (PolEKList), the machine's domain and name, and the LSA secrets $MACHINE.ACC, DPAPI_SYSTEM and
// NL$KM under the LSA key. No cached logons: Winlogon's CachedLogonsCount is 0, as on hardened servers.
func (h *Host) SecurityHive() []byte {
	boot, lsaKey := h.seedBytes("syskey"), h.seedHex("lsakey", 64)
	lk, _ := hex.DecodeString(lsaKey)
	pol := &regKey{name: "Policy", subs: []*regKey{{name: "Accounts"},
		{name: "PolEKList", values: []regVal{{typ: 0, data: h.lsaSecret(boot[:], append(make([]byte, 52), lk...), "polek")}}}}}
	lsaStr := func(s string) []byte {
		u := utf16le(s)
		b := binary.LittleEndian.AppendUint16(nil, uint16(len(u)))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(u)))
		return append(binary.LittleEndian.AppendUint32(b, 0), u...)
	}
	if h.DNSDomain != "" {
		pol.subs = append(pol.subs, &regKey{name: "PolDnDDN", values: []regVal{{data: lsaStr(strings.ToLower(h.DNSDomain))}}},
			&regKey{name: "PolAcDmN", values: []regVal{{data: lsaStr(strings.ToUpper(h.Hostname))}}},
			&regKey{name: "PolPrDmN", values: []regVal{{data: lsaStr(h.Domain)}}})
	}
	secrets := &regKey{name: "Secrets", subs: []*regKey{{name: "NL$Control", subs: []*regKey{{name: "CurrVal"}}}}}
	for _, sec := range h.lsaSecrets() {
		secrets.subs = append(secrets.subs, &regKey{name: sec.name, subs: []*regKey{
			{name: "CurrVal", values: []regVal{{data: h.lsaSecret(lk, sec.val, sec.name)}}}, {name: "OldVal"}}})
	}
	pol.subs = append(pol.subs, secrets)
	return regf(&regKey{name: "ROOT", subs: []*regKey{pol, {name: "RXACT"}}}, `\SystemRoot\System32\Config\SECURITY`)
}

type lsaSecretVal struct {
	name string
	val  []byte
}

// lsaSecrets are the host's LSA secrets in the clear, as lsadump::secrets shows them.
func (h *Host) lsaSecrets() []lsaSecretVal {
	dpapi := binary.LittleEndian.AppendUint32(nil, 1)
	dpapi = append(append(dpapi, h.seedHexBytes("dpapim", 20)...), h.seedHexBytes("dpapiu", 20)...)
	var out []lsaSecretVal
	if h.DNSDomain != "" { // a workgroup server has no machine account
		out = append(out, lsaSecretVal{"$MACHINE.ACC", h.MachineSecret()})
	}
	return append(out, lsaSecretVal{"DPAPI_SYSTEM", dpapi}, lsaSecretVal{"NL$KM", h.seedHexBytes("nlkm", 64)})
}

func (h *Host) seedHexBytes(seed string, n int) []byte {
	b, _ := hex.DecodeString(h.seedHex(seed, 2*n))
	return b
}

// MachineSecret is the machine account's raw password, issued with the session's local
// Administrator password so it works only in this session. MachineNT is its NT hash.
func (h *Host) MachineSecret() []byte { return h.seedHexBytes("machacc"+h.LocalNT, 240) }

func (h *Host) MachineNT() [16]byte { return proto.MD4(h.MachineSecret()) }

// lsaSecret encrypts a secret as Vista and later store it: a 28-byte header, then a 32-byte salt and
// the secret blob under AES-256 (ECB) keyed with SHA-256 of key and the salt hashed 1000 times.
func (h *Host) lsaSecret(key, secret []byte, seed string) []byte {
	salt := h.seedHexBytes("lsasalt"+seed, 32)
	d := sha256.New()
	d.Write(key)
	for range 1000 {
		d.Write(salt)
	}
	b, _ := aes.NewCipher(d.Sum(nil))
	blob := binary.LittleEndian.AppendUint32(nil, uint32(len(secret)))
	blob = append(append(blob, make([]byte, 12)...), secret...)
	blob = append(blob, make([]byte, (16-len(blob)%16)%16)...)
	for i := 0; i < len(blob); i += 16 {
		b.Encrypt(blob[i:i+16], blob[i:i+16])
	}
	hdr := binary.LittleEndian.AppendUint32(nil, 1)
	hdr = append(hdr, h.seedHexBytes("lsakeyid", 16)...)
	hdr = binary.LittleEndian.AppendUint32(hdr, 1)
	hdr = binary.LittleEndian.AppendUint32(hdr, 0)
	return append(append(hdr, salt...), blob...)
}

// samV is an account's V value: the offset table, then the name, comment and hash entries.
func samV(u LocalAccount, samKey []byte, salt [16]byte) []byte {
	head := make([]byte, 0xCC)
	var data []byte
	put := func(at int, b []byte) {
		binary.LittleEndian.PutUint32(head[at:], uint32(len(data)))
		binary.LittleEndian.PutUint32(head[at+4:], uint32(len(b)))
		data = append(data, b...)
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
	}
	put(0x0C, utf16le(u.Name))
	put(0x18, nil)
	put(0x24, utf16le(u.Comment))
	put(0x9C, []byte{2, 0, 2, 0}) // LM: header only, none stored
	k1, k2 := ridKeys(uint32(u.RID))
	obf := make([]byte, 16)
	k1.Encrypt(obf, u.NT[:8])
	k2.Encrypt(obf[8:], u.NT[8:])
	pad := make([]byte, 16)
	for i := range pad {
		pad[i] = 16
	}
	nt := []byte{2, 0, 2, 0, 0x10, 0, 0, 0}
	nt = append(nt, salt[:]...)
	put(0xA8, append(nt, aesCBC(samKey, salt[:], append(obf, pad...))...))
	return append(head, data...)
}

// ridKeys are the two DES keys an account's RID gives ([MS-SAMR] 2.2.11.1.1).
func ridKeys(rid uint32) (cipher.Block, cipher.Block) {
	k := binary.LittleEndian.AppendUint32(nil, rid)
	b1, _ := des.NewCipher(desKey([]byte{k[0], k[1], k[2], k[3], k[0], k[1], k[2]}))
	b2, _ := des.NewCipher(desKey([]byte{k[3], k[0], k[1], k[2], k[3], k[0], k[1]}))
	return b1, b2
}

// desKey spreads 7 bytes over the 8 of a DES key; crypto/des ignores the parity bits.
func desKey(k []byte) []byte {
	return []byte{k[0] & 0xFE, k[0]<<7 | k[1]>>1, k[1]<<6 | k[2]>>2, k[2]<<5 | k[3]>>3, k[3]<<4 | k[4]>>4, k[4]<<3 | k[5]>>5, k[5]<<2 | k[6]>>6, k[6] << 1}
}

func aesCBC(key, iv, plain []byte) []byte {
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, plain)
	return out
}

func utf16le(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

type regKey struct {
	name   string
	class  string
	values []regVal
	subs   []*regKey
}

type regVal struct {
	name string // "" is the default value
	typ  uint32
	data []byte
}

// regf writes a registry hive: the base block, then one hive bin of nk, vk, lh, sk and data cells.
func regf(root *regKey, file string) []byte {
	le := binary.LittleEndian
	bin := make([]byte, 32)
	cell := func(b []byte) int {
		off := len(bin)
		n := (len(b) + 4 + 7) &^ 7
		bin = le.AppendUint32(bin, uint32(-int32(n)))
		bin = append(bin, b...)
		bin = append(bin, make([]byte, n-4-len(b))...)
		return off
	}
	sk := 0
	newSK := func() { // one shared security cell, after the root key: readers expect the root first
		sd := []byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // self-relative, no DACL
		b := le.AppendUint32(le.AppendUint32(append([]byte("sk"), 0, 0), 0), 0)
		sk = cell(append(le.AppendUint32(le.AppendUint32(b, 0), uint32(len(sd))), sd...))
		le.PutUint32(bin[sk+8:], uint32(sk))
		le.PutUint32(bin[sk+12:], uint32(sk))
	}
	keys := 0
	var put func(k *regKey, parent int, isRoot bool) int
	put = func(k *regKey, parent int, isRoot bool) int {
		keys++
		nk := make([]byte, 76, 76+len(k.name))
		copy(nk, "nk")
		flags := uint16(0x20) // compressed name
		if isRoot {
			flags |= 0x0C
		}
		le.PutUint16(nk[2:], flags)
		le.PutUint32(nk[16:], uint32(parent))
		for _, at := range []int{28, 32, 40, 48} {
			le.PutUint32(nk[at:], 0xFFFFFFFF)
		}
		le.PutUint16(nk[72:], uint16(len(k.name)))
		off := cell(append(nk, k.name...))
		at := off + 4
		if k.class != "" {
			cl := utf16le(k.class)
			c := cell(cl) // before slicing bin: cell may move it
			le.PutUint32(bin[at+48:], uint32(c))
			le.PutUint16(bin[at+74:], uint16(len(cl)))
			le.PutUint32(bin[at+56:], uint32(len(cl)))
		}
		if sk == 0 {
			newSK()
		}
		le.PutUint32(bin[at+44:], uint32(sk))
		if len(k.values) > 0 {
			var list []byte
			maxName, maxData := 0, 0
			for _, v := range k.values {
				vk := make([]byte, 20, 20+len(v.name))
				copy(vk, "vk")
				le.PutUint16(vk[2:], uint16(len(v.name)))
				switch {
				case len(v.data) <= 4:
					le.PutUint32(vk[4:], 0x80000000|uint32(len(v.data)))
					copy(vk[8:12], v.data)
				default:
					le.PutUint32(vk[4:], uint32(len(v.data)))
					le.PutUint32(vk[8:], uint32(cell(v.data)))
				}
				le.PutUint32(vk[12:], v.typ)
				if v.name != "" {
					le.PutUint16(vk[16:], 1)
				}
				list = le.AppendUint32(list, uint32(cell(append(vk, v.name...))))
				maxName, maxData = max(maxName, 2*len(v.name)), max(maxData, len(v.data))
			}
			le.PutUint32(bin[at+36:], uint32(len(k.values)))
			c := cell(le.AppendUint32(list, 0)) // a spare 0: readers fetch count+1
			le.PutUint32(bin[at+40:], uint32(c))
			le.PutUint32(bin[at+60:], uint32(maxName))
			le.PutUint32(bin[at+64:], uint32(maxData))
		}
		if len(k.subs) > 0 {
			subs := slices.Clone(k.subs)
			slices.SortFunc(subs, func(a, b *regKey) int { return strings.Compare(strings.ToUpper(a.name), strings.ToUpper(b.name)) })
			lh := le.AppendUint16([]byte("lh"), uint16(len(subs)))
			maxSub := 0
			for _, s := range subs {
				var hash uint32
				for _, c := range strings.ToUpper(s.name) {
					hash = hash*37 + uint32(c)
				}
				lh = le.AppendUint32(le.AppendUint32(lh, uint32(put(s, off, false))), hash)
				maxSub = max(maxSub, 2*len(s.name))
			}
			le.PutUint32(bin[at+20:], uint32(len(subs)))
			c := cell(lh)
			le.PutUint32(bin[at+28:], uint32(c))
			le.PutUint32(bin[at+52:], uint32(maxSub))
		}
		return off
	}
	rootOff := put(root, 0, true)
	le.PutUint32(bin[sk+16:], uint32(keys))
	size := (len(bin) + 4095) &^ 4095
	if free := size - len(bin); free > 0 {
		bin = append(le.AppendUint32(bin, uint32(free)), make([]byte, free-4)...)
	}
	copy(bin, "hbin")
	le.PutUint32(bin[8:], uint32(size))

	base := make([]byte, 4096)
	copy(base, "regf")
	le.PutUint32(base[4:], 1)
	le.PutUint32(base[8:], 1)
	le.PutUint32(base[20:], 1)
	le.PutUint32(base[24:], 5)
	le.PutUint32(base[32:], 1)
	le.PutUint32(base[36:], uint32(rootOff))
	le.PutUint32(base[40:], uint32(size))
	le.PutUint32(base[44:], 1)
	copy(base[48:112], utf16le(file[max(0, len(file)-32):]))
	var sum uint32
	for i := 0; i < 0x1FC; i += 4 {
		sum ^= le.Uint32(base[i:])
	}
	le.PutUint32(base[0x1FC:], sum)
	return append(base, bin...)
}

func dword(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// regSZ is a REG_SZ value's bytes: UTF-16LE with its terminating NUL.
func regSZ(s string) []byte { return utf16le(s + "\x00") }

// systemTree is the part of HKLM\SYSTEM tools read: the control set Select points to, the Lsa keys
// whose class names hold the boot key, and the computer name.
func (h *Host) systemTree() *regKey {
	cls := h.BootKeyClasses()
	lsa := &regKey{name: "Lsa", values: []regVal{{name: "LimitBlankPasswordUse", typ: 4, data: dword(1)}, {name: "NoLmHash", typ: 4, data: dword(1)}}}
	for i, n := range []string{"JD", "Skew1", "GBG", "Data"} {
		lsa.subs = append(lsa.subs, &regKey{name: n, class: cls[i]})
	}
	name := &regKey{name: "ComputerName", subs: []*regKey{{name: "ComputerName", values: []regVal{{name: "ComputerName", typ: 1, data: regSZ(strings.ToUpper(h.Hostname))}}}}}
	sel := &regKey{name: "Select", values: []regVal{{name: "Current", typ: 4, data: dword(1)}, {name: "Default", typ: 4, data: dword(1)},
		{name: "Failed", typ: 4, data: dword(0)}, {name: "LastKnownGood", typ: 4, data: dword(1)}}}
	set := &regKey{name: "ControlSet001", subs: []*regKey{{name: "Control", subs: []*regKey{lsa, name}}, {name: "Services"}}}
	return &regKey{name: "ROOT", subs: []*regKey{sel, set, {name: "MountedDevices"}}}
}

// softwareTree is the part of HKLM\SOFTWARE tools read: the OS version and Winlogon (no autologon).
func (h *Host) softwareTree() *regKey {
	build := strings.Split(winVersion, ".")
	ubr, _ := strconv.Atoi(build[3])
	inst := uint32(0)
	if t, err := time.Parse("2006-01-02", h.InstallDate); err == nil {
		inst = uint32(t.Unix())
	}
	winlogon := &regKey{name: "Winlogon", values: []regVal{{name: "AutoAdminLogon", typ: 1, data: regSZ("0")}, {name: "CachedLogonsCount", typ: 1, data: regSZ("0")},
		{name: "DefaultDomainName", typ: 1, data: regSZ(h.Domain)}, {name: "DefaultUserName", typ: 1, data: regSZ("Administrator")},
		{name: "Shell", typ: 1, data: regSZ("explorer.exe")}, {name: "Userinit", typ: 1, data: regSZ(`C:\Windows\system32\userinit.exe,`)}}}
	cur := &regKey{name: "CurrentVersion", subs: []*regKey{winlogon}, values: []regVal{
		{name: "CurrentBuild", typ: 1, data: regSZ(build[2])}, {name: "CurrentBuildNumber", typ: 1, data: regSZ(build[2])},
		{name: "CurrentVersion", typ: 1, data: regSZ("6.3")}, {name: "EditionID", typ: 1, data: regSZ("ServerStandard")},
		{name: "InstallationType", typ: 1, data: regSZ("Server")}, {name: "InstallDate", typ: 4, data: dword(inst)},
		{name: "ProductName", typ: 1, data: regSZ("Windows Server 2019 Standard")}, {name: "RegisteredOwner", typ: 1, data: regSZ("Windows User")},
		{name: "ReleaseId", typ: 1, data: regSZ("1809")}, {name: "UBR", typ: 4, data: dword(uint32(ubr))}}}
	return &regKey{name: "ROOT", subs: []*regKey{{name: "Microsoft", subs: []*regKey{{name: "Windows NT", subs: []*regKey{cur}}}}}}
}

// RegKey looks up an HKLM key, CurrentControlSet as ControlSet001: denied is true under SAM and
// SECURITY, which only SYSTEM may open.
func (h *Host) RegKey(path string) (k *regKey, denied bool) {
	parts := strings.Split(strings.Trim(strings.ToLower(path), `\`), `\`)
	if parts[0] != "hklm" {
		return nil, false
	}
	if len(parts) == 1 {
		return &regKey{name: "HKLM"}, false
	}
	var root *regKey
	switch parts[1] {
	case "sam", "security":
		if len(parts) > 2 {
			return nil, true
		}
		return &regKey{name: parts[1]}, false
	case "system":
		root = h.systemTree()
	case "software":
		root = h.softwareTree()
	default:
		return nil, false
	}
	k = root
	for _, p := range parts[2:] {
		if p == "currentcontrolset" && k == root && parts[1] == "system" {
			p = "controlset001"
		}
		var next *regKey
		for _, s := range k.subs {
			if strings.EqualFold(s.name, p) {
				next = s
			}
		}
		if next == nil {
			return nil, false
		}
		k = next
	}
	return k, false
}

// Class is a key's class name.
func (k *regKey) Class() string { return k.class }

// Value is a key's value by name (case ignored): its type and bytes.
func (k *regKey) Value(name string) (uint32, []byte, bool) {
	for _, v := range k.values {
		if strings.EqualFold(v.name, name) {
			return v.typ, v.data, true
		}
	}
	return 0, nil, false
}

// SaveKey is RegSaveKey of HKLM\SAM, SECURITY, SYSTEM or SOFTWARE to file, relative to System32: the path and change to keep,
// or a Win32 error. The change holds no bytes; ReadFile writes the hive again when the file is read.
func (h *Host) SaveKey(key, file string) (string, shell.Change, int) {
	key = strings.ToUpper(key)
	if key != "SAM" && key != "SECURITY" && key != "SYSTEM" && key != "SOFTWARE" {
		return "", shell.Change{}, 5 // a subkey: ERROR_ACCESS_DENIED, as under SAM's ACL
	}
	cwd := h.Cwd
	h.Cwd = `C:\Windows\System32`
	p := h.abs(file)
	h.Cwd = cwd
	if _, _, ok := h.find(p); ok || strings.HasPrefix(p, `\\`) {
		return "", shell.Change{}, 183 // ERROR_ALREADY_EXISTS
	}
	if _, dir, ok := h.find(parent(p)); !ok || !dir {
		return "", shell.Change{}, 3 // ERROR_PATH_NOT_FOUND
	}
	return p, shell.Change{Size: int64(len(h.hive(key))), Tool: "regsave:" + key, Mtime: time.Now().Unix()}, 0
}

func (h *Host) hive(key string) []byte {
	switch key {
	case "SAM":
		return h.SAMHive()
	case "SYSTEM":
		return regf(h.systemTree(), `\SystemRoot\System32\Config\SYSTEM`)
	case "SOFTWARE":
		return regf(h.softwareTree(), `\SystemRoot\System32\Config\SOFTWARE`)
	}
	return h.SecurityHive()
}
