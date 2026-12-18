package proto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVectors(t *testing.T) {
	if h := NTHash("password"); hex.EncodeToString(h[:]) != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Errorf("NT hash %x", h)
	}
	for _, v := range []struct {
		in   string
		n    int
		want string
	}{{"012345", 8, "be072631276b1955"}, {"password", 7, "78a07b6caf85fa"}, {"kerberos", 16, "6b65726265726f737b9b5b2b93132b93"}} {
		if got := hex.EncodeToString(nfold([]byte(v.in), v.n)); got != v.want {
			t.Errorf("nfold(%q,%d) = %s, want %s", v.in, v.n, got, v.want)
		}
	}
	// RFC 3962 appendix B, 1200 iterations
	if got := hex.EncodeToString(aesKey("password", "ATHENA.MIT.EDUraeburn", 1200, 32)); got != "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a" {
		t.Errorf("aes256 string2key %s", got)
	}
	if got := hex.EncodeToString(aesKey("password", "ATHENA.MIT.EDUraeburn", 1200, 16)); got != "4c01cd46d632d01e6dbe230a01ed642a" {
		t.Errorf("aes128 string2key %s", got)
	}
	for _, et := range []int{ETypeRC4, ETypeAES128, ETypeAES256} {
		k := Key(et, "Pa55w0rd!", "BWPAY.EXAMPLEsvc")
		for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 100} {
			p := bytes.Repeat([]byte{byte(n)}, n)
			c := Encrypt(et, k, 1, p)
			if got, ok := Decrypt(et, k, 1, c); !ok || !bytes.Equal(got, p) {
				t.Errorf("etype %d len %d: roundtrip failed", et, n)
			}
			if _, ok := Decrypt(et, Key(et, "wrong", "BWPAY.EXAMPLEsvc"), 1, c); ok {
				t.Errorf("etype %d: wrong key verified", et)
			}
		}
	}
}

func TestCTSVector(t *testing.T) {
	// RFC 3962 appendix B: AES-128 CTS, key "chicken teriyaki"
	key := []byte("chicken teriyaki")
	p, _ := hex.DecodeString("4920776f756c64206c696b652074686520")
	want := "c6353568f2bf8cb4d8a580362da7ff7f97"
	if got := hex.EncodeToString(ctsEncrypt(key, p)); got != want {
		t.Errorf("cts %s, want %s", got, want)
	}
	p2, _ := hex.DecodeString("4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c")
	c := ctsEncrypt(key, p2)
	if got := hex.EncodeToString(c); got != "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5" {
		t.Errorf("cts 47: %s", got)
	}
	if d, _ := ctsDecrypt(key, c); !bytes.Equal(d, p2) {
		t.Error("cts decrypt")
	}
}

// TestLookupSidsRoundTrip parses the SIDs a lookup request carries back out, and fragments a long reply.
func TestLookupSidsRoundTrip(t *testing.T) {
	sids := []string{"S-1-5-21-2318775160-1092873467-3870015823-1121", "S-1-5-32-544", "S-1-5-18"}
	r := parseRPC(LsaLookupSids(7, [20]byte{1}, sids))
	if r == nil || r.Opnum != 15 || !slices.Equal(r.SIDs, sids) {
		t.Fatalf("parsed %+v", r)
	}
	names := make([]LSAName, 400)
	for i := range names {
		names[i] = LSAName{Use: 1, Name: "someone", Domain: 0}
	}
	pdu := LookupSids(r, [][2]string{{"BWPAY", sids[0]}}, names)
	frags, stub := Fragment(pdu, 4280), []byte(nil)
	for at := 0; at < len(frags); {
		fl := int(binary.LittleEndian.Uint16(frags[at+8:]))
		if fl > 4280 || (at == 0) != (frags[at+3]&1 != 0) || (at+fl == len(frags)) != (frags[at+3]&2 != 0) {
			t.Fatalf("fragment at %d: len %d flags %d", at, fl, frags[at+3])
		}
		stub, at = append(stub, frags[at+24:at+fl]...), at+fl
	}
	if !bytes.Equal(stub, pdu[24:]) {
		t.Fatal("fragments do not reassemble to the reply")
	}
}

func TestDNSQueryEDNS(t *testing.T) {
	q, ok := parseDNS([]byte("\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x01\x03wWw\x04CoRp\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x0c\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08"))
	if !ok || q.Name != "www.corp" || !q.EDNS || q.UDPSize != 1232 || q.EDNSVer != 0 || !q.DO || len(q.Labels) != 2 || q.Labels[1] != 4 {
		t.Fatalf("%+v", q)
	}
	// a label holding a dot is one label: its dot is escaped, so it never matches a name of two
	if q, ok := parseDNS([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07h01.Cor\x01p\x00\x00\x01\x00\x01")); !ok || q.Name != `h01\046cor.p` {
		t.Fatalf("dotted label: %+v", q)
	}
	if q, ok := parseDNS([]byte("\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x01\x03www\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x0c")); !ok || q.EDNS {
		t.Fatalf("a cut OPT record is no EDNS: %+v", q)
	}
}

func FuzzParse(f *testing.F) {
	ch := Challenge(0xe2088297, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Names{"BWPAY", "BWP-WEB01", "corp.example", "bwp-web01.corp.example"}, time.Unix(0, 0))
	for _, s := range [][]byte{ch, NegResp(1, ch), KRBError(25, "CORP.EXAMPLE", []string{"krbtgt", "CORP.EXAMPLE"}, time.Unix(0, 0), []int{18, 23}, "CORP.EXAMPLEa"),
		TSChallenge(6, ch), []byte("\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x0b\x00\x00\x00"),
		append(append([]byte("\xfeSMB\x40\x00"), make([]byte, 58)...), 0x19, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x58, 0, 8, 0),
		TGSReq(encTicket("R", []string{"krbtgt", "R"}, 18, make([]byte, 32), Ticket{SessEType: 18, SessKey: make([]byte, 32), CRealm: "R", CName: []string{"u"}}, time.Unix(0, 0), time.Unix(0, 0), 8),
			18, make([]byte, 32), "u", "R", []string{"cifs", "h"}, []int{18}, 1),
		SMB2Request(SMBWrite, 3, 1, SMB2Write([16]byte{}, 0, SrvsvcShareEnum(2, `\\h`))), smbCompound(),
		LsaLookupSids(3, [20]byte{}, []string{"S-1-5-21-1-2-3-500", "S-1-5-32-544"}),
		[]byte(`<s:Envelope><s:Header><a:Action>` + WSCommand + `</a:Action><w:ResourceURI>` + WSShellPS + `</w:ResourceURI></s:Header><s:Body><rsp:CommandLine CommandId="X"><rsp:Arguments>` +
			base64.StdEncoding.EncodeToString(PSFragments(1, PSCreatePipeline, [16]byte{}, [16]byte{}, `<Obj><MS><S N="Cmd">whoami_x000A_</S><Obj N="Args"><LST><Obj><MS><S N="N">-C</S><S N="V">x</S></MS></Obj></LST></Obj></MS></Obj>`)) + `</rsp:Arguments></rsp:CommandLine></s:Body></s:Envelope>`),
		LDAPSearchReq(2, "DC=corp,DC=example", 2, LDAPAnd(LDAPEq("objectCategory", "person"), LDAPBitAnd("userAccountControl", 2), LDAPOr(LDAPPresent("servicePrincipalName"))), []string{"sAMAccountName"}, 500, nil),
		[]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05_ldap\x04_tcp\x03pdc\x06_msdcs\x04corp\x07example\x00\x00\x21\x00\x01"),
		[]byte("\x12\x34\x01\x20\x00\x01\x00\x00\x00\x00\x00\x01\x03wWw\x04CoRp\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x0c\x00\x0a\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08"), // EDNS, DO, a cookie
		[]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07h01.Cor\x01p\x00\x00\x01\x00\x01"),                                                                                            // a dot inside a label
		LDAPBindSicily(1, 0x8a, []byte("NTLMSSP\x00\x01\x00\x00\x00\x07\x82\x08\xa2")), LDAPBindSimple(1, "u@corp.example", "pw"),
		vmdirSRP1, vmdirSRP2, LDAPAddReq(4, "cn=a,cn=Users,dc=vsphere,dc=local", []LDAPAttr{{Name: "userPassword", Vals: [][]byte{[]byte("x")}}}),
		LDAPModifyReq(5, "cn=Administrators,cn=Builtin,dc=vsphere,dc=local", []LDAPChange{{Op: 0, Attr: LDAPAttr{Name: "member", Vals: [][]byte{[]byte("cn=a")}}}}), LDAPDelReq(6, "cn=a"),
		app(0, oidKrb5, []byte{1, 0}, []byte{0x6e, 0}), tsCredsSeed(), clientInfoSeed(), x224Data([]byte{0x38, 0, 6, 3, 0xeb}),
		x224Data(append([]byte{0x7f, 0x65, 0x20}, append([]byte("....Duca\x10"), 3, 0xc0, 12, 0, 1, 0, 0, 0, 'r', 'd', 'p', 's', 'n', 'd', 0, 0)...)), // a bare GSS krb5 AP-REQ, as HTTP Negotiate carries from a Kerberos-only client
		SMB2Request(SMBSessionSetup, 1, 0, SMB2SessionSetup(SPNEGOKerberos([]byte{0x61, 0}, 18, make([]byte, 32), "u", "R", nil, true))),
		[]byte(`<s:Envelope><s:Header><a:Action>` + WSCommand + `</a:Action><w:SelectorSet><w:Selector Name="ShellId">1</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:CommandLine><rsp:Command>dir</rsp:Command><rsp:Arguments>/s</rsp:Arguments></rsp:CommandLine></s:Body></s:Envelope>`)} {
		for _, p := range []string{"smb", "krb", "x224", "credssp", "ntlm", "wsman", "rpc", "ldap", "dns", "tscreds", "mcs"} {
			f.Add(p, s)
		}
	}
	f.Fuzz(func(t *testing.T, proto string, msg []byte) {
		Parse(Request{Proto: proto, Msg: msg})
	})
}

// smbCompound is a CREATE, QUERY_DIRECTORY and CLOSE sent as one compound request.
func smbCompound() []byte {
	var b []byte
	parts := [][]byte{SMB2Request(SMBCreate, 1, 1, SMB2Create(`a\b`, 0x80, 1, 1)),
		SMB2Request(SMBQueryDir, 2, 1, SMB2QueryDir([16]byte{}, 0x25, "*")), SMB2Request(SMBClose, 3, 1, SMB2Close([16]byte{}))}
	for i, p := range parts {
		if i > 0 {
			binary.LittleEndian.PutUint32(p[16:], 4) // related
		}
		for i < len(parts)-1 && len(p)%8 != 0 {
			p = append(p, 0)
		}
		if i < len(parts)-1 {
			binary.LittleEndian.PutUint32(p[20:], uint32(len(p)))
		}
		b = append(b, p...)
	}
	return b
}

func TestSMBCompoundAndRPC(t *testing.T) {
	m, ok := parseSMB(smbCompound())
	if !ok || m.Command != SMBCreate || m.Name != `a\b` || m.Next == nil || m.Next.Command != SMBQueryDir || !m.Next.Related ||
		m.Next.Name != "*" || m.Next.Next == nil || m.Next.Next.Command != SMBClose {
		t.Fatalf("compound: %+v", m)
	}
	w, _ := parseSMB(SMB2Request(SMBWrite, 3, 1, SMB2Write([16]byte{}, 0, SrvsvcShareEnum(2, `\\host`))))
	if w.RPC == nil || w.RPC.Opnum != 15 || w.RPC.Level != 1 || w.RPC.CallID != 2 {
		t.Fatalf("share enum request: %+v", w.RPC)
	}
	b, _ := parseSMB(SMB2Request(SMBWrite, 3, 1, SMB2Write([16]byte{}, 0, SrvsvcBind(1))))
	if b.RPC == nil || len(b.RPC.Contexts) != 1 || !b.RPC.Contexts[0].NDR {
		t.Fatalf("bind: %+v", b.RPC)
	}
	buf, n := EncodeDir(0x25, []DirEntry{{Name: "a"}, {Name: "bb", Dir: true}}, 1000)
	if n != 2 || binary.LittleEndian.Uint32(buf) != 112 || len(buf) != 112+104+4 {
		t.Fatalf("dir buffer: n=%d len=%d next=%d", n, len(buf), binary.LittleEndian.Uint32(buf))
	}
}

func TestPATimestamp(t *testing.T) {
	now := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)
	ts, ok := PATimestamp(seq(ctx(0, genTime(now)), ctx(1, intDER(5))))
	if !ok || !ts.Equal(now) {
		t.Fatal(ts, ok)
	}
	for _, b := range [][]byte{nil, {0x18}, {0x18, 15, '2', '0'}, append([]byte{0x18, 15}, "20261315050000Z"...)} {
		if _, ok := PATimestamp(b); ok {
			t.Fatalf("%q accepted", b)
		}
	}
}

func TestSMBSigning(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	msg, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")
	for n, want := range map[int]string{0: "bb1d6929e95937287fa37d129b756746", 16: "070a16b46b4d4144f79bdd9dd04a287c", 40: "dfa66747de9ae63030ca32611497c827"} {
		if got := hex.EncodeToString(cmac(key, msg[:n])); got != want {
			t.Errorf("cmac %d: %s", n, got)
		}
	}
	for _, d := range []uint16{0x0210, 0x0311} { // a signed request verifies; a changed byte fails
		s := &SMBServer{Dialect: d}
		s.setKey(key)
		req := append([]byte("\xfeSMB"), make([]byte, 80)...)
		req[12] = 8 // READ
		s.Sign(req)
		m, _ := parseSMBn(req, 0)
		if m == nil || !m.Signed || !s.Verify(m) {
			t.Fatalf("%#x: signed request fails", d)
		}
		req[70] ^= 1
		if m, _ = parseSMBn(req, 0); s.Verify(m) {
			t.Fatalf("%#x: tampered request verifies", d)
		}
	}
	ch := Challenge(0xe2088297, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Names{"BWPAY", "H", "d", "h.d"}, time.Now())
	auth, sk := ClientAuthenticateKey(ch, "u", "BWPAY", NTHash("pw"))
	a, _ := parseNTLM(findNTLM(auth))
	if got := SessionKeyV2(NTHash("pw"), "u", "BWPAY", a.NTResp, a.EncKey, a.Flags); !bytes.Equal(got, sk) {
		t.Fatal("KEY_EXCH session key differs from the client's")
	}
}

func TestSMB311Negotiate(t *testing.T) {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], 2)
	binary.LittleEndian.PutUint32(b[28:], 64+40+8)
	binary.LittleEndian.PutUint16(b[32:], 2)
	b = append(b, 0x02, 0x03, 0x11, 0x03, 0, 0, 0, 0, 0, 0, 0, 0) // 3.0.2, 3.1.1, pad to 8
	b = append(b, 1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0)
	b = append(b, make([]byte, 32+2)...) // salt, pad
	b = append(b, 2, 0, 6, 0, 0, 0, 0, 0, 2, 0, 1, 0, 2, 0)
	m, _ := parseSMB(SMB2Request(SMBNegotiate, 0, 0, b))
	if !m.SHA512 || !slices.Equal(m.Ciphers, []uint16{1, 2}) {
		t.Fatalf("contexts: %+v", m)
	}
	s := &SMBServer{}
	out, _ := s.Negotiate(m, nil, time.Now())
	if d := binary.LittleEndian.Uint16(out[64+4:]); d != 0x0311 || s.cipher != 2 || binary.LittleEndian.Uint16(out[64+6:]) != 2 {
		t.Fatalf("dialect %#x cipher %d", d, s.cipher)
	}
	if off := binary.LittleEndian.Uint32(out[64+60:]); off%8 != 0 || out[off] != 1 {
		t.Fatalf("context offset %d", off)
	}
}

// TestPSRPPipeline reads a CREATE_PIPELINE as the Ruby winrm gem sends it: -Command as a name, then
// its value, with an escaped newline, and Out-String -Stream after it.
func TestPSRPPipeline(t *testing.T) {
	clixml := `<Obj RefId="0"><MS><Obj N="PowerShell" RefId="1"><MS><Obj N="Cmds" RefId="2"><LST>` +
		`<Obj RefId="3"><MS><S N="Cmd">Invoke-expression</S><B N="IsScript">false</B><Obj N="Args" RefId="4"><LST>` +
		`<Obj RefId="5"><MS><S N="N">-Command</S><Nil N="V" /></MS></Obj><Obj RefId="6"><MS><Nil N="N" /><S N="V">whoami_x000A_hostname</S></MS></Obj>` +
		`</LST></Obj></MS></Obj><Obj RefId="7"><MS><S N="Cmd">Out-string</S><B N="IsScript">false</B><Obj N="Args" RefId="8"><LST>` +
		`<Obj RefId="9"><MS><S N="N">-Stream</S><Nil N="V" /></MS></Obj></LST></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>`
	frag := PSFragments(1, PSCreatePipeline, [16]byte{1}, [16]byte{2}, clixml)
	msgs := parsePSRP(base64.StdEncoding.EncodeToString(append(frag[:len(frag):len(frag)], PSFragments(2, PSInitRunspacePool, [16]byte{1}, [16]byte{}, "<Obj/>")...)))
	if len(msgs) != 2 || msgs[0].Type != PSCreatePipeline || msgs[0].PID != [16]byte{2} || msgs[1].Type != PSInitRunspacePool {
		t.Fatalf("messages %+v", msgs)
	}
	c := msgs[0].Cmds
	if len(c) != 2 || c[0].Cmd != "Invoke-expression" || len(c[0].Args) != 2 || c[0].Args[0] != [2]string{"Command", ""} ||
		c[0].Args[1] != [2]string{"", "whoami\nhostname"} || c[1].Cmd != "Out-string" {
		t.Fatalf("commands %+v", c)
	}

	// the same message in two fragments, the second in a later Send
	body := frag[21:]
	half := len(body) / 2
	f1 := binary.BigEndian.AppendUint32(append(append([]byte(nil), frag[:16]...), 1), uint32(half))
	f1 = append(f1, body[:half]...)
	f2 := binary.BigEndian.AppendUint32(append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 1), 1), 2), uint32(len(body)-half))
	f2 = append(f2, body[half:]...)
	msgs, rest := PSRPMore(nil, base64.StdEncoding.EncodeToString(f1))
	if len(msgs) != 0 || len(rest) != len(f1) {
		t.Fatalf("first half: %d %d", len(msgs), len(rest))
	}
	if msgs, rest = PSRPMore(rest, base64.StdEncoding.EncodeToString(f2)); len(msgs) != 1 || rest != nil || len(msgs[0].Cmds) != 2 {
		t.Fatalf("joined: %+v %d", msgs, len(rest))
	}
}

func TestLDAPParse(t *testing.T) {
	m, ok := parseLDAP(LDAPSearchReq(7, "DC=corp,DC=example", 2, LDAPAnd(LDAPEq("objectCategory", "person"), LDAPBitAnd("userAccountControl", 4194304)), []string{"cn", "memberOf"}, 100, []byte{1}))
	if !ok || m.Op != "search" || m.ID != 7 || !m.Paged || m.PageSize != 100 || len(m.Search.Attrs) != 2 {
		t.Fatalf("%+v", m)
	}
	if got := m.Search.Filter.String(); got != "(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" {
		t.Fatal(got)
	}
	if m, ok := parseLDAP(LDAPBindSimple(1, "a@b", "pw")); !ok || m.Bind.Password != "pw" || m.Bind.Name != "a@b" {
		t.Fatalf("%+v", m)
	}
	if n := LDAPFrame(LDAPBindSimple(1, "a", "b")); n != len(LDAPBindSimple(1, "a", "b")) {
		t.Fatal(n)
	}
	add := seq(intDER(4), der(0x68, octets([]byte("CN=EVIL$,CN=Computers,DC=corp")), seq(seq(octets([]byte("objectClass")), der(0x31, append(octets([]byte("top")), octets([]byte("computer"))...))))))
	if m, ok := parseLDAP(add); !ok || m.Op != "write" || m.ReplyTag != 0x69 || !m.Computer {
		t.Fatalf("add computer: %+v", m)
	}
}

func tsCredsSeed() []byte {
	pw := seq(ctx(0, octets(utf16le("BWPAY"))), ctx(1, octets(utf16le("svc"))), ctx(2, octets(utf16le("p@ss"))))
	return seq(ctx(0, intDER(1)), ctx(1, octets(pw)))
}

func clientInfoSeed() []byte {
	le := binary.LittleEndian
	info := le.AppendUint32(le.AppendUint32(nil, 0), 0x10)
	dom, user, pw := utf16le("BWPAY"), utf16le("svc"), utf16le("p@ss")
	info = le.AppendUint16(le.AppendUint16(le.AppendUint16(info, uint16(len(dom))), uint16(len(user))), uint16(len(pw)))
	info = append(info, 0, 0, 0, 0)
	for _, f := range [][]byte{dom, user, pw, nil, nil} {
		info = append(append(info, f...), 0, 0)
	}
	pdu := append([]byte{0x40, 0, 0, 0}, info...)
	return x224Data(append(append([]byte{0x64, 0, 6, 3, 0xeb, 0x70}, perLen(len(pdu))...), pdu...))
}

// TestRDPParse reads what a client sends after logging on: TSCredentials, a channel join, the Client
// Info PDU and a Connect-Initial's channel count.
func TestRDPParse(t *testing.T) {
	c, ok := parseTSCreds(tsCredsSeed())
	if !ok || c.Type != 1 || c.Domain != "BWPAY" || c.User != "svc" || c.Password != "p@ss" {
		t.Fatalf("tscreds: %+v", c)
	}
	m, _ := parseMCS(clientInfoSeed())
	if m.Kind != "info" || m.Domain != "BWPAY" || m.User != "svc" || m.Password != "p@ss" {
		t.Fatalf("info: %+v", m)
	}
	if m, _ := parseMCS(x224Data([]byte{0x38, 0, 6, 3, 0xeb})); m.Kind != "join" || m.Channel != 1003 {
		t.Fatalf("join: %+v", m)
	}
	if m, _ := parseMCS(x224Data(append([]byte{0x7f, 0x65, 0x20}, append([]byte("....Duca\x10"), 3, 0xc0, 12, 0, 2, 0, 0, 0, 'r', 'd', 'p', 's', 'n', 'd', 0, 0)...))); m.Kind != "connect" || m.Channels != 2 {
		t.Fatalf("connect: %+v", m)
	}
}

// The nuclei template's SRP binds on vmdir (plugins/vcenter-vmdir/recordings/03-*).
var vmdirSRP1, _ = hex.DecodeString("3054020101604f0201030400a348040353525004410000003d001b61646d696e6973747261746f7240767370686572652e6c6f63616c001b61646d696e6973747261746f7240767370686572652e6c6f63616c000000")
var vmdirSRP2 = LDAPBindSASL(2, "SRP", SRPBuffer("moso", []byte{2}, make([]byte, 20), []byte("mda=SHA-1,replay_detection,integrity=HMAC-SHA-1,confidentiality=AES"), make([]byte, 16)))

func TestSRPBind(t *testing.T) {
	m := Parse(Request{Proto: "ldap", Msg: vmdirSRP1}).LDAP
	if m == nil || m.Bind == nil || m.Bind.SRP == nil || m.Bind.SRP.Start == nil || m.Bind.SRP.Start.U != "administrator@vsphere.local" {
		t.Fatalf("%+v", m)
	}
	m = Parse(Request{Proto: "ldap", Msg: vmdirSRP2}).LDAP
	if m == nil || m.Bind.SRP.Step == nil || len(m.Bind.SRP.Step.M1) != 20 || m.Bind.SRP.Step.A[0] != 2 {
		t.Fatalf("%+v", m)
	}
	add := Parse(Request{Proto: "ldap", Msg: LDAPAddReq(4, "cn=a,dc=b", []LDAPAttr{{Name: "cn", Vals: [][]byte{[]byte("a")}}})}).LDAP
	if add == nil || add.Write != "add" || add.DN != "cn=a,dc=b" || len(add.Attrs) != 1 {
		t.Fatalf("%+v", add)
	}
}

// FuzzSRP: what an SRP buffer reads as frames back to the same bytes.
func FuzzSRP(f *testing.F) {
	f.Add(vmdirSRP1[len(vmdirSRP1)-65:], "ssso")
	f.Add(SRPBuffer("moso", []byte{2}, make([]byte, 20), []byte("mda=SHA-1"), make([]byte, 16)), "moso")
	f.Add(SRPBuffer("cmmoms", []byte{0}, []byte{0xac, 0x6b}, []byte{2}, make([]byte, 16), []byte{1, 2}, []byte("mda=SHA-1")), "cmmoms")
	f.Fuzz(func(t *testing.T, b []byte, kinds string) {
		if len(kinds) > 8 || strings.Trim(kinds, "mosc") != "" {
			return
		}
		parseSRP(b)
		if p := ParseSRPBuffer(b, kinds); p != nil && !bytes.Equal(SRPBuffer(kinds, p...), b) {
			t.Fatalf("%x as %s reframes as %x", b, kinds, SRPBuffer(kinds, p...))
		}
	})
}
