package vmdir

import (
	"encoding/hex"
	"os"
	"testing"

	"labrea/internal/proto"
)

// FuzzConn runs a stream of client messages through one connection: the recorded exploit, then
// writes and reads that only a planted token reaches.
func FuzzConn(f *testing.F) {
	ex := readRecording(f, "03-nuclei-flow-vulnerable.ldap.txt")
	users := "cn=Users,dc=vsphere,dc=local"
	admins := "cn=Administrators,cn=Builtin,dc=vsphere,dc=local"
	for _, msgs := range [][][]byte{
		{ex[0].c, ex[1].c, ex[2].c},
		{ex[0].c, ex[1].c,
			proto.LDAPAddReq(4, "cn=x y,"+users, []proto.LDAPAttr{{Name: "objectClass", Vals: [][]byte{[]byte("user")}}, {Name: "userPrincipalName", Vals: [][]byte{[]byte("xy@vsphere.local")}}, {Name: "userPassword", Vals: [][]byte{[]byte("P@ss")}}}),
			proto.LDAPModifyReq(5, admins, []proto.LDAPChange{{Op: 0, Attr: proto.LDAPAttr{Name: "member", Vals: [][]byte{[]byte("cn=x y," + users)}}}}),
			proto.LDAPSearchReq(6, "dc=vsphere,dc=local", 2, proto.LDAPPresent("objectClass"), []string{"-"}, 0, nil),
			proto.LDAPDelReq(7, "cn=x y,"+users)},
		{proto.LDAPSearchReq(1, "", 0, proto.LDAPPresent("objectClass"), []string{"namingContexts"}, 0, nil), proto.LDAPBindSimple(2, "cn=Administrator,"+users, "x")},
	} {
		var b []byte
		for _, m := range msgs {
			b = append(b, byte(len(m)>>8), byte(len(m)))
			b = append(b, m...)
		}
		f.Add(b)
	}
	salt, _ := hex.DecodeString("25c9c043e712608859002656ef460df5")
	d := directory(f)
	i := 0
	for ; ex[0].s[i] != 0x87 || ex[0].s[i+1] != 0x82; i++ {
	}
	g, err := ReadStart(ex[0].s[i+4:])
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c := &Conn{D: d, Cfg: &Config{Group: g}, S: NewSession(), Sec: fixed{salt: salt}}
		for len(b) >= 2 {
			n := int(b[0])<<8 | int(b[1])
			b = b[2:]
			if n > len(b) {
				n = len(b)
			}
			p := proto.Parse(proto.Request{Proto: "ldap", Msg: b[:n]})
			b = b[n:]
			if p.LDAP == nil {
				continue
			}
			if r := c.Handle(p.LDAP); r.Close {
				return
			}
		}
	})
}

// FuzzLDIF parses directory files.
func FuzzLDIF(f *testing.F) {
	b, _ := os.ReadFile(plugin + "directory.ldif")
	f.Add(b)
	f.Add([]byte("dn:\nnamingContexts: dc=a\n\ndn: dc=a\ndc: a\n\ndn: cn=b\\,c,dc=a\ncn:: Yg==\n x\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseLDIF(b)
		if err == nil {
			d.all(NewSession())
		}
	})
}

// FuzzDN normalises and splits names.
func FuzzDN(f *testing.F) {
	for _, s := range []string{"cn=Administrator,cn=Users,dc=vsphere,dc=local", `CN=a\,b , DC=x`, `cn=\`, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := Norm(s)
		if Norm(n) != n {
			t.Fatalf("Norm(%q) = %q is not stable", s, n)
		}
		Parent(n)
	})
}
