package vmdir

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/proto"
)

const plugin = "../../plugins/vcenter-vmdir/"

// fixed are a session's secrets with the recorded salt.
type fixed struct{ salt []byte }

func (f fixed) Password(string) string        { return "not-the-password" }
func (f fixed) Salt(string) []byte            { return f.salt }
func (f fixed) Value(string, *Entry) [][]byte { return [][]byte{[]byte("secret")} }
func (f fixed) Check(string, string) bool     { return false }

// exchange is a recording's messages: each client message and the server bytes that answer it.
type exchange struct{ c, s []byte }

func readRecording(t testing.TB, name string) []exchange {
	t.Helper()
	b, err := os.ReadFile(plugin + "recordings/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []exchange
	for _, l := range strings.Split(string(b), "\n") {
		dir, h, ok := strings.Cut(strings.TrimSpace(l), "> ")
		if !ok || (dir != "C" && dir != "S") {
			continue
		}
		raw, err := hex.DecodeString(strings.Fields(h)[0])
		if err != nil {
			raw = nil // an elided client message, rebuilt by the caller
		}
		if dir == "C" {
			out = append(out, exchange{c: raw})
		} else {
			out[len(out)-1].s = append(out[len(out)-1].s, raw...)
		}
	}
	return out
}

func directory(t testing.TB) *Dir {
	t.Helper()
	b, err := os.ReadFile(plugin + "directory.ldif")
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseLDIF(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// pinned is a connection whose step-1 reply uses the recorded salt and B.
func pinned(t *testing.T, ex []exchange, patched bool) *Conn {
	t.Helper()
	i := bytes.Index(ex[0].s, []byte{0x87, 0x82})
	blob := ex[0].s[i+4:]
	g, err := ReadStart(blob)
	if err != nil {
		t.Fatal(err)
	}
	p := proto.ParseSRPBuffer(blob, "cmmoms")
	return &Conn{D: directory(t), Cfg: &Config{Group: g, Patched: patched, ServerB: func(*big.Int) []byte { return p[4] }},
		S: NewSession(), Sec: fixed{salt: p[3]}}
}

func replay(t *testing.T, c *Conn, ex []exchange) {
	t.Helper()
	for i, e := range ex {
		p := proto.Parse(proto.Request{Proto: "ldap", Msg: e.c})
		if p.LDAP == nil {
			t.Fatalf("message %d does not parse", i+1)
		}
		got := c.Handle(p.LDAP).Out
		if !bytes.Equal(got, e.s) {
			t.Fatalf("reply %d:\n got %x\nwant %x", i+1, got, e.s)
		}
	}
}

// The nuclei template's exchange, as a vulnerable vmdir answers it, byte for byte: the SRP
// challenge, the failed proof, then the Administrators group read on the planted token.
func TestReplayVulnerable(t *testing.T) {
	ex := readRecording(t, "03-nuclei-flow-vulnerable.ldap.txt")
	if len(ex) != 3 {
		t.Fatalf("%d exchanges", len(ex))
	}
	c := pinned(t, ex, false)
	replay(t, c, ex)
	if who, planted := c.Who(); !planted || who != "cn=Administrator,cn=Users,dc=vsphere,dc=local" {
		t.Fatal("no token planted", who)
	}
}

// A fixed build: the same failure, and the search finds nothing.
func TestReplayPatched(t *testing.T) {
	ex := readRecording(t, "04-nuclei-flow-patched.ldap.txt")
	c := pinned(t, ex, true)
	replay(t, c, ex)
	if _, planted := c.Who(); planted {
		t.Fatal("a patched build planted a token")
	}
}

// An unknown principal fails at step 1 and plants nothing.
func TestReplayUnknownPrincipal(t *testing.T) {
	ex := readRecording(t, "05-unknown-principal.ldap.txt")
	blob, _ := hex.DecodeString("0000003700186e6f737563687573657240767370686572652e6c6f63616c00186e6f737563687573657240767370686572652e6c6f63616c000000")
	// the recording elides the bind (and its "3051" prefix is off by three: the blob is 59 bytes, so 304e)
	ex[0].c = proto.LDAPBindSASL(1, "SRP", blob)
	vuln := readRecording(t, "03-nuclei-flow-vulnerable.ldap.txt")
	c := pinned(t, vuln, false)
	replay(t, c, ex)
	if who, _ := c.Who(); who != "" {
		t.Fatal("planted", who)
	}
}

// planted is a connection holding the administrator's token from the recorded exchange.
func planted(t *testing.T) *Conn {
	t.Helper()
	ex := readRecording(t, "03-nuclei-flow-vulnerable.ldap.txt")
	c := pinned(t, ex, false)
	replay(t, c, ex[:2])
	return c
}

func handle(t *testing.T, c *Conn, msg []byte) Result {
	t.Helper()
	p := proto.Parse(proto.Request{Proto: "ldap", Msg: msg})
	if p.LDAP == nil {
		t.Fatal("does not parse")
	}
	return c.Handle(p.LDAP)
}

// A placeholder a client writes is its own text: only the plug-in's are the session's secrets.
func TestWrittenPlaceholderIsLiteral(t *testing.T) {
	c := planted(t)
	dn := "cn=x,cn=Users,dc=vsphere,dc=local"
	inj := "${issued:vcenter:administrator@vsphere.local}"
	vals := func(v ...string) (out [][]byte) {
		for _, x := range v {
			out = append(out, []byte(x))
		}
		return out
	}
	r := handle(t, c, proto.LDAPAddReq(4, dn, []proto.LDAPAttr{{Name: "objectClass", Vals: vals("user")}, {Name: "description", Vals: vals(inj)},
		{Name: "vmwSRPSecret", Vals: vals("${srp}")}}))
	if r.Ev["code"] != 0 {
		t.Fatal("add", r.Ev)
	}
	handle(t, c, proto.LDAPModifyReq(5, "cn=Administrator,cn=Users,dc=vsphere,dc=local", []proto.LDAPChange{{Op: 0, Attr: proto.LDAPAttr{Name: "info", Vals: vals("${krb}")}}}))
	for _, q := range []struct{ dn, attr, want string }{{dn, "description", inj}, {dn, "vmwSRPSecret", "${srp}"}, {"cn=Administrator,cn=Users,dc=vsphere,dc=local", "info", "${krb}"}} {
		out := handle(t, c, proto.LDAPSearchReq(6, q.dn, 0, proto.LDAPPresent("objectClass"), []string{q.attr}, 0, nil)).Out
		if !bytes.Contains(out, []byte(q.want)) || bytes.Contains(out, []byte("secret")) {
			t.Fatalf("%s %s expanded: %q", q.dn, q.attr, out)
		}
	}
	// the plug-in's own still are
	out := handle(t, c, proto.LDAPSearchReq(7, "cn=Administrator,cn=Users,dc=vsphere,dc=local", 0, proto.LDAPPresent("objectClass"), []string{"krbPrincipalKey"}, 0, nil)).Out
	if !bytes.Contains(out, []byte("secret")) {
		t.Fatalf("installed placeholder not expanded: %q", out)
	}
}

// A session's changes are bounded: modifies past the budget are refused, as adds past maxAdded are.
func TestSessionBudget(t *testing.T) {
	c := planted(t)
	admins := "cn=Administrators,cn=Builtin,dc=vsphere,dc=local"
	big := bytes.Repeat([]byte("a"), 60<<10)
	for i := 0; ; i++ {
		v := append([]byte(strconv.Itoa(i)), big...)
		r := handle(t, c, proto.LDAPModifyReq(5, admins, []proto.LDAPChange{{Op: 0, Attr: proto.LDAPAttr{Name: "description", Vals: [][]byte{v}}}}))
		if r.Ev["code"] == codeUnwilling {
			break
		}
		if r.Ev["code"] != 0 || i > maxHeld/len(big)+1 {
			t.Fatal("modify", i, r.Ev)
		}
	}
	if c.S.held > maxHeld {
		t.Fatal("held", c.S.held)
	}
	// many small values hit the per-attribute cap (a message carries at most 256)
	c = planted(t)
	for i := 0; ; i++ {
		vals := make([][]byte, 200)
		for j := range vals {
			vals[j] = []byte(strconv.Itoa(i*200 + j))
		}
		r := handle(t, c, proto.LDAPModifyReq(5, admins, []proto.LDAPChange{{Op: 0, Attr: proto.LDAPAttr{Name: "description", Vals: vals}}}))
		if r.Ev["code"] == codeUnwilling {
			break
		}
		if i > maxVals/200+1 {
			t.Fatal("too many values kept")
		}
	}
	// deleting gives the room back
	dn, before := "cn=y,cn=Users,dc=vsphere,dc=local", c.S.held
	if r := handle(t, c, proto.LDAPAddReq(6, dn, []proto.LDAPAttr{{Name: "description", Vals: [][]byte{big}}})); r.Ev["code"] != 0 || c.S.held <= before {
		t.Fatal("add", r.Ev)
	}
	handle(t, c, proto.LDAPDelReq(7, dn))
	if c.S.held != before {
		t.Fatal("held after delete", c.S.held)
	}
}
