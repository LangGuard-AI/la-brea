package core

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
)

// ldapRoundTrip sends one request and reads replies up to the one whose op tag is last.
func ldapRoundTrip(t *testing.T, c net.Conn, req []byte, last byte) [][]byte {
	t.Helper()
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	buf := []byte{}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		for {
			n := proto.LDAPFrame(buf)
			if n <= 0 || n > len(buf) {
				break
			}
			msg := buf[:n]
			buf = buf[n:]
			out = append(out, msg)
			// the op follows the SEQUENCE header and the message ID
			i := 2
			if msg[1]&0x80 != 0 {
				i += int(msg[1] & 0x7f)
			}
			i += 2 + int(msg[i+1])
			if msg[i] == last {
				return out
			}
		}
		tmp := make([]byte, 4096)
		n, err := c.Read(tmp)
		if err != nil {
			if err == io.EOF {
				t.Fatalf("closed after %d replies", len(out))
			}
			t.Fatal(err)
		}
		buf = append(buf, tmp[:n]...)
	}
}

func TestLDAP(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	w := s.P.world
	addr := "127.0.0.1:0"
	if os.Getenv("LABREA_BLOODHOUND") != "" {
		addr = "127.0.0.1:389" // the collector has no port option
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeLDAP(ln)
	a, _ := s.T.Resolve(nil, "fp|203.0.113.5")
	pw := s.T.Issue(a, "ad", "n.okafor") // revealed to the attacker elsewhere, then used here
	base := s.ldapBase()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	root := ldapRoundTrip(t, c, proto.LDAPSearchReq(1, "", 0, proto.LDAPPresent("objectClass"), nil, 0, nil), 0x65)
	if !bytes.Contains(root[0], []byte(base)) {
		t.Fatalf("rootDSE: %q", root[0])
	}
	if r := ldapRoundTrip(t, c, proto.LDAPSearchReq(2, base, 2, proto.LDAPPresent("objectClass"), nil, 0, nil), 0x65); !bytes.Contains(r[0], []byte("000004DC")) {
		t.Fatalf("anonymous search: %q", r[0])
	}
	if r := ldapRoundTrip(t, c, proto.LDAPBindSimple(3, "n.okafor@"+w.AD.DNS, "Winter2026!"), 0x61); !bytes.Contains(r[0], []byte("data 52e")) {
		t.Fatalf("guessed password: %q", r[0])
	}
	if r := ldapRoundTrip(t, c, proto.LDAPBindSimple(4, `BWPAY\n.okafor`, pw), 0x61); bytes.Contains(r[0], []byte("52e")) {
		t.Fatalf("issued password: %q", r[0])
	}
	// kerberoastable and AS-REP roastable accounts, as GetUserSPNs and GetNPUsers ask
	spns := ldapRoundTrip(t, c, proto.LDAPSearchReq(5, base, 2, proto.LDAPAnd(proto.LDAPEq("objectCategory", "person"), proto.LDAPPresent("servicePrincipalName")), []string{"sAMAccountName", "servicePrincipalName"}, 0, nil), 0x65)
	if len(spns) != 2 || !bytes.Contains(spns[0], []byte("svc_sqlrpt")) {
		t.Fatalf("SPN accounts: %q", spns)
	}
	np := ldapRoundTrip(t, c, proto.LDAPSearchReq(6, base, 2, proto.LDAPBitAnd("userAccountControl", 4194304), []string{"sAMAccountName"}, 0, nil), 0x65)
	if len(np) != 2 || !bytes.Contains(np[0], []byte("svc_scanner")) {
		t.Fatalf("no-preauth accounts: %q", np)
	}
	// computers, paged two at a time: the generated servers this session has been led to are among them
	var all []byte
	var cookie []byte
	for page := 0; page < 20; page++ {
		r := ldapRoundTrip(t, c, proto.LDAPSearchReq(int64(10+page), base, 2, proto.LDAPEq("objectCategory", "computer"), []string{"dNSHostName"}, 2, cookie), 0x65)
		for _, e := range r[:len(r)-1] {
			all = append(all, e...)
		}
		done := r[len(r)-1]
		i := bytes.Index(done, []byte("1.2.840.113556.1.4.319"))
		if i < 0 {
			t.Fatalf("no paged control: %q", done)
		}
		cookie = nil
		for l := 0; l < 12; l++ { // the control ends with the cookie: OCTET STRING, length, bytes
			if j := len(done) - l - 2; done[j] == 0x04 && int(done[j+1]) == l {
				cookie = done[j+2:]
				break
			}
		}
		if len(cookie) == 0 {
			break
		}
	}
	for _, n := range w.MazeNext(s.T.Root(a).ID, w.Web.Host) {
		if w.MazeHost(n) != nil && !bytes.Contains(all, []byte(strings.ToLower(n)+"."+w.AD.DNS)) {
			t.Fatalf("%s missing from computers: %q", n, all)
		}
	}
	if r := ldapRoundTrip(t, c, proto.LDAPSearchReq(40, "DC=other,DC=example", 2, proto.LDAPPresent("objectClass"), nil, 0, nil), 0x65); !bytes.Contains(r[0], []byte("NO_OBJECT")) {
		t.Fatalf("foreign base: %q", r[0])
	}

	// sicily NTLM, as impacket and ldap3 bind
	c2, _ := net.Dial("tcp", ln.Addr().String())
	defer c2.Close()
	ch := ldapRoundTrip(t, c2, proto.LDAPBindSicily(1, 0x8a, proto.ClientNegotiate()), 0x61)[0]
	i := bytes.Index(ch, []byte("NTLMSSP\x00"))
	if i < 0 {
		t.Fatalf("no challenge: %q", ch)
	}
	auth := proto.ClientAuthenticate(ch[i:], "n.okafor", "BWPAY", proto.NTHash(pw))
	if r := ldapRoundTrip(t, c2, proto.LDAPBindSicily(2, 0x8b, auth), 0x61); bytes.Contains(r[0], []byte("52e")) {
		t.Fatalf("sicily NTLM: %q", r[0])
	}
	if r := ldapRoundTrip(t, c2, proto.LDAPSearchReq(3, base, 2, proto.LDAPEq("sAMAccountName", "Domain Admins"), []string{"member"}, 0, nil), 0x65); !bytes.Contains(r[0], []byte("Nkem Okafor (admin)")) {
		t.Fatalf("Domain Admins: %q", r[0])
	}

	// bloodhound-python against this listener, when it is installed (LABREA_BLOODHOUND=path)
	if bh := os.Getenv("LABREA_BLOODHOUND"); bh != "" {
		dl, err := net.Listen("tcp", "127.0.0.1:53") // the collector finds the DC through the DC's DNS
		if err != nil {
			t.Fatal(err)
		}
		defer dl.Close()
		go s.ServeDNS(dl, nil, "127.0.0.1")
		dir := t.TempDir()
		if d := os.Getenv("LABREA_BLOODHOUND_DIR"); d != "" {
			dir = d
		}
		cmd := exec.Command(bh, "-u", "n.okafor", "-p", pw, "-d", w.AD.DNS, "-dc", "bwp-dc01."+w.AD.DNS, "-c", "DCOnly", "--auth-method", "ntlm", "--zip", "-v", "-ns", "127.0.0.1", "--dns-tcp", "--disable-autogc")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		spns := exec.Command(strings.TrimSuffix(bh, "bloodhound-python")+"GetUserSPNs.py", w.AD.DNS+"/n.okafor:"+pw, "-dc-ip", "127.0.0.1")
		out, err = spns.CombinedOutput()
		t.Logf("%s", out)
		if err != nil || !strings.Contains(string(out), "MSSQLSvc/bwp-rpt01") {
			t.Fatalf("GetUserSPNs: %v", err)
		}
	}
}

func TestDNS(t *testing.T) {
	s := load(t)
	w := s.P.world
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go s.ServeDNS(nopListener{}, pc, "192.0.2.53")
	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	ask := func(name string, qtype byte) []byte {
		q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		for _, l := range strings.Split(name, ".") {
			q = append(append(q, byte(len(l))), l...)
		}
		q = append(q, 0, 0, qtype, 0, 1)
		c.Write(q)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}
	dom := strings.ToLower(w.AD.DNS)
	if r := ask("_ldap._tcp.pdc._msdcs."+dom, 33); r[3]&0xf != 0 || r[7] != 1 || !bytes.Contains(r, []byte("bwp-dc01")) {
		t.Fatalf("SRV: %x", r)
	}
	if r := ask("bwp-dc01."+dom, 1); !bytes.HasSuffix(r, []byte{192, 0, 2, 53}) {
		t.Fatalf("DC A: %x", r)
	}
	if r := ask("bwp-fs01."+dom, 1); r[7] != 1 {
		t.Fatalf("FS A: %x", r)
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.60") // a generated host's name, as a clue file gives it
	time.Sleep(time.Second)                   // past the per-source rate limit
	for _, n := range w.MazeNext(s.T.Root(a).ID, w.Web.Host) {
		var want string
		if h := w.MazeHost(n); h != nil {
			want = h.Addr
		} else if l := w.MazeLinux(n); l != nil {
			want = l.Addr
		}
		ip := net.ParseIP(want).To4()
		if r := ask(strings.ToLower(n)+"."+dom, 1); ip == nil || r[7] != 1 || !bytes.HasSuffix(r, ip) {
			t.Fatalf("%s (%s) A: %x", n, want, r)
		}
		break // one is enough; the listener rate-limits a source
	}
	if r := ask("nope."+dom, 1); r[3]&0xf != 3 {
		t.Fatalf("NXDOMAIN: %x", r)
	}
	if r := ask("example.org", 1); r[3]&0xf != 5 {
		t.Fatalf("outside the domain: %x", r)
	}
}

// nopListener is a listener that never accepts: a UDP-only test.
type nopListener struct{}

func (nopListener) Accept() (net.Conn, error) { select {} }
func (nopListener) Close() error              { return nil }
func (nopListener) Addr() net.Addr            { return &net.TCPAddr{} }

// A share path may name its server by the address DNS gave: persona and generated hosts alike.
func TestSMBHostByAddress(t *testing.T) {
	s := load(t)
	w := s.P.world
	a, _ := s.T.Resolve(nil, "fp|192.0.2.61")
	st := &smbState{a: a}
	fs := w.WinHost("bwp-fs01")
	if got := s.smbHost(st, `\\`+fs.Addr+`\C$`); !strings.EqualFold(got, "bwp-fs01") {
		t.Fatalf("persona host: %s", got)
	}
	for _, n := range w.MazeNext(s.T.Root(a).ID, w.Web.Host) {
		if h := w.MazeHost(n); h != nil {
			if got := s.smbHost(st, `\\`+h.Addr+`\C$`); !strings.EqualFold(got, n) {
				t.Fatalf("%s (%s): %s", n, h.Addr, got)
			}
			return
		}
	}
	t.Fatal("no generated Windows host next to the web host")
}
