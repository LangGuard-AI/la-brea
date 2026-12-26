package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
	"labrea/internal/shell"

	"golang.org/x/crypto/ssh"
)

// stuckChannel is a forwarded channel whose client never opens its window: a write waits until
// the outer connection ends (freed).
type stuckChannel struct {
	ssh.Channel
	freed chan struct{}
}

func (c stuckChannel) Write(b []byte) (int, error) { <-c.freed; return 0, io.EOF }

// endSignal is an outer connection whose Close frees the stuck channel's writes.
type endSignal struct {
	net.Conn
	freed  chan struct{}
	closed bool
}

func (c *endSignal) Close() error {
	if !c.closed {
		c.closed = true
		close(c.freed)
	}
	return nil
}

// A forward's write deadline holds: a write the client's window holds past it ends the outer SSH
// connection, the only way to free it. A write with no deadline waits as before.
func TestFwdConnWriteDeadline(t *testing.T) {
	freed := make(chan struct{})
	fc := &fwdConn{Channel: stuckChannel{freed: freed}, slots: &sshSlots{conn: &endSignal{freed: freed}}}
	fc.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	errc := make(chan error, 1)
	go func() {
		_, err := fc.Write([]byte("a reply the client never reads"))
		errc <- err
	}()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("the held write succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write the client's window held outlived its deadline")
	}
	if _, err := fc.Write([]byte("x")); err == nil {
		t.Fatal("a write past the deadline succeeded")
	}
}

// TestSSHForward jumps from the deploy box to a maze host (ssh -J), forwards to a Windows host's
// SMB and WinRM (ssh -L), and gets refused or timed out for anything the maze does not know.
func TestSSHForward(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.91")
	root := s.T.Root(web).ID
	var keys []string
	cfg := func(user, pw string) *ssh.ClientConfig {
		return &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pw)}, Timeout: 5 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
				keys = append(keys, string(k.Marshal()))
				return nil
			}}
	}
	cl, err := ssh.Dial("tcp", ln.Addr().String(), cfg("bwpadmin", s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	next := ""
	for _, n := range s.P.world.MazeNext(root, "bwp-db01") {
		if s.P.world.MazeLinux(n) != nil {
			next = n
			break
		}
	}
	if next == "" {
		t.Fatal("no Linux host after bwp-db01")
	}
	login, _, _ := s.P.world.MazeLogin(next)
	c, err := cl.Dial("tcp", next+":22")
	if err != nil {
		t.Fatal(err)
	}
	sc, ch, rq, err := ssh.NewClientConn(c, next+":22", cfg(login, s.T.Issue(web, "ssh", login+"@"+next)))
	if err != nil {
		t.Fatal(err)
	}
	jump := ssh.NewClient(sc, ch, rq)
	se, _ := jump.NewSession()
	out, err := se.CombinedOutput("hostname")
	if err != nil || strings.TrimSpace(string(out)) != next {
		t.Fatalf("hostname through the jump: %v %q", err, out)
	}
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Fatal("the jump host has the deploy box's host key")
	}
	reached := false
	for _, r := range web.Overlay.Reached() {
		reached = reached || r == next
	}
	if !reached {
		t.Fatalf("%s not reached: %v", next, web.Overlay.Reached())
	}
	jump.Close()

	if _, err := cl.Dial("tcp", "10.9.9.9:22"); err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Fatalf("unknown internal host: %v", err)
	}
	if _, err := cl.Dial("tcp", "8.8.8.8:53"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("internet: %v", err)
	}
	if _, err := cl.Dial("tcp", "bwp-web01:4444"); err == nil {
		t.Fatal("a closed port opened")
	}
	// a socket bound to loopback (systemd-resolved's 127.0.0.53:53): only a forward to a loopback
	// name of the host the session is on reaches it, as a shell's connect
	if c, err := cl.Dial("tcp", "localhost:53"); err != nil {
		t.Fatalf("localhost:53 on the session's host: %v", err)
	} else {
		c.Close()
	}
	for _, h := range s.P.world.Hosts {
		var socks [][2]string
		for _, l := range h.Listen {
			socks = append(socks, [2]string{l.Proto, l.Local})
		}
		if s.isPodHost(h.Hostname) || slices.Contains(shell.ListenPorts(socks, false), 53) {
			continue
		}
		if _, err := cl.Dial("tcp", h.Hostname+":53"); err == nil || !strings.Contains(err.Error(), "Connection refused") {
			t.Fatalf("%s:53, bound to loopback only, through a forward: %v", h.Hostname, err)
		}
	}

	// ssh -L to the web host's SMB: negotiate answers as the web host.
	c, err = cl.Dial("tcp", "bwp-web01:445")
	if err != nil {
		t.Fatal(err)
	}
	k := &smbClient{t: t, c: c}
	if st, _ := k.rt(proto.SMBNegotiate, proto.SMB2Negotiate()); st != 0 {
		t.Fatalf("negotiate: %#x", st)
	}
	c.Close()

	// ssh -L to the DC's LDAP and KDC, and to a member server's RDP with its own certificate.
	w := s.P.world
	dc := w.AD.DCs[0]
	c, err = cl.Dial("tcp", dc+":389")
	if err != nil {
		t.Fatal(err)
	}
	if root := ldapRoundTrip(t, c, proto.LDAPSearchReq(1, "", 0, proto.LDAPPresent("objectClass"), nil, 0, nil), 0x65); !bytes.Contains(root[0], []byte(s.ldapBase())) {
		t.Fatalf("ldap rootDSE: %q", root[0])
	}
	c.Close()
	c, err = cl.Dial("tcp", dc+":88")
	if err != nil {
		t.Fatal(err)
	}
	as := proto.ASReq("svc_settle", strings.ToUpper(w.AD.DNS), "", 0, 7)
	c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(as))), as...))
	var kh [4]byte
	io.ReadFull(c, kh[:])
	krep := make([]byte, binary.BigEndian.Uint32(kh[:]))
	io.ReadFull(c, krep)
	if !bytes.Contains(krep, []byte{0xa6, 0x03, 0x02, 0x01, 25}) { // KDC_ERR_PREAUTH_REQUIRED
		t.Fatalf("kdc: %x", krep)
	}
	c.Close()
	if _, err := cl.Dial("tcp", "bwp-fs01:88"); err == nil {
		t.Fatal("a member server answered as a KDC")
	}
	c, err = cl.Dial("tcp", "bwp-fs01:3389")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{3, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}) // X.224 CR, TLS and CredSSP
	cc := make([]byte, 19)
	if _, err := io.ReadFull(c, cc); err != nil || cc[5] != 0xd0 {
		t.Fatalf("rdp: %v %x", err, cc)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil || !strings.HasPrefix(tc.ConnectionState().PeerCertificates[0].Subject.CommonName, "bwp-fs01.") {
		t.Fatalf("rdp tls: %v", err)
	}
	c.Close()

	// ssh -L to WinRM: an unauthenticated request asks for a logon.
	c, err = cl.Dial("tcp", "bwp-web01:5985")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("POST /wsman HTTP/1.1\r\nHost: bwp-web01:5985\r\nContent-Length: 0\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 401 || !bytes.Contains([]byte(resp.Header.Get("WWW-Authenticate")), []byte("Negotiate")) {
		t.Fatalf("winrm: %v %+v", err, resp)
	}
	c.Close()
}

// TestSSHKeyFile creates a missing seed owner-only and rejects one of the wrong size.
func TestSSHKeyFile(t *testing.T) {
	p := t.TempDir() + "/seed"
	if err := SSHKeyFile(p); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Size() != 32 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("seed: %v %v", err, fi)
	}
	os.WriteFile(p, []byte("short"), 0o600)
	if SSHKeyFile(p) == nil {
		t.Fatal("a 5-byte seed was accepted")
	}
}

// TestSSHForwardPostgres tunnels to a generated database host's PostgreSQL (ssh -L 5432:host:5432)
// and queries its fake customers; a guessed password is refused.
func TestSSHForwardPostgres(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.92")
	w, root := s.P.world, s.T.Root(web).ID
	// Walk the maze to a database host, marking the way reached as an ssh hop would.
	db, seen, queue := "", map[string]bool{}, []string{"bwp-db01"}
	for len(queue) > 0 && db == "" {
		h := queue[0]
		queue = queue[1:]
		for _, n := range w.MazeNext(root, h) {
			if pg := w.MazeDB(n); pg != nil && pg.Database != w.DBName { // a generated database, not the standby
				db = n
				if h != "bwp-db01" {
					web.Overlay.Reach(strings.ToLower(h))
				}
				break
			}
			if !seen[n] && w.MazeLinux(n) != nil {
				seen[n] = true
				queue = append(queue, n)
			}
		}
	}
	if db == "" {
		t.Fatal("no database host in the maze")
	}
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	pg := w.MazeDB(db)
	login := func(addr, user, dbname, pw string) (net.Conn, *bufio.Reader, string) {
		c, err := cl.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		params := "user\x00" + user + "\x00database\x00" + dbname + "\x00\x00"
		c.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(8+len(params))), 196608))
		c.Write([]byte(params))
		pgExpect(t, r, 'R')
		c.Write(append(append([]byte{'p'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(pw)+1))...), pw+"\x00"...))
		return c, r, pgUntil(t, r)
	}
	query := func(c net.Conn, r *bufio.Reader, q string) string {
		q += "\x00"
		c.Write(append(append([]byte{'Q'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(q)))...), q...))
		return pgUntil(t, r)
	}
	if _, _, got := login(db+":5432", pg.User, pg.Database, "postgres"); !strings.Contains(got, "28P01") {
		t.Fatalf("guess: %q", got)
	}
	c, r, got := login(db+":5432", pg.User, pg.Database, s.T.Issue(web, "postgres", pg.User+"@"+db))
	if !strings.Contains(got, "server_version") {
		t.Fatalf("login: %q", got)
	}
	if out := query(c, r, "SELECT count(*) FROM customers"); !strings.Contains(out, "120") || !strings.Contains(out, "SELECT 1") {
		t.Fatalf("query: %q", out)
	}
	// A driver's prepared statement: Parse, Bind $1, Describe the portal, Execute, Sync.
	msg := func(typ byte, body []byte) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{typ}, uint32(4+len(body))), body...)
	}
	bind := []byte("\x00\x00")
	bind = binary.BigEndian.AppendUint16(bind, 0)
	bind = binary.BigEndian.AppendUint16(bind, 1)
	bind = append(binary.BigEndian.AppendUint32(bind, 1), '5')
	bind = binary.BigEndian.AppendUint16(bind, 0)
	var ext []byte
	ext = append(ext, msg('P', []byte("\x00SELECT count(*) FROM customers WHERE id > $1\x00\x00\x00"))...)
	ext = append(ext, msg('B', bind)...)
	ext = append(ext, msg('D', []byte("P\x00"))...)
	ext = append(ext, msg('E', []byte("\x00\x00\x00\x00\x00"))...)
	ext = append(ext, msg('S', nil)...)
	c.Write(ext)
	if out := pgUntil(t, r); !strings.HasPrefix(out, "1|2|T") || !strings.Contains(out, "CSELECT 1") || !strings.HasSuffix(out, "ZI|") {
		t.Fatalf("extended: %q", out)
	}

	// ssh -L 5432:localhost:5432 on the deploy box: the persona database, whose changes the session keeps.
	pu := w.DB.User
	c, r, got = login("localhost:5432", pu, w.DBName, s.T.Issue(web, "postgres", pu))
	if !strings.Contains(got, "server_version") {
		t.Fatalf("persona login: %q", got)
	}
	if out := query(c, r, "CREATE TABLE loot(x text); INSERT INTO loot VALUES ('a')"); !strings.Contains(out, "INSERT 0 1") {
		t.Fatalf("persona write: %q", out)
	}
	c.Close()
	c, r, _ = login("127.0.0.1:5432", pu, w.DBName, s.T.Issue(web, "postgres", pu))
	if out := query(c, r, "SELECT x FROM loot"); !strings.Contains(out, "SELECT 1") {
		t.Fatalf("persona table not kept: %q", out)
	}
}

// pgUntil reads backend messages up to ReadyForQuery or an error, as type+body strings.
func pgUntil(t *testing.T, r *bufio.Reader) string {
	var b strings.Builder
	for {
		typ, body := pgNext(t, r)
		b.WriteString(string(typ) + string(body) + "|")
		if typ == 'Z' || typ == 'E' && strings.Contains(string(body), "FATAL") {
			return b.String()
		}
	}
}

func pgNext(t *testing.T, r *bufio.Reader) (byte, []byte) {
	typ, err := r.ReadByte()
	if err != nil {
		t.Fatal(err)
	}
	var h [4]byte
	io.ReadFull(r, h[:])
	b := make([]byte, binary.BigEndian.Uint32(h[:])-4)
	io.ReadFull(r, b)
	return typ, b
}

func pgExpect(t *testing.T, r *bufio.Reader, want byte) {
	if typ, b := pgNext(t, r); typ != want {
		t.Fatalf("want %c, got %c %q", want, typ, b)
	}
}

// FuzzPGFrames feeds arbitrary bytes to the PostgreSQL message reader: it errors, never panics or over-allocates.
func FuzzPGFrames(f *testing.F) {
	f.Add([]byte("Q\x00\x00\x00\x0dselect 1\x00X\x00\x00\x00\x04"))
	f.Add([]byte("p\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bufio.NewReader(bytes.NewReader(b))
		for i := 0; i < 64; i++ {
			if _, body, err := pgMsg(r); err != nil || len(body) > pgMaxMsg {
				return
			}
		}
	})
}

// TestPGBindSubst: parameters land as quoted literals outside strings and quoted names; NULL for nil.
func TestPGBindSubst(t *testing.T) {
	got := pgSubst(`SELECT '$1', "$2", x FROM t WHERE a = $1 AND b = $2 AND c = $3`, [][]byte{[]byte("o'k"), nil})
	if want := `SELECT '$1', "$2", x FROM t WHERE a = 'o''k' AND b = NULL AND c = NULL`; got != want {
		t.Fatalf("%s", got)
	}
	if pgParams("select $1, $12, '$3'") != 12 {
		t.Fatal("params")
	}
	b := []byte("p\x00s\x00")
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 2)
	b = append(binary.BigEndian.AppendUint32(b, 2), "hi"...)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff)
	b = binary.BigEndian.AppendUint16(b, 0)
	if portal, stmt, vals, ok := pgBind(b, nil); !ok || portal != "p" || stmt != "s" || len(vals) != 2 || string(vals[0]) != "hi" || vals[1] != nil {
		t.Fatalf("%v %q %q %q", ok, portal, stmt, vals)
	}
	if _, _, _, ok := pgBind(b[:len(b)-5], nil); ok {
		t.Fatal("a truncated Bind parsed")
	}
}

// FuzzPGBind: a Bind body never panics or reads past its end.
func FuzzPGBind(f *testing.F) {
	f.Add([]byte("p\x00s\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x02hi\x00\x00"))
	f.Add([]byte("p\x00s\x00\x00\x01\x00\x01\x00\x02\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x08\x00\x00\x00\x00\x3b\x9a\xca\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, vals, _ := pgBind(b, []uint32{20, 1114, 1082, 701, 16, 17})
		pgSubst("select $1, $2, '$3'", vals)
	})
}

func TestPGBinText(t *testing.T) {
	for _, c := range []struct {
		oid  uint32
		v    []byte
		want string
	}{
		{20, []byte{0, 0, 0, 0, 0, 0, 1, 0}, "256"}, {23, []byte{0xff, 0xff, 0xff, 0xfe}, "-2"}, {0, []byte{0, 7}, "7"}, {16, []byte{1}, "t"},
		{701, []byte{0x40, 0x29, 0, 0, 0, 0, 0, 0}, "12.5"}, {1082, []byte{0, 0, 0, 1}, "2000-01-02"},
		{1114, []byte{0, 0, 0, 0, 0x3b, 0x9a, 0xca, 0x00}, "2000-01-01 00:16:40"}, {25, []byte("hi"), "hi"},
	} {
		if got := pgBinText(c.oid, c.v); got != c.want {
			t.Errorf("%d %x: %q, want %q", c.oid, c.v, got, c.want)
		}
	}
}
