package core

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
	"labrea/internal/shell"
	"labrea/internal/winshell"

	"golang.org/x/crypto/ssh"
)

// Tests of the round-1 review fixes of the P2 integration.

// TestIISChunkedKeepAlive: the rewriter follows chunked bodies both ways, so the next request on a
// keep-alive connection is still rewritten, checked and refused as HTTP.sys refuses it.
func TestIISChunkedKeepAlive(t *testing.T) {
	s, log := netServer(t)
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/flush" {
			io.WriteString(w, "part")
			w.(http.Flusher).Flush()
		}
		io.WriteString(w, r.URL.Path)
	})}, nil)
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", web.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(10 * time.Second))
		return c, bufio.NewReader(c)
	}
	read := func(br *bufio.Reader) (*http.Response, string) {
		t.Helper()
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(b)
	}

	// a chunked reply, then a request with no Host: HTTP.sys's page, not net/http's
	c, br := dial()
	io.WriteString(c, "GET /flush HTTP/1.1\r\nHost: x\r\n\r\n")
	if res, body := read(br); len(res.TransferEncoding) == 0 || body != "part/flush" {
		t.Fatalf("chunked reply: %v %q", res.TransferEncoding, body)
	}
	io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
	if res, body := read(br); res.Header.Get("Server") != "Microsoft-HTTPAPI/2.0" ||
		body != httpSysBody("Bad Request", "Bad Request - Invalid Hostname", "HTTP Error 400. The request hostname is invalid.") {
		t.Fatalf("after a chunked reply: %v %q", res.Header, body)
	}

	// a chunked request with an extension and a trailer, then %u in the next request line
	c, br = dial()
	io.WriteString(c, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nabcd\r\n0\r\nX-Trailer: 1\r\n\r\n"+
		"GET /%u0062 HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, body := read(br); body != "/a" {
		t.Fatalf("chunked request: %q", body)
	}
	if _, body := read(br); body != "/b" {
		t.Fatalf("the request after a chunked one: %q", body)
	}

	// a chunked request, then a line that is not a request: the event names that line
	c, br = dial()
	io.WriteString(c, "POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
	read(br)
	io.WriteString(c, "GARBAGE\r\n\r\n")
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Fatalf("garbage after a chunked request: %q", rest)
	}
	netWait(t, "the bad_request of the line after a chunked request", func() bool {
		for _, e := range netEvents(log, "listener", "bad_request") {
			if e["line"] == "GARBAGE" {
				return true
			}
		}
		return false
	})

	// a chunked request, then a TLS hello: closed at once, as on a new connection
	c, br = dial()
	io.WriteString(c, "POST /d HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n")
	read(br)
	c.Write(netHello(t, &tls.Config{ServerName: "www.example.com"}))
	netEvent(t, log, "bad_request", "binary")
}

// TestIISHeaderLimit: headers past HTTP.sys's 16 KB get its Request Too Long page, though net/http's
// own limit is higher.
func TestIISHeaderLimit(t *testing.T) {
	s, log := netServer(t)
	web := netListen(t)
	go s.ServeIIS(web, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }), MaxHeaderBytes: 64 << 10}, nil)
	send := func(req string) string {
		c, err := net.Dial("tcp", web.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, req)
		return netReadAll(t, c)
	}
	tooLong := httpSysBody("Bad Request", "Bad Request - Request Too Long", "HTTP Error 400. The size of the request headers is too long.")
	for _, req := range []string{
		"GET / HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("a", 20000) + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("a", 9000) + "\r\nX-B: " + strings.Repeat("b", 9000) + "\r\n\r\n",
	} {
		head, body, _ := strings.Cut(send(req), "\r\n\r\n")
		if !strings.HasPrefix(head, "HTTP/1.1 400 Bad Request\r\n") || !strings.Contains(head, "\r\nServer: Microsoft-HTTPAPI/2.0\r\n") || body != tooLong {
			t.Errorf("%d bytes: %q %q", len(req), head, body)
		}
	}
	if got := send("GET / HTTP/1.1\r\nHost: x\r\nX-A: " + strings.Repeat("a", 16000) + "\r\nConnection: close\r\n\r\n"); !strings.HasSuffix(got, "\r\n\r\nok") {
		t.Errorf("headers under the limit: %q", got)
	}
	e := netEvent(t, log, "bad_request", "too_large")
	if e["reply"] != "httpsys" || e["line"] != "GET / HTTP/1.1" || e["service"] != "web" || e["adversary"] != nil {
		t.Fatalf("%v", e)
	}
}

// TestTunnelServiceFront: a plug-in's TLS service reached through an SSH tunnel has the TLS front's
// key exchanges, and closes on OPTIONS *, as at the front door.
func TestTunnelServiceFront(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	s.NoDelay = true
	ln := netListen(t)
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.93")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	// a channel has no deadlines: each step has 10 s, then the SSH connection closes
	timed := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cl.Close()
			t.Fatalf("%s: no end after 10 s", what)
		}
	}
	dial := func(cfg *tls.Config) (tc *tls.Conn, err error) {
		c, err := cl.Dial("tcp", "bwp-vc01:443")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		tc = tls.Client(c, cfg)
		timed("handshake", func() { err = tc.Handshake() })
		return tc, err
	}
	if _, err := dial(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}); err == nil {
		t.Fatal("the tunnel's service negotiated X25519MLKEM768")
	}
	tc, err := dial(&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(tc, "OPTIONS * HTTP/1.1\r\nHost: bwp-vc01\r\n\r\n")
	var b []byte
	timed("OPTIONS *", func() { b, err = io.ReadAll(tc) })
	if len(b) != 0 {
		t.Fatalf("OPTIONS * through the tunnel: %q %v", b, err)
	}
	tc, err = dial(&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(tc, "GET /ui/ HTTP/1.1\r\nHost: bwp-vc01\r\nConnection: close\r\n\r\n")
	timed("a request", func() { _, err = http.ReadResponse(bufio.NewReader(tc), nil) })
	if err != nil {
		t.Fatalf("a request through the tunnel: %v", err)
	}
}

// TestRSAGate: new RSA host keys are limited for each adversary and for all of them together; a
// token the shared bucket refuses is not spent from the adversary's.
func TestRSAGate(t *testing.T) {
	defer func(a, b, c, d float64) { rsaNewPerSec, rsaNewBurst, rsaAdvPerSec, rsaAdvBurst = a, b, c, d }(rsaNewPerSec, rsaNewBurst, rsaAdvPerSec, rsaAdvBurst)
	rsaNewPerSec, rsaNewBurst, rsaAdvPerSec, rsaAdvBurst = 1, 4, 0.1, 2
	g := &rsaGate{}
	now := time.Now()
	for i, want := range []bool{true, true, false} {
		if g.allow("a", now) != want {
			t.Fatalf("adversary a, key %d: want %v", i, want)
		}
	}
	if !g.allow("b", now) || !g.allow("b", now) {
		t.Fatal("b refused under the shared burst")
	}
	if g.allow("c", now) {
		t.Fatal("past the shared burst")
	}
	now = now.Add(time.Second)
	if !g.allow("c", now) || g.allow("c", now) {
		t.Fatal("the shared bucket does not refill at its rate")
	}
	if g.adv["c"].tokens < 0.9 {
		t.Fatalf("c's refused token was spent: %v left", g.adv["c"].tokens)
	}
}

// TestSSHForwardRSAGate: past the RSA key limit a hop to a host whose key is not cached times out,
// as a loaded host does, and ssh_forward says busy.
func TestSSHForwardRSAGate(t *testing.T) {
	defer func(g *rsaGate, b float64) { hostRSAGate, rsaNewBurst = g, b }(hostRSAGate, rsaNewBurst)
	hostRSAGate, rsaNewBurst = &rsaGate{}, 0
	s, log := netServer(t)
	ln := netListen(t)
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.94")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	next := ""
	for _, n := range s.P.world.MazeNext(s.T.Root(web).ID, "bwp-db01") {
		if s.P.world.MazeLinux(n) != nil && !shell.HostKeyRSACached(s.P.world.ID, n) {
			next = n
			break
		}
	}
	if next == "" {
		t.Skip("the key of every Linux host after bwp-db01 is cached")
	}
	if _, err := cl.Dial("tcp", next+":22"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("a hop past the RSA key limit: %v", err)
	}
	netWait(t, "ssh_forward busy", func() bool {
		for _, e := range netEvents(log, "ssh_forward", "busy") {
			if e["target"] == next {
				return true
			}
		}
		return false
	})
	if shell.HostKeyRSACached(s.P.world.ID, next) {
		t.Fatal("a refused hop made the key")
	}
}

// TestDNSJunkSpendsNoBudget: datagrams that are not queries spend no reply budget, and the summary
// counts them in by_parse.
func TestDNSJunkSpendsNoBudget(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	s.dnsLim = newDNSLimitWith(0.001, 2, 1<<20, 1<<20, 0.001, 1)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go s.ServeDNS(nopListener{}, pc, "192.0.2.53")
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	name := "bwp-dc01." + strings.ToLower(s.P.world.AD.DNS)
	q := dnsQuery(name, dnsz.A, -1)
	resp := slices.Clone(q)
	resp[2] |= 0x80 // a response, as a reflected flood sends
	two := slices.Clone(q)
	binary.BigEndian.PutUint16(two[4:], 2) // two questions
	bad := slices.Clone(q)
	bad[12] = 64 // shaped as a query, but its first label is too long: the parser refuses it
	for _, b := range [][]byte{resp, two, {1, 2, 3}, resp, bad, bad} {
		c.Write(b)
	}
	netWait(t, "the junk counted", func() bool {
		s.dnsLim.mu.Lock()
		defer s.dnsLim.mu.Unlock()
		return s.dnsLim.byParse == 6
	})
	for i := range 3 {
		q := dnsQuery(name, dnsz.A, -1)
		binary.BigEndian.PutUint16(q, uint16(i+1))
		c.Write(q)
	}
	var full, slip []uint16
	for {
		c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			break
		}
		r := parseReply(t, buf[:n])
		switch id := binary.BigEndian.Uint16(buf); {
		case !r.tc && r.an >= 1:
			full = append(full, id)
		case r.tc:
			slip = append(slip, id)
		}
	}
	if len(full) != 2 || len(slip) != 1 {
		t.Fatalf("after junk: full replies %v, slips %v", full, slip)
	}
	pc.Close()
	var lim []map[string]any
	for end := time.Now().Add(5 * time.Second); len(lim) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		lim = dnsTelEvents(t, tel.String(), "dns_limit")
	}
	if len(lim) != 1 || lim[0]["by_parse"] != 6.0 || lim[0]["replies"] != 2.0 {
		t.Fatalf("dns_limit: %v", lim)
	}
}

// TestTrackerKeyCaps: an adversary keeps at most advFPMax fingerprints and advTokMax tokens, logons
// before plain tokens, so a client that rotates its User-Agent cannot grow its keys without bound.
func TestTrackerKeyCaps(t *testing.T) {
	tr, _, clk := trackTracker(t)
	var a *Adversary
	for i := range 3 * advFPMax {
		a, _ = tr.Resolve(nil, fmt.Sprintf("ua:rot/%d|198.51.100.7", i))
		clk.add(time.Millisecond)
	}
	a = tr.Root(a)
	tr.BindAuth(a, "logon-0", "admin")
	for i := range advTokMax + 10 {
		tr.BindToken(a, fmt.Sprintf("plain-%d", i))
	}
	tr.BindAuth(a, "logon-1", "admin")
	count := func(a *Adversary) (nf, nk int) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		for _, k := range a.keys {
			if strings.HasPrefix(k, "k:") {
				nk++
			} else {
				nf++
			}
		}
		return nf, nk
	}
	if nf, nk := count(a); nf > advFPMax || nk > advTokMax {
		t.Fatalf("%d fingerprints, %d tokens", nf, nk)
	}
	for _, tok := range []string{"logon-0", "logon-1"} {
		if _, ok := tr.AuthUser(tok); !ok {
			t.Fatalf("logon %s dropped before the plain tokens", tok)
		}
	}
	if x, isNew := tr.Resolve(nil, fmt.Sprintf("ua:rot/%d|198.51.100.7", 3*advFPMax-1)); isNew || tr.Root(x) != a {
		t.Fatal("the newest fingerprint was dropped")
	}
	tr.mu.Lock()
	n := len(tr.keys)
	tr.mu.Unlock()
	if n > DefaultBudget.PerIP*advFPMax+advTokMax {
		t.Fatalf("%d keys from one address", n)
	}

	// all logons: the newest one stays, the oldest goes
	b, _ := tr.Resolve(nil, "ua:logons|203.0.113.20")
	for i := range advTokMax + 1 {
		tr.BindAuth(b, fmt.Sprintf("auth-%d", i), "u")
	}
	if x, _ := tr.Resolve([]string{fmt.Sprintf("auth-%d", advTokMax)}, "ua:other|203.0.113.21"); tr.Root(x) != tr.Root(b) {
		t.Fatal("the newest logon was dropped")
	}
	if _, ok := tr.AuthUser("auth-0"); ok {
		t.Fatal("the oldest logon was kept past the cap")
	}
}

// TestTrackerStoreStagedFirst: at the file's size cap, adversaries past recon are saved before a
// newer flood of adversaries at recon.
func TestTrackerStoreStagedFirst(t *testing.T) {
	defer func(n int64) { trackerFileMax = n }(trackerFileMax)
	trackerFileMax = 64 << 10
	tr, _, clk := trackTracker(t)
	victim, _ := tr.Resolve(nil, "ua:victim|198.51.100.20")
	tr.Advance(victim, 3)
	clk.add(time.Second)
	for i := range 400 {
		tr.Resolve(nil, fmt.Sprintf("ua:%s/%03d|2001:db8::%x", strings.Repeat("z", 1000), i, i+1))
		clk.add(time.Second)
	}
	tr2, _, _ := trackReload(t, tr, trackPath(t), clk)
	if advByID(tr2, victim.ID) == nil {
		t.Fatal("the adversary past recon was not saved")
	}
}

// TestTrackerEvictKeepsStaged: at the cap, adversaries at recon go before older ones past it.
func TestTrackerEvictKeepsStaged(t *testing.T) {
	defer func(n int) { advCap = n }(advCap)
	advCap = 200
	tr, _, clk := trackTracker(t)
	var staged []string
	for i := range 50 {
		a, _ := tr.Resolve(nil, fmt.Sprintf("ua:op/%d|198.51.100.%d", i, i+1))
		tr.Advance(a, 3)
		staged = append(staged, a.ID)
		clk.add(time.Second)
	}
	for i := range 210 {
		tr.Resolve(nil, fmt.Sprintf("ua:scan|2001:db8::%x", i+1))
		clk.add(time.Second)
	}
	for _, id := range staged {
		if advByID(tr, id) == nil {
			t.Fatalf("staged adversary %s evicted", id)
		}
	}
	if n := len(tr.Snapshot()); n > advCap {
		t.Fatalf("%d adversaries", n)
	}
}

// TestTrackerShareNearCap: from one eviction batch under the cap, forged DNS sources share their
// /24's adversary, so an eviction does not open room that a spoofed flood fills one adversary each.
func TestTrackerShareNearCap(t *testing.T) {
	defer func(n int) { advCap = n }(advCap)
	advCap = 500
	tr, buf, clk := trackTracker(t)
	for i := range advCap {
		tr.Resolve(nil, fmt.Sprintf("ua:bot|2001:db8:1::%x", i+1))
		clk.add(time.Millisecond)
	}
	before := len(buf.events("adversary_new"))
	for i := range 100 {
		tr.Resolve(nil, fmt.Sprintf("dns|198.51.100.%d", i+1))
		tr.Resolve(nil, fmt.Sprintf("dns|203.0.113.%d", i+1))
	}
	if n := len(buf.events("adversary_new")) - before; n > 2 {
		t.Fatalf("%d adversaries from two forged /24s", n)
	}
	if n := len(tr.Snapshot()); n > advCap {
		t.Fatalf("%d adversaries", n)
	}
}

// TestOperatorForgottenKeepsFlag: an operator adversary that the cap or the sweep forgot still logs
// with operator: true while a connection holds it.
func TestOperatorForgottenKeepsFlag(t *testing.T) {
	defer func(n int) { advCap = n }(advCap)
	advCap = 5
	tr, buf, clk := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	flagged := func(a *Adversary) {
		t.Helper()
		for _, name := range []string{"adversary_detected", "stage"} {
			n := 0
			for _, e := range buf.events(name) {
				if e["adversary"] == a.ID {
					if n++; e["operator"] != true {
						t.Fatalf("%s without operator: %v", name, e)
					}
				}
			}
			if n == 0 {
				t.Fatalf("no %s", name)
			}
		}
	}
	op, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	clk.add(time.Second)
	for i := range 10 {
		tr.Resolve(nil, fmt.Sprintf("ua:bot|203.0.113.%d", i+1))
		clk.add(time.Second)
	}
	if advByID(tr, op.ID) != nil {
		t.Fatal("the operator's adversary was not evicted")
	}
	tr.Sweep() // ann is made again from the live adversaries
	tr.Advance(op, 2)
	flagged(op)

	op2, _ := tr.Resolve(nil, "ua:check2|198.51.100.11")
	clk.add(IdleTTL + time.Minute)
	tr.Sweep()
	if advByID(tr, op2.ID) != nil {
		t.Fatal("the operator's idle adversary was not swept")
	}
	tr.Advance(op2, 2)
	flagged(op2)
}

// TestTrackerStoreInvalidUTF8: a key and passwords that are not valid UTF-8, or that look like the
// encoding's marker, come back byte for byte after a restart.
func TestTrackerStoreInvalidUTF8(t *testing.T) {
	tr, _, clk := trackTracker(t)
	const fp = "ua:bot\xf1x|198.51.100.30"
	a, _ := tr.Resolve(nil, fp)
	tr.Pin(a, "ssh", "root\xf1", "Pw\xf1-Basalt-31")
	tr.Pin(a, "ssh", "admin", trackerB64+"QUJD")
	tr2, _, _ := trackReload(t, tr, trackPath(t), clk)
	b, isNew := tr2.Resolve(nil, fp)
	if isNew || b.ID != a.ID {
		t.Fatal("the client got a new ID after the restart")
	}
	if !tr2.Guess(b, "ssh", "root\xf1", "", "Pw\xf1-Basalt-31") {
		t.Fatal("the pinned password changed")
	}
	if !tr2.Guess(b, "ssh", "admin", "", trackerB64+"QUJD") || tr2.Guess(b, "ssh", "admin", "", "ABC") {
		t.Fatal("a password that looks like the marker changed")
	}
}

// TestCanaryOperatorOrphanTakesNothing: the operator's use of an orphan canary secret takes nothing,
// so an attacker's later use of it still logs lure_used and flags.
func TestCanaryOperatorOrphanTakesNothing(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	tr.IOC, _ = LoadIOCs("", nil)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	const realm, user = "vcenter", "svc-vcbackup@vsphere.local"
	tr.Canary(realm, user, "vcenter-backup", testCanaryKey)
	secret := canarySecret(testCanaryKey, "vcenter-backup")
	op, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	if !tr.CheckIssued(op, realm, user, secret) {
		t.Fatal("the operator's orphan secret refused")
	}
	att, _ := tr.Resolve(nil, "ua:bot|203.0.113.9")
	if !tr.CheckIssued(att, realm, user, secret) {
		t.Fatal("the attacker's use of the orphan secret refused")
	}
	used := buf.events("lure_used")
	if len(used) != 2 || used[1]["adversary"] != att.ID || used[1]["orphan"] != true || used[1]["operator"] != nil {
		t.Fatalf("lure_used %v", used)
	}
	if x := tr.IOC.adv[att.ID]; x == nil || !slices.Contains(x.Why, "lure") {
		t.Fatal("the attacker's canary use was not flagged")
	}
}

// TestVCenterBackupTask: the scheduled task the backup script names is on BWP-FS01, with the account
// it runs as, and schtasks lists it.
func TestVCenterBackupTask(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	const path = `C:\Windows\System32\Tasks\VCSA nightly backup`
	f := s.P.world.WinHost("BWP-FS01").Files[path]
	if !strings.Contains(f, `<UserId>BWPAY\svc-vcbackup</UserId>`) || !strings.Contains(f, `Backup-BWPvCenter.ps1`) {
		t.Fatalf("task file: %q", f)
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.95")
	o := winshell.Run(s.winRunView(a, "BWP-FS01"), `schtasks /query`, s.tools())
	if !strings.Contains(o.Stdout, "VCSA nightly backup") {
		t.Fatalf("schtasks /query: %q %q", o.Stdout, o.Stderr)
	}
	o = winshell.Run(s.winRunView(a, "BWP-FS01"), `type "`+path+`"`, s.tools())
	if !strings.Contains(o.Stdout, "svc-vcbackup") {
		t.Fatalf("type: %q %q", o.Stdout, o.Stderr)
	}
}
