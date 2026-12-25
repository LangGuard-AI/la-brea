package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
	"labrea/internal/world"

	"golang.org/x/crypto/ssh"
)

// A new User-Agent on each request from one address no longer makes a new adversary, with a new
// upload quota and model budget, past Budget.PerIP.
func TestUARotationCappedPerIP(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	ids := map[string]bool{}
	for i := range 100 {
		a, _ := tr.Resolve(nil, fmt.Sprintf("ua:agent-%d|198.51.100.7", i))
		ids[a.ID] = true
	}
	if len(ids) != DefaultBudget.PerIP {
		t.Fatalf("%d adversaries from one address, want %d", len(ids), DefaultBudget.PerIP)
	}
	if a, isNew := tr.Resolve(nil, "ua:other|198.51.100.8"); !isNew || ids[a.ID] {
		t.Fatal("another address must get its own adversary")
	}
}

// The overlays of all sessions together stop at GlobalOverlayCap, and a forgotten session's bytes
// leave the count.
func TestGlobalOverlayCap(t *testing.T) {
	defer func(c int64) { world.GlobalOverlayCap = c }(world.GlobalOverlayCap)
	world.GlobalOverlayCap = world.OverlayTotal() + 3*world.OverlayCap
	tr := NewTracker(DefaultBudget, nil)
	var full []*Adversary
	for i := range 3 {
		a, _ := tr.Resolve(nil, fmt.Sprintf("x|203.0.113.%d", i))
		a.Overlay.Set("t", "r", "c", strings.Repeat("x", a.Overlay.QuotaLeft()-16))
		full = append(full, a)
	}
	b, _ := tr.Resolve(nil, "x|203.0.113.200")
	if q := b.Overlay.QuotaLeft(); q > 64 {
		t.Fatalf("a new session has %d bytes of quota with every overlay full", q)
	}
	for _, a := range full {
		a.LastSeen = time.Now().Add(-2 * IdleTTL)
	}
	tr.Sweep()
	if q := b.Overlay.QuotaLeft(); q != world.OverlayCap {
		t.Fatalf("after the sweep: quota %d, want %d", q, world.OverlayCap)
	}
}

// Model calls stop at the address's budget and at the process's daily budget, whatever the
// adversary's own budget leaves.
func TestModelBudgetPerIPAndDay(t *testing.T) {
	b := DefaultBudget
	b.PerIP, b.IPModelCalls, b.DayModelCalls = 0, 50, 70
	tr := NewTracker(b, nil)
	calls := func(fpIP string) int {
		n := 0
		for {
			a, _ := tr.Resolve(nil, fpIP)
			if !tr.ModelCall(a) {
				return n
			}
			n++
		}
	}
	n := 0
	for i := range 5 {
		n += calls(fmt.Sprintf("ua:%d|198.51.100.9", i))
	}
	if n != 50 {
		t.Fatalf("%d model calls from one address, want 50", n)
	}
	if n := calls("ua:a|198.51.100.10") + calls("ua:b|198.51.100.11"); n != 20 {
		t.Fatalf("%d model calls past the address budget, want 20 (the day's 70 less 50)", n)
	}
	tr.now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if n := calls("ua:c|198.51.100.12"); n != DefaultBudget.ModelCalls {
		t.Fatalf("next day: %d calls, want the adversary's %d", n, DefaultBudget.ModelCalls)
	}
}

// One SSH login can hold sshMaxSessions session channels; the next is refused.
func TestSSHChannelCap(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.91")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var open []ssh.Channel
	for i := range sshMaxSessions {
		ch, reqs, err := cl.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("channel %d: %v", i, err)
		}
		go ssh.DiscardRequests(reqs)
		open = append(open, ch)
	}
	_, _, err = cl.OpenChannel("session", nil)
	var oce *ssh.OpenChannelError
	if !errors.As(err, &oce) || oce.Reason != ssh.Prohibited {
		t.Fatalf("channel past the cap: %v", err)
	}
	open[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for { // the slot comes back once the server has seen the close
		ch, reqs, err := cl.OpenChannel("session", nil)
		if err == nil {
			go ssh.DiscardRequests(reqs)
			ch.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no slot after a close: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One SMB connection can't hold more than smbMaxPending bytes in handles being written.
func TestSMBPendingCap(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.81")
	admin := s.T.Issue(web, "ad", "svc_settle")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	k := smbDial(t, ln.Addr().String(), "svc_settle", admin)
	if st := k.connect("C$"); st != 0 {
		t.Fatalf("admin C$: %#x", st)
	}
	eof := func(fid [16]byte, n uint64) uint32 {
		st, _ := k.rt(proto.SMBSetInfo, proto.SMB2SetInfo(fid, 20, binary.LittleEndian.AppendUint64(nil, n)))
		return st
	}
	var last uint32
	for i := range smbMaxPending/smbMaxWrite + 1 {
		st, f := k.open(fmt.Sprintf(`Windows\Temp\f%d.bin`, i), 0x12019f, 5, 0x40)
		if st != 0 {
			t.Fatalf("create %d: %#x", i, st)
		}
		last = eof(f, smbMaxWrite)
		if i < smbMaxPending/smbMaxWrite && last != 0 {
			t.Fatalf("extend %d: %#x", i, last)
		}
	}
	if last != proto.StatusDiskFull {
		t.Fatalf("extend past the connection's cap: %#x, want disk full", last)
	}
}

// A request body gets HTTPBodyTimeout to arrive; a response held after the body is read is not
// cut by that deadline.
func TestBodyDeadline(t *testing.T) {
	defer func(d time.Duration) { HTTPBodyTimeout = d }(HTTPBodyTimeout)
	HTTPBodyTimeout = 300 * time.Millisecond
	readErr := make(chan error, 1)
	srv := httptest.NewServer(BodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if r.URL.Path == "/slow" {
			readErr <- err
			return
		}
		select { // held, as the tarpit holds responses
		case <-time.After(3 * HTTPBodyTimeout):
			io.WriteString(w, "held")
		case <-r.Context().Done():
		}
	})))
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nonly a little")
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("a body that never finishes was read without error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the body read never timed out")
	}

	cl := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{}).DialContext}} // the default refuses egress in this package
	resp, err := cl.Post(srv.URL+"/held", "text/plain", bytes.NewReader([]byte("body")))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "held" {
		t.Fatalf("held response after the body: %q", b)
	}
}

// Past MaxHTTPConns a new HTTP connection is closed at once.
func TestHTTPConnCap(t *testing.T) {
	s := &Server{}
	var conns []net.Conn
	for range MaxHTTPConns {
		a, b := net.Pipe()
		defer b.Close()
		s.ConnState(a, http.StateNew)
		conns = append(conns, a)
	}
	a, b := net.Pipe()
	defer b.Close()
	s.ConnState(a, http.StateNew)
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("the connection past the cap is open")
	}
	s.ConnState(a, http.StateClosed)
	s.ConnState(conns[0], http.StateClosed)
	if n := s.httpN.Load(); n != MaxHTTPConns-1 {
		t.Fatalf("%d open after two closes, want %d", n, MaxHTTPConns-1)
	}
}

// A full listener's refusal (refuseFull) waits out the floor since the connection opened, as every
// other close, and holds up no accept loop; past refusePen refusals waiting, one closes at once.
func TestRefuseHeld(t *testing.T) {
	s := &Server{Lim: DefaultLimits}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fl := s.Floor(ln)
	refused := func() (time.Duration, time.Duration) {
		t.Helper()
		cl, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		t0 := time.Now()
		c, err := fl.Accept()
		if err != nil {
			t.Fatal(err)
		}
		refuseFull(c)
		inLoop := time.Since(t0)
		cl.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := cl.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("refused: %v, want the close", err)
		}
		return inLoop, time.Since(t0)
	}
	if inLoop, took := refused(); inLoop > 50*time.Millisecond || took < s.Lim.Floor() {
		t.Errorf("refusal: %v in the accept loop, closed after %v, want after the floor %v", inLoop, took, s.Lim.Floor())
	}
	for range cap(refusePen) { // the pen is full
		refusePen <- struct{}{}
	}
	defer func() {
		for range cap(refusePen) {
			<-refusePen
		}
	}()
	if _, took := refused(); took >= s.Lim.Floor() {
		t.Errorf("past the pen: closed after %v, want at once", took)
	}
}

// Large bodies wait for room in MaxBodyBytes; the room comes back once the responder is done with
// the body, not when the held response ends.
func TestBodyBudget(t *testing.T) {
	defer func(n int64) { MaxBodyBytes = n }(MaxBodyBytes)
	MaxBodyBytes = 3 * smallBody
	release := make(chan struct{})
	started := make(chan string, 4)
	h := BodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		started <- r.URL.Path
		if r.URL.Path == "/first" {
			<-release
			bodyDone(r)
			time.Sleep(time.Second) // held after the body: the next one must not wait for this
		}
	}))
	post := func(path string) {
		r := httptest.NewRequest("POST", path, bytes.NewReader(make([]byte, 2*smallBody)))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	go post("/first")
	if p := <-started; p != "/first" {
		t.Fatal(p)
	}
	go post("/second")
	select {
	case p := <-started:
		t.Fatalf("%s ran with no room for its body", p)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-started:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the second body still waits after the first responder was done with its body")
	}
}
