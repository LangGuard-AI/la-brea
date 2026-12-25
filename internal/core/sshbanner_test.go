package core

import (
	"errors"
	"net"
	"testing"
	"time"
)

// writeConn is a conn whose writes all fail (err) or all go through.
type writeConn struct {
	net.Conn
	err error
}

func (c writeConn) Write(b []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return len(b), nil
}

// TestSSHBannerState: the first write that goes out is the banner's time; a failed write is not.
func TestSSHBannerState(t *testing.T) {
	p := &sshPeek{Conn: writeConn{err: errors.New("reset")}}
	p.Write([]byte("SSH-2.0-x\r\n"))
	if !p.State().Banner.IsZero() {
		t.Error("a failed write counted as the banner")
	}
	p = &sshPeek{Conn: writeConn{}}
	before := time.Now()
	p.Write([]byte("SSH-2.0-x\r\n"))
	first := p.State().Banner
	time.Sleep(5 * time.Millisecond)
	p.Write([]byte("more"))
	if first.Before(before) || !p.State().Banner.Equal(first) {
		t.Errorf("banner %v (before %v), then %v", first, before, p.State().Banner)
	}
}

// TestSSHFailedBanner: the failed listener event says whether the banner went out, and when.
func TestSSHFailedBanner(t *testing.T) {
	l := newSSHLab(t)
	ip := "198.51.100.61"
	c, _ := rawSSH(t, l.listen(ip), "") // reads the banner, then hangs up
	c.Close()
	e := l.failed(ip)
	ms, ok := e["banner_ms"].(float64)
	if e["banner_sent"] != true || !ok || ms < 0 || ms > e["dur_ms"].(float64) {
		t.Errorf("banner: %v", e)
	}

	l2 := newSSHLab(t)
	a, _ := l2.s.T.Resolve(nil, "ssh|198.51.100.62")
	l2.s.sshFailed(a, "198.51.100.62", sshPeekState{}, false, 0, false, nil, time.Now())
	if e := eventsNamed(l2.log, "listener"); len(e) != 1 || e[0]["banner_sent"] != false || e[0]["banner_ms"] != nil {
		t.Errorf("no banner: %v", e)
	}
}

// TestSSHBannerGone: a client that hangs up before the floor lets the banner out never saw it. The
// write to it still returns no error, so banner_sent must come from the socket, not the write.
func TestSSHBannerGone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c.Close()
	time.Sleep(50 * time.Millisecond) // the client's FIN reaches the socket
	p := &sshPeek{Conn: &idleConn{srv}}
	if _, err := p.Write([]byte("SSH-2.0-x\r\n")); err != nil {
		t.Fatalf("the write failed (%v): the test needs the kernel to take it", err)
	}
	if !p.State().Banner.IsZero() {
		t.Error("a client gone before the banner counted as seeing it")
	}

	// the listener, floor on: the client dials and hangs up at once
	l := newSSHLab(t)
	l.s.NoDelay = false
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sl.Close() })
	go l.s.ServeSSH(l.s.Floor(sl), "bwp-db01")
	c, err = net.Dial("tcp", sl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	e := l.failed("127.0.0.1")
	if e["banner_sent"] != false || e["banner_ms"] != nil || e["reason"] != "no_data" {
		t.Errorf("gone before the floor: %v", e)
	}
}
