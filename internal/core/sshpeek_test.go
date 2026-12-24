package core

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// sshPacket frames payload as an SSH binary packet before encryption: length, padding length,
// payload, padding to a multiple of 8 (at least 4 bytes).
func sshPacket(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	b = append(b, byte(pad))
	b = append(b, payload...)
	return append(b, make([]byte, pad)...)
}

// kexInitPayload is a KEXINIT with these 10 name-lists.
func kexInitPayload(lists [10]string) []byte {
	b := append([]byte{20}, bytes.Repeat([]byte{0xa5}, 16)...)
	for _, l := range lists {
		b = binary.BigEndian.AppendUint32(b, uint32(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
}

// clientKexInit is a KEXINIT a client could send: kex, host key, cipher, MAC and compression lists.
func clientKexInit(kex, cipher, mac string) []byte {
	return kexInitPayload([10]string{kex, "ssh-ed25519", cipher, cipher, mac, mac, "none", "none", "", ""})
}

// chunkConn serves r to sshPeek at most max bytes a read, and keeps what is written back.
type chunkConn struct {
	net.Conn
	r   *bytes.Reader
	max int
	out bytes.Buffer
}

func (c *chunkConn) Read(b []byte) (int, error) {
	if len(b) > c.max {
		b = b[:c.max]
	}
	return c.r.Read(b)
}

func (c *chunkConn) Write(b []byte) (int, error) { return c.out.Write(b) }

// peekAll reads all of in through an sshPeek, max bytes a read; it gives the state, the reply sshPeek
// wrote and the read error that ended it.
func peekAll(in []byte, max int) (*sshPeek, string, error) {
	c := &chunkConn{r: bytes.NewReader(in), max: max}
	p := &sshPeek{Conn: c}
	b := make([]byte, 4096)
	for {
		if _, err := p.Read(b); err != nil {
			return p, c.out.String(), err
		}
	}
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestHASSH: the hash covers the client's kex, cipher, MAC and compression lists, client to server.
func TestHASSH(t *testing.T) {
	lists, ok := parseKexInit(clientKexInit("curve25519-sha256,diffie-hellman-group14-sha1", "aes128-ctr", "hmac-sha2-256"))
	if !ok {
		t.Fatal("KEXINIT not parsed")
	}
	want := "curve25519-sha256,diffie-hellman-group14-sha1;aes128-ctr;hmac-sha2-256;none"
	if h, algs := hassh(lists); algs != want || h != md5hex(want) {
		t.Fatalf("hassh %s %q", h, algs)
	}
	if _, ok := parseKexInit(clientKexInit("a", "b", "c")[:30]); ok {
		t.Fatal("a cut KEXINIT parsed")
	}
}

// TestSSHPeekSplitReads: one byte a read (as x/crypto reads the identification line) and one read
// for everything give the same state; NEWKEYS ends recording.
func TestSSHPeekSplitReads(t *testing.T) {
	in := []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
	in = append(in, sshPacket(clientKexInit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256"))...)
	in = append(in, sshPacket([]byte{30, 0, 0, 0, 32})...) // the kex init, cut short: any type passes
	in = append(in, sshPacket([]byte{21})...)
	in = append(in, bytes.Repeat([]byte{0xff}, 64)...) // encrypted: not parsed
	one, _, err1 := peekAll(in, 1)
	all, _, err2 := peekAll(in, len(in))
	if err1 != io.EOF || err2 != io.EOF {
		t.Fatal(err1, err2)
	}
	s1, s2 := one.State(), all.State()
	if s1 != s2 {
		t.Fatalf("one byte a read %+v\nall at once %+v", s1, s2)
	}
	want := md5hex("curve25519-sha256;aes128-ctr;hmac-sha2-256;none")
	if s1.Client != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" || !s1.Ident || !s1.KexInit || !s1.NewKeys || s1.HASSH != want || s1.In != int64(len(in)) || one.buf != nil {
		t.Fatalf("%+v", s1)
	}
}

// TestSSHPeekCap: a packet length past the cap stops recording; so does a stream of small packets
// longer than the cap. Neither keeps a buffer or panics.
func TestSSHPeekCap(t *testing.T) {
	in := append([]byte("SSH-2.0-x\r\n"), 0, 0x10, 0, 0, 4, 1, 2, 3)
	p, _, _ := peekAll(append(in, make([]byte, 64<<10)...), 4096)
	if st := p.State(); p.buf != nil || st.KexInit || st.HASSH != "" || !p.done.Load() {
		t.Fatalf("1 MiB packet: %+v, buffer %d", st, len(p.buf))
	}
	in = []byte("SSH-2.0-x\r\n")
	for len(in) < 3*sshPeekMax {
		in = append(in, sshPacket(append([]byte{30}, make([]byte, 100)...))...)
	}
	in = append(in, sshPacket(clientKexInit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256"))...)
	p, _, _ = peekAll(in, 1000)
	if st := p.State(); p.buf != nil || st.KexInit || !p.done.Load() {
		t.Fatalf("past the cap: %+v", st)
	}
	// IGNORE packets are passed over, not kept, up to sshSkipMax
	in = []byte("SSH-2.0-x\r\n")
	for len(in) < sshSkipMax+64<<10 {
		in = append(in, sshPacket(append([]byte{2}, make([]byte, 32<<10)...))...)
	}
	in = append(in, sshPacket(clientKexInit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256"))...)
	p, _, _ = peekAll(in, 4096)
	if st := p.State(); p.buf != nil || st.KexInit || !p.done.Load() {
		t.Fatalf("past the IGNORE cap: %+v", st)
	}
}

// TestSSHPeekSkipsIgnore: x/crypto passes over IGNORE and DEBUG packets before KEXINIT, so a client
// that sends more of them than sshPeekMax still gets its HASSH logged.
func TestSSHPeekSkipsIgnore(t *testing.T) {
	kex := sshPacket(clientKexInit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256"))
	want := md5hex("curve25519-sha256;aes128-ctr;hmac-sha2-256;none")
	for _, c := range []struct {
		name string
		pre  []byte
	}{
		{"one 9000-byte IGNORE", sshPacket(append([]byte{2}, make([]byte, 9000)...))},
		{"many small IGNORE and DEBUG", bytes.Repeat(append(sshPacket(append([]byte{2}, make([]byte, 100)...)), sshPacket(append([]byte{4, 0}, make([]byte, 60)...))...), 200)},
		{"one 200 KiB DEBUG", sshPacket(append([]byte{4, 1}, make([]byte, 200<<10)...))},
	} {
		in := append(append([]byte("SSH-2.0-x\r\n"), c.pre...), kex...)
		in = append(in, sshPacket([]byte{21})...)
		for _, max := range []int{1, 7, 4096} {
			p, _, _ := peekAll(in, max)
			if st := p.State(); !st.KexInit || st.HASSH != want || !st.NewKeys {
				t.Fatalf("%s, %d bytes a read: %+v", c.name, max, st)
			}
		}
	}
}

// TestSSHPeekIdent: sshd's replies to a bad identification line, after which x/crypto gets an error.
func TestSSHPeekIdent(t *testing.T) {
	long := "SSH-2.0-" + strings.Repeat("a", sshIdentMax-len("SSH-2.0-")-1) // with LF: 255 bytes, x/crypto's most
	for _, c := range []struct {
		in, reply, client  string
		badIdent, badProto bool
	}{
		{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", sshBadIdentReply, "GET / HTTP/1.1", true, false},
		{"SSH-1.5-x\r\n", sshBadProtoReply, "SSH-1.5-x", false, true},
		{"SSH-3.0-x\r\n", sshBadProtoReply, "SSH-3.0-x", false, true},
		{"SSH-1.99-PuTTY\r\n", "", "SSH-1.99-PuTTY", false, false},
		{"SSH-2.0-x\n", "", "SSH-2.0-x", false, false},
		{"SSH-2.0-\r\n", sshBadIdentReply, "SSH-2.0-", true, false},
		{"SSH-2.0\r\n", sshBadIdentReply, "SSH-2.0", true, false},
		{"\r\n", sshBadIdentReply, "", true, false},
		{"\x16\x03\x01\x00\xa5\x01\x00", sshBadIdentReply, "\uFFFD\uFFFD\uFFFD\uFFFD", true, false},
		{"SSH-2.0-a\rb\r\n", sshBadIdentReply, "SSH-2.0-ab", true, false},
		{long + "\n", "", long, false, false},
		{long + "a\n", sshBadIdentReply, long + "a", true, false},
	} {
		p, reply, err := peekAll([]byte(c.in), 1)
		st := p.State()
		if reply != c.reply || st.Client != c.client || st.BadIdent != c.badIdent || st.BadProto != c.badProto {
			t.Errorf("%q: reply %q, %+v", c.in, reply, st)
		}
		if (c.reply != "") != errors.Is(err, errSSHIdent) {
			t.Errorf("%q: err %v", c.in, err)
		}
	}
}

// FuzzSSHPeek: any bytes, in any chunks: no panic, the buffer stays under its cap, and the logged
// algorithms are never longer than the input.
func FuzzSSHPeek(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n"+string(sshPacket(clientKexInit("curve25519-sha256", "aes128-ctr", "hmac-sha2-256")))), 7)
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x08\x07\x14"), 1)
	f.Add([]byte("GET / HTTP/1.0\r\n"), 3)
	f.Fuzz(func(t *testing.T, in []byte, chunk int) {
		chunk = 1 + (chunk&0x7fffffff)%4096
		c := &chunkConn{r: bytes.NewReader(in), max: chunk}
		p := &sshPeek{Conn: c}
		b := make([]byte, 4096)
		for {
			if len(p.buf) > sshPeekMax {
				t.Fatalf("buffer %d", len(p.buf))
			}
			if _, err := p.Read(b); err != nil {
				break
			}
		}
		if st := p.State(); len(st.Algs) > len(in) || len(st.Client) > sshIdentMax || st.In > int64(len(in)) {
			t.Fatalf("%+v", st)
		}
	})
}

// TestSSHPreauthReasonTable: why a connection ended, from what the client sent.
func TestSSHPreauthReasonTable(t *testing.T) {
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	ident := sshPeekState{Ident: true, Client: "SSH-2.0-x", In: 11}
	kex := ident
	kex.KexInit, kex.In = true, 900
	keys := kex
	keys.NewKeys = true
	for _, c := range []struct {
		st                sshPeekState
		none              bool
		tries             int
		grace             bool
		err               error
		reason, wantStage string
	}{
		{sshPeekState{}, false, 0, false, io.EOF, "no_data", "connect"},
		{sshPeekState{In: 3, Client: "GET"}, false, 0, false, io.EOF, "no_version", "version"},
		{sshPeekState{In: 20, Ident: true, BadIdent: true}, false, 0, false, errSSHIdent, "no_version", "version"},
		{sshPeekState{In: 11, Ident: true, BadProto: true}, false, 0, false, errSSHIdent, "bad_version", "version"},
		{ident, false, 0, false, io.EOF, "closed_after_version", "version"},
		{kex, false, 0, false, errors.New("ssh: no common algorithm for key exchange; we offered: [a], peer offered: [b]"), "kex_failed", "kexinit"},
		{kex, false, 0, false, io.EOF, "closed_in_kex", "kexinit"},
		{kex, false, 0, false, errors.New("read tcp 192.0.2.1:22->198.51.100.9:40000: read: connection reset by peer"), "closed_in_kex", "kexinit"},
		{keys, false, 0, false, io.EOF, "closed_after_kex", "newkeys"},
		{keys, true, 0, false, io.EOF, "no_auth", "auth"},
		{keys, true, 6, false, errors.New("ssh: too many authentication failures"), "auth_failed", "auth"},
		{ident, false, 0, true, net.ErrClosed, "timeout", "version"},
		{keys, false, 2, false, timeout, "timeout", "auth"},
	} {
		if reason, stage := sshPreauthReason(c.st, c.none, c.tries, c.grace, c.err); reason != c.reason || stage != c.wantStage {
			t.Errorf("%+v %v %d %v %v: %s %s, want %s %s", c.st, c.none, c.tries, c.grace, c.err, reason, stage, c.reason, c.wantStage)
		}
	}
}

// TestGraceClock: the clock fires after its time, and time inside pause/resume does not count.
func TestGraceClock(t *testing.T) {
	fired := make(chan time.Time, 1)
	t0 := time.Now()
	g := newGraceClock(300*time.Millisecond, func() { fired <- time.Now() })
	g.pause()
	g.pause() // nested
	time.Sleep(500 * time.Millisecond)
	g.resume()
	select {
	case <-fired:
		t.Fatal("fired inside a nested pause")
	case <-time.After(100 * time.Millisecond):
	}
	g.resume()
	select {
	case at := <-fired:
		if d := at.Sub(t0); d < 800*time.Millisecond || !g.fired.Load() {
			t.Fatalf("fired after %v, counting the pause", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("never fired")
	}
	g = newGraceClock(100*time.Millisecond, func() { fired <- time.Now() })
	g.stop()
	select {
	case <-fired:
		t.Fatal("fired after stop")
	case <-time.After(300 * time.Millisecond):
	}
}
