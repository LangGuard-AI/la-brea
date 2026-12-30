package core

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The SSH listener's pre-auth part: what a client sent before it logged on, so that a connection
// that ends there can be told apart (a port scan, a banner grab, a host key scan, a failed key
// exchange, a method listing, refused passwords). x/crypto exposes none of it, so sshPeek reads the
// client's bytes on their way in: the identification line, and the unencrypted packets up to
// NEWKEYS, which hold the client's KEXINIT and so its HASSH.

const (
	sshPeekMax   = 8 << 10   // client bytes kept after the identification line until NEWKEYS (OpenSSH 9.x sends under 4 KiB)
	sshSkipMax   = 1 << 20   // IGNORE and DEBUG bytes passed over before NEWKEYS; they are not kept
	sshPacketMax = 256 << 10 // x/crypto's longest packet
	sshAlgsMax   = 2048      // bytes of hassh_algorithms logged; the hash covers the whole string
	sshIdentMax  = 255       // x/crypto's limit for the identification line, CR LF included
)

// sshGrace is OpenSSH's LoginGraceTime: a client not logged on after this much waiting is cut. The
// tarpit's own holds (the failed-login delay) do not count (graceClock).
var sshGrace = 120 * time.Second

// What OpenSSH's sshd sends before it closes, for a first line that is not an SSH identification
// and for SSH 1 (kex.c, kex_exchange_identification).
const (
	sshBadIdentReply = "Invalid SSH identification string.\r\n"
	sshBadProtoReply = "Protocol major versions differ.\r\n"
)

// errSSHIdent ends x/crypto's handshake after sshPeek answered a bad identification line.
var errSSHIdent = errors.New("ssh: invalid identification string")

// sshPeek keeps the first bytes a client sends. It is the conn x/crypto reads; the connection's own
// wrappers (fwdConn for hops) stay under it.
type sshPeek struct {
	net.Conn
	in     atomic.Int64 // bytes read in all
	done   atomic.Bool  // nothing more to record: reads pass through
	banner atomic.Int64 // when the server's identification line went out, in Unix nanoseconds; 0: not yet
	wrote  atomic.Bool  // the first write (the banner) started
	gone   atomic.Bool  // the client had hung up before the banner went out

	mu      sync.Mutex
	ident   []byte // the identification line so far, without CR LF
	cr      bool   // the last byte of the line was CR
	identN  int    // bytes of the identification line read, CR LF included
	buf     []byte // client bytes after the line, IGNORE and DEBUG packets left out; nil once recording stops
	off     int    // parse position in buf
	skip    int    // bytes of an IGNORE or DEBUG packet still to pass over
	skipped int    // IGNORE and DEBUG bytes in all
	st      sshPeekState
}

// sshPeekState is what the client sent before it logged on.
type sshPeekState struct {
	Client   string    // the identification line, cleaned and cut at 255 bytes; what came of it if no line ended
	Ident    bool      // a whole line was read
	BadIdent bool      // not an SSH identification: OpenSSH's "Invalid SSH identification string."
	BadProto bool      // SSH 1 (not 1.99): OpenSSH's "Protocol major versions differ."
	KexInit  bool      // the client sent its KEXINIT
	HASSH    string    // MD5 (hex) of Algs
	Algs     string    // kex;ciphers;MACs;compression, client to server, from the first KEXINIT
	NewKeys  bool      // the client sent NEWKEYS: encryption is on
	In       int64     // bytes read in all
	Banner   time.Time // when the server's identification line went out, after the floor's hold; zero: never
}

// Write passes x/crypto's writes on. The first is the server's identification line (the banner);
// the time its write returns, after the floor's hold, is kept for banner_sent and banner_ms. A write
// to a client that already hung up still returns no error, so the first write waits out the floor
// first and then looks at the socket: a client gone by then never saw the banner (gone).
func (p *sshPeek) Write(b []byte) (int, error) {
	if !p.wrote.Swap(true) {
		fc, sc := sockOf(p.Conn)
		if fc != nil {
			fc.hold()
		}
		if sc != nil && peerGone(sc) {
			p.gone.Store(true)
		}
	}
	n, err := p.Conn.Write(b)
	if n > 0 && err == nil && !p.gone.Load() {
		p.banner.CompareAndSwap(0, time.Now().UnixNano())
	}
	return n, err
}

// sockOf finds, under the wrappers of sshConn's conn (idleConn over floorConn over the socket), the
// floor that holds its writes and the socket. Either is nil when not there: a hop (fwdConn) has no
// socket of its own.
func sockOf(c net.Conn) (fc *floorConn, sc syscall.Conn) {
	for range 4 {
		switch y := c.(type) {
		case *idleConn:
			c = y.Conn
		case *floorConn:
			fc, c = y, y.Conn
		case syscall.Conn:
			return fc, y
		default:
			return fc, nil
		}
	}
	return fc, nil
}

func (p *sshPeek) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n <= 0 {
		return n, err
	}
	p.in.Add(int64(n))
	if p.done.Load() {
		return n, err
	}
	p.mu.Lock()
	data, reply := b[:n], ""
	if !p.st.Ident {
		var used int
		used, reply = p.identify(data)
		data = data[used:]
	}
	if reply != "" {
		p.stop()
		p.mu.Unlock()
		p.Conn.Write([]byte(reply)) // after our own banner, as sshd sends it; the floor holds it
		return 0, errSSHIdent
	}
	if p.st.Ident && len(data) > 0 {
		p.record(data)
	}
	p.mu.Unlock()
	return n, err
}

// identify reads data into the identification line until it ends. It gives the bytes it took and,
// for a line sshd refuses, sshd's reply. sshd refuses a NUL, a CR not followed by LF and a first
// line that is not "SSH-<major>.<minor>-<software>"; x/crypto refuses a line of 255 bytes.
func (p *sshPeek) identify(data []byte) (int, string) {
	for i, c := range data {
		p.identN++
		switch {
		case c == '\n':
			p.st.Ident = true
			p.st.Client = clean(string(p.ident), sshIdentMax)
			major, minor, ok := sshVersion(p.ident)
			p.ident = nil
			switch {
			case !ok:
				p.st.BadIdent = true
				return i + 1, sshBadIdentReply
			case major != 2 && !(major == 1 && minor == 99):
				p.st.BadProto = true
				return i + 1, sshBadProtoReply
			}
			return i + 1, ""
		case c == 0 || p.cr || p.identN >= sshIdentMax:
			p.ident = append(p.ident, c)
			p.st.BadIdent = true
			return i + 1, sshBadIdentReply
		case c == '\r':
			p.cr = true
		default:
			p.ident = append(p.ident, c)
		}
	}
	return len(data), ""
}

// sshVersion parses an identification line as sshd does ("SSH-%d.%d-%[^\n]").
func sshVersion(line []byte) (major, minor int, ok bool) {
	rest, found := strings.CutPrefix(string(line), "SSH-")
	if !found {
		return 0, 0, false
	}
	num := func() (int, bool) {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 {
			return 0, false
		}
		v, err := strconv.Atoi(rest[:min(i, 9)])
		if err != nil || i > 9 {
			v = 1 << 30 // too long for sshd's int: no version it speaks
		}
		rest = rest[i:]
		return v, true
	}
	major, ok1 := num()
	if !ok1 || !strings.HasPrefix(rest, ".") {
		return 0, 0, false
	}
	rest = rest[1:]
	minor, ok2 := num()
	if !ok2 || !strings.HasPrefix(rest, "-") || len(rest) < 2 {
		return 0, 0, false
	}
	return major, minor, true
}

// record adds data to the packets after the identification line and reads each whole one. The
// bytes of IGNORE and DEBUG packets are not kept (skip).
func (p *sshPeek) record(data []byte) {
	for len(data) > 0 && !p.done.Load() {
		if p.skip > 0 {
			n := min(len(data), p.skip)
			data, p.skip = data[n:], p.skip-n
			continue
		}
		n := min(len(data), sshPeekMax-len(p.buf))
		p.buf = append(p.buf, data[:n]...)
		data = data[n:]
		p.parse()
		if len(p.buf) >= sshPeekMax && !p.done.Load() {
			p.stop()
		}
	}
}

// parse reads the whole packets in buf: before NEWKEYS they are in clear, with no MAC. x/crypto
// skips IGNORE and DEBUG packets of any number before the key exchange, so parse drops them from buf
// as soon as their type shows, up to sshSkipMax bytes in all.
func (p *sshPeek) parse() {
	for !p.done.Load() {
		rest := p.buf[p.off:]
		if len(rest) < 6 { // length, padding length and message type
			return
		}
		l := binary.BigEndian.Uint32(rest)
		pad := uint32(rest[4])
		if (rest[5] == 2 || rest[5] == 4) && l >= 5 && l <= sshPacketMax && pad+1 < l {
			n := min(len(rest), int(4+l))
			p.skip, p.skipped = int(4+l)-n, p.skipped+int(4+l)
			p.buf = append(p.buf[:p.off], rest[n:]...)
			if p.skipped > sshSkipMax {
				p.stop()
			}
			continue
		}
		if l < 5 || l > sshPeekMax || pad+1 >= l {
			p.stop() // not a packet x/crypto takes (it fails on it), or longer than the peek keeps
			return
		}
		if uint32(len(rest)) < 4+l {
			return
		}
		payload := rest[5 : 4+l-pad]
		p.off += int(4 + l)
		switch payload[0] {
		case 20: // KEXINIT
			if !p.st.KexInit {
				p.st.KexInit = true
				if lists, ok := parseKexInit(payload); ok {
					p.st.HASSH, p.st.Algs = hassh(lists)
				}
			}
		case 21: // NEWKEYS: what follows is encrypted
			p.st.NewKeys = true
			p.stop()
		}
	}
}

func (p *sshPeek) stop() {
	p.buf, p.off, p.skip = nil, 0, 0
	p.done.Store(true)
}

// State is what the client sent so far.
func (p *sshPeek) State() sshPeekState {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.st
	if !st.Ident && st.Client == "" {
		st.Client = clean(string(p.ident), sshIdentMax)
	}
	st.In = p.in.Load()
	if b := p.banner.Load(); b != 0 {
		st.Banner = time.Unix(0, b)
	}
	return st
}

// parseKexInit gives the 10 name-lists of a KEXINIT payload (type 20, a 16-byte cookie, then the
// lists). Every length is checked against the payload, so it allocates no more than the payload.
func parseKexInit(payload []byte) (lists [10]string, ok bool) {
	if len(payload) < 17 || payload[0] != 20 {
		return lists, false
	}
	b := payload[17:]
	for i := range lists {
		if len(b) < 4 {
			return lists, false
		}
		n := binary.BigEndian.Uint32(b)
		if uint64(n) > uint64(len(b)-4) {
			return lists, false
		}
		lists[i] = string(b[4 : 4+n])
		b = b[4+n:]
	}
	return lists, true
}

// hassh is the client's HASSH: the MD5 of its kex, cipher, MAC and compression lists (client to
// server), joined by ";".
func hassh(l [10]string) (hash, algs string) {
	algs = l[0] + ";" + l[2] + ";" + l[4] + ";" + l[6]
	h := md5.Sum([]byte(algs))
	return hex.EncodeToString(h[:]), algs
}

// sshPreauthReason says why a connection ended before it logged on, and the last step the client
// reached (connect, version, kexinit, newkeys, auth). noneSeen: the client asked for the methods
// ("none"); tried: password, key and keyboard-interactive requests; grace: LoginGraceTime cut it.
func sshPreauthReason(st sshPeekState, noneSeen bool, tried int, grace bool, err error) (reason, stage string) {
	switch {
	case tried > 0 || noneSeen:
		stage = "auth"
	case st.NewKeys:
		stage = "newkeys"
	case st.KexInit:
		stage = "kexinit"
	case st.In > 0:
		stage = "version"
	default:
		stage = "connect"
	}
	var ne net.Error
	switch {
	case grace || errors.As(err, &ne) && ne.Timeout():
		reason = "timeout"
	case tried > 0:
		reason = "auth_failed"
	case noneSeen:
		reason = "no_auth"
	case st.NewKeys:
		reason = "closed_after_kex"
	case st.KexInit && sshClosed(err):
		reason = "closed_in_kex"
	case st.KexInit:
		reason = "kex_failed"
	case st.BadProto:
		reason = "bad_version"
	case st.Ident && !st.BadIdent:
		reason = "closed_after_version"
	case st.In == 0:
		reason = "no_data"
	default:
		reason = "no_version"
	}
	return reason, stage
}

// sshFailed logs a connection that ended before it logged on: the listener event's result "failed"
// with why and how far it got, and the address's AS. The error text can hold the client's algorithm
// names, so it is a field only. Empty values are left out.
func (s *Server) sshFailed(a *Adversary, ip string, st sshPeekState, noneSeen bool, tries int, grace bool, err error, start time.Time) {
	reason, stage := sshPreauthReason(st, noneSeen, tries, grace, err)
	ev := map[string]any{"adversary": s.T.Root(a).ID, "service": "ssh", "ip": ip, "result": "failed", "reason": reason, "stage": stage,
		"bytes_in": st.In, "dur_ms": time.Since(start).Milliseconds(), "banner_sent": !st.Banner.IsZero()}
	if !st.Banner.IsZero() { // the floor holds it: a client gone sooner never saw the banner
		ev["banner_ms"] = max(st.Banner.Sub(start).Milliseconds(), 0)
	}
	put := func(k, v string) {
		if v != "" {
			ev[k] = v
		}
	}
	if err != nil {
		put("err", clean(err.Error(), 256))
	}
	put("client", st.Client)
	sshClientFields(ev, st)
	put("hassh_algorithms", clean(st.Algs, sshAlgsMax))
	if tries > 0 {
		ev["tries"] = tries
	}
	s.T.asFields(ev, ip)
	s.Tel.Log("listener", ev)
}

// sshClosed reports whether err is the client hanging up: an end of stream or a reset.
func sshClosed(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.HasSuffix(m, "EOF") || strings.Contains(m, "connection reset by peer") || strings.Contains(m, "broken pipe")
}

// graceClock is LoginGraceTime for one connection: it calls fire once the connection has waited
// d for its client without logging on. Time inside pause/resume (the tarpit's own holds) does not
// count.
type graceClock struct {
	fired atomic.Bool

	mu     sync.Mutex
	left   time.Duration
	since  time.Time // start of the running stretch
	paused int
	gen    int  // bumps on every pause: a timer of an older stretch does nothing
	ended  bool // stopped or fired
	t      *time.Timer
	fire   func()
}

func newGraceClock(d time.Duration, fire func()) *graceClock {
	g := &graceClock{left: d, fire: fire}
	g.mu.Lock()
	g.run()
	g.mu.Unlock()
	return g
}

// run starts a stretch; mu is held.
func (g *graceClock) run() {
	g.since = time.Now()
	gen := g.gen
	g.t = time.AfterFunc(g.left, func() {
		g.mu.Lock()
		if g.ended || g.gen != gen {
			g.mu.Unlock()
			return
		}
		g.ended = true
		g.mu.Unlock()
		g.fired.Store(true)
		g.fire()
	})
}

// pause stops the clock until the matching resume. Pauses nest.
func (g *graceClock) pause() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return
	}
	if g.paused == 0 {
		g.gen++
		g.t.Stop()
		g.left = max(0, g.left-time.Since(g.since))
	}
	g.paused++
}

func (g *graceClock) resume() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended || g.paused == 0 {
		return
	}
	if g.paused--; g.paused == 0 {
		g.run()
	}
}

// stop ends the clock: the client logged on, or the connection ended.
func (g *graceClock) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ended = true
	if g.t != nil {
		g.t.Stop()
	}
}
