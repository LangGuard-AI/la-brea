package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/salt"

	"labrea/internal/shell"
)

// SSH jumps and port forwarding through the maze. A direct-tcpip channel (ssh -J, -L, -D) never
// dials anything: its target is looked up among the hosts the session can reach from the host it
// is logged on to, and the tarpit answers as that host. Port 22 on a Linux host is a nested SSH
// server with that host's own key; SMB and WinRM on a Windows host are the own-address listeners
// posing as it (the KDC and LDAP too on the persona's DCs, RDP with the host's own certificate); an internal web tool is served on port 80, and a generated database on 5432. Other listening ports accept and say
// nothing; anything else is refused, or times out for the internet.

// sshMaxDepth bounds jumps inside jumps: each is a nested SSH connection on its own goroutines.
const sshMaxDepth = 12

// fwdConn is a forwarded channel as a connection: the client's address, and the host it reached.
type fwdConn struct {
	ssh.Channel
	remote net.Addr
	host   string
	depth  int
	slots  *sshSlots    // the outermost connection's channel slots, shared by every jump inside it
	wd     atomic.Int64 // the write deadline, in Unix nanoseconds; 0 is none
}

func (c *fwdConn) LocalAddr() net.Addr               { return &net.TCPAddr{} }
func (c *fwdConn) RemoteAddr() net.Addr              { return c.remote }
func (c *fwdConn) SetDeadline(t time.Time) error     { return nil } // the outer connection's idle timeout covers it
func (c *fwdConn) SetReadDeadline(t time.Time) error { return nil }

// SetWriteDeadline bounds the writes that follow, as a socket's deadline does (Write).
func (c *fwdConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.wd.Store(0)
	} else {
		c.wd.Store(t.UnixNano())
	}
	return nil
}

// Write keeps the write deadline. A channel write that the client's window holds past it is freed
// only when the outermost connection ends, so the connection is closed: a client that stops
// reading a tunnelled reply loses its SSH connection, and the slots it held come back.
func (c *fwdConn) Write(b []byte) (int, error) {
	wd := c.wd.Load()
	if wd == 0 || c.slots == nil || c.slots.conn == nil {
		return c.Channel.Write(b)
	}
	d := time.Until(time.Unix(0, wd))
	if d <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	t := time.AfterFunc(d, func() { c.slots.conn.Close() })
	defer t.Stop()
	return c.Channel.Write(b)
}

// SSHKeyFile makes every host key come from the 32-byte seed in path, created on first use, so
// known_hosts stays quiet across restarts. Without it the seed is new each start.
func SSHKeyFile(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b = make([]byte, 32)
		rand.Read(b)
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		return err
	}
	if len(b) != 32 {
		return fmt.Errorf("ssh key seed %s: want 32 bytes, have %d", path, len(b))
	}
	shell.SetHostKeySeed([32]byte(b))
	return nil
}

// sshSigner is host's Ed25519 SSH host key: its own for every host, stable for the seed's life. It
// is the key an OpenSSH client picks first, so the terminal's host-key prompts show it.
func (s *Server) sshSigner(host string) (ssh.Signer, error) {
	return ssh.NewSignerFromKey(shell.HostKey(s.P.world.ID, host))
}

// sshHostKeys are host's SSH host keys as Ubuntu 22.04's sshd has them, in its order: RSA 3072
// (signing with SHA-2 only, as OpenSSH 8.8 and later), ECDSA P-256 and Ed25519. All come from the
// host key seed (-ssh-key).
func (s *Server) sshHostKeys(host string) ([]ssh.Signer, error) {
	rk, err := ssh.NewSignerFromKey(shell.HostKeyRSA(s.P.world.ID, host))
	if err != nil {
		return nil, err
	}
	as, ok := rk.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("ssh: RSA host key cannot choose its signature algorithm")
	}
	r, err := ssh.NewSignerWithAlgorithms(as, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
	if err != nil {
		return nil, err
	}
	e, err := ssh.NewSignerFromKey(shell.HostKeyECDSA(s.P.world.ID, host))
	if err != nil {
		return nil, err
	}
	ed, err := s.sshSigner(host)
	if err != nil {
		return nil, err
	}
	return []ssh.Signer{r, e, ed}, nil
}

// salt is the seed of the server's world.
func (s *Server) salt() salt.S { return salt.For(s.P.world.ID) }

// fwdTarget is a forwarding target as the session sees it from host: a reachable host's name and
// whether it runs Windows; ok is false for anything the maze does not know.
func (s *Server) fwdTarget(a *Adversary, from, target string) (name string, win bool, ok bool) {
	w, root := s.P.world, s.T.Root(a).ID
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	names := []string{}
	for _, h := range w.Hosts {
		if !s.isPodHost(h.Hostname) {
			names = append(names, h.Hostname)
		}
	}
	for _, h := range w.WinHosts {
		names = append(names, h.Hostname)
	}
	if from != "" { // "": a gateway's tunnel into this world, which every host of it is behind
		names = append(names, w.MazeNext(root, from)...)
	}
	for _, r := range s.ov(a).Reached() {
		names = append(names, r)
		names = append(names, w.MazeNext(root, r)...)
	}
	for _, n := range names {
		addr, dns, isWin := "", "", false
		if h := w.WinHost(n); h != nil {
			addr, dns, isWin = h.Addr, h.DNSDomain, true
		} else if h := w.MazeHost(n); h != nil {
			addr, dns, isWin = h.Addr, h.DNSDomain, true
		} else if h := w.Host(n); h != nil {
			addr = h.Addr
		} else if h := w.MazeLinux(n); h != nil {
			addr = h.Addr
		} else {
			continue
		}
		low := strings.ToLower(n)
		if t == low || t == addr || dns != "" && t == low+"."+strings.ToLower(dns) || w.AD != nil && t == low+"."+strings.ToLower(w.AD.DNS) {
			if isWin {
				if h := w.WinHost(n); h != nil {
					return h.Hostname, true, true
				}
				return strings.ToUpper(n), true, true
			}
			return low, false, true
		}
	}
	return "", false, false
}

// sshForward answers a direct-tcpip channel opened on a session logged on to from.
func (s *Server) sshForward(nc ssh.NewChannel, a *Adversary, from string, remote net.Addr, depth int, slots *sshSlots) {
	var req struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &req) != nil {
		nc.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	a = s.T.Root(a)
	host, win, ok := s.fwdTarget(a, from, req.Host)
	self := false
	if l := strings.ToLower(req.Host); l == "localhost" || l == "::1" || strings.HasPrefix(l, "127.") { // the host the session is on
		host, win, ok, self = strings.ToLower(from), false, true, true
	}
	ev := map[string]any{"adversary": a.ID, "from": strings.ToLower(from), "target": truncate(req.Host, 256), "port": req.Port, "depth": depth}
	refuse := func(why string) {
		ev["result"] = why
		s.Tel.Log("ssh_forward", ev)
		if why == "timeout" || why == "busy" {
			s.pause(a) // the internet: no answer, then the client gives up
			nc.Reject(ssh.ConnectionFailed, "Connection timed out")
			return
		}
		nc.Reject(ssh.ConnectionFailed, "Connection refused")
	}
	t := s // the server of the world the target is in: past a gateway, its far side's
	if d := s.gate(from); !ok && d != nil && d.behind(req.Host) {
		ev["world"] = d.ID
		far, release, loaded := s.worlds.acquire(d)
		if !loaded { // the tunnel comes up on demand: the first packets go nowhere, the retry gets through
			refuse("timeout")
			return
		}
		defer release() // the tunnel holds the world for its whole life
		if host, win, ok = far.fwdTarget(a, "", req.Host); !ok {
			refuse("timeout")
			return
		}
		far.enter(a, "fwd")
		t = far
	}
	if !ok {
		if ip := net.ParseIP(req.Host); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() || ip == nil && strings.Contains(req.Host, ".") && (s.P.world.AD == nil || !strings.HasSuffix(strings.ToLower(req.Host), strings.ToLower(s.P.world.AD.DNS))) {
			refuse("timeout")
		} else {
			refuse("refused")
		}
		return
	}
	ev["host"] = host
	t.serveFwd(nc, a, from, host, win, int(req.Port), self, ev, refuse, remote, depth, slots)
}

// serveFwd serves a forward to host's port as this world's host, once the target is found. self:
// the target was a loopback name or address of the host the session is on.
func (s *Server) serveFwd(nc ssh.NewChannel, a *Adversary, from, host string, win bool, port int, self bool, ev map[string]any, refuse func(string), remote net.Addr, depth int, slots *sshSlots) {
	var serve func(c *fwdConn)
	switch {
	case !win && port == 22:
		if depth >= sshMaxDepth {
			refuse("depth")
			return
		}
		if !shell.HostKeyRSACached(s.P.world.ID, host) && !hostRSAGate.allow(s.T.Root(a).ID, time.Now()) {
			refuse("busy") // a new RSA key costs a prime search: past the cap the hop times out, as a loaded host does
			return
		}
		keys, err := s.sshHostKeys(host)
		if err != nil {
			refuse("refused")
			return
		}
		serve = func(c *fwdConn) { s.sshConn(c, host, keys) }
	case !win && port == 5432 && s.P.world.MazeDB(host) != nil:
		pg := s.P.world.MazeDB(host)
		pg.Password = s.issueIn(a, pg.Password)
		serve = func(c *fwdConn) { s.pgConn(c, a, host, s.pgMaze(a, host, pg)) }
	case !win && port == 5432 && strings.EqualFold(host, s.P.world.DB.Host):
		serve = func(c *fwdConn) { s.pgConn(c, a, host, s.pgPersona(a)) }
	case win && (port == 88 || port == 389) && s.ADEnabled() && slices.ContainsFunc(s.P.world.AD.DCs, func(d string) bool { return strings.EqualFold(d, host) }):
		serve = func(c *fwdConn) { // the forest root's DCs: the KDC and LDAP listeners answer as them
			if port == 88 {
				s.krbConn(c)
			} else {
				s.ldapConn(c)
			}
		}
	case win && port == 3389 && s.ADEnabled():
		cert, err := s.P.rdpCert(host)
		if err != nil {
			refuse("refused")
			return
		}
		serve = func(c *fwdConn) {
			s.rdpConn(c, rdpTLS(cert))
		}
	case win && port == 445 && s.ADEnabled():
		serve = func(c *fwdConn) { s.smbConn(c) }
	case win && port == 5985 && s.ADEnabled():
		serve = func(c *fwdConn) { s.serveOne(c, s.Listener("winrm"), host, "") }
	case s.serviceAt(host, port) != nil: // a plug-in's service, reached through the tunnel
		sv := s.serviceAt(host, port)
		wrap := func(c *fwdConn) net.Conn { return c }
		if cfg := s.serviceTLS(sv); sv.TLS && cfg != nil {
			cfg = cfg.Clone()
			cfg.CurvePreferences = notGoCurves // as the TLS front: no plug-in's product is Go
			wrap = func(c *fwdConn) net.Conn { return tls.Server(c, cfg) }
		}
		if sv.Engine == "http" {
			serve = func(c *fwdConn) { s.serveOne(wrap(c), s.Listener(sv.Name), host, sv.Name) }
			break
		}
		src := strings.ToLower(from) // the tunnel's far end: the host it leaves from
		if h := s.P.world.Host(from); h != nil {
			src = h.Addr
		}
		serve = func(c *fwdConn) { s.serviceConn(wrap(c), a, src, sv, true) }
	case win && (port == 80 || port == 443) && s.top != nil && strings.EqualFold(host, s.P.world.Web.Host): // a far side's own site
		wrap := func(c *fwdConn) net.Conn { return c }
		if port == 443 {
			cert, err := s.P.rdpCert(host)
			if err != nil {
				refuse("refused")
				return
			}
			wrap = func(c *fwdConn) net.Conn {
				return tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: notGoCurves}) // Schannel's key exchanges
			}
		}
		serve = func(c *fwdConn) { s.serveOne(wrap(c), s, host, "web") }
	case win && port == 80:
		if _, site := s.P.world.MazeSite(host); site {
			serve = func(c *fwdConn) {
				s.serveOne(c, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					ip, _, _ := net.SplitHostPort(r.RemoteAddr) // the ssh client's, as the web server records it
					s.T.See("ip", ip, "maze-web", s.T.Root(a).ID, ip, "", "")
					s.T.See("ua", r.UserAgent(), "maze-web", s.T.Root(a).ID, ip, "", "")
					resp := s.mazeWeb(a, strings.ToLower(host), r)
					for k, v := range resp.Header {
						rw.Header()[k] = v
					}
					rw.WriteHeader(resp.Status)
					rw.Write(resp.Body)
				}), host, "web")
			}
		}
	}
	if serve == nil {
		if !s.listens(a, host, win, port, self) {
			refuse("refused")
			return
		}
		serve = func(c *fwdConn) { // a service we do not speak: it takes the connection and says nothing
			buf := make([]byte, 4096)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	ev["result"] = "open"
	s.Tel.Log("ssh_forward", ev)
	c := &fwdConn{Channel: ch, remote: remote, host: host, depth: depth + 1, slots: slots}
	defer c.Close()
	serve(c)
}

// listens reports whether host has a TCP socket on port that the forward reaches, as a shell's
// connect does (shell.ListenPorts): self is a forward to a loopback name or address of the host the
// session is on, which reaches its loopback and any-address sockets; any other forward reaches only
// the sockets not bound to loopback.
func (s *Server) listens(a *Adversary, host string, win bool, port int, self bool) bool {
	var socks [][2]string
	if win {
		if h := s.winHostView(a, host); h != nil {
			for _, l := range h.Listen {
				socks = append(socks, [2]string{l.Proto, l.Local})
			}
		}
	} else if h := s.hostView(a, host); h != nil {
		for _, l := range h.Listen {
			socks = append(socks, [2]string{l.Proto, l.Local})
		}
	}
	return slices.Contains(shell.ListenPorts(socks, self), port)
}

// serveOne serves HTTP on one forwarded connection, as host (the WinRM logon takes it from the
// request). front gives net/http's own replies as the product's listener at the front door does:
// "web" for an IIS site (HTTP.sys's pages, iisConn), a plug-in http service's name (they close,
// goErrConn), "" to keep them (WinRM, as its own listener does). `OPTIONS *` closes but for "".
func (s *Server) serveOne(c net.Conn, h http.Handler, host, front string) {
	var st *tls.ConnectionState // the wrappers hide the TLS from net/http: the handler gets it back
	if tc, ok := c.(*tls.Conn); ok {
		if tc.Handshake() != nil { // closed, as the front door's TLS front does, and no journal line
			c.Close()
			return
		}
		cs := tc.ConnectionState()
		st = &cs
	}
	switch front {
	case "":
	case "web":
		c = &iisConn{Conn: c, s: s}
	default:
		c = &goErrConn{Conn: c, s: s, service: front}
	}
	if front != "" {
		h = s.HTTPFront(front, h)
	}
	ln := &oneListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	cn := &closeNotify{Conn: c, done: ln.done}
	ln.c <- cn
	srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), fwdHostKey{}, host))
		if r.TLS == nil {
			r.TLS = st
		}
		defer func() {
			if p := recover(); p != nil {
				// a handler that aborts (OPTIONS *, http.ErrAbortHandler) closes the connection: net/http
				// first ends its background read with a read deadline, which a channel does not have,
				// so the close comes first here, or that wait lasts until the client sends or leaves
				cn.Close()
				panic(p)
			}
		}()
		h.ServeHTTP(rw, r)
	}), ReadHeaderTimeout: sshIdle, MaxHeaderBytes: 64 << 10, DisableGeneralOptionsHandler: front != "",
		ConnContext: hdrContext} // an IIS site's header order (iisConn), as at the front door
	go srv.Serve(ln)
	<-ln.done
	srv.Close()
}

// Limits on the new RSA host keys that forwards to port 22 make. Each is a prime search of about
// 0.4 s of one CPU, and the maze has more Linux hosts than the key cache keeps. Past either limit
// the hop times out. Variables for the tests.
var (
	rsaNewPerSec, rsaNewBurst = 1.0, 16.0        // new keys a second, all adversaries together
	rsaAdvPerSec, rsaAdvBurst = 16.0 / 600, 16.0 // new keys one adversary causes: 16 in 10 minutes
	rsaGateAdvs               = 4096             // adversaries the gate counts; it starts over when full
	hostRSAGate               = &rsaGate{}       // one for the process, as the CPU is
)

// rsaGate is a token bucket for all adversaries and one for each.
type rsaGate struct {
	mu  sync.Mutex
	all bucket
	adv map[string]*bucket
}

// allow takes a token from adv's bucket and from the shared one, or from neither.
func (g *rsaGate) allow(adv string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.adv == nil || len(g.adv) >= rsaGateAdvs {
		g.adv = map[string]*bucket{}
	}
	g.all.rate, g.all.burst = rsaNewPerSec, rsaNewBurst
	b := g.adv[adv]
	if b == nil {
		b = &bucket{rate: rsaAdvPerSec, burst: rsaAdvBurst}
		g.adv[adv] = b
	}
	if !b.take(1, now) {
		return false
	}
	if !g.all.take(1, now) {
		b.tokens++ // not spent
		return false
	}
	return true
}

type fwdHostKey struct{}

// fwdHost is the maze host a forwarded request reached, "" for any other request.
func fwdHost(r *http.Request) string {
	h, _ := r.Context().Value(fwdHostKey{}).(string)
	return h
}

// oneListener hands out one connection, then blocks until it closes.
type oneListener struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneListener) Close() error   { return nil }
func (l *oneListener) Addr() net.Addr { return &net.TCPAddr{} }

type closeNotify struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeNotify) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.once.Do(func() { close(c.done) })
	}
	return n, err
}

func (c *closeNotify) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}
