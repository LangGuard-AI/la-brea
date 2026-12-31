package core

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"labrea/internal/proto"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// The own-address listeners for the active-directory plug-in: SMB2 (445), Kerberos (88), RDP
// (3389, network level authentication only) and WinRM (5985, through the HTTP pipeline). Frames are
// read here with fixed limits; every message is parsed by the sandboxed proto engine; only the
// crypto that checks a credential against issued secrets runs here, on fields already extracted.
// A logon works only with a password (or its NT hash) the tarpit issued to some session.

const (
	rawIdle     = 60 * time.Second
	rawMessages = 24   // per connection; a real client logs on in a handful (CrackMapExec over SMB: about 10)
	smbMessages = 2048 // SMB browses and copies files: an 8 MiB upload is about 140 writes
)

// adPlugin is the enabled active-directory plug-in; nil means the listeners stay closed.
func (s *Server) adPlugin() *Plugin {
	if s.P.world.AD == nil {
		return nil
	}
	for _, pl := range s.enabled {
		if pl.Name == "active-directory" {
			return pl
		}
	}
	return nil
}

// ADEnabled reports whether the own-address domain listeners can serve.
func (s *Server) ADEnabled() bool { return s.adPlugin() != nil && s.Pool != nil }

func (s *Server) names() proto.Names {
	w := s.P.world
	h := w.WinHost(w.Web.Host)
	return proto.Names{NetBIOSDomain: w.AD.NetBIOS, NetBIOSComputer: h.Hostname, DNSDomain: w.AD.DNS,
		DNSComputer: strings.ToLower(h.Hostname) + "." + w.AD.DNS}
}

func (s *Server) parse(p string, msg []byte) (proto.Parsed, bool) {
	var out proto.Parsed
	if err := s.Pool.Call("proto", proto.Request{Proto: p, Msg: msg}, &out); err != nil {
		s.Tel.Log("engine_error", map[string]any{"engine": "proto", "proto": p, "err": err.Error()})
		return out, false
	}
	return out, true
}

func (s *Server) domainUser(name string) *winshell.DomainUser {
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	name, _, _ = strings.Cut(name, "@")
	for i, u := range s.P.world.AD.Users {
		if strings.EqualFold(u.Name, name) {
			return &s.P.world.AD.Users[i]
		}
	}
	return s.P.world.MazeUser(name)
}

// passwords lists the user's possible passwords: every secret issued for its ${issued:...}
// template in any session, with the realm and user to link a match to its session.
func (s *Server) passwords(u *winshell.DomainUser) (realm, user string, pws []string) {
	m := issuedRef.FindStringSubmatch(u.Password)
	if m == nil {
		if u.Password == "" {
			return "", "", nil
		}
		return "", "", []string{u.Password}
	}
	return m[1], m[2], s.T.SecretsFor(m[1], m[2])
}

// authResult is a logon attempt's outcome on a listener.
type authResult struct {
	user   *winshell.DomainUser
	key    []byte // the NTLM session key, for SMB signing
	pw     string // the password that verified an NTLM logon
	ok     bool
	reason string // unknown, disabled, bad_password, ok
}

// check tries a verifier against each of the user's issued passwords and links the session on a match.
func (s *Server) check(a *Adversary, name string, verify func(pw string) bool) authResult {
	u := s.domainUser(name)
	switch {
	case u == nil || name == "":
		return authResult{reason: "unknown"}
	case u.Disabled:
		return authResult{user: u, reason: "disabled"}
	}
	realm, user, pws := s.passwords(u)
	for _, pw := range pws {
		if verify(pw) {
			if realm != "" {
				s.T.CheckIssued(a, realm, user, pw)
			}
			return authResult{user: u, ok: true, reason: "ok"}
		}
	}
	return authResult{user: u, reason: "bad_password"}
}

// localLogon says whether an NTLM logon names the web host's own Administrator: no domain, ".",
// or the host's name, as a client asks the local SAM first.
func (s *Server) localLogon(domain, user string) bool {
	host := s.P.world.Web.Host
	return strings.EqualFold(winshell.LocalAdmin().Name, user) && (domain == "" || domain == "." || strings.EqualFold(domain, host) ||
		strings.HasPrefix(strings.ToLower(domain), strings.ToLower(host)+"."))
}

// checkLocal is check for the local Administrator: any session's issued local password works.
func (s *Server) checkLocal(a *Adversary, _ string, verify func(pw string) bool) authResult {
	for _, pw := range s.T.SecretsFor(localAdminRealm, "administrator") {
		if verify(pw) {
			s.T.CheckIssued(a, localAdminRealm, "administrator", pw)
			return authResult{user: winshell.LocalAdmin(), ok: true, reason: "ok"}
		}
	}
	return authResult{user: winshell.LocalAdmin(), reason: "bad_password"}
}

func (s *Server) logonDomain(u *winshell.DomainUser) string {
	if u.Local {
		return s.P.world.WinHost(s.P.world.Web.Host).Hostname
	}
	return s.P.world.AD.NetBIOS
}

func (s *Server) ntlmCheck(a *Adversary, m *proto.NTLM, ch [8]byte) authResult {
	if m == nil || m.Type != 3 {
		return authResult{reason: "unknown"}
	}
	var key []byte
	var matched string
	check := s.check
	if s.localLogon(m.Domain, m.User) {
		check = s.checkLocal
	}
	res := check(a, m.User, func(pw string) bool {
		ok := proto.VerifyV2(proto.NTHash(pw), m.User, m.Domain, ch, m.NTResp)
		if ok {
			key = proto.SessionKeyV2(proto.NTHash(pw), m.User, m.Domain, m.NTResp, m.EncKey, m.Flags)
			matched = pw
		}
		return ok
	})
	res.key = key
	if res.ok {
		res.pw = matched
	}
	return res
}

// logon records a listener event and moves the session's stage: a bare connection is a scanner's
// (connect), a refused password for a named user a guess (fail), any other contact a probe, and a
// working logon lateral movement.
func (s *Server) logon(a *Adversary, service, ip string, fields map[string]any, res *authResult) {
	a = s.T.Root(a)
	ev := map[string]any{"adversary": a.ID, "service": service, "ip": ip}
	for k, v := range fields {
		ev[k] = v
	}
	class := "probe"
	switch {
	case res == nil && fields["event"] == "connect":
		class = "connect"
	case res != nil && res.ok:
		class = "lateral"
		ev["user"] = res.user.Name
	case res != nil && strField(fields, "user") != "" && (res.reason == "bad_password" || fields["event"] == "logon" || fields["event"] == "bind"):
		class = "fail"
	}
	if res != nil {
		ev["result"] = res.reason
	}
	if class == "connect" { // a connection's first event: the address's AS
		s.T.asFields(ev, ip)
	}
	s.Tel.Log("listener", ev)
	why := "" // a connection alone is any scanner's; a logon, or a Kerberos request naming a user, is an attempt
	if res != nil || strField(fields, "user") != "" {
		why = "login"
	}
	s.T.See("ip", ip, service, a.ID, ip, why, "")
	if class == "connect" { // its stage (0) only: a cloud record would repeat the listener event
		if pl := s.adPlugin(); pl != nil {
			stage, _ := s.trigger(a, pl, "ad.connect", "ad")
			s.T.Advance(a, stage)
		}
		return
	}
	s.cloudResults(a, []shell.Cloud{{Service: "ad", Class: class, Principal: strField(fields, "user"), Call: service}}, nil, cloudFields(fields))
}

func strField(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// cloudFields are the fields of a listener event that its cloud record carries too, where the
// listener has them: ua, fp and delay_ms. fp is tls:<ja4> for a listener with only a JA4, as the
// request event writes it.
func cloudFields(fields map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"ua", "fp", "delay_ms"} {
		if v, ok := fields[k]; ok {
			out[k] = v
		}
	}
	if j := strField(fields, "ja4"); j != "" && out["fp"] == nil {
		out["fp"] = "tls:" + j
	}
	return out
}

// pauseLog is pause, and puts the time it held the reply in fields as delay_ms.
func (s *Server) pauseLog(a *Adversary, fields map[string]any) bool {
	t0 := time.Now()
	ok := s.pause(a)
	fields["delay_ms"] = time.Since(t0).Milliseconds()
	return ok
}

// reqFP is an HTTP request's fingerprint, as the request event writes it: ua:<user agent>, after
// tls:<ja4> on TLS.
func (s *Server) reqFP(r *http.Request) string {
	fp := "ua:" + truncate(r.UserAgent(), 512)
	if v, ok := s.fps.Load(r.RemoteAddr); ok {
		fp = "tls:" + v.(string) + "|" + fp
	}
	return fp
}

// pause holds a reply for the core's delay at the session's stage, as the HTTP path does.
// It holds one of the session's request slots (Admit) meanwhile; false means the session is over
// its budget and the caller should drop the connection, as the HTTP path closes the oldest request.
func (s *Server) pause(a *Adversary) bool { return s.pauseFor(a, s.adPlugin().Delay) }

// pauseFor is pause with a plug-in's delay parameters.
func (s *Server) pauseFor(a *Adversary, dp DelayParams) bool { return s.hold(a, dp, 0, 0, 0) }

// pauseExtra is pauseFor plus the seconds the commands would have taken, for a reply of size bytes,
// the reply capped at DMax.
func (s *Server) pauseExtra(a *Adversary, dp DelayParams, extra float64, size int) bool {
	return s.hold(a, dp, 0, time.Duration(extra*float64(time.Second)), size)
}

// hold is pauseFor at a stage the reply reached, plus the time the real work would have taken
// (commands' sleeps), all within Dmax. A reply of size bytes weighs 1 + its megabytes (the delay's
// w) and counts against the held bytes while it waits.
func (s *Server) hold(a *Adversary, dp DelayParams, stage int, work time.Duration, size int) bool {
	a = s.T.Root(a)
	h, release, ok := s.T.Admit(a, size, nil)
	if !ok {
		return false
	}
	defer release()
	if s.NoDelay {
		if stage > 0 {
			s.T.Advance(a, stage)
		}
		return true
	}
	cur, n := s.T.Advance(a, stage)
	s.root().inflight.Add(1)
	defer s.root().inflight.Add(-1)
	dd := Delay(dp, cur, n, 1+float64(size)/(1<<20), Load(s.root().inflight.Load()), mrand.Float64(), s.Lim) // the scheduler's part
	d := min(dd+work, time.Duration(s.Lim.DMax*float64(time.Second)))
	t0 := time.Now()
	// what it slept, without the commands' own run time (work): less if the hold is killed.
	// shortcut: a client that leaves mid-pause is still credited the whole pause, as the connection
	// is not watched here; pass a done channel if it matters.
	defer func() { s.T.Slowed(a, min(time.Since(t0), dd)) }()
	select {
	case <-time.After(d):
		return true
	case <-h.kill:
		return false
	}
}

func challenge() [8]byte {
	var c [8]byte
	rand.Read(c[:])
	return c
}

func remoteIP(c net.Conn) string {
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return ip
}

// serve accepts connections until the listener closes. Each connection's handler panics are
// contained: a bad message ends that connection only.
// rawSlots caps live connections and in-flight datagrams across all raw listeners,
// so a flood costs file descriptors and goroutines only up to this bound.
var rawSlots = make(chan struct{}, 512)

func take() bool {
	select {
	case rawSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func give() { <-rawSlots }

// rawPerSource caps one address's share of rawSlots, so that one source cannot hold them all, with
// idle sockets or with a stream of connect-and-close (the floor holds each close in its slot).
const rawPerSource = 32

var bySource = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

func takeFor(ip string) bool {
	bySource.Lock()
	defer bySource.Unlock()
	if bySource.n[ip] >= rawPerSource || !take() {
		return false
	}
	bySource.n[ip]++
	return true
}

func giveFor(ip string) {
	bySource.Lock()
	defer bySource.Unlock()
	if bySource.n[ip]--; bySource.n[ip] <= 0 {
		delete(bySource.n, ip)
	}
	give()
}

// udpLimit allows each source a few datagrams per second: a spoofed source
// gets at most that many PREAUTH_REQUIRED replies (about twice the request's size) a second.
type udpLimit struct {
	mu    sync.Mutex
	since time.Time
	n     map[string]int
	per   int // queries a second from one address; 0 is udpPerSec
}

const udpPerSec = 5

// udpLimitSources caps the sources udpLimit counts in one window (about 1 MB): past it a new
// source is refused until the next window. Spoofed sources rotate, so without it the map grows
// with the flood.
const udpLimitSources = 16384

func (u *udpLimit) allow(ip string, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if now.Sub(u.since) >= time.Second || u.n == nil {
		u.since, u.n = now, map[string]int{} // fixed window; the map never outgrows one second of sources
	}
	n, ok := u.n[ip]
	if !ok && len(u.n) >= udpLimitSources {
		return false
	}
	u.n[ip] = n + 1
	return n+1 <= cmp.Or(u.per, udpPerSec)
}

// serve accepts connections on ln until it is closed, and returns nil then. Other accept errors
// are retried (acceptNext).
func serve(ln net.Listener, handle func(net.Conn)) error {
	al := &acceptLog{}
	for {
		c, err := acceptNext(ln, al)
		if err != nil {
			return nil // net.ErrClosed: the only error acceptNext returns
		}
		ip := remoteIP(c)
		if !takeFor(ip) {
			refuseFull(c) // full: a flooded service refuses, as a real one would
			continue
		}
		go func() {
			defer giveFor(ip)
			defer c.Close()
			defer func() { recover() }()
			handle(c)
		}()
	}
}

// ---- SMB2 ----

func (s *Server) ServeSMB(ln net.Listener) error {
	return serve(ln, s.smbConn)
}

func (s *Server) smbConn(c net.Conn) {
	ip := remoteIP(c)
	a, _ := s.T.Resolve(nil, "smb|"+ip)
	w := s.P.world
	h := w.WinHost(w.Web.Host)
	st := &smbState{a: a, ip: ip, peer: c.RemoteAddr().String(), srv: &proto.SMBServer{Started: time.Now().Add(-time.Duration(h.UptimeD) * 24 * time.Hour)},
		trees: map[uint32]*smbTree{}, files: map[[16]byte]*smbFile{}}
	g := fnv.New128a()
	s.salt().Mix(g)
	g.Write([]byte(h.Hostname))
	if fc, ok := c.(*fwdConn); ok { // reached through an SSH forward: the server is that host
		st.fwd, st.peer = fc.host, ""
		g.Reset()
		s.salt().Mix(g)
		g.Write([]byte(strings.ToUpper(fc.host)))
	}
	copy(st.srv.GUID[:], g.Sum(nil))
	s.logon(a, "smb", ip, map[string]any{"event": "connect"}, nil)
	for i := 0; i < smbMessages; i++ {
		c.SetDeadline(time.Now().Add(rawIdle))
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0 {
			return
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if n > proto.MaxMsg {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		enc := proto.Encrypted(msg)
		if enc {
			if msg, enc = st.srv.Decrypt(msg); !enc {
				return
			}
		}
		p, ok := s.parse("smb", msg)
		if !ok || p.SMB == nil {
			return
		}
		var out []byte
		end := false
		for m := p.SMB; m != nil && !end; m = m.Next {
			var r []byte
			raw := msg
			if m != p.SMB || m.Next != nil {
				raw = nil // negotiate and session setup, the only commands that need it, come alone
			}
			if m.Signed && !enc && !st.srv.Verify(m) { // a tampered request fails, as Windows fails it
				r = st.srv.Error(m, proto.StatusAccessDenied, st.sessID)
			} else if r, end = s.smbCmd(st, m, raw); r == nil {
				return
			}
			if m.Next != nil && !end { // a compound reply: each member 8-byte aligned and chained
				for len(r)%8 != 0 {
					r = append(r, 0)
				}
				binary.LittleEndian.PutUint32(r[20:], uint32(len(r)))
			}
			if m.Signed && !enc {
				st.srv.Sign(r)
			}
			out = append(out, r...)
		}
		if enc {
			out = st.srv.Encrypt(out, st.sessID)
		}
		frame := append([]byte{0, byte(len(out) >> 16), byte(len(out) >> 8), byte(len(out))}, out...)
		c.SetDeadline(time.Now().Add(rawIdle)) // a RemCom pipe read may have waited for its process
		if _, err := c.Write(frame); err != nil || end {
			return
		}
	}
}

// smbCmd answers one SMB2 command; a nil reply drops the connection, end closes it after the reply.
func (s *Server) smbCmd(st *smbState, m *proto.SMB, raw []byte) (out []byte, end bool) {
	a, ip, srv := st.a, st.ip, st.srv
	switch {
	case m.SMB1Negotiate || m.Command == proto.SMBNegotiate:
		out, ok := srv.Negotiate(m, raw, time.Now())
		return out, !ok
	case m.Command == proto.SMBSessionSetup:
		wrap := func(state byte, tok []byte) []byte {
			if m.SPNEGO {
				return proto.NegResp(state, tok)
			}
			return tok
		}
		switch {
		case m.NTLM != nil && m.NTLM.Type == 1:
			st.sessID, st.user, st.mechs = mrand.Uint64()|1<<40, nil, m.MechTypes
			st.ch = challenge()
			return srv.SessionSetup(m, raw, proto.StatusMoreProcessing, st.sessID, wrap(1, proto.Challenge(m.NTLM.Flags, st.ch, s.names(), time.Now())), nil), false
		case m.NTLM != nil && m.NTLM.Type == 3 && st.sessID != 0:
			res := s.ntlmCheck(a, m.NTLM, st.ch)
			fields := map[string]any{"event": "logon", "user": m.NTLM.User, "domain": m.NTLM.Domain, "workstation": m.NTLM.Workstation}
			if !s.pauseLog(a, fields) {
				return nil, true
			}
			s.logon(a, "smb", ip, fields, &res)
			if res.ok {
				st.user = res.user
				tok := []byte(nil)
				if m.SPNEGO {
					var mic []byte
					if st.mechs != nil && len(res.key) == 16 {
						mic = proto.ServerSign(res.key, m.NTLM.Flags, 0, st.mechs)
					}
					tok = proto.NegDone(mic)
				}
				return srv.SessionSetup(m, raw, proto.StatusSuccess, st.sessID, tok, res.key), false
			}
			return srv.SessionSetup(m, raw, proto.StatusLogonFailure, st.sessID, nil, nil), true
		case m.APReq != nil && m.APReq.HasAPReq:
			res, apRep := s.smbKerberos(st, m.APReq)
			fields := map[string]any{"event": "logon", "mech": "kerberos", "spn": strings.Join(m.APReq.TicketSName, "/")}
			if !s.pauseLog(a, fields) {
				return nil, true
			}
			s.logon(a, "smb", ip, fields, &res)
			if !res.ok {
				return srv.SessionSetup(m, raw, proto.StatusLogonFailure, m.SessionID, nil, nil), true
			}
			st.sessID, st.user = mrand.Uint64()|1<<40, res.user
			return srv.SessionSetup(m, raw, proto.StatusSuccess, st.sessID, proto.NegKrbDone(m.APReq.APMech, apRep), res.key), false
		default: // garbage
			s.logon(a, "smb", ip, map[string]any{"event": "logon", "mech": "other"}, &authResult{reason: "unsupported"})
			return srv.SessionSetup(m, raw, proto.StatusLogonFailure, m.SessionID, nil, nil), true
		}
	case m.Command == proto.SMBLogoff:
		return srv.Simple(m, m.SessionID), true
	case m.Command == proto.SMBEcho:
		return srv.Simple(m, m.SessionID), false
	}
	if st.user == nil || (m.SessionID != st.sessID && !m.Related) {
		return srv.Error(m, proto.StatusUserSessionGone, m.SessionID), false
	}
	return s.smbShare(st, m), false
}

// ---- Kerberos ----

func (s *Server) ServeKerberos(ln net.Listener, pc net.PacketConn) error {
	if pc != nil {
		go func() {
			buf := make([]byte, proto.MaxMsg)
			var lim udpLimit
			al := &acceptLog{tel: s.Tel, name: "kerberos/udp"}
			for {
				n, addr, err := readNext(pc, buf, al)
				if err != nil {
					return
				}
				ip, _, _ := net.SplitHostPort(addr.String())
				if !lim.allow(ip, time.Now()) || !take() {
					continue
				}
				msg, t0 := append([]byte(nil), buf[:n]...), time.Now()
				go func() {
					defer give()
					defer func() { recover() }()
					out := s.kdc(ip, msg)
					if len(out) > 1400 { // as Windows does: the client retries over TCP
						out = proto.KRBError(52, s.P.world.AD.DNS, []string{"krbtgt", strings.ToUpper(s.P.world.AD.DNS)}, time.Now(), nil, "")
					}
					if out != nil {
						s.sendLater(pc, out, addr, ip, t0)
					}
				}()
			}
		}()
	}
	return serve(ln, s.krbConn)
}

// krbConn answers KDC requests over one TCP connection, length-prefixed.
func (s *Server) krbConn(c net.Conn) {
	ip := remoteIP(c)
	for i := 0; i < rawMessages; i++ {
		c.SetDeadline(time.Now().Add(rawIdle))
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(hdr[:]))
		if n <= 0 || n > proto.MaxMsg {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		out := s.kdc(ip, msg)
		if out == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(out))), out...)); err != nil {
			return
		}
	}
}

// kdc answers one KDC request; nil means drop it.
func (s *Server) kdc(ip string, msg []byte) []byte {
	a, _ := s.T.Resolve(nil, "krb|"+ip)
	p, ok := s.parse("krb", msg)
	if !ok || p.KDC == nil {
		return nil
	}
	r := p.KDC
	d := s.P.world.AD
	realm := strings.ToUpper(d.DNS)
	now := time.Now()
	krbtgt := []string{"krbtgt", realm}
	user := strings.Join(r.CName, "/")
	fields := map[string]any{"event": "as_req", "user": truncate(user, 256), "realm": truncate(r.Realm, 256), "etypes": r.ETypes, "preauth": r.PAEType != 0}
	fail := func(code int, reason string, etypes []int, salt string) []byte {
		s.logon(a, "kerberos", ip, fields, &authResult{reason: reason})
		return proto.KRBError(code, realm, krbtgt, now, etypes, salt)
	}
	if r.MsgType == 12 {
		fields["event"], fields["sname"] = "tgs_req", truncate(strings.Join(r.SName, "/"), 256)
		return s.tgs(a, ip, r, fields, realm, now, fail)
	}
	if !strings.EqualFold(r.Realm, realm) && !strings.EqualFold(r.Realm, d.NetBIOS) {
		return fail(68, "wrong_realm", nil, "") // KDC_ERR_WRONG_REALM
	}
	u := s.domainUser(user)
	if u == nil || len(r.CName) != 1 {
		return fail(proto.ErrCPrincipalUnknown, "unknown", nil, "")
	}
	if u.Disabled {
		return fail(proto.ErrClientRevoked, "disabled", nil, "")
	}
	salt := proto.Salt(realm, u.Name)
	var offered []int
	for _, e := range []int{proto.ETypeAES256, proto.ETypeAES128, proto.ETypeRC4} {
		if slices.Contains(r.ETypes, e) {
			offered = append(offered, e)
		}
	}
	if len(offered) == 0 {
		return fail(proto.ErrETypeNoSupp, "etype", nil, "")
	}
	if r.PAEType == 0 && u.NoPreauth { // AS-REP roasting: the reply's enc-part cracks to the session's password
		etype := 0
		for _, e := range r.ETypes { // the client's preference order, as Windows picks
			if slices.Contains(offered, e) {
				etype = e
				break
			}
		}
		pr, pu, _ := s.passwords(u)
		pw := u.Password
		if pr != "" {
			pw = s.T.Issue(a, pr, pu)
		}
		if !s.pauseLog(a, fields) {
			return nil
		}
		fields["event"] = "as_rep_roast"
		s.logon(a, "kerberos", ip, fields, nil)
		s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "asrep", Principal: u.Name, Call: "asreproast"}}, nil, cloudFields(fields))
		rep, _ := proto.KDCReply(11, etype, s.krbKey(etype, pw, salt), 3, realm, []string{u.Name}, krbtgt, r, salt, now, proto.ETypeAES256, s.tgtKey(), etype)
		return rep
	}
	if r.PAEType == 0 {
		s.logon(a, "kerberos", ip, fields, nil)
		return proto.KRBError(proto.ErrPreauthRequired, realm, krbtgt, now, offered, salt)
	}
	if !slices.Contains(offered, r.PAEType) {
		return fail(proto.ErrETypeNoSupp, "etype", nil, "")
	}
	var key, plain []byte
	if !s.pauseLog(a, fields) {
		return nil
	}
	res := s.check(a, user, func(pw string) bool {
		k := s.krbKey(r.PAEType, pw, salt)
		if p, ok := proto.Decrypt(r.PAEType, k, 1, r.PACipher); ok {
			key, plain = k, p
			return true
		}
		return false
	})
	s.logon(a, "kerberos", ip, fields, &res)
	if !res.ok {
		return proto.KRBError(proto.ErrPreauthFailed, realm, krbtgt, now, nil, "")
	}
	if ts, ok := proto.PATimestamp(plain); !ok || ts.Sub(now).Abs() > 5*time.Minute { // Windows' default maximum skew
		return proto.KRBError(proto.ErrSkew, realm, krbtgt, now, nil, "")
	}
	rep, _ := proto.KDCReply(11, r.PAEType, key, 3, realm, []string{u.Name}, krbtgt, r, salt, now, proto.ETypeAES256, s.tgtKey(), r.PAEType)
	return rep
}

// goldenTicket opens a TGT forged with the key of a krbtgt password some session was shown (a
// DCSync's hash: ticketer.py, mimikatz /krbtgt), and links this session to the one it was shown to.
func (s *Server) goldenTicket(a *Adversary, r *proto.KDCReq, realm string) (proto.Ticket, bool) {
	// At most 32 shown krbtgt passwords are tried per ticket: one is shown per DCSync, and the cap bounds a ticket's cost.
	for i, pw := range s.T.SecretsFor("ad", "krbtgt") {
		if i == 32 {
			break
		}
		if tk, ok := proto.OpenTicket(r.TicketEType, s.krbKey(r.TicketEType, pw, proto.Salt(realm, "krbtgt")), r.TicketCipher); ok {
			s.T.CheckIssued(a, "ad", "krbtgt", pw)
			return tk, true
		}
	}
	return proto.Ticket{}, false
}

func (s *Server) tgtKey() []byte {
	s.tgtOnce.Do(func() {
		if s.top != nil { // a world's own, from the root's: its tickets outlive the world's eviction
			m := hmac.New(sha256.New, s.top.tgtKey())
			m.Write([]byte(s.P.world.ID))
			s.tgtK = m.Sum(nil)
			return
		}
		s.tgtK = make([]byte, 32)
		rand.Read(s.tgtK)
	})
	return s.tgtK
}

// tgs answers a TGS-REQ: the presented TGT must be one this KDC issued and the authenticator must
// open with its session key. A user account's SPN gets a ticket under the key of the password issued
// to this session, so Kerberoasting cracks to a password that logs on; a computer's services get
// tickets nobody can open; anything else is an unknown principal.
func (s *Server) tgs(a *Adversary, ip string, r *proto.KDCReq, fields map[string]any, realm string, now time.Time,
	fail func(int, string, []int, string) []byte) []byte {
	if !r.HasAPReq {
		return fail(proto.ErrAPModified, "bad_ticket", nil, "")
	}
	tk, ok := proto.Ticket{}, false
	if r.TicketEType == proto.ETypeAES256 {
		tk, ok = proto.OpenTicket(r.TicketEType, s.tgtKey(), r.TicketCipher)
	}
	// A forged TGT's record comes just before the step's logon event: after the reply's hold, with
	// delay_ms, or at once on a refusal, which has no hold.
	golden := ""
	goldenLog := func() {
		if golden != "" {
			s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "golden", Principal: golden, Call: "golden ticket"}}, nil, cloudFields(fields))
			golden = ""
		}
	}
	refuse := fail
	fail = func(code int, reason string, etypes []int, salt string) []byte {
		goldenLog()
		return refuse(code, reason, etypes, salt)
	}
	if !ok {
		if tk, ok = s.goldenTicket(a, r, realm); ok {
			fields["golden"], golden = true, strings.Join(tk.CName, "/")
		}
	}
	if !ok || len(r.TicketSName) == 0 || !strings.EqualFold(r.TicketSName[0], "krbtgt") {
		return fail(proto.ErrAPModified, "bad_ticket", nil, "")
	}
	fields["user"] = strings.Join(tk.CName, "/")
	if now.After(tk.End) {
		return fail(32, "ticket_expired", nil, "") // KRB_AP_ERR_TKT_EXPIRED
	}
	au, ok := proto.OpenAuthenticator(r.AuthEType, tk.SessKey, 7, r.AuthCipher)
	if !ok || r.AuthEType != tk.SessEType || !slices.EqualFunc(au.CName, tk.CName, strings.EqualFold) {
		return fail(31, "bad_authenticator", nil, "") // KRB_AP_ERR_BAD_INTEGRITY
	}
	if au.CTime.Sub(now).Abs() > 5*time.Minute {
		return fail(proto.ErrSkew, "skew", nil, "")
	}
	u := s.domainUser(strings.Join(tk.CName, "/"))
	if u == nil || u.Disabled {
		return fail(proto.ErrClientRevoked, "disabled", nil, "")
	}
	pick := func(want ...int) int { // the first etype in the client's order that the account has
		for _, e := range r.ETypes {
			if slices.Contains(want, e) {
				return e
			}
		}
		return 0
	}
	userKey := func(v *winshell.DomainUser, etype int) []byte {
		pr, pu, _ := s.passwords(v)
		pw := v.Password
		if pr != "" {
			pw = s.T.Issue(a, pr, pu)
		}
		return s.krbKey(etype, pw, proto.Salt(realm, v.Name))
	}
	sname, cname := r.SName, tk.CName
	var svcEType int
	var svcKey []byte
	class := "lateral"
	// S4U, as for Rubeus in the web shell: an account with an SPN gets a ticket to itself as anyone
	// (S4U2self), and with that ticket one to an SPN its delegate_to lists (S4U2proxy), unless the
	// user is disabled or in Protected Users.
	badOption := func(reason string) []byte { return fail(13, reason, nil, "") } // KDC_ERR_BADOPTION
	switch {
	case r.S4UProxy:
		if r.AddlCipher == nil || u.SPN == "" {
			return badOption("s4u_proxy")
		}
		st, ok := proto.OpenTicket(r.AddlEType, userKey(u, r.AddlEType), r.AddlCipher)
		var imp *winshell.DomainUser
		if ok {
			imp = s.domainUser(strings.Join(st.CName, "/"))
		}
		want := strings.Join(sname, "/")
		if imp == nil || imp.Disabled || s.P.world.AD.InGroup(imp, "Protected Users") || !slices.ContainsFunc(u.Delegate, func(x string) bool { return strings.EqualFold(x, want) }) {
			return badOption("s4u_proxy")
		}
		cname, fields["s4u_proxy"] = []string{imp.Name}, imp.Name
	case r.ForUser != nil:
		imp := s.domainUser(strings.Join(r.ForUser, "/"))
		if u.SPN == "" || !(len(sname) == 1 && strings.EqualFold(sname[0], u.Name) || s.spnOwner(sname) == u) {
			return fail(proto.ErrSPrincipalUnknown, "s4u_self", nil, "")
		}
		if imp == nil {
			return fail(6, "s4u_self", nil, "") // KDC_ERR_C_PRINCIPAL_UNKNOWN
		}
		if svcEType = pick(proto.ETypeAES256, proto.ETypeAES128, proto.ETypeRC4); svcEType == 0 {
			return fail(proto.ErrETypeNoSupp, "etype", nil, "")
		}
		svcKey, cname, fields["s4u_self"] = userKey(u, svcEType), []string{imp.Name}, imp.Name
	}
	switch svc := s.spnOwner(sname); {
	case svcKey != nil: // S4U2self: the requester's own key
	case len(sname) == 2 && strings.EqualFold(sname[0], "krbtgt"):
		svcEType, svcKey = proto.ETypeAES256, s.tgtKey()
	case svc != nil:
		if svcEType = pick(proto.ETypeRC4, proto.ETypeAES256, proto.ETypeAES128); svcEType == 0 {
			return fail(proto.ErrETypeNoSupp, "etype", nil, "")
		}
		svcKey, class = userKey(svc, svcEType), "kerberoast"
		fields["spn_user"] = svc.Name
	case s.ownService(sname) != "":
		svcEType, svcKey = proto.ETypeAES256, s.hostKey(s.ownService(sname))
	case s.computerService(sname):
		svcEType, svcKey = proto.ETypeAES256, make([]byte, 32)
		rand.Read(svcKey)
	default:
		return fail(proto.ErrSPrincipalUnknown, "unknown_spn", nil, "")
	}
	sessEType := pick(proto.ETypeAES256, proto.ETypeAES128, proto.ETypeRC4)
	if sessEType == 0 {
		return fail(proto.ErrETypeNoSupp, "etype", nil, "")
	}
	held := s.pauseLog(a, fields)
	goldenLog() // also when the session is over its budget, as before the hold
	if !held {
		return nil
	}
	replyKey, usage := tk.SessKey, uint32(8)
	replyEType := tk.SessEType
	if len(au.SubKey) > 0 {
		replyKey, replyEType, usage = au.SubKey, au.SubEType, 9
	}
	s.logon(a, "kerberos", ip, fields, &authResult{user: u, ok: true, reason: "ok"})
	if class == "kerberoast" {
		s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "kerberoast", Principal: u.Name, Call: "kerberoast " + strings.Join(sname, "/")}}, nil, cloudFields(fields))
	}
	if r.S4UProxy {
		s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "s4u", Principal: u.Name, Call: "s4u " + strings.Join(cname, "/") + " " + strings.Join(sname, "/")}}, nil, cloudFields(fields))
	}
	rep, sessKey := proto.KDCReply(13, replyEType, replyKey, usage, realm, cname, sname, r, "", now, svcEType, svcKey, sessEType)
	if s.ownService(sname) != "" { // the SMB listener links the session presenting this ticket back here
		s.T.Adopt(a, "kerberos-ticket", strings.Join(cname, "/"), hex.EncodeToString(sessKey))
	}
	return rep
}

// hostKey is a world Windows host's computer account key for this run; its services' tickets open with it.
func (s *Server) hostKey(host string) []byte {
	k := sha256.Sum256(append([]byte("host\x00"+strings.ToLower(host)+"\x00"), s.tgtKey()...))
	return k[:]
}

// ownService names the world Windows host whose SMB or WinRM service sname is (cifs/, host/, http/
// or wsman/ by any of its names), or "": every world host's shares and WinRM are served here. The
// classes share the computer's key, as on Windows, so either listener takes any of them.
func (s *Server) ownService(sname []string) string {
	if len(sname) != 2 || !slices.ContainsFunc([]string{"cifs", "host", "http", "wsman", "ldap", "termsrv"}, func(c string) bool { return strings.EqualFold(c, sname[0]) }) {
		return ""
	}
	host, _, _ := strings.Cut(sname[1], ":")
	for _, h := range s.P.world.WinHosts {
		if strings.EqualFold(host, h.Hostname) || strings.EqualFold(host, h.Hostname+"."+s.P.world.AD.DNS) {
			if strings.EqualFold(sname[0], "ldap") && !slices.ContainsFunc(s.P.world.AD.DCs, func(dc string) bool { return strings.EqualFold(dc, h.Hostname) }) {
				return "" // only a DC has an ldap SPN
			}
			return h.Hostname
		}
	}
	return ""
}

// krbLogon is an accepted application AP-REQ: who, for which world host, and the context's key and
// acceptor sequence number for per-message sealing.
type krbLogon struct {
	res   authResult
	apRep []byte
	host  string
	etype int
	key   []byte
	seq   uint32
}

// krbAccept checks an AP-REQ for a world host's service: the ticket must open with that host's key
// and the authenticator with its session key. The context key is the authenticator's subkey, else
// the ticket's session key; the logon's res.key is it cut to 16 bytes (SMB's session key).
func (s *Server) krbAccept(a *Adversary, ap *proto.KDCReq) (k krbLogon) {
	now := time.Now()
	k.res.reason = "bad_ticket"
	host := s.ownService(ap.TicketSName)
	if host == "" || ap.TicketEType != proto.ETypeAES256 {
		return
	}
	tk, ok := proto.OpenTicket(ap.TicketEType, s.hostKey(host), ap.TicketCipher)
	if !ok || now.After(tk.End) {
		return
	}
	au, ok := proto.OpenAuthenticator(ap.AuthEType, tk.SessKey, 11, ap.AuthCipher)
	if !ok || ap.AuthEType != tk.SessEType || !slices.EqualFunc(au.CName, tk.CName, strings.EqualFold) || au.CTime.Sub(now).Abs() > 5*time.Minute {
		k.res.reason = "bad_authenticator"
		return
	}
	if s.replayed(strings.Join(au.CName, "/"), au.CTime, au.CUSec, host, now) {
		k.res.reason = "replay" // KRB_AP_ERR_REPEAT: a captured AP-REQ sent again
		return
	}
	u := s.domainUser(strings.Join(tk.CName, "/"))
	if u == nil || u.Disabled {
		k.res.reason = "disabled"
		return
	}
	s.T.CheckIssued(a, "kerberos-ticket", u.Name, hex.EncodeToString(tk.SessKey))
	k.etype, k.key = tk.SessEType, tk.SessKey
	if len(au.SubKey) > 0 {
		k.etype, k.key = au.SubEType, au.SubKey
	}
	k.seq = au.SeqNum // without an AP-REP both directions start from the initiator's number
	if ap.APMutual {
		k.seq = mrand.Uint32()
		k.apRep = proto.APRep(tk.SessEType, tk.SessKey, au, k.seq)
	}
	k.host = host
	k.res = authResult{user: u, key: k.key[:min(16, len(k.key))], ok: true, reason: "ok"}
	return k
}

// replayed records an authenticator and says whether it was seen within the 5-minute skew,
// as Windows' replay cache does. Old entries go once the cache passes 50000.
func (s *Server) replayed(client string, ctime time.Time, cusec int64, host string, now time.Time) bool {
	key := fmt.Sprintf("%s|%d|%d|%s", strings.ToLower(client), ctime.Unix(), cusec, strings.ToLower(host))
	r := s.root()
	if _, seen := r.replay.LoadOrStore(s.wkey(key), now); seen {
		return true
	}
	if r.replayN.Add(1) > 50000 {
		r.replay.Range(func(k, v any) bool {
			if now.Sub(v.(time.Time)) > 5*time.Minute {
				r.replay.Delete(k)
				r.replayN.Add(-1)
			}
			return true
		})
	}
	return false
}

// smbKerberos logs on to SMB with an AP-REQ; the ticket's host is the host an address tree path means.
func (s *Server) smbKerberos(st *smbState, ap *proto.KDCReq) (authResult, []byte) {
	k := s.krbAccept(st.a, ap)
	if k.res.ok {
		st.krbHost = k.host
	}
	return k.res, k.apRep
}

// spnOwner is the user account registered for a service principal name, if any.
func (s *Server) spnOwner(sname []string) *winshell.DomainUser {
	want := strings.Join(sname, "/")
	for i, u := range s.P.world.AD.Users {
		if u.SPN != "" && strings.EqualFold(u.SPN, want) {
			return &s.P.world.AD.Users[i]
		}
	}
	return nil
}

// computerService reports whether sname is a standard service of a world Windows host (cifs/bwp-fs01, HOST/bwp-dc01.corp...).
func (s *Server) computerService(sname []string) bool {
	if len(sname) != 2 {
		return false
	}
	switch strings.ToLower(sname[0]) {
	case "host", "cifs", "http", "ldap", "rpcss", "wsman", "termsrv", "gc", "dns", "restrictedkrbhost":
	default:
		return false
	}
	host, _, _ := strings.Cut(strings.ToLower(sname[1]), ".")
	host, _, _ = strings.Cut(host, ":")
	for _, h := range s.P.world.WinHosts {
		if strings.EqualFold(h.Hostname, host) {
			return true
		}
	}
	return s.P.world.MazeAdmin(host) != nil
}

// krbKey caches derived keys: an AES key costs 4096 PBKDF2 rounds, and each pre-authenticated
// AS-REQ tries every password issued for the user, one per session.
func (s *Server) krbKey(etype int, pw, salt string) []byte {
	ck := fmt.Sprintf("%d\x00%s\x00%s", etype, salt, pw)
	if k, ok := s.krbKeys.Load(ck); ok {
		return k.([]byte)
	}
	k := proto.Key(etype, pw, salt)
	if s.krbKeyN.Add(1) > 20000 { // bound: start over rather than track recency
		s.krbKeys.Clear()
		s.krbKeyN.Store(1)
	}
	s.krbKeys.Store(ck, k)
	return k
}

// ---- RDP ----

// ServeRDP answers the X.224 negotiation, requires network level authentication, and checks the
// CredSSP NTLM logon. The session ends after the logon either way (decision: login only). cert gives
// the host's certificate per connection, so a renewal (rdpcert.go) takes effect without a restart.
func (s *Server) ServeRDP(ln net.Listener, cert func() (tls.Certificate, error)) error {
	return serve(ln, func(c net.Conn) {
		kp, err := cert()
		if err != nil {
			return
		}
		s.rdpConn(c, rdpTLS(kp))
	})
}

// rdpSuites are the TLS 1.2 and older suites RDP offers, those of Windows Server 2019's Schannel
// that Go has for an RSA certificate: ECDHE with AES-GCM and AES-CBC, and the RSA key exchange
// AES-GCM and AES-CBC suites (Go 1.22 and later leave RSA key exchange out of the defaults; a list
// set here keeps it). No ChaCha20: Schannel never negotiates it. No ECDSA suites: the certificate
// is RSA. shortcut: Schannel's CBC SHA-256/SHA-384 suites are left out; Go's server lacks most of them.
var rdpSuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
}

// rdpTLS is RDP's TLS config for a host's certificate: TLS 1.0 to 1.2, as Schannel on Windows Server
// 2019 takes. Every RDP path uses it (the listener, SSH tunnels, the self-test); the other TLS
// listeners keep TLS 1.2 as their minimum.
func rdpTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: rdpSuites}
}

func (s *Server) rdpConn(c net.Conn, cfg *tls.Config) {
	cfg = cfg.Clone() // every caller's (the listener, ssh tunnels, the self-test) keeps the hello and answers as Schannel
	cfg.GetConfigForClient = s.helloCapture
	if cfg.CurvePreferences == nil {
		cfg.CurvePreferences = notGoCurves
	}
	ip := remoteIP(c)
	a, _ := s.T.Resolve(nil, "rdp|"+ip)
	c.SetDeadline(time.Now().Add(rawIdle))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 3 {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if n < 4 || n > 4096 {
		return
	}
	msg := make([]byte, n)
	copy(msg, hdr[:])
	if _, err := io.ReadFull(c, msg[4:]); err != nil {
		return
	}
	p, ok := s.parse("x224", msg)
	if !ok || p.X224 == nil {
		return
	}
	cookie, _ := strings.CutPrefix(p.X224.Cookie, "mstshash=")
	s.logon(a, "rdp", ip, map[string]any{"event": "connect", "cookie": truncate(cookie, 256), "protocols": p.X224.Protocols}, nil)
	x := p.X224
	out, nla := proto.ConnectionConfirm(x)
	if _, err := c.Write(out); err != nil || !nla {
		return
	}
	tc, hc, err := s.tlsHandshake(c, cfg, "rdp", 0) // c's deadline (rawIdle) bounds it
	// track lane: the tls and tls_failed steps both link clusters
	s.rdpSignal(a, ip, cookie, x.Protocols, hc.ja4())
	if err != nil {
		s.tlsFailed("rdp", hc, err, a)
		return
	}
	ja4 := hc.ja4()
	st := tc.ConnectionState()
	tev := map[string]any{"adversary": s.T.Root(a).ID, "service": "rdp", "ip": ip, "event": "tls",
		"tls_version": fmt.Sprintf("%04x", st.Version), "cipher": tls.CipherSuiteName(st.CipherSuite)}
	if h := hc.hello.Load(); h != nil {
		h.fields(tev)
	}
	s.Tel.Log("listener", tev) // not logon: no cloud record, no stage change
	// closed records a connection that ends before its logon (phase closed): after which step, why,
	// and when. Like tls and negotiate, it changes no stage.
	after := "tls"
	closed := func(reason string) {
		s.Tel.Log("listener", map[string]any{"adversary": s.T.Root(a).ID, "service": "rdp", "ip": ip, "event": "closed", "after": after,
			"reason": reason, "dur_ms": time.Since(hc.start).Milliseconds(), "ja4": ja4})
	}
	var ch [8]byte
	for i := 0; i < 8; i++ {
		tc.SetDeadline(time.Now().Add(rawIdle))
		msg, err := readDER(tc)
		if err != nil {
			closed(rdpEndReason(err))
			return
		}
		p, ok := s.parse("credssp", msg)
		if !ok || p.TS == nil {
			closed("bad_message")
			return
		}
		ts := p.TS
		if ts.NTLM == nil && ts.KDC != nil && ts.KDC.HasAPReq {
			s.rdpKerberos(a, ip, tc, ts, x, cfg.Certificates[0].Certificate[0])
			return
		}
		if ts.NTLM == nil {
			closed("unsupported")
			return
		}
		wrap := func(tok []byte) []byte {
			if ts.SPNEGO {
				return proto.NegResp(1, tok)
			}
			return tok
		}
		switch ts.NTLM.Type {
		case 1:
			ch = challenge()
			tc.Write(proto.TSChallenge(ts.Version, wrap(proto.Challenge(ts.NTLM.Flags, ch, s.names(), time.Now()))))
			after = "negotiate"
			s.Tel.Log("listener", map[string]any{"adversary": s.T.Root(a).ID, "service": "rdp", "ip": ip, "event": "negotiate", "ja4": ja4,
				"credssp": ts.Version, "spnego": ts.SPNEGO, "ntlm_flags": fmt.Sprintf("%08x", ts.NTLM.Flags)})
		case 3:
			res := s.ntlmCheck(a, ts.NTLM, ch)
			crack := s.ntlmRecover(ip, ts.NTLM, ch, res) // telemetry only: the logon's outcome stays res
			fields := map[string]any{"event": "logon", "user": ts.NTLM.User, "domain": ts.NTLM.Domain, "workstation": ts.NTLM.Workstation, "ja4": ja4}
			crack.fields(fields)
			held := s.pauseLog(a, fields) // the events come after the hold, also when the session is over its budget: every password is logged
			s.logon(a, "rdp", ip, fields, &res)
			if crack.found() {
				s.rdpCredTried(a, ts.NTLM, crack, res.ok, ja4)
			}
			if !held {
				return
			}
			if !res.ok {
				if ts.Version >= 3 {
					// Older clients get a TLS access_denied alert from Windows; Go's TLS cannot
					// send one, so they see the connection close instead.
					tc.Write(proto.TSError(ts.Version, proto.StatusLogonFailure))
				}
				return
			}
			n := proto.NewNTLMSeal(res.key, ts.NTLM.Flags)
			seal := &ldapSeal{open: func(b []byte) ([]byte, bool) {
				if len(b) < 16 {
					return nil, false
				}
				return n.Unseal(b[:16], b[16:])
			}, wrap: func(p []byte) []byte {
				sig, d := n.Seal(p)
				return append(sig, d...)
			}}
			s.rdpSession(a, ip, tc, ts, res, seal, x, cfg.Certificates[0].Certificate[0])
			return
		default:
			closed("bad_message")
			return
		}
	}
	closed("too_many")
}

// rdpEndReason is why a CredSSP read failed: the client closed (eof), went quiet (timeout) or reset
// the connection, or sent what is not a TSRequest (bad_message).
func rdpEndReason(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	}
	return "bad_message"
}

// rdpSession carries a verified NLA logon on: the CredSSP key binding and credentials, early user
// authorization, then the MCS connection up to the Client Info PDU. It ends as a server whose RD
// licensing grace period has run out does: clients report that no license server is available.
// No desktop is drawn (open question 18): the logon and its credentials are what the listener is for.
// rdpKerberos takes a CredSSP Kerberos logon: a termsrv (or host) ticket for a world Windows host
// in the first TSRequest, the AP-REP back, then the key binding sealed with the context.
func (s *Server) rdpKerberos(a *Adversary, ip string, tc *tls.Conn, ts *proto.TSRequest, x *proto.X224, certDER []byte) {
	k := s.krbAccept(a, ts.KDC)
	fields := map[string]any{"event": "logon", "mech": "kerberos", "spn": strings.Join(ts.KDC.TicketSName, "/"), "ja4": connJA4(tc)}
	if !s.pauseLog(a, fields) {
		return
	}
	s.logon(a, "rdp", ip, fields, &k.res)
	if !k.res.ok {
		if ts.Version >= 3 {
			tc.Write(proto.TSError(ts.Version, proto.StatusLogonFailure))
		}
		return
	}
	tok := proto.GSSAPRep(k.apRep)
	if ts.KDC.APMech != nil {
		tok = proto.NegKrbDone(ts.KDC.APMech, k.apRep)
	}
	tc.Write(proto.TSChallenge(ts.Version, tok))
	tc.SetDeadline(time.Now().Add(rawIdle))
	msg, err := readDER(tc)
	if err != nil {
		return
	}
	p, ok := s.parse("credssp", msg)
	if !ok || p.TS == nil {
		return
	}
	p.TS.Version = ts.Version
	w := proto.NewKrbWrap(k.etype, k.key, k.seq)
	s.rdpSession(a, ip, tc, p.TS, k.res, &ldapSeal{open: func(b []byte) ([]byte, bool) { return w.Unseal(b, nil) }, wrap: w.Wrap}, x, certDER)
}

func (s *Server) rdpSession(a *Adversary, ip string, tc *tls.Conn, ts *proto.TSRequest, res authResult, seal *ldapSeal, x *proto.X224, certDER []byte) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil || len(ts.PubKeyAuth) < 16 {
		return
	}
	var spki struct {
		Algo asn1.RawValue
		Key  asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return
	}
	pub := spki.Key.Bytes
	bind := func(magic string) []byte {
		h := sha256.Sum256(append(append([]byte(magic+" Binding Hash\x00"), ts.Nonce...), pub...))
		return h[:]
	}
	plain, ok := seal.open(ts.PubKeyAuth)
	want, reply := pub, append([]byte{pub[0] + 1}, pub[1:]...)
	if ts.Version >= 5 {
		want, reply = bind("CredSSP Client-To-Server"), bind("CredSSP Server-To-Client")
	}
	if !ok || !bytes.Equal(plain, want) { // another TLS key: a relay or interception in between
		s.Tel.Log("listener", map[string]any{"adversary": s.T.Root(a).ID, "service": "rdp", "ip": ip, "event": "credssp_binding_mismatch", "user": res.user.Name, "ja4": connJA4(tc)})
		return
	}
	tc.Write(proto.TSPubKey(ts.Version, seal.wrap(reply)))
	tc.SetDeadline(time.Now().Add(rawIdle))
	msg, err := readDER(tc)
	if err != nil {
		return
	}
	p, ok := s.parse("credssp", msg)
	if !ok || p.TS == nil || len(p.TS.AuthInfo) < 16 {
		return
	}
	if plain, ok = seal.open(p.TS.AuthInfo); !ok {
		return
	}
	cp, ok := s.parse("tscreds", plain)
	if !ok || cp.TSCreds == nil {
		return
	}
	ja4 := connJA4(tc)
	s.rdpCreds(a, ip, "credssp_creds", ja4, cp.TSCreds.Type, cp.TSCreds.Domain, cp.TSCreds.User, cp.TSCreds.Password)
	_, _, admin, e := s.winRunView(s.T.Root(a), s.P.world.Web.Host).Share("ADMIN$", res.user.Logon())
	if x.Protocols&8 != 0 { // Early User Authorization Result: Administrators and Remote Desktop Users only
		if !s.pause(a) {
			return
		}
		// Administrators only: the persona puts no one in Remote Desktop Users.
		if e != 0 || !admin {
			tc.Write([]byte{5, 0, 0, 0})
			return
		}
		tc.Write([]byte{0, 0, 0, 0})
	}
	for i := 0; i < 64; i++ {
		tc.SetDeadline(time.Now().Add(rawIdle))
		msg, err := readTPKT(tc)
		if err != nil {
			return
		}
		p, ok := s.parse("mcs", msg)
		if !ok || p.MCS == nil {
			return
		}
		switch m := p.MCS; m.Kind {
		case "connect":
			tc.Write(proto.MCSConnectResponse(m.Channels, x.Protocols))
		case "attach":
			tc.Write(proto.MCSAttachUserConfirm())
		case "join":
			tc.Write(proto.MCSChannelJoinConfirm(m.Channel))
		case "info":
			s.rdpCreds(a, ip, "client_info", ja4, 1, m.Domain, m.User, m.Password)
			if !s.rdpSessionRecord(a, res.user.Name, ja4) {
				return
			}
			code := uint32(0x101) // ERRINFO_LICENSE_NO_LICENSE_SERVER
			if e != 0 || !admin {
				code = 9 // ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES: no right to log on through Remote Desktop Services
			}
			tc.Write(append(proto.RDPSetErrorInfo(code), proto.MCSDisconnect()...))
			return
		case "disconnect":
			return
		}
	}
}

// rdpSessionRecord holds the reply to a Client Info PDU, then logs the session's cloud record with
// the hold (delay_ms) and the client's fingerprint (fp). The record comes also when the session is
// over its budget; false says it is.
func (s *Server) rdpSessionRecord(a *Adversary, user, ja4 string) bool {
	f := map[string]any{"ja4": ja4}
	held := s.pauseLog(a, f)
	s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "lateral", Principal: user, Call: "rdp session"}}, nil, cloudFields(f))
	return held
}

// rdpCreds logs credentials an RDP client sent after logging on (CredSSP's TSCredentials or the
// Client Info PDU): names and the password as sent, the password checked against issued passwords.
// ja4 is the TLS connection's client fingerprint.
func (s *Server) rdpCreds(a *Adversary, ip, event, ja4 string, typ int64, domain, user, pw string) {
	ev := map[string]any{"adversary": s.T.Root(a).ID, "service": "rdp", "ip": ip, "event": event, "cred_type": typ,
		"user": truncate(user, 256), "domain": truncate(domain, 256)}
	if ja4 != "" {
		ev["ja4"] = ja4
	}
	if pw != "" {
		ev["password"], ev["ok"] = clean(pw, credMax), s.check(a, user, func(p string) bool { return p == pw }).ok
	} else if typ == 1 {
		ev["restricted_admin"] = true // empty credentials: the logon's own token is used, nothing delegated
	}
	s.Tel.Log("listener", ev)
}

// readTPKT reads one TPKT-framed message of at most proto.MaxMsg bytes.
func readTPKT(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if h[0] != 3 || n < 4 || n > proto.MaxMsg {
		return nil, errors.New("tpkt")
	}
	b := make([]byte, n)
	copy(b, h[:])
	_, err := io.ReadFull(r, b[4:])
	return b, err
}

// readDER reads one DER element (a CredSSP TSRequest) of at most proto.MaxMsg bytes.
func readDER(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	head, n := h[:], int(h[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 {
			return nil, errors.New("der length")
		}
		ext := make([]byte, k)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range ext {
			n = n<<8 | int(b)
		}
		head = append(head, ext...)
	}
	if n > proto.MaxMsg {
		return nil, errors.New("der too long")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// ---- WinRM (HTTP pipeline) ----

var soapDenied = `<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action><a:MessageID>uuid:%s</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">Access is denied. </s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="5" Machine="%s"><f:Message>Access is denied. </f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`

// winrm answers WS-Management: Negotiate (NTLM) logons are checked like the other listeners;
// Basic and Kerberos are refused as on a default Windows Server 2019. A local administrator of the
// web host gets a cmd shell (WinRS) over NTLM-sealed messages; anyone else WinRM's access-denied fault.
func (s *Server) winrm(m *Module, a *Adversary, r *http.Request) *Response {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	hdr := func(extra ...string) http.Header {
		h := http.Header{"Server": {"Microsoft-HTTPAPI/2.0"}}
		if extra != nil {
			h["Www-Authenticate"] = extra
		}
		return h
	}
	deny := func() *Response {
		return &Response{Status: 401, Header: hdr("Negotiate", "Kerberos"), trigger: m.trigger("probe"), mod: m}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil || r.Method != http.MethodPost {
		return deny()
	}
	// The logon events carry the request's ua and fp; the reply's hold comes after them, so they have
	// no delay_ms (the request event has it).
	// shortcut: their cloud records too. Logged after the hold, a record would follow the request
	// event, and the activity view would count it as a second action (Action.repeatedBy).
	ua, fp := truncate(r.UserAgent(), 512), s.reqFP(r)
	logon := func(fields map[string]any, res *authResult) {
		fields["ua"], fields["fp"] = ua, fp
		s.logon(a, "winrm", ip, fields, res)
	}
	auth := r.Header.Get("Authorization")
	scheme, tok, _ := strings.Cut(auth, " ")
	if auth == "" {
		if v, ok := s.winrmS.Load(r.RemoteAddr); ok { // a logged-on connection: NTLM is per connection
			return s.winrmCall(m, a, r, v.(*winrmSess), body)
		}
	}
	if !strings.EqualFold(scheme, "Negotiate") && !strings.EqualFold(scheme, "Kerberos") {
		fields := map[string]any{"event": "request", "scheme": truncate(scheme, 32)}
		var res *authResult
		if user, pw, ok := r.BasicAuth(); ok { // Basic, which the listener does not take: its password in clear all the same
			fields["user"], fields["password"] = clean(user, credMax), clean(pw, credMax)
			if user != "" { // a refused password for a named user is a guess (ad.fail)
				res = &authResult{reason: "bad_password"}
			}
		}
		logon(fields, res)
		return deny()
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tok))
	if err != nil || len(raw) > proto.MaxMsg {
		return deny()
	}
	p, ok := s.parse("ntlm", raw)
	if ok && p.NTLM == nil && p.KDC != nil && p.KDC.HasAPReq {
		k := s.krbAccept(a, p.KDC)
		logon(map[string]any{"event": "logon", "mech": "kerberos", "spn": strings.Join(p.KDC.TicketSName, "/")}, &k.res)
		if !k.res.ok {
			return deny()
		}
		var h http.Header
		if p.KDC.APMutual {
			tok := proto.GSSAPRep(k.apRep)
			if p.KDC.APMech != nil {
				tok = proto.NegKrbDone(p.KDC.APMech, k.apRep)
			}
			h = hdr(scheme + " " + base64.StdEncoding.EncodeToString(tok))
		}
		return s.winrmLogon(m, a, r, body, k.res.user, k.host, proto.NewKrbWrap(k.etype, k.key, k.seq), strings.EqualFold(scheme, "Kerberos"), h)
	}
	if !ok || p.NTLM == nil {
		logon(map[string]any{"event": "logon", "mech": "other"}, &authResult{reason: "unsupported"})
		return deny()
	}
	spnego := len(raw) > 0 && (raw[0] == 0x60 || raw[0] == 0xa1)
	switch p.NTLM.Type {
	case 1:
		ch := challenge()
		s.ntlmCh.Store(r.RemoteAddr, winrmPending{ch, p.MechTypes})
		t := proto.Challenge(p.NTLM.Flags, ch, s.names(), time.Now())
		if spnego {
			t = proto.NegResp(1, t)
		}
		return &Response{Status: 401, Header: hdr("Negotiate " + base64.StdEncoding.EncodeToString(t)), trigger: m.trigger("probe"), mod: m}
	case 3:
		v, ok := s.ntlmCh.LoadAndDelete(r.RemoteAddr)
		if !ok {
			return deny()
		}
		pend := v.(winrmPending)
		res := s.ntlmCheck(a, p.NTLM, pend.ch)
		logon(map[string]any{"event": "logon", "user": p.NTLM.User, "domain": p.NTLM.Domain, "workstation": p.NTLM.Workstation}, &res)
		if !res.ok {
			return deny()
		}
		var h http.Header
		if spnego {
			var mic []byte
			if pend.mechs != nil {
				mic = proto.ServerSign(res.key, p.NTLM.Flags, 0, pend.mechs)
			}
			h = hdr("Negotiate " + base64.StdEncoding.EncodeToString(proto.NegDone(mic)))
		}
		if len(res.key) != 16 {
			return deny()
		}
		host := s.P.world.Web.Host
		if f := fwdHost(r); f != "" { // reached through an SSH forward
			host = f
		}
		seal := proto.NewNTLMSeal(res.key, p.NTLM.Flags)
		if spnego && pend.mechs != nil {
			seal.AfterMIC()
		}
		return s.winrmLogon(m, a, r, body, res.user, host, seal, false, h)
	}
	return deny()
}

// winrmLogon starts a WinRM session for a verified logon on host: an administrator gets the
// shells, anyone else WinRM's access-denied fault, unencrypted as Windows sends it.
func (s *Server) winrmLogon(m *Module, a *Adversary, r *http.Request, body []byte, user *winshell.DomainUser, host string, seal winrmSealer, krb bool, h http.Header) *Response {
	if h == nil {
		h = http.Header{}
	}
	h.Set("Server", "Microsoft-HTTPAPI/2.0")
	view, _, admin, e := s.winRunView(s.T.Root(a), host).Share("ADMIN$", user.Logon())
	if e != 0 || !admin {
		// not in Administrators or Remote Management Users
		machine := s.names().DNSComputer
		if host != s.P.world.Web.Host { // a Kerberos logon for another host: the domain is there
			machine = host + "." + s.P.world.AD.DNS
		}
		body := fmt.Appendf(nil, soapDenied, guid(), strings.ToLower(machine))
		h.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		return &Response{Status: 500, Header: h, Body: body, trigger: m.trigger("lateral"), mod: m}
	}
	home := `C:\Users\` + user.Name // Windows makes the profile at a first logon
	if _, _, ok := view.Stat(home); !ok {
		now := time.Now().Unix()
		prof := map[string]shell.Change{}
		for _, d := range []string{"", `\Desktop`, `\Documents`, `\Downloads`, `\AppData\Local\Temp`, `\AppData\Roaming`} {
			prof[home+d] = shell.Change{Dir: true, Mtime: now}
		}
		s.ov(s.T.Root(a)).PutFiles(host, prof)
	}
	sess := &winrmSess{user: user, host: host, view: view, seal: seal, krb: krb, shells: map[string]bool{}, cmds: map[string]winshell.Out{},
		ps: map[string]*psShell{}, psOut: map[string][][]byte{}}
	s.winrmS.Store(r.RemoteAddr, sess)
	if len(body) > 0 {
		out := s.winrmCall(m, a, r, sess, body)
		maps.Copy(out.Header, h)
		return out
	}
	return &Response{Status: 200, Header: h, trigger: m.trigger("lateral"), mod: m}
}

// winrmSealer seals a session's messages: NTLM or a Kerberos wrap token.
type winrmSealer interface {
	Unseal(sig, data []byte) ([]byte, bool)
	Seal(plain []byte) (sig, data []byte)
}

type winrmPending struct {
	ch    [8]byte
	mechs []byte
}

// winrmSess is a WinRM connection logged on as a local administrator.
type winrmSess struct {
	mu     sync.Mutex // NTLM sealing is a stream: one message at a time
	user   *winshell.DomainUser
	host   string // the world host the logon was for
	view   *winshell.Host
	seal   winrmSealer
	krb    bool // logged on with the Kerberos scheme: replies name HTTP-Kerberos-session-encrypted
	shells map[string]bool
	cmds   map[string]winshell.Out // finished commands waiting for Receive
	ps     map[string]*psShell     // PowerShell shells (runspace pools) by shell id
	psOut  map[string][][]byte     // finished pipelines' PSRP fragments by command id
	took   float64                 // seconds the commands this request ran would have taken, added to its reply
}

// psShell is a PowerShell runspace pool: its id, the replies its Receive has yet to take, the next fragment object id.
type psShell struct {
	rpid    [16]byte
	cwd     string // the runspace's location, kept between pipelines
	pending [][]byte
	obj     uint64
	partial map[string][]byte // command id -> fragments of a pipeline its Send requests finish
}

const psPartialMax = 8 << 20 // one unfinished pipeline message, bounded

// psRun runs a shell's CREATE_PIPELINE messages and keeps their output for the command's Receive.
func (s *Server) psRun(r *http.Request, a *Adversary, sess *winrmSess, sh *psShell, id string, msgs []proto.PSMessage) {
	for _, msg := range msgs {
		if msg.Type != proto.PSCreatePipeline || len(sess.psOut) >= 64 {
			continue
		}
		o := s.winrmExec(r, a, sess, psScript(msg.Cmds), sh.cwd)
		if o.Cwd != "" {
			sh.cwd = o.Cwd
		}
		var frags [][]byte
		for _, l := range strings.Split(strings.TrimSuffix(o.Stdout+o.Stderr, "\r\n"), "\r\n") {
			if len(frags) < 4096 && (l != "" || o.Stdout+o.Stderr != "") {
				sh.obj++
				frags = append(frags, proto.PSFragments(sh.obj, proto.PSPipelineOutput, sh.rpid, msg.PID, proto.PSString(l)))
			}
		}
		sh.obj++
		sess.psOut[id] = append(frags, proto.PSFragments(sh.obj, proto.PSPipelineState, sh.rpid, msg.PID, proto.PSCompletedXML))
	}
}

// winrmCall answers one sealed WS-Management request of a logged-on connection.
func (s *Server) winrmCall(m *Module, a *Adversary, r *http.Request, sess *winrmSess, body []byte) *Response {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	a = s.T.Root(a)
	h := http.Header{"Server": {"Microsoft-HTTPAPI/2.0"}}
	sig, data, ok := proto.OpenSealed(body)
	if !ok {
		return &Response{Status: 400, Header: h, trigger: m.trigger("probe"), mod: m} // AllowUnencrypted is false
	}
	plain, ok := sess.seal.Unseal(sig, data)
	if !ok {
		return &Response{Status: 400, Header: h, trigger: m.trigger("probe"), mod: m}
	}
	p, ok := s.parse("wsman", plain)
	if !ok || p.WSMan == nil {
		return &Response{Status: 400, Header: h, trigger: m.trigger("probe"), mod: m}
	}
	w := p.WSMan
	status, action, reply := 200, "", ""
	fault := func() {
		status = 500
	}
	ps := w.ResourceURI == proto.WSShellPS
	switch {
	case w.ResourceURI != proto.WSShellCmd && !ps:
		fault()
	case w.Action == proto.WSCreate:
		id := guid()
		if ps {
			if len(w.PSRP) == 0 {
				fault()
				break
			}
			if g := strings.ToUpper(w.ShellID); len(g) == 36 && !hasKey(sess.shells, g) {
				id = g // PowerShell shells keep the client's id: the runspace pool's
			}
			sh := &psShell{rpid: w.PSRP[0].RPID, cwd: `C:\Users\` + sess.user.Name + `\Documents`}
			for _, m := range []struct {
				t   uint32
				xml string
			}{{proto.PSSessionCapability, proto.PSCapabilityXML}, {proto.PSAppPrivateData, proto.PSPrivateXML}, {proto.PSRunspacePoolState, proto.PSOpenedXML}} {
				sh.obj++
				sh.pending = append(sh.pending, proto.PSFragments(sh.obj, m.t, sh.rpid, [16]byte{}, m.xml))
			}
			sess.ps[id] = sh
		}
		sess.shells[id] = len(sess.shells) < 16 // past the cap a shell is listed but refuses commands
		action, reply = proto.WSCreate+"Response", proto.WSShellCreated(w.ResourceURI, id, "http://"+r.Host+"/wsman", s.logonDomain(sess.user)+`\`+sess.user.Name, clientIP(r))
	case !sess.shells[w.ShellID] || ps != (sess.ps[w.ShellID] != nil):
		fault()
	case ps && w.Action == proto.WSCommand:
		sh := sess.ps[w.ShellID]
		id := strings.ToUpper(w.CommandID)
		if len(id) != 36 {
			id = guid()
		}
		s.psRun(r, a, sess, sh, id, w.PSRP)
		if w.Partial != nil && len(w.Partial) <= psPartialMax {
			if sh.partial == nil {
				sh.partial = map[string][]byte{}
			}
			sh.partial[id] = w.Partial
		}
		action, reply = proto.WSCommand+"Response", "<rsp:CommandResponse><rsp:CommandId>"+id+"</rsp:CommandId></rsp:CommandResponse>"
	case ps && w.Action == proto.WSSend:
		sh, id := sess.ps[w.ShellID], strings.ToUpper(w.CommandID)
		prev, ok := sh.partial[id]
		if !ok {
			fault()
			break
		}
		msgs, rest := proto.PSRPMore(prev, w.Stdin)
		delete(sh.partial, id)
		if rest != nil && len(rest) <= psPartialMax {
			sh.partial[id] = rest
		}
		s.psRun(r, a, sess, sh, id, msgs)
		action, reply = proto.WSSend+"Response", "<rsp:SendResponse/>"
	case ps && w.Action == proto.WSReceive:
		var frags [][]byte
		if w.CommandID == "" {
			frags, sess.ps[w.ShellID].pending = sess.ps[w.ShellID].pending, nil
		} else {
			frags = sess.psOut[strings.ToUpper(w.CommandID)]
			delete(sess.psOut, strings.ToUpper(w.CommandID))
		}
		action, reply = proto.WSReceive+"Response", proto.WSStreams(w.CommandID, frags)
	case w.Action == proto.WSCommand:
		line := strings.TrimSpace(w.Command + " " + strings.Join(w.Arguments, " "))
		id := guid()
		if len(sess.cmds) < 64 {
			sess.cmds[id] = s.winrmExec(r, a, sess, line, "")
		}
		action, reply = proto.WSCommand+"Response", "<rsp:CommandResponse><rsp:CommandId>"+id+"</rsp:CommandId></rsp:CommandResponse>"
	case w.Action == proto.WSReceive:
		o, rest, more := receivePart(sess.cmds[w.CommandID])
		delete(sess.cmds, w.CommandID)
		if more {
			sess.cmds[w.CommandID] = rest
		}
		action, reply = proto.WSReceive+"Response", proto.WSReceived(w.CommandID, o.Stdout, o.Stderr, o.Exit, !more)
	case w.Action == proto.WSSignal:
		action, reply = proto.WSSignal+"Response", "<rsp:SignalResponse/>"
	case w.Action == proto.WSDelete:
		delete(sess.shells, w.ShellID)
		delete(sess.ps, w.ShellID)
		action = proto.WSDelete + "Response"
	default:
		fault()
	}
	msg := fmt.Appendf(nil, soapDenied, guid(), strings.ToLower(s.names().DNSComputer))
	if status == 200 {
		msg = proto.WSEnvelope(w, action, guid(), reply)
	}
	seal, enc := sess.seal.Seal(msg)
	resp := &Response{Status: status, Header: h, Body: proto.SealBody(seal, enc, len(msg)), trigger: m.trigger("lateral"), mod: m}
	if sess.krb {
		h.Set("Content-Type", proto.KrbSealedType)
		resp.Body = proto.SealBodyAs("application/HTTP-Kerberos-session-encrypted", seal, enc, len(msg))
	} else {
		h.Set("Content-Type", proto.SealedType)
	}
	resp.sleep, sess.took = shell.SleepHold(sess.took), 0 // the core scheduler caps the reply at DMax
	return resp
}

func clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

// gemExit is the exit-code check the Ruby winrm gem (evil-winrm) appends to each script.
var gemExit = regexp.MustCompile(`\s*if \(!\$\?\) \{ if\(\$LASTEXITCODE\) \{ exit \$LASTEXITCODE \} else \{ exit 1 \} \}\s*$`)

func hasKey[V any](m map[string]V, k string) bool { _, ok := m[k]; return ok }

// receiveMax is the most output one Receive carries: in base64 it fills WinRM's default 500 KB
// envelope (MaxEnvelopeSizekb). The client asks again for the rest.
const receiveMax = 368 << 10

// receivePart is what of a finished command's output the next Receive carries, and what is left.
func receivePart(o winshell.Out) (part, rest winshell.Out, more bool) {
	n := min(len(o.Stdout), receiveMax)
	m := min(len(o.Stderr), receiveMax-n)
	part, rest = o, o
	part.Stdout, part.Stderr, rest.Stdout, rest.Stderr = o.Stdout[:n], o.Stderr[:m], o.Stdout[n:], o.Stderr[m:]
	return part, rest, rest.Stdout != "" || rest.Stderr != ""
}

// psScript is a PSRP pipeline as one PowerShell line; the Out-String a client appends to get text is dropped.
func psScript(cmds []proto.PSCmd) string {
	var parts []string
	for _, c := range cmds {
		if c.Script {
			parts = append(parts, c.Cmd)
			continue
		}
		if strings.EqualFold(c.Cmd, "Out-String") || strings.EqualFold(c.Cmd, "Out-Default") {
			continue
		}
		if strings.EqualFold(c.Cmd, "Invoke-Expression") || strings.EqualFold(c.Cmd, "iex") { // pypsrp's execute_ps, every evil-winrm line
			script := ""
			for _, a := range c.Args { // -Command and its value may come as one argument or as a name, then a value
				if a[0] != "" && !strings.EqualFold(a[0], "Command") {
					script = ""
					break
				}
				if a[1] != "" {
					script = a[1]
				}
			}
			if script != "" {
				parts = append(parts, gemExit.ReplaceAllString(script, ""))
				continue
			}
		}
		p := c.Cmd
		for _, a := range c.Args {
			if a[0] != "" {
				p += " -" + a[0]
			}
			if a[1] != "" && !(a[0] != "" && strings.EqualFold(a[1], "true")) { // a switch
				p += " '" + strings.ReplaceAll(a[1], "'", "''") + "'"
			}
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " | ")
}

// winrmExec runs a command line in the sandboxed Windows engine as the logged-on administrator, from
// the profile folder; with psCwd set, line is a PowerShell script run from that folder.
func (s *Server) winrmExec(r *http.Request, a *Adversary, sess *winrmSess, line, psCwd string) winshell.Out {
	exec, cwd := line, `C:\Users\`+sess.user.Name
	if psCwd != "" {
		cwd = psCwd // the script runs as a powershell.exe line (one engine path for PowerShell), so EDR events show powershell.exe under wsmprovhost
		u := utf16.Encode([]rune(line))
		b := make([]byte, 2*len(u))
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[2*i:], c)
		}
		exec = "powershell -NoProfile -EncodedCommand " + base64.StdEncoding.EncodeToString(b)
	}
	host := sess.host
	peer, port := r.RemoteAddr, 5985
	if fwdHost(r) != "" {
		peer = "" // through an SSH forward: no connection row (shellConn)
	}
	if r.TLS != nil {
		port = 5986
	}
	var view *winshell.Host // the logged-on user's view: the model answers as that user, not the app pool
	run := func() (winshell.Response, bool) {
		var res winshell.Response
		if s.Pool == nil {
			return res, false
		}
		v, _, _, e := s.winRunView(a, host).Share("ADMIN$", sess.user.Logon()) // the session's latest writes
		if e != 0 {
			v = sess.view
		}
		if _, isDir, ok := v.Stat(cwd); ok && isDir {
			v.Cwd = cwd
		}
		v.Conn = s.shellConn(host, port, peer)             // netstat lists the WinRM connection itself
		v.Answers = s.winAnswers(a, host, v.Users[0].Name) // the logged-on account's model answers, not the app pool's
		view = v
		if err := s.Pool.Call("winexec", winshell.ExecRequest{Host: v, Line: exec, Tools: s.tools()}, &res); err != nil {
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "winexec", "err": err.Error()})
			return res, false
		}
		return res, true
	}
	res, ok := run()
	if !ok {
		return winshell.Out{Stderr: "The service is unavailable.\r\n", Exit: 1}
	}
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, host, s.P.world.WinHost(host).Addr, res.Fetch) {
		if again, ok := run(); ok {
			res = again
		}
	}
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, host, res.Uncovered, winModelOf(view)) {
		if again, ok := run(); ok {
			res = again
		}
	}
	s.ov(a).PutFiles(host, res.Changes)
	s.payloads(a, host, "windows", res.Changes, res.Runs)
	s.winResultsHTTP(r, a, host, &res.Out)
	s.Tel.Log("winrm_command", map[string]any{"adversary": a.ID, "host": strings.ToLower(host), "user": sess.user.Name, "cmdline": truncate(line, 4096), "exit": res.Exit,
		"targets": res.Targets, "uncovered": logUnits(res.Uncovered), "class": res.Class, "files_written": slices.Sorted(maps.Keys(res.Changes)), "out_bytes": len(res.Stdout) + len(res.Stderr),
		replyKey: outReply(res.Stdout, res.Stderr, res.Exit)})
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	sess.took += res.Sleep
	s.T.Reveal(a, []byte(res.Stdout), []byte(res.Stderr)) // the reply is sealed and base64: its secrets show only here
	return res.Out
}

func guid() string {
	b := make([]byte, 16)
	rand.Read(b)
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))
}
