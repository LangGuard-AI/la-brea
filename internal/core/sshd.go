package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// sshIdle ends an SSH connection nobody types into; interactive sessions get longer than raw listeners.
const sshIdle = 10 * time.Minute

// ServeSSH serves OpenSSH logins as host, a world or generated Linux host. A login needs a
// password issued for ssh:user@host, or an uncommon guess for an account the host has (the guess
// policy, guess.go); its shell is the sandboxed Linux engine, line by line, with the model for what
// the engine does not cover.
func (s *Server) ServeSSH(ln net.Listener, host string) error {
	if s.P.world.Host(host) == nil && s.P.world.MazeLinux(host) == nil {
		return fmt.Errorf("ssh: no Linux host %q in the world", host)
	}
	keys, err := s.sshHostKeys(host)
	if err != nil {
		return err
	}
	return serve(ln, func(c net.Conn) { s.sshConn(&idleConn{c}, host, keys) })
}

// What OpenSSH 8.9p1 (Ubuntu 22.04) offers, in its order, less what x/crypto lacks
// (sntrup761x25519-sha512@openssh.com, diffie-hellman-group18-sha512, the umac MACs,
// hmac-sha1-etm@openssh.com, zlib@openssh.com). x/crypto adds kex-strict-s-v00@openssh.com itself.
var (
	sshKex = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256"}
	sshCiphers = []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}
	sshMACs    = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
)

// idleConn pushes the deadline back on every read: an idle session ends, a busy one does not.
type idleConn struct{ net.Conn }

func (c *idleConn) Read(b []byte) (int, error) {
	c.SetDeadline(time.Now().Add(sshIdle))
	return c.Conn.Read(b)
}

func (s *Server) sshConn(c net.Conn, host string, keys []ssh.Signer) {
	start := time.Now()
	c.SetDeadline(time.Now().Add(sshIdle))
	ip := remoteIP(c)
	a, _ := s.T.Resolve(nil, "ssh|"+ip)
	hostKey := strings.ToLower(host)
	_, port, _ := net.SplitHostPort(c.RemoteAddr().String())
	p, _ := strconv.Atoi(port)
	authed := false
	_, hop := c.(*fwdConn) // a connection through a forward (ssh -J, -L): a hop inside, not the front door
	// x/crypto reads the client through rec (sshpeek.go); hop and slots look at c itself.
	rec := &sshPeek{Conn: c}
	// LoginGraceTime: the clock runs while the connection waits for its client, and stops for the
	// tarpit's own holds (each auth callback below), so a slow failed-login delay costs no captures.
	grace := newGraceClock(sshGrace, func() { c.Close() })
	noneSeen, tries := false, 0
	check := func(m ssh.ConnMetadata, pw string) bool {
		user := m.User()
		authed = true
		key := user + "@" + hostKey
		issued := func() bool { return s.T.CheckIssued(a, "ssh", key, pw) }
		var ok, guessed bool
		if hop { // a hop takes what the session found, or the password it logged on to the account with
			ok = pw != "" && (issued() || s.T.Pinned(a, "ssh", key, pw))
		} else {
			ok, guessed = s.passwordLogon(a, "ssh", key, user, pw, s.sshAccount(host, user), issued)
		}
		if !ok {
			s.tried(hostKey, shell.AuthTry{At: time.Now().Unix(), IP: ip, Port: p, User: user})
		}
		ev := credEvent(s.T.Root(a).ID, "ssh", user, pw, ok)
		ev["host"] = hostKey
		if guessed {
			ev["guessed"] = true
		}
		ev["client"] = clean(string(m.ClientVersion()), sshIdentMax)
		sshClientFields(ev, rec.State())
		hpCheck := s.honeypotCheck(ip, user, pw, ok)
		if hpCheck {
			ev["honeypot_check"] = true
		}
		s.Tel.Log("cred_tried", ev)
		if hpCheck { // the check itself is a sandbox check; its failed-login delay follows
			s.T.Advance(a, s.sshTrigger(a, "ssh.sandbox"))
		}
		switch {
		case guessed:
			s.T.Advance(a, s.sshTrigger(a, "ssh.guessed"))
		case !ok: // sshd's failed-login delay, from the core scheduler, at the failure's stage
			s.hold(a, s.adPlugin().Delay, s.sshTrigger(a, "ssh.fail"), 0, 0)
		}
		return ok
	}
	attempt := func(m ssh.ConnMetadata) { // every login attempt is hostile: the address and the client's version
		id := s.T.Root(a).ID
		s.T.See("ip", ip, "ssh", id, ip, "login", "")
		s.T.See("ssh", string(m.ClientVersion()), "ssh", id, ip, "login", "")
		st := rec.State()
		if hasshRare(st.Client, st.HASSH, versionMismatch(st.Client, st.Algs)) { // a tool's own HASSH, not a library's
			s.T.See("hassh", st.HASSH, "ssh", id, ip, "login", "")
		}
		if !hop { // the ssh cluster rule: the client's HASSH (its KEXINIT came before any auth), else its version
			s.sshSignal(a, ip, string(m.ClientVersion()), st.HASSH)
		}
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
		MaxAuthTries:  6,
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			grace.pause()
			defer grace.resume()
			attempt(m)
			if check(m, string(pw)) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		// Ubuntu's sshd asks PAM's "Password: " through keyboard-interactive too (the lure
		// sshd_config says KbdInteractiveAuthentication yes).
		KeyboardInteractiveCallback: func(m ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			grace.pause()
			defer grace.resume()
			attempt(m)
			grace.resume() // the answer is the client's time
			ans, err := ask("", "", []string{"Password: "}, []bool{false})
			grace.pause()
			if err == nil && len(ans) == 1 && check(m, ans[0]) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		// Keys are offered and refused (the world's keys are not real ones), but for a key a session
		// planted in the account's authorized_keys (keypin.go). x/crypto asks here before it checks
		// the signature, and keeps the answer, so the logon is recorded and linked after the
		// handshake, never here.
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			grace.pause()
			defer grace.resume()
			attempt(m)
			fp := ssh.FingerprintSHA256(k)
			ev := map[string]any{"adversary": s.T.Root(a).ID, "service": "ssh", "ip": ip, "user": m.User(), "key": fp, "result": "publickey",
				"client": clean(string(m.ClientVersion()), sshIdentMax)}
			sshClientFields(ev, rec.State())
			s.Tel.Log("listener", ev)
			if sshdTakes(k) && s.T.KeyPinned(fp, m.User(), hostKey) { // a key too large to check is never accepted
				return &ssh.Permissions{Extensions: map[string]string{sshKeyExt: fp}}, nil
			}
			return nil, errors.New("denied")
		},
		AuthLogCallback: func(m ssh.ConnMetadata, method string, err error) { // on NewServerConn's goroutine
			if method == "none" {
				noneSeen = true
			} else {
				tries++
			}
		},
	}
	cfg.KeyExchanges, cfg.Ciphers, cfg.MACs = sshKex, sshCiphers, sshMACs
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	conn, chans, reqs, err := ssh.NewServerConn(rec, cfg)
	grace.stop()
	if err != nil {
		s.sshFailed(a, ip, rec.State(), noneSeen, tries, grace.fired.Load(), err, start)
		if !authed { // gone before a login was tried, as scanners do: auth.log's "Connection closed ... [preauth]"
			s.tried(hostKey, shell.AuthTry{At: time.Now().Unix(), IP: ip, Port: p})
		}
		return
	}
	defer conn.Close()
	user := conn.User()
	// The login: sshd's privileged and session halves and PAM's helpers take their pids now.
	lk := &sshLink{peer: c.RemoteAddr().String(), since: time.Now()}
	since := lk.since.UnixMilli()
	defer pidLogin(pidKey(s.P.world.ID, host), shell.PIDUse{At: since, N: shell.ConnPIDs(since), Logins: 1, Conn: lk.peer})()
	var key map[string]any // a planted key's logon: its signature is checked now
	if conn.Permissions != nil && conn.Permissions.Extensions[sshKeyExt] != "" {
		fp := conn.Permissions.Extensions[sshKeyExt]
		key = map[string]any{"method": "publickey", "key": fp, "key_planted": true}
		if typ, comment, planter, ok := s.T.KeyLogon(a, fp, user, hostKey); ok {
			key["key_type"] = typ
			if comment != "" {
				key["key_comment"] = comment
			}
			s.keyFiles(s.T.Root(a), planter, host)
		}
	}
	a = s.T.Root(a)
	logon := map[string]any{"adversary": a.ID, "service": "ssh", "ip": ip, "user": user, "host": hostKey, "client": string(conn.ClientVersion()), "result": "ok"}
	maps.Copy(logon, key)
	sshClientFields(logon, rec.State())
	s.T.asFields(logon, ip)
	s.Tel.Log("listener", logon)
	if s.P.world.MazeLinux(host) != nil { // a jump to a generated host: it is reached
		s.linuxResults(a, "", nil, []string{hostKey}) // the listener event placed it
	}
	depth := 0
	slots := &sshSlots{sessions: make(chan struct{}, sshMaxSessions), forwards: make(chan struct{}, sshMaxForwards), conn: c}
	if fc, ok := c.(*fwdConn); ok {
		depth = fc.depth
		if fc.slots != nil {
			slots = fc.slots
		}
	}
	go ssh.DiscardRequests(reqs) // tcpip-forward (ssh -R) is refused: it would need a way out
	// open takes a slot from slots and runs f on its own goroutine, giving the slot back when f ends.
	// A panic in f ends that channel only: serve's recover covers this goroutine, not those.
	open := func(slots chan struct{}, nc ssh.NewChannel, f func()) {
		select {
		case slots <- struct{}{}:
		default: // sshd's MaxSessions: "open failed: administratively prohibited"
			nc.Reject(ssh.Prohibited, "open failed")
			return
		}
		go func() {
			defer func() { <-slots }()
			defer func() { recover() }()
			f()
		}()
	}
	for nc := range chans {
		switch nc.ChannelType() {
		case "direct-tcpip":
			open(slots.forwards, nc, func() { s.sshForward(nc, a, host, c.RemoteAddr(), depth, slots) })
		case "session":
			open(slots.sessions, nc, func() {
				ch, creqs, err := nc.Accept()
				if err != nil {
					return
				}
				s.sshSession(ch, creqs, a, host, user, lk)
			})
		default:
			nc.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
}

// Channels one SSH connection may hold open at once: sshd's MaxSessions (10) for sessions, and a
// cap on forwards (each is a nested connection to a world host). Past them a channel is refused,
// so one login cannot make the tarpit buffer data for hundreds of channels. Jumps through forwards
// share the outermost connection's slots, so nesting does not multiply them. conn is that
// connection: closing it is the only way to free a forward's write that the client's window holds.
type sshSlots struct {
	sessions, forwards chan struct{}
	conn               net.Conn
}

const (
	sshMaxSessions = 10
	sshMaxForwards = 16
)

// sshLink is the ssh connection a session came over: the client's address (ip:port) and when it
// logged on, and a session's terminal type (pty-req's TERM).
type sshLink struct {
	peer  string
	since time.Time
	term  string
}

// sshSession answers one session channel: a shell (with or without a terminal) or one command.
func (s *Server) sshSession(ch ssh.Channel, reqs <-chan *ssh.Request, a *Adversary, host, user string, conn *sshLink) {
	defer ch.Close()
	lk := *conn // the terminal is this channel's
	peer, pty := lk.peer, false
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			pty = true
			if len(req.Payload) >= 4 {
				n := int(binary.BigEndian.Uint32(req.Payload))
				lk.term = string(req.Payload[4:min(4+n, len(req.Payload))])
			}
			req.Reply(true, nil)
		case "env", "window-change", "auth-agent-req@openssh.com":
			req.Reply(req.Type == "window-change", nil) // sshd's AcceptEnv takes LANG only; nothing else is set
		case "exec":
			req.Reply(true, nil)
			cmd := ""
			if len(req.Payload) >= 4 {
				n := int(binary.BigEndian.Uint32(req.Payload))
				cmd = string(req.Payload[4:min(4+n, len(req.Payload))])
			}
			s.execSignal(a, peer, cmd) // track lane: the command's template links clusters
			res, ok := s.sshRunWith(a, host, user, nil, cmd, "", &lk)
			code := 255
			if ok {
				ch.Write([]byte(ttyOut(res.Stdout, pty)))
				ch.Stderr().Write([]byte(ttyOut(res.Stderr, pty)))
				code = res.Exit
			}
			ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code)))
			return
		case "shell":
			req.Reply(true, nil)
			go func() {
				defer func() { recover() }()
				for r := range reqs {
					r.Reply(r.Type == "window-change", nil)
				}
			}()
			code := s.sshShell(ch, a, host, user, peer, pty, lk.term)
			ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code)))
			return
		default: // subsystem (sftp), x11-req and the rest
			req.Reply(false, nil)
		}
	}
}

// sshShell reads lines as bash at a terminal does: echo, backspace, ^C, ^D, and the prompt.
func (s *Server) sshShell(ch ssh.Channel, a *Adversary, host, user, peer string, pty bool, term string) int {
	return s.shellLoop(ch, bufio.NewReader(ch), a, host, user, peer, "", pty, 0, term, nil)
}

// shellLoop is one shell on host; an interactive ssh to a host the session can reach runs a nested
// shellLoop on the same terminal until it exits, as a real ssh client would. peer "" is a shell
// started inside the session (root's sudo -i or su): no login banner and no utmp entry. cwd "" is a
// login shell: it starts in the account's home and says "logout" when it exits. A shell given cwd
// (sudo -s, su) starts there and says "exit", as bash does. term is the terminal's type (TERM).
// outer is the session a sudo or su shell was started in: who and last show its login.
func (s *Server) shellLoop(ch ssh.Channel, in *bufio.Reader, a *Adversary, host, user, peer, cwd string, pty bool, depth int, term string, outer *shell.Session) int {
	v := s.hostView(a, host)
	login, bye := cwd == "", "exit\r\n"
	if login {
		cwd, bye = sshHome(v, user), "logout\r\n"
	}
	sess := &shell.Session{Cwd: cwd, Peer: peer, Term: term}
	pk, used := pidKey(s.P.world.ID, host), 0
	if now := time.Now().UnixMilli(); login && peer != "" && depth > 0 { // an ssh from the session: a login of its own
		pidUse(pk, shell.PIDUse{At: now, N: shell.ConnPIDs(now), Logins: 1})
	}
	if ip, port, err := net.SplitHostPort(peer); err == nil && pty { // a terminal login: utmp, wtmp and auth.log have it
		sess.From, sess.Since, sess.User = ip, time.Now().Unix(), user
		sess.Port, _ = strconv.Atoi(port)
		at := shell.Login{User: user, From: ip, Port: sess.Port, In: sess.Since}
		s.ov(a).PutLogin(strings.ToLower(v.Hostname), at)
		defer func() {
			at.Out = time.Now().Unix()
			s.ov(a).PutLogin(strings.ToLower(v.Hostname), at)
		}()
		// Each line asks the pid clock about the login (Since): no merge may move it.
		defer pidHold(pk, sess.Since*1000)()
		defer func() { // the pids the login took, for the host's later connections
			if used > 0 {
				pidUse(pk, shell.PIDUse{At: time.Now().UnixMilli(), N: used})
			}
		}()
	}
	if outer != nil && pty {
		sess.From, sess.Port, sess.Since, sess.User, sess.PID = outer.From, outer.Port, outer.Since, outer.User, outer.PID
	}
	name := v.Hostname
	prompt := func() {
		if pty {
			cwd := sess.Cwd
			if home := sshHome(v, user); cwd == home || strings.HasPrefix(cwd, home+"/") {
				cwd = "~" + cwd[len(home):]
			}
			sign := "$"
			if user == "root" {
				sign = "#"
			}
			fmt.Fprintf(ch, "%s@%s:%s%s ", user, name, cwd, sign)
		}
	}
	if pty && peer != "" {
		fmt.Fprintf(ch, "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux %s x86_64)\r\n\r\n * Documentation:  https://help.ubuntu.com\r\n * Management:     https://landscape.canonical.com\r\n * Support:        https://ubuntu.com/pro\r\n\r\n", v.Release())
		if t, from, ok := v.LastLogin(user, time.Now()); ok { // as auth.log and last have it; none: sshd prints nothing
			fmt.Fprintf(ch, "Last login: %s from %s\r\n", t.Format("Mon Jan _2 15:04:05 2006"), from)
		}
	}
	prompt()
	last := 0
	for {
		cmd, code, ok := sshReadLine(ch, in, pty, true)
		switch {
		case !ok:
			return last
		case code == 130: // ^C
			last, sess.Last = 130, 130
			prompt()
			continue
		case code == 4: // ^D
			if pty {
				ch.Write([]byte(bye))
			}
			return last
		}
		cmd = strings.TrimSpace(cmd)
		if f := strings.Fields(cmd); len(f) > 0 && f[0] == "logout" && !login {
			if !s.pause(a) { // a reply: the core's delay first
				return 255
			}
			ch.Write([]byte(ttyOut("bash: logout: not login shell: use `exit'\n", pty)))
			last, sess.Last = 1, 1
			prompt()
			continue
		}
		if f := strings.Fields(cmd); len(f) > 0 && (f[0] == "exit" || f[0] == "logout") {
			if pty {
				ch.Write([]byte(bye))
			}
			if len(f) > 1 {
				fmt.Sscan(f[1], &last)
			}
			return last
		}
		if cmd != "" {
			if code, ok := s.sshHop(ch, in, a, host, user, cmd, pty, depth); ok {
				last, sess.Last = code, code
				prompt()
				continue
			}
			if code, ok := s.sshSudo(ch, in, a, host, user, sess, cmd, pty, depth); ok {
				last, sess.Last = code, code
				prompt()
				continue
			}
			if code, ok := s.sshPsql(ch, in, a, host, user, sess, cmd, pty); ok {
				last, sess.Last = code, code
				prompt()
				continue
			}
			if code, ok := s.sshPasswd(ch, in, a, host, user, sess, cmd, pty); ok {
				if code == sshGone { // as sshRun's failure below
					return 255
				}
				last, sess.Last = code, code
				prompt()
				continue
			}
			res, ok := s.sshRun(a, host, user, sess, cmd)
			if !ok {
				return 255
			}
			ch.Write([]byte(ttyOut(res.Stdout, pty)))
			ch.Write([]byte(ttyOut(res.Stderr, pty)))
			*sess, last, used = res.Sess, res.Exit, res.PIDs
		}
		prompt()
	}
}

// sshReadLine reads one line from the terminal: code 130 for ^C, 4 for ^D on an empty line, ok
// false when the channel ends. Typed characters are echoed when echo is set (not for passwords).
func sshReadLine(ch ssh.Channel, in *bufio.Reader, pty, echo bool) (string, int, bool) {
	var line []byte
	prev := byte(0)
	for {
		b, err := in.ReadByte()
		if err != nil {
			return "", 0, false
		}
		switch {
		case b == 0x1b: // an escape sequence (arrow keys): skip it
			for {
				c, err := in.ReadByte()
				if err != nil || !(c == '[' || c == 'O' || c >= '0' && c <= '9' || c == ';') {
					break
				}
			}
		case b == 3: // ^C
			if pty {
				ch.Write([]byte("^C\r\n"))
			}
			return "", 130, true
		case b == 4 && len(line) == 0:
			return "", 4, true
		case b == 0x7f || b == 8:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if pty && echo {
					ch.Write([]byte("\b \b"))
				}
			}
		case b == '\n' && prev == '\r':
		case b == '\r' || b == '\n':
			if pty {
				ch.Write([]byte("\r\n"))
			}
			if b == '\r' && in.Buffered() > 0 { // swallow the \n of a \r\n
				if c, _ := in.Peek(1); c[0] == '\n' {
					in.ReadByte()
				}
			}
			return string(line), 0, true
		case b >= 0x20 || b == '\t':
			if len(line) < 4096 {
				line = append(line, b)
				if pty && echo && b != '\t' {
					ch.Write([]byte{b})
				}
			}
		}
		prev = b
	}
}

// sshSudo answers sudo and su typed at a terminal. A user who is not root is asked for the password,
// as on the real host, and it is never taken (no sudo gives root); each password tried is logged in
// cred_tried. Root needs no password: sudo -i or -s, sudo su and su [user] open a nested shell as
// the account, until it exits. A login form (sudo -i, su -) starts it in the account's home; the
// others keep the outer shell's directory. sudo -S at a terminal reads the password from it, as
// plain sudo does. ok is false without a terminal, for sudo -n, for an option error and for a
// command root runs through sudo or su, which the engine answers.
func (s *Server) sshSudo(ch ssh.Channel, in *bufio.Reader, a *Adversary, host, user string, sess *shell.Session, cmd string, pty bool, depth int) (int, bool) {
	f := strings.Fields(cmd)
	if !pty || len(f) == 0 || f[0] != "sudo" && f[0] != "su" || strings.ContainsAny(cmd, "|<>;&`") {
		return 0, false
	}
	if user == "root" {
		v := s.baseView(a, host)
		if v == nil || depth >= sshMaxHops {
			return 0, false
		}
		as, dir, login, ok := shell.RootShell(v, f)
		if !ok {
			return 0, false
		}
		if login {
			dir = "" // shellLoop starts a login shell in the account's home
		} else if dir == "" {
			dir = sess.Cwd
		}
		return s.shellLoop(ch, in, a, host, as, "", dir, pty, depth+1, "", sess), true
	}
	if shell.SudoArgError(f) != "" {
		return 0, false // sudo reports an option error before it asks for a password; the engine has the text
	}
	for i, arg := range f[1:] {
		if !strings.HasPrefix(arg, "-") && !slices.Contains([]string{"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-D", "-R", "-U"}, f[i]) {
			break // the command: what follows are its own options
		}
		if f[0] == "sudo" && (arg == "-n" || arg == "-h" || arg == "-V" || arg == "--help" || arg == "--version") {
			return 0, false
		}
	}
	a = s.T.Root(a)
	tries := 3
	if f[0] == "su" {
		tries = 1
	}
	for i := 0; i < tries; i++ {
		if f[0] == "su" {
			ch.Write([]byte("Password: "))
		} else {
			fmt.Fprintf(ch, "[sudo] password for %s: ", user)
		}
		pw, code, ok := sshReadLine(ch, in, pty, false)
		if !ok || code != 0 {
			return 1, true
		}
		ev := credEvent(a.ID, f[0], user, pw, false)
		ev["host"] = strings.ToLower(host)
		s.Tel.Log("cred_tried", ev)
		if v := s.baseView(a, host); f[0] == "sudo" && v != nil && pw != "" && (pw == v.SSHLogin[user] || s.T.Pinned(a, "ssh", user+"@"+strings.ToLower(host), pw)) {
			if u := v.Account(user); u != nil && !slices.Contains(u.Groups, "sudo") && !slices.Contains(u.Groups, "admin") {
				fmt.Fprintf(ch, "%s is not in the sudoers file.  This incident will be reported.\r\n", user)
				return 1, true
			}
		}
		s.pause(a) // PAM's failure delay, from the core scheduler
		if f[0] == "su" {
			ch.Write([]byte("su: Authentication failure\r\n"))
		} else if i < tries-1 {
			ch.Write([]byte("Sorry, try again.\r\n"))
		}
	}
	if f[0] == "sudo" {
		ch.Write([]byte("sudo: 3 incorrect password attempts\r\n"))
	}
	return 1, true
}

// sshPsql answers psql typed at a terminal with no command to run: the password prompt when
// nothing gives one, then psql's own prompt, each statement (up to its ';') or backslash command
// run with "psql ... -c" in the engine, which checks the login and formats the reply. ok is false
// for anything else, which the engine answers as it is.
// Each statement is its own psql call: the session's earlier writes run again ahead of it (unless the core kept
// them, as on the persona database host), so a table made at the prompt is there for the next statement and
// backslash command (the engine reports the last one only).
func (s *Server) sshPsql(ch ssh.Channel, in *bufio.Reader, a *Adversary, host, user string, sess *shell.Session, cmd string, pty bool) (int, bool) {
	f := strings.Fields(cmd)
	i := 0
	for i < len(f) && strings.Contains(f[i], "=") && !strings.HasPrefix(f[i], "-") {
		i++ // VAR=value before the command
	}
	if !pty || i >= len(f) || f[i] != "psql" || strings.ContainsAny(cmd, "|<>;&`$") {
		return 0, false
	}
	pgUser, db := user, ""
	for j := i + 1; j < len(f); j++ {
		switch arg := f[j]; {
		case arg == "-c" || arg == "-f" || arg == "-l" || strings.HasPrefix(arg, "--command") || strings.HasPrefix(arg, "--file") || arg == "--list" ||
			strings.HasPrefix(arg, "-c") || strings.HasPrefix(arg, "-f") || arg == "--help" || arg == "-V" || arg == "--version":
			return 0, false
		case arg == "-U" || arg == "-d" || arg == "-h" || arg == "-p":
			if j+1 < len(f) {
				switch arg {
				case "-U":
					pgUser = f[j+1]
				case "-d":
					db = f[j+1]
				}
				j++
			}
		case strings.HasPrefix(arg, "-U"):
			pgUser = arg[2:]
		case strings.HasPrefix(arg, "-"):
		case db == "":
			db = arg
		default:
			pgUser = arg
		}
	}
	if db == "" {
		db = pgUser
	}
	quote := func(x string) string { return "'" + strings.ReplaceAll(x, "'", `'\''`) + "'" }
	pw := ""
	run := func(sql string) shell.ExecResult {
		call := *sess // the typed password goes in this call's environment, not the logged command line
		if pw != "" {
			call.Env = maps.Clone(sess.Env)
			if call.Env == nil {
				call.Env = map[string]string{}
			}
			call.Env["PGPASSWORD"] = pw
		}
		res, _ := s.sshRun(a, host, user, &call, cmd+" -c "+quote(sql))
		return res
	}
	res := run("")
	if strings.Contains(res.Stderr, "fe_sendauth: no password supplied") {
		fmt.Fprintf(ch, "Password for user %s: ", pgUser)
		p, code, ok := sshReadLine(ch, in, pty, false)
		if !ok || code != 0 {
			return 2, true
		}
		pw = p
		res = run("")
	}
	if res.Exit != 0 {
		ch.Write([]byte(ttyOut(res.Stderr, pty)))
		return res.Exit, true
	}
	ver := s.P.world.DBVersion // "PostgreSQL 16.4 (Ubuntu ...) on x86_64..." gives "16.4 (Ubuntu ...)"
	if b, ok := strings.CutPrefix(s.P.world.DB.Banner, "PostgreSQL "); ok {
		ver, _, _ = strings.Cut(b, " on ")
	}
	fmt.Fprintf(ch, "psql (%s)\r\nType \"help\" for help.\r\n\r\n", ver)
	var stmt strings.Builder
	var kept []string
	for {
		if stmt.Len() == 0 {
			fmt.Fprintf(ch, "%s=# ", db)
		} else {
			fmt.Fprintf(ch, "%s-# ", db)
		}
		l, code, ok := sshReadLine(ch, in, pty, true)
		switch {
		case !ok:
			return 0, true
		case code == 130:
			stmt.Reset()
			continue
		case code == 4:
			ch.Write([]byte("\\q\r\n"))
			return 0, true
		}
		t := strings.TrimSpace(l)
		switch {
		case stmt.Len() == 0 && (t == "\\q" || t == "exit" || t == "quit"):
			return 0, true
		case stmt.Len() == 0 && t == "help":
			ch.Write([]byte("You are using psql, the command-line interface to PostgreSQL.\r\nType:  \\copyright for distribution terms\r\n       \\h for help with SQL commands\r\n       \\? for help with psql commands\r\n       \\g or terminate with semicolon to execute query\r\n       \\q to quit\r\n"))
			continue
		case stmt.Len() == 0 && strings.HasPrefix(t, "\\"):
		case t == "":
			continue
		default:
			stmt.WriteString(l + "\n")
			if !strings.HasSuffix(t, ";") {
				continue
			}
			t = strings.TrimSpace(stmt.String())
			stmt.Reset()
		}
		sql := t
		if len(kept) > 0 {
			sql = strings.Join(kept, "\n") + "\n" + t
		}
		res := run(sql)
		ch.Write([]byte(ttyOut(res.Stdout, pty)))
		ch.Write([]byte(ttyOut(res.Stderr, pty)))
		up := strings.ToUpper(t)
		if w := strings.Fields(up); res.Exit == 0 && len(res.PGWrites) == 0 && len(w) > 0 && len(kept) < 64 && !strings.Contains(up, "PROGRAM") && !strings.Contains(up, "PG_SLEEP") &&
			slices.Contains([]string{"CREATE", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE"}, w[0]) {
			kept = append(kept, t) // writes are replayed; programs and sleeps are not run twice
		}
	}
}

// sshMaxHops bounds interactive ssh inside interactive ssh, as the engine's ssh does.
const sshMaxHops = 8

// sshHop answers an interactive "ssh [user@]host" typed at a terminal on from: the host-key question,
// a private key or up to three password prompts, then the host's shell until it exits. ok is false
// for anything else (a command to run, no terminal, a host ssh cannot log on to), which the engine answers.
func (s *Server) sshHop(ch ssh.Channel, in *bufio.Reader, a *Adversary, from, fromUser, cmd string, pty bool, depth int) (int, bool) {
	f := strings.Fields(cmd)
	if !pty || len(f) < 2 || f[0] != "ssh" {
		return 0, false
	}
	user, dest, strict := fromUser, "", true
	var keys []string
	for i := 1; i < len(f); i++ {
		arg := f[i]
		switch {
		case dest != "":
			return 0, false // a command after the host: the engine runs it
		case len(arg) == 2 && arg[0] == '-' && strings.Contains("bcDEeFIiJLlmOopQRSWw", arg[1:2]):
			if i++; i == len(f) {
				return 0, false
			}
			switch arg {
			case "-l":
				user = f[i]
			case "-i":
				keys = append(keys, f[i])
			case "-o":
				if l := strings.ToLower(f[i]); strings.Contains(l, "stricthostkeychecking=no") || strings.Contains(l, "stricthostkeychecking=accept-new") {
					strict = false
				}
			}
		case strings.HasPrefix(arg, "-"):
		default:
			dest = arg
			if at := strings.LastIndex(arg, "@"); at >= 0 {
				user, dest = arg[:at], arg[at+1:]
			}
		}
	}
	v := s.hostView(a, from)
	var r *shell.Host
	key := ""
	for k, h := range v.SSHHosts {
		if t := strings.ToLower(dest); t == k || strings.HasPrefix(t, k+".") || t == h.Addr {
			r, key = h, k
		}
	}
	if r == nil {
		return 0, false
	}
	a = s.T.Root(a)
	t, hk := s, key // the server of the world r is in (a gateway's far side has its own), and its name there
	if r.World != s.P.world.ID {
		far, _, release := s.worldOf(r.World + "|" + key)
		if far == nil { // evicted since the view was made: the tunnel is down
			s.pause(a)
			fmt.Fprintf(ch, "ssh: connect to host %s port 22: Connection timed out\r\n", dest)
			return 255, true
		}
		defer release()
		t, hk = far, strings.TrimSuffix(key, "."+strings.ToLower(far.P.world.AD.DNS))
	}
	home := sshHome(v, fromUser)
	if strict && !shell.KnownHost(v.Files[home+"/.ssh/known_hosts"], key, dest, r.Addr) {
		signer, _ := t.sshSigner(hk) // the key the nested server shows, so a later ssh -J sees the same one
		fmt.Fprintf(ch, "The authenticity of host '%s (%s)' can't be established.\r\nED25519 key fingerprint is %s.\r\nThis key is not known by any other names\r\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ",
			dest, r.Addr, ssh.FingerprintSHA256(signer.PublicKey()))
		for {
			ans, code, ok := sshReadLine(ch, in, pty, true)
			if !ok || code != 0 {
				return 255, true
			}
			if ans = strings.TrimSpace(ans); ans == "yes" {
				break
			} else if ans == "no" {
				ch.Write([]byte("Host key verification failed.\r\n"))
				return 255, true
			}
			ch.Write([]byte("Please type 'yes', 'no' or the fingerprint: "))
		}
	}
	if kh := home + "/.ssh/known_hosts"; !strict || !shell.KnownHost(v.Files[kh], key, dest, r.Addr) {
		fmt.Fprintf(ch, "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\r\n", dest)
		signer, _ := t.sshSigner(hk)
		line := key + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + "\n"
		s.ov(a).PutFiles(v.Hostname, map[string]shell.Change{kh: {Data: v.Files[kh] + line, Meta: "0644 " + fromUser + " " + fromUser, Mtime: time.Now().Unix()}})
	}
	secret := r.SSHLogin[user]
	auth := false
	if secret != "" {
		if len(keys) == 0 {
			keys = []string{home + "/.ssh/id_rsa", home + "/.ssh/id_ecdsa", home + "/.ssh/id_ed25519"}
		}
		for _, k := range keys {
			if !strings.HasPrefix(k, "/") {
				k = home + "/" + strings.TrimPrefix(k, "~/")
			}
			if shell.KeyHolds(v.Files[k], secret) {
				auth = true
			}
		}
	}
	for try := 0; !auth && try < 3; try++ {
		fmt.Fprintf(ch, "%s@%s's password: ", user, dest)
		pw, code, ok := sshReadLine(ch, in, pty, false)
		if !ok || code != 0 {
			return 255, true
		}
		// A hop inside takes a password the session found, or the one it logged on to the account
		// with: no guess policy here (README, Credentials).
		auth = pw != "" && (t.T.CheckIssued(a, "ssh", user+"@"+hk, pw) || t.T.Pinned(a, "ssh", user+"@"+hk, pw))
		ev := credEvent(a.ID, "ssh", user, pw, auth)
		ev["host"] = hk
		t.Tel.Log("cred_tried", ev)
		if !auth {
			s.pause(a)
			if try < 2 {
				ch.Write([]byte("Permission denied, please try again.\r\n"))
			}
		}
	}
	if !auth {
		fmt.Fprintf(ch, "%s@%s: Permission denied (publickey,password).\r\n", user, dest)
		return 255, true
	}
	if depth >= sshMaxHops {
		ch.Write([]byte("ssh_exchange_identification: read: Connection reset by peer\r\n"))
		return 255, true
	}
	if t.top != nil { // a hop into a world inside the maze: the crossing first, so the path has the world before the host
		t.enter(a, "ssh")
	}
	t.Tel.Log("ssh_hop", map[string]any{"adversary": a.ID, "from": strings.ToLower(from), "host": hk, "user": user, "depth": depth + 1})
	t.linuxResults(a, "", nil, []string{t.wkey(hk)}) // ssh_hop placed it, with its from: t may be the far side's, which from is not in
	code := t.shellLoop(ch, in, a, hk, user, net.JoinHostPort(v.Addr, fmt.Sprint(32768+rand.IntN(28232))), "", pty, depth+1, "", nil)
	fmt.Fprintf(ch, "Connection to %s closed.\r\n", dest)
	return code, true
}

// sshRun runs one line on host as user through the sandboxed shell: fetches from the tarpit's
// own site and model answers run it again, its effects are kept, and the reply waits for the core's delay.
func (s *Server) sshRun(a *Adversary, host, user string, sess *shell.Session, line string) (shell.ExecResult, bool) {
	return s.sshRunIn(a, host, user, sess, line, "")
}

// sshRunIn is sshRun with stdin as the line's input.
func (s *Server) sshRunIn(a *Adversary, host, user string, sess *shell.Session, line, stdin string) (shell.ExecResult, bool) {
	return s.sshRunWith(a, host, user, sess, line, stdin, nil)
}

// sshRunWith is sshRunIn for ssh's command over lk (nil for a line typed at a prompt): bash -c sees
// the connection's addresses, its login's pids, and the pids every connection to the host took.
func (s *Server) sshRunWith(a *Adversary, host, user string, sess *shell.Session, line, stdin string, lk *sshLink) (shell.ExecResult, bool) {
	a = s.T.Root(a)
	at, pk := time.Now().UnixMilli(), pidKey(s.P.world.ID, host)
	pids := pidUses(pk)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	view := func() *shell.Host {
		v := s.hostView(a, host)
		v.User, v.Cwd = user, sshHome(v, user)
		if sess != nil {
			v.Cwd = sess.Cwd
		}
		return v
	}
	run := func() (shell.ExecResult, bool) {
		var res shell.ExecResult
		if s.Pool == nil {
			return res, false
		}
		// with no session the line is ssh's command, not one typed at the prompt
		v := view()
		req := shell.ExecRequest{Host: v, Line: line, Sess: sess, Command: sess == nil, Stdin: stdin, At: at, PIDs: pids,
			Local: net.JoinHostPort(v.Addr, "22")}
		if lk != nil {
			req.Peer, req.Since = lk.peer, lk.since.UnixMilli()
		}
		if err := s.Pool.Call("sh", req, &res); err != nil {
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "sh", "err": err.Error()})
			return res, false
		}
		return res, true
	}
	res, ok := run()
	if !ok {
		return res, false
	}
	if len(res.Fetch) > 0 && s.fetch(ctx, a, host, view().Addr, res.Fetch) {
		if res, ok = run(); !ok {
			return res, false
		}
	}
	if len(res.Uncovered) > 0 {
		m := linuxModelOf(view()) // its prompt keys the shared answers
		if s.fallback(ctx, a, host, res.Uncovered, m) {
			if res, ok = run(); !ok {
				return res, false
			}
		}
	}
	s.ov(a).PutFiles(view().Hostname, res.Files)
	// How far the line's sleeps moved its clock: the hold below covers it.
	slept := shell.SleepHold(res.Sleep)
	if res.PIDs > 0 && (sess == nil || sess.From == "") { // a terminal login's are kept when it ends (shellLoop)
		// Recorded now, not at the start: a connection that asked the pid clock meanwhile saw none of them.
		// With the pids the host's clock gives out over slept, so a connection during the reply's hold
		// gets pids above the ones the line showed after its sleeps.
		end, n := time.UnixMilli(time.Now().UnixMilli()), res.PIDs
		if slept > 0 {
			n += view().PIDsBetween(end, end.Add(slept))
		}
		pidUse(pk, shell.PIDUse{At: end.UnixMilli(), N: n})
	}
	// The cloud events wait for the hold and get its delay_ms. SSH has no User-Agent or fingerprint
	// for ua and fp.
	co := cloudOut{k: &cloudSink{}}
	for _, w := range res.PGWrites { // psql writes on a database host's own server outlive the run
		if strings.EqualFold(w.Host, s.P.world.DB.Host) { // the persona database, as the web injection's do
			r := s.pgRun(s.snapshot(a), w.SQL)
			s.applySQLTo(co, a, &r)
		} else if pg := s.baseView(a, w.Host).PG; pg != nil {
			s.pgMaze(a, w.Host, pg).run(w.SQL)
		}
	}
	s.cloudTo(co, a, res.Cloud, res.Azure)
	s.linuxResults(a, host, res.Remote, res.Reached)
	s.T.Reveal(a, []byte(res.Stdout), []byte(res.Stderr))
	out := len(res.Stdout) + len(res.Stderr)
	ev := map[string]any{"adversary": a.ID, "host": strings.ToLower(host), "user": user, "cmd": truncate(line, 4096),
		"exit": res.Exit, "uncovered": logUnits(res.Uncovered), "targets": res.Targets, "out_bytes": out}
	if len(res.Missing) > 0 { // what a checker looked for under /proc, /sys and /etc that the host lacks
		ev["missing"] = res.Missing
	}
	cls, stage := s.sshCmdIntel(a, line) // the attack events come before ssh_cmd, as a trigger's do
	if cls != "" {
		ev["class"] = cls
	}
	ev[replyKey] = outReply(res.Stdout, res.Stderr, res.Exit)
	s.Tel.Log("ssh_cmd", ev)
	s.payloads(a, host, "linux", res.Files, res.Runs)
	// pauseExtra at the command's stage: the hold advances the adversary to it. It lasts slept at
	// least (Dmax is shell.MaxHold), so the clock the line showed is not ahead of the reply.
	t0 := time.Now()
	held := s.hold(a, s.adPlugin().Delay, stage, slept, out)
	co.k.done(time.Since(t0))
	return res, held
}

// pidLedger is the pids the ssh connections to each host (world and name) took, shared by every
// adversary and connection, so the host's pid clock moves on between them and each connection's
// shell has a pid of its own. It lives as long as the process. live is, per host, the times (unix
// ms) open connections still ask the pid clock about (their logins), with how many hold each.
var pidLedger = struct {
	sync.Mutex
	m    map[string][]shell.PIDUse
	live map[string]map[int64]int
}{m: map[string][]shell.PIDUse{}, live: map[string]map[int64]int{}}

const (
	pidLedgerHosts = 4096 // hosts kept: past it one with no open connection is dropped
	pidLedgerMax   = 128  // entries a host keeps: past it the older half merge (pidMerge)
)

func pidKey(world, host string) string { return world + "|" + strings.ToLower(host) }

// pidUse records u for the host key.
func pidUse(key string, u shell.PIDUse) {
	pidLedger.Lock()
	defer pidLedger.Unlock()
	l, ok := pidLedger.m[key]
	if !ok && len(pidLedger.m) >= pidLedgerHosts {
		drop := ""
		for k := range pidLedger.m {
			if drop = k; len(pidLedger.live[k]) == 0 {
				break
			}
		}
		delete(pidLedger.m, drop)
	}
	l = append(l, u)
	if len(l) > pidLedgerMax {
		l = pidMerge(l, pidLedger.live[key])
	}
	pidLedger.m[key] = l
}

// pidLogin records a connection's login u and holds its time (pidHold) until the returned func runs.
func pidLogin(key string, u shell.PIDUse) func() {
	release := pidHold(key, u.At)
	pidUse(key, u)
	return release
}

// pidHold marks at (unix ms) as a time an open connection still asks the host key's pid clock about,
// until the returned func runs: no merge changes what the ledger counts before it.
func pidHold(key string, at int64) func() {
	pidLedger.Lock()
	defer pidLedger.Unlock()
	if pidLedger.live[key] == nil {
		pidLedger.live[key] = map[int64]int{}
	}
	pidLedger.live[key][at]++
	return func() {
		pidLedger.Lock()
		defer pidLedger.Unlock()
		m := pidLedger.live[key]
		if m[at]--; m[at] <= 0 {
			delete(m, at)
		}
		if len(m) == 0 {
			delete(pidLedger.live, key)
		}
	}
}

// pidMerge merges the older half of l, oldest first, into runs that no held time falls inside, each
// one entry at its newest time: the pid clock counts what came before a time, so the counts at the
// held times, and at every later one, stay the same. An open connection's own login stays whole, so
// its commands find it (by Conn).
func pidMerge(l []shell.PIDUse, live map[int64]int) []shell.PIDUse {
	slices.SortStableFunc(l, func(a, b shell.PIDUse) int {
		switch {
		case a.At < b.At:
			return -1
		case a.At > b.At:
			return 1
		}
		return 0
	})
	held := func(from, to int64) bool { // a held time in (from, to]
		for t := range live {
			if t > from && t <= to {
				return true
			}
		}
		return false
	}
	half := len(l) / 2
	out := make([]shell.PIDUse, 0, len(l))
	for _, x := range l[:half] {
		own := x.Conn != "" && live[x.At] > 0
		if n := len(out) - 1; n >= 0 && !own && !(out[n].Conn != "" && live[out[n].At] > 0) && !held(out[n].At, x.At) {
			out[n] = shell.PIDUse{At: x.At, N: out[n].N + x.N, Logins: out[n].Logins + x.Logins}
			continue
		}
		out = append(out, x)
	}
	return append(out, l[half:]...)
}

// pidUses is a copy of what the host key's connections took.
func pidUses(key string) []shell.PIDUse {
	pidLedger.Lock()
	defer pidLedger.Unlock()
	return slices.Clone(pidLedger.m[key])
}

func sshHome(v *shell.Host, user string) string {
	for _, u := range v.Users {
		if u.Name == user && u.Home != "" {
			return u.Home
		}
	}
	return "/"
}

// ttyOut gives output as a terminal shows it: a pty turns each newline into CR LF.
func ttyOut(s string, pty bool) string {
	if !pty {
		return s
	}
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// DBHost is the world's database host, the SSH listener's default.
func (p *Persona) DBHost() string { return p.world.DB.Host }
