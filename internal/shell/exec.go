package shell

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Session is what an interactive login shell keeps between lines: where it is, its variables,
// functions and aliases (nil Aliases: ~/.bashrc's, as at login).
// Background jobs are not kept: there are none, as `&` runs a command in place.
type Session struct {
	Cwd     string            `json:"cwd"`
	Env     map[string]string `json:"env,omitempty"`
	Last    int               `json:"last,omitempty"` // the previous line's exit status, for $?
	Funcs   map[string]string `json:"funcs,omitempty"`
	Aliases map[string]string `json:"aliases"`
	PID     int               `json:"pid,omitempty"`     // the login shell's pid, from the host's pid clock at login
	Forks   int               `json:"forks,omitempty"`   // processes the session's lines have started, which the pid clock counts
	LastBg  int               `json:"last_bg,omitempty"` // the last background job's pid, for $!
	// An ssh login on a terminal: the client's address and port and when it logged in, for w, last and auth.log.
	From  string `json:"from,omitempty"`
	Port  int    `json:"port,omitempty"`
	Since int64  `json:"since,omitempty"`
	// Hist is the lines typed at the login, for history; HistClear: history -c dropped the ones
	// bash read from ~/.bash_history at login too.
	Hist      []string `json:"hist,omitempty"`
	HistClear bool     `json:"hist_clear,omitempty"`
	// The ssh connection's client address (ip:port) and the terminal's type, for sshd's SSH_* and TERM.
	Peer string `json:"peer,omitempty"`
	Term string `json:"term,omitempty"`
}

// bashrcAliases are what Ubuntu's stock ~/.bashrc defines.
var bashrcAliases = map[string]string{
	"alert": `notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e 's/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//')"`,
	"egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto", "grep": "grep --color=auto",
	"l": "ls -CF", "la": "ls -A", "ll": "ls -alF", "ls": "ls --color=auto",
}

// PIDUse is pids the ssh connections to a host took, for its pid clock (pidAt): N of them at At
// (unix ms), of which Logins were logins logind numbered (XDG_SESSION_ID).
type PIDUse struct {
	At     int64 `json:"at"`
	N      int   `json:"n"`
	Logins int   `json:"logins,omitempty"`
}

// ConnPIDs is how many pids an ssh login at since (unix ms) takes before its shell starts: sshd's
// privileged and network halves, PAM's helpers, and the session's own sshd.
func ConnPIDs(since int64) int { return 5 + int(since/7%4) }

// ExecRequest is one line typed into an interactive shell on Host, as Host.User.
type ExecRequest struct {
	Host *Host    `json:"host"`
	Line string   `json:"line"`
	Sess *Session `json:"session,omitempty"` // nil: the first line of a login, from the user's home
	Name string   `json:"name,omitempty"`    // the shell: bash unless set (sh, as a container's exec runs)
	// Command: ssh's command (ssh host 'cmd'), which bash runs as bash -c, non-interactive: it expands
	// no aliases, and Ubuntu's ~/.bashrc returns before it defines any.
	Command bool `json:"command,omitempty"`
	// Stdin is the line's input: what was typed at a terminal for the prompts of passwd.
	Stdin string `json:"stdin,omitempty"`
	// The ssh connection the line came over: the client's address and the host's (ip:port), and when
	// it logged on and when the line came (unix ms). A session's client is its own (Session.Peer).
	Peer  string `json:"peer,omitempty"`
	Local string `json:"local,omitempty"`
	Since int64  `json:"since,omitempty"`
	At    int64  `json:"at,omitempty"`
	// PIDs are the pids every connection to the host took before this line, which the core keeps:
	// the pid clock counts them, so each connection's shell has a pid of its own.
	PIDs []PIDUse `json:"pids,omitempty"`
	// HostKeys are sshd's host keys (authorized_keys lines), for ssh-keygen -l on them.
	HostKeys []string `json:"host_keys,omitempty"`
}

// ExecResult is the line's output, the files it wrote, and the shell's state after it.
type ExecResult struct {
	Out
	Files map[string]Change `json:"files,omitempty"`
	Sess  Session           `json:"session"`
	// PIDs is how many pids the line took, for the core's PIDUse: an ssh command's bash and what it
	// started; at a terminal, the whole login so far.
	PIDs int `json:"pids_used,omitempty"`
}

// conn is the ssh connection a shell runs for: the client's and the host's addresses (ip:port),
// sshd's privileged half and, for a command, the session's half (sshd: user@notty), logind's
// session number, the command bash -c runs, and when the login was.
type conn struct {
	peer, local string
	priv, notty int
	sess        int
	line        string
	since       time.Time
}

// Exec runs a line as bash does at an ssh login's prompt, or for ssh's command (a fresh session).
func Exec(r ExecRequest) ExecResult {
	h := r.Host
	at := time.Now()
	if r.At > 0 {
		at = time.UnixMilli(r.At)
	}
	h.usePIDs(r.PIDs)
	s := newSh(h)
	ssh := r.Name == "" // an ssh login or command; a container's exec runs sh in the pod's environment
	s.name, s.login, s.cflag = cmp.Or(r.Name, "bash"), ssh && !r.Command, r.Command
	s.lines = r.Command && s.name == "bash"
	s.aliases = map[string]string{} // an interactive sh's start empty: it reads no ~/.bashrc
	if s.name == "bash" && !r.Command {
		s.aliases = maps.Clone(bashrcAliases)
	}
	fresh := r.Sess == nil || r.Sess.Env == nil
	if r.Sess != nil {
		s.cwd, s.last, s.funcs = r.Sess.Cwd, r.Sess.Last, maps.Clone(r.Sess.Funcs)
		if ssh && !fresh {
			s.env = maps.Clone(r.Sess.Env) // the login's variables as it left them: what it unset stays unset
		} else {
			maps.Copy(s.env, r.Sess.Env)
		}
		if r.Sess.Aliases != nil {
			s.aliases = maps.Clone(r.Sess.Aliases)
		}
		s.sessPID, s.lastBg = r.Sess.PID, r.Sess.LastBg
		s.hist, s.histClear = slices.Clone(r.Sess.Hist), r.Sess.HistClear
		if r.Sess.From != "" {
			h.live = r.Sess
		}
	}
	used := 0
	if ssh {
		s.conn = h.connect(r, at)
		if r.Command {
			used = s.execProcs(r, at)
		}
	}
	if s.sessPID == 0 {
		s.sessPID = h.pidAt(time.Now())
		if h.live != nil {
			_, _, s.sessPID = h.login()
		}
	}
	s.born = at
	if h.live != nil {
		s.born = time.Unix(h.live.Since, 0)
	}
	if ssh && fresh {
		term := ""
		if r.Sess != nil {
			term = r.Sess.Term
		}
		s.env = h.pamEnv(s.conn, s.cwd, h.live != nil, term)
		if s.login && h.live != nil {
			s.rcExports()
		}
	}
	if ssh {
		h.serviceEnviron()
	} else {
		s.env["SHELL"] = "/bin/bash"
	}
	s.env["PWD"] = s.cwd
	s.hostKeys = r.HostKeys
	s.tty = [2]bool{h.live != nil, h.live != nil}
	if s.login && h.live != nil && r.Line != "" && (len(s.hist) == 0 || s.hist[len(s.hist)-1] != r.Line) {
		s.hist = append(s.hist, r.Line) // bash keeps the line before it runs it; HISTCONTROL=ignoreboth drops repeats
		s.hist = s.hist[max(0, len(s.hist)-1000):]
	}
	o, e, code := s.script(r.Line, r.Stdin)
	s.out.Stdout, s.out.Stderr, s.out.Exit, s.out.Missing = o, e, code, h.missing
	sess := Session{Cwd: s.cwd, Env: s.env, Last: code, Funcs: s.funcs, Aliases: s.aliases, PID: s.sessPID, Forks: s.forks, LastBg: s.lastBg,
		Hist: s.hist, HistClear: s.histClear}
	if r.Sess != nil {
		sess.Forks += r.Sess.Forks
		sess.Peer, sess.Term = r.Sess.Peer, r.Sess.Term
	}
	switch {
	case h.live != nil:
		sess.From, sess.Port, sess.Since = h.live.From, h.live.Port, h.live.Since
		used = 62 + h.loginGap() + sess.Forks
	case r.Command:
		used += 1 + s.forks // bash -c and what it started
	default:
		used = s.forks
	}
	return ExecResult{Out: *s.out, Files: h.Changes, Sess: sess, PIDs: used}
}

// connect is the connection r came over as the shell sees it. A terminal login's sshd is the one
// its logs have (login).
func (h *Host) connect(r ExecRequest, at time.Time) *conn {
	c := &conn{peer: r.Peer, local: r.Local, since: at}
	if r.Command {
		c.line = r.Line
	}
	if c.peer == "" && r.Sess != nil {
		c.peer = r.Sess.Peer
	}
	if c.local == "" {
		c.local = net.JoinHostPort(h.Addr, "22")
	}
	if l := h.live; l != nil {
		if c.peer == "" {
			c.peer = net.JoinHostPort(l.From, strconv.Itoa(l.Port))
		}
		c.since = time.Unix(l.Since, 0)
		c.priv, c.sess, _ = h.login()
		return c
	}
	if r.Since > 0 {
		c.since = time.UnixMilli(r.Since)
	}
	c.sess = h.sessionAt(c.since)
	return c
}

// execProcs makes the processes of ssh's command: sshd's privileged half and its session half
// (sshd: user@notty) from the login, and bash -c from when the command came, above every pid the
// host's other connections took. It returns the pids it took that the core does not know of (a
// login it was not told of).
func (s *sh) execProcs(r ExecRequest, at time.Time) int {
	h, c := s.h, s.conn
	since := c.since.UnixMilli()
	n, own := 0, 0
	if h.cron != nil {
		for _, u := range h.cron.uses {
			if u.At == since && u.Logins > 0 {
				n = u.N
			}
		}
	}
	if r.Since == 0 { // no connection given (a test, an engine's own ssh): the login came just now
		since = at.UnixMilli() - 250
		c.since = time.UnixMilli(since)
		c.sess = h.sessionAt(c.since)
	}
	if n == 0 {
		n = ConnPIDs(since)
		own = n
	}
	c.priv = h.pidAt(c.since)
	c.notty = c.priv + n - 1
	if own > 0 {
		h.addPIDs(PIDUse{At: since, N: n, Logins: 1})
	}
	s.sessPID = h.pidAt(at)
	h.addPIDs(PIDUse{At: at.UnixMilli() - 1, N: 1}) // bash -c's own: what it starts comes after it
	listener := 1
	for _, p := range h.Procs {
		if strings.HasPrefix(p.Cmd, "sshd: /usr/sbin/sshd") {
			listener = p.PID
		}
	}
	if listener == 1 { // no sshd to fork them: bash -c is init's
		c.notty = 0
		return own
	}
	u := h.User
	h.Procs = append(h.Procs, Proc{c.priv, listener, "root", "sshd: " + u + " [priv]"}, Proc{c.notty, c.priv, u, "sshd: " + u + "@notty"})
	h.cron.conn = map[int]bool{c.priv: true, c.notty: true}
	return own
}

// ubuntuPath is the PATH pam_env sets from Ubuntu's stock /etc/environment.
const ubuntuPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"

// pamEnv is what sshd and PAM give an ssh login on Ubuntu 22.04 before bash starts: the account,
// pam_env's /etc/environment and locale, sshd's SSH_* and pam_systemd's XDG_*, and a terminal's own
// when it has one. The host's env is its service's (a web injection's shell), not a login's.
func (h *Host) pamEnv(c *conn, cwd string, tty bool, term string) map[string]string {
	user := h.User
	e := map[string]string{"USER": user, "LOGNAME": user, "HOME": "/", "SHELL": "/bin/bash", "PWD": cwd, "PATH": ubuntuPath,
		"LANG": cmp.Or(h.Env["LANG"], "C.UTF-8"), "MAIL": "/var/mail/" + user, "SHLVL": "1", "XDG_SESSION_TYPE": "tty", "XDG_SESSION_CLASS": "user"}
	for _, l := range lines(h.content("/etc/environment")) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "PATH="); ok {
			e["PATH"] = strings.Trim(v, `"`)
		}
	}
	uid := 0
	if u := h.user(user); u != nil {
		uid, e["HOME"] = u.UID, u.Home
		if u.Shell != "" {
			e["SHELL"] = u.Shell
		}
	}
	run := fmt.Sprintf("/run/user/%d", uid)
	e["XDG_RUNTIME_DIR"], e["DBUS_SESSION_BUS_ADDRESS"] = run, "unix:path="+run+"/bus"
	if c != nil {
		e["XDG_SESSION_ID"] = strconv.Itoa(c.sess)
		if ip, port, err := net.SplitHostPort(c.peer); err == nil {
			lip, lport, err := net.SplitHostPort(c.local)
			if err != nil {
				lip, lport = h.Addr, "22"
			}
			e["SSH_CLIENT"], e["SSH_CONNECTION"] = ip+" "+port+" "+lport, ip+" "+port+" "+lip+" "+lport
		}
	}
	if tty {
		e["SSH_TTY"], e["TERM"], e["MOTD_SHOWN"] = "/dev/pts/0", cmp.Or(term, "xterm-256color"), "pam"
	}
	return e
}

// rcExports is what an interactive login's ~/.profile, ~/.bashrc and ~/.bash_aliases export: a
// variable the host's env also has keeps the world's value (an issued secret filled in), and
// ~/.profile puts the user's own bin folders first when they exist.
func (s *sh) rcExports() {
	h, home := s.h, s.env["HOME"]
	for _, f := range []string{"/.profile", "/.bashrc", "/.bash_aliases"} {
		for _, l := range lines(h.content(home + f)) {
			kv, ok := strings.CutPrefix(strings.TrimSpace(l), "export ")
			k, v, set := strings.Cut(kv, "=")
			if !ok || !set || !validName(k) {
				continue
			}
			if hv, ok := h.Env[k]; ok {
				s.env[k] = hv
			} else if !strings.ContainsAny(v, "$`") {
				s.env[k] = strings.Trim(v, `"'`)
			}
		}
	}
	profile := h.content(home + "/.profile")
	for _, d := range []string{"/bin", "/.local/bin"} {
		if _, k := h.stat(home + d); k == dir && strings.Contains(profile, `"$HOME`+d+`"`) {
			s.env["PATH"] = home + d + ":" + s.env["PATH"]
		}
	}
	if strings.Contains(h.content(home+"/.bashrc"), "lesspipe") {
		s.env["LESSOPEN"], s.env["LESSCLOSE"] = "| /usr/bin/lesspipe %s", "/usr/bin/lesspipe %s %s"
	}
}

// serviceEnviron gives the PostgreSQL server (and so its children) the PG* variables of the host's
// env, which pg_ctlcluster set for it, under systemd's, so /proc shows them there and not in a
// login's environment.
func (h *Host) serviceEnviron() {
	pg := map[string]string{}
	for k, v := range h.Env {
		if strings.HasPrefix(k, "PG") {
			pg[k] = v
		}
	}
	if len(pg) == 0 {
		return
	}
	for _, p := range h.Procs {
		if _, set := h.Environ[p.PID]; set || p.PPID != 1 || !strings.Contains(p.Cmd, "/bin/postgres -D") {
			continue
		}
		e := map[string]string{}
		for _, kv := range h.serviceEnv(p) {
			k, v, _ := strings.Cut(kv, "=")
			e[k] = v
		}
		maps.Copy(e, pg)
		env := maps.Clone(h.Environ) // the base world's map may be shared
		if env == nil {
			env = map[int]map[string]string{}
		}
		env[p.PID] = e
		h.Environ = env
	}
}

// addSessionTools installs what a login reaches for that systemd and openssh bring (hostnamectl,
// timedatectl, ssh-keygen), and the hostname package's other names, where systemd is.
func (h *Host) addSessionTools() {
	if _, ok := h.Sizes["/usr/bin/systemctl"]; !ok {
		return
	}
	for p, n := range map[string]int64{"/usr/bin/hostnamectl": 22912, "/usr/bin/timedatectl": 47008, "/usr/bin/ssh-keygen": 481656} {
		if _, ok := h.Sizes[p]; !ok {
			h.Sizes[p] = n
		}
	}
	if h.Links == nil {
		h.Links = map[string]string{}
	}
	for _, n := range []string{"dnsdomainname", "domainname"} {
		if _, ok := h.Links["/usr/bin/"+n]; !ok {
			h.Links["/usr/bin/"+n] = "hostname"
		}
	}
}
