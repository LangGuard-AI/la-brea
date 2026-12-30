package shell

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bshCommand runs line as ssh's command (bash -c) on h, over a connection from peer that logged on
// a second before.
func bshCommand(h *Host, line string) ExecResult {
	now := time.Now()
	return Exec(ExecRequest{Host: h, Line: line, Command: true, Peer: "198.51.100.7:51234", Local: h.Addr + ":22",
		Since: now.Add(-time.Second).UnixMilli(), At: now.UnixMilli()})
}

// bshLive is a terminal login's session on h, logged on a minute ago.
func bshLive(h *Host) *Session {
	return &Session{Cwd: "/root", From: "198.51.100.7", Port: 51234, Since: time.Now().Add(-time.Minute).Unix(), Term: "xterm-256color"}
}

// TestBshErrorPrefix: ssh's command runs as bash -c, whose errors name the line of the string; an
// interactive login's say -bash:, dash's sh: 1:.
func TestBshErrorPrefix(t *testing.T) {
	h := rootHost(t)
	r := bshCommand(h.Clone(), "echo a\nnosuch1\necho b; nosuch2\n\nnosuch3")
	want := "bash: line 2: nosuch1: command not found\nbash: line 3: nosuch2: command not found\nbash: line 5: nosuch3: command not found\n"
	if r.Stderr != want || r.Stdout != "a\nb\n" || r.Exit != 127 {
		t.Errorf("bash -c: %q %q exit %d", r.Stdout, r.Stderr, r.Exit)
	}
	if r := Exec(ExecRequest{Host: h.Clone(), Line: "nosuch"}); r.Stderr != "-bash: nosuch: command not found\n" {
		t.Errorf("login: %q", r.Stderr)
	}
	if r := Exec(ExecRequest{Host: h.Clone(), Line: "nosuch", Sess: bshLive(h)}); r.Stderr != "-bash: nosuch: command not found\n" {
		t.Errorf("terminal login: %q", r.Stderr)
	}
	if o := Run(h.Clone(), "true\nnosuch", ""); o.Stderr != "sh: 1: nosuch: not found\n" {
		t.Errorf("sh -c: %q", o.Stderr)
	}
	if r := bshCommand(h.Clone(), "bash -c 'true\nnosuch'"); r.Stderr != "bash: line 2: nosuch: command not found\n" {
		t.Errorf("nested bash -c: %q", r.Stderr)
	}
}

// TestBshParams: bash's own variables answer without being in the environment, and $- is bash -c's.
func TestBshParams(t *testing.T) {
	h := testHost(t)
	r := bshCommand(h.Clone(), "echo $HOSTNAME $UID $EUID $SHLVL $BASH_VERSION $BASH $HOSTTYPE $OSTYPE $MACHTYPE $-")
	if want := "bwp-db01 112 112 1 5.1.16(1)-release /usr/bin/bash x86_64 linux-gnu x86_64-pc-linux-gnu hBc\n"; r.Stdout != want {
		t.Errorf("params: %q %q, want %q", r.Stdout, r.Stderr, want)
	}
	r = bshCommand(h.Clone(), "env")
	for _, k := range []string{"HOSTNAME=", "UID=", "EUID=", "BASH_VERSION=", "BASHPID=", "RANDOM=", "PPID="} {
		if strings.Contains("\n"+r.Stdout, "\n"+k) {
			t.Errorf("env has %s: %q", k, r.Stdout)
		}
	}
	r = bshCommand(h.Clone(), "echo $RANDOM $SECONDS\necho $LINENO; [ $BASHPID = $$ ] && echo same")
	if !regexp.MustCompile(`^\d{1,5} 0\n2\nsame\n$`).MatchString(r.Stdout) {
		t.Errorf("RANDOM SECONDS LINENO BASHPID: %q %q", r.Stdout, r.Stderr)
	}
	if r := bshCommand(h.Clone(), "bash -c 'echo $- $SHLVL'"); r.Stdout != "hBc 2\n" {
		t.Errorf("nested: %q", r.Stdout)
	}
	if r := Exec(ExecRequest{Host: rootHost(t), Line: "echo $-", Sess: bshLive(h)}); r.Stdout != "himBHs\n" {
		t.Errorf("terminal: %q", r.Stdout)
	}
	if o := Run(h.Clone(), "echo \"[$-]\" $HOSTNAME", ""); o.Stdout != "[]\n" {
		t.Errorf("dash: %q", o.Stdout)
	}
	if r := bshCommand(h.Clone(), "history; echo $?"); r.Stdout != "0\n" || r.Stderr != "" {
		t.Errorf("history: %q %q", r.Stdout, r.Stderr)
	}
	r = bshCommand(h.Clone(), "time echo hi")
	if r.Stdout != "hi\n" || !regexp.MustCompile(`^\nreal\t0m0\.\d{3}s\nuser\t0m0\.\d{3}s\nsys\t0m0\.\d{3}s\n$`).MatchString(r.Stderr) {
		t.Errorf("time: %q %q", r.Stdout, r.Stderr)
	}
	if r := bshCommand(h.Clone(), "type time"); r.Stdout != "time is a shell keyword\n" {
		t.Errorf("type time: %q", r.Stdout)
	}
	live := rootHost(t)
	s := bshLive(live)
	for _, l := range []string{"id", "history"} {
		r := Exec(ExecRequest{Host: live.Clone(), Line: l, Sess: s})
		s = &r.Sess
		if l == "history" && (!strings.Contains(r.Stdout, "  id\n") || !strings.HasSuffix(r.Stdout, "  history\n")) {
			t.Errorf("history at the terminal: %q", r.Stdout)
		}
	}
}

// TestBshSessionEnv: sshd and PAM's environment, the client's address in SSH_CONNECTION and
// SSH_CLIENT; a terminal's own on a pty.
func TestBshSessionEnv(t *testing.T) {
	h := testHost(t)
	r := bshCommand(h.Clone(), "env")
	env := "\n" + r.Stdout
	for _, want := range []string{"\nSSH_CONNECTION=198.51.100.7 51234 10.20.3.15 22\n", "\nSSH_CLIENT=198.51.100.7 51234 22\n",
		"\nXDG_RUNTIME_DIR=/run/user/112\n", "\nXDG_SESSION_TYPE=tty\n", "\nXDG_SESSION_CLASS=user\n", "\nMAIL=/var/mail/postgres\n",
		"\nSHLVL=1\n", "\nUSER=postgres\n", "\nHOME=/var/lib/postgresql\n", "\nLANG=C.UTF-8\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %q:\n%s", want, r.Stdout)
		}
	}
	if !regexp.MustCompile(`\nXDG_SESSION_ID=\d+\n`).MatchString(env) {
		t.Errorf("no XDG_SESSION_ID:\n%s", r.Stdout)
	}
	for _, k := range []string{"SSH_TTY=", "MOTD_SHOWN=", "TERM="} {
		if strings.Contains(env, "\n"+k) {
			t.Errorf("no pty, but %s:\n%s", k, r.Stdout)
		}
	}
	live := rootHost(t)
	r = Exec(ExecRequest{Host: live, Line: "env", Sess: bshLive(live)})
	env = "\n" + r.Stdout
	for _, want := range []string{"\nSSH_TTY=/dev/pts/0\n", "\nMOTD_SHOWN=pam\n", "\nTERM=xterm-256color\n", "\nSSH_CLIENT=198.51.100.7 51234 22\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("terminal env lacks %q:\n%s", want, r.Stdout)
		}
	}
}

// TestBshPostgresEnv: the PG* variables pg_ctlcluster sets are the server's (its /proc environ, and
// a shell COPY ... PROGRAM starts), not an ssh login's.
func TestBshPostgresEnv(t *testing.T) {
	h := rootHost(t)
	h.Env = map[string]string{"PGLOCALEDIR": "/usr/share/locale", "PGSYSCONFDIR": "/etc/postgresql-common", "PG_GRANDPARENT_PID": "803"}
	r := bshCommand(h.Clone(), "env; echo \"[$PG_GRANDPARENT_PID]\"")
	if strings.Contains(r.Stdout, "PG_GRANDPARENT_PID=") || strings.Contains(r.Stdout, "PGSYSCONFDIR=") || !strings.HasSuffix(r.Stdout, "[]\n") {
		t.Errorf("an ssh login has the server's env:\n%s", r.Stdout)
	}
	r = Exec(ExecRequest{Host: h.Clone(), Line: "env", Sess: bshLive(h)})
	if strings.Contains(r.Stdout, "PG_GRANDPARENT_PID") {
		t.Errorf("a terminal login has the server's env:\n%s", r.Stdout)
	}
	r = bshCommand(h.Clone(), "cat /proc/812/environ")
	if !strings.Contains(r.Stdout, "PG_GRANDPARENT_PID=803\x00") || !strings.Contains(r.Stdout, "PGSYSCONFDIR=/etc/postgresql-common\x00") {
		t.Errorf("/proc/812/environ: %q %q", r.Stdout, r.Stderr)
	}
	if o := Run(h.Clone(), "env", ""); !strings.Contains(o.Stdout, "PG_GRANDPARENT_PID=803\n") {
		t.Errorf("the server's shell lacks its env: %q", o.Stdout)
	}
}

// bshPs parses ps -ef: pid -> ppid, start, command.
func bshPs(out string) map[int][3]string {
	rows := map[int][3]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		pid, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		rows[pid] = [3]string{f[2], f[4], strings.Join(f[7:], " ")}
	}
	return rows
}

// TestBshExecProcs: ssh's command is bash -c under sshd: user@notty, both started now, and /proc
// shows the same.
func TestBshExecProcs(t *testing.T) {
	h := rootHost(t)
	r := bshCommand(h.Clone(), "echo $$ $PPID; ps -ef; cat /proc/$$/cmdline; echo; ps")
	lines := strings.SplitN(r.Stdout, "\n", 2)
	f := strings.Fields(lines[0])
	if len(f) != 2 {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	self, _ := strconv.Atoi(f[0])
	ppid, _ := strconv.Atoi(f[1])
	rows := bshPs(lines[1])
	now := time.Now().UTC()
	stimes := []string{now.Format("15:04"), now.Add(-time.Minute).Format("15:04")}
	sh, ok := rows[self]
	if !ok || sh[2] != "bash -c echo $$ $PPID; ps -ef; cat /proc/$$/cmdline; echo; ps" || sh[0] != f[1] || (sh[1] != stimes[0] && sh[1] != stimes[1]) {
		t.Errorf("the shell: %v in\n%s", sh, r.Stdout)
	}
	if sd, ok := rows[ppid]; !ok || sd[2] != "sshd: root@notty" || (sd[1] != stimes[0] && sd[1] != stimes[1]) {
		t.Errorf("its sshd: %v in\n%s", sd, r.Stdout)
	} else if priv, ok := rows[atoi(sd[0])]; !ok || priv[2] != "sshd: root [priv]" {
		t.Errorf("sshd's privileged half: %v", priv)
	}
	if strings.Contains(r.Stdout, "sh -c -") {
		t.Errorf("a web shell's process:\n%s", r.Stdout)
	}
	if !strings.Contains(r.Stdout, "bash\x00-c\x00echo") {
		t.Errorf("/proc/$$/cmdline: %s", r.Stdout)
	}
	if !regexp.MustCompile(`\n +` + f[0] + ` \?        00:00:00 bash\n`).MatchString(r.Stdout) {
		t.Errorf("plain ps:\n%s", r.Stdout)
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// TestBshPIDsAdvance: the pids every connection took move the host's pid clock, so a later
// connection's shell has a higher pid and /proc/loadavg's last pid moves on.
func TestBshPIDsAdvance(t *testing.T) {
	h := rootHost(t)
	now := time.Now()
	var ledger []PIDUse
	pid := func(at time.Time) (int, int) {
		since := at.Add(-200 * time.Millisecond).UnixMilli()
		ledger = append(ledger, PIDUse{At: since, N: ConnPIDs(since), Logins: 1})
		r := Exec(ExecRequest{Host: h.Clone(), Line: "echo $$; cut -d' ' -f5 /proc/loadavg", Command: true, Peer: "198.51.100.7:40000",
			Since: since, At: at.UnixMilli(), PIDs: ledger})
		ledger = append(ledger, PIDUse{At: at.UnixMilli(), N: r.PIDs})
		f := strings.Fields(r.Stdout)
		if len(f) != 2 {
			t.Fatalf("%q %q", r.Stdout, r.Stderr)
		}
		return atoi(f[0]), atoi(f[1])
	}
	a, la := pid(now.Add(-2 * time.Second))
	b, lb := pid(now.Add(-time.Second))
	if b <= a || lb <= la || la < a {
		t.Errorf("pids: %d then %d, last pid %d then %d", a, b, la, lb)
	}
}

// TestBshHostname: hostname's answers come from the host's files and address.
func TestBshHostname(t *testing.T) {
	h := rootHost(t)
	r := bshCommand(h.Clone(), "hostname -i; getent hosts $(hostname) | awk '{print $1}'; hostname -A; hostname x; echo $?")
	l := strings.Split(r.Stdout, "\n")
	if len(l) < 4 || l[0] != l[1] || l[3] != "0" {
		t.Errorf("hostname: %q %q", r.Stdout, r.Stderr)
	}
	h.Files["/etc/hosts"] = "127.0.0.1 localhost\n"
	if r := bshCommand(h.Clone(), "hostname -i"); r.Stdout != h.Addr+"\n" {
		t.Errorf("no /etc/hosts entry: %q %q, want %s", r.Stdout, r.Stderr, h.Addr)
	}
	h.Files["/etc/hosts"] = "127.0.0.1 localhost\n10.20.3.15 bwp-db01.prod.internal bwp-db01\n"
	r = bshCommand(h.Clone(), "hostname -i; getent hosts bwp-db01; hostname -A; hostname -a")
	if r.Stdout != "10.20.3.15\n10.20.3.15      bwp-db01.prod.internal bwp-db01\nbwp-db01.prod.internal \nbwp-db01 \n" {
		t.Errorf("from /etc/hosts: %q %q", r.Stdout, r.Stderr)
	}
	if r := bshCommand(testHost(t), "hostname x"); r.Exit != 1 || r.Stderr != "hostname: you must be root to change the host name\n" {
		t.Errorf("as postgres: %+v", r.Out)
	}
	if r := bshCommand(h.Clone(), "dnsdomainname; domainname"); r.Stdout != "\n(none)\n" {
		t.Errorf("domain names: %q %q", r.Stdout, r.Stderr)
	}
}

// TestBshHostnamectl: hostnamectl and timedatectl show what the files and uname show.
func TestBshHostnamectl(t *testing.T) {
	h := rootHost(t)
	r := bshCommand(h.Clone(), "hostnamectl; cat /etc/machine-id /proc/sys/kernel/random/boot_id; uname -r")
	l := strings.Split(strings.TrimSuffix(r.Stdout, "\n"), "\n")
	if len(l) != 14 {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	want := []string{" Static hostname: bwp-db01", "       Icon name: computer-vm", "         Chassis: vm",
		"      Machine ID: " + l[11], "         Boot ID: " + strings.ReplaceAll(l[12], "-", ""), "  Virtualization: microsoft",
		"Operating System: Ubuntu 22.04.5 LTS", "          Kernel: Linux " + l[13], "    Architecture: x86-64",
		" Hardware Vendor: Microsoft Corporation", "  Hardware Model: Virtual Machine"}
	for i, w := range want {
		if l[i] != w {
			t.Errorf("line %d: %q, want %q", i, l[i], w)
		}
	}
	r = bshCommand(h.Clone(), "timedatectl")
	if !regexp.MustCompile(`^               Local time: \w{3} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\n           Universal time: .* UTC\n                 RTC time: .*\n                Time zone: Etc/UTC \(UTC, \+0000\)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n$`).MatchString(r.Stdout) {
		t.Errorf("timedatectl: %q", r.Stdout)
	}
	if r := bshCommand(h.Clone(), "lsb_release -a; lsb_release -sc; lsb_release -x"); r.Stdout != "Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.5 LTS\nRelease:\t22.04\nCodename:\tjammy\njammy\n" ||
		r.Stderr != "No LSB modules are available.\nUsage: lsb_release [options]\n\nlsb_release: error: no such option: -x\n" || r.Exit != 2 {
		t.Errorf("lsb_release: %q %q %d", r.Stdout, r.Stderr, r.Exit)
	}
	if r := bshCommand(h.Clone(), "who -b"); !regexp.MustCompile(`^         system boot  \d{4}-\d\d-\d\d \d\d:\d\d\n$`).MatchString(r.Stdout) {
		t.Errorf("who -b: %q %q", r.Stdout, r.Stderr)
	}
}

// TestBshTty: ssh's command has no terminal; a terminal login has pts/0.
func TestBshTty(t *testing.T) {
	h := rootHost(t)
	if r := bshCommand(h.Clone(), "tty"); r.Stdout != "not a tty\n" || r.Exit != 1 {
		t.Errorf("no pty: %+v", r.Out)
	}
	if r := Exec(ExecRequest{Host: h.Clone(), Line: "tty; tty -s; echo $?", Sess: bshLive(h)}); r.Stdout != "/dev/pts/0\n0\n" {
		t.Errorf("pty: %+v", r.Out)
	}
}

// TestBshSleepClock: sleep moves the session's clock: date and uptime after sleep 2 are two
// seconds on.
func TestBshSleepClock(t *testing.T) {
	h := rootHost(t)
	r := bshCommand(h.Clone(), "date +%s; sleep 2; date +%s; uptime; sleep 3; uptime")
	l := strings.Split(r.Stdout, "\n")
	if len(l) < 4 {
		t.Fatalf("%q", r.Stdout)
	}
	if d := atoi(l[1]) - atoi(l[0]); d < 2 || d > 3 {
		t.Errorf("date moved %d s: %q", d, r.Stdout)
	}
	clock := func(s string) int {
		f := strings.Fields(s)
		tm, _ := time.Parse("15:04:05", f[0])
		return tm.Hour()*3600 + tm.Minute()*60 + tm.Second()
	}
	if d := (clock(l[3]) - clock(l[2]) + 86400) % 86400; d < 3 || d > 4 {
		t.Errorf("uptime moved %d s: %q", d, r.Stdout)
	}
}

// TestBshUncoveredFallback: a use the engine does not cover, with no model answer, is never dash's
// syntax error or Permission denied for root: an unknown option gets the tool's complaint, else
// nothing; a missing program is still not found.
func TestBshUncoveredFallback(t *testing.T) {
	for _, c := range []struct {
		user, cmd, err string
		exit           int
	}{
		{"root", "who am i", "", 0},
		{"root", "who -y", "who: invalid option -- 'y'\nTry 'who --help' for more information.\n", 1},
		{"root", "uname -y", "uname: invalid option -- 'y'\nTry 'uname --help' for more information.\n", 1},
		{"root", "ls -y /", "ls: invalid option -- 'y'\nTry 'ls --help' for more information.\n", 2},
		{"root", "python3 -c 1", "", 0},
		{"root", "usermod -aG sudo postgres", "", 0},
		{"root", "nosuchprog -x", "bash: line 1: nosuchprog: command not found\n", 127},
		{"root", "stat", "stat: missing operand\nTry 'stat --help' for more information.\n", 1},
		{"root", "echo ${x/a/b}", "", 0},
		{"postgres", "python3 -c 1", "bash: line 1: python3: Permission denied\n", 126},
	} {
		h := rootHost(t)
		h.User = c.user
		r := bshCommand(h, c.cmd)
		if r.Stderr != c.err || r.Exit != c.exit || strings.Contains(r.Stderr, "Bad substitution") {
			t.Errorf("%s as %s: %q exit %d, want %q exit %d", c.cmd, c.user, r.Stderr, r.Exit, c.err, c.exit)
		}
	}
	if o := Run(rootHost(t), "who am i; echo $?", ""); strings.Contains(o.Stderr, "Bad substitution") || o.Stdout != "0\n" {
		t.Errorf("sh: %+v", o)
	}
}

// TestBshSSHKeygen: ssh-keygen -l on a host key gives sshd's fingerprint: the key the core sent,
// else the host's own.
func TestBshSSHKeygen(t *testing.T) {
	h := rootHost(t)
	pub := HostKey(h.World, h.Hostname).Public().(ed25519.PublicKey)
	sum := sha256.Sum256(edBlob(pub))
	want := "256 SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + " root@bwp-db01 (ED25519)\n"
	r := bshCommand(h.Clone(), "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
	if r.Stdout != want {
		t.Errorf("own key: %q %q, want %q", r.Stdout, r.Stderr, want)
	}
	other := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	sum = sha256.Sum256(edBlob(other))
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(edBlob(other))
	r = Exec(ExecRequest{Host: h.Clone(), Line: "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key", Command: true, HostKeys: []string{line}})
	if want := "256 SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + " root@bwp-db01 (ED25519)\n"; r.Stdout != want {
		t.Errorf("sent key: %q %q, want %q", r.Stdout, r.Stderr, want)
	}
	if r := bshCommand(h.Clone(), "ssh-keygen -lf /nope.pub"); r.Stderr != "/nope.pub: No such file or directory\r\n" || r.Exit != 255 {
		t.Errorf("missing: %+v", r.Out)
	}
}
