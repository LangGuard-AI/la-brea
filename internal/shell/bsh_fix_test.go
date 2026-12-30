package shell

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBshMultilineProc: a multi-line ssh command's bash has its /proc entry for what bash reads
// itself (a redirection), its cmdline keeps the command as one argument and its environ is what sshd
// gave it. bash runs the last line's ps in place of itself (exec), so ps has $$ under sshd and there
// is no bash row; with exit after it bash stays, and ps shows the command's newlines as '?'.
func TestBshMultilineProc(t *testing.T) {
	h := rootHost(t)
	line := "echo $$\nread -r l < /proc/$$/status; echo \"$l\"\nexport FOO=1\ncat < /proc/$$/environ; echo\nreadlink /proc/$$/exe\ncat /proc/$$/cmdline; echo\nps -ef"
	r := bshCommand(h.Clone(), line)
	l := strings.SplitN(r.Stdout, "\n", 3)
	if len(l) < 3 || r.Stderr != "" {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	if l[1] != "Name:\tbash" {
		t.Errorf("status by redirection: %q", l[1])
	}
	env, rest, _ := strings.Cut(l[2], "\n")
	if !strings.Contains(env, "\x00SSH_CONNECTION=198.51.100.7 51234 ") || strings.Contains(env, "FOO=") || strings.Contains(env, "PWD=") || strings.Contains(env, "SHLVL=") {
		t.Errorf("environ: %q", env)
	}
	if !strings.HasPrefix(rest, "/usr/bin/bash\n") {
		t.Errorf("exe: %q", rest)
	}
	if !strings.Contains(rest, "\nbash\x00-c\x00"+line+"\x00\n") {
		t.Errorf("cmdline: %q", rest)
	}
	m := regexp.MustCompile(`\nroot +` + l[0] + ` +(\d+) +0 \d\d:\d\d \? +00:00:00 ps -ef\n`).FindStringSubmatch(rest)
	if m == nil || strings.Contains(rest, "bash -c") || !regexp.MustCompile(`\nroot +`+m[1]+` .* sshd: root@notty\n`).MatchString(rest) {
		t.Errorf("ps -ef, run in place of bash:\n%s", rest)
	}
	line += "\nexit 0"
	self, rest, _ := strings.Cut(bshCommand(h.Clone(), line).Stdout, "\n")
	if !regexp.MustCompile(`\nroot +`+self+` +\d+ +0 \d\d:\d\d \? +00:00:00 bash -c `+regexp.QuoteMeta(strings.ReplaceAll(line, "\n", "?"))+`\n`).MatchString(rest) ||
		!regexp.MustCompile(`\nroot +\d+ +`+self+` +0 \d\d:\d\d \? +00:00:00 ps -ef\n`).MatchString(rest) {
		t.Errorf("ps -ef under bash -c:\n%s", rest)
	}
}

// TestBshSleepClockAll: after sleep every clock is the session's: a new file's mtime, free (as
// /proc/meminfo), w's header (as uptime), ps's STIME and a process's start in /proc.
func TestBshSleepClockAll(t *testing.T) {
	h := rootHost(t)
	before := time.Now()
	r := bshCommand(h.Clone(), "sleep 120; touch /tmp/x; stat -c %Y /tmp/x; date +%s; free -k | awk 'NR==2{print $4}'; awk '/^MemFree:/{print $2}' /proc/meminfo; w | head -1; uptime; "+
		"cut -d' ' -f22 /proc/self/stat; cut -d' ' -f1 /proc/uptime; ps -ef | tail -n 1")
	after := time.Now()
	lead := SleepHold(120) // what sleep 120 moves the clock by
	l := strings.Split(r.Stdout, "\n")
	if len(l) < 9 {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	if d := atoi(l[1]) - atoi(l[0]); d < 0 || d > 1 {
		t.Errorf("mtime %s, date %s", l[0], l[1])
	}
	// free and /proc/meminfo read the clock apart: the memory's 5 s bucket may change between them.
	if bucket := func(t time.Time) int64 { return t.Unix() / int64(memBucket/time.Second) }; l[2] != l[3] && bucket(before.Add(lead)) == bucket(after.Add(lead+time.Second)) {
		t.Errorf("free %s, MemFree %s", l[2], l[3])
	}
	if w, u := strings.Fields(l[4]), strings.Fields(l[5]); len(w) == 0 || len(u) == 0 || (clockOf(u[0])-clockOf(w[0])+86400)%86400 > 1 { // a second apart at most, also over midnight
		t.Errorf("w %q, uptime %q", l[4], l[5])
	}
	up, _ := strconv.ParseFloat(l[7], 64)
	if d := float64(atoi(l[6]))/100 - up; math.Abs(d) > 2 {
		t.Errorf("start %s ticks, uptime %s", l[6], l[7])
	}
	if f := strings.Fields(l[8]); len(f) < 8 || f[7] != "ps" || f[4] != before.Add(lead).UTC().Format("15:04") && f[4] != after.Add(lead+time.Second).UTC().Format("15:04") {
		t.Errorf("ps STIME: %q", l[8])
	}
}

func clockOf(s string) int {
	tm, _ := time.Parse("15:04:05", s)
	return tm.Hour()*3600 + tm.Minute()*60 + tm.Second()
}

// TestBshLinenoCompound: bash -c names the line of the string a command is on inside a multi-line
// if, loop, case, group, subshell or function body too, and $LINENO is that line.
func TestBshLinenoCompound(t *testing.T) {
	h := rootHost(t)
	for _, c := range []struct{ line, out, err string }{
		{"if true; then\nnosuch\nfi", "", "bash: line 2: nosuch: command not found\n"},
		{"for i in 1; do\n  :\n  echo $LINENO\n  nosuch\ndone", "3\n", "bash: line 4: nosuch: command not found\n"},
		{"f() {\n  nosuch\n}\n\n\nf", "", "bash: line 2: nosuch: command not found\n"},
		{"case x in\n  x)\n    nosuch;;\nesac", "", "bash: line 3: nosuch: command not found\n"},
		{"if true; then\n  for i in 1; do\n    nosuch\n  done\nfi", "", "bash: line 3: nosuch: command not found\n"},
		{"while true; do\n  break\ndone\nnosuch", "", "bash: line 4: nosuch: command not found\n"},
		{"{ echo a\nnosuch; }", "a\n", "bash: line 2: nosuch: command not found\n"},
		{"(\nnosuch\n)", "", "bash: line 2: nosuch: command not found\n"},
		{"if false; then\n  :\nelse\n  nosuch\nfi; nosuch2", "", "bash: line 4: nosuch: command not found\nbash: line 5: nosuch2: command not found\n"},
		// A function defined again in a subshell or a script is not the shell's.
		{"f() {\n  nosuch\n}\n(f() { :; })\nf", "", "bash: line 2: nosuch: command not found\n"},
		{"f() {\n  nosuch\n}\nprintf '\\n\\n\\nf() { :; }\\n' > /tmp/fl.sh; chmod +x /tmp/fl.sh; /tmp/fl.sh\nf", "", "bash: line 2: nosuch: command not found\n"},
	} {
		if r := bshCommand(h.Clone(), c.line); r.Stdout != c.out || r.Stderr != c.err {
			t.Errorf("%q: %q %q, want %q %q", c.line, r.Stdout, r.Stderr, c.out, c.err)
		}
	}
}

// TestBshExecLoginByConn: ssh's command finds its login in the ledger by the connection's client
// address, also after a merge moved its time; another connection's login at the same time is not
// its own.
func TestBshExecLoginByConn(t *testing.T) {
	h := rootHost(t)
	now := time.Now()
	since := now.Add(-time.Second).UnixMilli()
	run := func(at int64, conn string) ExecResult {
		ledger := []PIDUse{{At: at, N: 20, Logins: 1, Conn: conn}}
		return Exec(ExecRequest{Host: h.Clone(), Line: "true", Command: true, Peer: "198.51.100.7:51234", Local: h.Addr + ":22",
			Since: since, At: now.UnixMilli(), PIDs: ledger})
	}
	if r := run(since-40, "198.51.100.7:51234"); r.PIDs != 1 {
		t.Errorf("own login: %d pids, want 1", r.PIDs)
	}
	if r := run(since, "198.51.100.8:40000"); r.PIDs != 1+ConnPIDs(since) {
		t.Errorf("another's login: %d pids, want %d", r.PIDs, 1+ConnPIDs(since))
	}
}

// TestBshShadowFixed: the shadow tools' forms that need no model print what shadow-utils 4.8.1 on
// Ubuntu 22.04 prints: the usage, useradd -D and passwd -S.
func TestBshShadowFixed(t *testing.T) {
	useradd := shadowTools["useradd"].usage
	if !strings.HasPrefix(useradd, "Usage: useradd [options] LOGIN\n       useradd -D\n       useradd -D [options]\n\nOptions:\n      --badnames                do not check for bad names\n") ||
		!strings.Contains(useradd, "\n  -l, --no-log-init             do not add the user to the lastlog and\n                                faillog databases\n") ||
		!strings.HasSuffix(useradd, "\n      --extrausers              Use the extra users database\n\n") {
		t.Errorf("useradd usage:\n%s", useradd)
	}
	if g := shadowTools["gpasswd"].usage; !strings.HasSuffix(g, "  -A, --administrators ADMIN,...\n                                set the list of administrators for GROUP\nExcept for the -A and -M options, the options cannot be combined.\n") {
		t.Errorf("gpasswd usage:\n%s", g)
	}
	h := rootHost(t)
	h.Files["/etc/shadow"] = "root:$6$aa$bb:19700:0:99999:7:::\npostgres:!:19000::::::\n"
	day, pg := time.Unix(19700*86400, 0).UTC().Format("01/02/2006"), time.Unix(19000*86400, 0).UTC().Format("01/02/2006")
	for _, c := range []struct {
		user, cmd, out, err string
		exit                int
	}{
		{"root", "useradd", "", useradd, 2},
		{"root", "useradd --help", useradd, "", 0},
		{"postgres", "useradd -h", useradd, "", 0},
		{"root", "useradd -m -h", useradd, "", 0},
		{"root", "useradd -Q x1", "", "useradd: invalid option -- 'Q'\n" + useradd, 2},
		{"root", "useradd --nosuch x1", "", "useradd: unrecognized option '--nosuch'\n" + useradd, 2},
		{"root", "useradd -m", "", useradd, 2},
		{"root", "useradd -D", "GROUP=100\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\n", "", 0},
		{"root", "usermod", "", shadowTools["usermod"].usage, 2},
		{"root", "usermod --help", shadowTools["usermod"].usage, "", 0},
		{"root", "usermod -L", "", shadowTools["usermod"].usage, 2},
		{"root", "chage", "", shadowTools["chage"].usage, 2},
		{"postgres", "chage --help", shadowTools["chage"].usage, "", 0},
		{"root", "gpasswd", "", shadowTools["gpasswd"].usage, 2},
		{"root", "gpasswd -x g", "", "gpasswd: invalid option -- 'x'\n" + shadowTools["gpasswd"].usage, 2},
		{"root", "passwd -S", "root P " + day + " 0 99999 7 -1\n", "", 0},
		{"root", "passwd -S postgres", "postgres L " + pg + " -1 -1 -1 -1\n", "", 0},
		{"root", "passwd --status nosuch", "", "passwd: user 'nosuch' does not exist\n", 1},
		{"postgres", "passwd -S", "postgres L " + pg + " -1 -1 -1 -1\n", "", 0},
		{"postgres", "passwd -S root", "", "passwd: You may not view or modify password information for root.\n", 1},
	} {
		hc := h.Clone()
		hc.User = c.user
		r := bshCommand(hc, c.cmd)
		if r.Stdout != c.out || r.Stderr != c.err || r.Exit != c.exit || len(r.Uncovered) != 0 {
			t.Errorf("%s as %s: %q %q exit %d %v", c.cmd, c.user, r.Stdout, r.Stderr, r.Exit, r.Uncovered)
		}
	}
	// Other forms still go to the model: with no answer root's run prints nothing.
	for _, cmd := range []string{"useradd -r svc", "useradd -D -s /bin/bash", "usermod -L postgres", "passwd -l root", "chage -l root", "gpasswd -a postgres sudo", "useradd -R /x x1"} {
		if r := bshCommand(h.Clone(), cmd); r.Stdout != "" || r.Stderr != "" || r.Exit != 0 || len(r.Uncovered) != 1 {
			t.Errorf("%s: %+v", cmd, r.Out)
		}
	}
}

// TestBshSSHKeygenFiles: ssh-keygen -l reads the key file the host has now: a changed .pub, a
// private key without its .pub (the comment in the key), a PEM key, and the errors OpenSSH prints.
func TestBshSSHKeygenFiles(t *testing.T) {
	h := rootHost(t)
	own, _ := hostKeyFile(h.World, h.Hostname, "/etc/ssh/ssh_host_ed25519_key.pub")
	want, _ := keyFingerprint(own, "sha256")
	if r := bshCommand(h.Clone(), "rm /etc/ssh/ssh_host_ed25519_key.pub; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key"); r.Stdout != want || r.Exit != 0 {
		t.Errorf("no .pub: %q %q, want %q", r.Stdout, r.Stderr, want)
	}
	other := ed25519Line(t)
	hc := h.Clone()
	hc.Files["/etc/ssh/ssh_host_ed25519_key.pub"] = other + " admin@laptop\n"
	o, _ := keyFingerprint(other+" admin@laptop", "sha256")
	if r := bshCommand(hc, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key"); r.Stdout != o+o {
		t.Errorf("changed .pub: %q %q, want %q twice", r.Stdout, r.Stderr, o)
	}
	hc = h.Clone()
	hc.Files["/etc/ssh/ssh_host_ed25519_key.pub"] = other + "\n"
	o, _ = keyFingerprint(other+" /etc/ssh/ssh_host_ed25519_key.pub", "sha256")
	if r := bshCommand(hc, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key"); r.Stdout != o {
		t.Errorf(".pub without a comment: %q, want %q", r.Stdout, o)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(k)
	q, _ := k.PublicKey.ECDH()
	blob := append(append(sshStr([]byte("ecdsa-sha2-nistp256")), sshStr([]byte("nistp256"))...), sshStr(q.Bytes())...)
	sum := sha256.Sum256(blob)
	hc = h.Clone()
	hc.Files["/root/id_ecdsa"] = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	hc.Files["/tmp/bad"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
	for _, c := range []struct{ cmd, out, err string }{
		{"ssh-keygen -lf /root/id_ecdsa", "256 SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + " no comment (ECDSA)\n", ""},
		{"ssh-keygen -lf /tmp/bad", "", "/tmp/bad is not a key file.\r\n"},
		{"ssh-keygen -lf /etc/hostname", "", "/etc/hostname is not a public key file.\r\n"},
		{"ssh-keygen -lf /etc", "", "/etc is not a public key file.\r\n"},
		{"ssh-keygen -lf /nope.pub", "", "ssh-keygen: /nope.pub: No such file or directory\r\n"},
	} {
		r := bshCommand(hc.Clone(), c.cmd)
		if r.Stdout != c.out || r.Stderr != c.err || r.Exit != map[bool]int{true: 0, false: 255}[c.err == ""] {
			t.Errorf("%s: %q %q exit %d", c.cmd, r.Stdout, r.Stderr, r.Exit)
		}
	}
}

// ed25519Line is a new ed25519 public key as an authorized_keys line, without a comment.
func ed25519Line(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(edBlob(pub))
}
