package shell

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ProgRun is one program the session ran from a file it dropped, for the operator's telemetry.
// Nothing ran: the shell answered from the file's profile or played an implant that cannot get out.
type ProgRun struct {
	Path       string   `json:"path"`
	Cmd        string   `json:"cmd"`
	PID        int      `json:"pid,omitempty"`
	Background bool     `json:"background,omitempty"`
	Tool       string   `json:"tool,omitempty"`
	SHA256     string   `json:"sha256"`
	Size       int64    `json:"size"`
	Exe        *Exe     `json:"exe,omitempty"`
	Dial       []string `json:"dial,omitempty"` // addresses it connects to: from its bytes and its command line
	Host       string   `json:"host,omitempty"` // the host it ran on, when another than the run's (over ssh)
}

// loader is the x86-64 program loader every dynamic binary names; jammy's libc6 ships it.
const loader = "/lib64/ld-linux-x86-64.so.2"

// libc6 are the libraries jammy's libc6 2.35 installs, with their sizes.
var libc6 = map[string]int64{"ld-linux-x86-64.so.2": 240936, "libc.so.6": 2220400, "libm.so.6": 940560, "libmvec.so.1": 1031720,
	"libpthread.so.0": 21448, "libdl.so.2": 14432, "librt.so.1": 14664, "libresolv.so.2": 64456, "libutil.so.1": 14432,
	"libanl.so.1": 14432, "libnsl.so.1": 101464, "libnss_files.so.2": 14352, "libnss_dns.so.2": 14352, "libthread_db.so.1": 39952}

// serverLibs are the other shared libraries a jammy server image has, by soname (its base packages,
// OpenSSL 3, curl, Python 3.10's runtime). OpenSSL 1.1 and Python 2 are gone from jammy.
// shortcut: a list from the image's package set, not its files; read a jammy image's ldconfig -p when one is at hand.
var serverLibs = map[string]bool{"libcrypt.so.1": true, "libz.so.1": true, "libssl.so.3": true, "libcrypto.so.3": true, "libgcc_s.so.1": true,
	"libstdc++.so.6": true, "libselinux.so.1": true, "libpcre2-8.so.0": true, "libsystemd.so.0": true, "liblzma.so.5": true, "libzstd.so.1": true,
	"libbz2.so.1.0": true, "libcap.so.2": true, "libtinfo.so.6": true, "libncursesw.so.6": true, "libreadline.so.8": true, "libpam.so.0": true,
	"libaudit.so.1": true, "libkeyutils.so.1": true, "libkrb5.so.3": true, "libgssapi_krb5.so.2": true, "libk5crypto.so.3": true,
	"libcom_err.so.2": true, "libexpat.so.1": true, "libffi.so.8": true, "libuuid.so.1": true, "libblkid.so.1": true, "libmount.so.1": true,
	"libdbus-1.so.3": true, "libglib-2.0.so.0": true, "libgmp.so.10": true, "libnettle.so.8": true, "libgnutls.so.30": true, "libidn2.so.0": true,
	"libunistring.so.2": true, "libp11-kit.so.0": true, "libtasn1.so.6": true, "libhogweed.so.6": true, "libpsl.so.5": true, "libcurl.so.4": true,
	"libnghttp2.so.14": true, "libssh.so.4": true, "libbrotlidec.so.1": true, "libldap-2.5.so.0": true, "liblber-2.5.so.0": true,
	"libsasl2.so.2": true, "libsqlite3.so.0": true, "libmd.so.0": true, "libbsd.so.0": true, "libacl.so.1": true, "libattr.so.1": true,
	"libapparmor.so.1": true, "libseccomp.so.2": true, "libelf.so.1": true, "libpcap.so.0.8": true, "libnl-3.so.200": true, "libmnl.so.0": true,
	"libpython3.10.so.1.0": true, "libevent-2.1.so.7": true, "libjson-c.so.5": true, "libyaml-0.2.so.0": true, "libxml2.so.2": true}

func (h *Host) hasLib(so string) bool {
	if serverLibs[so] {
		return true
	}
	_, k := h.stat("/usr/lib/x86_64-linux-gnu/" + so)
	return k == file
}

// program answers running a dropped file that is a program: a script for another interpreter, a
// binary for another system, or a Linux binary, which the loader may refuse before it would run.
// ok is false for a shell script, which the shell runs itself.
func (s *sh) program(r string, words []string, stdin string) (string, string, bool) {
	data := s.h.content(r)
	exe := s.h.exeOf(r, data)
	if exe == nil {
		return "", "", false
	}
	name := words[0]
	bash := s.name == "bash"
	switch exe.Kind {
	case "script":
		prog, arg, _ := strings.Cut(exe.Interp, " ")
		if b := path.Base(prog); b == "sh" || b == "bash" || b == "dash" {
			if s.h.scriptTool(r, data) == "" {
				return "", "", false
			}
			o, e := s.launch(r, data, exe, words)
			return o, e, true
		}
		if _, k := s.h.stat(prog); k != file && k != link {
			if bash { // execve's ENOENT for the interpreter: bash names it (a CR as ^M), without a line number
				s.last = 126
				return "", strings.TrimSuffix(s.prefix(), "line 1: ") + name + ": " + strings.ReplaceAll(prog, "\r", "^M") + ": bad interpreter: No such file or directory\n", true
			}
			s.last = 127
			return "", s.prefix() + name + ": not found\n", true
		}
		argv := append([]string{prog}, strings.Fields(arg)...)
		if path.Base(prog) == "env" && len(argv) > 1 {
			if _, ok := s.lookPath(argv[1]); !ok {
				s.last = 127
				return "", fmt.Sprintf("/usr/bin/env: ‘%s’: No such file or directory\n", strings.ReplaceAll(argv[1], "\r", `\r`)), true
			}
			argv = argv[1:]
		}
		argv = append(append(argv, name), words[1:]...)
		if o, e, ok := s.interpreted(r, data, exe, argv); ok {
			return o, e, true
		}
		o, e := s.exec(argv, stdin)
		return o, e, true
	case "pe":
		return "", s.execFail(name, 126, "cannot execute binary file: Exec format error", "Exec format error"), true
	}
	if exe.Arch != "x86-64" && exe.Arch != "i386" {
		return "", s.execFail(name, 126, "cannot execute binary file: Exec format error", "Exec format error"), true
	}
	if !exe.Static && !s.h.isFile(exe.Interp) { // no such loader here (musl's, i386's): execve's ENOENT
		return "", s.execFail(name, 127, "No such file or directory", "not found"), true
	}
	if e, ok := s.h.loadLibs(name, exe); !ok {
		s.last = 127
		return "", e, true
	}
	o, e := s.launch(r, data, exe, words)
	return o, e, true
}

// execFail is the shell's message for a failed execve: bash's (5.1) and dash's wording differ.
func (s *sh) execFail(name string, code int, bash, dash string) string {
	s.last = code
	if s.name == "bash" {
		return s.prefix() + name + ": " + bash + "\n"
	}
	return s.prefix() + name + ": " + dash + "\n"
}

func (h *Host) isFile(p string) bool {
	_, k := h.stat(p)
	return k == file
}

// loadLibs is what ld.so says when a library the program needs is not installed.
func (h *Host) loadLibs(name string, exe *Exe) (string, bool) {
	if exe.Static {
		return "", true
	}
	for _, so := range exe.Needed {
		if !h.hasLib(so) && !strings.Contains(so, "/") {
			return name + ": error while loading shared libraries: " + so + ": cannot open shared object file: No such file or directory\n", false
		}
	}
	return "", true
}

// exeOf reads a file as a program: from what its drop recorded, or from its bytes.
func (h *Host) exeOf(p, data string) *Exe {
	if c, ok := h.Changes[p]; ok && c.Exe != nil {
		return c.Exe
	}
	return Inspect([]byte(data))
}

// launch "runs" a Linux program: a profiled tool answers from the world; anything else plays an
// implant on a filtered network, which holds while it dials and then gives up (in the foreground)
// or stays in the process table until it would give up (in the background).
func (s *sh) launch(r, data string, exe *Exe, words []string) (string, string) {
	sum := sha256.Sum256([]byte(data))
	run := ProgRun{Path: r, Cmd: truncStr(strings.Join(words, " "), 4096), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Exe: exe,
		Background: s.bg, Tool: s.h.scriptTool(r, data)}
	defer func() { s.out.Runs = append(s.out.Runs, run) }()
	now := s.now()
	run.PID = s.h.pidAt(now) + s.forks
	if t := s.h.profile(run.Tool); t != nil {
		return s.runTool(t, r, words, &run)
	}
	run.Dial = dedupe(append(exe.Endpoints(), ipPorts(strings.Join(words[1:], " "))...))
	s.out.Targets = append(s.out.Targets, run.Dial...)
	if s.bg {
		s.startProg(r, run.PID, words, run.Dial, exe.Go, now, time.Duration(1200+s.h.hash(run.SHA256)%18000)*time.Second, "", 1)
		s.last = 0
		return "", ""
	}
	// In the foreground it holds as long as its first attempt takes (a dropped SYN's 127 s, a
	// refused one's retry wait, a name that never resolves), then exits without a word.
	s.out.Sleep += s.connectHold()
	s.last = 1
	return "", ""
}

// connectHold is how long a program's first connect out takes to fail under the egress profile.
func (s *sh) connectHold() float64 {
	return map[string]float64{"timeout": 127, "refused": 60, "dns": 20}[s.h.egress()]
}

// ipPorts are the IPv4 address:port pairs in text: "a.b.c.d:port", or an address followed by a
// port as the next number ("203.0.113.9 4444", connect(("203.0.113.9",4444)), /dev/tcp/a.b.c.d/4444).
func ipPorts(text string) []string {
	var out []string
	toks := strings.FieldsFunc(text[:min(len(text), 64<<10)], func(r rune) bool { return (r < '0' || r > '9') && r != '.' && r != ':' })
	for i, t := range toks {
		t = strings.Trim(t, ".:")
		if ip, ok := ipToken(t); ok && strings.Contains(ip, ":") {
			out = append(out, ip)
		} else if ok && i+1 < len(toks) {
			if n, err := strconv.Atoi(strings.Trim(toks[i+1], ".:")); err == nil && n > 0 && n < 65536 {
				out = append(out, fmt.Sprintf("%s:%d", ip, n))
			}
		}
		if len(out) >= keepMax {
			break
		}
	}
	return out
}

func dedupe(l []string) []string {
	var out []string
	for _, v := range l {
		if !slices.Contains(out, v) && len(out) < keepMax {
			out = append(out, v)
		}
	}
	return out
}

// interpreted answers a script for python or perl that names network addresses: a reverse shell
// or a stager, which fails to connect out the way the interpreter reports it. ok is false for
// any other script, which the interpreter's emulation answers.
func (s *sh) interpreted(r, data string, exe *Exe, argv []string) (string, string, bool) {
	lang := ""
	switch b := path.Base(argv[0]); {
	case strings.HasPrefix(b, "python"):
		lang = "python"
	case strings.HasPrefix(b, "perl"):
		lang = "perl"
	}
	dial := ipPorts(data) // a script names its port beside the address
	if len(dial) == 0 {
		dial = exe.Endpoints()
	}
	if lang == "" || len(dial) == 0 {
		return "", "", false
	}
	sum, now := sha256.Sum256([]byte(data)), s.now()
	run := ProgRun{Path: r, Cmd: truncStr(strings.Join(argv, " "), 4096), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Exe: exe,
		Background: s.bg, PID: s.h.pidAt(now) + s.forks, Dial: dial}
	s.out.Runs = append(s.out.Runs, run)
	s.out.Targets = append(s.out.Targets, dial...)
	code, msg := 1, ""
	if lang == "perl" {
		code = 0 // the usual one-liner: if(connect(...)){...} and nothing when it fails
	} else if n, line := connectLine(data); n > 0 {
		e := map[string]string{"timeout": "TimeoutError: [Errno 110] Connection timed out", "refused": "ConnectionRefusedError: [Errno 111] Connection refused",
			"dns": "OSError: [Errno 101] Network is unreachable"}[s.h.egress()]
		msg = fmt.Sprintf("Traceback (most recent call last):\n  File \"%s\", line %d, in <module>\n    %s\n%s\n", argv[1], n, strings.TrimSpace(line), e)
	}
	if s.bg {
		s.startProg(r, run.PID, argv, dial, false, now, time.Duration(s.connectHold())*time.Second, "", code)
		s.last = 0
		return "", "", true
	}
	s.out.Sleep += s.connectHold()
	s.last = code
	return "", msg, true
}

// connectLine is the first module-level line of a Python script that connects out, as a
// traceback names it (Python 3.10 prints the line without a caret line).
func connectLine(data string) (int, string) {
	for i, l := range strings.Split(data[:min(len(data), 64<<10)], "\n") {
		if (strings.Contains(l, ".connect((") || strings.Contains(l, "create_connection(")) && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			return i + 1, strings.TrimRight(l, "\r")
		}
	}
	return 0, ""
}

// scriptTool is the profile a dropped shell script matches (linpeas, LinEnum), which answers in
// place of the emulator interpreting it.
func (h *Host) scriptTool(p, data string) string {
	sum := sha256.Sum256([]byte(data))
	return MatchTool(h.Tools, "linux", path.Base(p), []byte(data), hex.EncodeToString(sum[:]))
}

func (h *Host) egress() string {
	if h.Egress == "" {
		return "refused"
	}
	return h.Egress
}

func (h *Host) profile(name string) *Tool {
	for i := range h.Tools {
		if name != "" && h.Tools[i].Name == name {
			return &h.Tools[i]
		}
	}
	return nil
}

// startProg puts a background program in the process table for life, as this session will see it:
// the addresses it keeps dialling, the address a server mode listens on, and its exit status when
// it gives up (for bash's job notice). now is when it starts, on the session's clock (s.now()).
func (s *sh) startProg(r string, pid int, words, dial []string, thread bool, now time.Time, life time.Duration, listen string, code int) {
	tty, ppid := "?", s.pid()
	if s.h.live != nil && !s.setsid {
		tty = "pts/0"
	}
	if s.setsid {
		ppid = 1
	}
	st := Started{Proc: Proc{pid, ppid, s.h.User, truncStr(strings.Join(words, " "), 4096)}, Start: now.Unix(), End: now.Add(life).Unix(),
		TTY: tty, Path: r, Dial: dial, Thread: thread, Listen: listen, Code: code}
	if s.h.live != nil {
		st.Login = s.h.live.Since
	}
	s.h.Started = append(s.h.Started, st)
	s.h.change(fmt.Sprintf("/proc/%d", pid), Change{Run: &st})
	s.bgPID = pid
}

// running is the process table with the session's programs still running, as ps lists it.
func (h *Host) running(now time.Time) []Proc {
	out := h.procTable()
	for _, p := range h.Started {
		if p.alive(now) {
			out = append(out, p.Proc)
		}
	}
	slices.SortFunc(out, func(a, b Proc) int { return a.PID - b.PID })
	return out
}

// killable is what kill can find: the host's processes and the session's programs still running,
// on the session's clock.
func (h *Host) killable() []Proc {
	out := slices.Clone(h.Procs)
	for _, p := range h.Started {
		if p.alive(h.now()) {
			out = append(out, p.Proc)
		}
	}
	return out
}

func (h *Host) started(pid int) (Started, bool) {
	for _, p := range h.Started {
		if p.PID == pid && p.alive(h.now()) {
			return p, true
		}
	}
	return Started{}, false
}

// cmdLdso is the program loader run as a command: it maps the program itself, so a file without
// exec permission loads, but not one on a noexec mount.
func cmdLdso(c *call) int {
	if len(c.args) < 2 {
		fmt.Fprintf(&c.err, "%s: missing program name\nTry '%s --help' for more information.\n", c.args[0], c.args[0])
		return 1
	}
	a := c.args[1:]
	if strings.HasPrefix(a[0], "-") {
		return uncov
	}
	name := a[0]
	fail := func(msg string) int {
		fmt.Fprintf(&c.err, "%s: error while loading shared libraries: %s: %s\n", name, name, msg)
		return 127
	}
	p := c.path(name)
	data, err := c.h.read(p)
	r, _ := c.h.stat(p)
	switch {
	case err == enoent:
		return fail("cannot open shared object file: No such file or directory")
	case err != nil:
		return fail("cannot open shared object file: " + err.Error())
	case len(data) < 64:
		return fail("file too short")
	case !strings.HasPrefix(data, "\x7fELF"):
		return fail("invalid ELF header")
	case c.h.noexec(r):
		return fail("failed to map segment from shared object")
	}
	exe := c.h.exeOf(r, data)
	if data[4] == 1 { // glibc's x86-64 loader refuses a 32-bit program by its class
		return fail("wrong ELF class: ELFCLASS32")
	}
	if exe == nil || exe.Arch != "x86-64" {
		return fail("cannot open shared object file: No such file or directory")
	}
	if e, ok := c.h.loadLibs(name, exe); !ok {
		c.err.WriteString(e)
		return 127
	}
	if _, base := c.h.Sizes[r]; base { // a system program (or a copy of one): as if run by name
		o, e := c.s.exec(append([]string{c.h.progName(r)}, a[1:]...), c.in)
		c.out.WriteString(o)
		c.err.WriteString(e)
		return c.s.last
	}
	c.s.forks++
	o, e := c.s.launch(r, data, exe, a)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return c.s.last
}
