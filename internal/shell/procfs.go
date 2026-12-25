package shell

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The live part of /proc: a directory for each process ps shows, /proc/self, and the kernel files
// that checkers read (uptime, osrelease, hostname, boot_id). The host keeps no records for them:
// each is made when it is read, from the process table and the boot clock. Every procfs entry has
// size 0, as the kernel reports it. Fill's static files (/proc/version, meminfo, cpuinfo...) stay
// in Files.

// procEntries are the files and links in each /proc/<pid> directory.
// shortcut: no fd, maps, limits, task and the rest; add them when a checker reads them.
var procEntries = []string{"cmdline", "comm", "cwd", "environ", "exe", "mounts", "root", "stat", "status"}

// procKernel are the kernel files procfs makes, beside the ones Fill keeps in Files.
var procKernel = map[string]bool{"/proc/uptime": true, "/proc/sys/kernel/osrelease": true, "/proc/sys/kernel/hostname": true,
	"/proc/sys/kernel/random/boot_id": true}

// procDirs are the directories above procKernel's files, with their entries.
// shortcut: only the entries procKernel needs; a real /proc/sys has hundreds.
var procDirs = map[string][]string{"/proc/sys": {"kernel"}, "/proc/sys/kernel": {"hostname", "osrelease", "random"},
	"/proc/sys/kernel/random": {"boot_id"}}

// procViewTTL is how long a run keeps its process table for procfs. A walk of /proc looks up each
// entry, and procTable reads the world's files; a run takes at most maxWall.
const procViewTTL = 2 * time.Second

// procEnvDepth bounds the parent chain environOf walks up to find an environment.
const procEnvDepth = 8

// procView is the process table as procfs shows it, kept for procViewTTL.
type procView struct {
	at    time.Time
	n, ns int // len(h.Procs) and len(h.Started) when it was made
	procs map[int]Proc
}

// procReader is the process that reads /proc now (/proc/self), the shell that started it, and
// their environment and working directory.
type procReader struct {
	self, shell Proc
	env         map[string]string // nil: environOf finds one
	cwd         string
}

// isProcPath reports whether p is /proc or under it.
func isProcPath(p string) bool { return p == "/proc" || strings.HasPrefix(p, "/proc/") }

func (h *Host) procView() *procView {
	now := time.Now()
	if v := h.pv; v != nil && v.n == len(h.Procs) && v.ns == len(h.Started) && now.Sub(v.at) < procViewTTL {
		return v
	}
	v := &procView{at: now, n: len(h.Procs), ns: len(h.Started), procs: map[int]Proc{}}
	for _, p := range h.running(now) {
		v.procs[p.PID] = p
	}
	for _, p := range h.sessProcs() {
		v.procs[p.PID] = p
	}
	h.pv = v
	return v
}

// reader is the process reading /proc now: the run's command (set by sh.call), else the server
// process Self names (Vite's node), else a shell.
func (h *Host) reader() procReader {
	if h.rdMemo != nil && h.rdMemoGen == h.rdGen {
		return *h.rdMemo
	}
	var r procReader
	if h.rd != nil {
		r = h.rd()
	} else {
		pid := h.Self
		if pid <= 0 {
			pid = h.pidAt(time.Now())
		}
		p, ok := h.procView().procs[pid]
		if !ok {
			p = Proc{pid, 1, h.User, "sh"}
		}
		r = procReader{self: p, cwd: h.Cwd}
	}
	h.rdMemo, h.rdMemoGen = &r, h.rdGen
	return r
}

// setReader makes fn the reader of /proc until the returned func restores the one before.
func (h *Host) setReader(fn func() procReader) (restore func()) {
	prev := h.rd
	h.rd = fn
	h.rdGen++
	return func() {
		h.rd = prev
		h.rdGen++
	}
}

// procOf is the process pid as /proc shows it.
func (h *Host) procOf(pid int) (Proc, bool) {
	if pid <= 0 {
		return Proc{}, false
	}
	r := h.reader()
	if pid == r.self.PID {
		return r.self, true
	}
	if p, ok := h.procView().procs[pid]; ok {
		return p, true
	}
	if pid == r.shell.PID {
		return r.shell, true
	}
	return Proc{}, false
}

// procSplit splits /proc/<pid>[/<entry>[/<rest>]].
func procSplit(p string) (pid int, entry, rest string, ok bool) {
	s, found := strings.CutPrefix(p, "/proc/")
	if !found {
		return
	}
	first, after, _ := strings.Cut(s, "/")
	if first == "" || first[0] < '1' || first[0] > '9' || len(first) > 9 {
		return
	}
	n, err := strconv.Atoi(first)
	if err != nil {
		return
	}
	entry, rest, _ = strings.Cut(after, "/")
	return n, entry, rest, true
}

func kthread(p Proc) bool { return strings.HasPrefix(p.Cmd, "[") || p.PID == 2 }

// procKind is what p is under /proc; ok is false for a path procfs leaves to the host's records.
func (h *Host) procKind(p string) (kind, bool) {
	switch {
	case p == "/proc/self":
		return link, true
	case procKernel[p]:
		return file, true
	case procDirs[p] != nil:
		return dir, true
	}
	pid, entry, rest, ok := procSplit(p)
	if !ok {
		return none, false
	}
	pr, found := h.procOf(pid)
	switch {
	case !found:
		return none, true
	case entry == "":
		return dir, true
	case rest != "" || !slices.Contains(procEntries, entry):
		return none, true
	case entry == "cwd" || entry == "exe" || entry == "root":
		if entry == "exe" && kthread(pr) {
			return none, true // shortcut: a kernel thread's exe is a link that cannot be read; here it is left out
		}
		return link, true
	}
	return file, true
}

// procLink is the target of a link under /proc.
func (h *Host) procLink(p string) (string, bool) {
	if p == "/proc/self" {
		return strconv.Itoa(h.reader().self.PID), true
	}
	pid, entry, rest, ok := procSplit(p)
	if !ok || rest != "" || entry != "cwd" && entry != "exe" && entry != "root" {
		return "", false
	}
	pr, found := h.procOf(pid)
	switch {
	case !found:
		return "", false
	case entry == "root":
		return "/", true
	case entry == "cwd":
		return h.procCwd(pr), true
	case kthread(pr):
		return "", false
	}
	return h.procExe(pr), true
}

// linkOf is p's link target, from the host's records or from procfs.
func (h *Host) linkOf(p string) (string, bool) {
	if strings.HasPrefix(p, "/proc/") {
		if t, ok := h.procLink(p); ok {
			return t, true
		}
	}
	t, ok := h.Links[p]
	return t, ok
}

func (h *Host) procCwd(p Proc) string {
	r := h.reader()
	switch {
	case p.PID == r.self.PID || p.PID == r.shell.PID:
		return cmp.Or(r.cwd, h.Cwd, "/")
	case h.isStarted(p.PID): // shortcut: where the session is now, not where it started the program
		return cmp.Or(h.Cwd, "/")
	case strings.HasPrefix(p.Cmd, "-"): // a login shell starts in its home
		if u := h.user(p.User); u != nil {
			return u.Home
		}
	}
	return "/"
}

func (h *Host) isStarted(pid int) bool {
	_, ok := h.started(pid)
	return ok
}

// procExe is the program file a process runs, as the kernel names it: with every link resolved.
func (h *Host) procExe(p Proc) string {
	if st, ok := h.started(p.PID); ok && st.Path != "" {
		return h.resolve(st.Path, true)
	}
	f := strings.Fields(p.Cmd + " x")[0]
	switch {
	case p.PID == 1:
		f = "/sbin/init"
	case strings.HasPrefix(p.Cmd, "sshd: "):
		f = "/usr/sbin/sshd"
	case strings.HasPrefix(p.Cmd, "postgres: "):
		if parent, ok := h.procOf(p.PPID); ok && parent.PID != p.PID {
			return h.procExe(parent)
		}
		f = "postgres"
	case p.Cmd == "(sd-pam)":
		f = "/lib/systemd/systemd"
	}
	f = strings.TrimLeft(f, "-@")
	if !strings.HasPrefix(f, "/") {
		f = h.whichPath(f)
	}
	return h.resolve(f, true)
}

// whichPath finds a program name in the default PATH, or names it under /usr/bin.
func (h *Host) whichPath(name string) string {
	for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"} {
		if _, k := h.stat(d + "/" + name); k == file {
			return d + "/" + name
		}
	}
	return "/usr/bin/" + name
}

// procComm is the kernel's name for a process: its program's name, cut at 15 bytes.
func procComm(cmd string) string {
	if strings.HasPrefix(cmd, "[") {
		return strings.TrimSuffix(cmd[1:], "]")
	}
	if cmd == "(sd-pam)" {
		return cmd
	}
	if cmd == "/sbin/init" || strings.HasPrefix(cmd, "/sbin/init ") {
		return "systemd" // systemd names itself (PR_SET_NAME) whatever it was run as
	}
	f := strings.TrimLeft(strings.TrimSuffix(strings.Fields(cmd + " x")[0], ":"), "-@")
	return truncStr(path.Base(f), 15)
}

// procCmdline is /proc/<pid>/cmdline: the arguments, each ended by a NUL. A process that set its
// title (sshd, postgres) shows the title.
func procCmdline(cmd string) string {
	switch {
	case strings.HasPrefix(cmd, "["):
		return ""
	case strings.HasPrefix(cmd, "sshd: ") || strings.HasPrefix(cmd, "postgres: ") || cmd == "(sd-pam)":
		return cmd + "\x00"
	}
	return strings.Join(strings.Fields(cmd), "\x00") + "\x00"
}

// environOf is a process's environment, as KEY=VALUE lines in the order the kernel shows them.
// Set (Environ) first; else the reader's; else the one set for the command a `sh -c` runs; else
// init's, a kernel thread's (none), a login's (also tmux's or screen's, started from a login), or
// a systemd service's; else its parent's.
func (h *Host) environOf(p Proc) []string {
	r := h.reader()
	for range procEnvDepth {
		if e, ok := h.Environ[p.PID]; ok {
			return sortedEnv(e)
		}
		if (p.PID == r.self.PID || p.PID == r.shell.PID) && r.env != nil {
			return sortedEnv(r.env)
		}
		if e := h.scriptChildEnv(p); e != nil {
			return sortedEnv(e)
		}
		switch {
		case p.PID == 1:
			return []string{"HOME=/", "init=/sbin/init", "NETWORK_SKIP_ENSLAVED=", "TERM=linux", "BOOT_IMAGE=/boot/vmlinuz-" + h.Release(),
				"drop_caps=", "PATH=/sbin:/usr/sbin:/bin:/usr/bin", "PWD=/", "rootmnt=/root"}
		case kthread(p):
			return nil
		case strings.HasPrefix(p.Cmd, "-") || h.isStarted(p.PID) || p.PID == r.self.PID || p.PID == r.shell.PID:
			return sortedEnv(h.loginEnv(p.User))
		case p.PPID <= 1 && userDaemons[procComm(p.Cmd)]:
			return sortedEnv(h.loginEnv(p.User))
		case p.PPID <= 1:
			return h.serviceEnv(p)
		}
		parent, ok := h.procOf(p.PPID)
		if !ok || parent.PID == 1 {
			return h.serviceEnv(p)
		}
		p = parent
	}
	return nil
}

// userDaemons are programs a user starts from a login shell that leave it for init: they keep the
// login's environment, not a systemd service's.
var userDaemons = map[string]bool{"tmux": true, "screen": true, "SCREEN": true}

// scriptChildEnv is the environment set (Environ) for a child of p when p is a `sh -c`: the shell
// passes its own environment to the command unchanged (npm's script shell and Vite's node).
func (h *Host) scriptChildEnv(p Proc) map[string]string {
	f := strings.Fields(p.Cmd)
	if len(f) < 2 || f[1] != "-c" || !slices.Contains([]string{"sh", "dash", "bash"}, path.Base(f[0])) {
		return nil
	}
	for _, pid := range slices.Sorted(maps.Keys(h.Environ)) {
		if c, ok := h.procOf(pid); ok && c.PPID == p.PID && c.PID != p.PID {
			return h.Environ[pid]
		}
	}
	return nil
}

func sortedEnv(e map[string]string) []string {
	out := make([]string, 0, len(e))
	for _, k := range slices.Sorted(maps.Keys(e)) {
		out = append(out, k+"="+e[k])
	}
	return out
}

// loginEnv is a login shell's environment for user.
func (h *Host) loginEnv(user string) map[string]string {
	e := maps.Clone(h.Env)
	if e == nil {
		e = map[string]string{}
	}
	if u := h.user(user); u != nil {
		e["HOME"], e["USER"], e["LOGNAME"], e["SHELL"], e["PWD"] = u.Home, u.Name, u.Name, u.Shell, u.Home
	}
	return e
}

// serviceEnv is the environment systemd gives a service.
func (h *Host) serviceEnv(p Proc) []string {
	key := fmt.Sprint("invocation:", procComm(p.Cmd), h.bootTime().Unix())
	e := []string{"LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		fmt.Sprintf("INVOCATION_ID=%016x%016x", h.mixed(key), h.mixed(key+"#")), fmt.Sprintf("JOURNAL_STREAM=8:%d", 18000+h.mixed(key+"j")%9000)}
	if u := h.user(p.User); u != nil && p.User != "root" {
		e = append(e, "USER="+u.Name, "LOGNAME="+u.Name, "HOME="+u.Home, "SHELL="+u.Shell)
	}
	return e
}

// procContent makes a procfs file's bytes.
func (h *Host) procContent(p string) (string, bool) {
	now := time.Now()
	switch p {
	case "/proc/uptime":
		up := max(now.Sub(h.bootTime()).Seconds(), 1)
		return fmt.Sprintf("%.2f %.2f\n", up, up*2*(0.97+float64(h.mixed("idle")%20)/1000)), true
	case "/proc/sys/kernel/osrelease":
		return h.Release() + "\n", true
	case "/proc/sys/kernel/hostname":
		return h.Hostname + "\n", true
	case "/proc/sys/kernel/random/boot_id":
		return h.bootID() + "\n", true
	}
	pid, entry, rest, ok := procSplit(p)
	if !ok || rest != "" {
		return "", false
	}
	pr, found := h.procOf(pid)
	if !found {
		return "", false
	}
	switch entry {
	case "cmdline":
		return procCmdline(pr.Cmd), true
	case "comm":
		return procComm(pr.Cmd) + "\n", true
	case "environ":
		env := h.environOf(pr)
		if len(env) == 0 {
			return "", true
		}
		return strings.Join(env, "\x00") + "\x00", true
	case "mounts":
		return h.procMounts(), true
	case "stat":
		return h.procStatLine(pr), true
	case "status":
		return h.procStatus(pr), true
	}
	return "", false
}

// bootID is the kernel's random boot_id: new at each boot.
func (h *Host) bootID() string {
	key := fmt.Sprint("boot_id:", h.bootTime().Unix())
	a, b := h.mixed(key), h.mixed(key+"#")
	return fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", uint32(a>>32), uint16(a>>16), uint16(a)&0xfff, uint16(b>>48)&0x3fff|0x8000, b&0xffffffffffff)
}

// procStart is when a process started: the reader just now, others by the pid clock.
func (h *Host) procStart(p Proc) time.Time {
	if p.PID == h.reader().self.PID {
		return time.Now()
	}
	if st, ok := h.started(p.PID); ok {
		return time.Unix(st.Start, 0)
	}
	if p.PID < 1000 {
		return h.bootTime().Add(time.Duration(p.PID) * 10 * time.Millisecond)
	}
	return h.startOf(p.PID)
}

func (h *Host) procState(p Proc) (byte, string) {
	if p.PID == h.reader().self.PID {
		return 'R', "R (running)"
	}
	switch procStat(p)[0] {
	case 'I':
		return 'I', "I (idle)"
	}
	return 'S', "S (sleeping)"
}

// procStatLine is /proc/<pid>/stat (proc(5)): 52 fields.
func (h *Host) procStatLine(p Proc) string {
	st, _ := h.procState(p)
	vsz, rss := h.procMem(p)
	ticks := int64(max(0, h.procStart(p).Sub(h.bootTime()).Seconds()) * 100)
	cpu := h.procCPU(p)
	flags, tty, pgrp := 4194560, 0, p.PID
	if kthread(p) {
		flags, pgrp = 69238880, 0
	}
	if h.live != nil && (strings.HasPrefix(p.Cmd, "-") || p.PID == h.reader().self.PID) {
		tty = 34816 // pts/0
	}
	x := h.hash(fmt.Sprint("flt", p.PID))
	return fmt.Sprintf("%d (%s) %c %d %d %d %d -1 %d %d 0 %d 0 %d %d 0 0 20 0 1 0 %d %d %d 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 %d 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
		p.PID, procComm(p.Cmd), st, p.PPID, pgrp, pgrp, tty, flags, 100+x%9000, x/9000%40, cpu*7/10, cpu*3/10, ticks, vsz*1024, rss/4, x%2)
}

// procCPU is a process's CPU time in clock ticks, as ps's TIME has it.
func (h *Host) procCPU(p Proc) int64 {
	m, s, _ := strings.Cut(h.procTime(p), ":")
	mi, _ := strconv.Atoi(m)
	si, _ := strconv.Atoi(s)
	return int64(mi*60+si) * 100
}

// procStatus is /proc/<pid>/status as Linux 5.15 writes it.
func (h *Host) procStatus(p Proc) string {
	_, state := h.procState(p)
	uid, gid, groups := 0, 0, ""
	if u := h.user(p.User); u != nil {
		uid, gid = u.UID, u.GID
		groups = strconv.Itoa(u.GID) + " "
		for _, g := range u.Groups {
			if n := h.gid(g); n >= 0 && n != u.GID {
				groups += strconv.Itoa(n) + " "
			}
		}
	}
	caps := "000001ffffffffff"
	if uid != 0 {
		caps = "0000000000000000"
	}
	var b strings.Builder
	umask := "0022"
	if kthread(p) {
		umask = "0000"
	}
	fmt.Fprintf(&b, "Name:\t%s\nUmask:\t%s\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\n", procComm(p.Cmd), umask, state, p.PID, p.PID, p.PPID)
	fmt.Fprintf(&b, "Uid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nFDSize:\t64\nGroups:\t%s\n", uid, uid, uid, uid, gid, gid, gid, gid, groups)
	fmt.Fprintf(&b, "NStgid:\t%d\nNSpid:\t%d\nNSpgid:\t%d\nNSsid:\t%d\n", p.PID, p.PID, p.PID, p.PID)
	if !kthread(p) {
		vsz, rss := h.procMem(p)
		x := h.hash(fmt.Sprint("vm", p.PID))
		anon := rss * (30 + int(x%40)) / 100
		fmt.Fprintf(&b, "VmPeak:\t%8d kB\nVmSize:\t%8d kB\nVmLck:\t%8d kB\nVmPin:\t%8d kB\nVmHWM:\t%8d kB\nVmRSS:\t%8d kB\n", vsz+int(x%512)*4, vsz, 0, 0, rss+int(x/7%64)*4, rss)
		fmt.Fprintf(&b, "RssAnon:\t%8d kB\nRssFile:\t%8d kB\nRssShmem:\t%8d kB\nVmData:\t%8d kB\nVmStk:\t%8d kB\nVmExe:\t%8d kB\n", anon, rss-anon, 0, vsz/6&^3, 132, 1084)
		fmt.Fprintf(&b, "VmLib:\t%8d kB\nVmPTE:\t%8d kB\nVmSwap:\t%8d kB\nHugetlbPages:\t%8d kB\nCoreDumping:\t0\nTHP_enabled:\t1\n", vsz/3&^3, 40+int(x%60)*4, 0, 0)
	}
	fmt.Fprintf(&b, "Threads:\t1\nSigQ:\t0/%d\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\n", max(7000, h.mem().total/1024/1024*3941))
	ign, cgt := "0000000000000000", "0000000000000000"
	if !kthread(p) {
		ign, cgt = "0000000000001000", "0000000000014a02"
	} else {
		ign = "ffffffffffffffff"
	}
	fmt.Fprintf(&b, "SigIgn:\t%s\nSigCgt:\t%s\nCapInh:\t0000000000000000\nCapPrm:\t%s\nCapEff:\t%s\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n", ign, cgt, caps, caps)
	b.WriteString("NoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\n")
	b.WriteString("Cpus_allowed:\t3\nCpus_allowed_list:\t0-1\nMems_allowed:\t" + strings.Repeat("00000000,", 31) + "00000001\nMems_allowed_list:\t0\n")
	x := h.hash(fmt.Sprint("ctxt", p.PID))
	fmt.Fprintf(&b, "voluntary_ctxt_switches:\t%d\nnonvoluntary_ctxt_switches:\t%d\n", x%5000, x/5000%300)
	return b.String()
}

// procMtime is a /proc path's time: its process's start, else the boot.
func (h *Host) procMtime(p string) time.Time {
	if pid, _, _, ok := procSplit(p); ok {
		if pr, found := h.procOf(pid); found {
			return h.procStart(pr).UTC().Truncate(time.Second)
		}
	}
	return h.bootTime().Add(2 * time.Second).UTC().Truncate(time.Second)
}

// procMeta is the mode and owner of a path under /proc.
func (h *Host) procMeta(p string, k kind) (mode uint32, owner, group string) {
	mode, owner, group = 0o444, "root", "root"
	switch {
	case k == dir:
		mode = 0o555
	case k == link:
		mode = 0o777
	case p == "/proc/sys/kernel/hostname":
		mode = 0o644
	}
	pid, entry, _, ok := procSplit(p)
	if !ok {
		return
	}
	pr, found := h.procOf(pid)
	if !found {
		return
	}
	owner, group = pr.User, pr.User
	if u := h.user(pr.User); u != nil {
		group = h.groupName(u.GID)
	}
	switch entry {
	case "environ":
		mode = 0o400
	case "comm":
		mode = 0o644
	}
	return
}

// procChildren are the names procfs adds to directory d.
func (h *Host) procChildren(d string) []string {
	if d == "/proc" {
		names := []string{"self", "uptime", "sys"}
		seen := map[int]bool{}
		add := func(pid int) {
			if pid > 0 && !seen[pid] {
				seen[pid] = true
				names = append(names, strconv.Itoa(pid))
			}
		}
		for pid := range h.procView().procs {
			add(pid)
		}
		r := h.reader()
		add(r.self.PID)
		add(r.shell.PID)
		return names
	}
	if kids, ok := procDirs[d]; ok {
		return kids
	}
	pid, entry, _, ok := procSplit(d)
	if !ok || entry != "" {
		return nil
	}
	pr, found := h.procOf(pid)
	if !found {
		return nil
	}
	if kthread(pr) {
		return slices.DeleteFunc(slices.Clone(procEntries), func(e string) bool { return e == "exe" })
	}
	return procEntries
}

// missMax and missPathMax bound the missing list one run reports: a loop over made-up names
// must not fill the event.
const (
	missMax     = 32
	missPathMax = 256
)

// miss records a read under /proc, /sys or /etc that found nothing, for the ssh_cmd event's
// missing list: what a checker looked for that the host lacks.
func (h *Host) miss(p string) {
	if !isProcPath(p) && !strings.HasPrefix(p, "/sys/") && !strings.HasPrefix(p, "/etc/") {
		return
	}
	p = truncStr(p, missPathMax)
	if len(h.missing) < missMax && !slices.Contains(h.missing, p) {
		h.missing = append(h.missing, p)
	}
}
