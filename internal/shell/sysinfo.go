package shell

import (
	"fmt"
	"math"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Hardware and login commands every Ubuntu server has, answered from the same facts as /proc
// (two vCPUs under Hyper-V, on-prem or Azure) and uptime.

func cmdNproc(c *call) int {
	if len(c.args) > 1 && c.args[1] != "--all" {
		return uncov
	}
	c.out.WriteString("2\n")
	return 0
}

func cmdLscpu(c *call) int {
	if len(c.args) > 1 {
		return uncov
	}
	name, model, step, _, cache := c.h.cpu()
	threads, cores := c.h.cpuTopology()
	l1d, l1i, l2 := c.h.coreCaches()
	per := func(kib int) string { // lscpu sums a cache over its instances, one per core
		if cores == 1 {
			return lscpuSize(kib) + " (1 instance)"
		}
		return fmt.Sprintf("%s (%d instances)", lscpuSize(kib*cores), cores)
	}
	fmt.Fprintf(&c.out, `Architecture:                    x86_64
CPU op-mode(s):                  32-bit, 64-bit
Address sizes:                   46 bits physical, 48 bits virtual
Byte Order:                      Little Endian
CPU(s):                          2
On-line CPU(s) list:             0,1
Vendor ID:                       GenuineIntel
Model name:                      %s
CPU family:                      6
Model:                           %d
Thread(s) per core:              %d
Core(s) per socket:              %d
Socket(s):                       1
Stepping:                        %d
BogoMIPS:                        %.2f
Hypervisor vendor:               Microsoft
Virtualization type:             full
L1d cache:                       %s
L1i cache:                       %s
L2 cache:                        %s
L3 cache:                        %s (1 instance)
NUMA node(s):                    1
NUMA node0 CPU(s):               0,1
`, name, model, threads, cores, step, c.h.bogomips(), per(l1d), per(l1i), per(l2), lscpuSize(cache))
	return 0
}

// lscpuSize is a size in KiB as util-linux writes it: KiB under a MiB, else MiB to one decimal, with
// no decimal when it rounds to zero.
func lscpuSize(kib int) string {
	if kib < 1024 {
		return fmt.Sprintf("%d KiB", kib)
	}
	n, frac := kib/1024, (kib%1024+50)/100
	if frac == 10 {
		n, frac = n+1, 0
	}
	if frac == 0 {
		return fmt.Sprintf("%d MiB", n)
	}
	return fmt.Sprintf("%d.%d MiB", n, frac)
}

func cmdDetectVirt(c *call) int {
	c.out.WriteString("microsoft\n")
	return 0
}

func cmdDmidecode(c *call) int {
	if c.h.User == "root" {
		return uncov // no session gets root (sudo and su always refuse), so this is the model's
	}
	c.err.WriteString("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\n/dev/mem: Permission denied\n")
	return 1
}

// cmdGetent answers the passwd and group databases from the host's files.
func cmdGetent(c *call) int {
	if len(c.args) < 2 {
		return uncov
	}
	if a := c.args[1]; a == "hosts" || a == "ahosts" || a == "ahostsv4" {
		return cmdGetentHosts(c)
	}
	file := map[string]string{"passwd": "/etc/passwd", "group": "/etc/group"}[c.args[1]]
	if file == "" {
		return uncov
	}
	keys := c.args[2:]
	found := 0
	for _, l := range lines(c.h.content(file)) {
		f := strings.Split(l, ":")
		if len(keys) == 0 {
			c.out.WriteString(l + "\n")
			continue
		}
		for _, k := range keys {
			if len(f) > 2 && (f[0] == k || f[2] == k) {
				c.out.WriteString(l + "\n")
				found++
			}
		}
	}
	if len(keys) > 0 && found < len(keys) {
		return 2 // a key not found
	}
	return 0
}

// cmdW lists the live ssh login, if the shell is one; a web application's commands have no terminal.
func cmdW(c *call) int {
	set, _, rest, ok := c.flags("hs", "")
	if !ok || len(rest) > 0 {
		return uncov
	}
	if !set['h'] {
		up := uptimeLine(c.h)
		c.out.WriteString(up)
		c.out.WriteString("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n")
	}
	c.out.WriteString(c.h.utmpRow(strings.Join(c.args, " ")))
	return 0
}

// cmdWho is who and users (coreutils 8.32): the live ssh login.
func cmdWho(c *call) int {
	if len(c.args) > 1 {
		return uncov
	}
	if l := c.h.live; l != nil && c.args[0] == "users" {
		c.out.WriteString(c.h.User + "\n")
	} else if l != nil {
		fmt.Fprintf(&c.out, "%-8s %-12s %s (%s)\n", c.h.User, "pts/0", time.Unix(l.Since, 0).UTC().Format("2006-01-02 15:04"), l.From)
	}
	return 0
}

// uptimeLine is uptime's line on the run's clock (after its sleeps), as w and top head theirs.
func uptimeLine(h *Host) string { return uptimeAt(h, h.now()) }

// loadAvg is the kernel's 1-, 5- and 15-minute load averages at now: every 5 s each damps in how many
// tasks were runnable then, over the past hour from where they had settled; that is the host's idle
// hum, minute by minute, and now and then a busy minute (a job, a burst of requests).
func (h *Host) loadAvg(now time.Time) [3]float64 {
	base := 0.02 + float64(h.mixed("load")%8)/100
	l, runnable, minute := [3]float64{base, base, base}, 0.0, int64(-1)
	for t := now.Add(-time.Hour).Truncate(5 * time.Second); !t.After(now); t = t.Add(5 * time.Second) {
		if m := t.Unix() / 60; m != minute {
			minute = m
			x := h.mixed(fmt.Sprint("load:", m))
			runnable = base * float64(x%200) / 100
			if x>>8%30 == 0 {
				runnable += 0.4 + float64(x>>16%100)/100
			}
		}
		for i, span := range []float64{1, 5, 15} {
			e := math.Exp(-5 / (60 * span))
			l[i] = l[i]*e + runnable*(1-e)
		}
	}
	return l
}

// procLoadavg is /proc/loadavg: the load averages, the runnable and all tasks (threads too), and the
// newest pid.
// shortcut: the threads past one a process are a stable guess, count them per service if ps -L shows them.
func (h *Host) procLoadavg(now time.Time) string {
	l := h.loadAvg(now)
	return fmt.Sprintf("%.2f %.2f %.2f 1/%d %d\n", l[0], l[1], l[2], len(h.Procs)+60+int(h.hash("threads")%90), h.pidAt(now)-1)
}

// cmdLast shows wtmp since the last boot: the boot itself, no interactive logins.
func cmdLast(c *call) int {
	for i, a := range c.args { // last -10 is last -n 10
		if n := strings.TrimPrefix(a, "-"); i > 0 && n != a && n != "" && strings.Trim(n, "0123456789") == "" {
			c.args = slices.Concat(c.args[:i], []string{"-n", n}, c.args[i+1:])
			break
		}
	}
	_, vals, rest, ok := c.flags("aFiwx", "n")
	limit, err := strconv.Atoi(vals['n'])
	if !ok || len(rest) > 1 || len(rest) == 1 && rest[0] != "reboot" || vals['n'] != "" && (err != nil || limit < 1) {
		return uncov
	}
	boot, now := c.h.bootTime().UTC(), time.Now().UTC()
	rot := c.h.wtmpRotated(now) // logrotate.d/wtmp: monthly, rotate 1
	type rec struct {
		t time.Time
		s string
	}
	var recs []rec
	add := func(user, ip string, in time.Time, end string) {
		recs = append(recs, rec{in, fmt.Sprintf("%-8.8s pts/0        %-16.16s %s %s\n", user, ip, in.Format("Mon Jan _2 15:04"), end)})
	}
	span := func(d time.Duration) string { return fmt.Sprintf("(%02d:%02d)", int(d.Hours()), int(d.Minutes())%60) }
	if boot.After(rot) {
		recs = append(recs, rec{boot, fmt.Sprintf("reboot   system boot  %-16.16s %s   still running\n", c.h.Release(), boot.Format("Mon Jan _2 15:04"))})
	}
	for d := rot.Truncate(24 * time.Hour); !d.After(now) && len(rest) == 0; d = d.Add(24 * time.Hour) {
		if in, out, user, ip, _, ok := c.h.loginOn(d); ok && !in.Before(rot) && (out.Before(boot) || !in.Before(boot)) && !out.After(now) {
			add(user, ip, in, "- "+out.Format("15:04")+"  "+span(out.Sub(in)))
		}
	}
	if in, out, user, ip, ok := c.h.rebootLogin(); ok && in.After(rot) && len(rest) == 0 { // the session that patched and rebooted it
		add(user, ip, in, "- down   "+span(out.Sub(in)))
	}
	if l := c.h.live; l != nil && len(rest) == 0 {
		add(c.h.User, l.From, time.Unix(l.Since, 0).UTC(), "  still logged in")
	}
	slices.SortFunc(recs, func(a, b rec) int { return a.t.Compare(b.t) })
	begins := rot // an empty wtmp begins when logrotate made it
	var rows []string
	for i, r := range recs {
		if i == 0 {
			begins = r.t
		}
		rows = append(rows, r.s)
	}
	slices.Reverse(rows)
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	c.out.WriteString(strings.Join(rows, ""))
	fmt.Fprintf(&c.out, "\nwtmp begins %s\n", begins.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

// wtmpRotated is when logrotate last started a new wtmp: its first daily run of the month.
func (h *Host) wtmpRotated(now time.Time) time.Time {
	first := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), 1, 0, int(h.mixed("logrotate")%50), 1, 0, time.UTC)
	}
	if r := first(now); !r.After(now) {
		return r
	}
	return first(now.AddDate(0, 0, -now.Day()))
}

// cmdUlimit is dash's builtin: the limits of a service account's shell; raising one quietly succeeds.
func cmdUlimit(c *call) int {
	args := c.args[1:]
	limits := []struct{ flag, name, v string }{{"t", "time(seconds)", "unlimited"}, {"f", "file(blocks)", "unlimited"},
		{"d", "data(kbytes)", "unlimited"}, {"s", "stack(kbytes)", "8192"}, {"c", "coredump(blocks)", "0"},
		{"m", "memory(kbytes)", "unlimited"}, {"l", "locked memory(kbytes)", "65536"}, {"p", "process", fmt.Sprint(c.h.mem().total / 258)},
		{"n", "nofiles", "1024"}, {"v", "vmemory(kbytes)", "unlimited"}, {"w", "locks", "unlimited"}, {"r", "rtprio", "0"}}
	switch {
	case len(args) == 0:
		c.out.WriteString("unlimited\n")
	case args[0] == "-a":
		for _, l := range limits {
			fmt.Fprintf(&c.out, "%-20s %s\n", l.name, l.v)
		}
	case len(args) >= 2: // setting a limit
	default:
		for _, l := range limits {
			if args[0] == "-"+l.flag || args[0] == "-H"+l.flag || args[0] == "-S"+l.flag {
				c.out.WriteString(l.v + "\n")
				return 0
			}
		}
		return uncov
	}
	return 0
}

// devRead is what reading a character device gives: 4 KiB of random bytes or zeros, not an endless
// stream, so a reply stays bounded; callers that want more (dd) read it again.
func devRead(p string) (string, bool) {
	switch p {
	case "/dev/urandom", "/dev/random":
		b := make([]byte, 4096)
		for i := range b {
			b[i] = byte(rand.Uint32())
		}
		return string(b), true
	case "/dev/zero":
		return string(make([]byte, 4096)), true
	case "/dev/null":
		return "", true
	}
	return "", false
}

// ---- wrappers that run the rest of the line, and small coreutils ----

// cmdWrap runs the command after a wrapper's own options: nohup, setsid, nice, timeout, stdbuf.
func cmdWrap(c *call) int {
	name, args := c.args[0], c.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		takes := name == "nice" && args[0] == "-n" || name == "timeout" && (args[0] == "-s" || args[0] == "-k")
		args = args[1:]
		if takes && len(args) > 0 {
			args = args[1:]
		}
	}
	limit := -1.0
	if name == "timeout" && len(args) > 0 { // the duration
		d := args[0]
		mult := map[byte]float64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400}[d[len(d)-1]]
		if mult != 0 {
			d = d[:len(d)-1]
		} else {
			mult = 1
		}
		n, err := strconv.ParseFloat(d, 64)
		if err != nil || n < 0 {
			fmt.Fprintf(&c.err, "timeout: invalid time interval ‘%s’\nTry 'timeout --help' for more information.\n", args[0])
			return 125
		}
		if n > 0 {
			limit = n * mult
		}
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintf(&c.err, "%s: missing operand\nTry '%s --help' for more information.\n", name, name)
		return 125
	}
	if code, msg := c.s.execCheck(args[0]); code != 0 { // the wrapper's own exec error
		c.err.WriteString(wrapFail(name, args[0], msg))
		if name == "setsid" && c.s.h.live != nil { // on a terminal setsid forks first: the parent returns 0
			return 0
		}
		return code
	}
	if name == "nohup" && c.s.h.live != nil {
		if c.s.tty[0] { // its output goes to nohup.out, not the terminal
			c.err.WriteString("nohup: ignoring input and appending output to 'nohup.out'\n")
			defer func() {
				if err := c.h.write(c.path("nohup.out"), c.out.String(), true); err == nil {
					c.out.Reset()
				}
			}()
		} else {
			c.err.WriteString("nohup: ignoring input\n")
		}
	}
	if name == "setsid" { // a new session, no terminal; under job control it forks and returns at once
		defer func(sid, bg bool) { c.s.setsid, c.s.bg = sid, bg }(c.s.setsid, c.s.bg)
		c.s.setsid, c.s.bg = true, c.s.bg || c.s.h.live != nil
	}
	before := c.s.out.Sleep
	o, e := c.s.exec(args, c.in)
	c.out.WriteString(o)
	c.err.WriteString(e)
	if limit >= 0 && c.s.out.Sleep-before > limit { // timeout kills it when the time is up
		c.s.out.Sleep = before + limit
		return 124
	}
	return c.s.last
}

// execCheck is execve's answer for a program before it runs: 126 for EACCES (no x bit, a
// directory, a noexec mount), 127 for ENOENT, with the error's text.
func (s *sh) execCheck(name string) (int, string) {
	p, ok := s.lookPath(name)
	if !ok {
		if _, b := builtins[name]; b && !strings.Contains(name, "/") {
			return 127, "No such file or directory"
		}
		if strings.Contains(name, "/") || commands[name] == nil {
			return 127, "No such file or directory"
		}
		return 0, ""
	}
	r, k := s.h.stat(p)
	if k == dir || !s.h.can(r, k, 1) || !s.h.reachable(r) || s.h.noexec(r) {
		return 126, "Permission denied"
	}
	return 0, ""
}

// wrapFail is a wrapper's message when it cannot run its program (coreutils 8.32, util-linux 2.37).
func wrapFail(name, prog, msg string) string {
	switch name {
	case "nohup":
		return fmt.Sprintf("nohup: failed to run command '%s': %s\n", prog, msg)
	case "timeout", "stdbuf":
		return fmt.Sprintf("%s: failed to run command ‘%s’: %s\n", name, prog, msg)
	case "setsid":
		return fmt.Sprintf("setsid: failed to execute %s: %s\n", prog, msg)
	}
	return fmt.Sprintf("%s: ‘%s’: %s\n", name, prog, msg)
}

// cmdPkill signals processes by name (pkill, killall); a service account may signal only its own.
func cmdPkill(c *call) int {
	full := slices.Contains(c.args, "-f")
	var pats []string
	for _, a := range c.args[1:] {
		if !strings.HasPrefix(a, "-") {
			pats = append(pats, a)
		}
	}
	if len(pats) == 0 {
		return uncov
	}
	code := 1
	for _, pat := range pats {
		re, err := regexp.Compile(pat)
		if err != nil {
			return uncov
		}
		hit := false
		var dead []int
		for _, p := range c.h.killable() {
			name := path.Base(strings.Fields(p.Cmd + " x")[0])
			if c.args[0] == "killall" && name != pat || c.args[0] != "killall" && !re.MatchString(map[bool]string{true: p.Cmd, false: name}[full]) {
				continue
			}
			hit = true
			if p.User != c.h.User && c.h.User != "root" {
				if c.args[0] == "killall" {
					fmt.Fprintf(&c.err, "%s(%d): Operation not permitted\n", name, p.PID)
				} else {
					fmt.Fprintf(&c.err, "pkill: killing pid %d failed: Operation not permitted\n", p.PID)
				}
				continue
			}
			code = 0
			dead = append(dead, p.PID)
		}
		for _, pid := range dead {
			c.h.kill(pid)
		}
		if !hit && c.args[0] == "killall" {
			fmt.Fprintf(&c.err, "%s: no process found\n", pat)
		}
	}
	return code
}

func cmdExpr(c *call) int {
	a := c.args[1:]
	if len(a) != 3 {
		return uncov
	}
	x, err1 := strconv.ParseInt(a[0], 10, 64)
	y, err2 := strconv.ParseInt(a[2], 10, 64)
	if err1 != nil || err2 != nil {
		return uncov
	}
	var v int64
	switch a[1] {
	case "+":
		v = x + y
	case "-":
		v = x - y
	case "*":
		v = x * y
	case "/", "%":
		if y == 0 {
			c.err.WriteString("expr: division by zero\n")
			return 2
		}
		v = x / y
		if a[1] == "%" {
			v = x % y
		}
	default:
		return uncov
	}
	fmt.Fprintf(&c.out, "%d\n", v)
	if v == 0 {
		return 1
	}
	return 0
}

func cmdMktemp(c *call) int {
	set, _, rest, ok := c.flags("dqu", "p")
	if !ok || len(rest) > 1 {
		return uncov
	}
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	tmpl := "/tmp/tmp.XXXXXXXXXX"
	if len(rest) == 1 {
		tmpl = rest[0]
		if !strings.HasPrefix(tmpl, "/") {
			tmpl = "/tmp/" + tmpl
		}
	}
	n := len(tmpl) - len(strings.TrimRight(tmpl, "X"))
	if n < 3 {
		fmt.Fprintf(&c.err, "mktemp: too few X's in template '%s'\n", path.Base(tmpl))
		return 1
	}
	b := []byte(tmpl)
	for i := len(b) - n; i < len(b); i++ {
		b[i] = letters[rand.IntN(len(letters))]
	}
	p := string(b)
	if set['d'] {
		if _, e := c.s.exec([]string{"mkdir", p}, ""); c.s.last != 0 {
			c.err.WriteString(e)
			return 1
		}
		c.s.exec([]string{"chmod", "700", p}, "")
	} else if err := c.h.write(p, "", false); err != nil {
		fmt.Fprintf(&c.err, "mktemp: failed to create file via template '%s': %v\n", tmpl, err)
		return 1
	}
	c.out.WriteString(p + "\n")
	return 0
}

func cmdTac(c *call) int {
	return c.inputs(c.args[1:], func(_, d string) {
		l := lines(d)
		for i := len(l) - 1; i >= 0; i-- {
			c.out.WriteString(l[i] + "\n")
		}
	})
}

// cmdYes prints its line 1000 times, not endlessly: a reply stays bounded, and head or a pipe stops sooner.
func cmdYes(c *call) int {
	s := "y"
	if len(c.args) > 1 {
		s = strings.Join(c.args[1:], " ")
	}
	c.out.WriteString(strings.Repeat(s+"\n", 1000))
	return 0
}

// cmdXargs runs a command with words from stdin: all at once, -n N at a time, or once per line with -I.
func cmdXargs(c *call) int {
	args, repl, n, noEmpty, nul, trace := c.args[1:], "", 0, false, false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		a := args[0]
		args = args[1:]
		val := func() string {
			if len(a) > 2 {
				return a[2:]
			}
			if len(args) == 0 {
				return ""
			}
			v := args[0]
			args = args[1:]
			return v
		}
		switch {
		case a == "-r" || a == "--no-run-if-empty":
			noEmpty = true
		case a == "-0" || a == "--null":
			nul = true
		case a == "-t" || a == "--verbose":
			trace = true
		case a == "-i":
			repl = "{}"
		case strings.HasPrefix(a, "-I"):
			repl = val()
		case strings.HasPrefix(a, "-n"):
			n, _ = strconv.Atoi(val())
		case strings.HasPrefix(a, "-P") || strings.HasPrefix(a, "-L") || strings.HasPrefix(a, "-s") || strings.HasPrefix(a, "-d"):
			if v := val(); strings.HasPrefix(a, "-L") {
				n, _ = strconv.Atoi(v)
			}
		default:
			return uncov
		}
	}
	if len(args) == 0 {
		args = []string{"echo"}
	}
	var items []string
	switch {
	case nul:
		items = strings.FieldsFunc(c.in, func(r rune) bool { return r == 0 })
	case repl != "":
		for _, l := range strings.Split(c.in, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				items = append(items, l)
			}
		}
	default:
		items = strings.Fields(c.in)
	}
	var runs [][]string
	switch {
	case repl != "":
		for _, it := range items {
			cmd := make([]string, len(args))
			for i, a := range args {
				cmd[i] = strings.ReplaceAll(a, repl, it)
			}
			runs = append(runs, cmd)
		}
	case n > 0:
		for i := 0; i < len(items); i += n {
			runs = append(runs, append(slices.Clone(args), items[i:min(i+n, len(items))]...))
		}
	case len(items) > 0 || !noEmpty:
		runs = [][]string{append(slices.Clone(args), items...)}
	}
	code := 0
	for _, cmd := range runs[:min(len(runs), 1000)] {
		if trace {
			c.err.WriteString(strings.Join(cmd, " ") + "\n")
		}
		o, e := c.s.exec(cmd, "")
		c.out.WriteString(o)
		c.err.WriteString(e)
		switch last := c.s.last; {
		case last == 127 || last == 126:
			return last
		case last != 0:
			code = 123
		}
	}
	return code
}

// cmdTop prints one batch-mode screen; without -b there is no terminal, as in a web shell. It lists
// what ps lists, with itself at the pid ps would have had, the only process running.
func cmdTop(c *call) int {
	batch := false
	for _, a := range c.args[1:] {
		if strings.HasPrefix(a, "-") && strings.Contains(a, "b") {
			batch = true
		}
	}
	if !batch && !c.s.login { // no terminal; on an ssh terminal it shows one frame, as if q came at once
		c.err.WriteString("top: failed tty get\n")
		return 1
	}
	h, s := c.h, c.s
	me, shell, live := s.cmdPID(), s.shellProc(), h.sessProcs()
	procs := h.running(s.now())
	if live != nil {
		procs = append(procs, live[:len(live)-1]...) // the login's sshd and user manager
	}
	procs = append(procs, shell)
	if me != shell.PID { // else bash ran top in place of itself
		procs = append(procs, Proc{me, shell.PID, h.User, strings.Join(c.args, " ")})
	}
	slices.SortStableFunc(procs, func(a, b Proc) int { return a.PID - b.PID })
	own := func(p Proc) bool { // the session's, with under a second of CPU
		cn := s.conn
		return p.PID == shell.PID || slices.Contains(live, p) || cn != nil && (p.PID == cn.priv || p.PID == cn.notty)
	}
	us := float64(h.hash("cpu-us")%30) / 10
	fmt.Fprintf(&c.out, "top - %s\nTasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n%%Cpu(s): %4.1f us,  %3.1f sy,  0.0 ni, %4.1f id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n",
		strings.TrimSpace(uptimeLine(h)), len(procs), len(procs)-1, us, 0.4, 100-us-0.4)
	m, mib := h.mem(), func(kb int64) float64 { return float64(kb) / 1024 }
	fmt.Fprintf(&c.out, "MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache\nMiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem\n\n",
		mib(m.total), mib(m.free), mib(m.used()), mib(m.buffers+m.cached+m.slab), mib(m.swap), mib(m.swap), 0.0, mib(m.avail))
	c.out.WriteString("    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
	for _, p := range procs {
		cpu, mem, vsz, rss, _ := h.procStats(p)
		shr, state := rss*3/4, procStat(p)[:1]
		mins, sec, _ := strings.Cut(h.procTime(p), ":") // ps's TIME, to the hundredth
		mm, _ := strconv.Atoi(mins)
		ss, _ := strconv.Atoi(sec)
		cs := int(h.hash(fmt.Sprint("c", p.PID)) % 100)
		_, started := h.started(p.PID)
		switch {
		case p.PID == me: // just started; procps-ng 3.3.17's top maps about 10 MiB, 4 MiB resident
			x := h.hash(fmt.Sprint("top", p.PID))
			vsz, rss = (10560+int(x%800))&^3, (3900+int(x/7%400))&^3
			shr, mem, state, cpu, mm, ss, cs = (rss-560-int(x/11%64))&^3, float64(rss)*100/float64(h.mem().total), "R", 0, 0, 0, int(x%5)
		case started: // waiting on its connect: no CPU yet
			state, cpu, mm, ss, cs = "S", 0, 0, 0, 0
		case own(p):
			cpu, mm, ss, cs = 0, 0, 0, cs%8
		}
		user := p.User
		if len(user) > 8 {
			user = user[:7] + "+"
		}
		fmt.Fprintf(&c.out, "%7d %-8s  20   0 %7d %6d %6d %s %5.1f %5.1f %3d:%02d.%02d %s\n", p.PID, user, vsz, rss, shr, state, cpu, mem, mm, ss, cs, procComm(p.Cmd))
	}
	return 0
}

func cmdGetconf(c *call) int {
	if len(c.args) != 2 {
		return uncov
	}
	v, ok := map[string]string{"_NPROCESSORS_ONLN": "2", "_NPROCESSORS_CONF": "2", "PAGESIZE": "4096", "PAGE_SIZE": "4096",
		"LONG_BIT": "64", "CLK_TCK": "100", "GNU_LIBC_VERSION": "glibc 2.35"}[c.args[1]]
	if !ok {
		return uncov
	}
	c.out.WriteString(v + "\n")
	return 0
}

// cmdSysctl reads a few keys; writes need root, which a service account is not.
func cmdSysctl(c *call) int {
	keys := map[string]string{"vm.nr_hugepages": "0", "kernel.hostname": c.h.Hostname, "net.ipv4.ip_forward": "0", "vm.overcommit_memory": "0",
		"kernel.randomize_va_space": "2", "kernel.yama.ptrace_scope": "1", "fs.file-max": "9223372036854775807", "kernel.unprivileged_userns_clone": "1"}
	code, names := 0, false
	for _, a := range c.args[1:] {
		switch {
		case a == "-n":
			names = true
		case a == "-w" || a == "-q":
		case strings.HasPrefix(a, "-"):
			return uncov
		case strings.Contains(a, "="):
			k, _, _ := strings.Cut(a, "=")
			if c.h.User != "root" {
				fmt.Fprintf(&c.err, "sysctl: permission denied on key \"%s\"\n", k)
				code = 255
				continue
			}
			return uncov
		default:
			v, ok := keys[a]
			if !ok {
				return uncov
			}
			if names {
				c.out.WriteString(v + "\n")
			} else {
				fmt.Fprintf(&c.out, "%s = %s\n", a, v)
			}
		}
	}
	return code
}

func cmdIptables(c *call) int {
	if c.h.User == "root" {
		return uncov
	}
	fmt.Fprintf(&c.err, "%s v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n\n", path.Base(c.args[0]))
	return 4
}

// cmdLsof lists the service account's own listening sockets (-i[:port], -n, -P); a non-root user sees no others.
func cmdLsof(c *call) int {
	port, inet, numeric := "", false, false
	for _, a := range c.args[1:] {
		switch {
		case strings.HasPrefix(a, "-i"):
			inet, port = true, strings.TrimPrefix(strings.TrimPrefix(a, "-i"), "TCP")
			port = strings.TrimPrefix(strings.TrimPrefix(port, "tcp"), ":")
		case strings.HasPrefix(a, ":") && inet:
			port = a[1:]
		case a == "-n" || a == "-P" || a == "-nP" || a == "-Pn":
			numeric = numeric || strings.Contains(a, "P")
		default:
			return uncov
		}
	}
	if !inet {
		return uncov
	}
	var rows []string
	for _, s := range c.h.Listen {
		p := s.Local[strings.LastIndex(s.Local, ":")+1:]
		owner := ""
		for _, pr := range c.h.Procs {
			if pr.PID == s.PID {
				owner = pr.User
			}
		}
		if owner != c.h.User && c.h.User != "root" || port != "" && p != port && services[p] != port {
			continue
		}
		name := p
		if v, ok := services[p]; ok && !numeric {
			name = v
		}
		ip, kind := "*", "IPv4"
		if strings.HasSuffix(s.Proto, "6") {
			kind = "IPv6"
		}
		if host := s.Local[:strings.LastIndex(s.Local, ":")]; host != "0.0.0.0" && host != "[::]" && host != "::" {
			ip = host
		}
		state := " (LISTEN)"
		if strings.HasPrefix(s.Proto, "udp") {
			state = ""
		}
		rows = append(rows, fmt.Sprintf("%-8s %5d %8s %4du  %-4s %6d      0t0  %s %s:%s%s", s.Prog, s.PID, owner, 5+len(rows), kind, 20000+c.h.hash(s.Local)%20000, strings.ToUpper(strings.TrimSuffix(s.Proto, "6")), ip, name, state))
	}
	if len(rows) == 0 {
		return 1
	}
	c.out.WriteString("COMMAND   PID     USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n" + strings.Join(rows, "\n") + "\n")
	return 0
}

// cmdXxd dumps a file or stdin as xxd does by default, or as a plain hex stream with -p.
func cmdXxd(c *call) int {
	plain := false
	var files []string
	for _, a := range c.args[1:] {
		switch {
		case a == "-p" || a == "-ps" || a == "-plain":
			plain = true
		case strings.HasPrefix(a, "-"):
			return uncov
		default:
			files = append(files, a)
		}
	}
	if len(files) > 1 {
		return uncov
	}
	return c.inputs(files, func(_, d string) {
		if plain {
			for i := 0; i < len(d); i += 30 {
				fmt.Fprintf(&c.out, "%x\n", d[i:min(i+30, len(d))])
			}
			return
		}
		for i := 0; i < len(d); i += 16 {
			row := d[i:min(i+16, len(d))]
			var hx strings.Builder
			for j := 0; j < 16; j++ {
				if j < len(row) {
					fmt.Fprintf(&hx, "%02x", row[j])
				} else {
					hx.WriteString("  ")
				}
				if j%2 == 1 {
					hx.WriteByte(' ')
				}
			}
			txt := []byte(row)
			for j, b := range txt {
				if b < 32 || b > 126 {
					txt[j] = '.'
				}
			}
			fmt.Fprintf(&c.out, "%08x: %s %s\n", i, hx.String(), txt)
		}
	})
}

// memInfo is the host's memory in kB as /proc/meminfo has it: the one set of numbers free, top, ps,
// df's tmpfs sizes and ulimit agree on.
type memInfo struct{ total, free, avail, buffers, cached, slab, shared, swap int64 }

// bogomips is what the kernel measured at boot: twice the TSC rate, as lscpu and /proc/cpuinfo show it.
func (h *Host) bogomips() float64 {
	_, _, _, mhz, _ := h.cpu()
	f, _ := strconv.ParseFloat(mhz, 64)
	return math.Floor(2*f*100) / 100
}

// memBucket is how long the memory figures hold still: every session reads the same numbers within
// one bucket, and new ones in the next.
const memBucket = 5 * time.Second

// mem is the host's memory now, on the run's clock (after its sleeps), as /proc/meminfo has it.
func (h *Host) mem() memInfo { return h.memAt(h.now()) }

// memAt is the memory at t: memBase moved a little, by the bucket t is in, as the page cache, the
// buffers and the processes grow and shrink. free gives up what the others take, so the totals hold.
func (h *Host) memAt(t time.Time) memInfo {
	m := h.memBase()
	b := t.Unix() / int64(memBucket/time.Second)
	d := func(k string, span int64) int64 {
		return int64(h.mixed(fmt.Sprint("memdrift-", k, b))%uint64(2*span+1)) - span
	}
	c, bu, u := d("cache", m.total/2000), d("buf", m.total/20000), d("used", m.total/3000)
	m.cached, m.buffers = m.cached+c, m.buffers+bu
	m.free -= c + bu + u
	m.avail = min(m.total, m.avail-u-c/10)
	return m
}

// memBase is the machine's size and how its uptime has split it. With a deployment seed it is one of
// the sizes its platform offers (an Azure Dsv5/Esv5 with this CPU has 8 or 16 GiB; an on-prem VM 4, 8
// or 16 GiB), less what the kernel keeps; an Azure image has no swap, a server install its 2 GiB
// /swap.img. Without a seed it is the 8 GiB VM the base was taken from.
func (h *Host) memBase() memInfo {
	if !h.salt().Active() {
		return memInfo{8135660, 612344, 5873180, 201456, 5021872, 148800, 12544, 2097148}
	}
	if h.memc != nil {
		return *h.memc
	}
	x := func(k string, n int64) int64 { return int64(h.mixed("mem-"+k) % uint64(n)) }
	gib := []int64{4, 8, 8, 16}[x("size", 4)]
	m := memInfo{swap: 2097148}
	if h.azure() {
		gib, m.swap = []int64{8, 8, 16}[x("size", 3)], 0
	}
	if h.RAM > 0 {
		gib = h.RAM
	}
	m.total = gib<<20 - 120000 - 16500*gib - x("kern", 6000)
	// used is the processes' own pages and the kernel's; postgres's shared_buffers pages are shared, in the cache
	var pgShared int64
	used := 180000 + x("used", 260000)
	for _, p := range h.Procs {
		_, r := h.procMem(p)
		if p.User == "postgres" && strings.Contains(p.Cmd, "postgres") {
			used, pgShared = used+9000, max(pgShared, int64(r))
		} else {
			used += int64(r) * 7 / 10
		}
	}
	m.buffers, m.slab = m.total*(10+x("buf", 25))/1000, m.total*(10+x("slab", 15))/1000
	m.cached = max(m.total*(15+x("cache", 45))/100, pgShared+m.total/25)
	m.free = m.total - used - m.buffers - m.cached - m.slab
	if low := m.total * 4 / 100; m.free < low {
		m.cached, m.free = m.cached-(low-m.free), low
	}
	m.shared = 4000 + x("shm", 8000) + pgShared
	m.avail = min(m.total, m.free+m.buffers+m.cached*9/10+m.slab/2)
	h.memc = &m
	return m
}

func (m memInfo) used() int64 { return m.total - m.free - m.buffers - m.cached - m.slab }

// kernelMajorMinor is the kernel's version, as 6 and 8 for 6.8.0-1021-azure.
func (h *Host) kernelMajorMinor() (major, minor int) {
	k := h.Kernel
	if k == "" {
		k = "5.15.0-126-generic"
	}
	fmt.Sscanf(k, "%d.%d", &major, &minor)
	return major, minor
}

// meminfoAt is /proc/meminfo at t as the host's kernel lays it out (6.x adds Zswap, SecPageTables and
// Unaccepted), every field derived from memAt(t), so free read at the same time agrees with it.
func (h *Host) meminfoAt(t time.Time) string {
	m := h.memAt(t)
	bucket := t.Unix() / int64(memBucket/time.Second)
	x := func(k string, lo, n int64) int64 { return lo + int64(h.mixed("mi-"+k)%uint64(n)) }
	dx := func(k string, lo, n int64) int64 { return lo + int64(h.mixed(fmt.Sprint("mi-", k, bucket))%uint64(n)) }
	major, minor := h.kernelMajorMinor()
	six, unaccepted := major >= 6, major > 6 || major == 6 && minor >= 5
	anon := m.used() * 8 / 10
	file := m.buffers + m.cached - m.shared
	actAnon, actFile := x("aa", 2000, 3000), file*x("af", 35, 20)/100
	unevict, sunrec := x("unev", 18000, 12000)&^3, m.slab*x("su", 40, 25)/100
	phys := (m.total + 1<<19) >> 20 << 20 // the VM's size, as DirectMap covers it
	gig := max(0, phys-4<<20)
	d4k := x("d4k", 90000, 200000) &^ 3
	type row struct {
		k string
		v int64
	}
	rows := []row{{"MemTotal", m.total}, {"MemFree", m.free}, {"MemAvailable", m.avail}, {"Buffers", m.buffers}, {"Cached", m.cached},
		{"SwapCached", 0}, {"Active", actAnon + actFile}, {"Inactive", anon + m.shared - actAnon + file - actFile},
		{"Active(anon)", actAnon}, {"Inactive(anon)", anon + m.shared - actAnon}, {"Active(file)", actFile}, {"Inactive(file)", file - actFile},
		{"Unevictable", unevict}, {"Mlocked", unevict}, {"SwapTotal", m.swap}, {"SwapFree", m.swap}, {"Zswap", 0}, {"Zswapped", 0}, {"Dirty", dx("dirty", 4, 400)},
		{"Writeback", 0}, {"AnonPages", anon}, {"Mapped", m.cached * x("map", 5, 10) / 100}, {"Shmem", m.shared},
		{"KReclaimable", m.slab}, {"Slab", m.slab + sunrec}, {"SReclaimable", m.slab}, {"SUnreclaim", sunrec},
		{"KernelStack", x("ks", 2400, 1600)}, {"PageTables", x("pt", 3000, 9000)}, {"SecPageTables", 0}, {"NFS_Unstable", 0}, {"Bounce", 0},
		{"WritebackTmp", 0}, {"CommitLimit", m.total/2 + m.swap}, {"Committed_AS", anon*x("commit", 150, 80)/100 + dx("commit", 0, 2000)},
		{"VmallocTotal", 34359738367}, {"VmallocUsed", x("vmu", 28000, 30000)}, {"VmallocChunk", 0}, {"Percpu", x("pcpu", 1500, 1500) &^ 7},
		{"HardwareCorrupted", 0}, {"AnonHugePages", 0}, {"ShmemHugePages", 0}, {"ShmemPmdMapped", 0}, {"FileHugePages", 0},
		{"FilePmdMapped", 0}, {"Unaccepted", 0}, {"HugePages_Total", -1}, {"HugePages_Free", -1}, {"HugePages_Rsvd", -1}, {"HugePages_Surp", -1},
		{"Hugepagesize", 2048}, {"Hugetlb", 0}, {"DirectMap4k", d4k}, {"DirectMap2M", (phys + 262144 - d4k - gig) &^ 2047}, {"DirectMap1G", gig}}
	var b strings.Builder
	for _, r := range rows {
		switch r.k {
		case "Zswap", "Zswapped", "SecPageTables": // 5.19 and 6.0 added them
			if !six {
				continue
			}
		case "Unaccepted": // 6.5
			if !unaccepted {
				continue
			}
		}
		switch {
		case r.v < 0: // a count, not a size
			fmt.Fprintf(&b, "%-16s%8d\n", r.k+":", 0)
		case r.k == "HardwareCorrupted":
			fmt.Fprintf(&b, "%s: %5d kB\n", r.k, r.v)
		default:
			fmt.Fprintf(&b, "%-15s %8d kB\n", r.k+":", r.v)
		}
	}
	return b.String()
}

// freeHuman is free -h's size: three significant digits in Ki/Mi/Gi, B for zero.
func freeHuman(kb int64) string {
	if kb == 0 {
		return "0B"
	}
	v, units := float64(kb), []string{"Ki", "Mi", "Gi", "Ti"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if v < 10 {
		return fmt.Sprintf("%.1f%s", v, units[i])
	}
	return fmt.Sprintf("%.0f%s", v, units[i])
}
