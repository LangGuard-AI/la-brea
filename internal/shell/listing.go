package shell

import (
	"fmt"
	"labrea/internal/azure"
	"math"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// mtime is a path's modification time: when the session (or the world) wrote it, else when what made
// it says, else a stable time before its directory's; a directory is no older than what was made in it.
func (h *Host) mtime(p string) time.Time {
	if isProcPath(p) {
		return h.procMtime(p)
	}
	if t, ok := h.Mtimes[p]; ok {
		return time.Unix(t, 0).UTC()
	}
	t, ok := h.madeTime(p)
	if !ok && (p == "/dev/shm" || p == "/tmp" && h.NoexecTmp) { // a tmpfs is made at boot
		t, ok = h.bootTime().Add(time.Duration(2+h.hash("tmpfs:"+p)%3)*time.Second).Truncate(time.Minute), true
	}
	if !ok {
		upper := h.bootTime() // a path is no newer than its directory
		if d := path.Dir(p); d != p && d != "." {
			upper = h.mtime(d)
		}
		back := time.Duration(h.hash("mtime:"+p)%(100*86400)) * time.Second
		t = upper.Add(-back).Truncate(time.Minute)
		if h.Authored[p] {
			if b := h.notBefore(p); t.Before(b) { // the world's files came after its admins
				t = b.Add(back / 3).Truncate(time.Minute)
			}
		}
	}
	if h.kindOf(p) == dir { // a directory changes when an entry is made in it: by its people, or by a job
		for _, u := range []time.Time{h.newestKid(p), h.dirsMade(func(m string) bool { return m == p || path.Dir(m) == p }), h.cronWrote(p, time.Now())} {
			if u.After(t) {
				t = u
			}
		}
	}
	return t
}

// dirsMade is the newest time an admin's history made a directory that pick picks: mkdir, and with -p
// each directory on the way that the image, useradd or a package did not make.
// shortcut: relative paths and directories made by scripts are not followed; resolve them against the
// history's cd when a persona makes its directories that way.
func (h *Host) dirsMade(pick func(string) bool) time.Time {
	var t time.Time
	for _, name := range h.admins() {
		home := h.user(name).Home
		hist := strings.Split(strings.TrimSpace(h.Files[home+"/.bash_history"]), "\n")
		made := map[string]bool{} // by an earlier line: a later mkdir -p only passes through
		for i, l := range hist {
			f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(l), "sudo "))
			if len(f) < 2 || f[0] != "mkdir" {
				continue
			}
			deep := slices.ContainsFunc(f[1:], func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "p") })
			for _, a := range f[1:] {
				if rest, ok := strings.CutPrefix(a, "~/"); ok {
					a = home + "/" + rest
				}
				if !strings.HasPrefix(a, "/") {
					continue
				}
				for p := path.Clean(a); p != "/" && !slices.Contains(baseDirs, p); p = path.Dir(p) {
					if !made[p] && pick(p) {
						if at, ok := h.histAt(name, hist, i); ok && at.After(t) {
							t = at
						}
					}
					made[p] = true
					up := path.Dir(p) // with -p: was it there already, made by useradd or a package?
					if !deep || slices.ContainsFunc(h.Users, func(u User) bool { return u.Home == up }) ||
						strings.HasPrefix(up, "/etc/") || strings.HasPrefix(up, "/usr/") || strings.HasPrefix(up, "/var/lib/") {
						break
					}
				}
			}
		}
	}
	return t
}

// madeTime is p's time when something other than its directory sets it, before this session: the
// session's own writes (Mtimes) update folders as they happen.
func (h *Host) madeTime(p string) (time.Time, bool) {
	if logFiles[p] && h.Files[p] == "" {
		_, t := h.sysLog(p, time.Now())
		return t, true
	}
	if t, ok := skelTimes[h.Files[p]]; ok && strings.HasPrefix(path.Base(p), ".") { // useradd keeps /etc/skel's times
		return t, true
	}
	if strings.HasPrefix(p, "/var/backups") {
		if t, ok := h.dpkgBackups(time.Now())[p]; ok {
			return t, true
		}
		if f, ok := strings.CutSuffix(path.Base(p), ".bak"); ok && p == "/var/backups/"+f+".bak" { // cron.daily/passwd: cp -p
			return h.mtime("/etc/" + f), true
		}
	}
	if path.Base(p) == ".bash_history" { // bash writes it at logout
		for _, u := range h.Users {
			if u.Home == path.Dir(p) {
				if s := h.sessions(u.Name, time.Now(), 1); len(s) > 0 {
					return s[0][1], true
				}
			}
		}
	}
	switch p {
	case "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow":
		return h.accountsTime(), true
	}
	if t, ok := h.imageTime(p); ok {
		return t, true
	}
	if strings.HasPrefix(p, "/run/") { // tmpfs: made at boot, by the service that owns it
		return h.bootTime().Add(time.Duration(3+h.hash("run:"+p)%90) * time.Second), true
	}
	if t, ok := h.dotTime(p); ok {
		return t, true
	}
	if p == "/home" {
		if t, ok := h.provisioned(); ok {
			return t, true
		}
	}
	if h.Authored[p] {
		t, ok := h.editedAt(p)
		// in a directory the history made, a file was put there since, whenever its last edit
		if b := h.dirsMade(func(m string) bool { return strings.HasPrefix(p, m+"/") }); ok && t.Before(b) {
			t = b.Add(time.Duration(20+h.hash("put:"+p)%600) * time.Second)
		}
		return t, ok
	}
	return time.Time{}, false
}

// imageTime is when first boot or a kernel package made one of the image's system files: the machine
// id, the host name and the ssh host keys at first boot (systemd, cloud-init, ssh-keygen -A); a
// kernel's files when Ubuntu built it, its initrd when update-initramfs ran after it went in.
func (h *Host) imageTime(p string) (time.Time, bool) {
	if h.Authored[p] {
		return time.Time{}, false
	}
	switch {
	case p == "/etc/machine-id":
		return h.firstBoot(), true
	case p == "/etc/hostname":
		return h.firstBoot().Add(4 * time.Second), true
	case strings.HasPrefix(p, "/etc/ssh/ssh_host_"):
		return h.firstBoot().Add(17 * time.Second), true
	case !strings.HasPrefix(p, "/boot/"):
		return time.Time{}, false
	}
	cur, old := h.Release(), h.prevRelease()
	name := strings.TrimPrefix(p, "/boot/")
	switch name {
	case "vmlinuz", "initrd.img": // the links, made when the kernel's initrd was
		name = "initrd.img-" + cur
	case "vmlinuz.old", "initrd.img.old":
		name = "initrd.img-" + old
	}
	kind, rel, _ := strings.Cut(name, "-")
	if rel == "" || rel != cur && rel != old {
		return time.Time{}, false
	}
	built := h.kernelBuilt(rel != cur)
	switch kind {
	case "vmlinuz", "config", "System.map": // as the package has them
		return built, true
	case "initrd.img": // unattended-upgrades installed the kernel a few days after the build, before the boot
		t := built.Add(time.Duration(2*86400+h.hash("initrd:"+rel)%(6*86400)) * time.Second)
		if lim := h.bootTime().Add(-time.Hour); t.After(lim) {
			t = lim.Add(-time.Duration(h.hash("initrd-lim:"+rel)%3000) * time.Second)
		}
		return t, true
	}
	return time.Time{}, false
}

// firstBoot is when the machine first booted from the image: a while before its admins' accounts were
// made, else some weeks after the image's kernel was built; on the minute's seventh second, so the
// files it made show one time.
func (h *Host) firstBoot() time.Time {
	t, ok := h.provisioned()
	if ok {
		t = t.Add(-time.Duration(60+h.mixed("firstboot")%840) * time.Second)
	} else {
		_, built, _ := h.kernelSteps()
		t = built.Add(time.Duration(5*86400+h.mixed("firstboot")%(55*86400)) * time.Second)
	}
	if lim := h.bootTime().Add(-time.Minute); t.After(lim) {
		t = lim
	}
	return t.Truncate(time.Minute).Add(7 * time.Second)
}

// editedAt is when an admin last wrote p, one of the world's files: in one of their sessions, the
// one their history last names it in, or, if it does not, one from before what the history keeps;
// none before notBefore.
func (h *Host) editedAt(p string) (time.Time, bool) {
	_, owner, _ := h.meta(p, file)
	u := h.user(owner)
	admins := h.admins()
	switch {
	case u != nil && slices.Contains(admins, owner):
	case len(admins) > 0 && (owner == "root" && (strings.HasPrefix(p, "/etc/cron.d/") || strings.HasPrefix(p, "/usr/local/")) ||
		strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/srv/") || strings.HasPrefix(p, "/home/")):
		owner = admins[h.hash("author:"+p)%uint64(len(admins))] // put there with sudo
	default:
		return time.Time{}, false
	}
	sess := h.sessions(owner, time.Now(), 120)
	if len(sess) == 0 {
		return time.Time{}, false
	}
	lo := h.notBefore(p)
	for len(sess) > 0 && sess[len(sess)-1][0].Before(lo) {
		sess = sess[:len(sess)-1]
	}
	if len(sess) == 0 { // the date it gives is after its writer's last login: written that day
		if t := lo.Add(time.Duration(30000+h.hash("edit:"+p)%30000) * time.Second); t.Before(time.Now()) {
			return t, true
		}
		return time.Now().Add(-time.Minute), true
	}
	hist := strings.Split(strings.TrimSpace(h.Files[h.user(owner).Home+"/.bash_history"]), "\n")
	span := min(len(sess), max(3, len(hist)/15)) // the sessions the history covers, newest first
	k := span + int(h.hash("old:"+p)%uint64(max(1, len(sess)-span)))
	if name := path.Base(p); len(name) >= 5 {
		for i := len(hist) - 1; i >= 0; i-- {
			if strings.Contains(hist[i], name) && !histReads.MatchString(hist[i]) {
				if t, ok := h.histAt(owner, hist, i); !t.Before(lo) { // as the history's own editor runs had it
					return t, ok
				}
				break
			}
		}
	}
	k = min(k, len(sess)-1)
	in, out := sess[k][0], sess[k][1]
	return out.Add(-time.Duration(h.hash("edit:"+p)%uint64(out.Sub(in)/time.Second+1)) * time.Second), true
}

// notBefore is the earliest the world's p can be from: the admins' and services' files came after
// the admins, and after any date they give.
func (h *Host) notBefore(p string) time.Time {
	lo, _ := h.provisioned()
	if d, ok := newestDate(h.Files[p], time.Now()); ok && d.After(lo) {
		lo = d
	}
	return lo
}

// datePat is a date as people write one in a note or a comment: ISO, day/month/year, day.month.yy
// (on its own, not part of an address) or month and year.
var datePat = regexp.MustCompile(`(?m)\b(20\d\d-\d\d-\d\d)\b|\b(\d\d/\d\d/20\d\d)\b|(?:^|[\s(])(\d\d\.\d\d\.\d\d)(?:[\s),;]|\.?$)|\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) 20\d\d)\b`)

// newestDate is the latest date before now that text gives, if any.
func newestDate(text string, now time.Time) (t time.Time, ok bool) {
	for _, m := range datePat.FindAllStringSubmatch(text, -1) {
		for g, layout := range []string{"2006-01-02", "02/01/2006", "02.01.06", "Jan 2006"} {
			if d, err := time.Parse(layout, m[g+1]); err == nil && d.Before(now) && d.After(t) {
				t, ok = d, true
			}
		}
	}
	return t, ok
}

// newestKid is the newest time of the entries in d that set their own.
func (h *Host) newestKid(d string) time.Time {
	var t time.Time
	see := func(p string) {
		if path.Dir(p) == d && !logFiles[p] {
			if u, ok := h.madeTime(p); ok && u.After(t) {
				t = u
			}
		}
	}
	for p := range h.Files {
		see(p)
	}
	for p := range h.Sizes {
		see(p)
	}
	return t
}

// cronWrote is the last run before now of a job that makes or deletes entries in d, itself or by the
// script it runs. Files outlive reboots, so runs before the last boot count too.
func (h *Host) cronWrote(d string, now time.Time) time.Time {
	var jobs []cronJob
	for _, j := range h.cronJobs() {
		words := strings.Fields(j.cmd)
		for _, w := range words {
			if s := h.Files[w]; strings.HasPrefix(s, "#!") {
				words = append(words, strings.Fields(s)...)
			}
		}
		for i, f := range words {
			f = strings.TrimPrefix(strings.TrimLeft(f, ">"), "--file=")
			f = f[:len(f)-len(strings.TrimLeft(f, "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"))]
			out := strings.HasPrefix(words[i], ">") || strings.HasPrefix(words[i], "--file=") || i > 0 && slices.Contains([]string{">", ">>", "-f", "-o", "-D"}, words[i-1])
			made := out && path.Dir(f) == d && h.kindOf(f) == none // an output file it names
			gone := f == d && (slices.Contains(words, "-delete") || slices.Contains(words, "rm"))
			if strings.HasPrefix(f, "/") && (made || gone) {
				jobs = append(jobs, j)
				break
			}
		}
	}
	if len(jobs) == 0 {
		return time.Time{}
	}
	for m := now.Truncate(time.Minute); m.After(now.Add(-8 * 24 * time.Hour)); m = m.Add(-time.Minute) {
		for _, j := range jobs {
			if j.at(m) {
				return m.Add(time.Duration(1+h.hash("cronw:"+d)%3) * time.Second)
			}
		}
	}
	return time.Time{}
}

func modeString(m uint32, k kind) string {
	b := []byte("-rwxrwxrwx")
	switch k {
	case dir:
		b[0] = 'd'
	case link:
		b[0] = 'l'
	}
	for i := 0; i < 9; i++ {
		if m&(1<<(8-i)) == 0 {
			b[i+1] = '-'
		}
	}
	special := func(bit uint32, pos int, on, off byte) {
		if m&bit != 0 {
			if b[pos] == 'x' {
				b[pos] = on
			} else {
				b[pos] = off
			}
		}
	}
	special(0o4000, 3, 's', 'S')
	special(0o2000, 6, 's', 'S')
	special(0o1000, 9, 't', 'T')
	return string(b)
}

func human(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10)
	}
	v := float64(n)
	for _, u := range "KMGT" {
		v /= 1024
		if v < 1024 || u == 'T' {
			if v < 10 {
				return fmt.Sprintf("%.1f%c", math.Ceil(v*10)/10, u)
			}
			return fmt.Sprintf("%d%c", int64(math.Ceil(v)), u)
		}
	}
	return ""
}

type entry struct {
	name, abs string
	k         kind
}

func cmdLs(c *call) int {
	var args []string
	for _, a := range c.args[1:] {
		// shortcut: no colour is drawn, on a terminal or for always (grep's --color is the same); draw
		// both when the shell knows its terminal.
		if v, ok := strings.CutPrefix(a, "--color"); ok && (v == "" || slices.Contains([]string{"=always", "=yes", "=force", "=never", "=no", "=none", "=auto", "=tty", "=if-tty"}, v)) {
			continue
		}
		args = append(args, a)
	}
	c.args = append([]string{"ls"}, args...)
	set, _, rest, ok := c.flags("laAh1drtF", "")
	if !ok {
		return uncov
	}
	if len(rest) == 0 {
		rest = []string{"."}
	}
	code := 0
	var files []entry
	var dirs []entry
	for _, a := range rest {
		p := c.path(a)
		r := c.h.resolve(p, !set['l'] || strings.HasSuffix(a, "/"))
		k := c.h.kindOf(r)
		if k == link && !set['l'] {
			r, k = c.h.stat(r)
		}
		if k == none || !c.h.reachable(r) {
			msg := "No such file or directory"
			if k != none {
				msg = "Permission denied"
			} else {
				c.h.miss(p)
			}
			fmt.Fprintf(&c.err, "ls: cannot access '%s': %s\n", a, msg)
			code = 2
			continue
		}
		if k == dir && !set['d'] {
			dirs = append(dirs, entry{a, r, k})
		} else {
			files = append(files, entry{a, r, k})
		}
	}
	c.sortEntries(files, set)
	c.listEntries(files, set, false)
	for i, d := range dirs {
		if len(files) > 0 || i > 0 {
			c.out.WriteString("\n")
		}
		if len(rest) > 1 {
			c.out.WriteString(d.name + ":\n")
		}
		if !c.h.can(d.abs, dir, 4) {
			fmt.Fprintf(&c.err, "ls: cannot open directory '%s': Permission denied\n", d.name)
			code = 2
			continue
		}
		var es []entry
		if set['a'] {
			es = append(es, entry{".", d.abs, dir}, entry{"..", path.Dir(d.abs), dir})
		}
		for _, n := range c.h.children(d.abs) {
			if strings.HasPrefix(n, ".") && !set['a'] && !set['A'] {
				continue
			}
			p := path.Join(d.abs, n)
			es = append(es, entry{n, p, c.h.kindOf(p)})
		}
		c.sortEntries(es, set)
		c.listEntries(es, set, true)
	}
	return code
}

func (c *call) sortEntries(es []entry, set map[byte]bool) {
	sort.SliceStable(es, func(i, j int) bool {
		if set['t'] {
			ti, tj := c.h.mtime(es[i].abs), c.h.mtime(es[j].abs)
			if !ti.Equal(tj) {
				return ti.After(tj) != set['r']
			}
		}
		a, b := strings.ToLower(strings.TrimLeft(es[i].name, ".")), strings.ToLower(strings.TrimLeft(es[j].name, "."))
		if a == b {
			return es[i].name < es[j].name != set['r']
		}
		return a < b != set['r']
	})
}

// listEntries prints entries one per line (ls writing to a pipe), or in long form with -l.
func (c *call) listEntries(es []entry, set map[byte]bool, total bool) {
	suffix := func(e entry) string {
		if !set['F'] {
			return ""
		}
		m, _, _ := c.h.meta(e.abs, e.k)
		switch {
		case e.k == dir:
			return "/"
		case e.k == link:
			return "@"
		case m&0o111 != 0:
			return "*"
		}
		return ""
	}
	if !set['l'] {
		for _, e := range es {
			c.out.WriteString(e.name + suffix(e) + "\n")
		}
		return
	}
	type row struct{ mode, nlink, owner, group, size, date, name string }
	var rows []row
	var blocks int64
	now := time.Now().UTC()
	for _, e := range es {
		m, o, g := c.h.meta(e.abs, e.k)
		sz := c.h.size(e.abs, e.k)
		nl := 1
		if e.k == dir {
			nl = 2
			for _, ch := range c.h.children(e.abs) {
				if c.h.kindOf(path.Join(e.abs, ch)) == dir {
					nl++
				}
			}
		}
		if e.k != link && !(e.k == dir && c.h.tmpfs(e.abs)) { // a tmpfs directory takes no blocks
			blocks += (sz + 4095) / 4096 * 4
		}
		size := strconv.FormatInt(sz, 10)
		if set['h'] {
			size = human(sz)
		}
		t := c.h.mtime(e.abs)
		date := t.Format("Jan _2 15:04")
		if now.Sub(t) > 182*24*time.Hour || t.After(now) {
			date = t.Format("Jan _2  2006")
		}
		name := e.name + suffix(e)
		if e.k == link {
			t, _ := c.h.linkOf(e.abs)
			name += " -> " + t
		}
		rows = append(rows, row{modeString(m, e.k), strconv.Itoa(nl), o, g, size, date, name})
	}
	if total {
		if set['h'] {
			fmt.Fprintf(&c.out, "total %s\n", human(blocks*1024))
		} else {
			fmt.Fprintf(&c.out, "total %d\n", blocks)
		}
	}
	w := [4]int{}
	for _, r := range rows {
		w[0], w[1], w[2], w[3] = max(w[0], len(r.nlink)), max(w[1], len(r.owner)), max(w[2], len(r.group)), max(w[3], len(r.size))
	}
	for _, r := range rows {
		fmt.Fprintf(&c.out, "%s %*s %-*s %-*s %*s %s %s\n", r.mode, w[0], r.nlink, w[1], r.owner, w[2], r.group, w[3], r.size, r.date, r.name)
	}
}

// ---- processes ----

func (h *Host) procStats(p Proc) (cpu, mem float64, vsz, rss int, start string) {
	vsz, rss = h.procMem(p)
	return float64(h.hash(fmt.Sprint("proc", p.PID))%5) / 10, float64(rss) * 100 / float64(h.mem().total), vsz, rss, h.bootStamp()
}

// procMem is p's VSZ and RSS in KiB.
func (h *Host) procMem(p Proc) (vsz, rss int) {
	x := h.hash(fmt.Sprint("proc", p.PID))
	if strings.HasPrefix(p.Cmd, "[") {
		return 0, 0
	}
	vsz = 8000 + int(x%400000)
	rss = 2000 + int(x/7%60000)
	if v, r, _, ok := shapeOf(p.Cmd); ok { // a stock program's own size, give or take what it has allocated
		vsz, rss = v+int(x%(uint64(v)/50+1)), r+int(x/7%(uint64(r)/8+1))
	}
	if p.User == "postgres" && strings.Contains(p.Cmd, "postgres") { // every backend maps shared_buffers
		sb := h.sharedBuffers()
		vsz, rss = 218800+sb+int(x%900), 7000+int(x/7%9000)
		switch {
		case p.PPID == 1:
			rss = 29000 + int(x/7%3000)
		case strings.Contains(p.Cmd, "checkpointer"), strings.Contains(p.Cmd, "background writer"):
			rss = sb/(3+int(x%4)) + 8000
		case strings.Contains(p.Cmd, "("): // a client's backend
			rss = 24000 + int(x/7%uint64(sb/20+1))
		}
	}
	return vsz &^ 3, rss &^ 3 // whole 4 KiB pages
}

// sharedBuffers is postgresql.conf's shared_buffers in KiB (PostgreSQL's 128MB if unset).
func (h *Host) sharedBuffers() int {
	for p, c := range h.Files {
		if !strings.HasSuffix(p, "/postgresql.conf") {
			continue
		}
		for _, l := range strings.Split(c, "\n") {
			var n int
			var unit string
			if f := strings.Fields(l); len(f) >= 3 && f[0] == "shared_buffers" {
				if _, err := fmt.Sscanf(f[2], "%d%s", &n, &unit); err == nil {
					return n * map[string]int{"kB": 1, "MB": 1 << 10, "GB": 1 << 20}[unit]
				}
			}
		}
	}
	return 128 << 10
}

// psStart is ps's START: the time for a process started in the last day, else the date.
func psStart(t time.Time) string {
	if time.Since(t) < 24*time.Hour {
		return t.UTC().Format("15:04")
	}
	return t.UTC().Format("Jan02")
}

func (h *Host) bootStamp() string {
	return h.bootTime().Format("Jan02")
}

func cmdPs(c *call) int {
	args := strings.Join(c.args[1:], " ")
	self := c.s.pid()
	now := c.s.now()
	procs := c.h.running(now)
	shell, name, tty, ps := Proc{self, 1, c.h.User, "sh -c " + "-"}, "sh", "?", self+1
	live := c.h.sessProcs() // an ssh login: sshd, the user manager and -bash on pts/0
	if live != nil {
		procs, shell, name, tty = append(procs, live[:len(live)-1]...), live[len(live)-1], "bash", "pts/0"
		ps = max(ps, c.h.pidAt(now)+c.s.forks-1) // after what this line has started before it
	}
	for _, p := range c.h.Started {
		if p.alive(now) {
			ps = max(ps, p.PID+1)
		}
	}
	procs = append(procs, shell, Proc{ps, self, c.h.User, "ps " + args})
	slices.SortStableFunc(procs, func(a, b Proc) int { return a.PID - b.PID }) // ps reads /proc in pid order
	switch strings.TrimPrefix(args, "-") {
	case "":
		mine := []Proc{{self, 0, "", name}, {ps, 0, "", "ps"}}
		for _, p := range c.h.Started { // the session's own jobs on its terminal
			if p.alive(now) && c.h.ttyOf(p) == tty && tty != "?" {
				mine = append(mine, Proc{p.PID, 0, "", truncStr(path.Base(strings.Fields(p.Cmd + " x")[0]), 15)})
			}
		}
		slices.SortFunc(mine, func(a, b Proc) int { return a.PID - b.PID })
		c.out.WriteString("    PID TTY          TIME CMD\n")
		for _, p := range mine {
			fmt.Fprintf(&c.out, "%7d %-8s 00:00:00 %s\n", p.PID, tty, p.Cmd)
		}
	case "aux", "auxw", "auxww", "ef", "efww", "eF":
		bsd := strings.HasPrefix(strings.TrimPrefix(args, "-"), "a")
		if bsd {
			c.out.WriteString("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
		} else {
			c.out.WriteString("UID          PID    PPID  C STIME TTY          TIME CMD\n")
		}
		in := ""
		if c.h.live != nil {
			in = time.Unix(c.h.live.Since, 0).UTC().Format("15:04")
		}
		for _, p := range procs {
			cpu, mem, vsz, rss, start := c.h.procStats(p)
			stat, pt, tm := procStat(p), "?", c.h.procTime(p)
			st, started := c.h.started(p.PID)
			switch {
			case started:
				stat, pt, tm, cpu, start = "S", c.h.ttyOf(st), "0:00", 0, psStart(time.Unix(st.Start, 0))
				if st.Thread {
					stat = "Sl"
				}
				if st.PPID != self && st.PPID != 1 && !slices.ContainsFunc(procs, func(q Proc) bool { return q.PID == st.PPID }) {
					p.PPID = 1 // its shell has gone: init adopted it
				}
			case p.PID == ps:
				stat, start, pt, cpu, tm = "R", now.UTC().Format("15:04"), tty, 0, "0:00"
				if tty != "?" {
					stat = "R+"
				}
			case p.PID == self:
				stat, pt, tm, cpu = "S", tty, "0:00", 0
				if live != nil {
					stat, start = "Ss", in
				}
			case slices.Contains(live, p):
				start, tm, cpu = in, "0:00", 0
			case strings.HasPrefix(p.Cmd, "[kworker/") && p.PID > 1000 || p.PID > c.h.pidAt(c.h.bootTime().Add(time.Hour)):
				start, cpu = psStart(c.h.startOf(p.PID)), 0 // under a second of CPU in its time
			default: // %CPU is CPU time over the time it has run
				m, sec, _ := strings.Cut(tm, ":")
				mm, _ := strconv.Atoi(m)
				ss, _ := strconv.Atoi(sec)
				cpu = float64(mm*60+ss) * 100 / max(1, c.h.up().Seconds())
			}
			user := p.User
			if len(user) > 8 && bsd {
				user = user[:7] + "+"
			}
			if bsd {
				fmt.Fprintf(&c.out, "%-8s %7d %4.1f %4.1f %6d %5d %-8s %-4s %5s %6s %s\n", user, p.PID, cpu, mem, vsz, rss, pt, stat, start, tm, p.Cmd)
			} else {
				m, sec, _ := strings.Cut(tm, ":")
				mm, _ := strconv.Atoi(m)
				fmt.Fprintf(&c.out, "%-8s %7d %7d  0 %5s %-8s %02d:%02d:%s %s\n", user, p.PID, p.PPID, start, pt, mm/60, mm%60, sec, p.Cmd)
			}
		}
	default:
		return uncov
	}
	return 0
}

// ---- sockets and interfaces ----

var services = map[string]string{"22": "ssh", "53": "domain", "5432": "postgresql", "80": "http", "443": "https", "3306": "mysql", "6379": "redis"}

func cmdSs(c *call) int {
	set, _, rest, ok := c.flags("tulanpe4", "")
	if !ok || len(rest) > 0 || !set['t'] && !set['u'] {
		return uncov
	}
	both := set['t'] && set['u']
	// iproute2 5.15's layout: addresses right-aligned to the colon, ports left, Process glued to the
	// peer's port column.
	type row struct {
		pre                  []string
		la, lp, pa, pp, proc string
	}
	head := row{[]string{"State", "Recv-Q", "Send-Q"}, "Local Address", "Port", "Peer Address", "Port", "Process"}
	if both {
		head.pre = append([]string{"Netid"}, head.pre...)
	}
	rows := []row{head}
	if set['l'] || set['a'] {
		for _, s := range c.h.Listen {
			tcp := strings.HasPrefix(s.Proto, "tcp")
			if tcp && !set['t'] || !tcp && !set['u'] || set['4'] && strings.HasSuffix(s.Proto, "6") {
				continue
			}
			host, port := splitHostPort(s.Local)
			if !set['n'] {
				if n, ok := services[port]; ok {
					port = n
				}
			}
			peer := "0.0.0.0"
			if strings.HasSuffix(s.Proto, "6") {
				peer = "[::]"
			}
			state, q := "LISTEN", fmt.Sprint(c.h.backlog(s.Prog))
			if !tcp {
				state, q = "UNCONN", "0"
			}
			proc := ""
			if set['p'] && (c.h.User == "root" || c.procUser(s.PID) == c.h.User) {
				proc = fmt.Sprintf(" users:((\"%s\",pid=%d,fd=%d))", s.Prog, s.PID, 3+c.h.hash(s.Local)%6) // ss prints it after a space
			}
			r := row{[]string{state, "0", q}, host, port, peer, "*", proc}
			if both {
				r.pre = append([]string{map[bool]string{true: "tcp", false: "udp"}[tcp]}, r.pre...)
			}
			rows = append(rows, r)
		}
	}
	// The session's own programs: a server mode's listener, and an implant's connects that the
	// egress firewall drops (SYN-SENT until they time out; a refused one is gone at once).
	now := c.s.now()
	own := func(p Started, fd int) string { // each socket its own descriptor, from 3
		if !set['p'] {
			return ""
		}
		return fmt.Sprintf(" users:((\"%s\",pid=%d,fd=%d))", truncStr(path.Base(strings.Fields(p.Cmd + " x")[0]), 15), p.PID, fd)
	}
	tcpRow := func(state, sendQ, la, pa, proc string) {
		host, port := splitHostPort(la)
		ph, pp := splitHostPort(pa)
		if !set['n'] {
			if n, ok := services[port]; ok {
				port = n
			}
			if n, ok := services[pp]; ok {
				pp = n
			}
		}
		r := row{[]string{state, "0", sendQ}, host, port, ph, pp, proc}
		if both {
			r.pre = append([]string{"tcp"}, r.pre...)
		}
		rows = append(rows, r)
	}
	if set['t'] {
		for _, p := range c.h.Started {
			if !p.alive(now) {
				continue
			}
			if p.Listen != "" && (set['l'] || set['a']) {
				tcpRow("LISTEN", "4096", p.Listen, "0.0.0.0:*", own(p, 3))
			}
			if !set['l'] && c.h.egress() == "timeout" {
				for i, d := range p.Dial {
					eph := 32768 + int(c.h.hash(fmt.Sprint(p.PID, d, now.Unix()/130, i))%28232)
					fd := 3 + i
					if p.Listen != "" {
						fd++
					}
					tcpRow("SYN-SENT", "1", fmt.Sprintf("%s:%d", c.h.Addr, eph), d, own(p, fd))
				}
			}
		}
		if c.h.live != nil && !set['l'] {
			tcpRow("ESTAB", "0", c.h.Addr+":22", fmt.Sprintf("%s:%d", c.h.live.From, c.h.live.Port), "")
		}
	}
	slices.SortStableFunc(rows[1:], func(a, b row) int { // ss dumps UDP sockets before TCP ones
		return strings.Compare(b.pre[0], a.pre[0]) * map[bool]int{true: 1}[both]
	})
	w := make([]int, len(head.pre)+4)
	for _, r := range rows {
		for i, f := range append(slices.Clone(r.pre), r.la, r.lp, r.pa, r.pp) {
			w[i] = max(w[i], len(f))
		}
	}
	n := len(head.pre)
	for _, r := range rows {
		var b strings.Builder
		for i, f := range r.pre {
			fmt.Fprintf(&b, "%-*s ", w[i], f)
		}
		fmt.Fprintf(&b, "%*s:%-*s %*s:%-*s%s", w[n], r.la, w[n+1], r.lp, w[n+2], r.pa, w[n+3], r.pp, r.proc)
		c.out.WriteString(strings.TrimRight(b.String(), " ") + "\n")
	}
	return 0
}

// backlog is the listen queue a server asks for, as ss's Send-Q shows it: sshd's 128, PostgreSQL's
// twice its MaxBackends, nginx's and redis's 511; Go servers and systemd take SOMAXCONN (4096).
func (h *Host) backlog(prog string) int {
	switch prog {
	case "sshd":
		return 128
	case "rsync":
		return 5
	case "nginx", "redis-server":
		return 511
	case "mysqld":
		return 151
	case "postgres":
		max := 100
		for p, c := range h.Files {
			if strings.HasSuffix(p, "/postgresql.conf") {
				for _, l := range strings.Split(c, "\n") {
					if f := strings.Fields(l); len(f) >= 3 && f[0] == "max_connections" {
						fmt.Sscan(f[2], &max)
					}
				}
			}
		}
		return 2 * (max + 3 + 1 + 8 + 10) // + autovacuum workers, launcher, worker processes, WAL senders
	}
	return 4096
}

func (c *call) procUser(pid int) string {
	for _, p := range c.h.Procs {
		if p.PID == pid {
			return p.User
		}
	}
	return ""
}

func splitHostPort(s string) (string, string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func (h *Host) mac() string {
	x := h.hash("mac")
	oui := "00:15:5d" // Hyper-V's own range, as on-prem hosts assign it
	if h.azure() {
		oui = "00:0d:3a" // Azure's
	}
	return fmt.Sprintf("%s:%02x:%02x:%02x", oui, byte(x), byte(x>>8), byte(x>>16))
}

func (h *Host) prefix() (netip.Prefix, bool) {
	a, err := netip.ParseAddr(h.Addr)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, h.Prefix), true
}

func cmdIP(c *call) int {
	a := c.args[1:]
	v4 := false
	for len(a) > 0 && strings.HasPrefix(a[0], "-") {
		if a[0] != "-4" {
			return uncov
		}
		v4, a = true, a[1:]
	}
	if len(a) == 0 {
		return uncov
	}
	pfx, ok := c.h.prefix()
	if !ok {
		return uncov
	}
	obj := a[0]
	if len(a) > 1 && a[1] != "show" && a[1] != "s" && a[1] != "list" {
		return uncov
	}
	only := "" // ip addr show [dev] eth0
	if sel := a[min(2, len(a)):]; strings.HasPrefix(obj, "a") && len(sel) > 0 {
		if sel[0] == "dev" {
			sel = sel[1:]
		}
		if len(sel) != 1 {
			return uncov
		}
		if only = sel[0]; only != "lo" && only != c.h.Iface {
			fmt.Fprintf(&c.err, "Device \"%s\" does not exist.\n", only)
			return 1
		}
	}
	switch obj {
	case "a", "ad", "addr", "address":
		mac := c.h.mac()
		m := strings.Split(mac, ":")
		first, _ := strconv.ParseUint(m[0], 16, 8)
		ll := fmt.Sprintf("fe80::%x:%sff:fe%s:%s%s/64", (first^2)<<8|mustHex(m[1]), m[2], m[3], m[4], m[5])
		bcast := broadcast(pfx)
		var lo, eth strings.Builder
		lo.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n")
		if !v4 {
			lo.WriteString("    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n")
		}
		metric := "" // hv_netvsc has no altname; on Azure, networkd's DHCP lease carries metric 100
		if c.h.azure() {
			metric = "metric 100 "
		}
		fmt.Fprintf(&eth, "2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/%d %sbrd %s scope global %s\n       valid_lft forever preferred_lft forever\n", c.h.Iface, mac, c.h.Addr, c.h.Prefix, metric, bcast, c.h.Iface)

		if !v4 {
			fmt.Fprintf(&eth, "    inet6 %s scope link \n       valid_lft forever preferred_lft forever\n", ll)
		}
		for _, d := range []struct{ name, s string }{{"lo", lo.String()}, {c.h.Iface, eth.String()}} {
			if only != "" && only != d.name {
				continue
			}
			for _, l := range strings.SplitAfter(d.s, "\n") {
				if !v4 || !strings.HasPrefix(l, "    link/") { // -4 leaves the link layer out
					c.out.WriteString(l)
				}
			}
		}
	case "r", "ro", "route":
		gw := pfx.Masked().Addr().Next()
		// after the default route, in address order, as the kernel's table walk gives them
		var lines []string
		if c.h.azure() { // DHCP routes, with the wireserver and IMDS host routes Azure's DHCP hands out
			for _, dst := range []string{"default", pfx.Masked().String(), "168.63.129.16", "169.254.169.254"} {
				switch dst {
				case pfx.Masked().String():
					lines = append(lines, fmt.Sprintf("%s dev %s proto kernel scope link src %s metric 100 \n", dst, c.h.Iface, c.h.Addr))
				default:
					lines = append(lines, fmt.Sprintf("%s via %s dev %s proto dhcp src %s metric 100 \n", dst, gw, c.h.Iface, c.h.Addr))
				}
			}
		} else {
			lines = append(lines, fmt.Sprintf("default via %s dev %s proto static \n", gw, c.h.Iface), fmt.Sprintf("%s dev %s proto kernel scope link src %s \n", pfx.Masked(), c.h.Iface, c.h.Addr))
		}
		for _, r := range c.h.Routes { // netplan's routes: to, via
			lines = append(lines, fmt.Sprintf("%s via %s dev %s proto static \n", r.Dst, r.Via, c.h.Iface))
		}
		addr := func(l string) netip.Addr {
			a, _ := netip.ParseAddr(strings.Split(strings.Fields(l)[0], "/")[0])
			return a
		}
		slices.SortStableFunc(lines[1:], func(x, y string) int { return addr(x).Compare(addr(y)) })
		c.out.WriteString(strings.Join(lines, ""))
	default:
		return uncov
	}
	return 0
}

func broadcast(p netip.Prefix) string {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return fmt.Sprintf("%d.%d.%d.%d", v>>24, byte(v>>16), byte(v>>8), byte(v))
}

// ---- network tools ----

// cmdNet records the destination and fails as the persona's egress firewall would. It never
// reports success outside the world: a callback that never arrives would give the tarpit away. A
// world host (or this one) answers from its listening sockets instead (connect.go).
func cmdNet(c *call) int {
	name := strings.TrimSuffix(strings.TrimSuffix(c.args[0], ".openbsd"), ".netkit")
	target, port, optPort := "", "", ""
	var operands []string
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		if name == "ssh" && len(operands) > 0 {
			break // the rest is the remote command
		}
		if u, err := url.Parse(a); err == nil && u.Host != "" && strings.Contains(a, "://") && name != "ssh" {
			target, port = u.Hostname(), u.Port()
			if port == "" {
				port = map[string]string{"https": "443", "ftp": "21"}[u.Scheme]
				if port == "" {
					port = "80"
				}
			}
			break
		}
		if strings.HasPrefix(a, "-") {
			if len(a) == 2 && strings.Contains(valueFlags[name], a[1:]) && i+1 < len(c.args) {
				i++ // the option's value, not a destination
				if name == "ssh" && a == "-p" || name == "scp" && a == "-P" {
					optPort = c.args[i]
				}
			}
			continue
		}
		operands = append(operands, a)
	}
	if target == "" && len(operands) > 0 {
		t := operands[0]
		if at := strings.LastIndex(t, "@"); at >= 0 {
			t = t[at+1:]
		}
		t, _, _ = strings.Cut(t, "/")
		if h, p, ok := strings.Cut(t, ":"); ok && name != "scp" {
			t, port = h, p
		} else if name == "scp" {
			for _, o := range operands {
				if h, _, ok := strings.Cut(o, ":"); ok {
					t = h
					if at := strings.LastIndex(t, "@"); at >= 0 {
						t = t[at+1:]
					}
				}
			}
		}
		target = t
		if len(operands) > 1 && (name == "nc" || name == "netcat" || name == "telnet") {
			port = operands[1]
		}
	}
	if target == "" {
		c.err.WriteString(map[string]string{"curl": "curl: try 'curl --help' or 'curl --manual' for more information\n",
			"wget": "wget: missing URL\n"}[name])
		return 2
	}
	if port == "" {
		port = optPort
	}
	if port == "" {
		port = map[string]string{"ssh": "22", "scp": "22", "telnet": "23", "dig": "53", "nslookup": "53", "host": "53", "curl": "80", "wget": "80"}[name]
	}
	dest := target
	if port != "" {
		dest += ":" + port
	}
	c.s.out.Targets = append(c.s.out.Targets, dest)
	if (name == "curl" || name == "wget") && c.h.kubeTarget(dest) {
		return kubeCurl(c, dest)
	}
	if (name == "curl" || name == "wget") && c.h.Tenant != nil && azure.Endpoint(target) {
		return azureCurl(c, target)
	}
	addr, code := c.resolveFor(name, target, port) // every client resolves through the host's resolver first
	if code >= 0 {
		return code
	}
	if name == "ping" { // ICMP: no connection, so no egress profile; world hosts answer at once
		return ping(c, target, addr)
	}
	if (name == "curl" || name == "wget") && ((port == "80" || port == "443") && (c.h.webTarget(target) || addr == c.h.Peers[c.h.Web]) || c.h.serviceTarget(target, port)) {
		return webCurl(c)
	}
	if (name == "ssh" || name == "scp") && (port == "" || port == "22") {
		if r, k, ok := c.h.sshHost(target); ok {
			return sshLogon(c, name, target, k, r)
		}
		if peer, ok := c.h.sshPeer(target); ok {
			return sshPeer(c, name, target, peer)
		}
	}
	ncListen := containsArg(c.args, "-l") || containsArg(c.args, "-lvnp") || containsArg(c.args, "-lnvp") || containsArg(c.args, "-nlvp")
	refused := false // a world host (or this one) with nothing on the port: it resets the connection at once
	nc := name == "nc" || name == "netcat"
	if nc && !ncListen {
		if code, ok := c.ncScan(target, addr, operands); ok {
			return code
		}
	}
	if n, err := strconv.Atoi(port); err == nil && !nc {
		if open, known := c.h.portOpen(addr, n); open {
			return c.connected(name, target, addr, port)
		} else if known {
			refused = true
		}
	}
	profile := c.h.Egress
	if profile == "" || refused {
		profile = "refused"
	}
	if profile == "dns" { // the name resolved (or was an address): what fails is the connection
		profile = "timeout"
	}
	timeout := profile == "timeout"
	if timeout {
		c.s.out.Sleep += 130
	}
	silent := false
	for _, a := range c.args[1:] {
		if a == "-s" || a == "--silent" || a == "-q" {
			silent = true
		}
	}
	msg := map[string]string{"timeout": "Connection timed out", "refused": "Connection refused", "dns": "Temporary failure in name resolution"}[profile]
	switch name {
	case "curl":
		code := map[string]int{"timeout": 28, "refused": 7, "dns": 6}[profile]
		if !silent || containsArg(c.args, "-S") || containsArg(c.args, "-sS") {
			switch profile {
			case "dns":
				fmt.Fprintf(&c.err, "curl: (6) Could not resolve host: %s\n", target)
			case "timeout":
				fmt.Fprintf(&c.err, "curl: (28) Failed to connect to %s port %s after 130001 ms: Connection timed out\n", target, port)
			default:
				fmt.Fprintf(&c.err, "curl: (7) Failed to connect to %s port %s after 2 ms: Connection refused\n", target, port)
			}
		}
		return code
	case "wget":
		if !silent {
			fmt.Fprintf(&c.err, "--%s--  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05"), firstURL(c.args, target))
			if profile == "dns" {
				fmt.Fprintf(&c.err, "Resolving %s (%s)... failed: Temporary failure in name resolution.\nwget: unable to resolve host address ‘%s’\n", target, target, target)
			} else {
				fmt.Fprintf(&c.err, "Connecting to %s:%s... failed: %s.\n", target, port, msg)
			}
		}
		return 4
	case "ssh", "scp":
		if profile == "dns" {
			fmt.Fprintf(&c.err, "ssh: Could not resolve hostname %s: Temporary failure in name resolution\n", target)
		} else {
			fmt.Fprintf(&c.err, "ssh: connect to host %s port %s: %s\n", target, port, msg)
		}
		if name == "scp" {
			c.err.WriteString("scp: Connection closed\n")
		}
		return 255
	case "telnet":
		fmt.Fprintf(&c.out, "Trying %s...\n", target)
		fmt.Fprintf(&c.err, "telnet: Unable to connect to remote host: %s\n", msg)
		return 1
	}
	// nc, netcat
	if ncListen {
		return uncov // a listener: nothing ever connects; the model words the wait
	}
	if containsArg(c.args, "-v") || containsArg(c.args, "-nv") || containsArg(c.args, "-vn") || containsArg(c.args, "-zv") {
		fmt.Fprintf(&c.err, "nc: connect to %s port %s (tcp) failed: %s\n", target, port, msg)
	}
	return 1
}

// valueFlags are each tool's single-letter options that take a value.
var valueFlags = map[string]string{"curl": "odHXuAeTbcwmFxrE", "wget": "OoPetTUa", "nc": "pswiqecIOTX", "netcat": "pswiqecIOTX",
	"ssh": "pilocFLRDJbeEmOQSWw", "scp": "PiocFlS", "ping": "cWiwsItlQ", "telnet": "lbn"}

func containsArg(args []string, a string) bool {
	for _, x := range args[1:] {
		if x == a {
			return true
		}
	}
	return false
}

func firstURL(args []string, target string) string {
	for _, a := range args[1:] {
		if strings.Contains(a, "://") {
			return a
		}
	}
	return "http://" + target + "/"
}

// sshPeer reports whether target (a name, FQDN or address) is a world host that runs sshd.
func (h *Host) sshPeer(target string) (string, bool) {
	t := strings.ToLower(target)
	for _, n := range h.SSHPeers {
		if t == n || strings.HasPrefix(t, n+".") || t == h.Peers[n] {
			return n, true
		}
	}
	return "", false
}

// sshPeer answers ssh or scp to an internal host. A web shell has no terminal, so ssh cannot ask
// about the unknown host key, and with the check off it cannot ask for a password either.
func sshPeer(c *call, name, target, peer string) int {
	user := c.h.User
	for _, a := range c.args[1:] {
		if at := strings.LastIndex(a, "@"); at > 0 && !strings.HasPrefix(a, "-") {
			user = a[:at]
			break
		}
	}
	for i, a := range c.args {
		if a == "-l" && i+1 < len(c.args) {
			user = c.args[i+1]
		}
	}
	strict := true
	for _, a := range c.args {
		l := strings.ToLower(a)
		if strings.Contains(l, "stricthostkeychecking=no") || strings.Contains(l, "stricthostkeychecking=accept-new") {
			strict = false
		}
	}
	if strict {
		c.err.WriteString("Host key verification failed.\n")
	} else {
		fmt.Fprintf(&c.err, "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\r\n", target)
		fmt.Fprintf(&c.err, "%s@%s: Permission denied (publickey,password).\r\n", user, target)
	}
	if name == "scp" {
		c.err.WriteString("scp: Connection closed\n")
	}
	return 255
}

func mustHex(s string) uint64 { v, _ := strconv.ParseUint(s, 16, 8); return v }

// dpkgBackups are /var/backups' times. apt keeps a copy of extended_states as it upgrades;
// dpkg-db-backup.timer copies the dpkg databases (keeping their own time) at its daily run after
// unattended-upgrades changed them, around 06:00; savelog keeps seven of each.
func (h *Host) dpkgBackups(now time.Time) map[string]time.Time {
	day := time.Duration(h.mixed("dpkg-db-backup")%3600) * time.Second // dpkg-db-backup.timer: daily, AccuracySec=1h
	backed := func(u time.Time) time.Time { return u.Truncate(24 * time.Hour).Add(24*time.Hour + day) }
	var ups, apt []time.Time // newest first
	for d := now.Truncate(24 * time.Hour); len(ups) < 7 && now.Sub(d) < 400*24*time.Hour; d = d.Add(-24 * time.Hour) {
		x := h.mixed("upgrade" + d.Format("2006-01-02"))
		if t := d.Add(6*time.Hour + time.Duration(x/5%3300)*time.Second); x%5 == 0 && t.Before(now) {
			if len(apt) < 7 {
				apt = append(apt, t.Add(-time.Minute))
			}
			if !backed(t).After(now) {
				ups = append(ups, t)
			}
		}
	}
	if len(ups) < 7 {
		return nil
	}
	install := ups[6].AddDate(0, 0, -30-int(h.mixed("install")%90))
	dir := backed(ups[0]) // savelog's and apt's renames
	if apt[0].After(dir) {
		dir = apt[0]
	}
	out := map[string]time.Time{"/var/backups": dir, "/var/backups/alternatives.tar.0": install,
		"/var/backups/dpkg.diversions.0": install, "/var/backups/dpkg.statoverride.0": install}
	for i := range 7 {
		f := ".0"
		if i > 0 {
			f = fmt.Sprintf(".%d.gz", i) // gzip keeps the file's time
		}
		out["/var/backups/dpkg.status"+f], out["/var/backups/apt.extended_states"+f] = ups[i], apt[i]
	}
	return out
}
