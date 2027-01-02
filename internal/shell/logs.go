package shell

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// pidAt is the host's pid clock: the next pid at t. Every boot-time process is below it, and it rises
// at the rate this machine forks (timers, logins), by two for each cron job run (cron's child and the
// job's shell), by what the ssh connections took (PIDUse), and past the live login's processes once it
// has logged in, so the pids in its logs and the shell's own pid agree with each other and with how
// long the host has been up.
func (h *Host) pidAt(t time.Time) int {
	top := 1000
	var conn map[int]bool
	if h.cron != nil {
		conn = h.cron.conn
	}
	for _, p := range h.Procs {
		if !conn[p.PID] { // an ssh command's sshd processes come from the clock, they do not set it
			top = max(top, p.PID)
		}
	}
	n := top + 1 + int(max(0, t.Sub(h.bootTime()).Seconds())*h.pidRate()) + 2*h.cronRuns(t) + 2*h.triesBefore(t) + h.pidsTaken(t)
	if h.live != nil && t.Unix() > h.live.Since {
		n += 62 + h.loginGap() + h.live.Forks
	}
	return n
}

// pidRate is the pids a second the machine's own forks take (timers, logins): 1,300 to 5,100 a day.
func (h *Host) pidRate() float64 { return 0.015 + float64(h.mixed("pid-rate")%45)/1000 }

// PIDsBetween is how many pids the host's clock gives out after t, up to u, besides what the ssh
// connections take: the pids a line that slept from t to u used. As pidAt(u)-pidAt(t), but it counts
// only the cron runs in between, not all since the boot, so it is cheap.
func (h *Host) PIDsBetween(t, u time.Time) int {
	t, u = t.UTC(), u.UTC() // cron's minutes are UTC, as cronRuns counts them
	boot, rate := h.bootTime(), h.pidRate()
	n := int(max(0, u.Sub(boot).Seconds())*rate) - int(max(0, t.Sub(boot).Seconds())*rate) + 2*(h.triesBefore(u)-h.triesBefore(t))
	from, end := t.Add(-time.Second).Truncate(time.Minute).Add(time.Minute), u.Add(-time.Second).Truncate(time.Minute).Add(time.Minute) // as cronRuns
	if b := boot.Add(59 * time.Second).Truncate(time.Minute); from.Before(b) {
		from = b
	}
	jobs := h.cronJobs()
	for m := from; m.Before(end); m = m.Add(time.Minute) {
		for _, j := range jobs {
			if j.at(m) {
				n += 2 // cron's child and the job's shell
			}
		}
	}
	return n
}

// cronRuns counts the cron job runs since boot that have forked by t (a job runs at second 1 of its minute).
func (h *Host) cronRuns(t time.Time) int {
	if h.cron == nil {
		h.cron = &cronMemo{}
	}
	if h.cron.days == nil {
		h.cron.jobs, h.cron.days = h.cronJobs(), map[int64]int{}
	}
	count := func(from, to time.Time) (n int) { // minutes in [from, to)
		for m := from; m.Before(to); m = m.Add(time.Minute) {
			for _, j := range h.cron.jobs {
				if j.at(m) {
					n++
				}
			}
		}
		return n
	}
	boot := h.bootTime().Add(59 * time.Second).Truncate(time.Minute)
	end := t.Add(-time.Second).Truncate(time.Minute).Add(time.Minute) // minutes whose second 1 is at or before t
	n := 0
	for d := boot.Truncate(24 * time.Hour); d.Before(end); d = d.Add(24 * time.Hour) {
		from, to := d, d.Add(24*time.Hour)
		if from.Before(boot) {
			from = boot
		}
		if end.Before(to) {
			n += count(from, end)
			continue
		}
		c, ok := h.cron.days[d.Unix()]
		if !ok {
			c = count(from, to)
			h.cron.days[d.Unix()] = c
		}
		n += c
	}
	return n
}

type cronMemo struct {
	jobs []cronJob
	days map[int64]int // runs on each whole day since boot
	// Per run: the pids ssh connections took (Exec), the pids of an ssh command's sshd processes, and
	// the seconds the run's sleeps would have taken (Out.Sleep), which move its clock.
	uses  []PIDUse
	conn  map[int]bool
	sleep *float64
}

// clock makes sleep (the run's Out.Sleep) move the host's clock for the run. The memo is the run's
// own from here: a clone of the host shares the one before.
func (h *Host) clock(sleep *float64) {
	m := cronMemo{}
	if h.cron != nil {
		m = *h.cron
	}
	m.sleep = sleep
	h.cron = &m
}

// MaxHold is the most seconds a reply waits for its line's sleeps: the core's Dmax, as no reply waits
// longer. The run's clock goes no further on, so it is never ahead of the time the reply comes.
const MaxHold = 23.0

// SleepHold is how far a run's sleeps (Out.Sleep, in seconds) move its clock, and so the least time
// its reply must wait: at most MaxHold, nothing for NaN.
func SleepHold(sleep float64) time.Duration {
	if !(sleep > 0) {
		return 0
	}
	return time.Duration(min(sleep, MaxHold) * float64(time.Second))
}

// now is the run's clock: the real time, plus what its sleeps would have taken so far (SleepHold),
// so date and uptime after sleep 2 are two seconds on.
func (h *Host) now() time.Time {
	if h.cron != nil && h.cron.sleep != nil {
		return time.Now().Add(SleepHold(*h.cron.sleep))
	}
	return time.Now()
}

// usePIDs makes uses the pids the host's ssh connections took, for this run. The memo is the run's
// own from here: a clone of the host shares the one before.
func (h *Host) usePIDs(uses []PIDUse) {
	m := cronMemo{}
	if h.cron != nil {
		m = *h.cron
	}
	m.uses, m.conn = slices.Clone(uses), nil
	h.cron = &m
}

// addPIDs counts u on the pid clock.
func (h *Host) addPIDs(u PIDUse) {
	if h.cron == nil {
		h.cron = &cronMemo{}
	}
	h.cron.uses = append(h.cron.uses, u)
}

// pidsTaken is how many pids the ssh connections took before t, since the boot.
func (h *Host) pidsTaken(t time.Time) int {
	if h.cron == nil || len(h.cron.uses) == 0 {
		return 0
	}
	n, ms, boot := 0, t.UnixMilli(), h.bootTime().UnixMilli()
	for _, u := range h.cron.uses {
		if u.At < ms && u.At >= boot {
			n += u.N
		}
	}
	return n
}

// sessionAt is the session number logind gives an ssh login at t: after the admins' logins its logs
// have and the logins of every ssh connection before it.
func (h *Host) sessionAt(t time.Time) int {
	n := 0
	for d := h.bootTime().Truncate(24 * time.Hour); !d.After(t); d = d.Add(24 * time.Hour) {
		h.logins(d, t, func(_ time.Time, _, _ string, _, _, k int, _ bool) { n = max(n, k) })
	}
	if h.cron != nil {
		ms, boot := t.UnixMilli(), h.bootTime().UnixMilli()
		for _, u := range h.cron.uses {
			if u.At < ms && u.At >= boot {
				n += u.Logins
			}
		}
	}
	return n + 1
}

// logFiles are the logs made when read, from what the host runs; see sysLog.
var logFiles = map[string]bool{"/var/log/syslog": true, "/var/log/auth.log": true}

type logLine struct {
	t    time.Time
	text string // "prog[pid]: message"
}

// sysLog is /var/log/syslog or /var/log/auth.log as rsyslog (traditional format) has written it since
// logrotate last rotated it (syslog daily, auth.log weekly): the host's cron jobs from /etc/crontab and
// /etc/cron.d with their PAM sessions, systemd's timers, and its admins' ssh logins from their usual
// peer. Made up to now, so it grows while someone watches.
// shortcut: the sudo lines the admins' histories imply are missing.
func (h *Host) sysLog(p string, now time.Time) (string, time.Time) {
	now = now.UTC().Truncate(time.Second)
	day := now.Truncate(24 * time.Hour)
	rot := day.Add(time.Duration(h.mixed("logrotate")%50) * time.Minute) // logrotate.timer: daily, AccuracySec=1h
	if now.Before(rot) {
		rot = rot.Add(-24 * time.Hour)
	}
	auth := p == "/var/log/auth.log"
	if auth { // weekly: on the weekday it first ran
		for rot.Weekday() != time.Weekday(h.mixed("authrotate")%7) {
			rot = rot.Add(-24 * time.Hour)
		}
	}
	from := rot
	if b := h.bootTime(); b.After(from) {
		from = b
	}
	var lines []logLine
	add := func(t time.Time, prog string, pid int, msg string) {
		if !t.Before(from) && !t.After(now) {
			if pid > 0 {
				prog += "[" + strconv.Itoa(pid) + "]"
			}
			lines = append(lines, logLine{t, prog + ": " + msg})
		}
	}
	rsyslog, logind := 0, 0
	for _, pr := range h.Procs {
		if strings.HasPrefix(pr.Cmd, "/usr/sbin/rsyslogd") {
			rsyslog = pr.PID
		} else if strings.HasSuffix(pr.Cmd, "systemd-logind") {
			logind = pr.PID
		}
	}
	if !auth && from.Equal(rot) { // the new file starts with rsyslog's HUP and the end of the rotation
		add(rot.Add(time.Second), "rsyslogd", 0, fmt.Sprintf(`[origin software="rsyslogd" swVersion="8.2112.0" x-pid="%d" x-info="https://www.rsyslog.com"] rsyslogd was HUPed`, rsyslog))
		add(rot.Add(time.Second), "systemd", 1, "logrotate.service: Deactivated successfully.")
		add(rot.Add(time.Second), "systemd", 1, "Finished Rotate log files.")
	}
	jobs := h.cronJobs()
	for m := from.Truncate(time.Minute); !m.After(now); m = m.Add(time.Minute) {
		n := 0
		for _, j := range jobs {
			if !j.at(m) {
				continue
			}
			t, pid := m.Add(time.Second), h.pidAt(m)+2*n
			n++
			u := h.user(j.user)
			if u == nil {
				continue
			}
			if auth {
				add(t, "CRON", pid, fmt.Sprintf("pam_unix(cron:session): session opened for user %s(uid=%d) by (uid=0)", u.Name, u.UID))
				add(t.Add(j.runs()), "CRON", pid, "pam_unix(cron:session): session closed for user "+u.Name)
			} else {
				add(t, "CRON", pid+1, fmt.Sprintf("(%s) CMD (%s)", u.Name, j.cmd))
			}
		}
	}
	for d := from.Truncate(24 * time.Hour); !d.After(now); d = d.Add(24 * time.Hour) {
		ds := d.Format("2006-01-02")
		at := func(k string, base, spread time.Duration) time.Time {
			return d.Add(base + time.Duration(h.mixed(k+ds)%uint64(spread/time.Second))*time.Second)
		}
		if !auth {
			for _, tm := range []struct {
				t           time.Time
				unit, label string
			}{{at("apt", 6*time.Hour, 12*time.Hour), "apt-daily", "Daily apt download activities"},
				{at("aptup", 6*time.Hour, time.Hour), "apt-daily-upgrade", "Daily apt upgrade and clean activities"},
				{at("motd", 6*time.Hour, 12*time.Hour), "motd-news", "Message of the Day"},
				{h.bootTime().Add(15*time.Minute + d.Sub(h.bootTime().Truncate(24*time.Hour))), "systemd-tmpfiles-clean", "Cleanup of Temporary Directories"}} {
				add(tm.t, "systemd", 1, "Starting "+tm.label+"...")
				add(tm.t.Add(time.Second), "systemd", 1, tm.unit+".service: Deactivated successfully.")
				add(tm.t.Add(time.Second), "systemd", 1, "Finished "+tm.label+".")
			}
		}
		h.logins(d, now, func(t time.Time, user, ip string, port, pid, sess int, in bool) {
			u := h.user(user)
			if !auth {
				userManager(add, t, pid+3, u.UID, sess, user, in)
				return
			}
			if in {
				add(t, "sshd", pid, fmt.Sprintf("Accepted password for %s from %s port %d ssh2", user, ip, port))
				add(t, "sshd", pid, fmt.Sprintf("pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)", user, u.UID))
				add(t, "systemd-logind", logind, fmt.Sprintf("New session %d of user %s.", sess, user))
				add(t, "systemd", pid+3, fmt.Sprintf("pam_unix(systemd-user:session): session opened for user %s(uid=%d) by (uid=0)", user, u.UID))
				return
			}
			add(t, "sshd", pid+3, fmt.Sprintf("Received disconnect from %s port %d:11: disconnected by user", ip, port))
			add(t, "sshd", pid+3, fmt.Sprintf("Disconnected from user %s %s port %d", user, ip, port))
			add(t, "sshd", pid, "pam_unix(sshd:session): session closed for user "+user)
			add(t, "systemd-logind", logind, fmt.Sprintf("Session %d logged out. Waiting for processes to exit.", sess))
			add(t, "systemd-logind", logind, fmt.Sprintf("Removed session %d.", sess))
		})
	}
	if auth {
		h.triesLog(add)
	}
	h.liveLog(auth, logind, add)
	slices.SortStableFunc(lines, func(a, b logLine) int { return a.t.Compare(b.t) })
	var b strings.Builder
	last := from
	for _, l := range lines {
		fmt.Fprintf(&b, "%s %s %s\n", l.t.Format(time.Stamp), h.Hostname, l.text)
		last = l.t
	}
	return b.String(), last
}

// logins are the host's admins' ssh sessions on day that have ended by now. Session numbers count
// logins since boot.
func (h *Host) logins(day, now time.Time, f func(t time.Time, user, ip string, port, pid, sess int, in bool)) {
	sess := 0
	for d := h.bootTime().Truncate(24 * time.Hour); !d.After(day); d = d.Add(24 * time.Hour) {
		var ls []Login
		if in, out, user, ip, port, ok := h.loginOn(d); ok {
			ls = append(ls, Login{user, ip, port, in.Unix(), out.Unix()})
		}
		for _, l := range h.Past {
			if l.Out != 0 && time.Unix(l.In, 0).UTC().Truncate(24*time.Hour).Equal(d) && h.user(l.User) != nil {
				ls = append(ls, l)
			}
		}
		slices.SortStableFunc(ls, func(a, b Login) int { return int(a.In - b.In) })
		for _, l := range ls {
			in, out := time.Unix(l.In, 0).UTC(), time.Unix(l.Out, 0).UTC()
			if in.Before(h.bootTime()) || out.After(now) {
				continue
			}
			sess++
			if d.Equal(day) {
				pid := h.pidAt(in)
				f(in, l.User, l.From, l.Port, pid, sess, true)
				f(out, l.User, l.From, l.Port, pid, sess, false)
			}
		}
	}
}

// loginOn is the admin session on day d, if there is one: some weekdays, in office hours, over the VPN.
func (h *Host) loginOn(d time.Time) (in, out time.Time, user, ip string, port int, ok bool) {
	admins := h.admins()
	x := h.mixed("login" + d.Format("2006-01-02"))
	if len(admins) == 0 || len(h.Peers) == 0 || d.Weekday() == time.Saturday || d.Weekday() == time.Sunday || x%10 >= 4 {
		return
	}
	in = d.Add(8*time.Hour + time.Duration(x/10%(10*3600))*time.Second)
	out = in.Add(time.Duration(180+x/7%5000) * time.Second)
	if boot := h.bootTime(); in.Before(boot) && out.After(boot.Add(-25*time.Minute)) { // rebootLogin's own session has the host then
		if rin, _, _, _, _ := h.rebootLogin(); out.After(rin) {
			return
		}
	}
	return in, out, admins[x/3%uint64(len(admins))], h.vpnAddr(x / 13), 32768 + int(x/11%28232), true
}

// rebootLogin is the admin session that patched and rebooted the host: in up to 25 minutes before
// the boot, cut by it (wtmp's "down").
func (h *Host) rebootLogin() (in, out time.Time, user, ip string, ok bool) {
	x, admins, boot := h.mixed("reboot"), h.admins(), h.bootTime()
	if len(admins) == 0 {
		return
	}
	return boot.Add(-time.Duration(300+x%1200) * time.Second), boot.Add(-40 * time.Second), admins[x/7%uint64(len(admins))], h.vpnAddr(x / 11), true
}

// vpnAddr is an address of the company's point-to-site pool, which hands out its lowest free ones.
// With a handful of people on it, that is nearly always one of the first few.
func (h *Host) vpnAddr(n uint64) string {
	i := uint64(0)
	for r := n % 100; i < 6 && r >= []uint64{50, 78, 90, 96, 98, 99}[i]; i++ {
	}
	return fmt.Sprintf("172.16.%d.%d", 200+h.salt().Key("admin-vpn")[0]%40, 2+i)
}

func (h *Host) admins() []string {
	var admins []string
	for _, u := range h.Users {
		if u.UID >= 1000 && u.UID < 60000 && !strings.HasSuffix(u.Shell, "nologin") && !strings.HasSuffix(u.Shell, "false") {
			admins = append(admins, u.Name)
		}
	}
	return admins
}

// cronName is a file name Debian's cron reads in /etc/cron.d (run-parts' rule).
var cronName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// cronJob is one line of /etc/crontab or /etc/cron.d: when it runs, as whom, and what.
type cronJob struct {
	fields    [5]string
	user, cmd string
}

func (h *Host) cronJobs() []cronJob {
	var jobs []cronJob
	files := []string{"/etc/crontab"}
	for p := range h.Files {
		if n, ok := strings.CutPrefix(p, "/etc/cron.d/"); ok && cronName.MatchString(n) {
			files = append(files, p) // cron reads the names run-parts would run: no dots, no $
		}
	}
	slices.Sort(files[1:])
	for _, p := range files {
		for _, l := range strings.Split(h.Files[p], "\n") {
			f := strings.Fields(l)
			if len(f) < 7 || strings.HasPrefix(f[0], "#") || strings.Contains(f[0], "=") {
				continue
			}
			j := cronJob{user: f[5]}
			copy(j.fields[:], f[:5])
			rest := l
			for range 6 { // the command as written: cron takes one blank after the user field and keeps the rest
				rest = strings.TrimLeft(rest, "\t ")
				rest = rest[len(strings.Fields(rest)[0]):]
			}
			j.cmd = rest[1:]
			jobs = append(jobs, j)
		}
	}
	return jobs
}

// at reports whether the job runs in minute t (Vixie cron: day of month OR day of week when both are set).
func (j cronJob) at(t time.Time) bool {
	m := func(i, v, lo int) bool { return cronField(j.fields[i], v, lo) }
	if !m(0, t.Minute(), 0) || !m(1, t.Hour(), 0) || !m(3, int(t.Month()), 1) {
		return false
	}
	dom, dow := m(2, t.Day(), 1), m(4, int(t.Weekday()), 0) || t.Weekday() == time.Sunday && m(4, 7, 0)
	if j.fields[2] != "*" && j.fields[4] != "*" {
		return dom || dow
	}
	return dom && dow
}

// runs is how long the job's PAM session stays open: run-parts of empty folders a moment, dumps longer.
func (j cronJob) runs() time.Duration {
	if strings.Contains(j.cmd, "dump") || strings.Contains(j.cmd, "backup") {
		return time.Duration(20+len(j.cmd)%40) * time.Second
	}
	return 0
}

// cronField matches one crontab field: *, n, a-b, lists, and /step.
func cronField(f string, v, lo int) bool {
	for _, part := range strings.Split(f, ",") {
		rng, step := part, 1
		if i := strings.IndexByte(part, '/'); i >= 0 {
			rng = part[:i]
			if s, err := strconv.Atoi(part[i+1:]); err == nil && s > 0 {
				step = s
			}
		}
		a, b := lo, 99
		if rng != "*" {
			x, y, isRange := strings.Cut(rng, "-")
			var err error
			if a, err = strconv.Atoi(x); err != nil {
				continue
			}
			b = a
			if isRange {
				if b, err = strconv.Atoi(y); err != nil {
					continue
				}
			} else if step > 1 {
				b = 99
			}
		}
		if v >= a && v <= b && (v-a)%step == 0 {
			return true
		}
	}
	return false
}

// mixed is hash with a splitmix64 finish, for keys that differ only in their last characters (dates),
// whose plain FNV values sit close together.
func (h *Host) mixed(s string) uint64 {
	x := h.hash(s)
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// sessions are user's latest n finished ssh sessions (login, logout) by now, newest first, as far
// back as a year: the ones before the last boot too, and the one the boot cut.
func (h *Host) sessions(user string, now time.Time, n int) [][2]time.Time {
	var out [][2]time.Time
	boot := h.bootTime()
	for d := now.Truncate(24 * time.Hour); len(out) < n && now.Sub(d) < 366*24*time.Hour; d = d.Add(-24 * time.Hour) {
		in, end, u, _, _, ok := h.loginOn(d)
		if ok && u == user && !end.After(now) && (end.Before(boot) || !in.Before(boot)) {
			out = append(out, [2]time.Time{in, end})
		}
	}
	if in, end, u, _, ok := h.rebootLogin(); ok && u == user && now.Sub(in) < 366*24*time.Hour {
		out = append(out, [2]time.Time{in, end})
		slices.SortFunc(out, func(a, b [2]time.Time) int { return b[0].Compare(a[0]) })
	}
	return out[:min(n, len(out))]
}

// sinceBoot counts sess's sessions (newest first) that began after the last boot.
func (h *Host) sinceBoot(sess [][2]time.Time) int {
	n, boot := 0, h.bootTime()
	for n < len(sess) && !sess[n][0].Before(boot) {
		n++
	}
	return n
}

// LastLogin is user's latest ssh login since boot, as last and auth.log show it.
func (h *Host) LastLogin(user string, now time.Time) (t time.Time, from string, ok bool) {
	for d := h.bootTime().Truncate(24 * time.Hour); !d.After(now); d = d.Add(24 * time.Hour) {
		h.logins(d, now, func(at time.Time, u, ip string, _, _, _ int, in bool) {
			if in && u == user {
				t, from, ok = at, ip, true
			}
		})
	}
	for _, l := range h.Past { // one still open, or that closed meanwhile, counts too
		if at := time.Unix(l.In, 0).UTC(); l.User == user && !at.Before(t) && !at.After(now) {
			t, from, ok = at, l.From, true
		}
	}
	return
}

// isLive reports whether l is the terminal the line was typed on.
func (h *Host) isLive(l Login) bool {
	return h.live != nil && l.In == h.live.Since && l.Port == h.live.Port
}

// triesBefore counts the failed logins before t's second (Tries are in time order).
func (h *Host) triesBefore(t time.Time) int {
	return sort.Search(len(h.Tries), func(i int) bool { return h.Tries[i].At >= t.Unix() })
}

// triesLog is what OpenSSH 8.9 and pam_unix log for the failed logins the listener received: one
// sshd per connection, a pam failure and a "Failed password" per try, then the disconnect.
func (h *Host) triesLog(add func(t time.Time, prog string, pid int, msg string)) {
	for i := 0; i < len(h.Tries); {
		c := h.Tries[i]
		j := i
		for j < len(h.Tries) && h.Tries[j].IP == c.IP && h.Tries[j].Port == c.Port {
			j++
		}
		t := time.Unix(c.At, 0).UTC()
		pid, who := h.pidAt(t)+1+2*(i-h.triesBefore(t)), c.User // sshd and its privsep child for each connection
		// a scanner that took the banner and keys and left without logging on
		if c.User == "" {
			add(t, "sshd", pid, fmt.Sprintf("Connection closed by %s port %d [preauth]", c.IP, c.Port))
			i = j
			continue
		}
		if h.user(c.User) == nil {
			who = "invalid user " + c.User
			add(t, "sshd", pid, fmt.Sprintf("Invalid user %s from %s port %d", c.User, c.IP, c.Port))
		}
		for _, tr := range h.Tries[i:j] {
			at := time.Unix(tr.At, 0).UTC()
			// pam_unix logs the first failure of a connection; the rest go into its "N more" tally
			first := tr.At == h.Tries[i].At
			if h.user(tr.User) == nil {
				add(at, "sshd", pid, "pam_unix(sshd:auth): check pass; user unknown")
				if first {
					add(at, "sshd", pid, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost="+tr.IP)
				}
			} else if first {
				add(at, "sshd", pid, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost="+tr.IP+"  user="+tr.User)
			}
			// pam_unix delays a failure about 2 s; the jitter and the client make it 1 to 3 s
			add(at.Add(time.Duration(1+h.mixed(fmt.Sprint("fd", tr.At, tr.Port))%3)*time.Second), "sshd", pid, fmt.Sprintf("Failed password for %s from %s port %d ssh2", who, tr.IP, tr.Port))
		}
		end := time.Unix(h.Tries[j-1].At, 0).UTC().Add(time.Duration(3+h.mixed(fmt.Sprint("fe", c.IP, c.Port))%4) * time.Second)
		if who == c.User {
			who = "authenticating user " + c.User
		}
		if h.hash(c.IP)%3 == 0 {
			add(end, "sshd", pid, fmt.Sprintf("Received disconnect from %s port %d:11: Bye Bye [preauth]", c.IP, c.Port))
			add(end, "sshd", pid, fmt.Sprintf("Disconnected from %s %s port %d [preauth]", who, c.IP, c.Port))
		} else {
			add(end, "sshd", pid, fmt.Sprintf("Connection closed by %s %s port %d [preauth]", who, c.IP, c.Port))
		}
		if n := j - i - 1; n > 0 { // PAM's tally when the connection goes
			u, s := "", "s"
			if h.user(c.User) != nil {
				u = "  user=" + c.User
			}
			if n == 1 {
				s = ""
			}
			add(end, "sshd", pid, fmt.Sprintf("PAM %d more authentication failure%s; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s%s", n, s, c.IP, u))
		}
		i = j
	}
}
