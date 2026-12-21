package world

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// What a Linux host's files give away about the hosts it leads to. Each host has its admins' habits
// (where they keep their jobs, how they write cron entries and notes), and each crumb is one of the
// ways real teams leave a way in lying around: backup jobs with sshpass, Ansible inventories, keys,
// credential, .netrc and .pgpass files, pg_service.conf, scripts, notes, shell histories. Every path a
// crumb names exists, every tool it runs is installed, and every job ran when its log says it did. A
// file a job needs belongs to the account it runs as; whoever comes in here can read it because it
// is theirs or was left world-readable. A secret never sits in a crontab line: cron turns % into a
// newline, so a job with such a password in it would not run.

var (
	toolNames = []string{"ops", "infra", "sysadmin", "scripts", "admin", "maint", "tools", "itops"} // an admin's own folder, on any host
	jobNames  = []string{"backup", "deploy", "sync", "automation", "jobs", "batch", "etl", "reporting", "integration", "platform", "devops",
		"runbooks", "dr", "housekeeping"} // named for the work: on a generated host, whose crumbs are jobs
	cronHeads = []string{"", "", "SHELL=/bin/bash\n", "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n", "MAILTO=\"\"\n",
		"MAILTO=root\n", "SHELL=/bin/bash\nPATH=/usr/local/bin:/usr/bin:/bin\nMAILTO=\"\"\n", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"}
	rsyncFlags = []string{"-az", "-az --delete", "-aHAX --numeric-ids", "-rlptz --partial", "-az --delete --exclude='*.tmp'", "-a --compress --delete-after",
		"-azq", "-rltz --chmod=Du=rwx,Dg=rx,Fu=rw,Fg=r", "-aq --timeout=600"}
	sshOpts = []string{"ssh -o StrictHostKeyChecking=no", "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null", "ssh -o StrictHostKeyChecking=accept-new",
		"ssh -q -o StrictHostKeyChecking=no -o LogLevel=ERROR", "ssh -p 22 -o StrictHostKeyChecking=no -o ConnectTimeout=10",
		"ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o ServerAliveInterval=30", "ssh -o BatchMode=no -o ConnectTimeout=15"}
	destRoots = []string{"/srv/backups", "/backup", "/data/backups", "/var/backups/remote", "/srv/mirror", "/srv/backup/hosts"}
)

// Installed tools a crumb may run, as their packages lay them out on Ubuntu 22.04: path -> size.
var crumbTools = map[string]map[string]int64{
	"sshpass":  {"/usr/bin/sshpass": 22616},
	"smb":      {"/usr/bin/smbclient": 174624, "/usr/bin/smbget": 22936},
	"lftp":     {"/usr/bin/lftp": 166240, "/etc/lftp.conf": 3317},
	"winrm":    {"/usr/lib/python3/dist-packages/winrm/__init__.py": 7254, "/usr/lib/python3/dist-packages/winrm/protocol.py": 19733, "/usr/lib/python3/dist-packages/winrm/transport.py": 14897, "/usr/lib/python3/dist-packages/winrm/encryption.py": 7480, "/usr/lib/python3/dist-packages/winrm/exceptions.py": 1222},
	"paramiko": {"/usr/lib/python3/dist-packages/paramiko/__init__.py": 4446, "/usr/lib/python3/dist-packages/paramiko/client.py": 34492, "/usr/lib/python3/dist-packages/paramiko/transport.py": 132116, "/usr/lib/python3/dist-packages/paramiko/sftp_client.py": 34720},
	"psycopg2": {"/usr/lib/python3/dist-packages/psycopg2/__init__.py": 4251, "/usr/lib/python3/dist-packages/psycopg2/_psycopg.cpython-310-x86_64-linux-gnu.so": 308632, "/usr/lib/python3/dist-packages/psycopg2/extras.py": 43208},
	"ansible":  {"/usr/bin/ansible": 5876, "/usr/bin/ansible-playbook": 5876, "/usr/bin/ansible-inventory": 5876, "/etc/ansible/ansible.cfg": 19985},
}

// linCrumbs builds one host's crumbs.
type linCrumbs struct {
	w           *World
	h           *shell.Host
	adv         string // whose crumbs
	nested      bool   // a copy of the host pulled elsewhere: its own pulls are not followed further
	files, meta map[string]string
	inv         map[string]*inventory // Ansible inventories by path, written out at the end
	invOrder    []string
	login       string // the host's admin account, "" if it has none
	own         bool   // one of the persona's hosts: its admin keeps the way on by hand
	shared      bool   // the way in may also be the database's OS account: what a crumb needs must be world-readable
	now         time.Time
	born        time.Time       // when the host's admins were made: none of them wrote anything before
	used        map[string]bool // job and file names taken
	tools       map[string]bool // crumbTools to install
	pg          bool            // the PostgreSQL client too
	// the host's habits
	tool, bin, keyDir, invPath, notes, sep, cronHead, author string
	userBin, indent, hash                                    string // where the admin keeps their own scripts; how they indent and comment
	voice                                                    int
	quote                                                    string
}

// inventory is an Ansible inventory: INI or YAML, its groups in order, each with its hosts' variables.
type inventory struct {
	yaml   bool
	groups []string
	hosts  map[string][][2]string // group -> host name and its variables (INI) or YAML block
}

func (w *World) linCrumbsFor(h *shell.Host, files, meta map[string]string) *linCrumbs {
	c := &linCrumbs{w: w, h: h, files: files, meta: meta, inv: map[string]*inventory{}, now: time.Now().UTC(), born: h.Provisioned(), used: map[string]bool{}, tools: map[string]bool{}}
	if h.Mtimes == nil {
		h.Mtimes = map[string]int64{}
	}
	if h.Sizes == nil {
		h.Sizes = map[string]int64{}
	}
	for _, u := range h.Users {
		if u.UID >= 1000 && u.UID < 60000 && strings.HasSuffix(u.Shell, "sh") && c.login == "" {
			c.login = u.Name
		}
	}
	c.shared = strings.EqualFold(h.Hostname, w.DB.Host) || w.MazeDB(h.Hostname) != nil || c.login == ""
	_, _, generated := w.mazeKindOf(h.Hostname)
	c.own = !generated
	org := strings.ToLower(w.AD.NetBIOS)
	st := w.newFake(h.Hostname, "habits")
	names := append(slices.Clone(toolNames), org+"-ops", org+"-infra")
	if generated {
		names = append(append(names, jobNames...), org+"-jobs")
	}
	c.tool = st.pick([]string{"/opt/", "/opt/", "/srv/", "/usr/local/"}) + st.pick(names)
	c.bin = st.pick([]string{"/usr/local/bin", "/usr/local/sbin", c.tool + "/bin", c.tool + "/bin"})
	c.keyDir = st.pick([]string{c.tool + "/keys", c.tool + "/.ssh", c.tool + "/ssh", "/etc/" + path.Base(c.tool) + "/keys", c.tool + "/etc/keys"})
	c.invPath = st.pick([]string{"/etc/ansible/hosts", c.tool + "/inventory.ini", c.tool + "/inventory/hosts", c.tool + "/ansible/inventory/production.ini",
		c.tool + "/inventory.yml", "/etc/ansible/inventory.yml", c.tool + "/inventory/prod.yml", c.tool + "/ansible/hosts"})
	c.notes = st.pick([]string{c.tool + "/NOTES.md", c.tool + "/README.txt", c.tool + "/hosts.txt", "/srv/NOTES.md", c.tool + "/docs/hosts.md", c.tool + "/ACCESS"})
	c.sep, c.cronHead = st.pick([]string{" ", " ", "\t"}), st.pick(cronHeads)
	c.voice, c.quote = st.r.Intn(5), st.pick([]string{"'", "\""})
	c.indent, c.hash = st.pick([]string{"\t", "    ", "  ", "    "}), st.pick([]string{"# ", "# ", "# ", "## ", "#"})
	c.userBin = c.tool + "/bin"
	if u := h.Account(c.login); u != nil {
		c.userBin = u.Home + st.pick([]string{"/bin", "/bin", "/scripts", "/.local/bin", "/cron"})
	}
	if w.AD != nil { // who signs this host's comments, in their own way
		var people []winshell.DomainUser
		for _, u := range w.AD.Users {
			if f := strings.Fields(u.Full); len(f) == 2 && !strings.ContainsAny(u.Full, "()") && !strings.HasPrefix(u.Name, "svc") {
				people = append(people, u)
			}
		}
		if len(people) > 0 {
			u := pickOf(st, people)
			f := strings.Fields(u.Full)
			c.author = st.pick([]string{strings.ToUpper(f[0][:1] + f[1][:1]), strings.ToLower(f[0][:1] + f[1][:1]), u.Name, strings.ToLower(f[0])})
		}
	}
	if !c.shared {
		home := h.Account(c.login).Home
		if st.r.Intn(3) == 0 {
			c.keyDir = home + "/.ssh"
		}
		if st.r.Intn(3) == 0 {
			c.notes = home + st.pick([]string{"/notes.txt", "/hosts.md", "/TODO"})
		}
	}
	return c
}

// MazeLinuxCrumbs are the files on a Linux host that give away each next host, chosen per adversary,
// and meta gives their modes and owners. h is the caller's copy: the tools the crumbs run are
// installed on it, and their logs' times set.
func (w *World) MazeLinuxCrumbs(adversary string, h *shell.Host) (files, meta map[string]string) {
	return w.mazeLinuxCrumbs(adversary, h, false)
}

func (w *World) mazeLinuxCrumbs(adversary string, h *shell.Host, nested bool) (files, meta map[string]string) {
	next := w.MazeNext(adversary, h.Hostname) // none without a maze: a ${next} line is dropped
	files, meta = mazeNextFiles(h.Files, next), map[string]string{}
	if w.maze == nil {
		return files, meta
	}
	c := w.linCrumbsFor(h, files, meta)
	c.adv, c.nested = adversary, nested
	for _, n := range next {
		f := w.newFake(adversary, h.Hostname, n, "crumb")
		if pg := w.MazeDB(n); !c.own && pg != nil && f.r.Intn(5) >= 3 { // the database's password, not ssh's: COPY ... PROGRAM is the way on
			c.pgCrumb(f, n, pg)
		} else if user, secret, ok := w.MazeLogin(n); ok {
			c.ssh(f, n, user, secret)
		} else if u := w.MazeAdmin(n); u != nil {
			c.win(f, n, u)
		}
	}
	c.resolve(next)
	c.writeInventories()
	c.install()
	var made []string // the admins' files, with their times; a job's output has its run's
	for _, m := range []map[string]string{files, meta} {
		for p := range m {
			if _, ok := h.Mtimes[p]; !ok {
				made = append(made, p)
			}
		}
	}
	h.AddAuthored(made)
	return files, meta
}

// install puts the tools the crumbs run on the host, unless it has them.
func (c *linCrumbs) install() {
	for t := range c.tools {
		for p, n := range crumbTools[t] {
			if _, ok := c.h.Sizes[p]; !ok && c.h.Files[p] == "" && c.files[p] == "" {
				c.h.Sizes[p] = n
			}
		}
	}
	if ver := strings.Split(c.w.DBVersion+".", ".")[0]; c.pg && ver != "" {
		if _, ok := c.h.Sizes["/usr/lib/postgresql/"+ver+"/bin/psql"]; !ok {
			c.h.Links = maps0(c.h.Links)
			c.h.InstallPG(ver, false)
		}
	}
}

func maps0(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// name is a job's or file's name: one of pool, {h} standing for the next host, unique on this host.
func (c *linCrumbs) name(f fake, low string, pool ...string) string {
	n := strings.ReplaceAll(f.pick(pool), "{h}", low)
	if c.used[n] {
		if !strings.Contains(n, low) {
			n += "-" + low
		}
		for i := 2; c.used[n]; i++ {
			n = strings.TrimRight(n, "0123456789") + strconv.Itoa(i)
		}
	}
	c.used[n] = true
	return n
}

// owner is the account a crumb's job runs as and its files belong to: the admin's own (private to
// them), or root's, left readable by everyone. On a shared host it is always root's.
func (c *linCrumbs) owner(f fake) string {
	if c.shared || f.r.Intn(2) == 0 {
		return "root"
	}
	return c.login
}

// mode is a crumb file's mode and owner: user's own, or root's left readable.
func (c *linCrumbs) mode(f fake, user string, secret bool) string {
	switch {
	case user == "root" || user == "":
		return "0644 root root" // made with sudo, whose umask is 022
	case secret:
		return f.pick([]string{"0600 ", "0600 ", "0640 ", "0644 "}) + user + " " + user
	}
	return f.pick([]string{"0644 ", "0664 "}) + user + " " + user
}

func (c *linCrumbs) put(f fake, p, d, user string, secret bool) {
	c.files[p] = d
	c.meta[p] = c.mode(f, user, secret)
	c.dirsOf(p, user)
}

// dirsOf gives the folders a file of user's sits in under their home the user's ownership.
func (c *linCrumbs) dirsOf(p, user string) {
	u := c.h.Account(user)
	if u == nil || user == "root" {
		return
	}
	for d := path.Dir(p); strings.HasPrefix(d, u.Home+"/"); d = path.Dir(d) {
		if _, ok := c.meta[d]; !ok && c.h.Meta[d] == "" {
			c.meta[d] = "0755 " + user + " " + user
			if path.Base(d) == ".ssh" {
				c.meta[d] = "0700 " + user + " " + user
			}
		}
	}
}

// home is a path in user's home, or tool for root (an account without sudo writes nowhere else).
func (c *linCrumbs) home(f fake, user, rel, tool string) string {
	if u := c.h.Account(user); u != nil && user != "root" {
		return u.Home + "/" + rel
	}
	return tool
}

// appendTo adds lines to a file, after what the host already has there.
func (c *linCrumbs) appendTo(p, d string) {
	if _, ok := c.files[p]; !ok {
		c.files[p] = c.h.Files[p]
	}
	c.files[p] += d
}

// cronAt is a crontab schedule: a minute (often a round one), an hour in [lo, hi), days of the week.
func (f fake) cronAt(lo, hi int, dows ...string) string {
	m := f.r.Intn(60)
	if f.r.Intn(2) == 0 {
		m = 5 * f.r.Intn(12)
	}
	return fmt.Sprintf("%d %d * * %s", m, lo+f.r.Intn(hi-lo), f.pick(dows))
}

// lastRuns are the latest n times before now a "m h * * dow" schedule fired, oldest first.
func lastRuns(when string, now time.Time, n int) []time.Time {
	fs := strings.Fields(when)
	if len(fs) < 5 {
		return nil
	}
	m, err1 := strconv.Atoi(fs[0])
	hr, err2 := strconv.Atoi(fs[1])
	if err1 != nil || err2 != nil {
		return nil
	}
	var out []time.Time
	for d := 0; d < 40 && len(out) < n; d++ {
		t := time.Date(now.Year(), now.Month(), now.Day()-d, hr, m, 0, 0, time.UTC)
		if t.Before(now) && dowMatch(fs[4], int(t.Weekday())) {
			out = append([]time.Time{t}, out...)
		}
	}
	return out
}

func dowMatch(spec string, wd int) bool {
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		switch {
		case part == "*":
			return true
		case err != nil:
		case !isRange:
			if a%7 == wd {
				return true
			}
		default:
			if b, err := strconv.Atoi(hi); err == nil && wd >= a && wd <= b {
				return true
			}
		}
	}
	return false
}

// binFor is where a script run as user lives: the host's script folder for root, the admin's own
// for them (a user without sudo cannot write under /usr/local).
func (c *linCrumbs) binFor(user string) string {
	if user == "root" || user == "" {
		return c.bin
	}
	return c.userBin
}

// cronSafe is a job name as cron reads it in /etc/cron.d: letters, digits, - and _ only.
func cronSafe(n string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		if r == '$' {
			return -1
		}
		return '-'
	}, n), "-")
}

// job is an /etc/cron.d entry running cmd as user, and what its runs left: its lock file and, if
// its output is kept, a log (rotated weekly) with the line script (if any) writes each run. name
// is made one cron reads; cmd's % are escaped for cron. A lock or nice goes only in front of a
// simple command: flock -n lock set -a ... would run a program called set.
func (c *linCrumbs) job(f fake, name, comment, when, user, cmd, script string) {
	name = cronSafe(name)
	if strings.Contains(cmd, "\n") { // a crontab entry is one line: more than one command goes in a script
		script = c.binFor(user) + "/" + name + ".sh"
		c.script(f, script, "", cmd+"\n", user)
		cmd = script
	}
	runs := lastRuns(when, c.now, 40)
	simple := !strings.ContainsAny(cmd, ";|&")
	switch x := f.r.Intn(6); {
	case x < 2 && simple:
		lock := f.pick([]string{"/run/lock/", "/var/lock/", "/tmp/"}) + name + ".lock"
		cmd = f.pick([]string{"/usr/bin/flock -n ", "flock -n ", "flock -xn "}) + lock + " " + cmd
		boot := c.h.BootTime() // the lock's folder is emptied at boot; flock made it again at the first run since
		for _, t := range runs {
			if t.After(boot) {
				lp := strings.Replace(lock, "/var/lock/", "/run/lock/", 1)
				c.files[lp], c.meta[lp] = "", "0644 "+user+" "+user
				c.h.Mtimes[lp] = t.Unix()
				break
			}
		}
	case x == 2 && simple:
		cmd = "nice -n 19 ionice -c3 " + cmd
	case x == 3 && simple:
		cmd = "nice -n 10 " + cmd
	}
	switch f.r.Intn(4) {
	case 0:
		cmd += " >/dev/null 2>&1"
	case 1:
		logp := "/var/log/" + name + ".log"
		if user != "root" {
			logp = c.home(f, user, f.pick([]string{"logs/", "log/", ""})+name+".log", c.tool+"/log/"+name+".log")
			if c.dirsOf(logp, user); strings.HasPrefix(logp, c.tool+"/") {
				c.meta[path.Dir(logp)] = "0755 " + user + " " + user
			}
		}
		cmd += " >> " + logp + " 2>&1"
		c.jobLog(f, name, logp, user, cmd, script, runs)
	case 2:
		cmd += " > /dev/null"
	}
	d := c.cronHead
	if comment != "" {
		if f.r.Intn(2) == 0 {
			d = c.hash + comment + "\n" + d
		} else {
			d += c.hash + comment + "\n"
		}
	}
	c.files["/etc/cron.d/"+name] = d + when + c.sep + user + c.sep + strings.ReplaceAll(cmd, "%", `\%`) + "\n"
	c.meta["/etc/cron.d/"+name] = "0644 root root"
}

// jobLog is what a job's runs wrote to its log: a line per run where its script says so (or psql
// prints a count), since logrotate last ran, the week before in .1 and older weeks compressed, as
// the logrotate entry it has says.
func (c *linCrumbs) jobLog(f fake, name, logp, user, cmd, script string, runs []time.Time) {
	now := c.now
	rot := time.Date(now.Year(), now.Month(), now.Day()-int(now.Weekday()), 0, 0, 0, 0, time.UTC).Add(time.Duration(f.r.Intn(50)) * time.Minute) // weekly, early on Sunday
	if rot.After(now) {
		rot = rot.AddDate(0, 0, -7)
	}
	line := func(time.Time) string { return "" }
	if _, ok := c.files[script]; ok && script != "" {
		msg := name + " " + f.pick([]string{"done", "finished", "ok", "complete"})
		forms := []string{"echo \"$(date '+%F %T') " + msg + "\"\n", "echo \"[$(date -Is)] " + msg + "\"\n", "echo \"" + msg + " at $(date)\"\n"}
		i := f.r.Intn(3)
		c.files[script] += forms[i]
		line = func(t time.Time) string {
			switch i {
			case 0:
				return t.Format("2006-01-02 15:04:05 ") + msg + "\n"
			case 1:
				return t.Format("[2006-01-02T15:04:05-07:00] ") + msg + "\n"
			}
			return msg + " at " + t.Format("Mon Jan _2 15:04:05 MST 2006") + "\n"
		}
	} else if strings.Contains(cmd, "count(*)") {
		n := 200 + f.r.Intn(4000)
		line = func(time.Time) string { n += f.r.Intn(90) - 30; return strconv.Itoa(max(0, n)) + "\n" }
	}
	var cur, prev strings.Builder
	last, lastPrev := rot, rot.AddDate(0, 0, -7)
	for _, t := range runs {
		t = t.Add(time.Duration(2+f.r.Intn(400)) * time.Second)
		l := line(t)
		switch {
		case l == "":
		case t.After(rot):
			cur.WriteString(l)
			last = t
		case t.After(rot.AddDate(0, 0, -7)):
			prev.WriteString(l)
			lastPrev = t
		}
	}
	c.files[logp], c.meta[logp] = cur.String(), "0644 "+user+" "+user
	c.h.Mtimes[logp] = last.Unix()
	lr := "/etc/logrotate.d/" + name
	opts := []string{"weekly", "rotate 4", "compress", "delaycompress", "missingok", "notifempty", "create 0644 " + user + " " + user}
	if user != "root" {
		opts = append(opts, "su "+user+" "+user)
	}
	ind := f.pick([]string{"\t", "    ", "  "})
	c.files[lr], c.meta[lr] = logp+" {\n"+ind+strings.Join(opts, "\n"+ind)+"\n}\n", "0644 root root"
	if prev.Len() > 0 { // notifempty: an empty log is not rotated
		c.files[logp+".1"], c.meta[logp+".1"], c.h.Mtimes[logp+".1"] = prev.String(), "0644 "+user+" "+user, lastPrev.Unix()
		for i := 2; i <= 4; i++ {
			p := logp + "." + strconv.Itoa(i) + ".gz"
			c.h.Sizes[p], c.h.Mtimes[p], c.meta[p] = int64(prev.Len()/6+40+f.r.Intn(30)), rot.AddDate(0, 0, -7*(i-1)).Unix()-int64(f.r.Intn(86400)), "0644 "+user+" "+user
		}
	}
}

// script writes an executable shell script of user's, its body's tab indents in the host's own indent.
func (c *linCrumbs) script(f fake, p, comment, body, user string) {
	sh := f.pick([]string{"#!/bin/bash", "#!/bin/bash", "#!/usr/bin/env bash", "#!/bin/sh"})
	set := f.pick([]string{"set -euo pipefail\n", "set -e\n", "", "set -eu\n", "set -o pipefail\n"})
	if sh == "#!/bin/sh" {
		set = f.pick([]string{"set -e\n", "", "set -eu\n"})
	}
	d := sh + "\n"
	if comment != "" {
		d += c.hash + comment + "\n"
	}
	if set != "" {
		d += set
	}
	if comment != "" || set != "" {
		d += "\n"
	}
	lines := strings.SplitAfter(body, "\n")
	for i, l := range lines {
		t := strings.TrimLeft(l, "\t")
		lines[i] = strings.Repeat(c.indent, len(l)-len(t)) + t
	}
	c.files[p] = d + strings.Join(lines, "")
	c.meta[p] = f.pick([]string{"0755 ", "0755 ", "0775 ", "0750 "}) + user + " " + user
	if user == "root" && strings.HasPrefix(c.meta[p], "0750") {
		c.meta[p] = "0755 root root" // what it holds must stay readable to whoever comes in
	}
	c.dirsOf(p, user)
}

// remark is what an admin wrote about a job or a host: what in their words, sometimes with a
// ticket, a channel, a team or their initials and a date, sometimes nothing at all.
func (c *linCrumbs) remark(f fake, what ...string) string {
	s := f.pick(what)
	if s == "" || f.r.Intn(7) == 0 {
		return ""
	}
	v := c.w.MazeVocab
	switch f.r.Intn(7) {
	case 0, 1:
		if len(v.Tickets) > 0 {
			t := f.pick(v.Tickets) + "-" + strconv.Itoa(40+f.r.Intn(3000))
			s = fmt.Sprintf(f.pick([]string{"%s (%s)", "%[2]s: %[1]s", "%s, see %s", "%s - %s"}), s, t)
		}
	case 2:
		if len(v.Channels) > 0 {
			s += f.pick([]string{" - ask in ", " - questions to ", "; problems -> "}) + f.pick(v.Channels)
		}
	case 3:
		if len(v.Teams) > 0 {
			s += f.pick([]string{" - owned by ", ", owner: ", " (team: "}) + f.pick(v.Teams)
			if strings.Contains(s, "(team: ") {
				s += ")"
			}
		}
	case 4:
		if c.author != "" {
			from := c.now.AddDate(-2, 0, 0)
			if c.born.After(from) { // signed by someone who has been on the host
				from = c.born
			}
			t := from.Add(time.Duration(f.r.Int63n(int64(max(time.Hour, c.now.AddDate(0, 0, -30).Sub(from))))))
			s += f.pick([]string{" -- ", " - ", " / "}) + c.author + " " + t.Format(f.pick([]string{"2006-01-02", "02/01/2006", "Jan 2006", "02.01.06"}))
		}
	}
	return s
}

// known leaves next's host key in user's known_hosts, as their first ssh to it did (hashed, as
// Ubuntu's ssh_config has it).
func (c *linCrumbs) known(f fake, user, low string) {
	u := c.h.Account(user)
	if u == nil {
		return
	}
	p := u.Home + "/.ssh/known_hosts"
	if shell.KnownHost(c.files[p]+c.h.Files[p], low) {
		return
	}
	salt := make([]byte, 20)
	for i := range salt {
		salt[i] = byte(f.r.Intn(256))
	}
	c.appendTo(p, shell.HostKeyLine(c.w.ID, low, salt))
	c.meta[p] = "0644 " + user + " " + user
	c.dirsOf(p, user)
}

// ssh is a crumb that logs on to a next Linux host.
func (c *linCrumbs) ssh(f fake, next, user, secret string) {
	low, what := strings.ToLower(next), c.w.mazeWhat(next)
	if c.own { // a line in the admin's notes or a login helper: no job, no inventory, no stray key
		if f.r.Intn(3) < 2 {
			r := c.remark(f, append(what, "ssh, password auth", "password auth until the bastion is back")[:max(len(what), 2)]...)
			if r == "" && len(what) > 0 { // a second database or a git server gets its line of explanation
				r = f.pick(what)
			}
			c.note(f, low, user, secret, r)
		} else {
			c.helper(f, low, user, secret, what...)
		}
		return
	}
	n := 7
	if !c.shared {
		n = 10 // the admin's own files are what comes in here
	}
	switch f.r.Intn(n) {
	case 0, 1:
		c.rsync(f, low, user, secret, "", c.owner(f))
	case 2:
		c.ansible(f, low, c.group(f, next), sshVars(f, c.w.mazeAddrOf(next), user, secret))
	case 3:
		c.key(f, low, user, secret)
	case 4:
		c.paramiko(f, low, user, secret)
	case 5:
		c.note(f, low, user, secret, c.remark(f, append(what, "ssh, password auth", "no sudo on this one - ask ops", "ssh only, no console", "password auth still on until the key rollout",
			"don't reboot during the batch window", "same account everywhere on that subnet", "jump through here, the firewall blocks the rest")...))
	case 6:
		c.helper(f, low, user, secret, what...)
	case 7:
		c.netrc(f, low, user, secret)
	default:
		c.history(f, low, user, secret)
	}
}

// knownBy leaves next's host key in the known_hosts of user, who ran ssh to it with opts: unless
// they told ssh not to keep it (StrictHostKeyChecking=no still keeps it).
func (c *linCrumbs) knownBy(f fake, user, low, opts string) {
	if !strings.Contains(opts, "UserKnownHostsFile=/dev/null") {
		c.known(f, user, low)
	}
}

// rsync is a nightly copy from next run as runAs: a cron entry and the script it runs, with the
// password (or the key) the script logs on with, written one of the ways admins write such a
// script. What it copies is on next, and its copy is here.
func (c *linCrumbs) rsync(f fake, low, user, secret, key, runAs string) {
	src, copies, sizes, mtimes, kind := c.pullSource(f, low)
	flags := f.pick(rsyncFlags)
	name := c.name(f, low, map[string][]string{
		"etc":  {"{h}-etc", "etc-backup-{h}", "config-backup", "backup-{h}-etc", "{h}-config"},
		"home": {"{h}-home", "home-backup-{h}", "backup-{h}", "pull-{h}-home"},
		"data": {"pull-dumps-{h}", "sync-dumps", "{h}-backups", "offsite-sync", "fetch-{h}", "{h}-dumps", "mirror-{h}"},
		"git":  {"mirror-{h}", "{h}-git-mirror", "repo-mirror", "git-backup", "sync-repos-{h}"},
	}[kind]...)
	dest := f.pick(destRoots) + "/" + low + "/"
	if runAs != "root" {
		dest = c.home(f, runAs, f.pick([]string{"backup/", "mirror/", "pull/"})+low+"/", dest)
	}
	if src == "/etc/" {
		dest += "etc/"
	}
	own := func(p string) {
		if runAs != "root" {
			c.meta[p] = "0644 " + runAs + " " + runAs
			c.dirsOf(p, runAs)
		}
	}
	for p, d := range copies {
		c.files[dest+p] = d
		own(dest + p)
	}
	for p, n := range sizes {
		c.h.Sizes[dest+p] = n
		own(dest + p)
	}
	if strings.Contains(flags, "-a") || strings.Contains(flags, "t") { // -a and -t keep next's times
		for p, t := range mtimes {
			c.h.Mtimes[dest+p] = t
		}
	}
	if runAs != "root" {
		c.meta[strings.TrimSuffix(dest, "/")] = "0755 " + runAs + " " + runAs
	}
	script := c.binFor(runAs) + "/" + name + f.pick([]string{".sh", ".sh", ""})
	rsh := f.pick(sshOpts)
	if key != "" {
		rsh = strings.Replace(rsh, "ssh ", "ssh -i "+key+" ", 1)
	}
	var b strings.Builder
	pass, passEnv, rq := "", "", "\""
	if key == "" {
		c.tools["sshpass"] = true
		switch f.r.Intn(4) {
		case 0:
			b.WriteString("export SSHPASS='" + secret + "'\n")
			pass, passEnv = "sshpass -e ", "sshpass -e "
		case 1:
			v := f.pick([]string{"PASS", "PW", "SSH_PASS", "RPASS"})
			b.WriteString(v + "='" + secret + "'\n")
			pass, passEnv = "sshpass -p \"$"+v+"\" ", "sshpass -p \\\"$"+v+"\\\" "
		case 2:
			pf := f.pick([]string{c.tool + "/." + low + ".pass", c.tool + "/etc/" + low + ".pw", "/etc/" + path.Base(c.tool) + "/" + low + ".pass"})
			if runAs != "root" {
				pf = c.home(f, runAs, "."+low+".pass", pf)
			}
			c.put(f, pf, secret+"\n", runAs, true)
			pass, passEnv = "sshpass -f "+pf+" ", "sshpass -f "+pf+" "
		default:
			pass, passEnv, rq = "sshpass -p '"+secret+"' ", "sshpass -p \""+secret+"\" ", "'" // rsync reads the quotes in its --rsh
		}
	}
	switch f.r.Intn(4) {
	case 0: // variables, then one line
		host, ru, dst, from := low, user, dest, src
		if f.r.Intn(2) == 0 {
			hv, uv := f.pick([]string{"HOST", "REMOTE", "SRC_HOST", "SOURCE"}), f.pick([]string{"RUSER", "REMOTE_USER", "SSH_USER"})
			fmt.Fprintf(&b, "%s=%s\n%s=%s\nSRC=%s\nDEST=%s\n", hv, low, uv, user, src, dest)
			host, ru, dst, from = "$"+hv, "$"+uv, "\"$DEST\"", "$SRC"
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("mkdir -p " + dst + "\n")
		fmt.Fprintf(&b, "%srsync %s -e '%s' %s@%s:%s %s\n", pass, flags, rsh, ru, host, from, dst)
	case 1: // a function, logged to syslog
		tag := strings.TrimSuffix(path.Base(script), ".sh")
		fmt.Fprintf(&b, "%slog() { logger -t %s \"$*\"; }\n\npull() {\n\tlocal from=$1 to=$2\n\tmkdir -p \"$to\"\n\t%srsync %s -e '%s' \"%s@%s:$from\" \"$to\" || { log \"pull of $from failed ($?)\"; return 1; }\n}\n\n",
			map[bool]string{true: "\n"}[b.Len() > 0], tag, pass, flags, rsh, user, low)
		fmt.Fprintf(&b, "log \"start\"\npull %s %s\nlog \"done\"\n", src, dest)
	case 2: // sshpass inside rsync's own --rsh, the source and target as arguments with defaults
		fmt.Fprintf(&b, "%sFROM=${1:-%s@%s:%s}\nTO=${2:-%s}\n\n[ -d \"$TO\" ] || mkdir -p \"$TO\"\nrsync %s --rsh=%s%s%s%s \"$FROM\" \"$TO\"\n",
			map[bool]string{true: "\n"}[b.Len() > 0], user, low, src, dest, flags, rq, passEnv, rsh, rq)
	default: // a loop over what to take, the usual excludes
		fmt.Fprintf(&b, "%sfor d in %s; do\n\t%srsync %s --exclude '*.tmp' --exclude '.cache/' -e '%s' %s@%s:\"$d\" %s || echo \"$(date '+%%F %%T') rsync of $d failed\" >&2\ndone\n",
			map[bool]string{true: "\n"}[b.Len() > 0], src, pass, flags, rsh, user, low, dest)
	}
	comment := c.remark(f, "nightly pull of "+src+" from "+low, "copy "+low+":"+src+" here every night", "backup of "+low+" ("+src+")", "pull "+src+" off "+low+" - see the backup runbook",
		low+" -> here, after its own dump has run", "offsite copy of "+low, "")
	c.script(f, script, comment, b.String(), runAs)
	c.knownBy(f, runAs, low, rsh)
	c.job(f, name, c.remark(f, "pull "+low+" nightly", low+": nightly copy", "backup of "+low, "rsync from "+low, ""),
		f.cronAt(0, 6, "*", "*", "*", "1-6", "1-5"), runAs, script, script)
}

// pullSource is a folder on next worth copying off it (its config, its admin's home, its data)
// that the account the copy logs on as can read, and its files there by relative path as next has
// them, with the crumbs this adversary finds there (sizes for the files only sized), for a copy
// here. kind says which: etc, home, data or git.
func (c *linCrumbs) pullSource(f fake, next string) (src string, files map[string]string, sizes, mtimes map[string]int64, kind string) {
	w := c.w
	h := w.MazeLinux(next)
	all, meta := maps.Clone(h.Files), h.Meta // its ${next} lines as next itself shows them, even nested
	maps.Copy(all, mazeNextFiles(h.Files, w.MazeNext(c.adv, next)))
	if !c.nested { // what is on next includes its own crumbs; theirs, pulled further, are not followed
		cf, cm := w.mazeLinuxCrumbs(c.adv, h, true)
		meta = maps.Clone(h.Meta)
		maps.Copy(all, cf)
		maps.Copy(meta, cm)
	}
	user, _, _ := w.MazeLogin(next)
	can := readable(h, meta, user)
	srcs, kinds := []string{"/etc/"}, []string{"etc"}
	if u := h.Account(user); u != nil {
		srcs, kinds = append(srcs, u.Home+"/"), append(kinds, "home")
	}
	var data []string // its role's data: dumps, repositories
	for p := range all {
		if strings.HasSuffix(p, ".sql") || strings.HasSuffix(p, ".csv") || strings.Contains(p, "/.git/") || strings.HasPrefix(p, "/srv/git/") {
			data = append(data, p)
		}
	}
	for p := range h.Sizes {
		if strings.HasSuffix(p, ".sql.gz") || strings.HasSuffix(p, ".dump") || strings.HasSuffix(p, ".pack") || strings.HasSuffix(p, ".sql.zst") {
			data = append(data, p)
		}
	}
	if d := rootDir(data); d != "" && can(d, true) {
		k := "data"
		if strings.Contains(strings.Join(data, " "), ".git/") || strings.HasSuffix(data[0], ".pack") {
			k = "git"
		}
		srcs, kinds = append(srcs, d+"/", d+"/"), append(kinds, k, k)
	}
	i := f.r.Intn(len(srcs))
	src, kind = srcs[i], kinds[i]
	files, sizes, mtimes = c.copyOf(h, all, can, src, 60)
	return src, files, sizes, mtimes, kind
}

// copyOf is what a copy of src on h holds, by path under src: at most n of the files can reads
// (and the folders it can enter), the sizes of those only sized, and the times of those h has.
func (c *linCrumbs) copyOf(h *shell.Host, all map[string]string, can func(string, bool) bool, src string, n int) (files map[string]string, sizes, mtimes map[string]int64) {
	files, sizes, mtimes = map[string]string{}, map[string]int64{}, map[string]int64{}
	for _, p := range keys(all) {
		if rel, ok := strings.CutPrefix(p, src); ok && len(files) < n && !strings.HasPrefix(rel, "ssl/private") && can(p, false) {
			if all[p] != "" || !strings.HasPrefix(p, "/var/log/") { // a log the shell writes as it is read stays behind
				files[rel] = all[p]
			}
		}
	}
	for p, s := range h.Sizes {
		if rel, ok := strings.CutPrefix(p, src); ok && len(sizes) < n && can(p, false) && !strings.HasPrefix(p, "/usr/") {
			sizes[rel] = s
		}
	}
	for rel := range files {
		if t, ok := h.Mtimes[src+rel]; ok {
			mtimes[rel] = t
		}
	}
	for rel := range sizes {
		if t, ok := h.Mtimes[src+rel]; ok {
			mtimes[rel] = t
		}
	}
	return files, sizes, mtimes
}

// readable is whether user may read a path on h (enter it, for a folder), with meta its modes as
// they stand: by its own mode and those of the folders above it that have one.
func readable(h *shell.Host, meta map[string]string, user string) func(p string, dir bool) bool {
	groups := map[string]bool{user: true}
	if u := h.Account(user); u != nil {
		for _, g := range u.Groups {
			groups[g] = true
		}
	}
	ok := func(m string, bits uint64) bool {
		f := strings.Fields(m)
		if len(f) < 3 {
			return true
		}
		v, err := strconv.ParseUint(f[0], 8, 32)
		switch {
		case err != nil:
			return true
		case f[1] == user:
			return v&(bits<<6) != 0
		case groups[f[2]]:
			return v&(bits<<3) != 0
		}
		return v&bits != 0
	}
	return func(p string, dir bool) bool {
		bits := uint64(4)
		if dir {
			bits = 5
		}
		if m := meta[p]; m != "" && !ok(m, bits) {
			return false
		}
		for d := path.Dir(p); d != "/"; d = path.Dir(d) {
			if m := meta[d]; m != "" && !ok(m, 1) {
				return false
			}
		}
		return true
	}
}

// commonDir is the deepest folder holding all of ps.
func commonDir(ps []string) string {
	if len(ps) == 0 {
		return ""
	}
	d := path.Dir(ps[0])
	for _, p := range ps[1:] {
		for d != "/" && !strings.HasPrefix(p, d+"/") {
			d = path.Dir(d)
		}
	}
	if d == "/" {
		return ""
	}
	return d
}

// group is the Ansible group a next host is in: its role's or its name's, or a generic one.
func (c *linCrumbs) group(f fake, next string) string {
	k, _, _ := c.w.mazeKindOf(next)
	clean := func(s string) string { return strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(s)) }
	g := []string{clean(k.role), clean(k.role) + "_servers", clean(k.prefix), "linux", "prod", "servers"}
	if k.db {
		g = append(g, "postgres", "databases", "dbservers", "pg")
	}
	if k.win != nil {
		g = []string{"windows", "win", clean(k.role), clean(k.prefix), "win_" + clean(k.role)}
	}
	return f.pick(g)
}

func sshVars(f fake, addr, user, secret string) [][2]string {
	return [][2]string{{"ansible_host", addr}, {f.pick([]string{"ansible_user", "ansible_user", "ansible_ssh_user"}), user},
		{f.pick([]string{"ansible_password", "ansible_ssh_pass", "ansible_password"}), "\x00" + secret}}
}

// ansible adds a host to the host's inventory: its variables inline, or in a host_vars file beside it.
// A value starting with \x00 is a secret and is quoted.
func (c *linCrumbs) ansible(f fake, low, group string, vars [][2]string) {
	c.tools["ansible"], c.tools["sshpass"] = true, true
	in := c.inv[c.invPath]
	if in == nil {
		in = &inventory{yaml: strings.HasSuffix(c.invPath, ".yml"), hosts: map[string][][2]string{}}
		c.inv[c.invPath] = in
		c.invOrder = append(c.invOrder, c.invPath)
	}
	if f.r.Intn(3) == 0 { // the password in host_vars/<host>.yml, the inventory naming the host alone
		hv := path.Dir(c.invPath) + "/host_vars/" + low + ".yml"
		d := f.pick([]string{"---\n", "", "# " + low + "\n"})
		for _, kv := range vars[1:] {
			d += kv[0] + ": " + c.yamlVal(kv[1]) + "\n"
		}
		c.put(f, hv, d, "root", true)
		vars = vars[:1]
	}
	c.invAdd(in, group, low, vars)
}

// invAdd lists a host in an inventory's group with its variables, unless it is there.
func (c *linCrumbs) invAdd(in *inventory, group, low string, vars [][2]string) {
	if !slices.Contains(in.groups, group) {
		in.groups = append(in.groups, group)
	}
	if slices.ContainsFunc(in.hosts[group], func(h [2]string) bool { return h[0] == low }) {
		return
	}
	block := ""
	for _, kv := range vars {
		if in.yaml {
			block += "          " + kv[0] + ": " + c.yamlVal(kv[1]) + "\n"
		} else if v, ok := strings.CutPrefix(kv[1], "\x00"); ok {
			block += " " + kv[0] + "=" + c.quote + v + c.quote
		} else {
			block += " " + kv[0] + "=" + kv[1]
		}
	}
	in.hosts[group] = append(in.hosts[group], [2]string{low, block})
}

func (c *linCrumbs) yamlVal(v string) string {
	if s, ok := strings.CutPrefix(v, "\x00"); ok {
		return c.quote + s + c.quote
	}
	return v
}

func (c *linCrumbs) writeInventories() {
	for _, p := range c.invOrder {
		in, st := c.inv[p], c.w.newFake(c.h.Hostname, "inventory")
		// the inventory of the servers this box looks after: itself and the company's own ones too, first
		own := &inventory{yaml: in.yaml, hosts: map[string][][2]string{}}
		g := st.pick([]string{"linux", "servers", "all_servers", "prod"})
		c.invAdd(own, g, strings.ToLower(c.h.Hostname), [][2]string{{"ansible_connection", "local"}})
		for _, h := range c.w.Hosts {
			if len(h.SSHLogin) > 0 {
				c.invAdd(own, g, strings.ToLower(h.Hostname), [][2]string{{"ansible_host", h.Addr}})
			}
		}
		for _, grp := range in.groups {
			for _, h := range in.hosts[grp] {
				if !slices.Contains(own.groups, grp) {
					own.groups = append(own.groups, grp)
				}
				own.hosts[grp] = append(own.hosts[grp], h)
			}
		}
		in = own
		var b strings.Builder
		b.WriteString(st.pick([]string{"", "", "# hand-maintained, sorry\n", "# prod hosts - keep in sync with the CMDB\n", "# generated by hand from the old spreadsheet\n"}))
		if in.yaml {
			b.WriteString(st.pick([]string{"---\n", ""}) + "all:\n  children:\n")
			for _, g := range in.groups {
				b.WriteString("    " + g + ":\n      hosts:\n")
				for _, h := range in.hosts[g] {
					b.WriteString("        " + h[0] + ":\n" + h[1])
				}
			}
		} else {
			for i, g := range in.groups {
				if i > 0 {
					b.WriteString("\n")
				}
				b.WriteString("[" + g + "]\n")
				for _, h := range in.hosts[g] {
					b.WriteString(h[0] + h[1] + "\n")
				}
			}
		}
		c.files[p] = b.String()
		c.meta[p] = c.mode(st, "root", true)
		if cfg := path.Dir(p) + "/ansible.cfg"; st.r.Intn(2) == 0 && c.files[cfg] == "" && cfg != "/etc/ansible/ansible.cfg" {
			c.files[cfg] = "[defaults]\ninventory = " + p + "\nhost_key_checking = False\n" + st.pick([]string{"", "retry_files_enabled = False\n", "forks = 10\ntimeout = 30\n"})
			c.meta[cfg] = "0644 root root"
		}
	}
}

// varTmp is /var/tmp, or /tmp on a host whose hardening binds /var/tmp onto /tmp (the shell shows one directory).
func (c *linCrumbs) varTmp() string {
	if c.h.NoexecTmp {
		return "/tmp"
	}
	return "/var/tmp"
}

// key is a private key that opens next: on a host of its own, the admin's, in their ssh config or
// used by their nightly job; on a shared host a copy someone left readable, with a note on what it opens.
func (c *linCrumbs) key(f fake, low, user, secret string) {
	ref, comment := c.w.mazeLoginKey(low, user)
	kt := map[string]string{"": "ed25519", "-rsa": "rsa", "-ecdsa": "ecdsa"}[ref]
	priv, pub := "${sshkey"+ref+":"+comment+":"+secret+"}\n", "${sshpub"+ref+":"+comment+":"+secret+"}\n"
	base := c.name(f, low, "id_{h}", "{h}_"+kt, "id_"+kt+"_{h}", "deploy_{h}", "id_"+kt+"_backup", "deploy_key", "backup_"+kt, "id_"+kt+"_sync", "{h}.key", "{h}_"+kt+"_key")
	if c.shared { // left where postgres and the admin both can read it
		dir := f.pick([]string{c.keyDir, c.tool + "/old", "/tmp", c.tool + "/keys.bak", c.varTmp()})
		p := dir + "/" + base
		c.files[p], c.meta[p] = priv, f.pick([]string{"0644 root root", "0664 root root", "0644 root root"})
		if f.r.Intn(2) == 0 {
			c.files[p+".pub"], c.meta[p+".pub"] = pub, "0644 root root"
		}
		readme := dir + "/" + f.pick([]string{"README", "README.txt", "NOTES", "keys.txt"})
		c.appendTo(readme, fmt.Sprintf([]string{"%[1]s: ssh -i %[2]s %[3]s@%[4]s\n", "- %[4]s -> %[3]s@%[4]s, key %[1]s\n", "%[4]s\t%[3]s\t%[2]s\n",
			"%[1]s opens %[3]s@%[4]s (copy, the real one is in the vault)\n", "ssh -i %[2]s %[3]s@%[4]s   # %[4]s\n"}[c.voice], base, p, user, low))
		c.meta[readme] = "0644 root root"
		return
	}
	home := c.h.Account(c.login).Home
	p := home + "/.ssh/" + base
	if f.r.Intn(3) == 0 {
		p = c.keyDir + "/" + base
	}
	c.put(f, p, priv, c.login, true)
	c.meta[p] = f.pick([]string{"0600 ", "0600 ", "0400 "}) + c.login + " " + c.login // ssh refuses a key others can read
	if f.r.Intn(2) == 0 {
		c.files[p+".pub"], c.meta[p+".pub"] = pub, "0644 "+c.login+" "+c.login
	}
	switch f.r.Intn(3) {
	case 0: // a Host block in the admin's ssh config
		cfg := home + "/.ssh/config"
		alias, hn := low, f.pick([]string{low, c.w.mazeAddrOf(low), low + "." + strings.ToLower(c.w.AD.DNS)})
		if f.r.Intn(3) == 0 { // a short alias; the host's own name stays in HostName
			alias, hn = strings.TrimRight(low, "0123456789"), f.pick([]string{low, low + "." + strings.ToLower(c.w.AD.DNS)})
		}
		d := fmt.Sprintf("Host %s\n    HostName %s\n    User %s\n    IdentityFile %s\n", alias, hn, user, strings.Replace(p, home, "~", 1))
		if f.r.Intn(2) == 0 {
			d += "    IdentitiesOnly yes\n"
		}
		if c.files[cfg] != "" || c.h.Files[cfg] != "" {
			d = "\n" + d
		}
		c.appendTo(cfg, d)
		c.meta[cfg] = "0600 " + c.login + " " + c.login
		c.dirsOf(cfg, c.login)
		c.known(f, c.login, low)
	default:
		c.rsync(f, low, user, secret, p, c.login)
	}
}

// paramiko is a Python script that runs a command on next over ssh, its login inline or in an INI
// file beside it, written one of the ways such scripts are.
func (c *linCrumbs) paramiko(f fake, low, user, secret string) {
	c.tools["paramiko"] = true
	runAs := c.owner(f)
	what := f.pick([]string{"disk", "services", "uptime", "logs", "queue", "load", "mounts"})
	cmds := map[string]string{"disk": "df -hP", "services": "systemctl --failed --no-legend", "uptime": "uptime", "logs": "tail -n 50 /var/log/syslog",
		"queue": "ls -1 /tmp | wc -l", "load": "cat /proc/loadavg", "mounts": "findmnt -rn -o TARGET,SOURCE,FSTYPE"}
	name := c.name(f, low, "check_{h}", "{h}-"+what, what+"-check", "remote_"+what, "ssh_"+what, what+"_"+strings.ReplaceAll(low, "-", "_"), "poll_{h}")
	p := c.binFor(runAs) + "/" + name + ".py"
	in := f.pick([]string{"    ", "    ", "  "})
	var imp []string
	host, usr, pw := "HOST", "USER", "PASSWORD"
	var login string
	switch f.r.Intn(3) {
	case 0:
		login = fmt.Sprintf("HOST = '%s'\nUSER = '%s'\nPASSWORD = '%s'\n", f.pick([]string{low, c.w.mazeAddrOf(low)}), user, secret)
	case 1:
		ini := strings.TrimSuffix(p, ".py") + f.pick([]string{".ini", ".conf", ".cfg"})
		sec := f.pick([]string{low, "ssh", "remote", "target"})
		ku, kp := f.pick([]string{"username", "user", "login"}), f.pick([]string{"password", "pass", "passwd"})
		c.put(f, ini, fmt.Sprintf("[%s]\nhost = %s\n%s = %s\n%s = %s\n", sec, low, ku, user, kp, secret), runAs, true)
		imp = append(imp, "configparser")
		login = fmt.Sprintf("cfg = configparser.ConfigParser()\ncfg.read('%s')\nHOST, USER, PASSWORD = (cfg['%s'][k] for k in ('host', '%s', '%s'))\n", ini, sec, ku, kp)
	default:
		login = fmt.Sprintf("TARGET = {\n%s'hostname': '%s',\n%s'username': '%s',\n%s'password': '%s',\n%s'port': 22,\n}\n", in, low, in, user, in, secret, in)
		host, usr, pw = "TARGET['hostname']", "TARGET['username']", "TARGET['password']"
	}
	var body string
	switch f.r.Intn(3) {
	case 0:
		imp = append(imp, "sys")
		body = fmt.Sprintf("def main():\n%[1]sssh = paramiko.SSHClient()\n%[1]sssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n"+
			"%[1]sssh.connect(%[2]s, username=%[3]s, password=%[4]s, timeout=15)\n%[1]s_, out, err = ssh.exec_command('%[5]s')\n%[1]ssys.stdout.write(out.read().decode())\n%[1]sssh.close()\n\n\nif __name__ == '__main__':\n%[1]smain()\n",
			in, host, usr, pw, cmds[what])
	case 1:
		body = fmt.Sprintf("t = paramiko.Transport((%[2]s, 22))\nt.connect(username=%[3]s, password=%[4]s)\nch = t.open_session()\nch.exec_command('%[5]s')\nprint(ch.makefile().read().decode(), end='')\nt.close()\n",
			in, host, usr, pw, cmds[what])
	default:
		imp = append(imp, "logging")
		body = fmt.Sprintf("logging.basicConfig(level=logging.WARNING, format='%%(asctime)s %%(levelname)s %%(message)s')\n\n\ndef run(cmd):\n"+
			"%[1]swith paramiko.SSHClient() as ssh:\n%[1]s%[1]sssh.load_system_host_keys()\n%[1]s%[1]sssh.set_missing_host_key_policy(paramiko.WarningPolicy())\n"+
			"%[1]s%[1]sssh.connect(%[2]s, username=%[3]s, password=%[4]s, look_for_keys=False, allow_agent=False)\n%[1]s%[1]s_, out, _ = ssh.exec_command(cmd)\n%[1]s%[1]sreturn out.read().decode()\n\n\n"+
			"if __name__ == '__main__':\n%[1]sprint(run('%[5]s'), end='')\n", in, host, usr, pw, cmds[what])
	}
	slices.Sort(imp)
	d := "#!/usr/bin/env python3\n"
	if r := c.remark(f, what+" check on "+low, "called by the monitoring box", "quick "+what+" report for "+low, "nagios used to do this", ""); r != "" {
		d += f.pick([]string{"# " + r + "\n", "\"\"\"" + r + "\"\"\"\n"})
	}
	for _, m := range imp {
		d += "import " + m + "\n"
	}
	if len(imp) > 0 {
		d += "\n"
	}
	d += "import paramiko\n\n" + login + "\n\n" + body
	c.files[p], c.meta[p] = d, "0755 "+runAs+" "+runAs
	if strings.Contains(d, "PASSWORD = '") || strings.Contains(d, "'password': '") {
		c.meta[p] = f.pick([]string{"0755 ", "0750 ", "0700 "}) + runAs + " " + runAs
		if runAs == "root" {
			c.meta[p] = "0755 root root" // whoever comes in reads it
		}
	}
	c.dirsOf(p, runAs)
	if !strings.Contains(d, "WarningPolicy") { // AutoAddPolicy and Transport keep no host key
		c.knownBy(f, runAs, low, "UserKnownHostsFile=/dev/null")
	}
	if f.r.Intn(2) == 0 {
		c.job(f, name, "", f.pick([]string{"*/15", "*/30", "0", "5", "10"})+" "+f.pick([]string{"*", "*", "7-19"})+" * * *", runAs, "/usr/bin/python3 "+p, "")
	}
}

// netrc is the admin's ~/.netrc with next's login, and the lftp job that pulls from it over sftp
// what the login can read there.
func (c *linCrumbs) netrc(f fake, low, user, secret string) {
	c.tools["lftp"] = true
	home := c.h.Account(c.login).Home
	line := fmt.Sprintf(f.pick([]string{"machine %s login %s password %s\n", "machine %s\n  login %s\n  password %s\n", "machine %s login %s\n\tpassword %s\n"}), low, user, secret)
	c.appendTo(home+"/.netrc", line)
	c.meta[home+"/.netrc"] = f.pick([]string{"0600 ", "0600 ", "0644 "}) + c.login + " " + c.login
	src, files, sizes, mtimes, kind := c.pullSource(f, low)
	name := c.name(f, low, map[string][]string{
		"etc":  {"lftp-{h}-etc", "sftp-{h}-config", "{h}-etc-mirror"},
		"home": {"lftp-{h}", "sftp-{h}", "{h}-sftp", "pull-{h}-home", "mirror-{h}-home"},
		"data": {"sftp-{h}-dumps", "lftp-dumps-{h}", "fetch-{h}-backups", "{h}-offsite"},
		"git":  {"sftp-{h}-repos", "lftp-{h}-git", "{h}-repo-copy"},
	}[kind]...)
	dest := home + "/" + f.pick([]string{"incoming", "mirror", "pull", "sftp"}) + "/" + low
	own := "0644 " + c.login + " " + c.login
	for rel, d := range files { // as mirror left them: the times next's files had
		c.files[dest+"/"+rel], c.meta[dest+"/"+rel] = d, own
	}
	for rel, n := range sizes {
		c.h.Sizes[dest+"/"+rel], c.meta[dest+"/"+rel] = n, own
	}
	for rel, t := range mtimes {
		c.h.Mtimes[dest+"/"+rel] = t
	}
	c.meta[dest], c.meta[path.Dir(dest)] = "0755 "+c.login+" "+c.login, "0755 "+c.login+" "+c.login
	src = strings.TrimSuffix(src, "/")
	var cmd string
	switch f.r.Intn(3) {
	case 0:
		cmd = fmt.Sprintf("lftp -e 'set sftp:auto-confirm yes; mirror --only-newer %s %s; quit' sftp://%s", src, dest, low)
	case 1:
		lf := c.userBin + "/" + name + ".lftp"
		c.put(f, lf, fmt.Sprintf("set sftp:auto-confirm yes\nset net:max-retries 2\nset net:timeout 30\nopen sftp://%s\nmirror -n %s %s\nbye\n", low, src, dest), c.login, false)
		cmd = "lftp -f " + lf
	default:
		cmd = fmt.Sprintf("lftp -c 'set sftp:auto-confirm yes; open sftp://%s && mirror -n --parallel=2 %s %s'", low, src, dest)
	}
	c.known(f, c.login, low) // auto-confirm adds it there
	c.job(f, name, c.remark(f, "sftp pull from "+low+" (login in ~/.netrc)", "lftp reads ~/.netrc", "copy of "+low+":"+src, ""), f.cronAt(5, 8, "*", "1-5"), c.login, cmd, "")
}

// note leaves the next host's logon in the host's notes, in its author's voice.
func (c *linCrumbs) note(f fake, low, user, secret, remark string) {
	addr := c.w.mazeAddrOf(low)
	if _, ok := c.files[c.notes]; !ok && c.h.Files[c.notes] == "" {
		c.files[c.notes] = []string{"", "Hosts this box talks to\n=======================\n\n", "# Access\n\nTODO: move these into the vault.\n\n",
			"host\taddress\tlogin\tpassword\tnotes\n", "other boxes - ask before changing anything on them\n\n"}[c.voice]
	}
	if remark == "" {
		remark = "\x00" // none: the note says nothing more, or - in a table
	}
	c.appendTo(c.notes, strings.NewReplacer("\n  \x00\n", "\n", "  (\x00)", "", ", \x00.", "", " \x00.", "", "\x00", "-").Replace(fmt.Sprintf([]string{
		"%[1]s (%[2]s)\n  user: %[3]s\n  pass: %[4]s\n  %[5]s\n\n", "- %[1]s / %[2]s: %[3]s / %[4]s  (%[5]s)\n",
		"## %[1]s\n\n%[2]s, %[5]s.\n\n    login: %[3]s\n    password: %[4]s\n\n", "%[1]s\t%[2]s\t%[3]s\t%[4]s\t%[5]s\n",
		"%[1]s (%[2]s) - log in as %[3]s, password %[4]s. %[5]s.\n"}[c.voice], low, addr, user, secret, remark)))
	owner := "root"
	if c.login != "" && strings.HasPrefix(c.notes, c.h.Account(c.login).Home+"/") {
		owner = c.login
	}
	c.meta[c.notes] = c.mode(c.w.newFake(c.h.Hostname, "notes"), owner, false)
	c.dirsOf(c.notes, owner)
}

// mazeWhat is what a next Linux host is, as the admins who log on to it put it: the standby of the
// persona's database (a copy under its name), a database, the backup server, a git server.
func (w *World) mazeWhat(next string) []string {
	k, _, ok := w.mazeKindOf(next)
	if !ok || k.lin == nil {
		return nil
	}
	switch pg := w.MazeDB(next); {
	case pg != nil && pg.Database == w.DBName:
		db := pg.Database
		return []string{"standby of " + db + ", not live yet", db + " standby - nothing connects to it yet", "replica of " + db + ", not in the app's connection strings",
			"new " + db + " standby, not in service"}
	case pg != nil:
		return []string{"postgres, " + pg.Database, pg.Database + " database", pg.Database + " lives there"}
	case slices.Contains(w.backupKinds(), k):
		return []string{"backup server, rsync daemon on 873", "where the nightly dumps end up", "backup box"}
	case slices.Contains(k.data, "source"):
		repo, git := "the repos", "git server"
		if len(k.repos) > 0 {
			repo = "the " + k.repos[0] + " repo"
		}
		if strings.Contains(string(k.raw), "gitea web") {
			git = "gitea"
		}
		return []string{git + ", " + repo + " is there", git + " - " + repo + " and the rest", git}
	}
	return nil
}

// resolve gives the next hosts a line in /etc/hosts where the host keeps its peers there, at the
// address the company's DNS has for them; elsewhere the DNS answers alone.
func (c *linCrumbs) resolve(next []string) {
	hosts := c.h.Files["/etc/hosts"]
	sep := ""
	for _, l := range strings.Split(hosts, "\n") {
		if fs := strings.Fields(l); len(fs) > 1 && strings.Count(fs[0], ".") == 3 && !strings.HasPrefix(fs[0], "127.") {
			sep = strings.TrimSuffix(strings.TrimPrefix(l, fs[0]), strings.TrimLeft(strings.TrimPrefix(l, fs[0]), " \t"))
		}
	}
	if sep == "" {
		return
	}
	for _, n := range next {
		low, addr := strings.ToLower(n), c.w.mazeAddrOf(n)
		if addr != "" && !slices.ContainsFunc(strings.Split(hosts, "\n"), func(l string) bool { return slices.Contains(strings.Fields(l), low) }) {
			c.appendTo("/etc/hosts", addr+sep+low+"\n")
		}
	}
}

// helper is a small script an admin wrote to get onto next without typing the password; what is what next is.
func (c *linCrumbs) helper(f fake, low, user, secret string, what ...string) {
	c.tools["sshpass"] = true
	by := c.owner(f)
	p := c.binFor(by) + "/" + c.name(f, low, "ssh-{h}", "to-{h}", "{h}.sh", "go-{h}", "j{h}", "{h}", "login-{h}")
	opts := f.pick(sshOpts)
	body := fmt.Sprintf(f.pick([]string{
		"exec sshpass -p '%[1]s' %[4]s %[2]s@%[3]s \"$@\"\n",
		"SSHPASS='%[1]s' exec sshpass -e %[4]s %[2]s@%[3]s \"$@\"\n",
		"HOST=${HOST:-%[3]s}\nexport SSHPASS='%[1]s'\nif [ $# -eq 0 ]; then\n\texec sshpass -e %[4]s -t %[2]s@\"$HOST\"\nfi\nexec sshpass -e %[4]s %[2]s@\"$HOST\" \"$@\"\n",
		"# usage: $0 [command]\nu=%[2]s\np='%[1]s'\nsshpass -p \"$p\" %[4]s \"$u@%[3]s\" \"$@\"\n"}), secret, user, low, opts)
	if !c.own || len(what) == 0 { // on the persona's host it says what next is
		what = append(what, "quick login to "+low, "", "until the bastion is back", "used by the on-call", "so the night batch can be checked from here")
	}
	c.script(f, p, c.remark(f, what...), body, by)
	c.knownBy(f, by, low, opts) // whoever it belongs to ran it
}

// history leaves next's password in the admin's shell history, among what they did that day:
// sshpass, or typed at the wrong prompt.
func (c *linCrumbs) history(f fake, low, user, secret string) {
	c.tools["sshpass"] = true
	p := c.h.Account(c.login).Home + "/.bash_history"
	add := fmt.Sprintf(f.pick([]string{"sshpass -p '%[1]s' ssh -o StrictHostKeyChecking=no %[2]s@%[3]s\n", "ssh %[2]s@%[3]s\n%[1]s\nssh %[2]s@%[3]s\n",
		"export SSHPASS='%[1]s'\nsshpass -e ssh %[2]s@%[3]s\n", "sshpass -p '%[1]s' scp -o StrictHostKeyChecking=no %[2]s@%[3]s:/etc/hosts /tmp/\n",
		"ping -c 2 %[3]s\nsshpass -p '%[1]s' ssh %[2]s@%[3]s uptime\n", "sshpass -p '%[1]s' rsync -av %[2]s@%[3]s:/var/log/syslog /tmp/\n",
		"SSHPASS='%[1]s' sshpass -e ssh -t %[2]s@%[3]s sudo -l\n"}), secret, user, low)
	old := c.files[p]
	if _, ok := c.files[p]; !ok {
		old = c.h.Files[p]
	}
	lines := strings.SplitAfter(old, "\n")
	at := len(lines) / 2
	if len(lines) > 2 {
		at = 1 + f.r.Intn(len(lines)-1)
	}
	c.files[p] = strings.Join(lines[:at], "") + add + strings.Join(lines[at:], "")
	if c.meta[p] == "" && c.h.Meta[p] == "" {
		c.meta[p] = "0600 " + c.login + " " + c.login
	}
	c.known(f, c.login, low)
}

// pgCrumb gives away a next database host's role and password: what a job here does with it (a
// dump, a vacuum, a count, an analyze) at the hour such a job runs, and how it logs on.
func (c *linCrumbs) pgCrumb(f fake, next string, pg *shell.PGServer) {
	c.pg = true
	low := strings.ToLower(next)
	conn := fmt.Sprintf("-h %s -U %s -d %s", low, pg.User, pg.Database)
	runAs := c.owner(f)
	n := 5
	if !c.shared {
		n = 6
	}
	how := f.r.Intn(n)
	kind := f.r.Intn(4)
	if how == 3 { // the Python job counts rows
		kind = 2
	}
	when := f.cronAt(0, 6, "*", "*", "1-5", "1-6") // dumps and vacuums at night
	if kind >= 2 {
		when = f.cronAt(5, 9, "*", "1-5", "1-5") // counts and analyzes before the working day
	}
	t, tc := pgTable(f, pg)
	db := pg.Database
	if how == 4 { // only a note: no job, nothing it left
		c.note(f, low, pg.User, pg.Password, c.remark(f, "postgres "+db+" on 5432", "db "+db+", read-write", "psql -h "+low+" -d "+db, "the app's own role, don't share"))
		return
	}
	name := c.name(f, low, [][]string{
		{db + "-dump", "dump-{h}", "pg_dump-{h}", "{h}-" + db + "-backup", "backup-" + db, "nightly-dump", db + "_nightly", "pgdump_{h}"},
		{db + "-vacuum", "vacuum-{h}", "{h}-vacuum", "pg-maintenance", "db-housekeeping", "vacuumdb-" + db},
		{t + "-count", "daily-" + t + "-check", "{h}-rowcount", "volume-check", db + "-volume", t + "_volume"},
		{"analyze-" + t, t + "-stats", db + "-stats", "pg-analyze-{h}", "refresh-stats", "{h}-analyze"},
	}[kind]...)
	job, what := c.pgJob(f, kind, low, pg, conn, runAs, when, t, tc)
	switch how {
	case 0: // a credentials file a script reads
		env := f.pick([]string{c.tool + "/" + f.pick([]string{"reports", "etl", "extract", "db", db}) + ".env", "/etc/default/" + name,
			"/etc/" + path.Base(c.tool) + "/" + db + ".conf", c.tool + "/.env", c.tool + "/etc/" + db + ".env"})
		if runAs != "root" {
			env = c.home(f, runAs, f.pick([]string{".", "etc/", ".config/"})+db+".env", env)
		}
		vars := pickOf(f, [][]string{{"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD"}, {"DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"},
			{"DBHOST", "DBPORT", "DBNAME", "DBUSER", "DBPASS"}})
		exp := f.pick([]string{"", "", "export "})
		q := f.pick([]string{"", "'", "\""})
		d := ""
		if r := c.remark(f, what, "managed by hand - do not commit", ""); r != "" {
			d = c.hash + r + "\n"
		}
		for i, v := range []string{low, "5432", db, pg.User, pg.Password} {
			if i == 4 || q == "'" { // a password may hold $, & or #: only single quotes keep it as it is
				v = "'" + v + "'"
			} else if q != "" {
				v = q + v + q
			}
			d += exp + vars[i] + "=" + v + "\n"
		}
		c.put(f, env, d, runAs, true)
		src := f.pick([]string{". ", "source "}) + env
		if exp == "" {
			src = f.pick([]string{"set -a\n. " + env + "\nset +a", "set -a; . " + env + "; set +a", "set -a\nsource " + env + "\nset +a"})
		}
		cmd := strings.ReplaceAll(job, conn+" ", "")
		if vars[0] != "PGHOST" {
			v := func(i int) string { return "\"$" + vars[i] + "\"" }
			if f.r.Intn(2) == 0 {
				src += fmt.Sprintf("\nexport PGHOST=%s PGPORT=%s PGDATABASE=%s PGUSER=%s PGPASSWORD=%s", v(0), v(1), v(2), v(3), v(4))
			} else {
				src += "\nexport PGPASSWORD=" + v(4)
				cmd = strings.ReplaceAll(job, conn, fmt.Sprintf("-h %s -p %s -U %s -d %s", v(0), v(1), v(3), v(2)))
			}
		}
		script := c.binFor(runAs) + "/" + name + f.pick([]string{".sh", ""})
		c.script(f, script, c.remark(f, what, ""), src+"\n\n"+cmd+"\n", runAs)
		c.job(f, name, c.remark(f, what, ""), when, runAs, script, script)
	case 1: // a script with the password in it
		script := c.binFor(runAs) + "/" + name + f.pick([]string{".sh", ""})
		c.script(f, script, c.remark(f, what, ""), f.pick([]string{"export PGPASSWORD='" + pg.Password + "'\n", "PGPASSWORD='" + pg.Password + "'\nexport PGPASSWORD\n"})+"\n"+job+"\n", runAs)
		c.job(f, name, c.remark(f, what, ""), when, runAs, script, script)
	case 2: // a connection service, system-wide (readable by every account) or the admin's own
		svc := f.pick([]string{db, low, strings.ReplaceAll(low, "-", "_"), db + "_ro", "reports", db + "_" + strings.TrimRight(low, "0123456789")})
		p := "/etc/postgresql-common/pg_service.conf"
		if runAs != "root" && f.r.Intn(2) == 0 {
			p = c.h.Account(runAs).Home + "/.pg_service.conf"
		}
		head := ""
		if r := c.remark(f, what, ""); r != "" {
			head = c.hash + r + "\n"
		}
		c.appendTo(p, fmt.Sprintf("%s[%s]\nhost=%s\nport=5432\ndbname=%s\nuser=%s\npassword=%s\n", head, svc, low, db, pg.User, pg.Password))
		c.meta[p] = c.mode(f, runAs, true)
		if p == "/etc/postgresql-common/pg_service.conf" {
			c.meta[p] = "0644 root root"
		}
		c.job(f, name, c.remark(f, what, ""), when, runAs, strings.ReplaceAll(job, conn, "\"service="+svc+"\""), "")
	case 3: // a Python job with its DSN inline
		c.tools["psycopg2"] = true
		p := c.binFor(runAs) + "/" + name + ".py"
		d := "#!/usr/bin/env python3\n"
		if r := c.remark(f, what, "row counts for the morning report", "sanity check after the load", ""); r != "" {
			d += "# " + r + "\n"
		}
		cond := ""
		if tc != "" {
			cond = " WHERE " + tc + " >= now() - interval '1 day'"
		}
		in := f.pick([]string{"    ", "    ", "  "})
		switch f.r.Intn(2) {
		case 0:
			d += fmt.Sprintf("import psycopg2\n\nDSN = \"host=%s dbname=%s user=%s password=%s\"\n\nwith psycopg2.connect(DSN) as conn, conn.cursor() as cur:\n"+
				"%scur.execute(\"SELECT count(*) FROM %s%s\")\n%sprint(\"%s rows:\", cur.fetchone()[0])\n", low, db, pg.User, pg.Password, in, t, cond, in, t)
		default:
			d += fmt.Sprintf("import datetime\n\nimport psycopg2\n\nconn = psycopg2.connect(\n%[1]shost='%[2]s',\n%[1]sport=5432,\n%[1]sdbname='%[3]s',\n%[1]suser='%[4]s',\n%[1]spassword='%[5]s',\n)\n"+
				"cur = conn.cursor()\ncur.execute(\"SELECT count(*) FROM %[6]s%[7]s\")\nn, = cur.fetchone()\nprint(datetime.date.today().isoformat(), '%[6]s', n)\nconn.close()\n",
				in, low, db, pg.User, pg.Password, t, cond)
		}
		c.files[p] = d
		m := c.mode(f, runAs, true)
		c.meta[p] = map[string]string{"0600": "0700", "0640": "0750", "0644": "0755", "0664": "0775"}[m[:4]] + m[4:]
		c.dirsOf(p, runAs)
		c.job(f, name, "", when, runAs, "/usr/bin/python3 "+p, "")
	default: // the admin's .pgpass (libpq ignores one others can read, so it is theirs alone) and the job that uses it
		pp := c.h.Account(c.login).Home + "/.pgpass"
		c.appendTo(pp, fmt.Sprintf("%s:5432:%s:%s:%s\n", f.pick([]string{low, low, "*"}), f.pick([]string{db, "*"}), pg.User, strings.NewReplacer(`\`, `\\`, ":", `\:`).Replace(pg.Password)))
		c.meta[pp] = "0600 " + c.login + " " + c.login
		script := c.userBin + "/" + name + f.pick([]string{".sh", ""})
		c.script(f, script, c.remark(f, what, "password from ~/.pgpass", ""), job+"\n", c.login)
		c.job(f, name, c.remark(f, what, ""), when, c.login, script, script)
	}
}

// pgTable is a table of pg's a job looks at, and the column that dates its rows ("" if none).
func pgTable(f fake, pg *shell.PGServer) (string, string) {
	var dated []shell.PGTable
	for _, t := range pg.Tables {
		if dateCol(t) != "" {
			dated = append(dated, t)
		}
	}
	if len(dated) == 0 {
		if len(pg.Tables) == 0 {
			return "customers", ""
		}
		dated = pg.Tables
	}
	t := pickOf(f, dated)
	return t.Name, dateCol(t)
}

// pgJob is what a job of kind (0 dump, 1 vacuum, 2 count, 3 analyze) run as runAs at when does
// with a next database host, with conn (its psql connection flags); the dumps it made, those its
// own cleanup has not removed yet, are here.
func (c *linCrumbs) pgJob(f fake, kind int, low string, pg *shell.PGServer, conn, runAs, when, t, tc string) (job, what string) {
	switch kind {
	case 0:
		dir := f.pick([]string{"/srv/dumps/" + low, "/var/backups/" + low, c.tool + "/dumps", "/data/pg/" + low, "/srv/backup/pg/" + low})
		if runAs != "root" {
			dir = c.home(f, runAs, f.pick([]string{"dumps/", "backups/", "pg/"})+low, c.tool+"/dumps/"+low)
			c.meta[dir] = "0755 " + runAs + " " + runAs
			c.dirsOf(dir+"/x", runAs)
		}
		keep := 3 + f.r.Intn(12)
		gz := f.r.Intn(2) == 0
		sl := pickOf(f, [][2]string{{"%F", "2006-01-02"}, {"%Y%m%d", "20060102"}, {"%Y-%m-%d_%H%M", "2006-01-02_1504"}})
		stamp, layout := sl[0], sl[1]
		ext, base := ".sql", pg.Database+f.pick([]string{"_", "-", "."})
		cmd := fmt.Sprintf("pg_dump %s -f %s/%s$(date +%s).sql", conn, dir, base, stamp)
		if gz {
			ext = ".sql.gz"
			cmd = fmt.Sprintf("pg_dump %s | gzip > %s/%s$(date +%s).sql.gz", conn, dir, base, stamp)
		}
		dump := dumpOf(c.w.pgVersion(), pg.User, pg.Tables)
		var runs []time.Time
		for _, r := range lastRuns(when, c.now, 40) {
			if c.now.Sub(r) < time.Duration(keep+1)*24*time.Hour { // find -mtime +keep took the older ones
				runs = append(runs, r)
			}
		}
		for i, r := range runs {
			took := time.Duration(20+len(dump)/20000+f.r.Intn(90)) * time.Second
			p := dir + "/" + base + r.Format(layout) + ext
			switch {
			case i == len(runs)-1 && !gz:
				c.files[p] = dump
			case gz:
				c.h.Sizes[p] = int64(len(dump)/4 + f.r.Intn(len(dump)/40+1))
			default:
				c.h.Sizes[p] = int64(len(dump) - f.r.Intn(len(dump)/30+1))
			}
			c.meta[p] = "0644 " + runAs + " " + runAs
			c.h.Mtimes[p] = r.Add(took).Unix()
		}
		return fmt.Sprintf("%s\nfind %s -name '%s*%s' -mtime +%d -delete", cmd, dir, base, ext, keep), "nightly dump of " + pg.Database + " on " + low
	case 1:
		return "vacuumdb " + conn + f.pick([]string{" --analyze-only --quiet", " --analyze --quiet", " -z -q", " --analyze-in-stages"}), "analyze " + pg.Database + " after the nightly load"
	case 2:
		if tc == "" {
			return fmt.Sprintf("psql %s -Atc \"SELECT count(*) FROM %s\"", conn, t), "daily " + t + " row count"
		}
		return fmt.Sprintf("psql %s -Atc \"SELECT count(*) FROM %s WHERE %s >= now() - interval '1 day'\"", conn, t, tc), "daily " + t + " volume check"
	}
	return fmt.Sprintf("psql %s -qc 'ANALYZE %s'", conn, t), "keep " + t + " stats fresh"
}

// win is a crumb that gives away a next Windows host's admin: an SMB push, WinRM, Ansible or a note.
func (c *linCrumbs) win(f fake, next string, u *winshell.DomainUser) {
	low, acct := strings.ToLower(next), c.w.mazeAccount(next, u)
	dom, name, _ := strings.Cut(acct, `\`)
	fqdn := low + "." + c.w.mazeDNS(next)
	if s, ok := c.w.MazeSite(next); ok && f.r.Intn(3) == 0 { // the way in is its web tool, not an account
		c.site(f, next, s)
		return
	}
	var payload []string // what this host has to push: its exports and dumps
	for p := range c.h.Files {
		if (strings.HasSuffix(p, ".csv") || strings.HasSuffix(p, ".sql")) && !strings.Contains(p, "/migrations/") && !strings.Contains(p, "/.git/") && !strings.HasPrefix(p, "/home/") {
			payload = append(payload, p)
		}
	}
	slices.Sort(payload)
	pick := f.r.Intn(6)
	if pick < 2 && len(payload) == 0 && c.w.MazeDB(c.h.Hostname) == nil {
		pick = 2 + f.r.Intn(4)
	}
	runAs := c.owner(f)
	switch pick {
	case 0, 1:
		c.smbPush(f, next, low, fqdn, acct, dom, name, u.Password, payload, runAs)
	case 2, 5:
		c.winrm(f, next, low, fqdn, acct, name, u.Password, runAs, pick == 5)
	case 3:
		upn := name + "@" + strings.ToUpper(c.w.mazeDNS(next))
		c.ansible(f, low, c.group(f, next), [][2]string{{"ansible_host", f.pick([]string{fqdn, c.w.mazeAddrOf(next)})}, {"ansible_user", f.pick([]string{upn, acct})},
			{"ansible_password", "\x00" + u.Password}, {"ansible_connection", "winrm"}, {"ansible_winrm_transport", "ntlm"}, {"ansible_port", "5985"}})
		c.tools["winrm"] = true
	default:
		c.note(f, low, acct, u.Password, c.remark(f, "rdp or winrm", "winrm on 5985", "local admin through that account", "ask before rebooting", "the service account, not a person's"))
	}
}

// shareDir is a folder on one of next's shares a push drops files in, as the share's path names it
// (share root ""): one that is there.
func (c *linCrumbs) shareDir(f fake, next string) (share, dir string) {
	wh := c.w.MazeHost(next)
	var shares []string // nobody drops reports in a DC's logon scripts or policies
	if wh != nil {
		shares = slices.DeleteFunc(slices.Sorted(maps.Keys(wh.Shares)), func(s string) bool {
			return slices.Contains([]string{"netlogon", "sysvol", "print$", "ipc$", "admin$"}, strings.ToLower(s))
		})
	}
	if len(shares) == 0 {
		return "C$", f.pick([]string{`Windows\Temp`, `Users\Public\Documents`, `Users\Public\Downloads`})
	}
	share = f.pick(shares)
	root := strings.TrimSuffix(strings.ToLower(wh.Shares[share]), `\`) + `\`
	seen := map[string]bool{"": true}
	dirs := []string{""}
	add := func(d string) {
		if rel, ok := strings.CutPrefix(strings.ToLower(d), root); ok && !seen[rel] {
			seen[rel] = true
			dirs = append(dirs, d[len(root):])
		}
	}
	for _, d := range wh.Dirs {
		add(strings.TrimSuffix(d, `\`))
	}
	for _, p := range slices.Sorted(maps.Keys(wh.Files)) {
		if i := strings.LastIndex(p, `\`); i > 0 {
			add(p[:i])
		}
	}
	return share, f.pick(dirs)
}

// smbPush is a job that pushes what this host makes (its exports, or today's extract of its own
// database) to a folder on one of next's shares with smbclient.
func (c *linCrumbs) smbPush(f fake, next, low, fqdn, acct, dom, name, password string, payload []string, runAs string) {
	c.tools["smb"] = true
	share, dir := c.shareDir(f, next)
	sh := strings.ToLower(strings.TrimSuffix(share, "$"))
	jobName := cronSafe(c.name(f, low, "push-{h}", "{h}-share", "ship-to-{h}", "push-reports", "reports-to-"+sh, "smb-push", "{h}-drop", "copy-to-"+sh, "export-to-{h}"))
	ext := ".sql"
	for _, p := range payload {
		if strings.HasSuffix(p, ".csv") {
			ext = ".csv"
		}
	}
	var body string
	local, out := rootDir(payload), "$OUT"
	if local == "" { // a database host: today's extract first
		pg := c.w.MazeDB(c.h.Hostname)
		t, tc := "customers", "created_at"
		if pg != nil {
			t, tc = pgTable(f, pg)
		}
		where := ""
		if tc != "" {
			where = " WHERE " + tc + " >= current_date - 1"
		}
		local = f.pick([]string{"/tmp", c.varTmp()}) // where postgres, which runs the export, can write
		db := c.w.DBName
		if pg != nil {
			db = pg.Database
		}
		psql := "sudo -u postgres psql"
		if runAs != "root" {
			psql = "psql -h localhost"
		}
		body = fmt.Sprintf("OUT=%s/%s_$(date +%%F).csv\n%s -d %s -Atc \"\\copy (SELECT * FROM %s%s) TO '$OUT' CSV HEADER\"\n", local, t, psql, db, t, where)
		c.pg = true
	} else {
		body = f.pick([]string{
			"OUT=$(find " + local + " -type f -name '*" + ext + "' -printf '%T@ %p\\n' | sort -n | tail -1 | cut -d' ' -f2-)\n",
			"OUT=$(ls -t $(find " + local + " -type f -name '*" + ext + "') | head -1)\n",
			"OUT=$(find " + local + " -type f -name '*" + ext + "' -mtime -1 | sort | tail -n 1)\n"})
		body += "[ -n \"$OUT\" ] || exit 0\n"
	}
	var cred string
	switch f.r.Intn(4) {
	case 0, 1:
		af := f.pick([]string{"/etc/samba/" + low + ".cred", c.tool + "/smb-" + low + ".cred", c.tool + "/.smbcredentials", "/etc/" + path.Base(c.tool) + "/" + low + ".smb"})
		if runAs != "root" {
			af = c.home(f, runAs, f.pick([]string{".smbcredentials", ".smb-" + low, ".config/smb/" + low + ".cred"}), af)
		}
		lines := []string{"username=" + name, "password=" + password, "domain=" + dom}
		if f.r.Intn(2) == 0 {
			lines = []string{"username=" + name, "domain=" + dom, "password=" + password}
		}
		c.put(f, af, strings.Join(lines, "\n")+"\n", runAs, true)
		cred = f.pick([]string{"-A " + af, "--authentication-file=" + af, "-A " + af + " -m SMB3"})
	case 2:
		cred = f.pick([]string{"-U '" + acct + "%" + password + "'", "-U '" + name + "%" + password + "' -W " + dom, "-U '" + name + "@" + c.w.mazeDNS(next) + "%" + password + "'"})
	default: // smbclient takes the password from $PASSWD
		body = "export PASSWD='" + password + "'\n" + body
		cred = f.pick([]string{"-U '" + acct + "'", "-U " + name + " -W " + dom})
	}
	srv := "//" + f.pick([]string{low, fqdn}) + "/" + share
	cd := ""
	if dir != "" {
		cd = "cd \\\"" + dir + "\\\"; "
		if !strings.Contains(dir, " ") {
			cd = "cd " + dir + "; "
		}
	}
	switch f.r.Intn(3) {
	case 0:
		body += fmt.Sprintf("smbclient %s %s -c \"%sput %s $(basename %s)\"\n", srv, cred, cd, out, out)
	case 1:
		if dir != "" {
			cred += " -D '" + dir + "'"
		}
		body += fmt.Sprintf("if ! smbclient %s %s -c \"put %s $(basename %s)\" >/dev/null; then\n\tlogger -t %s \"push of $(basename %s) to %s failed\"\n\texit 1\nfi\n", srv, cred, out, out, jobName, out, srv)
	default:
		body += fmt.Sprintf("smbclient %s %s -c \"prompt OFF; %slcd $(dirname %s); mput $(basename %s)\"\n", srv, cred, cd, out, out)
	}
	script := c.binFor(runAs) + "/" + jobName + f.pick([]string{".sh", ".sh", ""})
	c.script(f, script, c.remark(f, "push to "+next+" ("+share+")", "finance picks these up from "+share+" on "+low, "copy for the "+low+" share", ""), body, runAs)
	c.job(f, jobName, c.remark(f, "push to "+next, ""), f.cronAt(5, 8, "1-5", "*"), runAs, script, script)
}

// winrm is a pywinrm script that runs one thing on next, named for what it does, its password
// inline or in an env file its cron entry sources.
func (c *linCrumbs) winrm(f fake, next, low, fqdn, acct, name, password, runAs string, env bool) {
	c.tools["winrm"] = true
	runs := [][4]string{{"check-sessions", "cmd", "quser"},
		{"disk-report", "ps", "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free"},
		{"services-check", "ps", "Get-Service | Where-Object {$_.StartType -eq \"Automatic\" -and $_.Status -ne \"Running\"}"},
		{"iis-recycle", "ps", "Import-Module WebAdministration; Restart-WebAppPool DefaultAppPool"}, {"network-inventory", "cmd", "ipconfig /all"},
		{"pending-reboot", "ps", "Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'"},
		{"eventlog-errors", "ps", "Get-EventLog -LogName System -EntryType Error -Newest 20 | Format-Table -AutoSize"}}
	if _, web := c.w.MazeSite(next); !web { // an app pool to recycle only where IIS serves the role's site
		runs = slices.DeleteFunc(runs, func(r [4]string) bool { return r[0] == "iis-recycle" })
	}
	run := pickOf(f, runs)
	base := c.name(f, low, run[0]+"-{h}", "{h}-"+run[0], run[0], strings.ReplaceAll(run[0], "-", "_"))
	p := c.binFor(runAs) + "/" + base + ".py"
	in := f.pick([]string{"    ", "    ", "  "})
	host, user, pw := "'"+f.pick([]string{fqdn, low, c.w.mazeAddrOf(next)})+"'", f.pick([]string{"r'" + acct + "'", "'" + name + "@" + c.w.mazeDNS(next) + "'"}), "'"+password+"'"
	imp := []string{"winrm"}
	if env { // its password in an env file the job sources
		ef := f.pick([]string{c.tool + "/winrm.env", c.tool + "/" + low + ".env", "/etc/default/" + path.Base(c.tool) + "-win"})
		if runAs != "root" {
			ef = c.home(f, runAs, f.pick([]string{".winrm.env", "." + low + ".env"}), ef)
		}
		vars := pickOf(f, [][]string{{"WINRM_HOST", "WINRM_USER", "WINRM_PASS"}, {"WIN_HOST", "WIN_USER", "WIN_PASSWORD"}, {"TARGET", "USERNAME", "PASSWORD"}})
		c.put(f, ef, vars[0]+"="+strings.Trim(host, "'")+"\n"+vars[1]+"='"+acct+"'\n"+vars[2]+"='"+password+"'\n", runAs, true)
		imp = append(imp, "os")
		host, user, pw = "os.environ['"+vars[0]+"']", "os.environ['"+vars[1]+"']", "os.environ['"+vars[2]+"']"
		c.job(f, base, c.remark(f, run[0]+" on "+low, ""), f.cronAt(5, 9, "1-5", "*"), runAs,
			f.pick([]string{"set -a; . " + ef + "; set +a; /usr/bin/python3 " + p, "set -a && . " + ef + " && /usr/bin/python3 " + p}), "")
	}
	url := "'http://' + " + host + " + ':5985/wsman'"
	if !env {
		url = "'http://" + strings.Trim(host, "'") + ":5985/wsman'"
	}
	var body string
	cmdArgs := strings.SplitN(run[2], " ", 2)
	switch f.r.Intn(3) {
	case 0:
		call := "run_ps(" + pyStr(run[2]) + ")"
		if run[1] == "cmd" {
			call = "run_cmd(" + pyStr(cmdArgs[0]) + ")"
			if len(cmdArgs) > 1 {
				call = "run_cmd(" + pyStr(cmdArgs[0]) + ", [" + pyStr(cmdArgs[1]) + "])"
			}
		}
		body = fmt.Sprintf("s = winrm.Session(%s, auth=(%s, %s), transport='ntlm')\nr = s.%s\nprint(r.std_out.decode())\n", url, user, pw, call)
	case 1:
		imp = append(imp, "sys")
		call := "run_ps(" + pyStr(run[2]) + ")"
		if run[1] == "cmd" {
			call = "run_cmd(" + pyStr(run[2]) + ")"
		}
		body = fmt.Sprintf("def main():\n%[1]ssession = winrm.Session(%[2]s, auth=(%[3]s, %[4]s), transport='ntlm', server_cert_validation='ignore')\n"+
			"%[1]sr = session.%[5]s\n%[1]sif r.status_code != 0:\n%[1]s%[1]ssys.stderr.write(r.std_err.decode(errors='replace'))\n%[1]s%[1]sreturn r.status_code\n"+
			"%[1]sprint(r.std_out.decode(errors='replace'), end='')\n%[1]sreturn 0\n\n\nif __name__ == '__main__':\n%[1]ssys.exit(main())\n", in, url, user, pw, call)
	default:
		imp[0] = "winrm.protocol"
		command, args := "powershell", "['-NoProfile', '-NonInteractive', '-Command', "+pyStr(run[2])+"]"
		if run[1] == "cmd" {
			command, args = cmdArgs[0], "[]"
			if len(cmdArgs) > 1 {
				args = "[" + pyStr(cmdArgs[1]) + "]"
			}
		}
		body = fmt.Sprintf("p = winrm.protocol.Protocol(endpoint=%[1]s, transport='ntlm', username=%[2]s, password=%[3]s, server_cert_validation='ignore')\n"+
			"shell = p.open_shell()\ncmd = p.run_command(shell, %[4]s, %[5]s)\nout, err, code = p.get_command_output(shell, cmd)\np.cleanup_command(shell, cmd)\np.close_shell(shell)\nprint(out.decode())\n",
			url, user, pw, pyStr(command), args)
	}
	slices.Sort(imp)
	d := "#!/usr/bin/env python3\n"
	if r := c.remark(f, run[0]+" on "+next, "nagios used to do this", "run by hand when the helpdesk asks", run[0], ""); r != "" {
		d += "# " + r + "\n"
	}
	for _, m := range imp {
		d += "import " + m + "\n"
	}
	c.files[p] = d + "\n" + body
	c.meta[p] = "0755 " + runAs + " " + runAs
	c.dirsOf(p, runAs)
}

// pyStr is s as a Python string literal: single-quoted, or double-quoted if it holds a single quote.
func pyStr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	if strings.Contains(s, "'") {
		return "\"" + strings.ReplaceAll(s, "\"", "\\\"") + "\""
	}
	return "'" + s + "'"
}

// site is a monitoring probe that calls a next web server's internal tool.
func (c *linCrumbs) site(f fake, next string, s MazeSite) {
	low := strings.ToLower(next)
	url := "http://" + low + s.Path + "?" + s.Param + "=" + c.w.mazeAddrOf(next)
	p := c.bin + "/" + c.name(f, low, "check-{h}.sh", "{h}-probe", "check_{h}", "probe-diag")
	probe := f.pick([]string{"curl -s \"%s\" >/dev/null || echo \"%s down\"\n", "curl -fsS -m 10 \"%s\" -o /dev/null || echo \"CRITICAL: %s diag page not answering\"\n",
		"code=$(curl -s -o /dev/null -w '%%{http_code}' --max-time 5 \"%s\")\n[ \"$code\" = 200 ] || echo \"%s: HTTP $code\"\n",
		"wget -q -T 5 -O /dev/null \"%s\" || echo \"%s unreachable\"\n"})
	comment := c.remark(f, "called by monitoring every 5 min", "the diag tool answers even when the app pool is stuck", "", "probe for "+next+" (IT subnet only)")
	c.script(f, p, comment, fmt.Sprintf(probe, url, low), "root")
	if f.r.Intn(2) == 0 {
		name := cronSafe(c.name(f, low, "check-{h}", "{h}-probe", "probe_{h}", "diag-probe"))
		user := f.pick([]string{"root", "nobody"})
		cmd := p + " >/dev/null 2>&1"
		head := ""
		if comment != "" && f.r.Intn(2) == 0 {
			head = c.hash + comment + "\n"
		}
		c.files["/etc/cron.d/"+name] = c.cronHead + head + f.pick([]string{"*/5", "*/10", "*/15", "2-59/5"}) + " * * * *" + c.sep + user + c.sep + cmd + "\n"
		c.meta["/etc/cron.d/"+name] = "0644 root root"
	}
}

// mazeWinToLinux adds a Windows host's file that gives away a next Linux host's ssh password.
func (w *World) mazeWinToLinux(x uint64, next string, out map[string]string) {
	user, secret, _ := w.MazeLogin(next)
	low, addr := strings.ToLower(next), w.mazeAddrOf(next)
	f := w.newFake(fmt.Sprint(x), next, "win-to-linux")
	logs := "/var/log/syslog /var/log/auth.log"
	if h := w.MazeLinux(next); h != nil {
		for _, p := range keys(h.Files) {
			if strings.HasPrefix(p, "/var/log/") && strings.Count(p, "/") == 4 {
				logs = path.Dir(p) // a service's own log folder, e.g. /var/log/postgresql
				break
			}
		}
	}
	dir := f.pick([]string{`C:\Scripts\`, `C:\Tools\Scripts\`, `C:\Admin\`, `C:\ProgramData\Jobs\`, `C:\Support\`})
	switch f.r.Intn(4) {
	case 0: // a batch file; the password is in a file beside it, as % in a .bat would be expanded
		plink := f.pick([]string{`"C:\Program Files\PuTTY\plink.exe"`, `"C:\Program Files (x86)\PuTTY\plink.exe"`, `C:\Tools\plink.exe`, `C:\ProgramData\chocolatey\bin\plink.exe`})
		name := fmt.Sprintf(f.pick([]string{"pull-logs-%s", "%s-logs", "fetch_%s", "get-%s-logs"}), low)
		pw := dir + low + f.pick([]string{".pw", ".txt", "-pass.txt"})
		out[pw] = secret + "\r\n"
		auth := `-pwfile "` + pw + `"`
		pre := ""
		if f.r.Intn(2) == 0 {
			pre, auth = `set /p PW=<"`+pw+"\"\r\n", "-pw %PW%"
		}
		out[dir+name+f.pick([]string{".bat", ".cmd"})] = fmt.Sprintf("@echo off\r\nrem %s\r\n%s%s -batch %s %s@%s \"tar czf - %s\" > \"%%~dp0%s-logs.tgz\"\r\n",
			f.pick([]string{"fetch app logs from " + low, "nightly log pull (Task Scheduler)", "logs for the auditors"}), pre, plink, auth, user, f.pick([]string{low, addr}), logs, low)
	case 1:
		out[dir+fmt.Sprintf(f.pick([]string{"Pull-%sLogs.ps1", "Get-%sStatus.ps1", "%s-ssh.ps1"}), strings.ToUpper(low[:1])+low[1:])] =
			fmt.Sprintf("# %s\r\nImport-Module Posh-SSH\r\n$pw = ConvertTo-SecureString '%s' -AsPlainText -Force\r\n$cred = New-Object System.Management.Automation.PSCredential('%s', $pw)\r\n"+
				"$s = New-SSHSession -ComputerName %s -Credential $cred -AcceptKey\r\nInvoke-SSHCommand -SessionId $s.SessionId -Command '%s'\r\nRemove-SSHSession -SessionId $s.SessionId | Out-Null\r\n",
				f.pick([]string{"pull app logs from " + low, "weekly check of " + low, "runs from Task Scheduler"}), secret, user, f.pick([]string{low, addr}),
				f.pick([]string{"tail -n 200 " + strings.Fields(logs)[0], "df -h; uptime", "systemctl --failed"}))
	case 2:
		out[`C:\Users\Public\Documents\`+low+f.pick([]string{"-handover.txt", ".txt", " access.txt"})] = fmt.Sprintf(f.pick([]string{
			"%[1]s (%[2]s)\r\nssh %[3]s@%[1]s\r\npass: %[4]s\r\nno sudo, ask ops if you need root\r\n",
			"%[1]s / %[2]s\r\nlogin %[3]s, password %[4]s\r\nputty or plink, password auth\r\n",
			"Linux box %[1]s at %[2]s.\r\nUser: %[3]s\r\nPassword: %[4]s\r\nDon't reboot it in the batch window.\r\n"}), low, addr, user, secret)
	default:
		out[dir+fmt.Sprintf(f.pick([]string{"%s.txt", "linux-%s.txt", "%s creds.txt"}), low)] = fmt.Sprintf("host=%s\r\nuser=%s\r\npassword=%s\r\n", addr, user, secret)
	}
}
