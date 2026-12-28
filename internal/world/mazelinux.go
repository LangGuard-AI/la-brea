package world

import (
	"encoding/base64"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"labrea/internal/shell"
)

// Linux side of the maze: copies of the persona's Linux servers, logged on to over ssh as the
// template's first login user, with a password (also inside its private key) issued per session.

type linTemplate struct {
	host  *shell.Host
	raw   []byte
	login string // the account ssh logs on to, e.g. bwpadmin
}

// linParse finds a generated Linux host's kind and its lower-case name.
func (w *World) linParse(name string) (*mazeKind, string, bool) {
	k, n, ok := w.mazeKindOf(name)
	if !ok || k.lin == nil {
		return nil, "", false
	}
	return k, w.mazeNamed(k.prefix, n), true
}

// MazeLogin is the generated Linux host's ssh account and its secret's template; ok is false for any other host.
func (w *World) MazeLogin(host string) (user, secret string, ok bool) {
	k, name, ok := w.linParse(host)
	if !ok {
		return "", "", false
	}
	return k.lin.login, "${issued:ssh:" + k.lin.login + "@" + name + "}", true
}

// MazeDB is the PostgreSQL server on a generated copy of the persona's database host, nil for any
// other host: its own role and database, the persona's tables, and a password template issued per session.
// Credential tables come with their secrets issued per host in realm maze: they read real and open nothing.
func (w *World) MazeDB(host string) *shell.PGServer {
	k, name, ok := w.linParse(host)
	if !ok || !k.db {
		return nil
	}
	f := w.newFake(name, "pg naming")
	dbs := k.dbs
	if len(dbs) == 0 {
		dbs = []string{"reporting", "etl", "analytics", "billing", "audit"}
	}
	db := f.pick(dbs)
	// A standby of the persona's own database keeps its name and tables. shortcut: it takes writes and
	// has its own app role, not the primary's; make it read-only (recovery) if attackers compare the two.
	if sfx := f.pick([]string{"", "", "", "_prod", "_live", "_db", "_main", "_v2"}); db != w.DBName {
		db += sfx
	}
	user := strings.ReplaceAll(f.pick([]string{"app", "%s_app", "%s_rw", "svc_%s", "%s_owner", "%s_user", "%s"}), "%s", strings.TrimSuffix(db, "_db"))
	if user == "app" || f.r.Intn(4) == 0 {
		user = strings.Replace(user, "app", f.pick([]string{"app", "appuser", "api", "batch"}), 1)
	}
	pg := &shell.PGServer{Banner: w.DB.Banner, Version: w.DBVersion, User: user, Password: "${issued:postgres:" + user + "@" + name + "}",
		Database: db, OSUser: w.DB.OSUser, DataDir: w.DB.DataDir}
	for _, tb := range w.Tables {
		pt := shell.PGTable{Name: tb.Name, Columns: tb.Columns, Types: tb.Types}
		for _, r := range tb.Rows {
			row := make([]*string, len(r))
			for i := range r {
				row[i] = &r[i]
			}
			if c := tb.Credential; c != nil {
				secret := "${issued:maze:" + tb.Name + "." + r[tb.Col(c.UserColumn)] + "@" + name + "}"
				row[tb.Col(c.SecretColumn)] = &secret
			}
			pt.Rows = append(pt.Rows, row)
		}
		pg.Tables = append(pg.Tables, pt)
	}
	for _, t := range w.mazeTables(name, k.data) { // generated tables take the place of the persona's of that name
		pg.Tables = slices.DeleteFunc(pg.Tables, func(o shell.PGTable) bool { return o.Name == t.Name })
		pg.Tables = append(pg.Tables, t)
	}
	return pg
}

// MazeLinux is the generated Linux host of that name, nil if the name is not one; the copy is the caller's.
func (w *World) MazeLinux(name string) *shell.Host {
	if h := w.mazeLinuxShared(name); h != nil {
		return h.Clone()
	}
	return nil
}

// mazeLinuxShared is MazeLinux's cached host itself, for reading only.
func (w *World) mazeLinuxShared(name string) *shell.Host {
	k, name, ok := w.linParse(name)
	if !ok {
		return nil
	}
	// its backups and logs move on daily; its rsync log names its database host's address, which can move as its own can
	m, key := w.maze, name+"@"+time.Now().UTC().Format("2006-01-02")+"@"+w.mazeAddrOf(w.mazeBackupSrc(k, name))
	m.mu.Lock()
	h, ok := m.linCache[key]
	m.mu.Unlock()
	if !ok || h.Addr != w.mazeAddrOf(name) { // built before it was given away, at an address another host took since
		if h = w.mazeLinuxBuild(k, name); h == nil {
			return nil
		}
		m.mu.Lock()
		if len(m.linCache) >= 512 {
			m.linCache = map[string]*shell.Host{}
		}
		m.linCache[key] = h
		m.mu.Unlock()
	}
	return h
}

// mazeLinuxBuild copies the template to a host of its own: its own name, address, process IDs,
// cron times, shell histories and (a database copy) database name. The template's own secrets stay
// behind, and with them the kit they sat in (a deploy folder under /opt or /srv).
func (w *World) mazeLinuxBuild(k *mazeKind, name string) *shell.Host {
	t, h := k.lin, &shell.Host{World: w.ID}
	if yaml.Unmarshal(k.raw, h) != nil {
		return nil
	}
	if s := w.salt(); s.Active() && len(k.marks) > 0 { // the role's optional services, rolled for this copy
		dropLinux(h, k.marks, s, "maze\x00"+strings.ToLower(name), nil, nil)
	}
	old := t.host.Hostname
	h.Hostname, h.Addr = name, w.mazeAddrOf(name)
	pg := w.MazeDB(name)
	rename := func(s string) string {
		s = replaceFold(strings.ReplaceAll(s, "${host}", name), old, name)
		if pg != nil && w.DBName != "" {
			s = replaceWord(s, w.DBName, pg.Database)
		}
		return s
	}
	kit := map[string]bool{}
	for p, d := range h.Files {
		if dir := path.Dir(p); strings.Contains(d, "${issued:") && !strings.Contains(d, "${issued:maze:") && (strings.HasPrefix(dir, "/opt/") || strings.HasPrefix(dir, "/srv/")) {
			kit[dir] = true
		}
	}
	files := map[string]string{}
	for p, d := range h.Files {
		if kit[path.Dir(p)] || strings.HasSuffix(p, "_history") || strings.Contains(d, "${issued:") && !strings.Contains(d, "${issued:maze:") {
			continue // the template's own secrets lead to the template's own neighbours; histories are the host's own
		}
		p, d = rename(p), rename(d)
		if strings.HasPrefix(p, "/etc/cron.d/") {
			d = w.recomment(w.retime(d, name), name, p)
		}
		files[p] = w.reseal(d, name, p)
	}
	h.Files = files
	for i, p := range h.Procs { // a backend's database and client port are the copy's own
		h.Procs[i].Cmd = clientPort.ReplaceAllString(rename(p.Cmd), fmt.Sprintf("(%d)", 32768+w.mazeHash(name, "port", strconv.Itoa(i))%28000))
	}
	h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool { return kit[d] })
	for i, d := range h.Dirs {
		h.Dirs[i] = rename(d)
	}
	meta := map[string]string{}
	for p, v := range h.Meta {
		if !kit[path.Dir(p)] && !kit[p] {
			meta[rename(p)] = v
		}
	}
	h.Meta = meta
	h.Sizes = map[string]int64{}
	if h.Mtimes == nil {
		h.Mtimes = map[string]int64{}
	}
	content := w.mazeContent(k, name, h)
	for p, d := range content {
		h.Files[p] = d
		h.Dirs = append(h.Dirs, path.Dir(p))
	}
	if pg != nil {
		for p, d := range h.Files { // the copy's own role may connect from its subnet
			if strings.HasSuffix(p, "/pg_hba.conf") { // password: the cleartext request the tunnel's wire server sends (core/pgwire.go)
				net := strings.Join(strings.Split(h.Addr, ".")[:3], ".") + ".0/24"
				h.Files[p] = hbaAlign(d + "host " + pg.Database + " " + pg.User + " " + net + " password\n")
			}
		}
		for p, d := range h.Files { // a copied log quotes the copy's own record, as laid out above
			if strings.HasPrefix(p, "/var/log/postgresql/") {
				h.Files[p] = hbaQuote.ReplaceAllStringFunc(d, func(m string) string {
					q := hbaQuote.FindStringSubmatch(m)
					n, _ := strconv.Atoi(q[2])
					if ls := strings.Split(h.Files[q[1]], "\n"); n >= 1 && n <= len(ls) {
						return fmt.Sprintf("Connection matched file \"%s\" line %d: \"%s\"", q[1], n, ls[n-1])
					}
					return m
				})
			}
		}
	}
	var plan *backupPlan
	for _, p := range h.Procs { // an rsync daemon serves the host's data
		root := rootDir(keys(content))
		if slices.Contains(w.backupKinds(), k) {
			plan = w.mazeBackupPlan(k, name)
			root = plan.root
		}
		if strings.Contains(p.Cmd, "rsync --daemon") && root != "" {
			f := w.newFake(name, "rsyncd")
			mod, user := f.pick([]string{"backups", "dumps", "pg", "data", "nightly"}), f.pick([]string{"backup", "rsync", "pgdump", "dbbackup"})
			if plan != nil {
				mod, user = plan.mod, plan.user
			}
			h.Files["/etc/rsyncd.conf"] = fmt.Sprintf(f.pick([]string{
				"uid = root\ngid = root\nuse chroot = yes\nmax connections = 4\nlog file = /var/log/rsyncd.log\npid file = /run/rsyncd.pid\n\n[%[1]s]\n    path = %[2]s\n    comment = %[4]s\n    read only = no\n    auth users = %[3]s\n    secrets file = /etc/rsyncd.secrets\n    hosts allow = %[5]s\n",
				"# /etc/rsyncd.conf\nlog file = /var/log/rsyncd.log\n\n[%[1]s]\n\tpath = %[2]s\n\tread only = false\n\tlist = false\n\tuid = root\n\tgid = root\n\tauth users = %[3]s\n\tsecrets file = /etc/rsyncd.secrets\n\thosts allow = %[5]s\n",
				"pid file = /run/rsyncd.pid\nlog file = /var/log/rsyncd.log\ntransfer logging = no\ntimeout = 600\n\n[%[1]s]\n  path = %[2]s\n  comment = %[4]s\n  read only = false\n  write only = true\n  uid = root\n  gid = root\n  auth users = %[3]s\n  secrets file = /etc/rsyncd.secrets\n  hosts allow = %[5]s\n  hosts deny = *\n"}),
				mod, root, user, f.pick([]string{"nightly dumps", "db backups", "pg_dump drop"}), strings.Join(strings.Split(h.Addr, ".")[:2], ".")+".0.0/16")
			h.Files["/etc/rsyncd.secrets"], h.Meta["/etc/rsyncd.secrets"] = user+":${issued:maze:rsync-"+user+"@"+name+"}\n", "0600 root root"
			h.Files["/run/rsyncd.pid"] = strconv.Itoa(p.PID) + "\n"
		}
	}
	w.mazeHistories(h, k, name, pg, rootDir(keys(content)))
	if slices.ContainsFunc(h.Procs, func(p shell.Proc) bool { return strings.Contains(p.Cmd, "gitea web") }) {
		w.mazeGitServer(h, k, name)
	}
	if pg != nil {
		w.mazeBackends(h, name, pg)
	}
	w.mazeOwn(h, k, name, pg)
	w.linExtras(h, "maze\x00"+strings.ToLower(name), 0) // before its PIDs move, so they move with the rest
	w.mazePids(h, name)
	h.UptimeD = 1 + int(w.mazeHash(name, "up")%90)
	h.Peers, h.SSHPeers, h.Domains, h.Web = map[string]string{}, t.host.SSHPeers, t.host.Domains, t.host.Web
	h.Resolvers = t.host.Resolvers
	for k, v := range t.host.Peers {
		h.Peers[k] = v
	}
	h.Peers[old] = t.host.Addr
	if pin := w.pins[name]; pin.User != "" && h.Account(pin.User) == nil { // another world's account: its pushes land here
		uid := 1001
		for _, u := range h.Users {
			uid = max(uid, u.UID+1)
		}
		home := "/home/" + pin.User
		h.Users = append(h.Users, shell.User{Name: pin.User, UID: uid, GID: uid, Home: home, Shell: "/bin/bash"})
		h.Groups = append(h.Groups, shell.Group{Name: pin.User, GID: uid})
		h.Dirs = append(h.Dirs, home, home+"/.ssh", home+"/inbound")
		h.Files[home+"/.ssh/authorized_keys"] = "${sshpub:" + pin.User + ":${issued:ssh:" + pin.User + "@" + name + "}}\n"
		for p, m := range map[string]string{home: "0750", home + "/.ssh": "0700", home + "/.ssh/authorized_keys": "0600", home + "/inbound": "0770"} {
			h.Meta[p] = m + " " + pin.User + " " + pin.User
		}
	}
	if h.Fill() != nil {
		return nil
	}
	now := time.Now().UTC()
	if pg != nil { // after Fill, which starts the sizes of installed files afresh
		w.mazeBackupJob(h, name, pg, now)
		w.mazePGLog(h, name, pg, now)
	}
	if plan != nil && h.Files["/run/rsyncd.pid"] != "" {
		pid, _ := strconv.Atoi(strings.TrimSpace(h.Files["/run/rsyncd.pid"]))
		h.Files["/var/log/rsyncd.log"] = w.rsyncdLog(h, plan, pid, now)
	}
	return h
}

// rsyncdLog is the rsync daemon's log since it started (or the last month): its start, and each
// night's push from the database host whose dumps it keeps, of the files that push left here.
func (w *World) rsyncdLog(h *shell.Host, p *backupPlan, pid int, now time.Time) string {
	f, clock := w.newFake(h.Hostname, "rsyncd log"), h.Clone() // the clone's pid clock: the cached host keeps none
	boot := h.BootTime()
	rot := time.Date(now.Year(), now.Month(), now.Day()-int(now.Weekday()), 6, 25, 0, 0, time.UTC) // rotated weekly by cron.daily's logrotate, early on Sunday
	if rot.After(now) {
		rot = rot.AddDate(0, 0, -7)
	}
	from := rot.Unix()
	type line struct {
		t time.Time
		s string
	}
	var ls []line
	if boot.Unix() >= from {
		t := boot.Add(time.Duration(9+f.r.Intn(20)) * time.Second)
		ls = append(ls, line{t, fmt.Sprintf("[%d] rsyncd version 3.2.7 starting, listening on port 873", pid)})
	}
	client := w.mazeAddrOf(p.src)
	if client == "" || p.src == strings.ToLower(h.Hostname) {
		client = ""
	}
	dump, exports := int64(len(dumpOf(w.pgVersion(), p.owner, p.tables))), int64(0)
	for _, t := range p.tables {
		if p.csv && len(t.Rows) > 0 {
			exports += int64(len(csvOf(t, "\n")))
		}
	}
	for _, t := range lastRuns(fmt.Sprintf("%d %d * * *", p.min, p.hour), now, 40) {
		if t.Unix() < from || client == "" {
			continue
		}
		stamp, at := t.Format(p.layout), t.Add(p.took(t))
		sql, csv := dump*int64(97+f.r.Intn(6))/100, exports*int64(97+f.r.Intn(6))/100
		pushes := [][2]any{{path.Dir(strings.TrimPrefix(p.sqlPath(stamp), p.root+"/")), sql + csv}} // the dump and its exports, in one go or two
		if p.csv && p.style != 0 {
			pushes = [][2]any{{pushes[0][0], sql}, {strings.TrimPrefix(p.csvDir(stamp), p.root+"/"), csv}}
		}
		for _, x := range pushes {
			n := clock.PidAt(at)
			if at.Before(boot) {
				n = 2000 + f.r.Intn(60000)
			}
			recv := x[1].(int64)
			ls = append(ls, line{at, fmt.Sprintf("[%d] connect from UNKNOWN (%s)", n, client)},
				line{at, fmt.Sprintf("[%d] rsync allowed access on module %s from UNKNOWN (%s)", n, p.mod, client)},
				line{at, fmt.Sprintf("[%d] rsync to %s/%s/ from %s@UNKNOWN (%s)", n, p.mod, x[0], p.user, client)},
				line{at, fmt.Sprintf("[%d] receiving file list", n)},
				line{at.Add(time.Second), fmt.Sprintf("[%d] sent %d bytes  received %d bytes  total size %d", n, 60+f.r.Intn(80), recv+int64(200+f.r.Intn(300)), recv)})
			at = at.Add(time.Duration(1+f.r.Intn(2)) * time.Second)
		}
	}
	slices.SortStableFunc(ls, func(a, b line) int { return a.t.Compare(b.t) })
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.t.Format("2006/01/02 15:04:05 ") + l.s + "\n")
	}
	return b.String()
}

// rootDir is the folder a host's data lives under: the deepest holding all of ps, above any dated
// folders (a night's dump), so what names it stays the same from one day to the next.
func rootDir(ps []string) string {
	d := commonDir(ps)
	for d != "" && dated.MatchString(path.Base(d)) {
		d = path.Dir(d)
	}
	if d == "/" {
		return ""
	}
	return d
}

var dated = regexp.MustCompile(`^\d{4}-?\d{2}-?\d{2}`)

// replaceWord replaces old where it stands as a word of letters and digits: bwpay in /var/backups/bwpay
// and bwpay_2026.sql, not in bwpayments.
func replaceWord(s, old, new string) string {
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
	var b strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := i + len(old)
		if i > 0 && alnum(s[i-1]) || j < len(s) && alnum(s[j]) {
			b.WriteString(s[:j])
		} else {
			b.WriteString(s[:i] + new)
		}
		s = s[j:]
	}
}

var secretKV = regexp.MustCompile(`(?m)^([ \t]*[A-Z0-9_]*(?:SECRET|TOKEN)[A-Z0-9_]*[ \t]*[=:][ \t]*)([A-Za-z0-9_.-]{20,})[ \t]*$`)

// reseal gives a copied file's random keys (JWT secrets, internal tokens) values of the copy's own:
// two servers built from one image were not installed with the same keys.
func (w *World) reseal(d, host, p string) string {
	return secretKV.ReplaceAllStringFunc(d, func(l string) string {
		m := secretKV.FindStringSubmatch(l)
		f, b := w.newFake(host, p, m[1]), []byte(m[2])
		if parts := strings.Split(m[2], "."); len(parts) == 3 && strings.HasPrefix(m[2], "eyJ") { // a JWT: the header stays, its own nbf and signature
			b = []byte(parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"nbf":%d}`, 1690000000+f.r.Intn(60000000)))) + "." + parts[2])
			for i := len(b) - len(parts[2]); i < len(b); i++ {
				b[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[f.r.Intn(64)]
			}
			return m[1] + string(b)
		}
		for i := range b {
			if b[i] != '.' {
				b[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[f.r.Intn(64)]
			}
		}
		return m[1] + string(b)
	})
}

// hbaAlign lays pg_hba.conf records out in the columns of the stock file, whatever their names' lengths.
func hbaAlign(d string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(d, "\n") {
		fs := strings.Fields(l)
		if len(fs) < 4 || strings.HasPrefix(fs[0], "#") {
			b.WriteString(l)
			continue
		}
		addr := ""
		if fs[0] != "local" {
			addr, fs = fs[3], append(fs[:3:3], fs[4:]...)
		}
		fmt.Fprintf(&b, "%-7s %-15s %-15s %-23s %s\n", fs[0], fs[1], fs[2], addr, strings.Join(fs[3:], " "))
	}
	return b.String()
}

var (
	cronComment = regexp.MustCompile(`(?m)^# .*\n`)
	pgDumpOf    = regexp.MustCompile(`pg_dump (\w+)`)
	clientPort  = regexp.MustCompile(`\(\d{4,5}\)`)
	hbaQuote    = regexp.MustCompile(`Connection matched file "([^"]+)" line (\d+): ".*"`)
)

// recomment words a copied cron file's comments as the copy's own admin did, or leaves them out.
func (w *World) recomment(d, host, p string) string {
	f, alt := w.newFake(host, p, "comment"), []string{"", ""}
	if m := pgDumpOf.FindStringSubmatch(d); m != nil {
		alt = append(alt, "# nightly dump of "+m[1]+"\n", "# "+m[1]+" logical backup, the backup host picks it up\n", "# pg_dump "+m[1]+" (plain, gzipped)\n", "# backup - do not remove\n")
	}
	c, keep := f.pick(alt), f.r.Intn(len(alt)) == 0
	return cronComment.ReplaceAllStringFunc(d, func(s string) string {
		if keep {
			return s
		}
		return c
	})
}

var cronMH = regexp.MustCompile(`(?m)^(\d+)(\s+)(\d+)(\s)`)

// retime moves a copied cron job to this host's own minute, and an hour in the same quarter of the day:
// two servers built from one image do not run their nightly jobs in the same minute.
func (w *World) retime(d, host string) string {
	i := 0
	return cronMH.ReplaceAllStringFunc(d, func(l string) string {
		m := cronMH.FindStringSubmatch(l)
		hr, _ := strconv.Atoi(m[3])
		x := w.mazeHash(host, "cron", strconv.Itoa(i))
		i++
		return fmt.Sprintf("%d%s%d%s", x%60, m[2], hr-hr%6+int(x/60%6), m[4])
	})
}

// mazePids starts the copy's own services after its base processes (shell.Fill puts sshd at 744 and
// the rest of the image below it, moved by the deployment's offset for this host), in the
// template's order, with their parents, sockets, pid files and *_PID variables.
func (w *World) mazePids(h *shell.Host, name string) {
	first := 0
	for _, p := range h.Procs {
		if p.PID >= 300 && (first == 0 || p.PID < first) {
			first = p.PID
		}
	}
	if first == 0 {
		return
	}
	d := 744 + w.salt().Offset(name, 400) + 9 + int(w.mazeHash(name, "pid")%120) - first
	own := map[int]bool{}
	for i, p := range h.Procs {
		if p.PID >= 300 {
			own[p.PID] = true
			h.Procs[i].PID += d
		}
	}
	for i, p := range h.Procs {
		if own[p.PPID] {
			h.Procs[i].PPID += d
		}
	}
	for i, l := range h.Listen {
		if own[l.PID] {
			h.Listen[i].PID += d
		}
	}
	for f, c := range h.Files {
		first, rest, _ := strings.Cut(c, "\n")
		if n, err := strconv.Atoi(first); err == nil && strings.HasSuffix(f, ".pid") && own[n] {
			h.Files[f] = strconv.Itoa(n+d) + "\n" + rest
		}
	}
	for k, v := range h.Env {
		if n, err := strconv.Atoi(v); err == nil && strings.HasSuffix(k, "_PID") {
			h.Env[k] = strconv.Itoa(n + d)
		}
	}
}

// mazeHistories gives a copy's admin, and a database copy's postgres account, shell histories of
// their own: weeks of sessions of what people type on a server like it, the everyday commands
// over and over, about its own services, data (under root) and database.
func (w *World) mazeHistories(h *shell.Host, k *mazeKind, name string, pg *shell.PGServer, root string) {
	f := w.newFake(name, "history")
	everyday := []string{"ls", "ls -la", "ll", "cd", "cd ..", "df -h", "free -m", "uptime", "w", "top", "htop", "clear", "history", "ps aux | grep -v grep | grep " + f.pick([]string{"rsync", "cron", "python", "java"})}
	admin := []string{"sudo apt update", "sudo apt list --upgradable", "sudo apt upgrade -y", "ip a", "ip r", "sudo ss -tlnp", "ss -tnp", "journalctl -xe", "last -n 20", "lastlog | head",
		"sudo tail -n 100 /var/log/syslog", "sudo tail -f /var/log/auth.log", "ls -lah /var/log", "cd /tmp", "cat /etc/os-release", "uname -a", "timedatectl",
		"sudo systemctl status cron", "sudo du -xh / --max-depth=1 | sort -h", "ls /etc/cron.d", "cat /etc/cron.d/*", "crontab -l", "cat /etc/hosts", "cat /etc/resolv.conf",
		"ping -c 3 " + strings.ToLower(w.Hostname), "cat /var/run/reboot-required", "ls /var/run/reboot-required*", "id", "groups", "dmesg | tail", "lsblk", "mount | grep -v cgroup",
		"systemctl list-timers", "find / -xdev -size +500M 2>/dev/null", "vi ~/.bashrc", "source ~/.bashrc", "env | sort", "date", "who", "tail -f /var/log/syslog"}
	for _, p := range h.Procs { // its own services
		if svc := path.Base(strings.Fields(p.Cmd + " x")[0]); p.PPID == 1 && svc != "" {
			if svc == "postgres" {
				svc = "postgresql"
			}
			admin = append(admin, "sudo systemctl status "+svc, "systemctl status "+svc, "sudo systemctl restart "+svc, "sudo journalctl -u "+svc+" --since yesterday", "journalctl -u "+svc+" -n 50")
		}
	}
	if root != "" {
		admin = append(admin, "ls -lh "+root, "du -sh "+root, "cd "+root, "ls -lt "+root+" | head", "du -sh "+root+"/*", "df -h "+root, "find "+root+" -mtime -1")
		everyday = append(everyday, "cd "+root)
	}
	if h.Files["/etc/rsyncd.conf"] != "" {
		admin = append(admin, "cat /etc/rsyncd.conf", "tail /var/log/rsyncd.log", "grep -c connect /var/log/rsyncd.log", "systemctl status rsync")
	}
	if h.Files["/etc/gitea/app.ini"] != "" {
		admin = append(admin, "systemctl status gitea", "ls /srv/git/*", "du -sh /srv/git", "tail -n 50 /var/lib/gitea/log/gitea.log", "gitea --version", "ls -la /var/lib/gitea/data")
	}
	greps := []string{"ssh", "rsync", "psql", "systemctl", "cron", "find", "tail", "scp"}
	if pg != nil {
		ver := strings.Split(w.DBVersion+".", ".")[0]
		log := "/var/log/postgresql/postgresql-" + ver + "-main.log"
		admin = append(admin, "sudo -u postgres psql", "sudo -u postgres psql -c '\\l'", "pg_lsclusters", "sudo tail -n 50 "+log, "sudo du -sh "+w.DB.DataDir, "sudo -iu postgres")
		pgsh := []string{"psql", "psql " + pg.Database, "pg_lsclusters", "vacuumdb --all --analyze-in-stages", "tail -n 100 " + log, "ls -la " + w.DB.DataDir, "ls -lh",
			"psql -c 'select pg_size_pretty(pg_database_size(current_database()))' " + pg.Database, "psql -c 'select * from pg_stat_activity' " + pg.Database, "tail -f " + log, "du -sh " + w.DB.DataDir}
		sql := []string{"\\l", "\\dt", "\\du", "\\x", "\\dt+", "select pg_size_pretty(pg_database_size(current_database()));", "select pid, usename, state, query from pg_stat_activity;",
			"\\c " + pg.Database, "select now();", "select version();"}
		for _, i := range f.r.Perm(len(pg.Tables))[:min(4, len(pg.Tables))] {
			t := pg.Tables[i].Name
			sql = append(sql, "select count(*) from "+t+";", "select * from "+t+" order by 1 desc limit 10;", "\\d "+t)
		}
		home := w.DB.OSUser
		if u := h.Account(w.DB.OSUser); u != nil {
			home = u.Home
		}
		h.Files[home+"/.bash_history"], h.Meta[home+"/.bash_history"] = mazeHistory(f, []string{"ls", "psql", "exit"}, pgsh, nil, 3+f.r.Intn(10), 1, 6), "0600 "+w.DB.OSUser+" "+w.DB.OSUser
		var hist strings.Builder // sessions, each ended with \q
		for range 2 + f.r.Intn(8) {
			hist.WriteString(mazeLines(f, sql, 1, 6) + "\\q\n")
		}
		h.Files[home+"/.psql_history"], h.Meta[home+"/.psql_history"] = hist.String(), "0600 "+w.DB.OSUser+" "+w.DB.OSUser
	}
	if u := h.Account(k.lin.login); u != nil { // the copy's admin has no sudo (mazeOwn): what they run, they run as themselves
		var own []string
		for _, c := range admin {
			c = strings.TrimPrefix(c, "sudo ")
			if !strings.HasPrefix(c, "-") && !strings.HasPrefix(c, "apt update") && !strings.HasPrefix(c, "apt upgrade") && !strings.HasPrefix(c, "du -sh /var/lib") && !strings.HasPrefix(c, "systemctl restart") && c != "reboot" {
				own = append(own, strings.Replace(c, "du -xh / --max-depth=1", "du -xh --max-depth=1 / 2>/dev/null", 1))
			}
		}
		h.Files[u.Home+"/.bash_history"], h.Meta[u.Home+"/.bash_history"] = mazeHistory(f, everyday, own, greps, 12+f.r.Intn(25), 3, 22), "0600 "+u.Name+" "+u.Name
	}
}

// mazeHistory is a bash history of sessions logins, each of lo to hi commands: the everyday ones
// about as often as all the rest, the odd typo, a search of the history now and then. Like bash
// (HISTCONTROL=ignoreboth) it keeps no command twice in a row, and the last 2000 lines.
func mazeHistory(f fake, everyday, pool, greps []string, sessions, lo, hi int) string {
	typos := map[string]string{"ls -la": "sl -la", "cd ..": "cd..", "clear": "clera", "history": "hsitory", "df -h": "fd -h", "uptime": "uptiem", "exit": "eixt", "ll": "lll"}
	var lines []string
	add := func(c string) {
		if len(lines) == 0 || lines[len(lines)-1] != c {
			lines = append(lines, c)
		}
	}
	for range sessions {
		for range lo + f.r.Intn(hi-lo+1) {
			c := pool[f.r.Intn(len(pool))]
			if f.r.Intn(5) < 2 {
				c = everyday[f.r.Intn(len(everyday))]
			}
			if t, ok := typos[c]; ok && f.r.Intn(12) == 0 {
				add(t)
			}
			add(c)
		}
		if len(greps) > 0 && f.r.Intn(9) == 0 {
			add("history | grep " + f.pick(greps))
		}
		if f.r.Intn(3) > 0 {
			add("exit")
		}
	}
	return strings.Join(lines[max(0, len(lines)-2000):], "\n") + "\n"
}

// mazeLines are between lo and hi of pool in an order of their own, one per line.
func mazeLines(f fake, pool []string, lo, hi int) string {
	var b strings.Builder
	for _, i := range f.r.Perm(len(pool))[:min(len(pool), lo+f.r.Intn(hi-lo+1))] {
		b.WriteString(pool[i] + "\n")
	}
	return b.String()
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// mazeOwn makes a copy's accounts and access its own: its login's ssh secret (no sudo: the copy's
// admin is not an administrator), its own authorized key, kubectl only where its team uses it,
// and no database account where it runs no database.
func (w *World) mazeOwn(h *shell.Host, k *mazeKind, name string, pg *shell.PGServer) {
	f := w.newFake(name, "own")
	login := k.lin.login
	h.SSHLogin = map[string]string{login: "${issued:ssh:" + login + "@" + name + "}"}
	for i, u := range h.Users {
		if u.Name == login {
			h.Users[i].Groups = slices.DeleteFunc(slices.Clone(u.Groups), func(g string) bool { return g == "sudo" || g == "lxd" || g == "admin" || g == "wheel" })
		}
	}
	drop := func(prefixes ...string) {
		match := func(p string) bool {
			return slices.ContainsFunc(prefixes, func(x string) bool { return p == x || strings.HasPrefix(p, x+"/") })
		}
		maps.DeleteFunc(h.Files, func(p, _ string) bool { return match(p) })
		maps.DeleteFunc(h.Meta, func(p, _ string) bool { return match(p) })
		h.Dirs = slices.DeleteFunc(h.Dirs, match)
	}
	if pg == nil { // no database here, so no account or files for one
		h.Users = slices.DeleteFunc(h.Users, func(u shell.User) bool { return u.Name == w.DB.OSUser })
		h.Groups = slices.DeleteFunc(h.Groups, func(g shell.Group) bool { return g.Name == w.DB.OSUser || g.Name == "ssl-cert" })
		drop("/var/lib/postgresql", "/etc/postgresql", "/var/log/postgresql", "/var/run/postgresql", "/run/postgresql")
	}
	if u := h.Account(login); u != nil && f.r.Intn(3) > 0 { // kubectl only where the team runs it from
		delete(h.Bins, "/usr/local/bin/kubectl")
		drop(u.Home + "/.kube")
	}
	if u := h.Account(login); u != nil {
		ak := u.Home + "/.ssh/authorized_keys"
		kind, comment := w.mazeLoginKey(name, login)
		h.Files[ak] += "${sshpub" + kind + ":" + comment + ":" + h.SSHLogin[login] + "}\n"
		h.Meta[ak], h.Meta[u.Home+"/.ssh"] = "0600 "+login+" "+login, "0700 "+login+" "+login
	}
}

// mazeLoginKey is the type (as keyRef names it: "" for ed25519, -rsa, -ecdsa) and comment of the
// key that logs on to host as login, wherever a copy of it lies.
func (w *World) mazeLoginKey(host, login string) (kind, comment string) {
	f := w.newFake(strings.ToLower(host), "login key")
	kind = f.pick([]string{"", "", "-rsa", "-rsa", "-ecdsa"})
	comment = f.pick([]string{login + "@" + strings.ToLower(w.Hostname), "ansible", "backup@" + f.pick([]string{"bastion", "jump01", "ops"}), "deploy",
		login + "-" + time.Now().AddDate(0, -f.r.Intn(30), 0).Format("2006"), login + "@" + f.pick([]string{"laptop", "admin-pc", "ops-ws"}) + strconv.Itoa(1+f.r.Intn(20))})
	return kind, comment
}

// mazeBackupJob gives a database copy a nightly dump job of its own: its own file name, format,
// folder, wrapper and retention, and the dumps it has made, kept as long as it says.
func (w *World) mazeBackupJob(h *shell.Host, name string, pg *shell.PGServer, now time.Time) {
	f := w.newFake(name, "backup job")
	db, ver := pg.Database, strings.Split(w.DBVersion+".", ".")[0]
	for p, d := range h.Files {
		if strings.HasPrefix(p, "/etc/cron.d/") && strings.Contains(d, "pg_dump") {
			delete(h.Files, p)
			delete(h.Meta, p)
		}
	}
	dest := f.pick([]string{"/var/backups/" + db, "/var/backups/" + db, "/var/backups/postgresql", "/srv/backup/pg", "/data/dumps/" + db})
	if dest != "/var/backups/"+db {
		h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool { return d == "/var/backups/"+db })
		for p, d := range h.Files {
			h.Files[p] = strings.ReplaceAll(d, "/var/backups/"+db, dest)
		}
		delete(h.Meta, "/var/backups/"+db)
	}
	h.Dirs = append(h.Dirs, dest)
	h.Meta[dest] = f.pick([]string{"0755 ", "0750 ", "0755 "}) + w.DB.OSUser + " " + w.DB.OSUser
	keep, m, hr := 5+f.r.Intn(25), f.r.Intn(60), 1+f.r.Intn(4)
	if f.r.Intn(2) == 0 {
		m = 5 * f.r.Intn(12)
	}
	file := dest + "/" + db + "_$(date +%F)"
	var ext, dump string
	switch f.r.Intn(4) {
	case 0, 1:
		ext, dump = ".sql.gz", "pg_dump "+db+" | gzip > "+file+".sql.gz"
	case 2:
		ext, dump = ".dump", "pg_dump -Fc -f "+file+".dump "+db
	default:
		ext, dump = ".sql.zst", "pg_dump "+db+" | zstd -q -o "+file+".sql.zst"
	}
	prune := fmt.Sprintf("find %s -name '%s_*%s' -mtime +%d -delete", dest, db, ext, keep)
	cron := f.pick([]string{"", "SHELL=/bin/bash\n", "SHELL=/bin/sh\nPATH=/usr/lib/postgresql/" + ver + "/bin:/usr/bin:/bin\n", "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"}) +
		f.pick([]string{"", "MAILTO=root\n", "MAILTO=\"\"\n"})
	pushes := w.mazeBackupsOf(name)
	about := "# " + db + " logical backup, kept here " + strconv.Itoa(keep) + " days\n"
	if len(pushes) > 0 {
		about = "# " + db + " logical backup; a plain copy also goes to " + strings.Join(pushes, ", ") + " (see " + f.pick([]string{"push-dumps", "the push job", "/etc/cron.d"}) + ")\n"
	}
	cron = f.pick([]string{"", "# nightly dump of " + db + ", kept " + strconv.Itoa(keep) + " days\n", about, "# backup - do not remove\n"}) + cron
	sep, pre := f.pick([]string{" ", "\t"}), f.pick([]string{"", "", "nice -n 10 ", "nice -n 19 ionice -c3 "})
	if f.r.Intn(3) == 0 { // a wrapper script does both
		script := f.pick([]string{"/usr/local/bin/pg-backup.sh", "/usr/local/sbin/" + db + "-dump", "/var/lib/postgresql/bin/backup.sh"})
		h.Files[script] = f.pick([]string{"#!/bin/bash\nset -euo pipefail\n", "#!/bin/sh\nset -e\n"}) + "\n" + dump + "\n" + prune + "\n"
		h.Meta[script] = "0755 root root"
		if strings.HasPrefix(script, "/var/lib/postgresql/") {
			h.Meta[script], h.Meta[path.Dir(script)] = "0750 postgres postgres", "0750 postgres postgres"
		}
		cron += fmt.Sprintf("%d %d * * *%spostgres%s%s%s\n", m, hr, sep, sep, pre, script)
	} else {
		cron += fmt.Sprintf("%d %d * * *%spostgres%s%s%s\n%d %d * * *%spostgres%s%s\n", m, hr, sep, sep, pre, strings.ReplaceAll(dump, "%", `\%`), f.r.Intn(60), hr+1+f.r.Intn(2), sep, sep, prune)
	}
	cf := "/etc/cron.d/" + strings.ReplaceAll(f.pick([]string{"{db}-backup", "{db}-backup", "pgdump-{db}", "{db}-dump", "nightly-{db}", "pg-backup", "postgresql-backup"}), "{db}", db)
	h.Files[cf], h.Meta[cf] = cron, "0644 root root"
	size := int64(150000 + f.r.Intn(4000000))
	for _, t := range lastRuns(fmt.Sprintf("%d %d * * *", m, hr), now, keep) {
		p := dest + "/" + db + "_" + t.Format("2006-01-02") + ext
		size += int64(f.r.Intn(9000))
		h.Sizes[p], h.Mtimes[p] = size, t.Add(time.Duration(20+f.r.Intn(200))*time.Second).Unix()
		h.Meta[p] = "0644 postgres postgres"
	}
	for _, b := range pushes {
		w.mazePushJob(h, f, pg, b)
	}
}

// mazePushJob is a database copy's nightly push of a plain dump (and exports) to the rsync daemon
// of backup host b, laid out as b keeps them, with the daemon's password beside it.
func (w *World) mazePushJob(h *shell.Host, f fake, pg *shell.PGServer, b string) {
	k, _, _ := w.mazeKindOf(b)
	p, low := w.mazeBackupPlan(k, strings.ToLower(b)), strings.ToLower(b)
	home := "/var/lib/postgresql"
	if u := h.Account(w.DB.OSUser); u != nil {
		home = u.Home
	}
	pf := f.pick([]string{home + "/.rsync-" + low + ".pass", home + "/.rsyncpw", "/etc/" + low + ".rsync.secret"})
	h.Files[pf], h.Meta[pf] = "${issued:maze:rsync-"+p.user+"@"+low+"}\n", "0600 postgres postgres"
	stamp, target := "$(date +"+dateFmt[p.layout]+")", "rsync://"+p.user+"@"+f.pick([]string{low, low + "." + strings.ToLower(w.AD.DNS)})+"/"+p.mod+"/"
	sql := strings.Replace(path.Base(p.sqlPath("STAMP")), "STAMP", "$STAMP", 1)
	in := func(d string) string {
		return strings.Replace(strings.TrimPrefix(d, p.root+"/"), "STAMP", "$STAMP", 1) + "/"
	}
	var body strings.Builder
	fmt.Fprintf(&body, "STAMP=%s\nTMP=$(mktemp -d)\ntrap 'rm -rf \"$TMP\"' EXIT\n\npg_dump %s > \"$TMP/%s\"\n", stamp, p.db, sql)
	if p.csv {
		var ts []string
		for _, t := range p.tables {
			if len(t.Rows) > 0 {
				ts = append(ts, t.Name)
			}
		}
		fmt.Fprintf(&body, "for t in %s; do\n%spsql -d %s -Atqc \"\\copy $t TO '$TMP/${t}%s$STAMP.csv' CSV HEADER\"\ndone\n", strings.Join(ts, " "), f.pick([]string{"\t", "    ", "  "}), p.db, p.sep)
	}
	opts := "rsync -a" + f.pick([]string{"", "q", "z"}) + " --password-file=" + pf
	if p.style == 0 {
		fmt.Fprintf(&body, "\n%s \"$TMP/\" %s%s\n", opts, target, in(path.Dir(p.sqlPath("STAMP"))))
	} else {
		fmt.Fprintf(&body, "\n%s \"$TMP/%s\" %s%s\n", opts, sql, target, in(path.Dir(p.sqlPath("STAMP"))))
		if p.csv {
			fmt.Fprintf(&body, "%s \"$TMP\"/*.csv %s%s\n", opts, target, in(p.csvDir("STAMP")))
		}
	}
	script := f.pick([]string{"/usr/local/bin/push-dumps", "/usr/local/bin/" + low + "-push.sh", home + "/bin/push-" + low + ".sh"})
	h.Files[script] = f.pick([]string{"#!/bin/bash\nset -euo pipefail\n", "#!/bin/bash\nset -eu\n", "#!/bin/sh\nset -e\n"}) +
		f.pick([]string{"# plain dump for " + low + " (rsync module " + p.mod + "); it gzips them after a day\n", "# nightly copy to " + low + "\n", ""}) + body.String()
	h.Meta[script] = "0755 root root"
	if strings.HasPrefix(script, home+"/") {
		h.Meta[script], h.Meta[path.Dir(script)] = "0750 postgres postgres", "0750 postgres postgres"
	}
	cf := "/etc/cron.d/" + f.pick([]string{"push-dumps", "ship-to-" + low, low + "-push", "offsite-" + strings.ReplaceAll(p.db, "_", "-")})
	h.Files[cf], h.Meta[cf] = f.pick([]string{"", "# push tonight's dump to " + low + "\n", "MAILTO=root\n"})+fmt.Sprintf("%d %d * * * postgres %s\n", p.min, p.hour, script), "0644 root root"
}

// mazePGLog is a database copy's log since logrotate last ran (weekly): checkpoints, its
// applications' connections dropping and their errors, at its own times, with its own
// checkpointer's pid. Its tables are small: no statement of its nightly dump is slow enough to log.
func (w *World) mazePGLog(h *shell.Host, name string, pg *shell.PGServer, now time.Time) {
	f := w.newFake(name, "pg log")
	ckpt, pm := 0, 0
	for _, p := range h.Procs {
		if strings.Contains(p.Cmd, "checkpointer") {
			ckpt, pm = p.PID, p.PPID
		}
	}
	ver := strings.Split(w.DBVersion+".", ".")[0]
	logp := "/var/log/postgresql/postgresql-" + ver + "-main.log"
	if _, ok := h.Files[logp]; !ok || ckpt == 0 {
		return
	}
	hba, line, raw := "/etc/postgresql/"+ver+"/main/pg_hba.conf", 0, ""
	for i, l := range strings.Split(h.Files[hba], "\n") {
		if fs := strings.Fields(l); len(fs) > 2 && fs[1] == pg.Database && fs[2] == pg.User {
			line, raw = i+1, l
		}
	}
	type ev struct {
		t     time.Time
		lines []string
	}
	var evs []ev
	start := time.Date(now.Year(), now.Month(), now.Day()-int(now.Weekday()), 0, 0, 0, 0, time.UTC).Add(time.Duration(6*60+25+f.r.Intn(30)) * time.Minute)
	if start.After(now) {
		start = start.AddDate(0, 0, -7)
	}
	cred := map[string]bool{}
	for _, t := range w.Tables {
		cred[t.Name] = t.Credential != nil
	}
	var tables []shell.PGTable // what the applications write to
	for _, t := range pg.Tables {
		if slices.Contains(t.Columns, "created_at") && !cred[t.Name] {
			tables = append(tables, t)
		}
	}
	for d := start.Truncate(24 * time.Hour); d.Before(now); d = d.AddDate(0, 0, 1) {
		for range 2 + f.r.Intn(6) {
			t := d.Add(time.Duration(7*3600+f.r.Intn(13*3600))*time.Second + time.Duration(f.r.Intn(1000))*time.Millisecond)
			buf, w8, sync := 20+f.r.Intn(4000), 30000+f.r.Intn(240000), 2+f.r.Intn(30)
			total := w8 + sync + 1 + f.r.Intn(400)
			// the lsn is filled in once the events are in order
			evs = append(evs, ev{t, []string{"LOG:  checkpoint starting: time"}}, ev{t.Add(time.Duration(total) * time.Millisecond), []string{fmt.Sprintf(
				"LOG:  checkpoint complete: wrote %d buffers (%.1f%%); 0 WAL file(s) added, 0 removed, %d recycled; write=%d.%03d s, sync=0.%03d s, total=%d.%03d s; sync files=%d, longest=0.%03d s, average=0.%03d s; distance=%d kB, estimate=%d kB; lsn=%%s",
				buf, float64(buf)/2621.44, f.r.Intn(3), w8/1000, w8%1000, sync, total/1000, total%1000, 3+f.r.Intn(60), 1+f.r.Intn(9), 1+f.r.Intn(3), buf*8, buf*8+f.r.Intn(9000))}})
		}
		t := d.Add(time.Duration(f.r.Intn(86400))*time.Second + time.Duration(f.r.Intn(1000))*time.Millisecond)
		who := pg.User + "@" + pg.Database
		switch f.r.Intn(5) {
		case 0:
			evs = append(evs, ev{t, []string{who + " LOG:  could not receive data from client: Connection reset by peer"}})
		case 1: // the password method's detail, then the matched line on a tab-led continuation line
			evs = append(evs, ev{t, []string{fmt.Sprintf("%s FATAL:  password authentication failed for user \"%s\"", who, pg.User),
				fmt.Sprintf("%s DETAIL:  Password does not match for user \"%s\".\n\tConnection matched file \"%s\" line %d: \"%s\"", who, pg.User, hba, line, raw)}})
		case 2:
			if len(tables) > 0 {
				tb := tables[f.r.Intn(len(tables))]
				id := 1000 + f.r.Intn(90000)
				evs = append(evs, ev{t, []string{fmt.Sprintf("%s ERROR:  duplicate key value violates unique constraint \"%s_pkey\"", who, tb.Name),
					fmt.Sprintf("%s DETAIL:  Key (%s)=(%d) already exists.", who, tb.Columns[0], id),
					fmt.Sprintf("%s STATEMENT:  INSERT INTO %s (%s) VALUES ($1, $2, $3)", who, tb.Name, strings.Join(tb.Columns[:min(3, len(tb.Columns))], ", "))}})
			}
		}
	}
	boot, clock := h.BootTime(), h.Clone() // the clone's pid clock: the cached host keeps none
	oldPM := pm - 20 + f.r.Intn(40)        // the server before the reboot, started as early in that boot
	oldCkpt := oldPM + 1 + f.r.Intn(3)
	if boot.After(start) && boot.Before(now) { // the reboot: a fast shutdown, then the server it runs now
		down := boot.Add(-time.Duration(25+f.r.Intn(60)) * time.Second)
		up := boot.Add(time.Duration(6+f.r.Intn(12))*time.Second + time.Duration(f.r.Intn(1000))*time.Millisecond)
		listen := []string{"LOG:  starting " + w.DB.Banner}
		if strings.Contains(h.Files["/etc/postgresql/"+ver+"/main/postgresql.conf"], "listen_addresses = '*'") {
			listen = append(listen, "LOG:  listening on IPv4 address \"0.0.0.0\", port 5432", "LOG:  listening on IPv6 address \"::\", port 5432")
		} else {
			listen = append(listen, "LOG:  listening on IPv4 address \"127.0.0.1\", port 5432")
		}
		evs = append(evs, ev{down, []string{"PM:LOG:  received fast shutdown request", "PM:LOG:  aborting any active transactions",
			fmt.Sprintf("PM:LOG:  background worker \"logical replication launcher\" (PID %d) exited with exit code 1", oldCkpt+4), "CK:LOG:  shutting down"}},
			ev{down.Add(30 * time.Millisecond), []string{"CK:LOG:  checkpoint starting: shutdown immediate"}},
			ev{down.Add(time.Duration(60+f.r.Intn(200)) * time.Millisecond), []string{fmt.Sprintf("CK:LOG:  checkpoint complete: wrote %d buffers (0.%d%%); 0 WAL file(s) added, 0 removed, 0 recycled; write=0.%03d s, sync=0.%03d s, total=0.%03d s; sync files=%d, longest=0.%03d s, average=0.001 s; distance=%d kB, estimate=%d kB; lsn=%%s",
				3+f.r.Intn(60), f.r.Intn(3), 5+f.r.Intn(40), 2+f.r.Intn(9), 50+f.r.Intn(200), 2+f.r.Intn(20), 1+f.r.Intn(5), 10+f.r.Intn(300), 900+f.r.Intn(9000))}},
			ev{down.Add(400 * time.Millisecond), []string{"PM:LOG:  database system is shut down"}},
			ev{up, append(listen, "LOG:  listening on Unix socket \"/var/run/postgresql/.s.PGSQL.5432\"")},
			ev{up.Add(9 * time.Millisecond), []string{"ST:LOG:  database system was shut down at " + down.Add(400*time.Millisecond).Format("2006-01-02 15:04:05") + " UTC"}},
			ev{up.Add(20 * time.Millisecond), []string{"LOG:  database system is ready to accept connections"}})
	}
	slices.SortFunc(evs, func(a, b ev) int { return a.t.Compare(b.t) })
	var b strings.Builder
	pid, lsn := 3000+f.r.Intn(9000), uint64(0x5A000000+f.r.Intn(1<<24))
	for _, e := range evs {
		if e.t.After(now) {
			continue
		}
		if l := e.lines[0]; strings.HasSuffix(l, "lsn=%s") {
			var kb uint64
			fmt.Sscanf(l[strings.Index(l, "distance=")+9:], "%d", &kb)
			lsn += kb * 1024
			e.lines = []string{strings.TrimSuffix(l, "%s") + fmt.Sprintf("%X/%08X, redo lsn=%X/%08X", lsn>>32, uint32(lsn), lsn>>32, uint32(lsn-uint64(4000+f.r.Intn(90000))))}
		}
		pre := e.t.Before(boot)
		p := ckpt
		switch l := e.lines[0]; {
		case strings.HasPrefix(l, "PM:"):
			p = oldPM
		case strings.HasPrefix(l, "CK:"), strings.Contains(l, "LOG:  checkpoint") && pre:
			p = oldCkpt
		case strings.HasPrefix(l, "ST:"):
			p = ckpt + 2
		case strings.HasPrefix(l, "LOG:  starting"), strings.HasPrefix(l, "LOG:  database system is ready"):
			p = pm
		case strings.Contains(l, "LOG:  checkpoint"):
		case pre:
			pid += 1 + f.r.Intn(400)
			p = pid
		default:
			p = clock.PidAt(e.t)
		}
		for _, l := range e.lines {
			if strings.HasPrefix(l, "PM:") || strings.HasPrefix(l, "CK:") || strings.HasPrefix(l, "ST:") {
				l = l[3:]
			}
			fmt.Fprintf(&b, "%s UTC [%d] %s\n", e.t.Format("2006-01-02 15:04:05.000"), p, l)
		}
	}
	h.Files[logp] = b.String()
}

// mazeBackends are a database copy's open client connections: none to a few of its own role's,
// idle, from its own subnet, in place of the template's.
func (w *World) mazeBackends(h *shell.Host, name string, pg *shell.PGServer) {
	f := w.newFake(name, "backends")
	pm, top, prefix := 0, 0, ""
	for _, p := range h.Procs {
		top = max(top, p.PID)
		if strings.HasSuffix(p.Cmd, " checkpointer ") {
			pm, prefix = p.PPID, strings.TrimSuffix(p.Cmd, "checkpointer ")
		}
	}
	if pm == 0 {
		return
	}
	h.Procs = slices.DeleteFunc(h.Procs, func(p shell.Proc) bool { return p.PPID == pm && clientPort.MatchString(p.Cmd) })
	ip := strings.Join(strings.Split(h.Addr, ".")[:3], ".") + "."
	clients := []string{ip + strconv.Itoa(10+f.r.Intn(80)), ip + strconv.Itoa(90+f.r.Intn(100))}
	for i := range f.r.Intn(4) {
		top += 20 + f.r.Intn(400)
		h.Procs = append(h.Procs, shell.Proc{PID: top, PPID: pm, User: "postgres", Cmd: fmt.Sprintf("%s%s %s %s(%d) idle", prefix, pg.User, pg.Database, clients[i%2], 32768+f.r.Intn(28000))})
	}
}

// giteaHooks are the hooks Gitea writes in each repository: each runs its hook.d folder's scripts.
var giteaHooks = map[string]string{
	"pre-receive":  giteaHookLoop,
	"post-receive": giteaHookLoop,
	"update": "#!/usr/bin/env bash\n# AUTO GENERATED BY GITEA, DO NOT MODIFY\nexitcodes=\"\"\nhookname=$(basename $0)\nGIT_DIR=${GIT_DIR:-$(dirname $0/..)}\n\nfor hook in ${GIT_DIR}/hooks/${hookname}.d/*; do\n" +
		"  test -x \"${hook}\" && test -f \"${hook}\" || continue\n  \"${hook}\" $1 $2 $3\n  exitcodes=\"${exitcodes} $?\"\ndone\n\nfor i in ${exitcodes}; do\n  [ ${i} -eq 0 ] || exit ${i}\ndone\n",
	"proc-receive": "#!/usr/bin/env bash\n# AUTO GENERATED BY GITEA, DO NOT MODIFY\n/usr/local/bin/gitea hook --config=/etc/gitea/app.ini proc-receive\n",
}

const giteaHookLoop = "#!/usr/bin/env bash\n# AUTO GENERATED BY GITEA, DO NOT MODIFY\ndata=$(cat)\nexitcodes=\"\"\nhookname=$(basename $0)\nGIT_DIR=${GIT_DIR:-$(dirname $0)/..}\n\n" +
	"for hook in ${GIT_DIR}/hooks/${hookname}.d/*; do\n  test -x \"${hook}\" && test -f \"${hook}\" || continue\n  echo \"${data}\" | \"${hook}\"\n  exitcodes=\"${exitcodes} $?\"\ndone\n\nfor i in ${exitcodes}; do\n  [ ${i} -eq 0 ] || exit ${i}\ndone\n"

// mazeGitServer gives a Gitea copy what its service keeps: bare repositories under its ROOT, each
// packed, and its SQLite database.
func (w *World) mazeGitServer(h *shell.Host, k *mazeKind, name string) {
	f := w.newFake(name, "gitea")
	root := "/srv/git"
	for _, l := range strings.Split(h.Files["/etc/gitea/app.ini"], "\n") {
		if v, ok := strings.CutPrefix(l, "ROOT = "); ok && strings.HasPrefix(v, "/") {
			root = v
		}
	}
	org, repos := strings.ToLower(w.AD.NetBIOS), k.repos
	if len(repos) == 0 {
		repos = []string{"api", "infra"}
	}
	hex := func() string { return fmt.Sprintf("%016x%016x%08x", f.r.Uint64(), f.r.Uint64(), f.r.Uint32()) }
	put := func(p, d, mode string) { h.Files[p], h.Meta[p] = d, mode+" git git" }
	h.Meta[root+"/"+org] = "0755 git git"
	for _, i := range f.r.Perm(len(repos))[:2+f.r.Intn(len(repos)-1)] {
		dir := root + "/" + org + "/" + repos[i] + ".git"
		branch := f.pick([]string{"main", "main", "master"})
		put(dir+"/HEAD", "ref: refs/heads/"+branch+"\n", "0644")
		put(dir+"/config", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n", "0644")
		gitSkeleton(put, dir)
		packed := "# pack-refs with: peeled fully-peeled sorted \n" + hex() + " refs/heads/" + branch + "\n"
		for range f.r.Intn(4) {
			packed += hex() + " refs/tags/v" + strconv.Itoa(1+f.r.Intn(3)) + "." + strconv.Itoa(f.r.Intn(30)) + "." + strconv.Itoa(f.r.Intn(10)) + "\n"
		}
		put(dir+"/packed-refs", packed, "0644")
		for _, hook := range []string{"pre-receive", "update", "post-receive", "proc-receive"} { // as Gitea writes them, with git 2.29+
			put(dir+"/hooks/"+hook, giteaHooks[hook], "0755")
			if hook != "proc-receive" {
				put(dir+"/hooks/"+hook+".d/gitea", "#!/usr/bin/env bash\n# AUTO GENERATED BY GITEA, DO NOT MODIFY\n/usr/local/bin/gitea hook --config=/etc/gitea/app.ini "+hook+map[bool]string{true: " $1 $2 $3"}[hook == "update"]+"\n", "0755")
			}
		}
		h.Dirs = append(h.Dirs, dir+"/refs/heads", dir+"/refs/tags", dir+"/info", dir+"/objects/info", dir+"/branches")
		pack := dir + "/objects/pack/pack-" + hex()
		commits := 40 + f.r.Intn(2500)
		n := int64(30000 + commits*(1500+f.r.Intn(4000)))
		h.Sizes[pack+".pack"], h.Sizes[pack+".idx"] = n, int64(1072+commits*4*28+40)
		h.Meta[pack+".pack"], h.Meta[pack+".idx"] = "0444 git git", "0444 git git"
	}
	h.Sizes["/var/lib/gitea/data/gitea.db"], h.Meta["/var/lib/gitea/data/gitea.db"] = int64(1<<20+f.r.Intn(3<<20))&^4095, "0644 git git"
}
