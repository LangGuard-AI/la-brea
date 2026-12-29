package shell

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// useradd as shadow 4.8.1 has it under Ubuntu 22.04's /etc/default/useradd and login.defs: shell
// /bin/sh, the home /home/NAME made only with -m (mode 0750, with the /etc/skel dotfiles), a group
// of the user's name (its GID the UID when that is free), UIDs from 1000 up. The account goes into
// the session's /etc/passwd, /etc/shadow (locked, or the -p hash), /etc/group and /etc/gshadow, so
// chpasswd, passwd, id and su find it, in this run and later ones (addAccounts).

// accountsMax caps the accounts, and the groups, a session's /etc/passwd and /etc/group add to the
// host's, and linesMax the lines of each file read for them.
const (
	accountsMax = 64
	linesMax    = 4096
)

// Ubuntu's useradd defaults.
const (
	uidMin, uidMax = 1000, 60000
	usersGID       = 100 // -N with no -g
)

// cmdUseradd adds an account as root. A user who is not root gets useradd's checks of the options
// and the name, then its failure to lock the account files (lockFail), as useradd checks in that
// order.
func cmdUseradd(c *call) int {
	opts, rest, bad, ok := getopt("useradd", c.args[1:],
		map[byte]bool{'b': true, 'c': true, 'd': true, 'D': false, 'e': true, 'f': true, 'g': true, 'G': true, 'h': false, 'k': true, 'K': true,
			'l': false, 'm': false, 'M': false, 'N': false, 'o': false, 'p': true, 'P': true, 'r': false, 'R': true, 's': true, 'u': true, 'U': false, 'Z': true},
		map[string]byte{"base-dir": 'b', "comment": 'c', "home-dir": 'd', "defaults": 'D', "expiredate": 'e', "inactive": 'f', "gid": 'g',
			"groups": 'G', "help": 'h', "skel": 'k', "key": 'K', "no-log-init": 'l', "create-home": 'm', "no-create-home": 'M',
			"no-user-group": 'N', "non-unique": 'o', "password": 'p', "prefix": 'P', "system": 'r', "root": 'R', "shell": 's', "uid": 'u',
			"user-group": 'U', "selinux-user": 'Z'})
	if !ok || bad != "" || len(rest) != 1 {
		return uncov // the usage text, an ambiguous option: the model's
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(&c.err, "useradd: "+format+"\n", a...)
		return code
	}
	name := rest[0]
	home, shell, comment, pass := "/home/"+name, "/bin/sh", "", "!"
	uid, gid := -1, -1
	var groups []string
	set := map[byte]bool{}
	for _, o := range opts {
		set[o.c] = true
		switch o.c {
		case 'c':
			if strings.ContainsAny(o.arg, ":\n") {
				return fail(3, "invalid comment '%s'", o.arg)
			}
			comment = o.arg
		case 'd':
			if !strings.HasPrefix(o.arg, "/") || strings.ContainsAny(o.arg, ":\n") {
				return fail(3, "invalid home directory '%s'", o.arg)
			}
			home = o.arg
		case 'g':
			if gid = c.h.groupID(o.arg); gid < 0 {
				return fail(6, "group '%s' does not exist", o.arg)
			}
		case 'G':
			groups = nil
			for _, g := range strings.Split(o.arg, ",") {
				if g == "" {
					continue
				}
				if c.h.groupID(g) < 0 {
					return fail(6, "group '%s' does not exist", g)
				}
				groups = append(groups, c.h.groupName(c.h.groupID(g)))
			}
		case 'p':
			if strings.ContainsAny(o.arg, ":\n") {
				return fail(3, "invalid field '%s'", o.arg)
			}
			pass = o.arg
		case 's':
			if o.arg != "" && !strings.HasPrefix(o.arg, "/") || strings.ContainsAny(o.arg, ":\n") {
				return fail(3, "invalid shell '%s'", o.arg)
			}
			shell = o.arg
		case 'u':
			n, err := strconv.ParseUint(o.arg, 10, 32)
			if err != nil || n == 1<<32-1 {
				return fail(3, "invalid user ID '%s'", o.arg)
			}
			uid = int(n)
		case 'l', 'm', 'M', 'N', 'o', 'U':
		default:
			return uncov // -D, -r, -k, -K, a chroot or prefix, an expiry, SELinux: the model's
		}
	}
	if set['m'] && set['M'] || set['U'] && (set['g'] || set['N']) || set['o'] && !set['u'] {
		return uncov // shadow's conflict message and the usage text
	}
	if !validLogin(name) {
		return fail(3, "invalid user name '%s'", name)
	}
	if c.h.user(name) != nil || c.h.inPasswd(name) {
		return fail(9, "user '%s' already exists", name)
	}
	userGroup := !set['g'] && !set['N']
	if userGroup && c.h.gid(name) >= 0 {
		return fail(9, "group %s exists - if you want to add this user to that group, use -g.", name)
	}
	if c.h.User != "root" {
		return lockFail(c, "useradd")
	}
	used := func(id int) bool { return slices.ContainsFunc(c.h.Users, func(u User) bool { return u.UID == id }) }
	switch {
	case uid >= 0 && used(uid) && !set['o']: // -o: a UID another account has
		return fail(4, "UID %d is not unique", uid)
	case uid < 0:
		uid = uidMin
		for _, u := range c.h.Users {
			if u.UID >= uidMin && u.UID < uidMax && u.UID >= uid {
				uid = u.UID + 1
			}
		}
	}
	switch {
	case userGroup:
		gid = uid
		if slices.ContainsFunc(c.h.Groups, func(g Group) bool { return g.GID == gid }) {
			gid = uidMin
			for _, g := range c.h.Groups {
				if g.GID >= uidMin && g.GID < uidMax && g.GID >= gid {
					gid = g.GID + 1
				}
			}
		}
	case !set['g']:
		gid = usersGID
	}
	day := time.Now().Unix() / 86400
	writes := [][2]string{
		{"/etc/passwd", c.h.content("/etc/passwd") + fmt.Sprintf("%s:x:%d:%d:%s:%s:%s\n", name, uid, gid, comment, home, shell)},
		{"/etc/shadow", c.h.content("/etc/shadow") + fmt.Sprintf("%s:%s:%d:0:99999:7:::\n", name, pass, day)},
	}
	if userGroup || len(groups) > 0 {
		group, gshadow := addMember(c.h.content("/etc/group"), name, groups), addMember(c.h.content("/etc/gshadow"), name, groups)
		if userGroup {
			group, gshadow = group+fmt.Sprintf("%s:x:%d:\n", name, gid), gshadow+name+":!::\n"
		}
		writes = append(writes, [2]string{"/etc/group", group}, [2]string{"/etc/gshadow", gshadow})
	}
	for _, w := range writes {
		if c.h.write(w[0], w[1], false) != nil {
			return fail(1, "failure while writing changes to %s", w[0])
		}
	}
	c.h.addAccounts()
	if set['p'] && pass != "" {
		c.credSet("useradd", name, pass, CredHashed)
	}
	if !set['m'] {
		return 0
	}
	if _, k := c.h.stat(home); k != none {
		c.err.WriteString("useradd: warning: the home directory " + home + " already exists.\nuseradd: Not copying any file from skel directory into it.\n")
		return 0
	}
	if c.h.mkdir(home) != nil {
		return fail(12, "cannot create directory %s", home)
	}
	own := " " + name + " " + c.h.groupName(gid)
	c.h.Meta[home] = "0750" + own
	c.h.change(home, Change{Dir: true, Meta: c.h.Meta[home]})
	for _, f := range [][2]string{{"/.bash_logout", bashLogout}, {"/.bashrc", bashrc}, {"/.profile", profile}} {
		if c.h.write(home+f[0], f[1], false) != nil {
			return fail(12, "cannot create directory %s", home)
		}
		c.h.Meta[home+f[0]] = "0644" + own // copied with /etc/skel's times
		c.h.change(home+f[0], Change{Data: f[1], Meta: c.h.Meta[home+f[0]], Mtime: skelTimes[f[1]].Unix()})
	}
	return 0
}

// validLogin is Debian's relaxed rule for a new account's name (not empty, at most 32 bytes, no
// leading - + or ~, no : , or blank), without / and the names . and .., which would make odd homes.
func validLogin(n string) bool {
	return n != "" && len(n) <= 32 && !strings.ContainsAny(n[:1], "-+~") && !strings.ContainsAny(n, ":,/") &&
		!strings.ContainsFunc(n, unicode.IsSpace) && n != "." && n != ".."
}

// groupID is the GID of a group given by name or number, or -1.
func (h *Host) groupID(g string) int {
	if id := h.gid(g); id >= 0 {
		return id
	}
	if n, err := strconv.Atoi(g); err == nil && slices.ContainsFunc(h.Groups, func(x Group) bool { return x.GID == n }) {
		return n
	}
	return -1
}

// addMember adds user to the member list (the last field) of the lines of data, /etc/group or
// /etc/gshadow, for the groups named.
func addMember(data, user string, groups []string) string {
	if len(groups) == 0 {
		return data
	}
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	for i, l := range lines {
		f := strings.Split(l, ":")
		if len(f) != 4 || !slices.Contains(groups, f[0]) {
			continue
		}
		if f[3] != "" {
			f[3] += ","
		}
		f[3] += user
		lines[i] = strings.Join(f, ":")
	}
	return strings.Join(lines, "\n") + "\n"
}

// Bounds of what addAccounts reads. It runs at each view of a host whose /etc/passwd or /etc/group
// the session changed, so its cost must not grow with what a session writes there.
const (
	accountsScanMax = 256 << 10 // bytes of each file read, cut at a line's end
	membersMax      = 256       // members of one group line read
	userGroupsMax   = 64        // supplementary groups of one added account
)

// addAccounts adds to the host's accounts and groups those that the session's /etc/passwd and
// /etc/group name and the host lacks (useradd's, or lines a run wrote there), accountsMax of each at
// most: id, su and ls then know them. An account with UID 0 is left out: the shell takes only root
// as the superuser. Each file is read once, in its first linesMax lines and accountsScanMax bytes.
func (h *Host) addAccounts() {
	head := func(p string) string {
		d := h.content(p)
		if len(d) > accountsScanMax {
			d = d[:strings.LastIndexByte(d[:accountsScanMax], '\n')+1]
		}
		return d
	}
	var users []User
	index := map[string]int{} // name -> its place in users
	n := 0
	for l := range strings.SplitSeq(head("/etc/passwd"), "\n") {
		if n++; n > linesMax || len(users) == accountsMax {
			break
		}
		f := strings.SplitN(l, ":", 8)
		if len(f) != 7 || f[0] == "" || h.user(f[0]) != nil {
			continue
		}
		if _, dup := index[f[0]]; dup {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err != nil || err2 != nil || uid <= 0 || gid < 0 {
			continue
		}
		index[f[0]] = len(users)
		users = append(users, User{Name: f[0], UID: uid, GID: gid, Gecos: f[4], Home: f[5], Shell: f[6]})
	}
	added := 0
	n = 0
	for l := range strings.SplitSeq(head("/etc/group"), "\n") {
		if n++; n > linesMax {
			break
		}
		f := strings.SplitN(l, ":", 5)
		if len(f) != 4 || f[0] == "" {
			continue
		}
		if added < accountsMax && h.gid(f[0]) < 0 {
			if gid, err := strconv.Atoi(f[2]); err == nil && gid >= 0 {
				h.Groups = append(slices.Clip(h.Groups), Group{f[0], gid}) // the slice is shared with the base world
				added++
			}
		}
		if len(users) == 0 {
			continue
		}
		m := 0
		for name := range strings.SplitSeq(f[3], ",") { // the added accounts' supplementary groups: those that list them
			if m++; m > membersMax {
				break
			}
			if i, ok := index[name]; ok {
				if g := users[i].Groups; len(g) < userGroupsMax && (len(g) == 0 || g[len(g)-1] != f[0]) {
					users[i].Groups = append(g, f[0])
				}
			}
		}
	}
	if len(users) > 0 {
		h.Users = append(slices.Clip(h.Users), users...)
	}
}
