package shell

import (
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
)

// stat, readlink and realpath (coreutils 8.32) over the host's records. stat gives the sizes,
// modes and owners ls -l gives.

// statInfo is what stat shows of one path.
type statInfo struct {
	name, abs, target string
	k                 kind
	size              int64
	mode              uint32
	owner, group      string
	uid, gid          int
	t                 time.Time
	nlink             int
	blocks            int64
	ioblk             int64
	ino               uint64
	dev               int64
	proc              bool
}

func (h *Host) statOf(name, abs string, k kind) statInfo {
	st := statInfo{name: name, abs: abs, k: k, size: h.size(abs, k), proc: isProcPath(abs), ioblk: 4096}
	st.mode, st.owner, st.group = h.meta(abs, k)
	if u := h.user(st.owner); u != nil {
		st.uid = u.UID
	}
	if g := h.gid(st.group); g >= 0 {
		st.gid = g
	}
	if k == link {
		st.target, _ = h.linkOf(abs)
	}
	st.nlink = h.nlink(abs, k)
	switch {
	case st.proc:
		st.ioblk = 1024
	case k == dir && h.tmpfs(abs):
	case k == link:
	default:
		st.blocks = (st.size + 4095) / 4096 * 8
	}
	st.t = h.statTime(abs)
	st.ino = h.inode(abs)
	major, minor := h.devOf(abs)
	st.dev = int64(minor&0xff | major<<8 | (minor&^0xff)<<12)
	return st
}

// nlink is the link count ls -l and stat show: a directory has one more per subdirectory.
func (h *Host) nlink(p string, k kind) int {
	if k != dir {
		return 1
	}
	n := 2
	for _, ch := range h.children(p) {
		if h.kindOf(path.Join(p, ch)) == dir {
			n++
		}
	}
	return n
}

// statTime is p's modification time to the nanosecond: ls -l shows the minute, stat the rest.
func (h *Host) statTime(p string) time.Time {
	t := h.mtime(p)
	if _, ok := h.Mtimes[p]; !ok && t.Second() == 0 && !isProcPath(p) {
		t = t.Add(time.Duration(h.hash("sec:"+p)%60) * time.Second)
	}
	return t.Add(time.Duration(h.hash("ns:"+p) % 1e9))
}

// inode is p's inode number: 2 for an ext4 root, stable for each path.
func (h *Host) inode(p string) uint64 {
	switch {
	case p == "/":
		return 2
	case p == "/proc":
		return 1
	case isProcPath(p):
		return 1000 + h.hash("ino:"+p)%200000
	}
	return 12 + h.hash("ino:"+p)%2000000
}

// devOf is the device p is on, as major and minor numbers.
func (h *Host) devOf(p string) (major, minor int64) {
	switch {
	case isProcPath(p):
		return 0, 22
	case p == "/sys" || strings.HasPrefix(p, "/sys/"):
		return 0, 21
	case p == "/run" || strings.HasPrefix(p, "/run/"):
		return 0, 25
	case p == "/dev" || strings.HasPrefix(p, "/dev/") && !h.tmpfs(p):
		return 0, 5
	}
	m := h.mountOf(p)
	if m.fs == "tmpfs" {
		return 0, 26 + int64(h.hash("dev:"+m.target)%8)
	}
	if d, ok := strings.CutPrefix(m.src, "/dev/sd"); ok && len(d) >= 1 && d[0] >= 'a' && d[0] <= 'p' {
		n, _ := strconv.Atoi(d[1:])
		return 8, int64(d[0]-'a')*16 + int64(n)
	}
	return 8, 1
}

func (st statInfo) fileType() string {
	switch st.k {
	case dir:
		return "directory"
	case link:
		return "symbolic link"
	}
	if st.size == 0 {
		return "regular empty file"
	}
	return "regular file"
}

func (st statInfo) rawMode() int64 {
	t := map[kind]int64{dir: 0o40000, link: 0o120000}[st.k]
	if t == 0 {
		t = 0o100000
	}
	return t | int64(st.mode&0o7777)
}

// shellQuote quotes a name as coreutils' shell-escape style does: only when it needs it.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-,+:@%^=") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func statStamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000000000 -0700") }

// statDefault is stat's default format for a file (coreutils 8.32).
const statDefault = "  File: %N\n  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\nDevice: %Dh/%dd\tInode: %-10i  Links: %h\n" +
	"Access: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\nAccess: %x\nModify: %y\nChange: %z\n Birth: %w\n"

// fmtWidthMax caps the field width and precision of a stat or printf directive: the attacker picks
// them, and coreutils pads to any size. shortcut: a wider field is cut to this width.
const fmtWidthMax = 4096

// capSpec is a directive's flags, width and precision with each number cut to fmtWidthMax. Leading
// zeros stay (the 0 flag).
func capSpec(spec string) string {
	var b strings.Builder
	for i := 0; i < len(spec); {
		if spec[i] < '1' || spec[i] > '9' {
			b.WriteByte(spec[i])
			i++
			continue
		}
		j := i
		for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
			j++
		}
		if n, err := strconv.Atoi(spec[i:j]); err != nil || n > fmtWidthMax {
			b.WriteString(strconv.Itoa(fmtWidthMax))
		} else {
			b.WriteString(spec[i:j])
		}
		i = j
	}
	return b.String()
}

// expand fills format's directives from st, as stat -c does. A directive it does not know is "?".
// It stops once the text is longer than maxOut.
func (st statInfo) expand(h *Host, format string) string {
	var b strings.Builder
	for i := 0; i < len(format) && b.Len() <= maxOut; i++ {
		if format[i] != '%' || i+1 >= len(format) {
			b.WriteByte(format[i])
			continue
		}
		j := i + 1
		for j < len(format) && strings.IndexByte("-#+ 0'", format[j]) >= 0 {
			j++
		}
		for j < len(format) && format[j] >= '0' && format[j] <= '9' {
			j++
		}
		if j < len(format) && format[j] == '.' {
			j++
			for j < len(format) && format[j] >= '0' && format[j] <= '9' {
				j++
			}
		}
		if j >= len(format) {
			b.WriteString(format[i:])
			break
		}
		spec, verb := capSpec(strings.ReplaceAll(format[i+1:j], "'", "")), format[j]
		i = j
		if verb == '%' {
			b.WriteByte('%')
			continue
		}
		num := func(v int64, base byte) {
			f := map[byte]string{8: "o", 10: "d", 16: "x"}[base]
			b.WriteString(fmt.Sprintf("%"+strings.Split(spec, ".")[0]+f, v))
		}
		str := func(s string) { b.WriteString(fmt.Sprintf("%"+strings.TrimLeft(spec, "0#+ ")+"s", s)) }
		birth, epoch := "-", int64(0)
		if !st.proc {
			birth, epoch = statStamp(st.t), st.t.Unix()
		}
		switch verb {
		case 'a':
			num(int64(st.mode&0o7777), 8)
		case 'A':
			str(modeString(st.mode, st.k))
		case 'b':
			num(st.blocks, 10)
		case 'B':
			num(512, 10)
		case 'd':
			num(st.dev, 10)
		case 'D':
			num(st.dev, 16)
		case 'f':
			num(st.rawMode(), 16)
		case 'F':
			str(st.fileType())
		case 'g':
			num(int64(st.gid), 10)
		case 'G':
			str(st.group)
		case 'h':
			num(int64(st.nlink), 10)
		case 'i':
			num(int64(st.ino), 10)
		case 'm':
			str(h.mountOf(st.abs).target)
		case 'n':
			str(st.name)
		case 'N':
			n := shellQuote(st.name)
			if st.k == link {
				n += " -> " + shellQuote(st.target)
			}
			str(n)
		case 'o':
			num(st.ioblk, 10)
		case 's':
			num(st.size, 10)
		case 't', 'T':
			num(0, 16)
		case 'u':
			num(int64(st.uid), 10)
		case 'U':
			str(st.owner)
		case 'w':
			str(birth)
		case 'W':
			num(epoch, 10)
		case 'x', 'y', 'z':
			str(statStamp(st.t))
		case 'X', 'Y', 'Z':
			num(st.t.Unix(), 10)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// printfEscapes turns stat --printf's backslash escapes into their bytes.
func printfEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\\', '"':
			b.WriteByte(c)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 8)
			b.WriteByte(byte(v))
			i = j - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String()
}

// coreutilsTry is how coreutils ends a usage error.
func coreutilsTry(name string) string {
	return "Try '" + name + " --help' for more information.\n"
}

// cmdStat is stat with -L, -c/--format and --printf. -f and -t go to the model.
func cmdStat(c *call) int {
	follow, format, printf := false, "", false
	var files []string
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			files = append(files, args[i+1:]...)
			i = len(args)
		case a == "--dereference":
			follow = true
		case a == "--format" || a == "--printf":
			if i+1 >= len(args) {
				fmt.Fprintf(&c.err, "stat: option '%s' requires an argument\n%s", a, coreutilsTry("stat"))
				return 1
			}
			i++
			format, printf = args[i], a == "--printf"
		case strings.HasPrefix(a, "--format="), strings.HasPrefix(a, "--printf="):
			format, printf = a[9:], strings.HasPrefix(a, "--printf=")
		case strings.HasPrefix(a, "--"):
			return uncov
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'L':
					follow = true
				case 'c':
					if j+1 < len(a) {
						format = a[j+1:]
					} else if i+1 < len(args) {
						i++
						format = args[i]
					} else {
						fmt.Fprintf(&c.err, "stat: option requires an argument -- 'c'\n%s", coreutilsTry("stat"))
						return 1
					}
					printf, j = false, len(a)
				case 'f', 't':
					return uncov
				default:
					fmt.Fprintf(&c.err, "stat: invalid option -- '%c'\n%s", a[j], coreutilsTry("stat"))
					return 1
				}
			}
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		fmt.Fprintf(&c.err, "stat: missing operand\n%s", coreutilsTry("stat"))
		return 1
	}
	code := 0
	for _, f := range files {
		if c.out.Len() > maxOut || c.err.Len() > maxOut || c.s.spent() {
			break
		}
		p := c.path(f)
		r := c.h.resolve(p, follow)
		k := c.h.kindOf(r)
		if k == none || !c.h.reachable(r) {
			msg := "No such file or directory"
			if k != none {
				msg = "Permission denied"
			} else {
				c.h.miss(p)
			}
			fmt.Fprintf(&c.err, "stat: cannot statx '%s': %s\n", f, msg)
			code = 1
			continue
		}
		st := c.h.statOf(f, r, k)
		switch {
		case printf:
			c.out.WriteString(st.expand(c.h, printfEscapes(format)))
		case format != "":
			c.out.WriteString(st.expand(c.h, format) + "\n")
		default:
			c.out.WriteString(st.expand(c.h, statDefault))
		}
	}
	return code
}

// canonical resolves p as readlink -f and realpath do. mode 'e': every part must exist; 'f': all
// but the last; 'm': none need.
func (h *Host) canonical(p string, mode byte) (string, bool) {
	r := h.resolve(p, true)
	switch mode {
	case 'e':
		return r, h.kindOf(r) != none
	case 'f':
		_, k := h.stat(path.Dir(r))
		return r, k == dir
	}
	return r, true
}

// cmdReadlink is readlink: a link's target, or with -f, -e or -m the whole path resolved.
func cmdReadlink(c *call) int {
	mode, nl := byte(0), "\n"
	var files []string
	for _, a := range c.args[1:] {
		switch a {
		case "-f", "--canonicalize":
			mode = 'f'
		case "-e", "--canonicalize-existing":
			mode = 'e'
		case "-m", "--canonicalize-missing":
			mode = 'm'
		case "-n", "--no-newline":
			nl = ""
		case "-v", "--verbose", "-q", "--quiet", "-s", "--silent":
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				return uncov
			}
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		fmt.Fprintf(&c.err, "readlink: missing operand\n%s", coreutilsTry("readlink"))
		return 1
	}
	code := 0
	for _, f := range files {
		p := c.path(f)
		if mode != 0 {
			if r, ok := c.h.canonical(p, mode); ok {
				c.out.WriteString(r + nl)
				continue
			}
			c.h.miss(p)
			code = 1
			continue
		}
		r := c.h.resolve(p, false)
		if k := c.h.kindOf(r); k != link {
			if k == none {
				c.h.miss(p)
			}
			code = 1
			continue
		}
		t, _ := c.h.linkOf(r)
		c.out.WriteString(t + nl)
	}
	return code
}

// cmdRealpath is realpath: each path resolved; all but the last part must exist (-e: all; -m: none).
func cmdRealpath(c *call) int {
	mode, quiet := byte('f'), false
	var files []string
	for _, a := range c.args[1:] {
		switch a {
		case "-e", "--canonicalize-existing":
			mode = 'e'
		case "-m", "--canonicalize-missing":
			mode = 'm'
		case "-q", "--quiet":
			quiet = true
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				return uncov
			}
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		fmt.Fprintf(&c.err, "realpath: missing operand\n%s", coreutilsTry("realpath"))
		return 1
	}
	code := 0
	for _, f := range files {
		r, ok := c.h.canonical(c.path(f), mode)
		if !ok {
			c.h.miss(c.path(f))
			if !quiet {
				fmt.Fprintf(&c.err, "realpath: %s: No such file or directory\n", f)
			}
			code = 1
			continue
		}
		c.out.WriteString(r + "\n")
	}
	return code
}

// coreutils are the programs GNU coreutils installs. One the shell does not emulate is not
// refused (Permission denied, as for a program it cannot run): it answers with coreutils' own
// usage error. shortcut: the usage error is not what each program prints for each use; add the
// program to the commands when bots use it.
var coreutils = map[string]bool{}

func init() {
	for _, n := range strings.Fields("arch b2sum base32 base64 basename basenc cat chcon chgrp chmod chown chroot cksum comm cp csplit cut date dd df dir " +
		"dircolors dirname du echo env expand expr factor false fmt fold groups head hostid id install join link ln logname ls md5sum mkdir " +
		"mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste pathchk pinky pr printenv printf ptx pwd readlink realpath rm rmdir runcon " +
		"seq sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep sort split stat stdbuf stty sum sync tac tail tee test timeout " +
		"touch tr true truncate tsort tty uname unexpand uniq unlink users vdir wc who whoami yes") {
		coreutils[n] = true
	}
}

// coreutilsUsage is a coreutils program's usage error for a use the shell does not emulate.
func coreutilsUsage(name string, args []string) string {
	if len(args) == 0 {
		return name + ": missing operand\n" + coreutilsTry(name)
	}
	return name + ": extra operand ‘" + args[len(args)-1] + "’\n" + coreutilsTry(name) // quote()'s UTF-8 quotes
}
