package shell

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"maps"
	"math"
	"math/big"
	"math/rand/v2"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Output formats follow GNU coreutils, procps and iproute2 on Ubuntu 22.04. sed, awk and df are
// checked against the real tools on the same files; ps, ss and ip against documented layouts only.

type cmdFn func(c *call) int

// uncov is returned by a command for a form it does not cover (an unknown flag): the model's.
const uncov = -1000

type call struct {
	s        *sh
	h        *Host
	args     []string
	in       string
	out, err strings.Builder
}

func (c *call) errf(format string, a ...any) {
	fmt.Fprintf(&c.err, c.args[0]+": "+format+"\n", a...)
}

func (c *call) path(p string) string { return c.h.abs(c.s.cwd, p) }

// longFlags are the long names (coreutils 8.32, procps 3.3.17, iproute2 5.15) of the letters the
// commands emulate. shortcut: exact names only; an abbreviation or another long option goes to the
// model, as do unknown ones instead of the tool's own complaint. Add a tool's whole table when bots need it.
var longFlags = map[string]map[string]byte{
	"ls":   {"all": 'a', "almost-all": 'A', "human-readable": 'h', "directory": 'd', "reverse": 'r', "classify": 'F'},
	"head": {"lines": 'n', "bytes": 'c', "quiet": 'q', "silent": 'q', "verbose": 'v'},
	"tail": {"lines": 'n', "bytes": 'c', "quiet": 'q', "silent": 'q', "verbose": 'v'},
	"wc":   {"lines": 'l', "words": 'w', "bytes": 'c', "chars": 'm'},
	"sort": {"reverse": 'r', "numeric-sort": 'n', "unique": 'u', "ignore-case": 'f'},
	"uniq": {"count": 'c', "repeated": 'd', "unique": 'u'},
	"cut":  {"delimiter": 'd', "fields": 'f', "characters": 'c', "only-delimited": 's'},
	"id":   {"user": 'u', "group": 'g', "groups": 'G', "name": 'n', "real": 'r'},
	"uname": {"all": 'a', "kernel-name": 's', "nodename": 'n', "kernel-release": 'r', "kernel-version": 'v', "machine": 'm',
		"processor": 'p', "hardware-platform": 'i', "operating-system": 'o'},
	"base64": {"decode": 'd', "ignore-garbage": 'i', "wrap": 'w'}, "tee": {"append": 'a'}, "tr": {"delete": 'd'},
	"mkdir": {"parents": 'p', "verbose": 'v', "mode": 'm'}, "rm": {"recursive": 'r', "force": 'f', "verbose": 'v'},
	"cp": {"force": 'f', "verbose": 'v', "archive": 'a'}, "mv": {"force": 'f', "verbose": 'v'},
	"df": {"human-readable": 'h'}, "free": {"human": 'h', "mebi": 'm', "kibi": 'k'}, "md5sum": {"binary": 'b'}, "sha256sum": {"binary": 'b'},
	"hostname": {"all-ip-addresses": 'I', "ip-address": 'i', "fqdn": 'f', "long": 'f', "short": 's', "domain": 'd',
		"all-fqdns": 'A', "alias": 'a'},
	"tty": {"silent": 's', "quiet": 's'},
	"seq": {"separator": 's'}, "mktemp": {"directory": 'd', "quiet": 'q', "dry-run": 'u'}, "w": {"no-header": 'h', "short": 's'},
	"pgrep": {"full": 'f', "list-name": 'l', "list-full": 'a', "exact": 'x', "newest": 'n', "oldest": 'o', "count": 'c', "euid": 'u'},
	"ss":    {"tcp": 't', "udp": 'u', "listening": 'l', "all": 'a', "numeric": 'n', "processes": 'p', "extended": 'e', "ipv4": '4'},
}

// flags splits leading single-letter flags from operands. ok is false if a flag is not in allowed;
// letters in withArg take a value (attached or next word), returned in vals.
func (c *call) flags(allowed, withArg string) (set map[byte]bool, vals map[byte]string, rest []string, ok bool) {
	set, vals = map[byte]bool{}, map[byte]string{}
	a := c.args[1:]
	for len(a) > 0 {
		w := a[0]
		if w == "--" {
			a = a[1:]
			break
		}
		if len(w) < 2 || w[0] != '-' || w == "-" {
			break
		}
		a = a[1:]
		if strings.HasPrefix(w, "--") { // a long name for an emulated letter, spelled out in full
			name, v, has := strings.Cut(w[2:], "=")
			f, known := longFlags[c.args[0]][name]
			switch {
			case !known:
				return nil, nil, nil, false
			case strings.IndexByte(withArg, f) < 0:
				if has {
					return nil, nil, nil, false
				}
				set[f] = true
			case !has && len(a) == 0:
				return nil, nil, nil, false
			case !has:
				v, a = a[0], a[1:]
				fallthrough
			default:
				vals[f], set[f] = v, true
			}
			continue
		}
		for i := 1; i < len(w); i++ {
			f := w[i]
			if strings.IndexByte(withArg, f) >= 0 {
				v := w[i+1:]
				if v == "" {
					if len(a) == 0 {
						return nil, nil, nil, false
					}
					v, a = a[0], a[1:]
				}
				vals[f], set[f] = v, true
				break
			}
			if strings.IndexByte(allowed, f) < 0 {
				return nil, nil, nil, false
			}
			set[f] = true
		}
	}
	return set, vals, a, true
}

// inputs reads each named file (or stdin for none or "-"), reporting errors as cmd does.
func (c *call) inputs(files []string, each func(name, data string)) int {
	if len(files) == 0 {
		each("-", c.in)
		return 0
	}
	code := 0
	for _, f := range files {
		if f == "-" {
			each("-", c.in)
			continue
		}
		data, err := c.h.read(c.path(f))
		if err != nil {
			c.errf("%s: %v", f, err)
			code = 1
			continue
		}
		each(f, data)
	}
	return code
}

var builtins map[string]cmdFn
var commands map[string]cmdFn

func init() {
	builtins = map[string]cmdFn{
		"cd": cmdCd, "echo": cmdEcho, "printf": cmdPrintf, "pwd": cmdPwd, "export": cmdExport, "unset": cmdUnset,
		"exit": cmdExit, "return": cmdExit, "break": cmdBreak, "continue": cmdBreak, "true": func(*call) int { return 0 }, ":": func(*call) int { return 0 }, "false": func(*call) int { return 1 },
		"test": cmdTest, "[": cmdTest, "kill": cmdKill, "type": cmdType, "command": cmdCommand, "eval": cmdEval,
		".": cmdSource, "source": cmdSource, "exec": cmdExec, "umask": cmdUmask, "wait": func(*call) int { return 0 },
		"ulimit": cmdUlimit, "alias": cmdAlias, "unalias": cmdUnalias, "jobs": cmdJobs, "disown": cmdDisown,
		"read": cmdRead, "history": cmdHistory, "time": cmdTime,
	}
	commands = map[string]cmdFn{
		"sh": cmdSh, "dash": cmdSh, "bash": cmdSh, "id": cmdID, "whoami": cmdWhoami, "groups": cmdGroups, "hostname": cmdHostname,
		"uname": cmdUname, "cat": cmdCat, "ls": cmdLs, "head": cmdHead, "tail": cmdTail, "wc": cmdWc, "grep": cmdGrep,
		"find": cmdFind, "ps": cmdPsAt, "ss": cmdSs, "ip": cmdIP, "env": cmdEnv, "printenv": cmdPrintenv, "which": cmdWhich,
		"base64": cmdBase64, "md5sum": cmdSum, "sha256sum": cmdSum, "sort": cmdSort, "uniq": cmdUniq, "cut": cmdCut,
		"tr": cmdTr, "tee": cmdTee, "touch": cmdTouch, "mkdir": cmdMkdir, "rm": cmdRm, "cp": cmdCp, "mv": cmdMv,
		"chmod": cmdChmod, "date": cmdDate, "uptime": cmdUptime, "sleep": cmdSleep, "df": cmdDf, "free": cmdFree,
		"sudo": cmdSudo, "su": cmdSu, "crontab": cmdCrontab, "basename": cmdBasename, "dirname": cmdDirname,
		"lsb_release": cmdLsbRelease, "true": func(*call) int { return 0 }, "false": func(*call) int { return 1 },
		"echo": cmdEcho, "printf": cmdPrintf, "pwd": cmdPwd, "kill": cmdKill, "test": cmdTest, "[": cmdTest,
		"xargs": cmdXargs, "lsof": cmdLsof, "xxd": cmdXxd, "od": cmdOd, "dd": cmdDd, "systemctl": cmdSystemctl, "top": cmdTop, "getconf": cmdGetconf, "sysctl": cmdSysctl, "iptables": cmdIptables, "ip6tables": cmdIptables, "curl": cmdNet, "wget": cmdNet, "nc": cmdNet, "netcat": cmdNet, "nc.openbsd": cmdNet, "ping": cmdNet, "ssh": cmdNet, "sshpass": cmdSshpass, "psql": cmdPsql, "pg_dump": cmdPgDump,
		"zcat": cmdZcat, "gunzip": cmdZcat, "gzip": cmdZcat, "less": cmdLess, "more": cmdLess, "zless": cmdLess, "zmore": cmdLess, "du": cmdDu,
		"scp": cmdNet, "telnet": cmdNet, "telnet.netkit": cmdNet, "dig": cmdDig, "nslookup": cmdNslookup, "host": cmdHost, "resolvectl": cmdResolvectl,
		"kubectl": cmdKubectl, "awk": cmdAwk, "gawk": cmdAwk, "sed": cmdSed, "seq": cmdSeq,
		"nproc": cmdNproc, "lscpu": cmdLscpu, "systemd-detect-virt": cmdDetectVirt, "dmidecode": cmdDmidecode,
		"getent": cmdGetent, "w": cmdW, "last": cmdLast, "nohup": cmdWrap, "setsid": cmdWrap, "nice": cmdWrap, "timeout": cmdWrap,
		"stdbuf": cmdWrap, "pkill": cmdPkill, "killall": cmdPkill, "expr": cmdExpr, "mktemp": cmdMktemp, "tac": cmdTac, "yes": cmdYes,
		"who": cmdWhoBoot, "users": cmdWho, "mount": cmdMount, "findmnt": cmdFindmnt,
		"ld-linux-x86-64.so.2": cmdLdso, "pgrep": cmdPgrep, "node": cmdNode, "nodejs": cmdNode,
		"stat": cmdStat, "readlink": cmdReadlink, "realpath": cmdRealpath,
		"chpasswd": cmdChpasswd, "passwd": cmdPasswd, "useradd": cmdUseradd, "usermod": cmdUsermod,
		"tty": cmdTty, "hostnamectl": cmdHostnamectl, "timedatectl": cmdTimedatectl, "ssh-keygen": cmdSSHKeygen,
		"dnsdomainname": cmdDomainname, "domainname": cmdDomainname,
	}
}

// ---- shell builtins ----

func cmdCd(c *call) int {
	to := c.s.env["HOME"]
	if len(c.args) > 1 {
		to = c.args[1]
	}
	if to == "-" {
		to = c.s.env["OLDPWD"]
	}
	p := c.path(to)
	r, k := c.h.stat(p)
	switch {
	case k == none:
		fmt.Fprintf(&c.err, "%scd: can't cd to %s\n", c.s.prefix(), to)
		return 2
	case k != dir || !c.h.reachable(r) || !c.h.can(r, k, 1):
		fmt.Fprintf(&c.err, "%scd: can't cd to %s\n", c.s.prefix(), to)
		return 2
	}
	c.s.env["OLDPWD"], c.s.cwd, c.s.env["PWD"] = c.s.cwd, p, p
	return 0
}

// echoEscapes are what dash's echo (and printf %b) interpret.
var echoEscapes = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\\`, `\`, `\a`, "\a", `\b`, "\b", `\r`, "\r", `\v`, "\v", `\f`, "\f", `\0`, "")

func cmdEcho(c *call) int {
	args := c.args[1:]
	nl := "\n"
	bash := c.s.name == "bash"
	for len(args) > 0 && (args[0] == "-n" || bash && (args[0] == "-e" || args[0] == "-E" || args[0] == "-ne" || args[0] == "-en")) {
		if strings.Contains(args[0], "n") {
			nl = ""
		}
		if strings.Contains(args[0], "e") {
			bash = false // -e: interpret escapes, like dash
		}
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if !bash {
		if i := strings.Index(s, `\c`); i >= 0 {
			s, nl = s[:i], ""
		}
		s = echoEscapes.Replace(s)
	}
	c.out.WriteString(s + nl)
	return 0
}

func cmdPrintf(c *call) int {
	if len(c.args) < 2 {
		c.err.WriteString("printf: usage: printf format [arguments]\n")
		return 2
	}
	format, args := c.args[1], c.args[2:]
	for first := true; (first || len(args) > 0) && c.out.Len() <= maxOut; first = false {
		var b strings.Builder
		used := false
		for i := 0; i < len(format) && b.Len() <= maxOut; i++ {
			ch := format[i]
			if ch == '\\' && i+1 < len(format) && format[i+1] >= '0' && format[i+1] <= '7' { // \NNN: one byte in octal
				j, v := i+1, 0
				for ; j < len(format) && j < i+4 && format[j] >= '0' && format[j] <= '7'; j++ {
					v = v*8 + int(format[j]-'0')
				}
				b.WriteByte(byte(v))
				i = j - 1
				continue
			}
			if ch == '\\' && i+1 < len(format) {
				b.WriteString(echoEscapes.Replace(format[i : i+2]))
				i++
				continue
			}
			if ch != '%' || i+1 >= len(format) {
				b.WriteByte(ch)
				continue
			}
			j := i + 1
			for j < len(format) && strings.IndexByte("-0123456789.", format[j]) >= 0 {
				j++
			}
			if j >= len(format) {
				return uncov
			}
			spec, verb := capSpec(format[i+1:j]), format[j]
			i = j
			if verb == '%' {
				b.WriteByte('%')
				continue
			}
			arg := ""
			if len(args) > 0 {
				arg, args, used = args[0], args[1:], true
			}
			switch verb {
			case 's':
				fmt.Fprintf(&b, "%"+spec+"s", arg)
			case 'b':
				fmt.Fprintf(&b, "%"+spec+"s", echoEscapes.Replace(arg))
			case 'd', 'i':
				n, _ := strconv.ParseInt(arg, 0, 64)
				fmt.Fprintf(&b, "%"+spec+"d", n)
			case 'x', 'X', 'o':
				n, _ := strconv.ParseInt(arg, 0, 64)
				fmt.Fprintf(&b, "%"+spec+string(verb), n)
			case 'c':
				if arg != "" {
					b.WriteByte(arg[0])
				}
			default:
				return uncov
			}
		}
		c.out.WriteString(b.String())
		if !used {
			break
		}
	}
	return 0
}

func cmdPwd(c *call) int {
	c.out.WriteString(c.s.cwd + "\n")
	return 0
}

func cmdExport(c *call) int {
	for _, a := range c.args[1:] {
		if k, v, ok := strings.Cut(a, "="); ok {
			c.s.env[k] = v
		}
	}
	return 0
}

func cmdUnset(c *call) int {
	for _, a := range c.args[1:] {
		delete(c.s.env, a)
	}
	return 0
}

// cmdRead is read [-r] [-s] [-p prompt] [name...]: one line of input, split on $IFS into the names,
// the last taking the rest (REPLY with none). It fails at the end of the input, as at a last line
// with no newline, after setting the names.
// shortcut: without -r backslashes are dropped after the split, so an escaped separator still splits; bots use -r.
func cmdRead(c *call) int {
	set, _, names, ok := c.flags("rs", "p")
	if !ok {
		return uncov
	}
	line, _, nl := strings.Cut(c.in, "\n")
	c.s.took = len(line)
	if nl {
		c.s.took++
	}
	c.h.credit = min(c.h.credit+c.s.took/32, maxCredit) // a line read pays for the loop round that handles it
	if len(names) == 0 {
		names = []string{"REPLY"}
	}
	ifs, isSet := c.s.env["IFS"]
	if !isSet {
		ifs = " \t\n"
	}
	for i, v := range ifsSplit(line, ifs, len(names)) {
		if !set['r'] {
			v = strings.NewReplacer(`\\`, `\`, `\`, "").Replace(v)
		}
		c.s.env[names[i]] = v
	}
	if !nl {
		return 1
	}
	return 0
}

// ifsSplit splits a line read gives n names: fields end at an IFS character, runs of IFS white
// space count as one and are trimmed at the ends, and the last field is the rest of the line.
func ifsSplit(line, ifs string, n int) []string {
	sep := func(i int) bool { return i < len(line) && strings.IndexByte(ifs, line[i]) >= 0 }
	white := func(i int) bool { return sep(i) && strings.IndexByte(" \t\n", line[i]) >= 0 }
	i, out := 0, make([]string, 0, n)
	for white(i) {
		i++
	}
	for len(out) < n-1 && i < len(line) {
		j := i
		for j < len(line) && !sep(j) {
			j++
		}
		out = append(out, line[i:j])
		for white(j) {
			j++
		}
		if sep(j) && !white(j) { // one other separator, and the white space around it
			for j++; white(j); j++ {
			}
		}
		i = j
	}
	rest := line[i:]
	for len(rest) > 0 && strings.IndexByte(ifs, rest[len(rest)-1]) >= 0 && strings.IndexByte(" \t\n", rest[len(rest)-1]) >= 0 {
		rest = rest[:len(rest)-1]
	}
	out = append(out, rest)
	for len(out) < n {
		out = append(out, "")
	}
	return out
}

// cmdBreak is break and continue, leaving N loops (1 by default, at most the loops it is in).
func cmdBreak(c *call) int {
	n := 1
	if len(c.args) > 1 {
		v, err := strconv.Atoi(c.args[1])
		if err != nil || v < 1 {
			fmt.Fprintf(&c.err, "%s%s: Illegal number: %s\n", c.s.prefix(), c.args[0], c.args[1])
			return 2
		}
		n = v
	}
	if c.s.loops > 0 { // outside a loop dash ignores both
		c.s.brk, c.s.cont, c.s.lvl = c.args[0] == "break", c.args[0] == "continue", min(n, c.s.loops)
	}
	return 0
}

// cmdExit is exit, and return: inside a function return leaves only the function.
func cmdExit(c *call) int {
	c.s.exited = true
	c.s.ret = c.args[0] == "return" && c.s.inFunc > 0
	if len(c.args) > 1 {
		n, err := strconv.Atoi(c.args[1])
		if err != nil {
			fmt.Fprintf(&c.err, "%sexit: Illegal number: %s\n", c.s.prefix(), c.args[1])
			return 2
		}
		return n & 255
	}
	return c.s.last
}

func cmdTest(c *call) int {
	a := c.args[1:]
	if c.args[0] == "[" {
		if len(a) == 0 || a[len(a)-1] != "]" {
			fmt.Fprintf(&c.err, "%s[: missing ]\n", c.s.prefix())
			return 2
		}
		a = a[:len(a)-1]
	}
	neg := false
	if len(a) > 0 && a[0] == "!" {
		neg, a = true, a[1:]
	}
	r, ok := c.testExpr(a)
	if !ok {
		return uncov
	}
	if r != neg {
		return 0
	}
	return 1
}

func (c *call) testExpr(a []string) (bool, bool) {
	switch len(a) {
	case 0:
		return false, true
	case 1:
		return a[0] != "", true
	case 2:
		p := c.path(a[1])
		r, k := c.h.stat(p)
		vis := k != none && c.h.reachable(r)
		switch a[0] { // a file test that finds nothing is a checker's probe: the missing list
		case "-e", "-f", "-d", "-s", "-r", "-w", "-x":
			if k == none {
				c.h.miss(p)
			}
		case "-L", "-h":
			if c.h.kindOf(c.h.resolve(p, false)) == none {
				c.h.miss(p)
			}
		}
		switch a[0] {
		case "-n":
			return a[1] != "", true
		case "-z":
			return a[1] == "", true
		case "-e":
			return vis, true
		case "-f":
			return vis && k == file, true
		case "-d":
			return vis && k == dir, true
		case "-s":
			return vis && c.h.size(r, k) > 0, true
		case "-r":
			return vis && c.h.can(r, k, 4), true
		case "-w":
			return vis && c.h.can(r, k, 2), true
		case "-x":
			return vis && c.h.can(r, k, 1), true
		case "-L", "-h":
			return c.h.kindOf(c.h.resolve(p, false)) == link, true
		}
	case 3:
		x, y := a[0], a[2]
		switch a[1] {
		case "=", "==":
			return x == y, true
		case "!=":
			return x != y, true
		}
		xi, e1 := strconv.Atoi(x)
		yi, e2 := strconv.Atoi(y)
		if e1 != nil || e2 != nil {
			return false, false
		}
		switch a[1] {
		case "-eq":
			return xi == yi, true
		case "-ne":
			return xi != yi, true
		case "-lt":
			return xi < yi, true
		case "-le":
			return xi <= yi, true
		case "-gt":
			return xi > yi, true
		case "-ge":
			return xi >= yi, true
		}
	}
	return false, false
}

func cmdKill(c *call) int {
	code := 0
	if !slices.ContainsFunc(c.args[1:], func(a string) bool { return !strings.HasPrefix(a, "-") }) && !slices.Contains(c.args, "-l") {
		if c.s.name == "bash" {
			c.err.WriteString(c.s.prefix() + "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
		} else {
			c.err.WriteString(c.s.prefix() + "kill: Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]\n")
		}
		return 2
	}
	sig := "Terminated"
	for _, a := range c.args[1:] {
		if a == "-9" || strings.EqualFold(a, "-KILL") || strings.EqualFold(a, "-SIGKILL") {
			sig = "Killed"
		}
	}
	for _, a := range c.args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		var job *Started
		if strings.HasPrefix(a, "%") { // a jobspec: %n, %%, %+, %-
			jobs := c.s.liveJobs()
			n, err := strconv.Atoi(a[1:])
			switch {
			case (a == "%%" || a == "%+" || a == "%") && len(jobs) > 0:
				job = &jobs[len(jobs)-1]
			case a == "%-" && len(jobs) > 1:
				job = &jobs[len(jobs)-2]
			case err == nil:
				for i := range jobs {
					if jobs[i].Job == n {
						job = &jobs[i]
					}
				}
			}
			if job == nil {
				fmt.Fprintf(&c.err, "%skill: %s: no such job\n", c.s.prefix(), a)
				code = 1
				continue
			}
			a = strconv.Itoa(job.PID)
		}
		pid, err := strconv.Atoi(a)
		if err != nil {
			return uncov
		}
		procs := c.h.killable()
		i := slices.IndexFunc(procs, func(p Proc) bool { return p.PID == pid })
		switch {
		case i < 0:
			fmt.Fprintf(&c.err, "%skill: (%d) - No such process\n", c.s.prefix(), pid)
			code = 1
		case procs[i].User != c.h.User && c.h.User != "root":
			fmt.Fprintf(&c.err, "%skill: (%d) - Operation not permitted\n", c.s.prefix(), pid)
			code = 1
		default:
			for _, j := range c.s.liveJobs() {
				if j.PID == pid { // bash reports it before the next prompt
					c.s.notices = append(c.s.notices, jobLine(j.Job, ' ', sig, j.Cmd))
				}
			}
			c.h.kill(pid)
		}
	}
	return code
}

// cmdJobs lists this login's background jobs, as bash does.
func cmdJobs(c *call) int {
	jobs := c.s.liveJobs()
	for i, j := range jobs {
		mark := ' '
		if i == len(jobs)-1 {
			mark = '+'
		} else if i == len(jobs)-2 {
			mark = '-'
		}
		if slices.Contains(c.args[1:], "-p") {
			fmt.Fprintf(&c.out, "%d\n", j.PID)
			continue
		}
		if slices.Contains(c.args[1:], "-l") {
			fmt.Fprintf(&c.out, "[%d]%c %5d Running                 %s &\n", j.Job, mark, j.PID, j.Cmd)
			continue
		}
		c.out.WriteString(jobLine(j.Job, mark, "Running", j.Cmd+" &"))
	}
	return 0
}

// cmdDisown takes jobs out of the job table; they run on.
func cmdDisown(c *call) int {
	jobs := c.s.liveJobs()
	if len(c.args) == 1 && len(jobs) > 0 { // the current job
		jobs = jobs[len(jobs)-1:]
	}
	for _, j := range jobs {
		if len(c.args) == 1 || slices.Contains(c.args[1:], "-a") || slices.Contains(c.args[1:], fmt.Sprintf("%%%d", j.Job)) {
			j.Job = 0
			c.h.Started = append(slices.DeleteFunc(c.h.Started, func(p Started) bool { return p.PID == j.PID }), j)
			c.h.change(fmt.Sprintf("/proc/%d", j.PID), Change{Run: &j})
		}
	}
	return 0
}

func cmdType(c *call) int {
	code := 0
	for _, n := range c.args[1:] {
		if v, ok := c.s.aliases[n]; ok {
			fmt.Fprintf(&c.out, "%s is aliased to `%s'\n", n, v)
			continue
		}
		if isKeyword(c.s, n) {
			fmt.Fprintf(&c.out, "%s is a shell keyword\n", n)
			continue
		}
		if _, ok := c.s.funcs[n]; ok {
			fmt.Fprintf(&c.out, "%s is a function\n", n)
			continue
		}
		if _, ok := builtins[n]; ok {
			fmt.Fprintf(&c.out, "%s is a shell builtin\n", n)
			continue
		}
		if p, ok := c.s.lookPath(n); ok {
			fmt.Fprintf(&c.out, "%s is %s\n", n, p)
			continue
		}
		fmt.Fprintf(&c.out, "%s: not found\n", n)
		code = 127
	}
	return code
}

func cmdCommand(c *call) int {
	if len(c.args) < 2 {
		return 0
	}
	if c.args[1] != "-v" {
		o, e := c.s.exec(c.args[1:], c.in)
		c.out.WriteString(o)
		c.err.WriteString(e)
		return c.s.last
	}
	code := 0
	for _, n := range c.args[2:] {
		if _, ok := builtins[n]; ok {
			c.out.WriteString(n + "\n")
		} else if p, ok := c.s.lookPath(n); ok {
			c.out.WriteString(p + "\n")
		} else {
			code = 127
		}
	}
	return code
}

func cmdEval(c *call) int {
	o, e, code := c.s.sub(strings.Join(c.args[1:], " "), c.in, c.s.args)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return code
}

func cmdSource(c *call) int {
	if len(c.args) < 2 {
		return 0
	}
	data, err := c.h.read(c.path(c.args[1]))
	if err != nil {
		fmt.Fprintf(&c.err, "%s.: cannot open %s: %s\n", c.s.prefix(), c.args[1], err)
		return 2
	}
	if r, _ := c.h.stat(c.path(c.args[1])); c.h.scriptTool(r, data) != "" {
		return c.profiled(r, data, c.args[1:])
	}
	if binaryFile(data) && c.s.name == "bash" {
		fmt.Fprintf(&c.err, "%s%s: %s: cannot execute binary file\n", c.s.prefix(), c.args[0], c.args[1])
		return 126
	}
	o, e, code := c.s.sub(data, c.in, c.s.args)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return code
}

func cmdExec(c *call) int {
	if len(c.args) < 2 {
		return 0
	}
	o, e := c.s.exec(c.args[1:], c.in)
	c.out.WriteString(o)
	c.err.WriteString(e)
	c.s.exited = true
	return c.s.last
}

func cmdUmask(c *call) int {
	if len(c.args) == 1 {
		u := c.h.Umask
		if u == "" {
			u = "0022"
		}
		c.out.WriteString(u + "\n")
		return 0
	}
	c.h.Umask = c.args[1]
	return 0
}

// sub runs src in this shell's state (eval, source): variables and cwd carry over.
func (s *sh) sub(src, stdin string, args []string) (string, string, int) {
	s.depth++
	defer func() { s.depth-- }()
	saved := s.args
	s.args = args
	o, e, code := s.script(src, stdin)
	s.args = saved
	return o, e, code
}

// sh runs a command line as a program's sh -c would (awk's system(), sed's e), in a child shell.
func (c *call) sh(cmd, stdin string) (string, string, int) {
	s := c.s
	sub := *s
	sub.name, sub.depth, sub.exited, sub.scripts, sub.last = "sh", s.depth+1, false, 0, 0
	sub.env = maps.Clone(s.env)
	o, e, code := sub.script(cmd, stdin)
	s.steps = sub.steps
	return o, e, code
}

// ---- programs ----

func cmdSh(c *call) int {
	a := c.args[1:]
	name := c.args[0]
	if name == "dash" {
		name = "sh"
	}
	for len(a) > 0 && strings.HasPrefix(a[0], "-") && a[0] != "-c" {
		if a[0] == "-i" || a[0] == "-l" || a[0] == "-p" || a[0] == "-s" || a[0] == "--norc" || a[0] == "--noprofile" {
			a = a[1:]
			continue
		}
		return uncov
	}
	var src string
	var args []string
	switch {
	case len(a) >= 2 && a[0] == "-c":
		src, args = a[1], a[2:] // the first argument after the script is $0
		if len(args) == 0 {
			args = []string{name}
		}
	case len(a) >= 1 && a[0] == "-c":
		fmt.Fprintf(&c.err, "%s: -c: option requires an argument\n", name)
		return 2
	case len(a) >= 1:
		data, err := c.h.read(c.path(a[0]))
		if err != nil {
			fmt.Fprintf(&c.err, "%s: 0: cannot open %s: %s\n", name, a[0], shortErr(err))
			if name == "bash" {
				c.err.Reset()
				fmt.Fprintf(&c.err, "bash: %s: %s\n", a[0], err)
			}
			return 127
		}
		if r, _ := c.h.stat(c.path(a[0])); c.h.scriptTool(r, data) != "" {
			return c.profiled(r, data, a)
		}
		if binaryFile(data) { // a program read as a script
			if name == "bash" {
				fmt.Fprintf(&c.err, "%s: %s: cannot execute binary file\n", a[0], a[0])
				return 126
			}
			fmt.Fprintf(&c.err, "%s: %s\n", a[0], dashBinary(data))
			return 2
		}
		src, args = data, a
	default:
		src, args = c.in, []string{name} // script on stdin: echo id | sh
		if t := MatchTool(c.h.Tools, "linux", "", []byte(c.in), sha(c.in)); t != "" && c.h.profile(t).Kind == "script" {
			return c.profiled("", c.in, []string{name})
		}
		c.in = ""
	}
	sub := *c.s
	sub.name, sub.args, sub.depth, sub.exited, sub.last, sub.scripts, sub.login = name, args, c.s.depth+1, false, 0, 0, false
	sub.env = make(map[string]string, len(c.s.env))
	for k, v := range c.s.env {
		sub.env[k] = v
	}
	if name == "bash" { // bash counts itself in the shell level it exports
		n, _ := strconv.Atoi(sub.env["SHLVL"])
		sub.env["SHLVL"] = strconv.Itoa(n + 1)
	}
	sub.cflag = len(a) >= 2 && a[0] == "-c"
	sub.lines, sub.lineno = sub.cflag && name == "bash", 0
	sub.execLast, sub.cstr = 0, ""
	if name == "bash" && sub.cflag && c.s.execNow() { // ssh's bash ran this one in place of itself: it may do the same
		sub.cstr = src
	}
	o, e, code := sub.script(src, c.in)
	c.s.steps = sub.steps
	c.out.WriteString(o)
	c.err.WriteString(e)
	return code
}

// profiled answers a profiled script read by a shell (sh x, sh < x, . x) from its profile.
func (c *call) profiled(r, data string, words []string) int {
	c.s.forks++
	o, e := c.s.launch(r, data, Inspect([]byte(data)), words)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return c.s.last
}

func sha(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// binaryFile is bash's test for a file it will not read as a script: a NUL in its first line (of at most 80 bytes).
func binaryFile(data string) bool {
	l, _, _ := strings.Cut(data[:min(len(data), 80)], "\n")
	return strings.IndexByte(l, 0) >= 0
}

// dashBinary is what dash says reading a program as a script: it drops NUL bytes and runs into a
// parenthesis or a quote it cannot match.
// shortcut: dash's own parser also treats bytes 0x81-0x88 as its internal markers, which this
// does not model; it agrees with dash on most programs (9 of 12 jammy binaries tried).
func dashBinary(data string) string {
	d := strings.ReplaceAll(data[:min(len(data), 64<<10)], "\x00", "")
	line, qline := 1, 0
	var q byte
	prev := byte(' ')
	for i := 0; i < len(d); i++ {
		ch := d[i]
		if q != 0 {
			switch {
			case ch == '\\' && q == '"':
				i++
			case ch == q:
				q = 0
			case ch == '\n':
				line++
			}
			continue
		}
		switch {
		case ch == '\\':
			i++
			ch = 'x'
		case ch == '\n':
			line++
		case ch == '#' && strings.IndexByte(" \t\n;&|", prev) >= 0:
			j := strings.IndexByte(d[i:], '\n')
			if j < 0 {
				i = len(d)
				continue
			}
			i += j - 1
			ch = ' '
		case ch == '\'' || ch == '"' || ch == '`':
			q, qline = ch, line
		case ch == '(' || ch == ')':
			return fmt.Sprintf("%d: Syntax error: \"%c\" unexpected", line, ch)
		}
		prev = ch
	}
	if q != 0 {
		return fmt.Sprintf("%d: Syntax error: Unterminated quoted string", qline)
	}
	w, _, _ := strings.Cut(strings.TrimLeft(d, " \t\n"), " ")
	return fmt.Sprintf("1: %s: not found", strings.TrimSpace(w))
}

func (c *call) idLine(u *User) string {
	gids := []int{u.GID}
	for _, g := range u.Groups {
		if id := c.h.gid(g); id >= 0 && id != u.GID {
			gids = append(gids, id)
		}
	}
	var gs []string
	for _, g := range gids {
		gs = append(gs, fmt.Sprintf("%d(%s)", g, c.h.groupName(g)))
	}
	return fmt.Sprintf("uid=%d(%s) gid=%d(%s) groups=%s", u.UID, u.Name, u.GID, c.h.groupName(u.GID), strings.Join(gs, ","))
}

func cmdID(c *call) int {
	set, _, rest, ok := c.flags("ugGnr", "")
	if !ok || len(rest) > 1 {
		return uncov
	}
	u := c.h.user(c.h.User)
	if len(rest) == 1 {
		if u = c.h.user(rest[0]); u == nil {
			c.errf("‘%s’: no such user", rest[0])
			return 1
		}
	}
	switch {
	case set['u']:
		if set['n'] {
			c.out.WriteString(u.Name + "\n")
		} else {
			fmt.Fprintf(&c.out, "%d\n", u.UID)
		}
	case set['g']:
		if set['n'] {
			c.out.WriteString(c.h.groupName(u.GID) + "\n")
		} else {
			fmt.Fprintf(&c.out, "%d\n", u.GID)
		}
	case set['G']:
		var gs []string
		for _, g := range append([]string{c.h.groupName(u.GID)}, u.Groups...) {
			if set['n'] {
				gs = append(gs, g)
			} else {
				gs = append(gs, strconv.Itoa(c.h.gid(g)))
			}
		}
		c.out.WriteString(strings.Join(gs, " ") + "\n")
	default:
		c.out.WriteString(c.idLine(u) + "\n")
	}
	return 0
}

func cmdWhoami(c *call) int {
	c.out.WriteString(c.h.User + "\n")
	return 0
}

func cmdGroups(c *call) int {
	name := c.h.User
	if len(c.args) > 1 {
		name = c.args[1]
	}
	u := c.h.user(name)
	if u == nil {
		c.errf("‘%s’: no such user", name)
		return 1
	}
	gs := append([]string{c.h.groupName(u.GID)}, u.Groups...)
	if len(c.args) > 1 {
		c.out.WriteString(name + " : ")
	}
	c.out.WriteString(strings.Join(gs, " ") + "\n")
	return 0
}

func cmdHostname(c *call) int {
	set, _, rest, ok := c.flags("IifsdAa", "")
	if !ok || len(rest) > 1 {
		return uncov
	}
	if len(rest) == 1 { // root's sets the kernel's name until the next boot, saying nothing
		if c.h.User != "root" {
			c.errf("you must be root to change the host name")
			return 1
		}
		return 0
	}
	switch {
	case set['I']:
		c.out.WriteString(c.h.Addr + " \n")
	case set['i']: // the name resolved as getaddrinfo does: /etc/hosts, then DNS
		addrs, _, _, res := c.h.lookup(c.h.Hostname)
		if res != resOK || len(addrs) == 0 {
			addrs = []string{c.h.Addr}
		}
		c.out.WriteString(strings.Join(addrs, " ") + "\n")
	case set['A']: // the names of the host's addresses, each with a space after
		for _, n := range c.h.fqdns() {
			c.out.WriteString(n + " ")
		}
		c.out.WriteString("\n")
	case set['a']:
		_, _, aliases, _ := c.h.hostsFile(c.h.Hostname)
		for _, n := range aliases {
			c.out.WriteString(n + " ")
		}
		c.out.WriteString("\n")
	case set['d'] && c.h.azure():
		c.out.WriteString(c.h.searchDomain() + "\n")
	case set['d']:
		c.out.WriteString("\n")
	case set['f'] && c.h.azure():
		// Azure DNS answers the short name with the vnet suffix; on-prem hosts resolve only via 127.0.1.1.
		c.out.WriteString(c.h.Hostname + "." + c.h.searchDomain() + "\n")
	default:
		c.out.WriteString(c.h.Hostname + "\n")
	}
	return 0
}

func cmdUname(c *call) int {
	set, _, rest, ok := c.flags("asnrvmpio", "")
	if !ok || len(rest) > 0 {
		return uncov
	}
	f := []struct {
		flag byte
		v    string
	}{{'s', "Linux"}, {'n', c.h.Hostname}, {'r', c.h.Release()}, {'v', c.h.kernelBuild()},
		{'m', "x86_64"}, {'p', "x86_64"}, {'i', "x86_64"}, {'o', "GNU/Linux"}}
	var parts []string
	for _, x := range f {
		if set['a'] || set[x.flag] {
			parts = append(parts, x.v)
		}
	}
	if len(parts) == 0 {
		parts = []string{"Linux"}
	}
	c.out.WriteString(strings.Join(parts, " ") + "\n")
	return 0
}

func cmdCat(c *call) int {
	_, _, rest, ok := c.flags("", "")
	if !ok {
		return uncov
	}
	return c.inputs(rest, func(_, d string) { c.out.WriteString(d) })
}

func cmdHead(c *call) int { return c.headTail(false) }
func cmdTail(c *call) int { return c.headTail(true) }

func (c *call) headTail(tail bool) int {
	// -N is the old form of -n N.
	if len(c.args) > 1 && len(c.args[1]) > 1 && c.args[1][0] == '-' && isDigits(c.args[1][1:]) {
		c.args = append([]string{c.args[0], "-n", c.args[1][1:]}, c.args[2:]...)
	}
	_, vals, rest, ok := c.flags("qv", "nc")
	if !ok {
		return uncov
	}
	n, bytes, fromStart := 10, false, false
	spec := vals['n']
	if v, has := vals['c']; has {
		spec, bytes = v, true
	}
	if spec != "" {
		if tail && strings.HasPrefix(spec, "+") {
			fromStart, spec = true, spec[1:]
		}
		v, err := strconv.Atoi(spec)
		if err != nil || v < 0 {
			return uncov
		}
		n = v
	}
	multi := len(rest) > 1
	first := true
	return c.inputs(rest, func(name, d string) {
		if multi {
			if !first {
				c.out.WriteString("\n")
			}
			fmt.Fprintf(&c.out, "==> %s <==\n", name)
		}
		first = false
		if bytes {
			switch {
			case tail && fromStart:
				d = d[min(len(d), max(0, n-1)):]
			case tail:
				d = d[max(0, len(d)-n):]
			default:
				d = d[:min(n, len(d))]
			}
			c.out.WriteString(d)
			return
		}
		lines := strings.SplitAfter(d, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		switch {
		case tail && fromStart:
			lines = lines[min(len(lines), max(0, n-1)):]
		case tail:
			lines = lines[max(0, len(lines)-n):]
		default:
			lines = lines[:min(n, len(lines))]
		}
		c.out.WriteString(strings.Join(lines, ""))
	})
}

func cmdWc(c *call) int {
	set, _, rest, ok := c.flags("lwcm", "")
	if !ok {
		return uncov
	}
	if !set['l'] && !set['w'] && !set['c'] && !set['m'] {
		set['l'], set['w'], set['c'] = true, true, true
	}
	type row struct {
		n    []int
		name string
	}
	var rows []row
	tot := make([]int, 3)
	code := c.inputs(rest, func(name, d string) {
		counts := []int{strings.Count(d, "\n"), len(strings.Fields(d)), len(d)}
		var n []int
		for i, f := range []byte("lwc") {
			if set[f] || f == 'c' && set['m'] {
				n = append(n, counts[i])
				tot[i] += counts[i]
			}
		}
		if len(rest) == 0 {
			name = ""
		}
		rows = append(rows, row{n, name})
	})
	if len(rows) > 1 {
		var n []int
		for i, f := range []byte("lwc") {
			if set[f] || f == 'c' && set['m'] {
				n = append(n, tot[i])
			}
		}
		rows = append(rows, row{n, "total"})
	}
	if len(rows) == 0 {
		return code
	}
	width := 1
	if len(rows[0].n) > 1 || len(rows) > 1 {
		width = len(strconv.Itoa(max(tot[0], tot[1], tot[2])))
		if len(rest) == 0 {
			width = 7
		}
	}
	for _, r := range rows {
		var parts []string
		for _, v := range r.n {
			parts = append(parts, fmt.Sprintf("%*d", width, v))
		}
		line := strings.Join(parts, " ")
		if r.name != "" {
			line += " " + r.name
		}
		c.out.WriteString(line + "\n")
	}
	return code
}

// breToERE turns a POSIX basic regular expression into Go's syntax.
func breToERE(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		ch := p[i]
		if ch == '\\' && i+1 < len(p) {
			n := p[i+1]
			i++
			if strings.IndexByte("(){}|+?", n) >= 0 {
				b.WriteByte(n)
			} else {
				b.WriteByte('\\')
				b.WriteByte(n)
			}
			continue
		}
		if strings.IndexByte("(){}|+?", ch) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// walk visits root and everything under it in name order, as the user can see it.
// fn returns false to not descend; denied gets directories the user cannot read.
func (c *call) walk(root string, fn func(p string, k kind) bool, denied func(p string)) {
	var visit func(p string, depth int)
	steps := 0
	visit = func(p string, depth int) {
		if steps++; steps > 50000 {
			return
		}
		ap := c.path(p)
		r := c.h.resolve(ap, depth == 0)
		k := c.h.kindOf(r)
		if k == none {
			return
		}
		if !fn(p, k) || k != dir {
			return
		}
		if !c.h.can(r, k, 4|1) {
			denied(p)
			return
		}
		kids := c.h.children(r)
		slices.SortFunc(kids, func(a, b string) int { return cmp.Compare(c.h.hash("htree:"+a), c.h.hash("htree:"+b)) }) // ext4 reads a directory in name-hash order
		for _, n := range kids {
			visit(strings.TrimSuffix(p, "/")+"/"+n, depth+1)
		}
	}
	visit(root, 0)
}

// cmdFind is GNU find over the host's files. Its expression joins tests and actions with ( ),
// ! or -not, -a or -and (or nothing) and -o or -or; -print is implied when it has no action other
// than -prune. A test, action or option it does not know goes to the model.
func cmdFind(c *call) int {
	var roots []string
	a := c.args[1:]
	for len(a) > 0 && !strings.HasPrefix(a[0], "-") && a[0] != "!" && a[0] != "(" {
		roots, a = append(roots, a[0]), a[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	fp := &findParser{c: c, a: a, maxDepth: 1 << 30}
	expr := &findExpr{op: 't', test: func(*findEntry) bool { return true }}
	if len(a) > 0 {
		if expr = fp.or(); expr == nil || len(fp.a) > 0 {
			return uncov
		}
	}
	if !fp.acts {
		expr = &findExpr{op: 'a', l: expr, r: &findExpr{op: 't', test: func(e *findEntry) bool {
			c.out.WriteString(e.p + "\n")
			return true
		}}}
	}
	code := 0
	for _, root := range roots {
		if _, k := c.h.stat(c.path(root)); k == none {
			c.h.miss(c.path(root))
			fmt.Fprintf(&c.err, "find: ‘%s’: No such file or directory\n", root)
			code = 1
			continue
		}
		base := strings.Count(strings.TrimSuffix(root, "/"), "/")
		c.walk(root, func(p string, k kind) bool {
			if fp.over() {
				return false
			}
			depth := strings.Count(p, "/") - base
			if p == root {
				depth = 0
			}
			if depth > fp.maxDepth {
				return false
			}
			e := &findEntry{p: p, abs: c.h.resolve(c.path(p), depth == 0), k: k, depth: depth}
			if depth >= fp.minDepth {
				expr.eval(e)
			}
			return depth < fp.maxDepth && !e.prune
		}, func(p string) {
			fmt.Fprintf(&c.err, "find: ‘%s’: Permission denied\n", p)
			code = 1
		})
		if fp.over() {
			break
		}
	}
	for _, b := range fp.batches {
		for len(b.paths) > 0 && !fp.over() {
			n := min(len(b.paths), findBatchArgs)
			if fp.run(append(slices.Clone(b.words), b.paths[:n]...)) != 0 {
				code = 1
			}
			b.paths = b.paths[n:]
		}
	}
	return code
}

// findEntry is the file find's expression is evaluated on.
type findEntry struct {
	p, abs string // as find prints it, and resolved on the host
	k      kind
	depth  int
	prune  bool // -prune ran: do not descend
}

// findExpr is a node of find's expression: 't' a test or action, '!' not, 'a' and, 'o' or.
type findExpr struct {
	op   byte
	l, r *findExpr
	test func(*findEntry) bool
}

func (x *findExpr) eval(e *findEntry) bool {
	switch x.op {
	case '!':
		return !x.l.eval(e)
	case 'a':
		return x.l.eval(e) && x.r.eval(e)
	case 'o':
		return x.l.eval(e) || x.r.eval(e)
	}
	return x.test(e)
}

// findParser reads find's expression with GNU find's precedence: -o, then -a, then ! and ( ).
// Its methods return nil for an expression it does not cover.
type findParser struct {
	c                  *call
	a                  []string
	acts               bool // an action other than -prune: no -print implied
	maxDepth, minDepth int
	batches            []*findBatch // -exec ... {} + actions
	execs              int          // -exec commands run
}

func (fp *findParser) or() *findExpr {
	l := fp.and()
	for l != nil && len(fp.a) > 0 && (fp.a[0] == "-o" || fp.a[0] == "-or") {
		fp.a = fp.a[1:]
		r := fp.and()
		if r == nil {
			return nil
		}
		l = &findExpr{op: 'o', l: l, r: r}
	}
	return l
}

func (fp *findParser) and() *findExpr {
	l := fp.unary()
	for l != nil && len(fp.a) > 0 && fp.a[0] != "-o" && fp.a[0] != "-or" && fp.a[0] != ")" {
		if fp.a[0] == "-a" || fp.a[0] == "-and" {
			fp.a = fp.a[1:]
		}
		r := fp.unary()
		if r == nil {
			return nil
		}
		l = &findExpr{op: 'a', l: l, r: r}
	}
	return l
}

func (fp *findParser) unary() *findExpr {
	if len(fp.a) == 0 {
		return nil
	}
	switch fp.a[0] {
	case "!", "-not":
		fp.a = fp.a[1:]
		if x := fp.unary(); x != nil {
			return &findExpr{op: '!', l: x}
		}
		return nil
	case "(":
		fp.a = fp.a[1:]
		x := fp.or()
		if x == nil || len(fp.a) == 0 || fp.a[0] != ")" {
			return nil
		}
		fp.a = fp.a[1:]
		return x
	}
	return fp.primary()
}

func (fp *findParser) primary() *findExpr {
	c := fp.c
	op := fp.a[0]
	fp.a = fp.a[1:]
	arg := func() (string, bool) {
		if len(fp.a) == 0 {
			return "", false
		}
		v := fp.a[0]
		fp.a = fp.a[1:]
		return v, true
	}
	t := func(f func(*findEntry) bool) *findExpr { return &findExpr{op: 't', test: f} }
	switch op {
	case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename":
		v, ok := arg()
		if !ok {
			return nil
		}
		fold, whole := op[1] == 'i', op != "-name" && op != "-iname"
		return t(func(e *findEntry) bool {
			s := e.p
			if !whole {
				s = path.Base(s)
			}
			return findMatch(v, s, fold)
		})
	case "-type":
		v, ok := arg()
		if !ok || len(v) != 1 || !strings.Contains("fdl", v) {
			return nil
		}
		want := map[string]kind{"f": file, "d": dir, "l": link}[v]
		return t(func(e *findEntry) bool { return e.k == want })
	case "-maxdepth", "-mindepth":
		v, ok := arg()
		n, err := strconv.Atoi(v)
		if !ok || err != nil || n < 0 {
			return nil
		}
		if op == "-maxdepth" {
			fp.maxDepth = n
		} else {
			fp.minDepth = n
		}
		return t(func(*findEntry) bool { return true })
	case "-perm":
		v, ok := arg()
		if !ok {
			return nil
		}
		var bits uint32
		mode := "exact"
		switch {
		case v == "-u=s":
			bits, mode = 0o4000, "all"
		case v == "-g=s":
			bits, mode = 0o2000, "all"
		case v == "-o+w", v == "-o=w":
			bits, mode = 0o002, "all"
		default:
			if v[0] == '-' || v[0] == '/' {
				mode = map[byte]string{'-': "all", '/': "any"}[v[0]]
				v = v[1:]
			}
			n, err := strconv.ParseUint(v, 8, 32)
			if err != nil {
				return nil
			}
			bits = uint32(n)
		}
		return t(func(e *findEntry) bool {
			m, _, _ := c.h.meta(e.abs, e.k)
			switch mode {
			case "all":
				return m&bits == bits
			case "any":
				return m&bits != 0 || bits == 0
			}
			return m&0o7777 == bits
		})
	case "-user", "-group":
		v, ok := arg()
		if !ok {
			return nil
		}
		isUser := op == "-user"
		return t(func(e *findEntry) bool {
			_, o, g := c.h.meta(e.abs, e.k)
			if isUser {
				return o == v
			}
			return g == v
		})
	case "-writable", "-readable", "-executable":
		bit := map[string]uint32{"-writable": 2, "-readable": 4, "-executable": 1}[op]
		return t(func(e *findEntry) bool { return c.h.can(e.abs, e.k, bit) })
	case "-print", "-print0":
		fp.acts = true
		end := map[string]string{"-print": "\n", "-print0": "\x00"}[op]
		return t(func(e *findEntry) bool {
			c.out.WriteString(e.p + end)
			return true
		})
	case "-prune":
		return t(func(e *findEntry) bool {
			e.prune = true
			return true
		})
	case "-true", "-false":
		v := op == "-true"
		return t(func(*findEntry) bool { return v })
	case "-size":
		v, ok := arg()
		if !ok || v == "" {
			return nil
		}
		var rel byte
		if v[0] == '+' || v[0] == '-' {
			rel, v = v[0], v[1:]
		}
		unit := int64(512)
		if n := len(v); n > 0 {
			if u, ok := map[byte]int64{'c': 1, 'w': 2, 'b': 512, 'k': 1 << 10, 'M': 1 << 20, 'G': 1 << 30}[v[n-1]]; ok {
				unit, v = u, v[:n-1]
			}
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil
		}
		return t(func(e *findEntry) bool {
			units := (c.h.size(e.abs, e.k) + unit - 1) / unit // rounded up, as find counts
			switch rel {
			case '+':
				return units > n
			case '-':
				return units < n
			}
			return units == n
		})
	case "-exec":
		var words []string
		end := ""
		for len(fp.a) > 0 {
			w := fp.a[0]
			fp.a = fp.a[1:]
			if w == ";" || w == "+" && len(words) > 0 && words[len(words)-1] == "{}" {
				end = w
				break
			}
			words = append(words, w)
		}
		if end == "" || len(words) == 0 {
			return nil
		}
		fp.acts = true
		if end == ";" {
			return t(func(e *findEntry) bool {
				argv := make([]string, len(words))
				for i, w := range words {
					argv[i] = strings.ReplaceAll(w, "{}", e.p)
				}
				return fp.run(argv) == 0
			})
		}
		b := &findBatch{words: words[:len(words)-1]}
		fp.batches = append(fp.batches, b)
		return t(func(e *findEntry) bool {
			b.paths = append(b.paths, e.p)
			return true
		})
	}
	return nil // -newer, -delete, -execdir...: the model's
}

// findBatch is an -exec ... {} + action: the paths it gathered, run in groups after the walk.
type findBatch struct {
	words, paths []string
}

// findExecMax bounds the commands one find runs for -exec; findBatchArgs is how many paths an
// -exec ... + command gets at once (the kernel's ARG_MAX allows about that many short ones).
const (
	findExecMax   = 4096
	findBatchArgs = 4096
)

// over reports whether find must stop walking and running -exec commands: a stream is full, or the
// run is out of steps or time. It costs no step, so a plain walk keeps its own budget.
func (fp *findParser) over() bool {
	c := fp.c
	return c.out.Len() >= maxOut || c.err.Len() >= maxOut || c.s.steps >= spentAll || c.s.late()
}

// run runs an -exec command through the shell's own emulation (nothing is executed): its exit status.
// Each command costs a step; none runs once find is over.
func (fp *findParser) run(argv []string) int {
	c := fp.c
	if fp.execs++; fp.execs > findExecMax || fp.over() || c.s.spent() {
		return 1
	}
	if code, msg := c.s.execCheck(argv[0]); code != 0 {
		c.err.WriteString(wrapFail("find", argv[0], msg))
		return code
	}
	o, e := c.s.exec(argv, "")
	c.out.WriteString(o)
	c.err.WriteString(e)
	return c.s.last
}

// findMatch is fnmatch without FNM_PATHNAME, as find's tests use it: * and ? match a / too.
func findMatch(pat, s string, fold bool) bool {
	if fold {
		pat, s = strings.ToLower(pat), strings.ToLower(s)
	}
	m, _ := path.Match(strings.ReplaceAll(pat, "/", "\x00"), strings.ReplaceAll(s, "/", "\x00"))
	return m
}

// cmdEnv runs a command (or prints the environment) with -i, -u NAME and NAME=VALUE applied for it alone.
func cmdEnv(c *call) int {
	env := maps.Clone(c.s.env)
	args := c.args[1:]
	for len(args) > 0 {
		switch a := args[0]; {
		case a == "-i" || a == "-" || a == "--ignore-environment":
			env = map[string]string{}
		case a == "-u" && len(args) > 1:
			delete(env, args[1])
			args = args[1:]
		case strings.HasPrefix(a, "-"):
			return uncov
		case strings.Contains(a, "=") && !strings.HasPrefix(a, "="):
			k, v, _ := strings.Cut(a, "=")
			env[k] = v
		default:
			goto run
		}
		args = args[1:]
	}
run:
	saved := c.s.env
	c.s.env = env
	defer func() { c.s.env = saved }()
	if len(args) == 0 {
		pc := &call{s: c.s, h: c.h, args: []string{"env"}}
		code := cmdPrintenv(pc)
		c.out.WriteString(pc.out.String())
		return code
	}
	if code, msg := c.s.execCheck(args[0]); code != 0 {
		c.err.WriteString(wrapFail("env", args[0], msg))
		return code
	}
	o, e := c.s.exec(args, c.in)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return c.s.last
}

func cmdPrintenv(c *call) int {
	if len(c.args) > 1 && c.args[0] == "printenv" {
		code := 0
		for _, k := range c.args[1:] {
			if v, ok := c.s.env[k]; ok {
				c.out.WriteString(v + "\n")
			} else {
				code = 1
			}
		}
		return code
	}
	keys := make([]string, 0, len(c.s.env))
	for k := range c.s.env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c.out.WriteString(k + "=" + c.s.env[k] + "\n")
	}
	return 0
}

func cmdWhich(c *call) int {
	code := 0
	for _, n := range c.args[1:] {
		if strings.HasPrefix(n, "-") {
			continue
		}
		if p, ok := c.s.lookPath(n); ok {
			c.out.WriteString(p + "\n")
		} else {
			code = 1
		}
	}
	return code
}

func cmdBase64(c *call) int {
	set, vals, rest, ok := c.flags("di", "w")
	if !ok || len(rest) > 1 {
		return uncov
	}
	return c.inputs(rest, func(_, d string) {
		if set['d'] {
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(d), ""))
			c.out.Write(b)
			if err != nil {
				c.errf("invalid input")
			}
			return
		}
		enc := base64.StdEncoding.EncodeToString([]byte(d))
		w := 76
		if v, has := vals['w']; has {
			w, _ = strconv.Atoi(v)
		}
		for w > 0 && len(enc) > w {
			c.out.WriteString(enc[:w] + "\n")
			enc = enc[w:]
		}
		if enc != "" || w == 0 {
			c.out.WriteString(enc + "\n")
		}
	})
}

func cmdSum(c *call) int {
	_, _, rest, ok := c.flags("b", "")
	if !ok {
		return uncov
	}
	return c.inputs(rest, func(name, d string) {
		if c.args[0] == "md5sum" {
			fmt.Fprintf(&c.out, "%x  %s\n", md5.Sum([]byte(d)), name)
		} else {
			fmt.Fprintf(&c.out, "%x  %s\n", sha256.Sum256([]byte(d)), name)
		}
	})
}

func lines(d string) []string {
	if d == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(d, "\n"), "\n")
}

func cmdSort(c *call) int {
	set, _, rest, ok := c.flags("rnuf", "")
	if !ok {
		return uncov
	}
	var all []string
	code := c.inputs(rest, func(_, d string) { all = append(all, lines(d)...) })
	key := func(s string) string {
		if set['f'] {
			return strings.ToLower(s)
		}
		return s
	}
	sort.SliceStable(all, func(i, j int) bool {
		if set['n'] {
			a, _ := strconv.ParseFloat(strings.Fields(all[i] + " 0")[0], 64)
			b, _ := strconv.ParseFloat(strings.Fields(all[j] + " 0")[0], 64)
			if a != b {
				return a < b != set['r']
			}
		}
		return key(all[i]) < key(all[j]) != set['r']
	})
	if set['u'] {
		all = slices.Compact(all)
	}
	for _, l := range all {
		c.out.WriteString(l + "\n")
	}
	return code
}

func cmdUniq(c *call) int {
	set, _, rest, ok := c.flags("cdu", "")
	if !ok || len(rest) > 1 {
		return uncov
	}
	return c.inputs(rest, func(_, d string) {
		ls := lines(d)
		for i := 0; i < len(ls); {
			j := i
			for j < len(ls) && ls[j] == ls[i] {
				j++
			}
			n := j - i
			if (!set['d'] || n > 1) && (!set['u'] || n == 1) {
				if set['c'] {
					fmt.Fprintf(&c.out, "%7d %s\n", n, ls[i])
				} else {
					c.out.WriteString(ls[i] + "\n")
				}
			}
			i = j
		}
	})
}

// fieldList parses cut's LIST (1,3-5,7-) into a predicate on 1-based positions.
func fieldList(spec string) (func(int) bool, bool) {
	type rng struct{ a, b int }
	var rs []rng
	for _, part := range strings.Split(spec, ",") {
		a, b, isRange := strings.Cut(part, "-")
		lo, hi := 1, 1<<30
		var err error
		if a != "" {
			if lo, err = strconv.Atoi(a); err != nil || lo < 1 {
				return nil, false
			}
		}
		if !isRange {
			hi = lo
		} else if b != "" {
			if hi, err = strconv.Atoi(b); err != nil {
				return nil, false
			}
		}
		rs = append(rs, rng{lo, hi})
	}
	return func(i int) bool {
		return slices.ContainsFunc(rs, func(r rng) bool { return i >= r.a && i <= r.b })
	}, true
}

func cmdCut(c *call) int {
	_, vals, rest, ok := c.flags("s", "dfc")
	if !ok {
		return uncov
	}
	delim := "\t"
	if d, has := vals['d']; has {
		if len(d) != 1 {
			c.errf("the delimiter must be a single character")
			return 1
		}
		delim = d
	}
	spec, chars := vals['f'], false
	if v, has := vals['c']; has {
		spec, chars = v, true
	}
	in, good := fieldList(spec)
	if !good {
		return uncov
	}
	return c.inputs(rest, func(_, d string) {
		for _, l := range lines(d) {
			var parts []string
			if chars {
				var b strings.Builder
				for i := 0; i < len(l); i++ {
					if in(i + 1) {
						b.WriteByte(l[i])
					}
				}
				c.out.WriteString(b.String() + "\n")
				continue
			}
			if !strings.Contains(l, delim) {
				c.out.WriteString(l + "\n")
				continue
			}
			for i, f := range strings.Split(l, delim) {
				if in(i + 1) {
					parts = append(parts, f)
				}
			}
			c.out.WriteString(strings.Join(parts, delim) + "\n")
		}
	})
}

// trSet expands a tr SET: ranges and the common classes.
func trSet(s string) (string, bool) {
	classes := map[string]string{"[:upper:]": "A-Z", "[:lower:]": "a-z", "[:digit:]": "0-9", "[:space:]": " \t\n\r\v\f", "[:alnum:]": "A-Za-z0-9", "[:alpha:]": "A-Za-z"}
	for k, v := range classes {
		s = strings.ReplaceAll(s, k, v)
	}
	if strings.Contains(s, "[:") {
		return "", false
	}
	s = trEscapes(s)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if i+2 < len(s) && s[i+1] == '-' && s[i] <= s[i+2] {
			for ch := int(s[i]); ch <= int(s[i+2]); ch++ {
				b.WriteByte(byte(ch))
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

// trEscapes decodes tr's backslash escapes: \n \t \r \v \f \a \b \\, \NNN (one to three octal
// digits, so "\0" is NUL, as in tr "\0" "\n" < /proc/<pid>/environ), and \c for any other c.
func trEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if j := i; s[j] >= '0' && s[j] <= '7' {
			n := 0
			for ; j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7'; j++ {
				n = n*8 + int(s[j]-'0')
			}
			b.WriteByte(byte(n))
			i = j - 1
			continue
		}
		if e, ok := map[byte]byte{'n': '\n', 't': '\t', 'r': '\r', 'v': '\v', 'f': '\f', 'a': '\a', 'b': '\b'}[s[i]]; ok {
			b.WriteByte(e)
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func cmdTr(c *call) int {
	set, _, rest, ok := c.flags("d", "")
	if !ok || len(rest) == 0 || len(rest) > 2 || set['d'] != (len(rest) == 1) {
		return uncov
	}
	from, ok1 := trSet(rest[0])
	if !ok1 {
		return uncov
	}
	m := map[byte]int{}
	if set['d'] {
		for i := 0; i < len(from); i++ {
			m[from[i]] = -1
		}
	} else {
		to, ok2 := trSet(rest[1])
		if !ok2 || to == "" {
			return uncov
		}
		for i := 0; i < len(from); i++ {
			m[from[i]] = int(to[min(i, len(to)-1)])
		}
	}
	var b strings.Builder
	for i := 0; i < len(c.in); i++ {
		v, has := m[c.in[i]]
		switch {
		case !has:
			b.WriteByte(c.in[i])
		case v >= 0:
			b.WriteByte(byte(v))
		}
	}
	c.out.WriteString(b.String())
	return 0
}

func cmdTee(c *call) int {
	set, _, rest, ok := c.flags("a", "")
	if !ok {
		return uncov
	}
	code := 0
	for _, f := range rest {
		if err := c.h.write(c.path(f), c.in, set['a']); err != nil {
			c.errf("%s: %v", f, err)
			code = 1
		}
	}
	c.out.WriteString(c.in)
	return code
}

func cmdTouch(c *call) int {
	_, _, rest, ok := c.flags("", "")
	if !ok || len(rest) == 0 {
		return uncov
	}
	code := 0
	for _, f := range rest {
		p := c.path(f)
		if r, k := c.h.stat(p); k == dir {
			if !c.h.reachable(r) || !c.h.can(r, dir, 2) {
				c.errf("cannot touch '%s': Permission denied", f)
				code = 1
			} else {
				c.h.change(r, Change{Dir: true})
			}
			continue
		}
		if err := c.h.write(p, "", true); err != nil { // appending nothing: same check and new mtime
			c.errf("cannot touch '%s': %v", f, err)
			code = 1
		}
	}
	return code
}

func cmdMkdir(c *call) int {
	set, vals, rest, ok := c.flags("pv", "m")
	if !ok || len(rest) == 0 {
		return uncov
	}
	code := 0
	for _, f := range rest {
		p := c.path(f)
		if set['p'] {
			var todo []string
			for q := p; q != "/"; q = path.Dir(q) {
				if _, k := c.h.stat(q); k != none {
					break
				}
				todo = append([]string{q}, todo...)
			}
			for _, q := range todo {
				if err := c.h.mkdir(q); err != nil {
					c.errf("cannot create directory '%s': %v", f, err)
					code = 1
					break
				}
			}
			continue
		}
		if err := c.h.mkdir(p); err != nil {
			c.errf("cannot create directory '%s': %v", f, err)
			code = 1
		}
	}
	if mode, has := vals['m']; has && code == 0 { // the mode applies to the folders named, once they exist
		c.s.exec(append([]string{"chmod", mode}, rest...), "")
		code = c.s.last
	}
	return code
}

func cmdRm(c *call) int {
	set, _, rest, ok := c.flags("rRfv", "")
	if !ok {
		return uncov
	}
	code := 0
	for _, f := range rest {
		err := c.h.remove(c.path(f), set['r'] || set['R'])
		switch {
		case err == nil:
		case err == enoent && set['f']:
		case err == eisdir:
			c.errf("cannot remove '%s': Is a directory", f)
			code = 1
		default:
			c.errf("cannot remove '%s': %v", f, err)
			code = 1
		}
	}
	return code
}

func cmdCp(c *call) int { return c.copyMove(false) }
func cmdMv(c *call) int { return c.copyMove(true) }

func (c *call) copyMove(move bool) int {
	set, _, rest, ok := c.flags("fpva", "")
	if !ok || len(rest) != 2 {
		return uncov
	}
	src, dst := c.path(rest[0]), c.path(rest[1])
	if _, k := c.h.stat(dst); k == dir {
		dst = path.Join(dst, path.Base(src))
	}
	r, sk := c.h.stat(src)
	if sk == dir {
		return uncov
	}
	data, err := c.h.read(src)
	if err != nil {
		c.errf("cannot stat '%s': %v", rest[0], err)
		return 1
	}
	rd, dk := c.h.stat(dst)
	mode, _, _ := c.h.meta(r, sk)
	mtime := c.h.mtime(r).Unix()
	size, sys := c.h.Sizes[r]
	spec, bulky := c.h.Bulk[r]
	if bulky {
		data = "" // the copy refers to the same generated bytes: nothing new to store
	}
	if err := c.h.write(dst, data, false); err != nil {
		verb := "cannot create regular file"
		if move {
			verb = "cannot move '" + rest[0] + "' to"
		}
		c.errf("%s '%s': %v", verb, rest[1], err)
		return 1
	}
	// The new file's mode: mv keeps it, cp gives the source's less the umask (-p and -a keep it);
	// a copy over an existing file keeps that file's mode.
	ch := c.h.Changes[rd]
	if dk == none || move || set['p'] || set['a'] {
		m := mode &^ c.h.umask()
		if move || set['p'] || set['a'] {
			m = mode
		}
		ch.Meta = fmt.Sprintf("%04o%s", m, strings.TrimLeft(c.h.newMeta(0), "0"))
		if move { // a rename keeps the owner too
			_, o, g := c.h.meta(r, sk)
			ch.Meta = fmt.Sprintf("%04o %s %s", m, o, g)
		}
		c.h.Meta[rd] = ch.Meta
	}
	if move || set['p'] || set['a'] {
		ch.Mtime = mtime
	}
	if sys { // a copy of a system program is that program, not a dropped one
		ch.Exe, ch.Tool, ch.Size = nil, "sys:"+path.Join(path.Dir(r), c.h.progName(r)), size
		if o, ok := c.h.Copies[r]; ok {
			ch.Tool = "sys:" + o
		}
		c.h.copyOf(rd, ch.Tool[4:], size)
	}
	if bulky {
		ch.Tool, ch.Size = "bulk:"+spec.Name, spec.Size
		c.h.Bulk[rd] = spec
	}
	c.h.change(rd, ch)
	if move {
		if err := c.h.remove(src, false); err != nil {
			c.errf("cannot remove '%s': %v", rest[0], err)
			return 1
		}
	}
	return 0
}

func cmdChmod(c *call) int {
	if len(c.args) < 3 {
		return uncov
	}
	spec, code := c.args[1], 0
	for _, f := range c.args[2:] {
		p := c.h.resolve(c.path(f), true)
		k := c.h.kindOf(p)
		if k == none || !c.h.reachable(p) {
			c.errf("cannot access '%s': No such file or directory", f)
			code = 1
			continue
		}
		mode, owner, group := c.h.meta(p, k)
		if owner != c.h.User && c.h.User != "root" {
			c.errf("changing permissions of '%s': Operation not permitted", f)
			code = 1
			continue
		}
		nm, good := chmodMode(spec, mode, c.h.umask())
		if !good {
			return uncov
		}
		m := fmt.Sprintf("%04o %s %s", nm, owner, group)
		c.h.Meta[p] = m
		ch := Change{Meta: m, Dir: k == dir, Mtime: c.h.mtime(p).Unix()} // chmod keeps the time
		if s, ok := c.h.Bulk[p]; ok && k == file {
			ch.Tool, ch.Size = "bulk:"+s.Name, s.Size
		} else if k == file {
			ch.Data = c.h.content(p) // no new Exe: a mode change is no new drop, but a drop earlier in this run stays one
			ch.Exe = c.h.Changes[p].Exe
		}
		c.h.change(p, ch)
	}
	return code
}

// chmodMode applies an octal or symbolic ([ugoa]*[+-=][rwxst]+) mode. With no who letters the
// umask's bits are left alone, as GNU chmod does.
func chmodMode(spec string, mode, umask uint32) (uint32, bool) {
	if n, err := strconv.ParseUint(spec, 8, 32); err == nil {
		return uint32(n), true
	}
	for _, clause := range strings.Split(spec, ",") {
		i := strings.IndexAny(clause, "+-=")
		if i < 0 {
			return 0, false
		}
		who, op, perms := clause[:i], clause[i], clause[i+1:]
		masked := who == ""
		if who == "" || who == "a" {
			who = "ugo"
		}
		var mask, affected uint32
		for _, w := range who {
			shift := map[rune]uint{'u': 6, 'g': 3, 'o': 0}[w]
			if !strings.ContainsRune("ugo", w) {
				return 0, false
			}
			affected |= 7 << shift
			for _, p := range perms {
				switch p {
				case 'r':
					mask |= 4 << shift
				case 'w':
					mask |= 2 << shift
				case 'x':
					mask |= 1 << shift
				case 's':
					mask |= map[rune]uint32{'u': 0o4000, 'g': 0o2000}[w]
				case 't':
					mask |= 0o1000
				default:
					return 0, false
				}
			}
		}
		if masked {
			mask &^= umask
			affected &^= umask
		}
		switch op {
		case '+':
			mode |= mask
		case '-':
			mode &^= mask
		case '=':
			mode = mode&^affected | mask
		}
	}
	return mode, true
}

func cmdDate(c *call) int {
	now := c.s.now().UTC()
	if len(c.args) == 1 {
		c.out.WriteString(now.Format("Mon Jan _2 15:04:05 MST 2006") + "\n")
		return 0
	}
	if len(c.args) != 2 || !strings.HasPrefix(c.args[1], "+") {
		return uncov
	}
	repl := map[byte]string{'Y': "2006", 'm': "01", 'd': "02", 'H': "15", 'M': "04", 'S': "05", 'F': "2006-01-02",
		'T': "15:04:05", 'a': "Mon", 'b': "Jan", 'Z': "MST", 'y': "06", 'A': "Monday", 'B': "January", 'z': "-0700"}
	var b strings.Builder
	f := c.args[1][1:]
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		switch f[i] {
		case 's':
			b.WriteString(strconv.FormatInt(now.Unix(), 10))
		case '%':
			b.WriteByte('%')
		case 'n':
			b.WriteByte('\n')
		default:
			l, ok := repl[f[i]]
			if !ok {
				return uncov
			}
			b.WriteString(now.Format(l))
		}
	}
	c.out.WriteString(b.String() + "\n")
	return 0
}

// bootTime is when the host last started. Hosts restart on a fixed cycle (patch reboots every
// uptime_days+30 days, at a per-host phase), so boot times are consistent over time: uptime grows
// until the next reboot, and a reboot is never put in the past.
func (h *Host) bootTime() time.Time {
	cycle := time.Duration(h.UptimeD+30) * 24 * time.Hour
	start := time.Unix(0, 0).Add(time.Duration(h.hash("boot") % uint64(cycle)))
	return start.Add(time.Since(start) / cycle * cycle).UTC().Truncate(time.Second)
}

// BootTime is when the host last booted, as uptime, last and its logs have it.
func (h *Host) BootTime() time.Time { return h.bootTime() }

// PidAt is the pid the host gave a process started at t (see pidAt).
func (h *Host) PidAt(t time.Time) int { return h.pidAt(t) }

// up is how long the host has been up, on the run's clock (after its sleeps).
func (h *Host) up() time.Duration { return h.now().Sub(h.bootTime()) }

func cmdUptime(c *call) int {
	now := c.s.now()
	up := now.Sub(c.h.bootTime())
	d, hh, mm := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
	if len(c.args) > 1 {
		if c.args[1] == "-p" {
			var parts []string // procps leaves out what is zero and says 1 week, not 1 weeks
			for _, u := range []struct {
				n    int
				unit string
			}{{d / 7, "week"}, {d % 7, "day"}, {hh, "hour"}, {mm, "minute"}} {
				if u.n > 0 {
					parts = append(parts, fmt.Sprintf("%d %s", u.n, u.unit+map[bool]string{true: "s"}[u.n > 1]))
				}
			}
			fmt.Fprintf(&c.out, "up %s\n", strings.Join(parts, ", "))
			return 0
		}
		if c.args[1] == "-s" {
			c.out.WriteString(c.h.bootTime().UTC().Format("2006-01-02 15:04:05\n"))
			return 0
		}
		return uncov
	}
	c.out.WriteString(uptimeAt(c.h, now))
	return 0
}

func cmdSleep(c *call) int {
	if len(c.args) != 2 {
		return uncov
	}
	v := c.args[1]
	mult := 1.0
	switch {
	case strings.HasSuffix(v, "m"):
		mult, v = 60, strings.TrimSuffix(v, "m")
	case strings.HasSuffix(v, "s"):
		v = strings.TrimSuffix(v, "s")
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || !(n >= 0) { // GNU sleep refuses nan
		c.errf("invalid time interval ‘%s’", c.args[1])
		return 1
	}
	c.s.out.Sleep += n * mult // in the background the job holds it, not the line
	return 0
}

// A filesystem as df shows it, sizes in 1K blocks.
type dfRow struct {
	src        string
	size, used int64
	avail      int64
	mount      string
}

// dfRows are an on-prem LVM install's mounts, or an Azure VM's (root on /dev/root, the
// resource disk on /mnt); the tmpfs sizes follow free's 8 GiB.
func (h *Host) dfRows() []dfRow {
	total := h.mem().total
	shm, run := total/2&^3, (total/10+3)&^3
	runUsed := int64(1104 + h.hash("df-run")%48*4)
	if h.azure() {
		root, rootUsed, rows := int64(64989528), int64(21673860), []dfRow{}
		if h.salt().Active() { // a 30, 64 or 128 GiB OS disk, filled as far as its life has taken it
			disk := []int64{30, 64, 64, 128}[h.hash("df-disk")%4] << 20
			root = (disk - 113664) * 64989528 / 66994176
			rootUsed = root * int64(12+h.hash("df-used")%40) / 100
		}
		rows = append(rows, dfRow{"/dev/root", root, rootUsed, root - rootUsed - 16384, "/"}, dfRow{"tmpfs", shm, 0, shm, "/dev/shm"},
			dfRow{"tmpfs", run, runUsed, run - runUsed, "/run"}, dfRow{"tmpfs", 5120, 0, 5120, "/run/lock"},
			dfRow{"/dev/sda15", 106858, 6186, 100673, "/boot/efi"})
		if h.NoexecTmp {
			rows = append(rows, dfRow{"tmpfs", cisTmp, h.tmpUsed(), cisTmp - h.tmpUsed(), "/tmp"})
		}
		rows = append(rows, h.snapRows()...)
		if !h.salt().Active() || h.hash("df-temp")%2 == 0 { // a Ddsv5's local temp disk; a Dsv5 has none
			tmp := int64(16408452)
			if h.salt().Active() {
				tmp = 76914652
			}
			rows = append(rows, dfRow{"/dev/sdb1", tmp, 28, tmp - 28 - tmp*521/10000, "/mnt"})
		}
		return append(rows, h.userRun(total)...)
	}
	rootUsed := int64(21366284)
	if h.salt().Active() {
		rootUsed = 50254368 * int64(10+h.hash("df-used")%45) / 100
	}
	rows := []dfRow{{"tmpfs", run, runUsed + 100, run - runUsed - 100, "/run"}, {"/dev/mapper/ubuntu--vg-ubuntu--lv", 50254368, rootUsed, 50254368 - rootUsed - 2585776, "/"},
		{"tmpfs", shm, 0, shm, "/dev/shm"}, {"tmpfs", 5120, 0, 5120, "/run/lock"}}
	if h.NoexecTmp {
		rows = append(rows, dfRow{"tmpfs", cisTmp, h.tmpUsed(), cisTmp - h.tmpUsed(), "/tmp"})
	}
	rows = append(rows, h.snapRows()...)
	rows = append(rows, dfRow{"/dev/sda2", 2021216, 258228, 1641836, "/boot"})
	return append(rows, h.userRun(total)...)
}

// snapRows are the squashfs mounts of the snaps 22.04 seeds (core20, lxd, snapd), at the revisions
// their stable channels had at this host's last refresh check (snapd's four a day), with the one
// before still mounted (refresh.retain=2) unless the snap has not been refreshed since it came.
func (h *Host) snapRows() []dfRow {
	if !slices.ContainsFunc(h.Procs, func(p Proc) bool { return strings.HasSuffix(p.Cmd, "/snapd") }) {
		return nil
	}
	at := time.Now().Add(-time.Duration(h.mixed("snap-refresh")%(6*3600)) * time.Second)
	var rows []dfRow
	for _, sn := range []struct {
		name      string
		rev, step int64 // the stable revision of March 2025, and how far each stable release moves it
		days      int   // between stable releases
		kb        int64
	}{{"core20", 2501, 28, 34, 65408}, {"lxd", 31333, 410, 42, 94080}, {"snapd", 23771, 240, 31, 39808}} {
		rev := func(i int64) int64 { // the store numbers every architecture's and channel's builds, so releases skip a few
			x := fnv.New64a()
			fmt.Fprint(x, sn.name, i)
			return sn.rev + i*sn.step + int64(x.Sum64()%uint64(sn.step/3))
		}
		n := int64(at.Sub(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)) / (time.Duration(sn.days) * 24 * time.Hour))
		if old := h.mixed("snap-old-" + sn.name); old%3 != 0 {
			kb := sn.kb - int64(old%9)*128
			rows = append(rows, dfRow{"", kb, kb, 0, fmt.Sprintf("/snap/%s/%d", sn.name, rev(n-1))})
		}
		rows = append(rows, dfRow{"", sn.kb, sn.kb, 0, fmt.Sprintf("/snap/%s/%d", sn.name, rev(n))})
	}
	for i := range rows {
		rows[i].src = fmt.Sprintf("/dev/loop%d", i)
	}
	return rows
}

// userRun is the logged-in user's runtime directory, which logind mounts at login (10% of memory).
func (h *Host) userRun(total int64) []dfRow {
	u := h.user(h.User)
	if h.live == nil || u == nil || u.UID == 0 {
		return nil
	}
	n := (total/10 + 3) &^ 3
	return []dfRow{{"tmpfs", n, 4, n - 4, fmt.Sprintf("/run/user/%d", u.UID)}}
}

// dfHuman is df -h's size: powers of 1024 rounded up, one decimal below 10.
func dfHuman(kb int64) string {
	if kb == 0 {
		return "0"
	}
	v, units := float64(kb), "KMGTP"
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if v < 10 {
		v = math.Ceil(v*10) / 10
		if v < 10 {
			return fmt.Sprintf("%.1f%c", v, units[i])
		}
	}
	return fmt.Sprintf("%.0f%c", math.Ceil(v), units[i])
}

func cmdDf(c *call) int {
	set, _, rest, ok := c.flags("hk", "")
	if !ok || len(rest) > 0 {
		return uncov
	}
	head := []string{"Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"}
	num := func(kb int64) string { return fmt.Sprint(kb) }
	if set['h'] {
		head[1], head[3], num = "Size", "Avail", dfHuman
	}
	rows := [][]string{head}
	for _, r := range c.h.dfRows() {
		pct := "0%"
		if r.used > 0 {
			pct = fmt.Sprintf("%d%%", (r.used*100+r.used+r.avail-1)/(r.used+r.avail))
		}
		rows = append(rows, []string{r.src, num(r.size), num(r.used), num(r.avail), pct, r.mount})
	}
	// GNU df: each column as wide as its widest cell (at least df's minimums), one space apart.
	w := []int{14, 5, 5, 5, 4, 0}
	for _, r := range rows {
		for i, cell := range r {
			w[i] = max(w[i], len(cell))
		}
	}
	for _, r := range rows {
		fmt.Fprintf(&c.out, "%-*s %*s %*s %*s %*s %s\n", w[0], r[0], w[1], r[1], w[2], r[2], w[3], r[3], w[4], r[4], r[5])
	}
	return 0
}

// cmdFree is procps-ng 3.3.17's free: one unit (-b, -k, -m, -g, --kilo ... --pebi; a second is an
// error), -h and --si, and the -l, -t and -w rows and columns. -s and -c (repeat) are the model's.
func cmdFree(c *call) int {
	exp, units, si, human, lohi, total, wide := 0, 0, false, false, false, false, false
	unit := func(e int, s bool) func() { return func() { exp, units, si = e, units+1, si || s } }
	on := func(b *bool) func() { return func() { *b = true } }
	long := map[string]func(){"bytes": unit(1, false), "kilo": unit(2, true), "mega": unit(3, true), "giga": unit(4, true),
		"tera": unit(5, true), "peta": unit(6, true), "kibi": unit(2, false), "mebi": unit(3, false), "gibi": unit(4, false),
		"tebi": unit(5, false), "pebi": unit(6, false), "human": on(&human), "si": on(&si), "lohi": on(&lohi),
		"total": on(&total), "wide": on(&wide), "seconds": nil, "count": nil, "help": nil, "version": nil}
	short := map[byte]func(){'b': long["bytes"], 'k': long["kibi"], 'm': long["mebi"], 'g': long["gibi"], 'h': long["human"],
		'l': long["lohi"], 't': long["total"], 'w': long["wide"]}
	for _, a := range c.args[1:] {
		if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
			return uncov
		}
		var fns []func()
		if name, ok := strings.CutPrefix(a, "--"); ok {
			fn, found := long[name]
			for n, f := range long { // getopt takes a unique abbreviation
				if !found && strings.HasPrefix(n, name) {
					fns = append(fns, f)
				}
			}
			if found {
				fns = []func(){fn}
			}
			if len(fns) != 1 {
				return uncov
			}
		} else {
			for i := 1; i < len(a); i++ {
				fns = append(fns, short[a[i]])
			}
		}
		for _, fn := range fns {
			if fn == nil {
				return uncov
			}
			if fn(); units > 1 {
				c.err.WriteString("free: Multiple unit options doesn't make sense.\n")
				return 1
			}
		}
	}
	base := 1024.0
	if si {
		base = 1000
	}
	scale := func(kb int64) string { // scale_size: a size in kB as free prints it
		b := kb * 1024
		if !human {
			switch exp {
			case 0:
				return strconv.FormatInt(kb, 10)
			case 1:
				return strconv.FormatInt(b, 10)
			}
			return strconv.FormatInt(b/int64(math.Pow(base, float64(exp-1))), 10)
		}
		s := strconv.FormatInt(b, 10) + "B"
		width, iec := 5, "i" // -h: the first of x.y and x that fits, in the smallest unit
		if si {
			width, iec = 4, ""
		}
		for i := 1; len(s) > 4 && i <= 5; i++ {
			v := float64(b) / math.Pow(base, float64(i))
			u := string("KMGTP"[i-1]) + iec
			if s = fmt.Sprintf("%.1f%s", float64(float32(v)), u); len(s) > width {
				s = strconv.FormatInt(int64(v), 10) + u
			}
			if len(s) <= width {
				break
			}
		}
		return s
	}
	row := func(label string, v ...int64) {
		fmt.Fprintf(&c.out, "%-9s%11s", label, scale(v[0]))
		for _, x := range v[1:] {
			fmt.Fprintf(&c.out, " %11s", scale(x))
		}
		c.out.WriteByte('\n')
	}
	m := c.h.mem()
	if wide {
		c.out.WriteString("               total        used        free      shared     buffers       cache   available\n")
		row("Mem:", m.total, m.used(), m.free, m.shared, m.buffers, m.cached+m.slab, m.avail)
	} else {
		c.out.WriteString("               total        used        free      shared  buff/cache   available\n")
		row("Mem:", m.total, m.used(), m.free, m.shared, m.buffers+m.cached+m.slab, m.avail)
	}
	if lohi { // x86_64 has no high memory: Low is all of it
		row("Low:", m.total, m.total-m.free, m.free)
		row("High:", 0, 0, 0)
	}
	row("Swap:", m.swap, 0, m.swap)
	if total {
		row("Total:", m.total+m.swap, m.used(), m.free+m.swap)
	}
	return 0
}

func cmdSudo(c *call) int {
	if c.h.User == "root" {
		return asRoot(c)
	}
	if bad := SudoArgError(c.args); bad != "" {
		c.err.WriteString(bad)
		return 1
	}
	_, _, _, ok := c.flags("nlSkiuE", "")
	switch {
	case slices.Contains(c.args, "-n"):
		c.err.WriteString("sudo: a password is required\n")
	case slices.Contains(c.args, "-S") || ok && strings.Contains(strings.Join(c.args, " "), "-S"):
		// sudo -S reads one password per line of stdin, three tries at most. The account's password
		// (issued, or pinned by the session's logon) is right, but it gives no root.
		u := c.h.user(c.h.User)
		sudoer := u == nil || slices.Contains(u.Groups, "sudo") || slices.Contains(u.Groups, "admin")
		in, tries := c.in, 0
		for tries < 3 {
			if tries > 0 {
				c.err.WriteString("Sorry, try again.\n")
			}
			fmt.Fprintf(&c.err, "[sudo] password for %s: ", c.h.User)
			if in == "" {
				c.err.WriteString("\nsudo: no password was provided\n")
				break
			}
			pw, rest, _ := strings.Cut(in, "\n")
			in, tries = rest, tries+1
			if pw != "" {
				// Rides the cloud-call channel every engine already returns; the core logs it in cred_tried.
				c.cloud("sudo", "", c.h.User+"@"+c.h.Hostname, pw, 1)
			}
			if !sudoer && pw != "" && (pw == c.h.SSHLogin[u.Name] || pw == c.h.Pinned[u.Name]) {
				// shortcut: auth.log does not get sudo's "user NOT in sudoers" line; add it when the logs keep a session's events.
				fmt.Fprintf(&c.err, "%s is not in the sudoers file.  This incident will be reported.\n", u.Name)
				return 1
			}
		}
		if tries == 0 {
			c.err.WriteString("sudo: a password is required\n")
		} else if tries == 1 {
			c.err.WriteString("sudo: 1 incorrect password attempt\n")
		} else if tries > 1 {
			fmt.Fprintf(&c.err, "sudo: %d incorrect password attempts\n", tries)
		}
	default:
		c.err.WriteString("sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n")
	}
	return 1
}

func cmdSu(c *call) int {
	if c.h.User == "root" {
		return asRoot(c)
	}
	c.err.WriteString("su: must be run from a terminal\n")
	return 1
}

// rootSwitch reads sudo or su (args[0]) as root runs them, with no password: the account they run
// as, whether it is a login (sudo -i, su -), and what runs: sudo's command, su -c's script under
// bash -c, or nothing for a shell. own says the account's own shell from passwd runs (su with no
// -s, sudo -i), so a nologin or /bin/false account refuses; sudo -s and sudo bash run bash for any
// account. ok is false for forms this does not cover (sudo with nothing to run, -l, -V, VAR=value,
// an unknown option), which the model answers. bad is sudo's own reply to an option error (-u with
// no argument or an empty one, -i with -s or -E), which it gives before anything else.
func rootSwitch(args []string) (user string, login, own bool, run []string, bad string, ok bool) {
	user = "root"
	if args[0] == "su" {
		named := false
		own = true
		for i := 1; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-" || a == "-l" || a == "--login":
				login = true
			case a == "-m" || a == "-p" || a == "--preserve-environment":
			case (a == "-c" || a == "--command") && i+1 < len(args):
				i++
				run = []string{"bash", "-c", args[i]}
			case (a == "-s" || a == "--shell") && i+1 < len(args):
				i++
				own = false // the shell named runs, not the account's own: su -s /bin/bash www-data
			case strings.HasPrefix(a, "-") || named:
				return "", false, false, nil, "", false
			default:
				user, named = a, true
			}
		}
		return user, login, own, run, "", true
	}
	// An option error gives sudo's usage text, after getopt's or sudo's own line when there is one.
	usage := func(msg string) (string, bool, bool, []string, string, bool) {
		return "", false, false, nil, msg + sudoUsage, true
	}
	named, sh, env, i := false, false, false, 1
	takeUser := func(v string) bool { // sudo takes one -u, and not an empty one
		if v == "" || named {
			return false
		}
		user, named = v, true
		return true
	}
opts:
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		switch a := args[i]; {
		case a == "--":
			i++
			break opts
		case a == "--user" || strings.HasPrefix(a, "--user="):
			v, eq := strings.CutPrefix(a, "--user=")
			if !eq {
				if i+1 == len(args) {
					return usage("sudo: option '--user' requires an argument\n")
				}
				i++
				v = args[i]
			}
			if !takeUser(v) {
				return usage("")
			}
		case a == "--login":
			login = true
		case a == "--shell":
			sh = true
		case a == "--preserve-env":
			env = true
		case strings.HasPrefix(a, "--preserve-env=") || a == "--non-interactive" || a == "--stdin" || a == "--set-home":
		case len(a) > 1 && a[1] != '-':
			// Short options bundle as getopt reads them. One that takes a value (-u user) takes the rest
			// of the word, or the next word when it ends the bundle: -upostgres, -iu postgres.
			for j := 1; j < len(a); j++ {
				switch ch := a[j]; {
				case strings.IndexByte("nSkEHPABbis", ch) >= 0:
					login, sh, env = login || ch == 'i', sh || ch == 's', env || ch == 'E'
				case strings.IndexByte("ugCDprtT", ch) >= 0:
					v := a[j+1:]
					if v == "" {
						if i+1 == len(args) {
							return usage(fmt.Sprintf("sudo: option requires an argument -- '%c'\n", ch))
						}
						i++
						v = args[i]
					}
					if ch == 'u' && !takeUser(v) {
						return usage("")
					}
					continue opts
				default:
					return "", false, false, nil, "", false
				}
			}
		default:
			return "", false, false, nil, "", false
		}
	}
	switch {
	case login && sh:
		return usage("sudo: you may not specify both the -i and -s options\n")
	case login && env:
		return usage("sudo: you may not specify both the -i and -E options\n")
	}
	run = args[i:]
	if len(run) == 0 && !login && !sh || len(run) > 0 && strings.Contains(run[0], "=") {
		return "", false, false, nil, "", false
	}
	return user, login, login, run, "", true
}

// SudoArgError is sudo's reply to an option error in args, a sudo line (sudo -u with no argument,
// sudo -i -s), or "". sudo gives it before it asks for a password, for every user.
func SudoArgError(args []string) string {
	if len(args) == 0 || args[0] != "sudo" {
		return ""
	}
	_, _, _, _, bad, _ := rootSwitch(args)
	return bad
}

// sudoUsage is the usage text sudo 1.9.9 (Ubuntu 22.04, built with SELinux) gives after an option
// error: src/sudo_usage.h.in wrapped at 80 columns with a 12-space indent, as sudo_lbuf does.
const sudoUsage = `usage: sudo -h | -K | -k | -V
usage: sudo -v [-ABknS] [-g group] [-h host] [-p prompt] [-u user]
usage: sudo -l [-ABknS] [-g group] [-h host] [-p prompt] [-U user] [-u user]
            [command]
usage: sudo [-ABbEHknPS] [-r role] [-t type] [-C num] [-D directory] [-g group]
            [-h host] [-p prompt] [-R directory] [-T timeout] [-u user]
            [VAR=value] [-i|-s] [<command>]
usage: sudo -e [-ABknS] [-r role] [-t type] [-C num] [-D directory] [-g group]
            [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] file ...
`

// asRoot answers sudo and su for root, who needs no password: the command runs as the account they
// switch to, and a shell with no command reads its script from stdin, as with no terminal. When the
// account's own shell runs (su, sudo -i), nologin refuses with its message and /bin/false with none.
func asRoot(c *call) int {
	user, login, own, run, bad, ok := rootSwitch(c.args)
	if bad != "" {
		c.err.WriteString(bad)
		return 1
	}
	if !ok {
		return uncov
	}
	u := c.h.user(user)
	switch {
	case u == nil && c.args[0] == "su":
		fmt.Fprintf(&c.err, "su: user %s does not exist or the user entry does not contain all the required fields\n", user)
		return 1
	case u == nil:
		fmt.Fprintf(&c.err, "sudo: unknown user %s\nsudo: error initializing audit plugin sudoers_audit\n", user)
		return 1
	case own && strings.HasSuffix(u.Shell, "nologin"):
		c.err.WriteString("This account is currently not available.\n")
		return 1
	case own && strings.HasSuffix(u.Shell, "/false"):
		return 1
	}
	if len(run) == 0 {
		run = []string{"bash"} // a shell: with no terminal it reads its script from stdin
	} else if code, _ := c.s.execCheck(run[0]); code == 127 && c.args[0] == "sudo" {
		fmt.Fprintf(&c.err, "sudo: %s: command not found\n", run[0])
		return 1
	}
	if user != c.h.User || login {
		defer func(name, cwd string, env map[string]string) { c.h.User, c.s.cwd, c.s.env = name, cwd, env }(c.h.User, c.s.cwd, c.s.env)
		c.s.env = maps.Clone(c.s.env)
		c.h.User, c.s.env["HOME"], c.s.env["USER"], c.s.env["LOGNAME"] = user, u.Home, user, user
		if login && u.Home != "" {
			c.s.cwd, c.s.env["PWD"] = u.Home, u.Home
		}
	}
	o, e := c.s.exec(run, c.in)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return c.s.last
}

// RootShell reports whether args, a sudo or su line root types at a terminal, opens a shell with no
// password (sudo -i or -s, sudo su, sudo bash, su - bob) and as which account. dir is where the shell
// starts: a login form (sudo -i, su -) moves to the account's home, and dir "" keeps the current
// directory, as the other forms do. login says the shell is a login shell, which says "logout" when
// it exits (sudo -i bash moves home but runs a plain bash). A nologin or /bin/false account refuses
// only when its own shell runs (su, sudo -i); sudo -s, sudo -u www-data bash and su -s /bin/bash
// open bash for it. The engine runs every other form, a command and an option error included.
func RootShell(h *Host, args []string) (user, dir string, login, ok bool) {
	user, own := "root", false
	shells := []string{"bash", "sh", "/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh"}
	for len(args) > 0 && !(len(args) == 1 && slices.Contains(shells, args[0])) {
		if user != "root" || args[0] != "sudo" && args[0] != "su" {
			return "", "", false, false
		}
		as, home, mine, run, bad, covered := rootSwitch(args)
		if !covered || bad != "" {
			return "", "", false, false
		}
		if u := h.user(as); home && u != nil && u.Home != "" {
			dir = u.Home
		}
		user, args, login, own = as, run, home && len(run) == 0, mine
	}
	u := h.user(user)
	if u == nil || own && (strings.HasSuffix(u.Shell, "nologin") || strings.HasSuffix(u.Shell, "/false")) {
		return "", "", false, false
	}
	return user, dir, login, true
}

func cmdCrontab(c *call) int {
	tab := "/var/spool/cron/crontabs/" + c.h.User
	if len(c.args) == 2 && c.args[1] == "-l" {
		if d, ok := c.h.Files[tab]; ok {
			c.out.WriteString(d)
			return 0
		}
		fmt.Fprintf(&c.err, "no crontab for %s\n", c.h.User)
		return 1
	}
	if len(c.args) != 2 || strings.HasPrefix(c.args[1], "-") && c.args[1] != "-" {
		return uncov
	}
	data := c.in
	if c.args[1] != "-" {
		d, err := c.h.read(c.path(c.args[1]))
		if err != nil {
			c.errf("%s: %v", c.args[1], err)
			return 1
		}
		data = d
	}
	// crontab is setgid crontab: it writes the spool file the user cannot write directly.
	if len(data) > c.h.Quota {
		c.errf("write error: No space left on device")
		return 1
	}
	c.h.Quota -= len(data)
	c.h.Files[tab] = data
	m := fmt.Sprintf("0600 %s crontab", c.h.User)
	c.h.Meta[tab] = m
	c.h.change(tab, Change{Data: data, Meta: m})
	return 0
}

func cmdBasename(c *call) int {
	if len(c.args) < 2 {
		return uncov
	}
	b := path.Base(c.args[1])
	if len(c.args) > 2 {
		b = strings.TrimSuffix(b, c.args[2])
	}
	c.out.WriteString(b + "\n")
	return 0
}

func cmdDirname(c *call) int {
	if len(c.args) != 2 {
		return uncov
	}
	c.out.WriteString(path.Dir(c.args[1]) + "\n")
	return 0
}

// cmdLsbRelease is lsb_release (lsb-release 11.1): the fields asked for, in its order, -s for the
// values alone; -v (the default) and -a say on stderr that there are no LSB modules.
func cmdLsbRelease(c *call) int {
	long := map[string]byte{"--version": 'v', "--id": 'i', "--description": 'd', "--release": 'r', "--codename": 'c', "--all": 'a', "--short": 's'}
	set := map[byte]bool{}
	bad := func(o string) int {
		fmt.Fprintf(&c.err, "Usage: lsb_release [options]\n\nlsb_release: error: no such option: %s\n", o)
		return 2
	}
	for _, a := range c.args[1:] {
		if f, ok := long[a]; ok {
			set[f] = true
			continue
		}
		switch {
		case strings.HasPrefix(a, "--"):
			return bad(a)
		case len(a) < 2 || a[0] != '-':
			return uncov
		}
		for i := 1; i < len(a); i++ {
			if strings.IndexByte("vidrcas", a[i]) < 0 {
				return bad("-" + a[i:i+1])
			}
			set[a[i]] = true
		}
	}
	if !set['a'] && !set['i'] && !set['d'] && !set['r'] && !set['c'] {
		set['v'] = true
	}
	if set['v'] || set['a'] {
		c.err.WriteString("No LSB modules are available.\n")
	}
	for _, f := range []struct {
		k         byte
		label, to string
	}{{'i', "Distributor ID", "Ubuntu"}, {'d', "Description", osPretty(c.h)}, {'r', "Release", "22.04"}, {'c', "Codename", "jammy"}} {
		switch {
		case !set['a'] && !set[f.k]:
		case set['s']:
			c.out.WriteString(f.to + "\n")
		default:
			fmt.Fprintf(&c.out, "%s:\t%s\n", f.label, f.to)
		}
	}
	return 0
}

// osPretty is the system's name as /etc/os-release gives it (PRETTY_NAME).
func osPretty(h *Host) string {
	for _, l := range lines(h.content("/etc/os-release")) {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Ubuntu 22.04.5 LTS"
}

// fqdns are the names of the host's address, as hostname -A finds them: Azure DNS's for the VM,
// else the names with a domain /etc/hosts gives it.
func (h *Host) fqdns() []string {
	if h.azure() {
		return []string{h.Hostname + "." + h.searchDomain()}
	}
	var out []string
	for _, n := range h.hostsByAddr(h.Addr) {
		if strings.Contains(n, ".") {
			out = append(out, n)
		}
	}
	return out
}

// cmdHostnamectl is systemd 249's hostnamectl on the host's Hyper-V VM, with the machine and boot
// ids /etc/machine-id and /proc show and the kernel uname -r shows.
func cmdHostnamectl(c *call) int {
	args := c.args[1:]
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "status":
	case len(args) == 1 && args[0] == "hostname":
		c.out.WriteString(c.h.Hostname + "\n")
		return 0
	case len(args) == 2 && (args[0] == "set-hostname" || args[0] == "hostname"):
		if c.h.User == "root" {
			return 0
		}
		c.err.WriteString("Could not set static hostname: Interactive authentication required.\n")
		return 1
	default:
		return uncov
	}
	for _, kv := range [][2]string{{"Static hostname", c.h.Hostname}, {"Icon name", "computer-vm"}, {"Chassis", "vm"},
		{"Machine ID", strings.TrimSpace(c.h.content("/etc/machine-id"))}, {"Boot ID", strings.ReplaceAll(c.h.bootID(), "-", "")},
		{"Virtualization", "microsoft"}, {"Operating System", osPretty(c.h)}, {"Kernel", "Linux " + c.h.Release()},
		{"Architecture", "x86-64"}, {"Hardware Vendor", "Microsoft Corporation"}, {"Hardware Model", "Virtual Machine"}} {
		fmt.Fprintf(&c.out, "%16s: %s\n", kv[0], kv[1])
	}
	return 0
}

// cmdTimedatectl is timedatectl status: UTC, synchronized, on the session's clock.
func cmdTimedatectl(c *call) int {
	if len(c.args) > 2 || len(c.args) == 2 && c.args[1] != "status" {
		return uncov
	}
	now := c.s.now().UTC()
	const f = "Mon 2006-01-02 15:04:05"
	for _, kv := range [][2]string{{"Local time", now.Format(f) + " UTC"}, {"Universal time", now.Format(f) + " UTC"},
		{"RTC time", now.Format(f)}, {"Time zone", "Etc/UTC (UTC, +0000)"}, {"System clock synchronized", "yes"},
		{"NTP service", "active"}, {"RTC in local TZ", "no"}} {
		fmt.Fprintf(&c.out, "%25s: %s\n", kv[0], kv[1])
	}
	return 0
}

// cmdDomainname is dnsdomainname (hostname -d) and domainname (the NIS domain, never set).
func cmdDomainname(c *call) int {
	if len(c.args) > 1 {
		return uncov
	}
	switch {
	case c.args[0] != "dnsdomainname":
		c.out.WriteString("(none)\n")
	case c.h.azure():
		c.out.WriteString(c.h.searchDomain() + "\n")
	default:
		c.out.WriteString("\n")
	}
	return 0
}

// cmdTty is tty: the login's terminal; ssh's command has none, nor has piped input.
func cmdTty(c *call) int {
	set, _, rest, ok := c.flags("s", "")
	if !ok || len(rest) > 0 {
		return uncov
	}
	tty := c.h.live != nil && c.in == ""
	if !set['s'] {
		if tty {
			c.out.WriteString("/dev/pts/0\n")
		} else {
			c.out.WriteString("not a tty\n")
		}
	}
	if !tty {
		return 1
	}
	return 0
}

// cmdWhoBoot is who -b (the last boot) on top of cmdWho.
func cmdWhoBoot(c *call) int {
	if len(c.args) == 2 && (c.args[1] == "-b" || c.args[1] == "--boot") {
		fmt.Fprintf(&c.out, "%-8s %-12s %s\n", "", "system boot", c.h.bootTime().UTC().Format("2006-01-02 15:04"))
		return 0
	}
	return cmdWho(c)
}

// cmdPsAt is ps. For ssh's command the shell is bash -c under the session's sshd (sshd: user@notty),
// started when the command came, on no terminal; plain ps lists the user's processes with no
// terminal, as procps selects them when it has none. A ps that bash ran in place of itself has the
// shell's row.
func cmdPsAt(c *call) int {
	cn := c.s.conn
	if c.h.live != nil || cn == nil || cn.line == "" {
		return cmdPs(c)
	}
	args := strings.Join(c.args[1:], " ")
	form := strings.TrimPrefix(args, "-")
	if form != "" && form != "aux" && form != "auxw" && form != "auxww" && form != "ef" && form != "efww" && form != "eF" {
		return uncov
	}
	self, now := c.s.pid(), c.s.now()
	procs, shell, ps := c.h.running(now), c.s.shellProc(), c.s.cmdPID()
	procs = append(procs, shell)
	if ps != shell.PID {
		procs = append(procs, Proc{ps, self, c.h.User, "ps " + args})
	}
	slices.SortStableFunc(procs, func(a, b Proc) int { return a.PID - b.PID })
	born := c.s.born
	if born.IsZero() {
		born = now
	}
	ownPID := func(pid int) bool { return pid == self || pid == ps || pid == cn.priv || pid == cn.notty }
	if form == "" {
		c.out.WriteString("    PID TTY          TIME CMD\n")
		for _, p := range procs {
			tty, tm := "?", c.h.procTime(p)
			if st, ok := c.h.started(p.PID); ok {
				tty, tm = c.h.ttyOf(st), "0:00"
			}
			if p.User != c.h.User || tty != "?" {
				continue
			}
			if ownPID(p.PID) {
				tm = "0:00"
			}
			m, sec, _ := strings.Cut(tm, ":")
			mm, _ := strconv.Atoi(m)
			fmt.Fprintf(&c.out, "%7d %-8s %02d:%02d:%s %s\n", p.PID, tty, mm/60, mm%60, sec, procComm(p.Cmd))
		}
		return 0
	}
	bsd := strings.HasPrefix(form, "a")
	if bsd {
		c.out.WriteString("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
	} else {
		c.out.WriteString("UID          PID    PPID  C STIME TTY          TIME CMD\n")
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
		case p.PID == ps && ps == self: // bash's process, a session leader, running ps now
			stat, start, cpu, tm = "Rs", born.UTC().Format("15:04"), 0, "0:00"
		case p.PID == ps:
			stat, start, cpu, tm = "R", now.UTC().Format("15:04"), 0, "0:00"
		case p.PID == self:
			stat, start, cpu, tm = "Ss", born.UTC().Format("15:04"), 0, "0:00"
		case ownPID(p.PID):
			stat, start, cpu, tm = "S", psStart(cn.since), 0, "0:00"
			if p.PID == cn.priv {
				stat = "Ss"
			}
		case strings.HasPrefix(p.Cmd, "[kworker/") && p.PID > 1000 || p.PID > c.h.pidAt(c.h.bootTime().Add(time.Hour)):
			start, cpu = psStart(c.h.startOf(p.PID)), 0
		default:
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
			fmt.Fprintf(&c.out, "%-8s %7d %4.1f %4.1f %6d %5d %-8s %-4s %5s %6s %s\n", user, p.PID, cpu, mem, vsz, rss, pt, stat, start, tm, psArgs(p.Cmd))
		} else {
			m, sec, _ := strings.Cut(tm, ":")
			mm, _ := strconv.Atoi(m)
			fmt.Fprintf(&c.out, "%-8s %7d %7d  0 %5s %-8s %02d:%02d:%s %s\n", user, p.PID, p.PPID, start, pt, mm/60, mm%60, sec, psArgs(p.Cmd))
		}
	}
	return 0
}

// psArgs is a command line as procps prints it: each control character (a multi-line bash -c's
// newlines) as '?'.
func psArgs(cmd string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, cmd)
}

// cmdHistory is bash's history: an interactive login's lines, those read from ~/.bash_history at
// login and then the session's, numbered as bash keeps them (HISTSIZE 1000); a shell that is not
// interactive keeps none.
func cmdHistory(c *call) int {
	s := c.s
	if s.name != "bash" {
		c.err.WriteString(s.prefix() + "history: not found\n")
		return 127
	}
	if !s.login || s.h.live == nil {
		return 0
	}
	args := c.args[1:]
	n := -1
	switch {
	case len(args) == 1 && args[0] == "-c":
		s.hist, s.histClear = nil, true
		return 0
	case len(args) == 1 && (args[0] == "-w" || args[0] == "-a"):
		return 0
	case len(args) == 1 && isDigits(args[0]):
		n, _ = strconv.Atoi(args[0])
	case len(args) > 0:
		return uncov
	}
	var all []string
	if !s.histClear {
		read := lines(s.h.content(s.env["HOME"] + "/.bash_history"))
		all = append(all, read[max(0, len(read)-2000):]...) // bash cuts the file to HISTFILESIZE
	}
	all = append(all, s.hist...)
	from := max(0, len(all)-1000)
	if n >= 0 {
		from = max(from, len(all)-n)
	}
	for i := from; i < len(all); i++ {
		fmt.Fprintf(&c.out, "%5d  %s\n", i+1, all[i])
	}
	return 0
}

// cmdTime is bash's time keyword: the command's output, then how long it took on stderr, in
// bash's default TIMEFORMAT (POSIX's with -p). dash has no such word.
func cmdTime(c *call) int {
	s := c.s
	if s.name != "bash" {
		c.err.WriteString(s.prefix() + "time: not found\n")
		return 127
	}
	args, posix := c.args[1:], false
	if len(args) > 0 && args[0] == "-p" {
		args, posix = args[1:], true
	}
	before, code := s.out.Sleep, 0
	if len(args) > 0 {
		o, e := s.exec(args, c.in)
		c.out.WriteString(o)
		c.err.WriteString(e)
		code = s.last
	}
	took := s.out.Sleep - before + float64(1+rand.IntN(4))/1000
	user, sys := float64(rand.IntN(3))/1000, float64(rand.IntN(3))/1000
	long := func(v float64) string {
		m := int(v) / 60
		return fmt.Sprintf("%dm%.3fs", m, v-float64(m*60))
	}
	if posix {
		fmt.Fprintf(&c.err, "real %.2f\nuser %.2f\nsys %.2f\n", took, user, sys)
	} else {
		fmt.Fprintf(&c.err, "\nreal\t%s\nuser\t%s\nsys\t%s\n", long(took), long(user), long(sys))
	}
	return code
}

// bashOnlyKeywords are bash's reserved words dash has not.
var bashOnlyKeywords = map[string]bool{"[[": true, "]]": true, "function": true, "select": true, "time": true, "coproc": true}

// isKeyword reports whether n is a reserved word of the shell, for type.
func isKeyword(s *sh, n string) bool {
	if bashOnlyKeywords[n] {
		return s.name == "bash"
	}
	return keywords[n] || n == "in"
}

// cmdSSHKeygen is ssh-keygen -l (-f file, -E sha256|md5) as OpenSSH 8.9 reads the file: the keys of
// a public key, authorized_keys or known_hosts file, or a private key's (fingerprintPrivate). Making
// keys goes to the model.
func cmdSSHKeygen(c *call) int {
	list, file, hash := false, "", "sha256"
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			return uncov
		}
		for j := 1; j < len(a); j++ {
			switch a[j] {
			case 'l':
				list = true
			case 'f', 'E':
				v := a[j+1:]
				if v == "" {
					if i+1 >= len(args) {
						return uncov
					}
					i++
					v = args[i]
				}
				if a[j] == 'f' {
					file = v
				} else {
					hash = strings.ToLower(v)
				}
				j = len(a)
			default:
				return uncov
			}
		}
	}
	if !list || file == "" || hash != "sha256" && hash != "md5" {
		return uncov
	}
	fatal := func(msg string) int { // fatal(): the message alone, ended as the log writes it
		c.err.WriteString(msg + "\r\n")
		return 255
	}
	p := c.path(file)
	if _, k := c.h.stat(p); k == dir { // fopen opens it, and no line reads as a key
		return fatal(file + " is not a public key file.")
	}
	data, err := c.h.read(p)
	if err != nil {
		return fatal("ssh-keygen: " + file + ": " + err.Error())
	}
	ls := lines(data)
	if len(ls) > 0 && !strings.HasPrefix(strings.TrimLeft(ls[0], " \t"), "#") && strings.Contains(ls[0], "PRIVATE KEY") {
		return c.fingerprintPrivate(file, p, data, hash, fatal)
	}
	n := 0
	for _, l := range ls {
		f := strings.Fields(l)
		if len(f) >= 3 && !strings.HasPrefix(f[0], "ssh-") && !strings.HasPrefix(f[0], "ecdsa-") { // known_hosts: the names first
			l = f[1] + " " + f[2] + " " + f[0]
		}
		if out, ok := keyFingerprint(l, hash); ok {
			c.out.WriteString(out)
			n++
		}
	}
	if n == 0 {
		return fatal(file + " is not a public key file.")
	}
	return 0
}

// fingerprintPrivate is ssh-keygen -l on a private key file (OpenSSH's fingerprint_private): the
// key and comment of file.pub when it holds a key (no comment: the .pub file's name), else the
// public key in the file's header; the comment of the private part when there is none yet, which
// only an unencrypted key that checks out gives.
func (c *call) fingerprintPrivate(file, p, data, hash string, fatal func(string) int) int {
	var blob []byte
	comment, has := "", false
	if pub, err := c.h.read(p + ".pub"); err == nil {
		for _, l := range lines(pub) {
			if strings.HasPrefix(l, "-----BEGIN") {
				break
			}
			f := strings.Fields(l)
			if len(f) < 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			if b, err := base64.StdEncoding.DecodeString(f[1]); err == nil && keyBlobType(b) == f[0] {
				blob, comment, has = b, file+".pub", true
				if len(f) > 2 {
					comment = strings.Join(f[2:], " ")
				}
				break
			}
		}
	}
	if blob == nil {
		blob, _, _, _ = opensshKey(data)
	}
	if !has {
		if k, cm, hasCm := privateKey(data); k != nil {
			if blob == nil {
				blob = k
			}
			comment, has = cm, hasCm
		}
	}
	if blob == nil {
		return fatal(file + " is not a key file.")
	}
	if !has {
		comment = "no comment"
	}
	out, ok := blobFingerprint(blob, comment, hash)
	if !ok {
		return fatal(file + " is not a key file.")
	}
	c.out.WriteString(out)
	return 0
}

// opensshKey reads an OpenSSH private key file: the public key blob of its header, its private
// section and its cipher. pub is nil if the file is not one or its header's key does not read.
func opensshKey(data string) (pub, sect []byte, cipher string, ok bool) {
	_, body, found := strings.Cut(data, "-----BEGIN OPENSSH PRIVATE KEY-----")
	body, _, end := strings.Cut(body, "-----END OPENSSH PRIVATE KEY-----")
	if !found || !end {
		return nil, nil, "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, nil, "", false
	}
	b, found = bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	r := sshFields{b}
	ciph, ok1 := r.next()
	_, ok2 := r.next() // the KDF and its options
	_, ok3 := r.next()
	if !found || !ok1 || !ok2 || !ok3 || len(r.b) < 4 || binary.BigEndian.Uint32(r.b) != 1 {
		return nil, nil, "", false
	}
	r.b = r.b[4:]
	pub, ok1 = r.next()
	sect, ok2 = r.next()
	if !ok1 || keyBlobType(pub) == "" {
		return nil, nil, "", false
	}
	if _, valid := blobFingerprint(pub, "", "sha256"); !valid {
		return nil, nil, "", false
	}
	return pub, sect, string(ciph), ok2
}

// privateKey opens a private key file with no passphrase, as sshkey_load_private does: an OpenSSH
// key that is not encrypted, whose check words match, whose key is the header's and whose padding is
// 1, 2, 3...; or a PEM RSA or ECDSA key, which has no comment. It gives the public blob (nil if it
// does not open) and the comment, if the file has one.
func privateKey(data string) ([]byte, string, bool) {
	pub, sect, cipher, ok := opensshKey(data)
	if !ok {
		return pemKey(data), "", false
	}
	if cipher != "none" || len(sect) < 8 || len(sect)%8 != 0 || binary.BigEndian.Uint32(sect) != binary.BigEndian.Uint32(sect[4:]) {
		return nil, "", false
	}
	r := sshFields{sect[8:]}
	typ, _ := r.next()
	var own []byte // the public blob the private part gives
	switch string(typ) {
	case "ssh-ed25519":
		pk, ok1 := r.next()
		sk, ok2 := r.next()
		if !ok1 || !ok2 || len(pk) != 32 || len(sk) != 64 {
			return nil, "", false
		}
		own = edBlob(pk)
	case "ssh-rsa": // n, e, d, iqmp, p, q
		f := make([][]byte, 6)
		for i := range f {
			if f[i], ok = r.next(); !ok {
				return nil, "", false
			}
		}
		own = append(append(sshStr(typ), sshStr(f[1])...), sshStr(f[0])...)
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": // curve, Q, d
		curve, ok1 := r.next()
		q, ok2 := r.next()
		_, ok3 := r.next()
		if !ok1 || !ok2 || !ok3 {
			return nil, "", false
		}
		own = append(append(sshStr(typ), sshStr(curve)...), sshStr(q)...)
	default:
		return nil, "", false
	}
	comment, ok := r.next()
	if !ok || !bytes.Equal(own, pub) {
		return nil, "", false
	}
	for i, b := range r.b {
		if b != byte(i+1) {
			return nil, "", false
		}
	}
	return pub, string(comment), true
}

// pemKey is the public blob of a PEM RSA or ECDSA private key (PKCS#1, SEC 1 or PKCS#8) that is not
// encrypted, as OpenSSH 8.9 reads one through OpenSSL; nil for another.
func pemKey(data string) []byte {
	blk, _ := pem.Decode([]byte(data))
	if blk == nil || blk.Headers["Proc-Type"] != "" {
		return nil
	}
	var k any
	var err error
	switch blk.Type {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(blk.Bytes)
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return nil
	}
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return append(append(sshStr([]byte("ssh-rsa")), sshMpint(big.NewInt(int64(k.E)))...), sshMpint(k.N)...)
	case *ecdsa.PrivateKey:
		curve := map[int]string{256: "nistp256", 384: "nistp384", 521: "nistp521"}[k.Curve.Params().BitSize]
		q, err := k.PublicKey.ECDH()
		if err != nil || curve == "" {
			return nil
		}
		return append(append(sshStr([]byte("ecdsa-sha2-"+curve)), sshStr([]byte(curve))...), sshStr(q.Bytes())...)
	}
	return nil
}

// sshFields reads SSH strings (a length, then the bytes) from b.
type sshFields struct{ b []byte }

func (r *sshFields) next() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint32(r.b))
	if n > len(r.b)-4 {
		return nil, false
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v, true
}

// keyBlobType is the type a public key blob names first, or "".
func keyBlobType(blob []byte) string {
	t, _ := (&sshFields{blob}).next()
	return string(t)
}

// keyFingerprint is ssh-keygen -l's line for a public key line (type, base64 blob, comment).
func keyFingerprint(line, hash string) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", false
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || keyBlobType(blob) != f[0] {
		return "", false
	}
	comment := "no comment"
	if len(f) > 2 {
		comment = strings.Join(f[2:], " ")
	}
	return blobFingerprint(blob, comment, hash)
}

// blobFingerprint is ssh-keygen -l's line for a public key blob: its size, its hash, the comment
// and its type.
func blobFingerprint(blob []byte, comment, hash string) (string, bool) {
	r := sshFields{blob}
	typ, _ := r.next()
	bits, kind := 0, ""
	switch t := string(typ); t {
	case "ssh-ed25519":
		if pk, ok := r.next(); !ok || len(pk) != 32 {
			return "", false
		}
		bits, kind = 256, "ED25519"
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve, ok1 := r.next()
		_, ok2 := r.next()
		if !ok1 || !ok2 || string(curve) != t[len("ecdsa-sha2-"):] {
			return "", false
		}
		bits, kind = map[string]int{"256": 256, "384": 384, "521": 521}[t[len(t)-3:]], "ECDSA"
	case "ssh-rsa": // e and n: the bits are n's
		_, ok1 := r.next()
		n, ok2 := r.next()
		if !ok1 || !ok2 {
			return "", false
		}
		bits, kind = new(big.Int).SetBytes(n).BitLen(), "RSA"
	default:
		return "", false
	}
	fp := "SHA256:"
	if hash == "md5" {
		sum := md5.Sum(blob)
		hx := make([]string, len(sum))
		for i, b := range sum {
			hx[i] = fmt.Sprintf("%02x", b)
		}
		fp = "MD5:" + strings.Join(hx, ":")
	} else {
		sum := sha256.Sum256(blob)
		fp += base64.RawStdEncoding.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%d %s %s (%s)\n", bits, fp, comment, kind), true
}

// shadowTool is a shadow-utils 4.8.1 program as Ubuntu 22.04 builds it: its getopt options (a long
// option with no letter has a byte of its own below ' '), its usage text, and the options that name
// another tree (chroot, prefix), which it reads before the others.
type shadowTool struct {
	short map[byte]bool
	long  map[string]byte
	usage string
	root  []string
}

var shadowTools = map[string]shadowTool{
	"useradd": {
		map[byte]bool{1: false, 2: false, 3: false, 'b': true, 'c': true, 'd': true, 'D': false, 'e': true, 'f': true, 'g': true, 'G': true, 'h': false,
			'k': true, 'K': true, 'l': false, 'm': false, 'M': false, 'N': false, 'o': false, 'p': true, 'r': false, 'R': true, 'P': true, 's': true,
			'u': true, 'U': false, 'Z': true},
		map[string]byte{"badnames": 1, "base-dir": 'b', "btrfs-subvolume-home": 2, "comment": 'c', "home-dir": 'd', "defaults": 'D',
			"expiredate": 'e', "inactive": 'f', "gid": 'g', "groups": 'G', "help": 'h', "skel": 'k', "key": 'K', "no-log-init": 'l',
			"create-home": 'm', "no-create-home": 'M', "no-user-group": 'N', "non-unique": 'o', "password": 'p', "system": 'r', "root": 'R',
			"prefix": 'P', "shell": 's', "uid": 'u', "user-group": 'U', "selinux-user": 'Z', "extrausers": 3},
		usageText("useradd [options] LOGIN\n       useradd -D\n       useradd -D [options]", [][2]string{
			{"    --badnames", "do not check for bad names"},
			{"-b, --base-dir BASE_DIR", "base directory for the home directory of the\nnew account"},
			{"    --btrfs-subvolume-home", "use BTRFS subvolume for home directory"},
			{"-c, --comment COMMENT", "GECOS field of the new account"},
			{"-d, --home-dir HOME_DIR", "home directory of the new account"},
			{"-D, --defaults", "print or change default useradd configuration"},
			{"-e, --expiredate EXPIRE_DATE", "expiration date of the new account"},
			{"-f, --inactive INACTIVE", "password inactivity period of the new account"},
			{"-g, --gid GROUP", "name or ID of the primary group of the new\naccount"},
			{"-G, --groups GROUPS", "list of supplementary groups of the new\naccount"},
			{"-h, --help", "display this help message and exit"},
			{"-k, --skel SKEL_DIR", "use this alternative skeleton directory"},
			{"-K, --key KEY=VALUE", "override /etc/login.defs defaults"},
			{"-l, --no-log-init", "do not add the user to the lastlog and\nfaillog databases"},
			{"-m, --create-home", "create the user's home directory"},
			{"-M, --no-create-home", "do not create the user's home directory"},
			{"-N, --no-user-group", "do not create a group with the same name as\nthe user"},
			{"-o, --non-unique", "allow to create users with duplicate\n(non-unique) UID"},
			{"-p, --password PASSWORD", "encrypted password of the new account"},
			{"-r, --system", "create a system account"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-P, --prefix PREFIX_DIR", "prefix directory where are located the /etc/* files"},
			{"-s, --shell SHELL", "login shell of the new account"},
			{"-u, --uid UID", "user ID of the new account"},
			{"-U, --user-group", "create a group with the same name as the user"},
			{"-Z, --selinux-user SEUSER", "use a specific SEUSER for the SELinux user mapping"},
			{"    --extrausers", "Use the extra users database"},
		}),
		[]string{"-R", "--root", "-P", "--prefix"},
	},
	"usermod": {
		map[byte]bool{'a': false, 'b': false, 'c': true, 'd': true, 'e': true, 'f': true, 'g': true, 'G': true, 'h': false, 'l': true, 'L': false,
			'm': false, 'o': false, 'p': true, 'P': true, 'R': true, 's': true, 'u': true, 'U': false, 'v': true, 'V': true, 'w': true, 'W': true, 'Z': true},
		map[string]byte{"append": 'a', "badnames": 'b', "comment": 'c', "home": 'd', "expiredate": 'e', "inactive": 'f', "gid": 'g', "groups": 'G',
			"help": 'h', "login": 'l', "lock": 'L', "move-home": 'm', "non-unique": 'o', "password": 'p', "prefix": 'P', "root": 'R', "shell": 's',
			"uid": 'u', "unlock": 'U', "add-subuids": 'v', "del-subuids": 'V', "add-subgids": 'w', "del-subgids": 'W', "selinux-user": 'Z'},
		usageText("usermod [options] LOGIN", [][2]string{
			{"-a, --append", "append the user to the supplemental GROUPS\nmentioned by the -G option without removing\nthe user from other groups"},
			{"-b, --badnames", "allow bad names"},
			{"-c, --comment COMMENT", "new value of the GECOS field"},
			{"-d, --home HOME_DIR", "new home directory for the user account"},
			{"-e, --expiredate EXPIRE_DATE", "set account expiration date to EXPIRE_DATE"},
			{"-f, --inactive INACTIVE", "set password inactive after expiration\nto INACTIVE"},
			{"-g, --gid GROUP", "force use GROUP as new primary group"},
			{"-G, --groups GROUPS", "new list of supplementary GROUPS"},
			{"-h, --help", "display this help message and exit"},
			{"-l, --login NEW_LOGIN", "new value of the login name"},
			{"-L, --lock", "lock the user account"},
			{"-m, --move-home", "move contents of the home directory to the\nnew location (use only with -d)"},
			{"-o, --non-unique", "allow using duplicate (non-unique) UID"},
			{"-p, --password PASSWORD", "use encrypted password for the new password"},
			{"-P, --prefix PREFIX_DIR", "prefix directory where are located the /etc/* files"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-s, --shell SHELL", "new login shell for the user account"},
			{"-u, --uid UID", "new UID for the user account"},
			{"-U, --unlock", "unlock the user account"},
			{"-v, --add-subuids FIRST-LAST", "add range of subordinate uids"},
			{"-V, --del-subuids FIRST-LAST", "remove range of subordinate uids"},
			{"-w, --add-subgids FIRST-LAST", "add range of subordinate gids"},
			{"-W, --del-subgids FIRST-LAST", "remove range of subordinate gids"},
			{"-Z, --selinux-user SEUSER", "new SELinux user mapping for the user account"},
		}),
		[]string{"-R", "--root", "-P", "--prefix"},
	},
	"userdel": {
		map[byte]bool{1: false, 'f': false, 'h': false, 'r': false, 'R': true, 'P': true, 'Z': false},
		map[string]byte{"force": 'f', "help": 'h', "remove": 'r', "root": 'R', "prefix": 'P', "extrausers": 1, "selinux-user": 'Z'},
		usageText("userdel [options] LOGIN", [][2]string{
			{"-f, --force", "force some actions that would fail otherwise\ne.g. removal of user still logged in\nor files, even if not owned by the user"},
			{"-h, --help", "display this help message and exit"},
			{"-r, --remove", "remove home directory and mail spool"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-P, --prefix PREFIX_DIR", "prefix directory where are located the /etc/* files"},
			{"    --extrausers", "Use the extra users database"},
			{"-Z, --selinux-user", "remove any SELinux user mapping for the user"},
		}),
		[]string{"-R", "--root", "-P", "--prefix"},
	},
	"groupadd": {
		map[byte]bool{1: false, 'f': false, 'g': true, 'h': false, 'K': true, 'o': false, 'p': true, 'r': false, 'R': true, 'P': true},
		map[string]byte{"force": 'f', "gid": 'g', "help": 'h', "key": 'K', "non-unique": 'o', "password": 'p', "system": 'r', "root": 'R',
			"prefix": 'P', "extrausers": 1},
		usageText("groupadd [options] GROUP", [][2]string{
			{"-f, --force", "exit successfully if the group already exists,\nand cancel -g if the GID is already used"},
			{"-g, --gid GID", "use GID for the new group"},
			{"-h, --help", "display this help message and exit"},
			{"-K, --key KEY=VALUE", "override /etc/login.defs defaults"},
			{"-o, --non-unique", "allow to create groups with duplicate\n(non-unique) GID"},
			{"-p, --password PASSWORD", "use this encrypted password for the new group"},
			{"-r, --system", "create a system account"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-P, --prefix PREFIX_DIR", "directory prefix"},
			{"    --extrausers", "Use the extra users database"},
		}),
		[]string{"-R", "--root", "-P", "--prefix"},
	},
	"groupdel": {
		map[byte]bool{1: false, 'h': false, 'R': true, 'P': true, 'f': false},
		map[string]byte{"help": 'h', "root": 'R', "prefix": 'P', "force": 'f', "extrausers": 1},
		usageText("groupdel [options] GROUP", [][2]string{
			{"-h, --help", "display this help message and exit"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-P, --prefix PREFIX_DIR", "prefix directory where are located the /etc/* files"},
			{"-f, --force", "delete group even if it is the primary group of a user"},
			{"    --extrausers", "Use the extra users database"},
		}),
		[]string{"-R", "--root", "-P", "--prefix"},
	},
	"gpasswd": {
		map[byte]bool{1: false, 'a': true, 'A': true, 'd': true, 'h': false, 'Q': true, 'r': false, 'R': false, 'M': true},
		map[string]byte{"add": 'a', "delete": 'd', "help": 'h', "root": 'Q', "remove-password": 'r', "restrict": 'R', "administrators": 'A',
			"members": 'M', "extrausers": 1},
		"Usage: gpasswd [option] GROUP\n\nOptions:\n" +
			"  -a, --add USER                add USER to GROUP\n" +
			"  -d, --delete USER             remove USER from GROUP\n" +
			"  -h, --help                    display this help message and exit\n" +
			"  -Q, --root CHROOT_DIR         directory to chroot into\n" +
			"  -r, --remove-password         remove the GROUP's password\n" +
			"  -R, --restrict                restrict access to GROUP to its members\n" +
			"  -M, --members USER,...        set the list of members of GROUP\n" +
			"      --extrausers              use the extra users database\n" +
			"  -A, --administrators ADMIN,...\n" +
			"                                set the list of administrators for GROUP\n" +
			"Except for the -A and -M options, the options cannot be combined.\n",
		[]string{"-Q", "--root"},
	},
	"chage": {
		map[byte]bool{'d': true, 'E': true, 'h': false, 'i': false, 'I': true, 'l': false, 'm': true, 'M': true, 'R': true, 'W': true},
		map[string]byte{"lastday": 'd', "expiredate": 'E', "help": 'h', "iso8601": 'i', "inactive": 'I', "list": 'l', "mindays": 'm',
			"maxdays": 'M', "root": 'R', "warndays": 'W'},
		usageText("chage [options] LOGIN", [][2]string{
			{"-d, --lastday LAST_DAY", "set date of last password change to LAST_DAY"},
			{"-E, --expiredate EXPIRE_DATE", "set account expiration date to EXPIRE_DATE"},
			{"-h, --help", "display this help message and exit"},
			{"-i, --iso8601", "use YYYY-MM-DD when printing dates"},
			{"-I, --inactive INACTIVE", "set password inactive after expiration\nto INACTIVE"},
			{"-l, --list", "show account aging information"},
			{"-m, --mindays MIN_DAYS", "set minimum number of days before password\nchange to MIN_DAYS"},
			{"-M, --maxdays MAX_DAYS", "set maximum number of days before password\nchange to MAX_DAYS"},
			{"-R, --root CHROOT_DIR", "directory to chroot into"},
			{"-W, --warndays WARN_DAYS", "set expiration warning days to WARN_DAYS"},
		}),
		[]string{"-R", "--root"},
	},
	"passwd": {
		map[byte]bool{'a': false, 'd': false, 'e': false, 'h': false, 'i': true, 'k': false, 'l': false, 'n': true, 'q': false, 'r': true, 'R': true,
			'S': false, 'u': false, 'w': true, 'x': true},
		map[string]byte{"all": 'a', "delete": 'd', "expire": 'e', "help": 'h', "inactive": 'i', "keep-tokens": 'k', "lock": 'l', "mindays": 'n',
			"quiet": 'q', "repository": 'r', "root": 'R', "status": 'S', "unlock": 'u', "warndays": 'w', "maxdays": 'x'},
		passwdUsage,
		[]string{"-R", "--root"},
	},
}

// shadowFixed answers the forms of the shadow tools that need no model, as shadow-utils 4.8.1 on
// Ubuntu 22.04 prints them: --help (the usage on stdout, 0); an option error, or no or too many
// operands (the usage on stderr, 2); useradd -D; passwd -S [LOGIN]. ok is false for any other form,
// and for one with an option whose argument the tool checks first.
func shadowFixed(s *sh, words []string) (o, e string, code int, ok bool) {
	prog := path.Base(words[0])
	t, found := shadowTools[prog]
	if !found {
		return "", "", 0, false
	}
	args := words[1:]
	for _, a := range args {
		if slices.Contains(t.root, a) || strings.HasPrefix(a, "--root=") || strings.HasPrefix(a, "--prefix=") {
			return "", "", 0, false // another tree: the tool reads it before anything else
		}
	}
	opts, rest, bad, clear := getopt(prog, args, t.short, t.long)
	if !clear {
		return "", "", 0, false // an ambiguous option
	}
	flags := ""
	for _, x := range opts {
		switch {
		case x.c == 'h':
			return t.usage, "", 0, true
		case t.short[x.c]:
			return "", "", 0, false
		}
		flags += string(rune(x.c))
	}
	switch {
	case bad != "":
		return "", bad + t.usage, 2, true
	case prog == "passwd":
		if flags == "S" && len(rest) <= 1 {
			o, e, code = passwdStatus(s.h, rest)
			return o, e, code, true
		}
		return "", "", 0, false
	case prog == "useradd" && flags == "D" && len(rest) == 0:
		return useraddDefaults(s.h), "", 0, true
	case prog == "useradd" && strings.Contains(flags, "D"):
		return "", "", 0, false
	case len(rest) != 1:
		return "", t.usage, 2, true
	}
	return "", "", 0, false
}

// passwdStatus is passwd -S [LOGIN] (print_status): the name, L (locked), NP (no password) or P,
// then from /etc/shadow the day of the last change and the aging fields (-1 when empty). Only
// root may ask about another account.
func passwdStatus(h *Host, rest []string) (string, string, int) {
	name := h.User
	if len(rest) == 1 {
		name = rest[0]
	}
	if h.user(name) == nil && !h.inPasswd(name) {
		return "", "passwd: user '" + name + "' does not exist\n", 1
	}
	uid := func(n string) int {
		if u := h.user(n); u != nil {
			return u.UID
		}
		return -1
	}
	if h.User != "root" && name != h.User && (uid(name) < 0 || uid(name) != uid(h.User)) {
		return "", "passwd: You may not view or modify password information for " + name + ".\n", 1
	}
	status := func(pw string) string {
		switch {
		case strings.HasPrefix(pw, "*") || strings.HasPrefix(pw, "!"):
			return "L"
		case pw == "":
			return "NP"
		}
		return "P"
	}
	for _, l := range lines(h.content("/etc/shadow")) {
		f := strings.Split(l, ":")
		if f[0] != name || len(f) != 9 && len(f) != 5 {
			continue
		}
		n := make([]int64, 5) // last change, min, max, warn, inactive
		valid := true
		for i := range n {
			n[i] = -1
			if i+2 < len(f) && f[i+2] != "" {
				v, err := strconv.ParseInt(f[i+2], 10, 64)
				n[i], valid = v, valid && err == nil
			}
		}
		if !valid { // getspnam skips a line that does not read
			continue
		}
		return fmt.Sprintf("%s %s %s %d %d %d %d\n", name, status(f[1]), time.Unix(n[0]*86400, 0).UTC().Format("01/02/2006"), n[1], n[2], n[3], n[4]), "", 0
	}
	pw := "x"
	for _, l := range lines(h.content("/etc/passwd")) {
		if f := strings.Split(l, ":"); len(f) > 1 && f[0] == name {
			pw = f[1]
			break
		}
	}
	return name + " " + status(pw) + "\n", "", 0
}

// useraddDefaults is useradd -D: what /etc/default/useradd sets over useradd's own defaults, or
// Ubuntu's file (SHELL=/bin/sh) when there is none.
func useraddDefaults(h *Host) string {
	keys := []string{"GROUP", "HOME", "INACTIVE", "EXPIRE", "SHELL", "SKEL", "CREATE_MAIL_SPOOL"}
	v := map[string]string{"GROUP": "100", "HOME": "/home", "INACTIVE": "-1", "EXPIRE": "", "SHELL": "/bin/sh", "SKEL": "/etc/skel", "CREATE_MAIL_SPOOL": "no"}
	if d, err := h.read("/etc/default/useradd"); err == nil {
		v["SHELL"] = ""
		for _, l := range lines(d) {
			k, val, ok := strings.Cut(l, "=")
			if _, known := v[k]; !ok || !known {
				continue
			}
			switch k {
			case "GROUP":
				if id := h.groupID(val); id >= 0 {
					v[k] = strconv.Itoa(id)
				}
			case "INACTIVE":
				n, err := strconv.ParseInt(val, 10, 64)
				if err != nil {
					n = -1
				}
				v[k] = strconv.FormatInt(n, 10)
			default:
				v[k] = val
			}
		}
	}
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + v[k] + "\n")
	}
	return b.String()
}

// uptimeAt is uptime's line at now, the session's clock.
func uptimeAt(h *Host, now time.Time) string {
	up := now.Sub(h.bootTime())
	d, hh, mm := int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60
	s := "" // as procps prints it: days if any, then hh:mm, or minutes under the hour
	if d == 1 {
		s = "1 day, "
	} else if d > 1 {
		s = fmt.Sprintf("%d days, ", d)
	}
	if hh > 0 {
		s += fmt.Sprintf("%2d:%02d", hh, mm)
	} else {
		s += fmt.Sprintf("%d min", mm)
	}
	l := h.loadAvg(now)
	return fmt.Sprintf(" %s up %s, %s,  load average: %.2f, %.2f, %.2f\n", now.UTC().Format("15:04:05"), s, h.users(), l[0], l[1], l[2])
}

// cmdAlias lists, shows or defines aliases, as bash prints them.
func cmdAlias(c *call) int {
	show := func(n string) {
		fmt.Fprintf(&c.out, "alias %s='%s'\n", n, strings.ReplaceAll(c.s.aliases[n], "'", `'\''`))
	}
	args := c.args[1:]
	if len(args) > 0 && args[0] == "-p" {
		args = args[1:]
	}
	if len(args) == 0 {
		for _, n := range slices.Sorted(maps.Keys(c.s.aliases)) {
			show(n)
		}
		return 0
	}
	code := 0
	for _, a := range args {
		if n, v, ok := strings.Cut(a, "="); ok {
			if c.s.aliases == nil {
				c.s.aliases = map[string]string{}
			}
			c.s.aliases[n] = v
		} else if _, ok := c.s.aliases[a]; ok {
			show(a)
		} else {
			fmt.Fprintf(&c.err, "%salias: %s: not found\n", c.s.prefix(), a)
			code = 1
		}
	}
	return code
}

func cmdUnalias(c *call) int {
	code := 0
	for _, a := range c.args[1:] {
		if a == "-a" {
			c.s.aliases = map[string]string{}
		} else if _, ok := c.s.aliases[a]; ok {
			delete(c.s.aliases, a)
		} else {
			fmt.Fprintf(&c.err, "%sunalias: %s: not found\n", c.s.prefix(), a)
			code = 1
		}
	}
	return code
}
