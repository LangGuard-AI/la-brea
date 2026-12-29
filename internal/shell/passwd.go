package shell

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Account passwords: chpasswd and passwd as shadow 4.8.1 has them under Ubuntu's PAM stack
// (pam_unix with obscure and yescrypt, then pam_deny). A password set here goes to the session's
// /etc/shadow as a hash (cryptHash) and to the core in a cred_set cloud call (Class the program,
// Principal user@host, Call the password, Status CredHashed for a hash chpasswd -e, useradd -p or
// usermod -p was given): the core logs it in clear and lets the session's cluster log on with it.

// CredHashed is a cred_set call's Status when Call is a hash, not the password.
const CredHashed = 1

// credSetMax caps the cred_set calls of one run: each is an event and may pin a password.
const credSetMax = 64

// credSet reports a password (or a hash) set for the host's account user, whole: the core logs it
// in clear. A run reports credSetMax at most; the files change all the same. The principal is
// user@host, and user@<world id>|host for a host of a world inside the maze, so the core pins the
// password in that world (a nested ssh brings the call up to the shell it started from).
func (c *call) credSet(class, user, pw string, status int) {
	if c.h.credSets >= credSetMax {
		return
	}
	c.h.credSets++
	host := c.h.Hostname
	if c.h.World != "" {
		host = c.h.World + "|" + host
	}
	c.s.out.Cloud = append(c.s.out.Cloud, Cloud{Service: "cred_set", Class: class, Principal: user + "@" + host, Call: pw, Status: status})
}

// accountTools are the shadow tools the shell emulates in part. A use it does not cover goes to the
// model; with no answer it gets the reply of an installed program the shell does not run
// (uncovered), not the syntax error of an emulated command's uncovered use.
var accountTools = map[string]bool{"chpasswd": true, "passwd": true, "useradd": true, "usermod": true}

// lockFail is what a shadow tool prints, and its exit status, when a user who is not root runs it
// to change an account: it cannot lock the account files.
func lockFail(c *call, prog string) int {
	c.err.WriteString(prog + ": Permission denied.\n" + prog + ": cannot lock /etc/passwd; try again later.\n")
	return 1
}

// cmdUsermod emulates usermod -p (--password) HASH LOGIN only: the hash goes into the session's
// /etc/shadow, dated today as usermod dates it, and is reported (cred_set, as a hash). Any other use
// goes to the model.
func cmdUsermod(c *call) int {
	opts, rest, bad, ok := getopt("usermod", c.args[1:],
		map[byte]bool{'a': false, 'b': false, 'c': true, 'd': true, 'e': true, 'f': true, 'g': true, 'G': true, 'h': false, 'l': true, 'L': false,
			'm': false, 'o': false, 'p': true, 'P': true, 'R': true, 's': true, 'u': true, 'U': false, 'v': true, 'V': true, 'w': true, 'W': true, 'Z': true},
		map[string]byte{"append": 'a', "badnames": 'b', "comment": 'c', "home": 'd', "expiredate": 'e', "inactive": 'f', "gid": 'g', "groups": 'G',
			"help": 'h', "login": 'l', "lock": 'L', "move-home": 'm', "non-unique": 'o', "password": 'p', "prefix": 'P', "root": 'R', "shell": 's',
			"uid": 'u', "unlock": 'U', "add-subuids": 'v', "del-subuids": 'V', "add-subgids": 'w', "del-subgids": 'W', "selinux-user": 'Z'})
	if !ok || bad != "" || len(rest) != 1 || len(opts) != 1 || opts[0].c != 'p' || strings.ContainsAny(opts[0].arg, ":\n") {
		return uncov // another change, the usage text, an ambiguous option: the model's
	}
	name, hash := rest[0], opts[0].arg
	if c.h.user(name) == nil && !c.h.inPasswd(name) {
		fmt.Fprintf(&c.err, "usermod: user '%s' does not exist\n", name)
		return 6
	}
	if c.h.User != "root" {
		return lockFail(c, "usermod")
	}
	if c.h.setShadow([][2]string{{name, hash}}) != nil {
		c.err.WriteString("usermod: failure while writing changes to /etc/shadow\n")
		return 1
	}
	if hash != "" {
		c.credSet("usermod", name, hash, CredHashed)
	}
	return 0
}

var chpasswdUsage = usageText("chpasswd [options]", [][2]string{
	{"-c, --crypt-method METHOD", "the crypt method (one of NONE DES MD5 SHA256 SHA512)"},
	{"-e, --encrypted", "supplied passwords are encrypted"},
	{"-h, --help", "display this help message and exit"},
	{"-m, --md5", "encrypt the clear text password using\nthe MD5 algorithm"},
	{"-R, --root CHROOT_DIR", "directory to chroot into"},
	{"-s, --sha-rounds", "number of rounds for the SHA crypt\nalgorithms"},
})

var passwdUsage = usageText("passwd [options] [LOGIN]", [][2]string{
	{"-a, --all", "report password status on all accounts"},
	{"-d, --delete", "delete the password for the named account"},
	{"-e, --expire", "force expire the password for the named account"},
	{"-h, --help", "display this help message and exit"},
	{"-k, --keep-tokens", "change password only if expired"},
	{"-i, --inactive INACTIVE", "set password inactive after expiration\nto INACTIVE"},
	{"-l, --lock", "lock the password of the named account"},
	{"-n, --mindays MIN_DAYS", "set minimum number of days before password\nchange to MIN_DAYS"},
	{"-q, --quiet", "quiet mode"},
	{"-r, --repository REPOSITORY", "change password in REPOSITORY repository"},
	{"-R, --root CHROOT_DIR", "directory to chroot into"},
	{"-S, --status", "report password status on the named account"},
	{"-u, --unlock", "unlock the password of the named account"},
	{"-w, --warndays WARN_DAYS", "set expiration warning days to WARN_DAYS"},
	{"-x, --maxdays MAX_DAYS", "set maximum number of days before password\nchange to MAX_DAYS"},
})

// usageText is a shadow tool's usage: each option's text at column 32, continued lines too.
func usageText(synopsis string, opts [][2]string) string {
	var b strings.Builder
	b.WriteString("Usage: " + synopsis + "\n\nOptions:\n")
	for _, o := range opts {
		fmt.Fprintf(&b, "  %-30s%s\n", o[0], strings.ReplaceAll(o[1], "\n", "\n"+strings.Repeat(" ", 32)))
	}
	b.WriteString("\n")
	return b.String()
}

// option is an option getopt read: its letter and argument.
type option struct {
	c   byte
	arg string
}

// getopt reads args as glibc's getopt_long does: options anywhere before "--" (the operands go
// after them), a long name spelled out or by a unique prefix. short gives each letter and whether
// it takes an argument, long each name's letter. It stops at the first error, with getopt's own
// message in bad and the options before it. ok is false for an ambiguous prefix, which the model
// answers.
func getopt(prog string, args []string, short map[byte]bool, long map[string]byte) (opts []option, operands []string, bad string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return opts, append(operands, args[i+1:]...), "", true
		case strings.HasPrefix(a, "--"):
			name, val, has := strings.Cut(a[2:], "=")
			full, c := name, long[name]
			if c == 0 {
				n := 0
				for l, x := range long {
					if strings.HasPrefix(l, name) {
						full, c, n = l, x, n+1
					}
				}
				if n == 0 {
					return opts, operands, fmt.Sprintf("%s: unrecognized option '%s'\n", prog, a), true
				}
				if n > 1 {
					return opts, operands, "", false
				}
			}
			switch {
			case short[c] && !has:
				if i+1 == len(args) {
					return opts, operands, fmt.Sprintf("%s: option '--%s' requires an argument\n", prog, full), true
				}
				i++
				val = args[i]
			case !short[c] && has:
				return opts, operands, fmt.Sprintf("%s: option '--%s' doesn't allow an argument\n", prog, full), true
			}
			opts = append(opts, option{c, val})
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				takes, known := short[c]
				if !known {
					return opts, operands, prog + ": invalid option -- '" + string([]byte{c}) + "'\n", true
				}
				if !takes {
					opts = append(opts, option{c: c})
					continue
				}
				val := a[j+1:]
				if val == "" {
					if i+1 == len(args) {
						return opts, operands, prog + ": option requires an argument -- '" + string([]byte{c}) + "'\n", true
					}
					i++
					val = args[i]
				}
				opts = append(opts, option{c, val})
				break
			}
		default:
			operands = append(operands, a)
		}
	}
	return opts, operands, "", true
}

// inputLines are the lines a program reading stdin by line sees; the last needs no newline.
func inputLines(in string) []string {
	if in == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(in, "\n"), "\n")
}

// inPasswd reports whether /etc/passwd as the session has it names user: getpwnam and pam_unix
// read the file, so an account the session added there counts.
func (h *Host) inPasswd(user string) bool {
	for _, l := range strings.Split(h.content("/etc/passwd"), "\n") {
		if n, _, ok := strings.Cut(l, ":"); ok && n != "" && n == user {
			return true
		}
	}
	return false
}

// setShadow gives each user (sets: user, hash) its new hash in /etc/shadow, with today as the day
// of the last change, as pam_unix and chpasswd write it as root; a user with no line gets one.
func (h *Host) setShadow(sets [][2]string) error {
	day := strconv.FormatInt(time.Now().Unix()/86400, 10)
	var lines []string
	if data := h.content("/etc/shadow"); data != "" {
		lines = strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	}
next:
	for _, st := range sets {
		for i, l := range lines {
			if f := strings.Split(l, ":"); f[0] == st[0] && len(f) > 2 {
				f[1], f[2] = st[1], day
				lines[i] = strings.Join(f, ":")
				continue next
			}
		}
		lines = append(lines, st[0]+":"+st[1]+":"+day+"::::::")
	}
	user := h.User // passwd is setuid root
	h.User = "root"
	defer func() { h.User = user }()
	return h.write("/etc/shadow", strings.Join(lines, "\n")+"\n", false)
}

const cryptChars = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// cryptHash is a hash of pw for user in method's crypt(3) format ("" for pam_unix's yescrypt,
// rounds > 0 for chpasswd -s). Its salt and digest come from the host's seed, the session's pid
// and the password: they look real and nothing checks them.
func (s *sh) cryptHash(method, user, pw string, rounds int) string {
	b := func(n int, part string) string {
		out := make([]byte, n)
		for i := range out {
			out[i] = cryptChars[s.h.mixed(fmt.Sprint("cred_set", user, "\x00", pw, "\x00", s.sessPID, part, i))%64]
		}
		return string(out)
	}
	switch method {
	case "NONE":
		return pw
	case "DES":
		return b(13, "des")
	case "MD5":
		return "$1$" + b(8, "salt") + "$" + b(22, "md5")
	case "SHA256", "SHA512":
		id, n, r := "5", 43, ""
		if method == "SHA512" {
			id, n = "6", 86
		}
		if rounds > 0 {
			r = "rounds=" + strconv.Itoa(rounds) + "$"
		}
		return "$" + id + "$" + r + b(16, "salt") + "$" + b(n, "sha")
	}
	return "$y$j9T$" + b(22, "salt") + "$" + b(43, "yescrypt")
}

// cmdChpasswd reads user:password lines from stdin. Without -c, -e or -m each line goes through
// PAM on its own (a failed line does not stop the others); with them every line is checked first
// and nothing is written if one fails. Only root can change anything.
func cmdChpasswd(c *call) int {
	opts, _, bad, ok := getopt("chpasswd", c.args[1:], map[byte]bool{'c': true, 'e': false, 'h': false, 'm': false, 'R': true, 's': true},
		map[string]byte{"crypt-method": 'c', "encrypted": 'e', "help": 'h', "md5": 'm', "root": 'R', "sha-rounds": 's'})
	if !ok || slices.ContainsFunc(opts, func(o option) bool { return o.c == 'R' }) {
		return uncov // an ambiguous option, or a chroot: the model's
	}
	usage := func(msg string) int {
		c.err.WriteString(msg + chpasswdUsage)
		return 2
	}
	method, rounds, set := "", -1, map[byte]bool{}
	for _, o := range opts {
		set[o.c] = true
		switch o.c {
		case 'h':
			c.out.WriteString(chpasswdUsage)
			return 0
		case 'c':
			method = o.arg
		case 's':
			n, err := strconv.ParseInt(o.arg, 10, 64)
			if err != nil {
				return usage("chpasswd: invalid numeric argument '" + o.arg + "'\n")
			}
			rounds = int(min(max(n, 1000), 999999999))
		}
	}
	switch {
	case bad != "":
		return usage(bad)
	case set['s'] && !set['c']:
		return usage("chpasswd: -s flag is only allowed with the -c flag\n")
	case set['e'] && (set['m'] || set['c']) || set['m'] && set['c']:
		return usage("chpasswd: the -c, -e, and -m flags are exclusive\n")
	case set['c'] && !slices.Contains([]string{"DES", "MD5", "NONE", "SHA256", "SHA512"}, method):
		return usage("chpasswd: unsupported crypt method: " + method + "\n")
	}
	if set['m'] {
		method = "MD5"
	}
	pam, root := !set['c'] && !set['e'] && !set['m'], c.h.User == "root"
	if !pam && !root {
		c.err.WriteString("chpasswd: cannot lock /etc/passwd; try again later.\n")
		return 1
	}
	var sets [][2]string
	var told []string // user, then password or hash, for each change
	errors := 0
	for i, l := range inputLines(c.in) {
		if c.s.spent() { // out of steps or time: the run ends here, and the non-PAM forms write nothing
			return 1
		}
		line := i + 1
		name, pw, found := strings.Cut(l, ":")
		switch {
		case len(l) > 8190: // fgets' BUFSIZ buffer
			fmt.Fprintf(&c.err, "chpasswd: line %d: line too long\n", line)
		case !found:
			fmt.Fprintf(&c.err, "chpasswd: line %d: missing new password\n", line)
		case pam:
			known := c.h.inPasswd(name)
			if known && !root { // pam_unix asks for the current password, which it is given the new one for
				fmt.Fprintf(&c.out, "Changing password for %s.\n", name)
			}
			if known && root && pw == "" {
				c.err.WriteString(strings.Repeat("No password has been supplied.\n", 3))
			}
			if known && root && pw != "" && c.h.setShadow([][2]string{{name, c.s.cryptHash("", name, pw, -1)}}) == nil {
				c.credSet("chpasswd", name, pw, 0)
				continue
			}
			fmt.Fprintf(&c.err, "chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed\n", name, line, name)
		case !c.h.inPasswd(name):
			fmt.Fprintf(&c.err, "chpasswd: line %d: user '%s' does not exist\n", line, name)
		default:
			hash := pw
			if !set['e'] {
				hash = c.s.cryptHash(method, name, pw, rounds)
			}
			sets, told = append(sets, [2]string{name, hash}), append(told, name, pw)
			continue
		}
		errors++
	}
	if errors > 0 { // the non-PAM forms then write nothing
		return 1
	}
	if len(sets) > 0 {
		if c.h.setShadow(sets) != nil {
			c.err.WriteString("chpasswd: failure while writing changes to /etc/shadow\n")
			return 1
		}
		status := 0
		if set['e'] {
			status = CredHashed
		}
		for i := 0; i < len(told); i += 2 {
			c.credSet("chpasswd", told[i], told[i+1], status)
		}
	}
	return 0
}

// cmdPasswd changes an account's password with the prompts PAM gives (PasswdTalk), reading the
// answers from stdin. Its other options (-S, -l, -d, -e and the rest) go to the model.
func cmdPasswd(c *call) int {
	opts, rest, bad, ok := getopt("passwd", c.args[1:],
		map[byte]bool{'a': false, 'd': false, 'e': false, 'h': false, 'i': true, 'k': false, 'l': false, 'n': true, 'q': false, 'r': true, 'R': true, 'S': false, 'u': false, 'w': true, 'x': true},
		map[string]byte{"all": 'a', "delete": 'd', "expire": 'e', "help": 'h', "inactive": 'i', "keep-tokens": 'k', "lock": 'l', "mindays": 'n',
			"quiet": 'q', "repository": 'r', "root": 'R', "status": 'S', "unlock": 'u', "warndays": 'w', "maxdays": 'x'})
	if !ok {
		return uncov
	}
	other := false
	for _, o := range opts {
		if o.c == 'h' {
			c.out.WriteString(passwdUsage)
			return 0
		}
		other = true
	}
	switch {
	case bad != "":
		c.err.WriteString(bad + passwdUsage)
		return 2
	case other:
		return uncov
	case len(rest) > 1: // one account at most
		c.err.WriteString(passwdUsage)
		return 2
	}
	name := c.h.User
	if len(rest) == 1 {
		name = rest[0]
	}
	o, e, pw, code, _ := PasswdTalk(c.h, name, inputLines(c.in), true)
	c.out.WriteString(o)
	c.err.WriteString(e)
	if code != 0 {
		return code
	}
	if c.h.setShadow([][2]string{{name, c.s.cryptHash("", name, pw, -1)}}) != nil {
		c.err.WriteString("passwd: Authentication token manipulation error\npasswd: password unchanged\n")
		return 10
	}
	c.credSet("passwd", name, pw, 0)
	c.err.WriteString("passwd: password updated successfully\n")
	return 0
}

// PasswdTalk is passwd's dialog as h.User for account name over the lines it has read: what it
// wrote to stdout and stderr, and once done the new password (code 0: the caller sets it and
// reports it) or the exit status of a failure, whose text it wrote. more is set when it waits for
// another line and eof is not set: a terminal reads one and runs it again. Root is asked for the
// new password twice; another user only changes their own, after the current password, and pam_unix's
// length rule applies (its obscure checks do not).
func PasswdTalk(h *Host, name string, lines []string, eof bool) (stdout, stderr, pw string, code int, more bool) {
	var o, e strings.Builder
	done := func(pw string, code int) (string, string, string, int, bool) {
		return o.String(), e.String(), pw, code, false
	}
	fail := func() (string, string, string, int, bool) {
		e.WriteString("passwd: Authentication token manipulation error\npasswd: password unchanged\n")
		return done("", 10)
	}
	if !h.inPasswd(name) {
		fmt.Fprintf(&e, "passwd: user '%s' does not exist\n", name)
		return done("", 1)
	}
	root := h.User == "root"
	if !root && name != h.User {
		fmt.Fprintf(&e, "passwd: You may not view or modify password information for %s.\n", name)
		return done("", 1)
	}
	i := 0
	next := func(prompt string) (string, bool) {
		e.WriteString(prompt)
		if i == len(lines) {
			return "", false
		}
		i++
		return lines[i-1], true
	}
	old := ""
	if !root {
		fmt.Fprintf(&o, "Changing password for %s.\n", name)
		l, ok := next("Current password: ")
		if !ok && !eof {
			return o.String(), e.String(), "", 0, true
		}
		if !ok || l == "" || l != h.SSHLogin[name] && l != h.Pinned[name] {
			return fail()
		}
		old = l
	}
	for range 3 {
		p, ok := next("New password: ")
		if !ok && !eof {
			return o.String(), e.String(), "", 0, true
		}
		switch {
		case !ok:
			return fail()
		case p == "":
			e.WriteString("No password has been supplied.\n")
			continue
		case p == old:
			e.WriteString("The password has not been changed.\n")
			continue
		case !root && len(p) < 6:
			e.WriteString("You must choose a longer password.\n")
			continue
		}
		q, ok := next("Retype new password: ")
		if !ok && !eof {
			return o.String(), e.String(), "", 0, true
		}
		if !ok {
			return fail()
		}
		if q != p {
			e.WriteString("Sorry, passwords do not match.\n")
			return fail()
		}
		return done(p, 0)
	}
	return fail()
}
