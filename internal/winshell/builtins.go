package winshell

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"labrea/internal/shell"
)

func (r *run) builtin(name, raw string, c simple, stdin string) (string, string) {
	cl := &call{name: name, args: c.words[1:], raw: raw, stdin: stdin}
	r.last = 0
	if fn := remoteBuiltins[name]; fn != nil {
		if name == "copy" || name == "move" {
			if code, ok := r.copyAcross(cl, name == "move"); ok {
				r.last = code
				return cl.out.String(), cl.err.String()
			}
		}
		if code, ok := r.onRemote(cl, fn); ok {
			r.last = code
			return cl.out.String(), cl.err.String()
		}
	}
	switch name {
	case "echo":
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "":
			cl.printf("ECHO is on.\n")
		case "on", "off":
			r.echoOff = strings.EqualFold(strings.TrimSpace(raw), "off")
		default:
			cl.printf("%s\n", raw)
		}
	case "shift": // SHIFT [/n]: %n+1 becomes %n from n on (0 by default); %* stays
		from := 0
		if f := strings.Fields(raw); len(f) > 0 {
			n, err := strconv.Atoi(strings.TrimPrefix(f[0], "/"))
			if !strings.HasPrefix(f[0], "/") || err != nil || n < 0 || n > 8 {
				cl.errorf("%s\n", errBadSyntax)
				r.last = 1
				return cl.out.String(), cl.err.String()
			}
			from = n
		}
		if from < len(r.args) {
			r.args = append(r.args[:from:from], r.args[from+1:]...)
		}
	case "rem", "title", "cls":
	case "ver":
		cl.printf("\nMicrosoft Windows [Version %s]\n", winVersion)
	case "vol":
		cl.printf(" Volume in drive C has no label.\n Volume Serial Number is %s\n", r.h.serial())
	case "exit":
		arg := strings.TrimSpace(strings.ToLower(raw))
		b := strings.HasPrefix(arg, "/b")
		if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(arg, "/b"))); err == nil {
			r.last = n
		}
		r.jump, r.quit = eof, !b || r.batch == nil // /b ends the batch file or call; without it cmd itself ends
	case "goto":
		if r.batch != nil {
			f := strings.Fields(raw + " ")
			if len(f) > 0 {
				r.jump = strings.ToLower(strings.TrimPrefix(f[0], ":"))
				if r.jump == "eof" {
					r.jump = eof
				}
			}
		}
	case "path":
		v, _ := r.getenv("Path")
		cl.printf("PATH=%s\n", v)
	case "set":
		r.last = r.set(cl)
	case "cd", "chdir":
		r.last = r.cd(cl)
	case "dir":
		r.last = r.dir(cl)
	case "type":
		r.last = r.typ(cl)
	case "copy", "move":
		r.last = r.copyMove(cl, name == "move")
	case "del", "erase":
		r.last = r.del(cl)
	case "ren", "rename":
		r.last = r.ren(cl)
	case "md", "mkdir":
		for _, a := range plain(cl.args) {
			if e := r.h.mkdir(a); e != "" {
				cl.errorf("%s\n", e)
				r.last = 1
			}
		}
		if len(plain(cl.args)) == 0 {
			cl.errorf("%s\n", errBadSyntax)
			r.last = 1
		}
	case "rd", "rmdir":
		for _, a := range plain(cl.args) {
			p := r.h.abs(a)
			_, dir, ok := r.h.find(p)
			switch {
			case !ok:
				cl.errorf("%s\n", errNotFound)
				r.last = 2
			case !dir:
				cl.errorf("The directory name is invalid.\n")
				r.last = 267
			case len(r.children(p)) > 0 && !hasFlag(cl.args, "/s"):
				cl.errorf("The directory is not empty.\n")
				r.last = 145
			default:
				if e := r.h.remove(p); e != "" {
					cl.errorf("%s\n", e)
					r.last = 5
				}
			}
		}
	}
	return cl.out.String(), cl.err.String()
}

const winVersion = "10.0.17763.6532"

func plain(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "/") || strings.Count(a, "/") > 1 && len(a) > 3 {
			out = append(out, a)
		}
	}
	return out
}

func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if strings.EqualFold(a, f) || strings.HasPrefix(strings.ToLower(a), f+":") {
			return true
		}
	}
	return false
}

func (r *run) set(c *call) int {
	raw := strings.TrimSpace(c.raw)
	if strings.HasPrefix(strings.ToLower(raw), "/a ") {
		return r.setA(c, strings.Trim(strings.TrimSpace(raw[3:]), `"`))
	}
	if strings.HasPrefix(strings.ToLower(raw), "/a") || strings.HasPrefix(strings.ToLower(raw), "/p") {
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	raw = strings.Trim(raw, `"`)
	if k, v, ok := strings.Cut(raw, "="); ok && k != "" {
		for old := range r.h.Env {
			if strings.EqualFold(old, k) {
				delete(r.h.Env, old)
			}
		}
		if v != "" {
			r.h.Env[k] = v
		}
		return 0
	}
	found := false
	for _, k := range sortedKeysFold(r.h.Env) {
		if strings.HasPrefix(strings.ToLower(k), strings.ToLower(raw)) {
			c.printf("%s=%s\n", k, r.h.Env[k])
			found = true
		}
	}
	if !found {
		c.errorf("Environment variable %s not defined\n", raw)
		return 1
	}
	return 0
}

func (r *run) cd(c *call) int {
	args := c.args
	switchDrive := len(args) > 0 && strings.EqualFold(args[0], "/d")
	if switchDrive {
		args = args[1:]
	}
	if len(args) == 0 {
		c.printf("%s\n", r.h.Cwd)
		return 0
	}
	p := r.h.abs(strings.Join(args, " "))
	other := !strings.EqualFold(p[:2], r.h.Cwd[:2]) // without /d, another drive's folder is only checked
	if r.mapped(p) != "" {
		check := &call{name: "cd", args: []string{p}}
		code, _ := r.onRemote(check, func(rr *run, cc *call) int {
			_, dir, ok := rr.h.find(rr.h.abs(cc.args[0]))
			switch {
			case !ok:
				cc.errorf("%s\n", errNoPath)
			case !dir:
				cc.errorf("The directory name is invalid.\n")
			default:
				return 0
			}
			return 1
		})
		c.err.WriteString(check.err.String())
		if code == 0 && (switchDrive || !other) {
			if strings.EqualFold(r.h.Cwd[:2], "C:") {
				r.cdir = r.h.Cwd
			}
			r.h.Cwd = strings.ToUpper(p[:1]) + p[1:]
		}
		return code
	}
	canon, dir, ok := r.h.find(p)
	switch {
	case !ok:
		c.errorf("%s\n", errNoPath)
		return 1
	case !dir:
		c.errorf("The directory name is invalid.\n")
		return 1
	case !r.h.canRead(p):
		c.errorf("%s\n", errDenied)
		return 1
	case other && !switchDrive:
		r.cdir = canon
		return 0
	}
	r.h.Cwd = canon
	return 0
}

// children lists the folder's entries by their stored spelling, sorted the way dir sorts them.
func (r *run) children(d string) []string {
	r.h.index()
	ld := strings.ToLower(d)
	var out []string
	for k, v := range r.h.idx {
		if k != ld && len(k) > 3 && strings.ToLower(parent(k)) == ld {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

func wild(s string) bool { return strings.ContainsAny(s, "*?") }

// match is Windows wildcard matching: * any run, ? one character, case ignored; "*.*" matches all.
func match(pat, name string) bool {
	pat, name = strings.ToLower(pat), strings.ToLower(name)
	if pat == "*.*" || pat == "*" {
		return true
	}
	var m func(p, n string) bool
	m = func(p, n string) bool {
		for len(p) > 0 {
			switch p[0] {
			case '*':
				for i := 0; i <= len(n); i++ {
					if m(p[1:], n[i:]) {
						return true
					}
				}
				return false
			case '?':
				if n == "" {
					return strings.Trim(p, "?.*") == ""
				}
			default:
				if n == "" || n[0] != p[0] {
					return false
				}
			}
			p, n = p[1:], n[1:]
		}
		return n == ""
	}
	return m(pat, name)
}

// glob expands a path whose last part may hold wildcards.
func (r *run) glob(arg string) []string {
	p := r.h.abs(arg)
	if !wild(base(p)) {
		if canon, _, ok := r.h.find(p); ok {
			return []string{canon}
		}
		return nil
	}
	var out []string
	for _, c := range r.children(parent(p)) {
		if match(base(p), base(c)) {
			out = append(out, c)
		}
	}
	return out
}

func commas(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (h *Host) serial() string {
	v := h.hash("serial")
	return fmt.Sprintf("%04X-%04X", v>>48&0xffff, v>>32&0xffff)
}

const freeBytes = 38214615040

func (r *run) dir(c *call) int {
	bare, recurse := hasFlag(c.args, "/b"), hasFlag(c.args, "/s")
	targets := plain(c.args)
	if len(targets) == 0 {
		targets = []string{"."}
	}
	var files, dirs int
	var total int64
	listed := false
	stamp := func(p string) string { return r.h.mtime(p).Format("01/02/2006  03:04 PM") }
	var list func(d, pat string, top bool) bool
	list = func(d, pat string, top bool) bool {
		if !r.h.canRead(d) {
			c.errorf("%s\n", errDenied)
			return false
		}
		var entries []string
		for _, e := range r.children(d) {
			if pat == "" || match(pat, base(e)) {
				entries = append(entries, e)
			}
		}
		if len(entries) > 0 || !bare && pat == "" && len(d) > 3 { // an empty folder still has . and ..
			listed = true
			if !bare {
				c.printf(" Directory of %s\n\n", d)
				if len(d) > 3 && pat == "" {
					c.printf("%s    <DIR>          .\n%s    <DIR>          ..\n", stamp(d), stamp(parent(d)))
				}
			}
			var nf, nd int
			var sz int64
			for _, e := range entries {
				_, isDir, _ := r.h.find(e)
				switch {
				case bare && recurse:
					c.printf("%s\n", e)
				case bare:
					c.printf("%s\n", base(e))
				case isDir:
					c.printf("%s    <DIR>          %s\n", stamp(e), base(e))
				default:
					c.printf("%s %17s %s\n", stamp(e), commas(r.h.size(e)), base(e))
				}
				if isDir {
					nd++
				} else {
					nf++
					sz += r.h.size(e)
				}
			}
			if !bare {
				c.printf("%16d File(s) %14s bytes\n", nf, commas(sz))
				if !recurse {
					c.printf("%16d Dir(s) %15s bytes free\n", nd+2, commas(freeBytes))
				} else {
					c.printf("\n")
				}
			}
			files, dirs, total = files+nf, dirs+nd, total+sz
		}
		if recurse {
			for _, e := range r.children(d) {
				if _, isDir, _ := r.h.find(e); isDir && r.h.canRead(e) {
					list(e, pat, false)
				}
			}
		}
		return true
	}
	if !bare {
		c.printf(" Volume in drive C has no label.\n Volume Serial Number is %s\n\n", r.h.serial())
	}
	for _, t := range targets {
		p := r.h.abs(t)
		pat := ""
		if canon, isDir, ok := r.h.find(p); ok && isDir {
			p = canon
		} else if ok {
			p, pat = parent(canon), base(canon)
		} else if _, pdir, pok := r.h.find(parent(p)); pok && pdir {
			pat = base(p)
			p, _, _ = r.h.find(parent(p))
		} else {
			c.errorf("%s\n", errNoPath)
			return 1
		}
		if !list(p, pat, true) {
			return 1
		}
	}
	if !listed {
		c.errorf("File Not Found\n")
		return 1
	}
	if recurse && !bare {
		c.printf("     Total Files Listed:\n%16d File(s) %14s bytes\n%16d Dir(s) %15s bytes free\n", files, commas(total), dirs, commas(freeBytes))
	}
	return 0
}

func (r *run) typ(c *call) int {
	names := plain(c.args)
	if len(names) == 0 {
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	code := 0
	for _, n := range names {
		paths := r.glob(n)
		if len(paths) == 0 {
			c.errorf("%s\n", errNotFound)
			code = 1
			continue
		}
		for _, p := range paths {
			if len(names) > 1 || wild(n) {
				c.errorf("\n%s\n\n\n", base(p))
			}
			d, err := r.h.ReadFile(p)
			if err != "" {
				c.errorf("%s\n", err)
				code = 1
				continue
			}
			c.out.WriteString(d)
		}
	}
	return code
}

// remoteBuiltins are the builtins that work on another host's share path.
var remoteBuiltins = map[string]func(r *run, c *call) int{
	"dir": (*run).dir, "type": (*run).typ, "del": (*run).del, "erase": (*run).del,
	"copy": func(r *run, c *call) int { return r.copyMove(c, false) }, "move": func(r *run, c *call) int { return r.copyMove(c, true) },
	"md": func(r *run, c *call) int {
		for _, a := range plain(c.args) {
			if e := r.h.mkdir(a); e != "" {
				c.errorf("%s\n", e)
				return 1
			}
		}
		return 0
	},
}

func init() { remoteBuiltins["mkdir"] = remoteBuiltins["md"] }

// copyAcross copies between this host and a share on another; ok is false unless exactly one
// side is a UNC path.
func (r *run) copyAcross(c *call, move bool) (int, bool) {
	args := plain(c.args)
	if len(args) != 2 {
		return 0, false
	}
	_, _, _, srcRemote := unc(args[0])
	_, _, _, dstRemote := unc(args[1])
	if srcRemote == dstRemote {
		return 0, false
	}
	verb := map[bool]string{false: "copied", true: "moved"}[move]
	fail := func(msg string) (int, bool) {
		c.errorf("%s\n", msg)
		c.printf("        0 file(s) %s.\n", verb)
		return 1, true
	}
	if srcRemote {
		v, local, e := r.openUNC(args[0])
		if e != 0 {
			return fail(netErrors[e])
		}
		data, err := v.ReadFile(local)
		if err != "" {
			return fail(err)
		}
		inf := v.carry(local)
		inf.Size = v.size(local)
		if v.Sizes[local] > 0 || inf.Size > int64(len(data)) {
			data = ""
		}
		dst := r.h.abs(args[1])
		if _, isDir, _ := r.h.find(dst); isDir {
			dst += `\` + base(local)
		}
		if e := r.h.write(dst, data, inf); e != "" {
			return fail(e)
		}
	} else {
		srcs := r.glob(args[0])
		if len(srcs) == 0 {
			return fail(errNotFound)
		}
		v, local, e := r.openUNC(args[1])
		if e != 0 {
			return fail(netErrors[e])
		}
		for _, s := range srcs {
			data, err := r.h.ReadFile(s)
			if err == errSharing {
				data, err = "", ""
			}
			if err != "" {
				return fail(err)
			}
			to := local
			if _, isDir, _ := v.find(v.abs(local)); isDir {
				to = strings.TrimSuffix(local, `\`) + `\` + base(s)
			}
			if e := v.write(to, data, r.info(s)); e != "" {
				r.keep(v)
				return fail(e)
			}
		}
		r.keep(v)
	}
	c.printf("        1 file(s) %s.\n", verb)
	return 0, true
}

// info is what a copy carries: the session's record of an upload, or a system binary's size.
func (r *run) info(p string) shell.Change { return r.h.carry(p) }

// carry is what a copy or move of p takes along: the session's record of an upload (size, hash,
// tool, what Inspect saw) without its bytes or time, or a system binary's size.
func (h *Host) carry(p string) shell.Change {
	if inf, ok := h.Info[p]; ok {
		inf.Data, inf.Mtime = "", 0
		return inf
	}
	return shell.Change{Size: h.Sizes[p]}
}

func (r *run) copyMove(c *call, move bool) int {
	args := plain(c.args)
	verb := "copied"
	if move {
		verb = "moved"
	}
	if len(args) == 0 || len(args) > 2 {
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	if len(args) == 1 {
		args = append(args, ".")
	}
	srcs := r.glob(args[0])
	if len(srcs) == 0 {
		c.errorf("%s\n", errNotFound)
		if !move {
			c.printf("        0 file(s) %s.\n", verb)
		}
		return 1
	}
	dst := r.h.abs(args[1])
	_, dstDir, _ := r.h.find(dst)
	n := 0
	for _, s := range srcs {
		if _, isDir, _ := r.h.find(s); isDir {
			continue
		}
		data, err := r.h.ReadFile(s)
		inf := r.info(s)
		if err == errSharing || inf.Size > 0 && data == "" || r.h.Sizes[s] > 0 {
			data, err = "", ""
		}
		if err != "" {
			c.errorf("%s\n", err)
			continue
		}
		to := dst
		if dstDir {
			to = dst + `\` + base(s)
		}
		if len(srcs) > 1 || wild(args[0]) {
			c.printf("%s\n", s)
		}
		if e := r.h.write(to, data, inf); e != "" {
			c.errorf("%s\n", e)
			continue
		}
		if move {
			if e := r.h.remove(s); e != "" {
				c.errorf("%s\n", e)
				continue
			}
		}
		n++
	}
	c.printf("%9d file(s) %s.\n", n, verb)
	if n == 0 {
		return 1
	}
	return 0
}

func (r *run) del(c *call) int {
	names := plain(c.args)
	if len(names) == 0 {
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	for _, n := range names {
		paths := r.glob(n)
		if len(paths) == 0 {
			c.errorf("Could Not Find %s\n", r.h.abs(n))
			continue
		}
		for _, p := range paths {
			if _, isDir, _ := r.h.find(p); isDir {
				for _, e := range r.children(p) {
					if _, d, _ := r.h.find(e); !d {
						if err := r.h.remove(e); err != "" {
							c.errorf("%s - %s\n", e, err)
						}
					}
				}
				continue
			}
			if err := r.h.remove(p); err != "" {
				c.errorf("%s - %s\n", p, err)
			}
		}
	}
	return 0
}

func (r *run) ren(c *call) int {
	args := plain(c.args)
	if len(args) != 2 || strings.ContainsAny(args[1], `\/:`) {
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	canon, _, ok := r.h.find(r.h.abs(args[0]))
	if !ok {
		c.errorf("%s\n", errNotFound)
		return 1
	}
	if e := r.h.Rename(canon, parent(canon)+`\`+args[1]); e != "" {
		c.errorf("%s\n", e)
		return 1
	}
	return 0
}

// Rename moves a file, or a folder with everything under it, to a new path; it gives cmd's error
// text, or "" when it worked. The changes land in h.Changes.
func (h *Host) Rename(from, to string) string {
	canon, isDir, ok := h.find(h.abs(from))
	if !ok {
		return errNotFound
	}
	if _, _, exists := h.find(h.abs(to)); exists {
		return "A duplicate file name exists, or the file\ncannot be found."
	}
	if isDir && !h.canWrite(canon) {
		return errDenied
	}
	to = h.abs(to)
	moves := [][2]string{{canon, to}} // a folder moves with everything under it, folders first
	if isDir {
		lc := strings.ToLower(canon) + `\`
		for _, d := range slices.Sorted(slices.Values(h.Dirs)) {
			if strings.HasPrefix(strings.ToLower(d), lc) {
				moves = append(moves, [2]string{d, to + d[len(canon):]})
			}
		}
		for _, f := range slices.Sorted(maps.Keys(h.Files)) {
			if strings.HasPrefix(strings.ToLower(f), lc) {
				moves = append(moves, [2]string{f, to + f[len(canon):]})
			}
		}
	}
	for _, m := range moves {
		e := ""
		if _, d, _ := h.find(m[0]); d {
			e = h.mkdir(m[1])
		} else {
			data, _ := h.ReadFile(m[0])
			e = h.write(m[1], data, h.carry(m[0]))
		}
		if e != "" {
			return e
		}
	}
	return h.remove(canon)
}

// Match is Windows wildcard matching of a file name, as dir and FindFirstFile do it.
func Match(pat, name string) bool { return match(pat, name) }
