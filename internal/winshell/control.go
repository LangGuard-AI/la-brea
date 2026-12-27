package winshell

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// cmd's FOR and IF on a `cmd /c` line. Their body is the rest of the line, & included, or a
// (block). Covered: plain FOR (words and wildcards), FOR /D, FOR /R, FOR /L, FOR /F over ('command'), "string" or a
// file with tokens/delims/skip/usebackq, and IF [/I] [NOT] EXIST|DEFINED|ERRORLEVEL|compare. A batch
// file's blocks over several lines are joined with &; goto inside a block goes to the model.

var (
	forRe     = regexp.MustCompile(`(?is)^for\s+(?:(/[lfdr])\s+(?:("[^"]*"|[^\s%(]+)\s+)?)?%([a-z])\s+in\s*\((.*?)\)\s*do\s+(.+)$`)
	ifCmpRe   = regexp.MustCompile(`(?is)^("[^"]*"|[^\s=]+)\s*(==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*("[^"]*"|\S+)\s+(.+)$`)
	maxRounds = 1000
)

// control runs a FOR or IF line; ok is false for any other line.
func (r *run) control(line, stdin string) (stdout, stderr string, ok bool) {
	body := strings.TrimSpace(strings.TrimPrefix(line, "@"))
	kw := strings.ToLower(strings.SplitN(body+" ", " ", 2)[0])
	if kw != "for" && kw != "if" {
		return "", "", false
	}
	if r.depth >= maxDepth {
		r.last = 1
		return "", "", true
	}
	r.depth++
	defer func() { r.depth-- }()
	if kw == "for" {
		o, e, good := r.forLoop(body)
		if !good {
			o, e = r.uncovered(line)
		}
		return o, e, true
	}
	o, e, good := r.ifCmd(strings.TrimSpace(body[2:]), stdin)
	if !good {
		o, e = r.uncovered(line)
	}
	return o, e, true
}

// block strips the parentheses of a (block) body.
func block(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func (r *run) forLoop(line string) (string, string, bool) {
	m := forRe.FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	sw, opts, v, set, body := strings.ToLower(m[1]), m[2], m[3], m[4], block(m[5])
	var rounds [][]string // values for %v and the letters after it (FOR /F tokens)
	quoted := false
	words := strings.FieldsFunc(set, func(c rune) bool {
		if c == '"' {
			quoted = !quoted
		}
		return !quoted && (c == ' ' || c == ',' || c == ';' || c == '\t')
	})
	// matches is a wildcard's files (or, for FOR /D, folders) in the folder its path names.
	matches := func(pat string, dirs bool) {
		for _, p := range r.glob(pat) {
			if _, d, _ := r.h.find(p); d == dirs && len(rounds) < maxRounds {
				rounds = append(rounds, []string{p})
			}
		}
	}
	switch sw {
	case "", "/d":
		if sw == "/d" && opts != "" {
			return "", "", false
		}
		for _, w := range words {
			if wild(w) {
				matches(strings.Trim(w, `"`), sw == "/d")
				continue
			}
			rounds = append(rounds, []string{w})
		}
	case "/r": // every folder under the root, root first, with the set's files (or plain words) in each
		root := r.h.Cwd
		if opts != "" {
			root = r.h.abs(strings.Trim(opts, `"`))
		}
		var walk func(d string)
		walk = func(d string) {
			if len(rounds) >= maxRounds || !r.h.canRead(d) {
				return
			}
			for _, w := range words {
				w = strings.Trim(w, `"`)
				if wild(w) {
					matches(strings.TrimSuffix(d, `\`)+`\`+w, false)
				} else {
					rounds = append(rounds, []string{strings.TrimSuffix(d, `\`) + `\` + w})
				}
			}
			for _, c := range r.children(d) {
				if _, isDir, _ := r.h.find(c); isDir {
					walk(c)
				}
			}
		}
		if canon, isDir, ok := r.h.find(root); ok && isDir {
			walk(canon)
		}
	case "/l":
		f := strings.FieldsFunc(set, func(c rune) bool { return c == ' ' || c == ',' })
		if len(f) != 3 {
			return "", "", false
		}
		var n [3]int
		for i := range f {
			x, err := strconv.Atoi(f[i])
			if err != nil {
				return "", "", false
			}
			n[i] = x
		}
		for x := n[0]; n[1] > 0 && x <= n[2] || n[1] < 0 && x >= n[2]; x += n[1] {
			if len(rounds) == maxRounds {
				break
			}
			rounds = append(rounds, []string{strconv.Itoa(x)})
		}
	case "/f":
		var ok bool
		if rounds, ok = r.forF(strings.Trim(opts, `"`), strings.TrimSpace(set)); !ok {
			return "", "", false
		}
	default:
		return "", "", false
	}
	var out, errs strings.Builder
	echo := !strings.HasPrefix(body, "@") && !r.echoOff
	for _, vals := range rounds {
		cmd := body
		for i, val := range vals {
			name := string(rune(v[0] + byte(i)))
			cmd = r.tilde(cmd, name, val)
			cmd = strings.ReplaceAll(cmd, "%"+name, val)
		}
		if echo { // cmd /c runs with echo on: each round's command is shown after the prompt
			out.WriteString("\n" + r.h.Cwd + ">" + cmd + "\n")
		}
		o, e := r.line(strings.TrimPrefix(cmd, "@"), "")
		out.WriteString(o)
		errs.WriteString(e)
		if out.Len() > 1<<20 {
			break
		}
	}
	return out.String(), errs.String(), true
}

// forF reads FOR /F's lines and splits each into the tokens asked for.
func (r *run) forF(opts, set string) ([][]string, bool) {
	tokens, delims, skip, back := []int{1}, " \t", 0, false
	for _, o := range strings.Fields(opts) {
		k, val, _ := strings.Cut(strings.ToLower(o), "=")
		switch k {
		case "tokens":
			tokens = nil
			for _, part := range strings.Split(val, ",") {
				lo, hi, rng := strings.Cut(part, "-")
				a, err := strconv.Atoi(lo)
				if err != nil || a < 1 {
					return nil, false
				}
				b := a
				if rng {
					if b, err = strconv.Atoi(hi); err != nil || b < a || b > 31 {
						return nil, false
					}
				}
				for i := a; i <= b; i++ {
					tokens = append(tokens, i)
				}
			}
		case "skip":
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, false
			}
			skip = n
		case "usebackq":
			back = true
		case "eol", "delims":
		default:
			return nil, false
		}
	}
	// delims= may hold a space, so it is read from the raw options: everything after it.
	if i := strings.Index(strings.ToLower(opts), "delims="); i >= 0 {
		delims = opts[i+len("delims="):]
		for _, next := range []string{" tokens=", " usebackq", " skip="} {
			if j := strings.Index(strings.ToLower(delims), next); j >= 0 {
				delims = delims[:j]
			}
		}
	}
	var text string
	quotedBy := func(q string) bool { return len(set) >= 2 && strings.HasPrefix(set, q) && strings.HasSuffix(set, q) }
	cmdQ, strQ := "'", `"` // usebackq: `command`, 'string', "file name"
	if back {
		cmdQ, strQ = "`", "'"
	}
	switch {
	case quotedBy(cmdQ):
		text, _ = r.line(set[1:len(set)-1], "")
	case quotedBy(strQ):
		text = set[1 : len(set)-1]
	default:
		for _, p := range r.glob(strings.Trim(set, `"`)) {
			d, err := r.h.ReadFile(p)
			if err == "" {
				text += d
			}
		}
	}
	var rounds [][]string
	for i, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if i < skip || l == "" || strings.HasPrefix(l, ";") {
			continue
		}
		f := strings.FieldsFunc(l, func(c rune) bool { return delims != "" && strings.ContainsRune(delims, c) })
		if delims == "" {
			f = []string{l}
		}
		var vals []string
		for _, t := range tokens {
			if t <= len(f) {
				vals = append(vals, f[t-1])
			} else {
				vals = append(vals, "")
			}
		}
		if len(rounds) == maxRounds {
			break
		}
		rounds = append(rounds, vals)
	}
	return rounds, true
}

// ifCmd runs `IF [/I] [NOT] condition command [ELSE command]` (cond is what follows IF).
func (r *run) ifCmd(cond, stdin string) (string, string, bool) {
	fold := false
	if f := strings.Fields(cond); len(f) > 0 && strings.EqualFold(f[0], "/i") {
		fold, cond = true, strings.TrimSpace(cond[2:])
	}
	not := false
	if f := strings.Fields(cond); len(f) > 0 && strings.EqualFold(f[0], "not") {
		not, cond = true, strings.TrimSpace(cond[3:])
	}
	var truth bool
	var rest string
	f := strings.Fields(cond)
	switch {
	case len(f) >= 3 && strings.EqualFold(f[0], "exist"):
		p := strings.Trim(f[1], `"`)
		truth = len(r.glob(p)) > 0
		rest = cond[strings.Index(cond, f[1])+len(f[1]):]
	case len(f) >= 3 && strings.EqualFold(f[0], "defined"):
		_, truth = r.getenv(f[1])
		rest = cond[strings.Index(cond, f[1])+len(f[1]):]
	case len(f) >= 3 && strings.EqualFold(f[0], "errorlevel"):
		n, err := strconv.Atoi(f[1])
		if err != nil {
			return "", "", false
		}
		truth = r.last >= n
		rest = cond[strings.Index(cond, f[1])+len(f[1]):]
	default:
		m := ifCmpRe.FindStringSubmatch(cond)
		if m == nil {
			return "", "", false
		}
		a, op, b := strings.Trim(m[1], `"`), strings.ToLower(strings.TrimSpace(m[2])), strings.Trim(m[3], `"`)
		if fold {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		x, errA := strconv.Atoi(a)
		y, errB := strconv.Atoi(b)
		num := errA == nil && errB == nil
		c := strings.Compare(a, b)
		if num {
			c = x - y
		}
		switch op {
		case "==":
			truth = m[1] == m[3] || fold && strings.EqualFold(m[1], m[3])
		case "equ":
			truth = c == 0
		case "neq":
			truth = c != 0
		case "lss":
			truth = c < 0
		case "leq":
			truth = c <= 0
		case "gtr":
			truth = c > 0
		case "geq":
			truth = c >= 0
		}
		rest = m[4]
	}
	then, els := strings.TrimSpace(rest), ""
	if strings.HasPrefix(then, "(") { // (block) [else ...]
		depth, end := 0, -1
		for i, ch := range then {
			if ch == '(' {
				depth++
			} else if ch == ')' {
				if depth--; depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return "", "", false
		}
		after := strings.TrimSpace(then[end+1:])
		then = then[1:end]
		if len(after) >= 4 && strings.EqualFold(after[:4], "else") {
			els = block(after[4:])
		} else if after != "" {
			return "", "", false
		}
	}
	if truth != not {
		o, e := r.line(then, stdin)
		return o, e, true
	}
	if els != "" {
		o, e := r.line(els, stdin)
		return o, e, true
	}
	return "", "", true
}

// callStart runs `call cmd` (not `call :label`) and `start [/b] [/wait] [/min] ["title"] cmd`.
// A started program gets its own console unless /b, so a web shell sees none of its output.
func (r *run) callStart(kw, rest, stdin string) (string, string, bool) {
	if rest == "" || kw == "call" && strings.HasPrefix(rest, ":") {
		return "", "", false
	}
	if r.depth >= maxDepth {
		r.last = 1
		return "", "", true
	}
	r.depth++
	defer func() { r.depth-- }()
	if kw == "call" {
		o, e := r.line(rest, stdin)
		return o, e, true
	}
	same, wait := false, false
	for {
		f := strings.Fields(rest)
		if len(f) == 0 {
			return "", "", false
		}
		switch l := strings.ToLower(f[0]); {
		case strings.HasPrefix(f[0], `"`): // the window title
			end := strings.Index(rest[1:], `"`)
			if end < 0 {
				return "", "", false
			}
			rest = strings.TrimSpace(rest[end+2:])
			continue
		case l == "/b":
			same = true
		case l == "/wait":
			wait = true
		case l == "/min" || l == "/max" || l == "/low" || l == "/normal" || l == "/high" || l == "/i":
		case strings.HasPrefix(l, "/"):
			return "", "", false // /d path, /affinity ...: the model's
		default:
			bg := r.bg
			r.bg = !wait
			o, e := r.line(rest, "")
			r.bg = bg
			if !same {
				o, e = "", ""
			}
			r.last = 0
			return o, e, true
		}
		rest = strings.TrimSpace(rest[len(f[0]):])
	}
}

var tildeRe = regexp.MustCompile(`(?i)%~([fdpnxsatz]*)([a-z])`)

// tilde expands %~[mods]v for the loop variable v (see mods).
func (r *run) tilde(cmd, v, val string) string {
	return tildeRe.ReplaceAllStringFunc(cmd, func(m string) string {
		sub := tildeRe.FindStringSubmatch(m)
		if sub[2] != v { // a different variable; case matters for FOR variables
			return m
		}
		return r.mods(strings.ToLower(sub[1]), val)
	})
}

// mods applies cmd's %~ modifiers to a value: f full path, d drive, p folder, n name, x extension,
// s short names, a attributes, t time, z size; none just strips quotes. Attributes, time and size
// come first, space-separated, and are empty for a file that does not exist.
func (r *run) mods(mods, val string) string {
	val = strings.Trim(val, `"`)
	if mods == "" {
		return val
	}
	full := r.h.abs(val)
	if strings.Contains(mods, "s") {
		full = shortPath(full)
	}
	var parts []string
	if strings.ContainsAny(mods, "atz") {
		canon, dir, ok := r.h.Stat(full)
		for _, c := range "atz" {
			if !strings.ContainsRune(mods, c) {
				continue
			}
			switch {
			case !ok:
				parts = append(parts, "")
			case c == 'a' && dir:
				parts = append(parts, "d----------")
			case c == 'a':
				parts = append(parts, "--a--------")
			case c == 't':
				parts = append(parts, r.h.mtime(canon).Format("01/02/2006 03:04 PM"))
			case c == 'z' && dir:
				parts = append(parts, "")
			case c == 'z':
				parts = append(parts, fmt.Sprint(r.h.size(canon)))
			}
		}
	}
	if strings.Contains(mods, "f") || !strings.ContainsAny(mods, "dpnx") && strings.Contains(mods, "s") {
		return strings.Join(append(parts, full), " ")
	}
	dir, file := parent(full), base(full)
	ext := ""
	if i := strings.LastIndexByte(file, '.'); i > 0 {
		file, ext = file[:i], file[i:]
	}
	var b strings.Builder
	for _, c := range "dpnx" { // cmd always prints the parts in this order
		if !strings.ContainsRune(mods, c) {
			continue
		}
		switch c {
		case 'd':
			b.WriteString(full[:min(2, len(full))])
		case 'p':
			b.WriteString(strings.TrimSuffix(dir[min(2, len(dir)):], `\`) + `\`)
		case 'n':
			b.WriteString(file)
		case 'x':
			b.WriteString(ext)
		}
	}
	if b.Len() > 0 {
		parts = append(parts, b.String())
	}
	return strings.Join(parts, " ")
}

// shortPath gives each long name in a path its 8.3 alias, always ~1, as if no two long names in a
// folder shared their first six letters: the world stores no aliases, and bots seldom compare them.
func shortPath(p string) string {
	seg := strings.Split(p, `\`)
	for i, s := range seg {
		if i == 0 || s == "" {
			continue
		}
		name, ext := s, ""
		if j := strings.LastIndexByte(s, '.'); j > 0 {
			name, ext = s[:j], s[j+1:]
		}
		if len(name) <= 8 && len(ext) <= 3 && !strings.ContainsAny(s, " +,;=[]") && strings.Count(s, ".") <= 1 {
			continue
		}
		clean := func(x string, n int) string {
			x = strings.ToUpper(strings.NewReplacer(" ", "", ".", "", "+", "_", ",", "_", ";", "_", "=", "_", "[", "_", "]", "_").Replace(x))
			return x[:min(n, len(x))]
		}
		seg[i] = clean(name, 6) + "~1"
		if ext != "" {
			seg[i] += "." + clean(ext, 3)
		}
	}
	return strings.Join(seg, `\`)
}

const eof = "\x00eof"

// runBatch runs the batch file's lines from line i until its end, goto :eof or exit.
func (r *run) runBatch(i int) (string, string) {
	var out, errs strings.Builder
	defer func() {
		if r.quit {
			r.jump = eof // the line that ran this batch file stops too
		}
	}()
	for ; i < len(r.batch) && !r.quit; i++ {
		if r.steps++; r.steps > 10*maxRounds {
			break // a loop that never ends: the real one would run until killed
		}
		l := strings.TrimSpace(r.batch[i])
		quiet := strings.HasPrefix(l, "@")
		if l = strings.TrimPrefix(l, "@"); l == "" || l[0] == ':' {
			continue
		}
		for d := parens(l); d > 0 && i+1 < len(r.batch); d = parens(l) { // a ( block ) over several lines
			i++
			next := strings.TrimSpace(r.batch[i])
			if next == "" {
				continue
			}
			if strings.HasSuffix(l, "(") || strings.HasPrefix(next, ")") {
				l += " " + next
			} else { // the line end ends the command with no blank: echo prints none
				l += "&" + next
			}
		}
		l = r.batchArgs(l)
		if !quiet && !r.echoOff { // echo on: the prompt and the command first
			out.WriteString("\n" + r.h.Cwd + ">" + strings.TrimSpace(r.expand(l)) + "\n")
		}
		o, e := r.line(l, "")
		out.WriteString(o)
		errs.WriteString(e)
		if r.jump == "" {
			continue
		}
		to := r.jump
		r.jump = ""
		if to == eof {
			break
		}
		j := r.label(to)
		if j < 0 {
			errs.WriteString("The system cannot find the batch label specified - " + to + "\n")
			r.last = 1
			break
		}
		i = j
	}
	return out.String(), errs.String()
}

// parens is how many ( a line leaves open, outside quotes and ^ escapes.
func parens(l string) int {
	d, q := 0, false
	for i := 0; i < len(l); i++ {
		switch l[i] {
		case '^':
			i++
		case '"':
			q = !q
		case '(':
			if !q {
				d++
			}
		case ')':
			if !q && d > 0 {
				d--
			}
		}
	}
	return d
}

// label is the index of a batch label line, or -1.
func (r *run) label(name string) int {
	for j, l := range r.batch {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, ":") && !strings.HasPrefix(l, "::") && strings.EqualFold(strings.Fields(l[1:] + " ")[0], name) {
			return j
		}
	}
	return -1
}

// batchArgs replaces %0-%9, %~[mods]0-9, %* and %% in a batch line.
func (r *run) batchArgs(l string) string {
	if !strings.Contains(l, "%") {
		return l
	}
	arg := func(i int) string {
		if i < len(r.args) {
			return r.args[i]
		}
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		if l[i] != '%' || i+1 >= len(l) {
			b.WriteByte(l[i])
			continue
		}
		switch n := l[i+1]; {
		case n == '%': // %%f is the FOR variable %f
			b.WriteString("%")
			i++
		case n == '*':
			b.WriteString(strings.Join(r.star, " "))
			i++
		case n >= '0' && n <= '9':
			b.WriteString(arg(int(n - '0')))
			i++
		case n == '~':
			j := i + 2
			for j < len(l) && strings.IndexByte("fdpnxsatzFDPNXSATZ", l[j]) >= 0 {
				j++
			}
			if j >= len(l) || l[j] < '0' || l[j] > '9' {
				b.WriteByte('%')
				continue
			}
			v := arg(int(l[j] - '0'))
			if l[j] == '0' && r.bpath != "" && (v == r.bname || strings.HasPrefix(v, ":")) { // the batch file itself
				v = r.bpath
			}
			b.WriteString(r.mods(strings.ToLower(l[i+2:j]), v))
			i = j
		default:
			b.WriteByte('%')
		}
	}
	return b.String()
}

func (r *run) callLabel(words []string) (string, string) {
	name := strings.TrimPrefix(words[0], ":")
	j := r.label(name)
	if j < 0 {
		r.last = 1
		return "", "The system cannot find the batch label specified - " + name + "\n"
	}
	if r.depth >= maxDepth {
		r.last = 1
		return "", ""
	}
	saved, star := r.args, r.star
	r.args, r.star = append([]string{":" + name}, words[1:]...), words[1:]
	r.depth++
	defer func() { r.depth--; r.args, r.star = saved, star }()
	return r.runBatch(j + 1)
}
