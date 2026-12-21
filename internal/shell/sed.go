package shell

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// sed is GNU sed's language over the engine's files: addresses (N, $, /re/[I], \cREc, first~step,
// addr,+N, 0,/re/, !), blocks, labels and the commands s y p P d D n N g G h H x a i c = q Q b t T z
// l r R w W F e, and -z.
// e and s///e run their command in a child shell of this engine. --debug goes to the model.

type sedAddr struct {
	kind byte // 0 none, 'n' line, '$' last, 'r' regex, '~' first~step, '+' (addr2 only) +N
	n    int
	step int
	re   *regexp.Regexp // nil with kind 'r' is the empty regex: the last one used
}

type sedCmd struct {
	a1, a2  sedAddr
	neg     bool
	name    byte
	text    string // a i c text, b t T : label
	jump    int    // b t T target, { its matching }
	code    int    // q Q exit code
	file    string // r R w W file
	s       *sedSub
	y       map[rune]rune
	active  bool // inside a range
	rangeTo int  // addr,+N end line
}

type sedSub struct {
	re    *regexp.Regexp
	tmpl  string
	all   bool
	nth   int
	print int
	file  string // the w flag's file
	exec  bool   // the e flag: run the result, which becomes the pattern space
}

// sedEnv is what the file commands reach: reading a file, the w files' contents, the input's name.
type sedEnv struct {
	read  func(string) (string, bool)
	files map[string]*strings.Builder
	lines map[string][]string // R: what is left of each file
	name  string
	sep   byte                // the record separator: \n, or \0 under -z
	sh    func(string) string // a command's output, for e
	steps int                 // commands run, over every input
}

type sedErr string

// sedParse compiles a script; an error is sed's own message, ok false a script for the model.
func sedParse(script string, ere bool) (cmds []*sedCmd, msg string, ok bool) {
	p := 0
	cnum := 0
	fail := func(m string) ([]*sedCmd, string, bool) {
		return nil, "sed: -e expression #1, char " + strconv.Itoa(cnum) + ": " + m, true
	}
	compile := func(pat string, flags string) (*regexp.Regexp, bool) {
		if pat == "" {
			return nil, true
		}
		if !ere {
			pat = breToERE(pat)
		}
		if strings.Contains(flags, "I") {
			pat = "(?i)" + pat
		}
		if strings.Contains(flags, "M") {
			pat = "(?m)" + pat
		}
		re, err := regexp.Compile(pat)
		return re, err == nil
	}
	// delimited reads up to an unescaped d; \d becomes d and \n a newline, other escapes stay for the regex.
	delimited := func(d byte, regex bool) (string, bool) {
		var b strings.Builder
		for p < len(script) {
			ch := script[p]
			p++
			if regex && ch == '[' { // GNU reads a bracket expression whole, so it may hold the delimiter
				e := p
				if e < len(script) && script[e] == '^' {
					e++
				}
				if e < len(script) && script[e] == ']' {
					e++
				}
				for e < len(script) && script[e] != ']' && script[e] != '\n' {
					if script[e] == '[' && e+1 < len(script) && strings.IndexByte(":.=", script[e+1]) >= 0 {
						if k := strings.Index(script[e+2:], string(script[e+1])+"]"); k >= 0 {
							e += k + 3
							continue
						}
					}
					e++
				}
				if e < len(script) && script[e] == ']' {
					b.WriteString(script[p-1 : e+1])
					p = e + 1
					continue
				}
			}
			switch {
			case ch == '\\' && p < len(script):
				n := script[p]
				p++
				switch {
				case n == d:
					b.WriteByte(d)
				case n == 'n':
					b.WriteByte('\n')
				default:
					b.WriteByte('\\')
					b.WriteByte(n)
				}
			case ch == d:
				return b.String(), true
			case ch == '\n':
				return "", false
			default:
				b.WriteByte(ch)
			}
		}
		return "", false
	}
	spaces := func() {
		for p < len(script) && (script[p] == ' ' || script[p] == '\t') {
			p++
		}
	}
	number := func() int {
		s := p
		for p < len(script) && script[p] >= '0' && script[p] <= '9' {
			p++
		}
		n, _ := strconv.Atoi(script[s:p])
		return n
	}
	addr := func() (sedAddr, bool, string) {
		if p >= len(script) {
			return sedAddr{}, true, ""
		}
		switch ch := script[p]; {
		case ch >= '0' && ch <= '9':
			n := number()
			if p < len(script) && script[p] == '~' {
				p++
				return sedAddr{kind: '~', n: n, step: number()}, true, ""
			}
			return sedAddr{kind: 'n', n: n}, true, ""
		case ch == '$':
			p++
			return sedAddr{kind: '$'}, true, ""
		case ch == '/' || ch == '\\':
			p++
			d := byte('/')
			if ch == '\\' {
				if p >= len(script) {
					return sedAddr{}, false, "unexpected `,'"
				}
				d = script[p]
				p++
			}
			pat, good := delimited(d, true)
			if !good {
				return sedAddr{}, false, "unterminated address regex"
			}
			flags := ""
			for p < len(script) && (script[p] == 'I' || script[p] == 'M') {
				flags += string(script[p])
				p++
			}
			re, good := compile(pat, flags)
			if !good {
				return sedAddr{}, false, ""
			}
			return sedAddr{kind: 'r', re: re}, true, ""
		}
		return sedAddr{}, true, ""
	}
	// rest is the text to the end of the line, for a i c with GNU's one-line form and a\ continuation lines.
	rest := func() string {
		spaces()
		if p+1 < len(script) && script[p] == '\\' && script[p+1] == '\n' {
			p += 2
		} else if p < len(script) && script[p] == '\\' {
			p++
		}
		var b strings.Builder
		for p < len(script) && script[p] != '\n' {
			if script[p] == '\\' && p+1 < len(script) {
				p++
				if script[p] == '\n' {
					b.WriteByte('\n')
					p++
					continue
				}
			}
			b.WriteByte(script[p])
			p++
		}
		return b.String()
	}
	label := func() string {
		spaces()
		s := p
		for p < len(script) && script[p] != '\n' && script[p] != ';' {
			p++
		}
		return strings.TrimRight(script[s:p], " \t")
	}
	fileName := func() string { // r R w W take the rest of the line
		spaces()
		s := p
		for p < len(script) && script[p] != '\n' {
			p++
		}
		return script[s:p]
	}
	var open []int
	for {
		for p < len(script) && strings.IndexByte(" \t\n;", script[p]) >= 0 {
			p++
		}
		if p >= len(script) {
			break
		}
		if script[p] == '#' {
			for p < len(script) && script[p] != '\n' {
				p++
			}
			continue
		}
		c := &sedCmd{}
		a, good, m := addr()
		if !good {
			if m == "" {
				return nil, "", false
			}
			cnum = p
			return fail(m)
		}
		c.a1 = a
		if a.kind != 0 && p < len(script) && script[p] == ',' {
			p++
			spaces()
			if p < len(script) && script[p] == '+' {
				p++
				c.a2 = sedAddr{kind: '+', n: number()}
			} else if a2, good, m := addr(); !good || a2.kind == 0 || a2.kind == '~' {
				if !good && m == "" {
					return nil, "", false
				}
				cnum = p
				return fail("unexpected `,'")
			} else {
				c.a2 = a2
			}
		}
		if c.a1.kind == 'n' && c.a1.n == 0 && (c.a2.kind != 'r') {
			cnum = p
			return fail("invalid usage of line address 0")
		}
		spaces()
		for p < len(script) && script[p] == '!' {
			c.neg = true
			p++
			spaces()
		}
		if p >= len(script) {
			cnum = p
			return fail("missing command")
		}
		c.name = script[p]
		p++
		cnum = p
		switch c.name {
		case '{':
			open = append(open, len(cmds))
		case '}':
			if len(open) == 0 || c.a1.kind != 0 {
				return fail("unexpected `}'")
			}
			cmds[open[len(open)-1]].jump = len(cmds)
			open = open[:len(open)-1]
		case 'a', 'i', 'c':
			c.text = rest()
		case ':':
			if c.a1.kind != 0 {
				return fail(": doesn't want any addresses")
			}
			if c.text = label(); c.text == "" {
				return fail("\":\" lacks a label")
			}
		case 'b', 't', 'T':
			c.text = label()
		case 'q', 'Q':
			spaces()
			c.code = number()
		case 'r', 'R', 'w', 'W':
			if c.file = fileName(); c.file == "" {
				return fail("missing filename in r/R/w/W commands")
			}
		case 'e':
			c.text = fileName()
		case 'F':
		case '=', 'd', 'D', 'g', 'G', 'h', 'H', 'l', 'n', 'N', 'p', 'P', 'x', 'z':
		case 's':
			if p >= len(script) || script[p] == '\n' || script[p] == '\\' {
				return fail("unterminated `s' command")
			}
			d := script[p]
			p++
			pat, good := delimited(d, true)
			rep, good2 := "", false
			if good {
				rep, good2 = delimited(d, false)
			}
			if !good2 {
				cnum = p
				return fail("unterminated `s' command")
			}
			sub := &sedSub{}
			flags := ""
			for p < len(script) && strings.IndexByte("gpIiMme0123456789w", script[p]) >= 0 {
				switch ch := script[p]; {
				case ch == 'g':
					sub.all = true
				case ch == 'p':
					sub.print++
				case ch >= '0' && ch <= '9':
					sub.nth = number()
					continue
				case ch == 'e':
					sub.exec = true
				case ch == 'w':
					p++
					if sub.file = fileName(); sub.file == "" {
						return fail("missing filename in r/R/w/W commands")
					}
					continue
				default:
					flags += strings.ToUpper(string(ch))
				}
				p++
			}
			if sub.re, good = compile(pat, flags); !good {
				return nil, "", false
			}
			sub.tmpl = sedTemplate(rep)
			c.s = sub
		case 'y':
			if p >= len(script) {
				return fail("unterminated `y' command")
			}
			d := script[p]
			p++
			from, good := delimited(d, false)
			to, good2 := "", false
			if good {
				to, good2 = delimited(d, false)
			}
			unesc := func(s string) []rune { return []rune(strings.NewReplacer(`\\`, `\`, `\t`, "\t").Replace(s)) }
			f, t := unesc(from), unesc(to)
			if !good2 {
				return fail("unterminated `y' command")
			}
			if cnum = p; len(f) != len(t) {
				return fail("strings for `y' command are different lengths")
			}
			c.y = map[rune]rune{}
			for i := range f {
				c.y[f[i]] = t[i]
			}
		default:
			if strings.IndexByte("v", c.name) >= 0 {
				return nil, "", false
			}
			return fail("unknown command: `" + string(c.name) + "'")
		}
		cmds = append(cmds, c)
		spaces()
		if c.name != '{' && p < len(script) && strings.IndexByte(";\n}#", script[p]) < 0 {
			cnum = p + 1
			return fail("extra characters after command")
		}
	}
	if len(open) > 0 {
		cnum = 0
		return fail("unmatched `{'")
	}
	labels := map[string]int{}
	for i, c := range cmds {
		if c.name == ':' {
			labels[c.text] = i
		}
	}
	for _, c := range cmds {
		if c.name == 'b' || c.name == 't' || c.name == 'T' {
			if c.text == "" {
				c.jump = len(cmds)
			} else if j, ok := labels[c.text]; ok {
				c.jump = j
			} else {
				return nil, "\x04sed: can't find label for jump to `" + c.text + "'", true
			}
		}
	}
	return cmds, "", true
}

// sedList is the l command's view: C escapes, octal for other bytes, lines wrapped at 69 characters.
func sedList(s string) string {
	var b strings.Builder
	col := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		var e string
		switch {
		case ch == '\\':
			e = `\\`
		case strings.IndexByte("\a\b\f\n\r\t\v", ch) >= 0:
			e = `\` + string("abfnrtv"[strings.IndexByte("\a\b\f\n\r\t\v", ch)])
		case ch < 32 || ch >= 127:
			e = fmt.Sprintf(`\%03o`, ch)
		default:
			e = string(ch)
		}
		if col+len(e) > 69 {
			b.WriteString("\\\n")
			col = 0
		}
		b.WriteString(e)
		col += len(e)
	}
	return b.String() + "$"
}

func (s *sedSub) fileOr() string {
	if s == nil {
		return ""
	}
	return s.file
}

// sedTemplate turns sed's replacement into Go's: & is the match, \N a group, \n \t escapes.
func sedTemplate(r string) string {
	var rep strings.Builder
	for i := 0; i < len(r); i++ {
		switch ch := r[i]; {
		case ch == '\\' && i+1 < len(r):
			i++
			switch n := r[i]; {
			case n >= '0' && n <= '9':
				rep.WriteString("${" + string(n) + "}")
			case n == 'n':
				rep.WriteByte('\n')
			case n == 't':
				rep.WriteByte('\t')
			case n == '$':
				rep.WriteString("$$")
			default:
				rep.WriteByte(n)
			}
		case ch == '&':
			rep.WriteString("${0}")
		case ch == '$':
			rep.WriteString("$$")
		default:
			rep.WriteByte(ch)
		}
	}
	return rep.String()
}

// sedRun runs the commands over the input lines; quit reports q or Q with its code.
func sedRun(cmds []*sedCmd, in string, quiet bool, out *strings.Builder, env *sedEnv) (code int, quit bool, err sedErr) {
	ls := strings.Split(strings.TrimSuffix(in, string(env.sep)), string(env.sep))
	if in == "" {
		ls = nil
	}
	chompedLast := strings.HasSuffix(in, string(env.sep))
	next, lineNo := 0, 0
	var ps, hs string
	chomped := true
	missing := false
	write := func(s string, nl bool) {
		if missing {
			out.WriteByte(env.sep)
		}
		out.WriteString(s)
		missing = !nl
		if nl {
			out.WriteByte(env.sep)
		}
	}
	raw := func(s string) { // a file's bytes, as r gives them
		if missing && s != "" {
			out.WriteByte(env.sep)
			missing = false
		}
		out.WriteString(s)
		if s != "" {
			missing = !strings.HasSuffix(s, "\n")
		}
	}
	wfile := func(f, s string) {
		if f == "/dev/stdout" {
			write(s, true)
		} else if b := env.files[f]; b != nil && b.Len() < maxOut {
			b.WriteString(s + "\n")
		}
	}
	read := func() bool {
		if next >= len(ls) {
			return false
		}
		ps, lineNo = ls[next], lineNo+1
		next++
		chomped = next < len(ls) || chompedLast
		return true
	}
	var last *regexp.Regexp
	use := func(re *regexp.Regexp) *regexp.Regexp {
		if re == nil {
			if last == nil {
				panic(sedErr("no previous regular expression"))
			}
			return last
		}
		last = re
		return re
	}
	match := func(a sedAddr) bool {
		switch a.kind {
		case 'n':
			return lineNo == a.n
		case '$':
			return next >= len(ls)
		case '~':
			if a.step <= 0 {
				return lineNo == a.n
			}
			return lineNo >= a.n && (lineNo-a.n)%a.step == 0
		case 'r':
			return use(a.re).MatchString(ps)
		}
		return true
	}
	selected := func(c *sedCmd) bool {
		if c.a1.kind == 0 {
			return true
		}
		if c.a2.kind == 0 {
			return match(c.a1) != c.neg
		}
		in := false
		switch {
		case c.active:
			in = true
			switch c.a2.kind {
			case 'n':
				if lineNo >= c.a2.n {
					c.active = false
				}
				if lineNo > c.a2.n { // the end was passed while the command was skipped
					in = false
				}
			case '+':
				if lineNo >= c.rangeTo {
					c.active = false
				}
			default:
				if match(c.a2) {
					c.active = false
				}
			}
		case c.a1.kind == 'n' && c.a1.n == 0 && lineNo == 1 || match(c.a1):
			in = true
			switch c.a2.kind {
			case 'n':
				c.active = c.a2.n > lineNo
			case '+':
				c.rangeTo, c.active = lineNo+c.a2.n, c.a2.n > 0
			case '$':
				c.active = next < len(ls)
			default:
				c.active = !(c.a1.kind == 'n' && c.a1.n == 0 && match(c.a2))
			}
		}
		return in != c.neg
	}
	defer func() {
		switch e := recover().(type) {
		case nil:
		case sedErr:
			err = e
		default:
			panic(e)
		}
	}()
	restart := false
	for {
		if !restart && !read() {
			return 0, false, ""
		}
		restart = false
		var appendQ []string
		tflag := false
		auto := !quiet
		flush := func() {
			if auto {
				write(ps, chomped)
			}
			for _, a := range appendQ {
				raw(a)
			}
		}
	cycle:
		for pc := 0; pc < len(cmds); pc++ {
			if env.steps++; env.steps > 1_000_000 || out.Len() > maxOut || len(ps)+len(hs) > maxOut {
				panic(sedErr("program ran too long"))
			}
			c := cmds[pc]
			if c.name == '}' || c.name == ':' {
				continue
			}
			if !selected(c) {
				if c.name == '{' {
					pc = c.jump
				}
				continue
			}
			switch c.name {
			case '=':
				write(strconv.Itoa(lineNo), true)
			case 'a':
				if c.text != "" { // a bare `a\` appends nothing
					appendQ = append(appendQ, c.text+"\n")
				}
			case 'r':
				if d, ok := env.read(c.file); ok {
					appendQ = append(appendQ, d)
				}
			case 'R':
				if _, ok := env.lines[c.file]; !ok {
					d, _ := env.read(c.file)
					env.lines[c.file] = lines(d)
				}
				if l := env.lines[c.file]; len(l) > 0 {
					appendQ, env.lines[c.file] = append(appendQ, l[0]+"\n"), l[1:]
				}
			case 'w':
				wfile(c.file, ps)
			case 'W':
				wfile(c.file, strings.SplitN(ps, "\n", 2)[0])
			case 'F':
				write(env.name, true)
			case 'e':
				if c.text != "" { // the command's output comes out at once, as it is
					out.WriteString(env.sh(c.text))
				} else {
					ps = strings.TrimSuffix(env.sh(ps), "\n")
				}
			case 'i':
				write(c.text, true)
			case 'c':
				if c.neg || c.a2.kind == 0 || !c.active {
					write(c.text, true)
				}
				auto = false
				break cycle
			case 'd':
				auto = false
				break cycle
			case 'D':
				i := strings.IndexByte(ps, '\n')
				if i < 0 {
					auto = false
					break cycle
				}
				ps, auto, restart = ps[i+1:], false, true
				break cycle
			case 'p':
				write(ps, true)
			case 'l':
				write(sedList(ps), true)
			case 'P':
				write(strings.SplitN(ps, "\n", 2)[0], true)
			case 'n':
				if next >= len(ls) {
					break cycle // GNU prints and ends, with no more commands
				}
				if !quiet {
					write(ps, chomped)
				}
				for _, a := range appendQ {
					raw(a)
				}
				appendQ = nil
				read()
			case 'N':
				if next >= len(ls) {
					break cycle
				}
				prev := ps
				read()
				ps = prev + "\n" + ps
			case 'g':
				ps = hs
			case 'G':
				ps += "\n" + hs
			case 'h':
				hs = ps
			case 'H':
				hs += "\n" + ps
			case 'x':
				ps, hs = hs, ps
			case 'z':
				ps = ""
			case 'q':
				flush()
				return c.code, true, ""
			case 'Q':
				return c.code, true, ""
			case 'b':
				pc = c.jump - 1
			case 't', 'T':
				if tflag == (c.name == 't') {
					pc = c.jump - 1
				}
				tflag = false
			case 'y':
				ps = strings.Map(func(r rune) rune {
					if t, ok := c.y[r]; ok {
						return t
					}
					return r
				}, ps)
			case 's':
				s := c.s
				re := use(s.re)
				locs := re.FindAllStringSubmatchIndex(ps, -1)
				var b strings.Builder
				done, at := false, 0
				for i, loc := range locs {
					if i+1 < max(s.nth, 1) || done && !s.all {
						continue
					}
					b.WriteString(ps[at:loc[0]])
					b.Write(re.ExpandString(nil, s.tmpl, ps, loc))
					at, done = loc[1], true
				}
				if done {
					b.WriteString(ps[at:])
					ps, tflag = b.String(), true
					if s.exec {
						ps = strings.TrimSuffix(env.sh(ps), "\n")
					}
					for range s.print {
						write(ps, true)
					}
					if s.file != "" {
						wfile(s.file, ps)
					}
				}
			}
		}
		flush()
	}
}

func cmdSed(c *call) int {
	var scripts, rest []string
	quiet, ere, separate, inPlace, suffix, zero := false, false, false, false, "", false
	a := c.args[1:]
	for len(a) > 0 {
		w := a[0]
		a = a[1:]
		switch {
		case w == "--":
			rest = append(rest, a...)
			a = nil
		case w == "-n" || w == "--quiet" || w == "--silent":
			quiet = true
		case w == "-E" || w == "-r" || w == "--regexp-extended":
			ere = true
		case w == "-z" || w == "--null-data" || w == "--zero-terminated":
			zero = true
		case w == "-s" || w == "--separate" || w == "-u" || w == "--posix":
			separate = separate || w == "-s" || w == "--separate"
		case strings.HasPrefix(w, "--in-place"):
			inPlace, suffix = true, strings.TrimPrefix(strings.TrimPrefix(w, "--in-place"), "=")
		case strings.HasPrefix(w, "--expression="):
			scripts = append(scripts, strings.TrimPrefix(w, "--expression="))
		case strings.HasPrefix(w, "--"):
			return uncov
		case len(w) > 1 && w[0] == '-':
			for i := 1; i < len(w); i++ {
				switch w[i] {
				case 'n':
					quiet = true
				case 'E', 'r':
					ere = true
				case 'z':
					zero = true
				case 's', 'u':
					separate = separate || w[i] == 's'
				case 'i':
					inPlace, suffix = true, w[i+1:]
					i = len(w)
				case 'e', 'f':
					v := w[i+1:]
					if v == "" {
						if len(a) == 0 {
							return uncov
						}
						v, a = a[0], a[1:]
					}
					if w[i] == 'f' {
						d, err := c.h.read(c.path(v))
						if err != nil {
							c.errf("couldn't open file %s: %v", v, err)
							return 1
						}
						v = strings.TrimSuffix(d, "\n")
					}
					scripts = append(scripts, v)
					i = len(w)
				default:
					return uncov
				}
			}
		default:
			rest = append(rest, w)
		}
	}
	if scripts == nil {
		if len(rest) == 0 {
			c.err.WriteString("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n")
			return 1
		}
		scripts, rest = rest[:1], rest[1:]
	}
	cmds, msg, ok := sedParse(strings.Join(scripts, "\n"), ere)
	if !ok {
		return uncov
	}
	if msg != "" { // a label error exits 4, as GNU sed's does
		c.err.WriteString(strings.TrimPrefix(msg, "\x04") + "\n")
		return 1 + 3*strings.Count(msg[:1], "\x04")
	}
	env := &sedEnv{files: map[string]*strings.Builder{}, lines: map[string][]string{}, name: "-", sep: '\n',
		sh: func(cmd string) string {
			o, e, _ := c.sh(cmd, "")
			c.err.WriteString(e)
			return o
		},
		read: func(f string) (string, bool) {
			d, err := c.h.read(c.path(f))
			return d, err == nil
		}}
	if len(rest) > 0 {
		env.name = rest[0]
	}
	if zero {
		env.sep = 0
	}
	for _, cmd := range cmds { // GNU sed opens (and empties) every w file before reading input
		for _, f := range []string{cmd.file, cmd.s.fileOr()} {
			if f != "" && f != "/dev/stdout" && (cmd.name == 'w' || cmd.name == 'W' || cmd.name == 's') {
				env.files[f] = &strings.Builder{}
			}
		}
	}
	defer func() {
		for _, f := range slices.Sorted(maps.Keys(env.files)) {
			if err := c.h.write(c.path(f), env.files[f].String(), false); err != nil {
				c.errf("couldn't open file %s: %v", f, err)
			}
		}
	}()
	defer func() { c.s.steps += env.steps / 256 }() // the shell counts them: a sed step costs about 1/256 of a shell's
	run := func(d string, out *strings.Builder) (int, bool) {
		for _, cmd := range cmds {
			cmd.active = false
		}
		code, quit, err := sedRun(cmds, d, quiet, out, env)
		if err != "" {
			c.err.WriteString("sed: " + string(err) + "\n")
			return 4, true
		}
		return code, quit
	}
	if !inPlace {
		if separate {
			quitCode := -1
			code := c.inputs(rest, func(name, d string) {
				env.name = name
				if quitCode < 0 {
					if n, quit := run(d, &c.out); quit {
						quitCode = n
					}
				}
			})
			if quitCode >= 0 {
				return quitCode
			}
			return code
		}
		var all strings.Builder
		code := c.inputs(rest, func(_, d string) {
			if all.Len() > 0 && !strings.HasSuffix(all.String(), "\n") {
				all.WriteByte('\n')
			}
			all.WriteString(d)
		})
		if n, quit := run(all.String(), &c.out); quit {
			return n
		}
		return code
	}
	if len(rest) == 0 {
		c.err.WriteString("sed: no input files\n")
		return 1
	}
	code := 0
	for _, f := range rest {
		p := c.path(f)
		d, err := c.h.read(p)
		if err != nil {
			c.errf("can't read %s: %v", f, err)
			code = 2
			continue
		}
		// GNU sed writes a temporary file beside the original, so the directory must be writable.
		if r, _ := c.h.stat(path.Dir(p)); !c.h.can(r, dir, 2) {
			c.errf("couldn't open temporary file %s/sed%s: Permission denied", path.Dir(p), randName(c.h, p))
			return 4
		}
		if suffix != "" {
			if err := c.h.write(p+suffix, d, false); err != nil {
				c.errf("couldn't open file %s: %v", f+suffix, err)
				return 4
			}
		}
		var out strings.Builder
		env.name = f
		n, quit := run(d, &out)
		if err := c.h.write(p, out.String(), false); err != nil {
			c.errf("couldn't edit %s: %v", f, err)
			return 4
		}
		if quit {
			return n
		}
	}
	return code
}
