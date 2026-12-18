package shell

import (
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// grep is GNU grep 3.7 as Ubuntu 22.04 ships it (3.7-1build1, upstream unpatched). Options, output,
// messages and exit status follow grep 3.7's source and that release built from its tarball.

// longOpt is one getopt_long table entry: arg is 0 (none), ':' (required) or '?' (optional).
type longOpt struct {
	name string
	arg  byte
	key  string
}

// opt is one parsed option; idx is the argument it came from.
type opt struct {
	key, val string
	has      bool
	idx      int
}

// getoptLong parses args as glibc's getopt_long does: operands may sit between options, "--" ends
// them, long names may be abbreviated. On a bad option it returns the options before it and glibc's
// message. Short options taking an optional argument are not supported (no caller has one).
func getoptLong(prog string, args []string, short string, long []longOpt) (opts []opt, rest []string, msg string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return opts, append(rest, args[i+1:]...), ""
		}
		if len(a) < 2 || a[0] != '-' {
			rest = append(rest, a)
			continue
		}
		if a[1] == '-' {
			name, val, has := strings.Cut(a[2:], "=")
			found := -1
			for j, l := range long {
				if l.name == name {
					found = j
					break
				}
			}
			if found < 0 {
				var ambig []int
				for j, l := range long {
					if !strings.HasPrefix(l.name, name) {
						continue
					}
					if found < 0 {
						found = j
					} else if l.arg != long[found].arg || l.key != long[found].key {
						if len(ambig) == 0 {
							ambig = append(ambig, found)
						}
						ambig = append(ambig, j)
					}
				}
				if len(ambig) > 0 {
					msg = fmt.Sprintf("%s: option '%s' is ambiguous; possibilities:", prog, a)
					for _, j := range ambig {
						msg += " '--" + long[j].name + "'"
					}
					return opts, rest, msg + "\n"
				}
			}
			if found < 0 {
				return opts, rest, fmt.Sprintf("%s: unrecognized option '%s'\n", prog, a)
			}
			l := long[found]
			switch {
			case has && l.arg == 0:
				return opts, rest, fmt.Sprintf("%s: option '--%s' doesn't allow an argument\n", prog, l.name)
			case !has && l.arg == ':':
				if i+1 == len(args) {
					return opts, rest, fmt.Sprintf("%s: option '--%s' requires an argument\n", prog, l.name)
				}
				i++
				val, has = args[i], true
			}
			opts = append(opts, opt{l.key, val, has, i})
			continue
		}
		for k := 1; k < len(a); k++ {
			ch := a[k : k+1]
			p := strings.Index(short, ch)
			if ch == ":" || p < 0 {
				return opts, rest, fmt.Sprintf("%s: invalid option -- '%s'\n", prog, ch)
			}
			if p+1 == len(short) || short[p+1] != ':' {
				opts = append(opts, opt{ch, "", false, i})
				continue
			}
			v, at := a[k+1:], i
			if v == "" {
				if i+1 == len(args) {
					return opts, rest, fmt.Sprintf("%s: option requires an argument -- '%s'\n", prog, ch)
				}
				i++
				v = args[i]
			}
			opts = append(opts, opt{ch, v, true, at})
			break
		}
	}
	return opts, rest, ""
}

// strtoimax parses s as gnulib's xstrtoimax with no suffixes: junk fails, overflow saturates.
func strtoimax(s string) (int64, bool) {
	t := strings.TrimLeft(s, " \t\n\v\f\r")
	sign := ""
	if t != "" && (t[0] == '+' || t[0] == '-') {
		sign, t = t[:1], t[1:]
	}
	if t == "" || strings.TrimLeft(t, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(sign+t, 10, 64)
	if err != nil && sign == "-" {
		return math.MinInt64, true
	} else if err != nil {
		return math.MaxInt64, true
	}
	return n, true
}

const grepShort = "0123456789A:B:C:D:EFGHIPTUVX:abcd:e:f:hiLlm:noqRrsuvwxyZz"

// grepLong is grep 3.7's long_options, in its order (getopt lists ambiguous matches in it).
var grepLong = []longOpt{
	{"basic-regexp", 0, "G"}, {"extended-regexp", 0, "E"}, {"fixed-regexp", 0, "F"}, {"fixed-strings", 0, "F"},
	{"perl-regexp", 0, "P"}, {"after-context", ':', "A"}, {"before-context", ':', "B"}, {"binary-files", ':', "binary-files"},
	{"byte-offset", 0, "b"}, {"context", ':', "C"}, {"color", '?', "color"}, {"colour", '?', "color"}, {"count", 0, "c"},
	{"devices", ':', "D"}, {"directories", ':', "d"}, {"exclude", ':', "exclude"}, {"exclude-from", ':', "exclude-from"},
	{"exclude-dir", ':', "exclude-dir"}, {"file", ':', "f"}, {"files-with-matches", 0, "l"}, {"files-without-match", 0, "L"},
	{"group-separator", ':', "group-separator"}, {"help", 0, "help"}, {"include", ':', "include"}, {"ignore-case", 0, "i"},
	{"no-ignore-case", 0, "no-ignore-case"}, {"initial-tab", 0, "T"}, {"label", ':', "label"}, {"line-buffered", 0, "line-buffered"},
	{"line-number", 0, "n"}, {"line-regexp", 0, "x"}, {"max-count", ':', "m"}, {"no-filename", 0, "h"},
	{"no-group-separator", 0, "no-group-separator"}, {"no-messages", 0, "s"}, {"null", 0, "Z"}, {"null-data", 0, "z"},
	{"only-matching", 0, "o"}, {"quiet", 0, "q"}, {"recursive", 0, "r"}, {"dereference-recursive", 0, "R"},
	{"regexp", ':', "e"}, {"invert-match", 0, "v"}, {"silent", 0, "q"}, {"text", 0, "a"}, {"binary", 0, "U"},
	{"unix-byte-offsets", 0, "u"}, {"version", 0, "V"}, {"with-filename", 0, "H"}, {"word-regexp", 0, "w"},
}

// globPat is an --include, --exclude or --exclude-dir pattern.
type globPat struct {
	re      *regexp.Regexp
	include bool
}

type grepRun struct {
	c                                           *call
	re                                          *regexp.Regexp
	invert, only, lineNum, count, quiet, silent bool
	list                                        string // "l", "L" or ""
	outQuiet, doneOnMatch, deref                bool
	before, after, maxCount                     int64
	groupSep                                    *string
	binFiles, dirs                              string
	outFile                                     int
	excl, exclDir                               []globPat
	used, exit, errseen, matched                bool
	anch                                        *regexp.Regexp // re anchored at the start, for -w
	words, clean, ctx, loc, unc                 bool           // see gnuRE; clean: match invalid UTF-8 as grep does; unc: give up
	// the file being searched
	name                  string
	lines                 []string
	lastout               int // the line after the last one output; -1 for none yet
	pending               int64
	outleft               int64
	encErr, fQuiet, fDone bool
}

func cmdGrep(c *call) int {
	prog := c.args[0]
	opts, rest, msg := getoptLong(prog, c.args[1:], grepShort, grepLong)
	sep := "--"
	g := &grepRun{c: c, maxCount: math.MaxInt64, before: -1, after: -1, groupSep: &sep, binFiles: "binary", dirs: "read"}
	label, matcher, keys, haveKeys := "(standard input)", "", "", false
	ctx, fnOpt := int64(-1), 0
	icase, words, lines, version, help := false, false, false, false, false
	die := func(m string) int { c.err.WriteString(prog + ": " + m + "\n"); return 2 }
	ctxArg := func(s string, dst *int64) bool {
		v, ok := strtoimax(s)
		if ok && v >= 0 {
			*dst = v
		}
		return ok && v >= 0
	}
	// -NUM: digits in one argument make one number; a later digit argument starts a new one.
	digits, digitIdx := "", -1
	flush := func() int {
		d := digits
		digits, digitIdx = "", -1
		if d == "" || ctxArg(d, &ctx) {
			return 0
		}
		return die(d + ": invalid context length argument")
	}
	setMatcher := func(m string) bool {
		if matcher != "" && matcher != m {
			return false
		}
		matcher = m
		return true
	}
	for _, o := range opts {
		if k := o.key[0]; len(o.key) == 1 && k >= '0' && k <= '9' {
			if o.idx != digitIdx || digits == "0" {
				digits = ""
			}
			if len(digits) == 21 { // grep's buffer is full: it complains about what it has
				digits += "..."
				return flush()
			}
			digits, digitIdx = digits+o.key, o.idx
			continue
		}
		if r := flush(); r != 0 {
			return r
		}
		bad := ""
		switch o.key {
		case "A", "B", "C":
			dst := map[string]*int64{"A": &g.after, "B": &g.before, "C": &ctx}[o.key]
			if !ctxArg(o.val, dst) {
				return die(o.val + ": invalid context length argument")
			}
		case "D":
			if o.val != "read" && o.val != "skip" {
				return die("unknown devices method")
			}
		case "E", "F", "G", "P":
			if !setMatcher(map[string]string{"E": "egrep", "F": "fgrep", "G": "grep", "P": "perl"}[o.key]) {
				bad = "conflicting matchers specified"
			}
		case "X":
			switch o.val {
			case "grep", "egrep", "fgrep", "perl":
				if !setMatcher(o.val) {
					bad = "conflicting matchers specified"
				}
			case "awk", "gawk", "posixawk":
				return uncov
			default:
				bad = "invalid matcher " + o.val
			}
		case "H":
			fnOpt = 1
		case "h":
			fnOpt = -1
		case "I":
			g.binFiles = "without-match"
		case "a":
			g.binFiles = "text"
		case "binary-files":
			if o.val != "binary" && o.val != "text" && o.val != "without-match" {
				return die("unknown binary-files type")
			}
			g.binFiles = o.val
		case "T", "b", "Z", "z", "exclude-from":
			return uncov // shortcut: -T, -b, -Z, -z and --exclude-from go to the model; emulate them when bots use them
		case "U", "line-buffered":
		case "u":
			c.err.WriteString(prog + ": warning: --unix-byte-offsets (-u) is obsolete\n")
		case "V":
			version = true
		case "help":
			help = true
		case "c":
			g.count = true
		case "d":
			v, msg := argmatch(prog, "--directories", o.val, "read", "recurse", "skip")
			if msg != "" {
				c.err.WriteString(msg + "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
				return 1
			}
			g.dirs = v
		case "e":
			keys, haveKeys = keys+o.val+"\n", true
		case "f":
			d := c.in
			if o.val != "-" {
				var err error
				if d, err = c.h.read(c.path(o.val)); err != nil {
					return die(o.val + ": " + err.Error())
				}
			}
			if d != "" && !strings.HasSuffix(d, "\n") {
				d += "\n"
			}
			keys, haveKeys = keys+d, true
		case "i", "y":
			icase = true
		case "no-ignore-case":
			icase = false
		case "L", "l":
			g.list = o.key
		case "m":
			v, ok := strtoimax(o.val)
			if !ok {
				return die("invalid max count")
			}
			g.maxCount = v
		case "n":
			g.lineNum = true
		case "o":
			g.only = true
		case "q":
			g.quiet = true
		case "s":
			g.silent = true
		case "v":
			g.invert = true
		case "w":
			words = true
		case "x":
			lines = true
		case "R":
			g.dirs, g.deref = "recurse", true
		case "r":
			g.dirs = "recurse"
		case "color":
			// shortcut: no colour is drawn, as the emulated ls draws none; real grep colours matches on a
			// terminal (and always for =always). Draw both when the shell knows its terminal.
			if o.has {
				switch strings.Map(func(r rune) rune {
					if 'A' <= r && r <= 'Z' {
						return r + 'a' - 'A'
					}
					return r
				}, o.val) {
				case "always", "yes", "force", "never", "no", "none", "auto", "tty", "if-tty":
				default:
					help = true
				}
			}
		case "include", "exclude":
			g.excl = append(g.excl, globPat{globRE(o.val), o.key == "include"})
		case "exclude-dir":
			v := strings.TrimRight(o.val, "/")
			if v == "" && o.val != "" {
				v = "/"
			}
			g.exclDir = append(g.exclDir, globPat{globRE(v), false})
		case "group-separator":
			v := o.val
			g.groupSep = &v
		case "no-group-separator":
			g.groupSep = nil
		case "label":
			label = o.val
		}
		if bad != "" {
			return die(bad)
		}
	}
	if r := flush(); r != 0 {
		return r
	}
	if msg != "" {
		c.err.WriteString(msg + "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
		return 2
	}
	if version {
		c.out.WriteString(grepVersion)
		return 0
	}
	if help {
		c.out.WriteString(grepHelp)
		return 0
	}
	if !haveKeys {
		if len(rest) == 0 {
			c.err.WriteString("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
			return 2
		}
		keys, rest = rest[0]+"\n", rest[1:]
	}
	if keys == "" { // -f /dev/null: nothing matches
		g.invert, lines, words, keys = !g.invert, false, false, "\n"
	}
	if g.quiet || c.s.nullOut { // stdout is /dev/null: as with -q, nothing need be written
		g.list = ""
	}
	if g.quiet || c.s.nullOut || g.list != "" {
		g.count, g.doneOnMatch = false, true
	}
	g.outQuiet = g.count || g.doneOnMatch
	if g.after < 0 {
		g.after = ctx
	}
	if g.before < 0 {
		g.before = ctx
	}
	pats := strings.Split(strings.TrimSuffix(keys, "\n"), "\n")
	empty := !slices.ContainsFunc(pats, func(p string) bool { return p != "" }) // grep's keycc == 0
	if (g.maxCount == 0 || empty && g.invert && !lines && !words) && g.list != "L" {
		return 1
	}
	var expr string
	if matcher == "perl" {
		if len(pats) > 1 {
			return die("the -P option only supports a single pattern")
		}
		p, ok := perlRE(pats[0])
		if !ok || words && !lines { // -P -w needs PCRE's lookbehind
			return uncov
		}
		if expr = p; lines {
			expr = "^(?:" + p + ")$"
		}
	} else {
		g.clean, g.words = true, words && !lines
		for i, p := range pats {
			if matcher == "fgrep" {
				p = regexp.QuoteMeta(p)
			} else {
				var ctx, loc, ok bool
				if p, ctx, loc, ok = gnuRE(p, matcher == "egrep"); !ok {
					return uncov
				}
				g.ctx, g.loc = g.ctx || ctx, g.loc || loc
			}
			pats[i] = "(?:" + p + ")"
		}
		if expr = strings.Join(pats, "|"); lines {
			expr = "^(?:" + expr + ")$"
		}
	}
	if icase { // shortcut: Go folds case by Unicode's table, glibc by towupper/towlower; they differ for a few letters (K, ſ, ı)
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return uncov
	}
	if matcher != "perl" {
		re.Longest() // POSIX's leftmost-longest, for -o
	}
	g.re = re
	if g.words {
		g.anch = regexp.MustCompile(`^(?:` + re.String() + `)`)
		g.anch.Longest()
	}

	num := len(rest)
	switch {
	case fnOpt == 0 && num <= 1 && g.dirs == "recurse":
		g.outFile = -1 // named if the operand is a directory
	case fnOpt == 0 && num <= 1, fnOpt < 0:
		g.outFile = 0
	default:
		g.outFile = 1
	}
	omitDot := false
	if num == 0 {
		rest, omitDot = []string{"-"}, false
		if g.dirs == "recurse" {
			rest, omitDot = []string{"."}, true
		}
	}
	for _, f := range rest {
		if g.exit || g.unc || c.out.Len() > maxOut {
			break
		}
		if f == "-" {
			g.outFile = max(g.outFile, 0)
			g.search(label, c.in)
			continue
		}
		p := c.path(f)
		if _, k := c.h.stat(p); k != dir {
			d, err := c.h.read(p)
			switch {
			case err != nil:
				g.fail(f + ": " + err.Error())
			case !excluded(g.excl, f, false):
				g.outFile = max(g.outFile, 0)
				g.search(f, d)
			}
			continue
		}
		if g.dirs == "skip" || !omitDot && excluded(g.exclDir, f, false) {
			continue
		}
		if g.outFile < 0 {
			g.outFile = 1
		}
		if g.dirs == "read" { // the read fails, and the directory counts as an empty file
			g.fail(f + ": Is a directory")
			g.search(f, "")
			continue
		}
		shown := func(p string) string {
			if omitDot {
				return strings.TrimPrefix(p, "./")
			}
			return p
		}
		c.walk(f, func(p string, k kind) bool {
			if g.exit || g.unc || c.out.Len() > maxOut {
				return false
			}
			if p == f {
				return true
			}
			name := path.Base(p)
			if k == link { // -r skips links below the command line; -R follows them
				if !g.deref {
					return true
				}
				// shortcut: -R does not descend into linked directories, as walk does not; follow them if bots look there
				if _, k = c.h.stat(c.path(p)); k == dir {
					return true
				}
			}
			if k == dir {
				return !excluded(g.exclDir, name, true)
			}
			if k == file && !excluded(g.excl, name, true) {
				if d, err := c.h.read(c.path(p)); err != nil {
					g.fail(shown(p) + ": " + err.Error())
				} else {
					g.search(shown(p), d)
				}
			}
			return true
		}, func(p string) { g.fail(shown(p) + ": Permission denied") })
	}
	switch {
	case g.unc:
		return uncov
	case g.exit: // -q stops at the first selected line, whatever came before
		return 0
	case g.errseen:
		return 2
	case g.matched:
		return 0
	}
	return 1
}

func (g *grepRun) fail(m string) {
	if !g.silent {
		g.c.err.WriteString(g.c.args[0] + ": " + m + "\n")
	}
	g.errseen = true
}

// search greps one file's data as grep() and grepdesc() do.
func (g *grepRun) search(name, d string) {
	g.name, g.lastout, g.pending, g.outleft, g.encErr = name, -1, 0, g.maxCount, false
	g.fQuiet, g.fDone = g.outQuiet, g.doneOnMatch
	nul := false
	var nlines int64
	if g.binFiles != "text" && strings.IndexByte(d, 0) >= 0 {
		nul = true
		if !g.count {
			g.fQuiet, g.fDone = true, true
		}
		d = strings.ReplaceAll(d, "\x00", "\n") // grep zaps NULs into line ends
	}
	g.lines = nil
	if d != "" {
		g.lines = strings.Split(strings.TrimSuffix(d, "\n"), "\n")
	}
	if (!nul || g.binFiles != "without-match") && g.outleft != 0 {
		nlines = g.grepbuf()
		if g.pending > 0 {
			g.prpending(len(g.lines))
		}
	}
	if g.exit || g.unc {
		return
	}
	if g.count {
		if g.outFile > 0 {
			g.c.out.WriteString(name + ":")
		}
		fmt.Fprintf(&g.c.out, "%d\n", nlines)
	}
	if g.list == "L" && nlines == 0 || g.list == "l" && nlines > 0 {
		g.c.out.WriteString(name + "\n")
	}
	if g.binFiles == "binary" && !(g.outQuiet || g.silent) && (g.encErr || nul && nlines > 0) {
		g.c.err.WriteString(g.c.args[0] + ": " + name + ": binary file matches\n")
	}
	g.matched = g.matched || nlines > 0
}

// subject is line i as the matcher sees it. grep's '.' and bracket expressions match no invalid
// UTF-8 byte, and nothing gnuRE writes matches a newline, so those bytes become newlines. A line
// with other non-ASCII text goes to the model when the pattern uses the locale's classes. shortcut:
// Go has no copy of glibc's C.UTF-8 class tables; port them if bots search non-ASCII text that way.
func (g *grepRun) subject(i int) string {
	l := g.lines[i]
	if !g.clean || utf8.ValidString(l) && (!g.loc || utf8.RuneCountInString(l) == len(l)) {
		return l
	}
	b := []byte(l)
	for j := 0; j < len(b); {
		r, n := utf8.DecodeRune(b[j:])
		if r == utf8.RuneError && n == 1 {
			b[j] = '\n'
		} else if r >= utf8.RuneSelf && g.loc {
			g.unc = true
		}
		j += n
	}
	return string(b)
}

func (g *grepRun) match(i int) bool {
	l := g.subject(i)
	if g.words {
		s, _ := g.wordAt(l, 0)
		return s >= 0
	}
	return g.re.MatchString(l)
}

// spans are the matches -o prints from line i.
func (g *grepRun) spans(i int) [][]int {
	l := g.subject(i)
	if !g.words {
		return g.re.FindAllStringIndex(l, -1)
	}
	var m [][]int
	for at := 0; at < len(l); {
		s, e := g.wordAt(l, at)
		if s < 0 {
			break
		}
		_, n := utf8.DecodeRuneInString(l[s:])
		m, at = append(m, []int{s, e}), max(e, s+n)
	}
	return m
}

// wordAt is the first match at or after from with no word character on either side, found as
// grep 3.7's EGexecute does for -w: the longest match at the leftmost start, then shorter ones at
// that start, then the next start. shortcut: a substring hides what anchors and \b look at, so a
// pattern with them goes to the model when it needs more than the first search; search in context
// if bots combine -w with anchors.
func (g *grepRun) wordAt(l string, from int) (int, int) {
	for from <= len(l) {
		if from > 0 && g.ctx {
			g.unc = true
			return -1, -1
		}
		m := g.re.FindStringIndex(l[from:])
		if m == nil {
			break
		}
		s, e := from+m[0], from+m[1]
		for !g.wordc(l, s, true) {
			if !g.wordc(l, e, false) {
				return s, e
			}
			if e == s {
				break
			}
			if g.ctx {
				g.unc = true
				return -1, -1
			}
			if m = g.anch.FindStringIndex(l[s : e-1]); m == nil || m[1] == 0 {
				break
			}
			e = s + m[1]
		}
		_, n := utf8.DecodeRuneInString(l[s:])
		from = s + max(n, 1)
	}
	return -1, -1
}

// wordc reports whether the character before (or at) i is a word character, as grep's wordchar.
// glibc's iswalnum is Unicode's in C.UTF-8 and Go has no copy of its table: a non-ASCII neighbour
// goes to the model.
func (g *grepRun) wordc(l string, i int, before bool) bool {
	r := rune(-1)
	if before && i > 0 {
		r, _ = utf8.DecodeLastRuneInString(l[:i])
	} else if !before && i < len(l) {
		r, _ = utf8.DecodeRuneInString(l[i:])
	}
	if r >= utf8.RuneSelf {
		g.unc = true
	}
	return r == '_' || r >= 0 && r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

func (g *grepRun) grepbuf() int64 {
	var n int64
	p := 0
	for i := 0; i <= len(g.lines) && g.c.out.Len() <= maxOut; i++ {
		if i < len(g.lines) && !g.match(i) {
			if g.unc {
				break
			}
			continue
		}
		beg, end := i, i+1 // a selected line, or with -v the run of lines before a matching one
		if g.invert {
			beg, end, p = p, i, i+1
		}
		if beg >= end || end > len(g.lines) {
			continue
		}
		n += g.prtext(beg, end)
		if g.outleft == 0 || g.fDone {
			g.exit = g.quiet
			break
		}
	}
	return n
}

// prtext outputs the selected lines [beg, end) with their context, as grep's prtext.
func (g *grepRun) prtext(beg, end int) int64 {
	if !g.fQuiet && g.pending > 0 {
		g.prpending(beg)
	}
	p := beg
	if !g.fQuiet {
		bp := max(g.lastout, 0)
		for i := int64(0); i < g.before && p > bp; i++ {
			p--
		}
		if (g.before >= 0 || g.after >= 0) && g.used && p != g.lastout && g.groupSep != nil {
			g.c.out.WriteString(*g.groupSep + "\n")
		}
		for ; p < beg; p++ {
			g.prline(p, '-')
		}
	}
	var n int64
	if g.invert {
		for ; p < end && n < g.outleft; n++ {
			if !g.fQuiet {
				g.prline(p, ':')
			}
			p++
		}
	} else {
		if !g.fQuiet {
			g.prline(beg, ':')
		}
		n = 1
	}
	g.pending = 0
	if !g.fQuiet {
		g.pending = max(0, g.after)
	}
	g.used = true
	g.outleft -= n
	return n
}

// prpending outputs trailing context up to line lim. grep retries a line it cannot print (an encoding
// error) until the context runs out; that prints nothing more, so it ends here at once.
func (g *grepRun) prpending(lim int) {
	g.lastout = max(g.lastout, 0)
	for ; g.pending > 0 && g.lastout < lim; g.pending-- {
		at := g.lastout
		if g.prline(at, '-'); g.lastout == at {
			g.pending = 1
		}
	}
}

func (g *grepRun) prline(i int, sep byte) {
	line := g.lines[i]
	if !g.only {
		if !g.head(line, i, sep) {
			return
		}
		g.c.out.WriteString(line + "\n")
	} else if (sep == ':') != g.invert {
		s := byte(':')
		if g.invert {
			s = '-'
		}
		for _, m := range g.spans(i) {
			if m[0] == m[1] {
				continue
			}
			if !g.head(line[m[0]:m[1]], i, s) {
				return
			}
			g.c.out.WriteString(line[m[0]:m[1]] + "\n")
		}
	}
	g.lastout = i + 1
}

// head writes a line's file name and number. Text that is not valid UTF-8 is not printed: it makes the
// file binary. shortcut: the locale is taken to be the host's C.UTF-8; follow LANG/LC_ALL if bots set C.
func (g *grepRun) head(text string, i int, sep byte) bool {
	if g.binFiles != "text" && !utf8.ValidString(text) {
		g.encErr = true
		return false
	}
	if g.outFile > 0 {
		g.c.out.WriteString(g.name)
		g.c.out.WriteByte(sep)
	}
	if g.lineNum {
		g.c.out.WriteString(strconv.Itoa(i + 1))
		g.c.out.WriteByte(sep)
	}
	return true
}

// argmatch is gnulib's: an exact choice or an unambiguous abbreviation of one, else its complaint.
func argmatch(prog, opt, v string, choices ...string) (string, string) {
	var found []string
	for _, c := range choices {
		if c == v {
			return c, ""
		}
		if strings.HasPrefix(c, v) {
			found = append(found, c)
		}
	}
	if len(found) == 1 {
		return found[0], ""
	}
	kind := "invalid"
	if len(found) > 1 {
		kind = "ambiguous"
	}
	m := fmt.Sprintf("%s: %s argument ‘%s’ for ‘%s’\nValid arguments are:\n", prog, kind, v, opt)
	for _, c := range choices {
		m += "  - ‘" + c + "’\n"
	}
	return "", m
}

// excluded is gnulib's excluded_file_name: the last pattern that matches decides; when none does, a
// name is excluded only if the first one was an --include. Unanchored (command-line names), a pattern
// may also match what follows any slash.
func excluded(pats []globPat, name string, anchored bool) bool {
	for i := len(pats) - 1; i >= 0; i-- {
		m := pats[i].re.MatchString(name)
		for j := 0; !anchored && !m && j < len(name); j++ {
			if name[j] == '/' && (j+1 == len(name) || name[j+1] != '/') {
				m = pats[i].re.MatchString(name[j+1:])
			}
		}
		if m {
			return !pats[i].include
		}
	}
	return len(pats) > 0 && pats[0].include
}

// globRE compiles a pattern as fnmatch reads it with no flags: * and ? match a slash too.
func globRE(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString(`(?s)^`)
	for i := 0; i < len(p); i++ {
		switch ch := p[i]; {
		case ch == '*':
			b.WriteString(".*")
		case ch == '?':
			b.WriteString(".")
		case ch == '\\' && i+1 < len(p):
			i++
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		case ch == '[' && bracketEnd(p, i) > 0:
			j := bracketEnd(p, i)
			b.WriteByte('[')
			k := i + 1
			if p[k] == '!' || p[k] == '^' {
				b.WriteByte('^')
				k++
			}
			for ; k < j; k++ {
				switch {
				case p[k] == '[' && k+1 < j && p[k+1] == ':' && strings.Contains(p[k:j], ":]"):
					e := k + strings.Index(p[k:j], ":]")
					b.WriteString(p[k : e+2])
					k = e + 1
				case p[k] == '\\' && k+1 < j:
					k++
					fallthrough
				default: // ranges stay; what Go's classes treat specially is escaped
					if strings.IndexByte(`\[]^-`, p[k]) >= 0 && (p[k] != '-' || p[k-1] == '\\') {
						b.WriteByte('\\')
					}
					b.WriteByte(p[k])
				}
			}
			b.WriteByte(']')
			i = j
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	re, err := regexp.Compile(b.String() + "$")
	if err != nil { // a class Go does not know ([[:foo:]]): fnmatch matches nothing with it either
		re = regexp.MustCompile(`[^\x00-\x{10FFFF}]`)
	}
	return re
}

// bracketEnd is where the bracket expression opening at p[i] closes, or -1 if it does not.
func bracketEnd(p string, i int) int {
	k := i + 1
	if k < len(p) && (p[k] == '!' || p[k] == '^') {
		k++
	}
	if k < len(p) && p[k] == ']' { // a leading ] is a member
		k++
	}
	for ; k < len(p); k++ {
		switch {
		case p[k] == ']':
			return k
		case p[k] == '\\':
			k++
		case p[k] == '[' && k+1 < len(p) && p[k+1] == ':':
			e := strings.Index(p[k+2:], ":]")
			if e < 0 {
				return -1
			}
			k += e + 3
		}
	}
	return -1
}

// perlRE turns a PCRE pattern into Go's syntax where both mean exactly the same, or reports false.
// Go rejects most of what PCRE has and it lacks (lookaround, backreferences, possessives); \s takes
// PCRE's vertical tab, and escapes whose meaning differs are refused.
func perlRE(p string) (string, bool) {
	var b strings.Builder
	class := false
	for i := 0; i < len(p); i++ {
		ch := p[i]
		switch {
		case ch == '\\' && i+1 < len(p):
			i++
			e := p[i]
			switch {
			case e == 's' && !class:
				b.WriteString(`[\t\n\v\f\r ]`)
			case e == 's':
				b.WriteString(`\t\n\v\f\r `)
			case e == 'S' && !class:
				b.WriteString(`[^\t\n\v\f\r ]`)
			case strings.IndexByte("dDwWnrtfax0pP", e) >= 0, !class && strings.IndexByte("bBAz", e) >= 0,
				e < 0x80 && !('a' <= e && e <= 'z' || 'A' <= e && e <= 'Z' || '0' <= e && e <= '9'):
				b.WriteByte('\\')
				b.WriteByte(e)
			default:
				return "", false
			}
		case ch == '[' && !class:
			class = true
			b.WriteByte('[')
			if i+1 < len(p) && p[i+1] == '^' {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(p) && p[i+1] == ']' { // a leading ] is a member in both
				i++
				b.WriteString(`\]`)
			}
		case ch == '[' && i+1 < len(p) && p[i+1] == ':':
			e := strings.Index(p[i:], ":]")
			if e < 0 {
				return "", false
			}
			b.WriteString(p[i : i+e+2])
			i += e + 1
		case ch == ']' && class:
			class = false
			b.WriteByte(']')
		default:
			b.WriteByte(ch)
		}
	}
	return b.String(), true
}

// gnuRE turns a GNU basic (ere false) or extended regular expression into Go's syntax with the same
// meaning, as grep 3.7's dfa and regex read it, or reports false where Go cannot match the same way
// (backreferences, [=a=], a \< Go cannot place, grep's syntax errors and warnings). A backslash
// before any other character is that character. ctx: it has anchors or word assertions, which see
// past a substring. loc: it uses the locale's classes, which in C.UTF-8 take non-ASCII letters and
// in Go do not. shortcut: grep's regex error messages are the model's; print them if bots make them.
func gnuRE(p string, ere bool) (expr string, ctx, loc, ok bool) {
	var b strings.Builder
	atom := -1 // where the last atom starts in b; -1 where a quantifier is literal (BRE) or an error (ERE), -2 after an anchor
	quant := false
	word := false // the last atom is a word character
	start := true // in a BRE, ^ here is an anchor
	var groups []int
	isWord := func(c byte) bool {
		return c == '_' || c < utf8.RuneSelf && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)))
	}
	quantAt := func(i int) bool { // a quantifier starts at p[i]
		if i < len(p) && p[i] == '\\' {
			return !ere && i+1 < len(p) && strings.IndexByte("+?{", p[i+1]) >= 0
		}
		return i < len(p) && (p[i] == '*' || ere && strings.IndexByte("+?{", p[i]) >= 0)
	}
	anchor := func(s string, next int) {
		b.WriteString(s)
		atom, quant, ctx = next, false, true
	}
	for i := 0; i < len(p); i++ {
		ch, esc := p[i], false
		if ch == '\\' {
			if i+1 == len(p) {
				return "", false, false, false // Trailing backslash
			}
			i++
			ch, esc = p[i], true
		}
		wasStart := start
		start = false
		q := "" // a quantifier
		switch {
		case !esc && ch == '[':
			at := b.Len()
			j := i + 1
			b.WriteByte('[')
			neg := j < len(p) && p[j] == '^'
			if neg {
				b.WriteByte('^')
				j++
			}
			if j < len(p) && p[j] == ']' {
				b.WriteString(`\]`)
				j++
			}
			for ; j < len(p) && p[j] != ']'; j++ {
				c := p[j]
				switch {
				case c == '[' && j+1 < len(p) && strings.IndexByte(":=.", p[j+1]) >= 0:
					e := strings.Index(p[j+2:], p[j+1:j+2]+"]")
					name := p[j+2 : j+2+max(e, 0)]
					if e < 0 || p[j+1] != ':' || !slices.Contains([]string{"alpha", "upper", "lower", "digit", "xdigit", "space", "print", "punct", "graph", "cntrl", "blank", "alnum"}, name) {
						return "", false, false, false
					}
					b.WriteString("[:" + name + ":]")
					loc = loc || name != "digit" && name != "xdigit"
					j += e + 3
				case c == '\\' || c == '[':
					b.WriteByte('\\')
					b.WriteByte(c)
				default:
					_, n := utf8.DecodeRuneInString(p[j:])
					b.WriteString(p[j : j+n])
					j += n - 1
				}
			}
			if j == len(p) {
				return "", false, false, false // Unmatched [
			}
			if neg {
				b.WriteString(`\n`) // what subject makes of an invalid byte
			}
			b.WriteByte(']')
			i, atom, quant, word = j, at, false, false
			continue
		case !esc && ch == '.':
			atom, quant, word = b.Len(), false, false
			b.WriteByte('.')
			continue
		case !esc && ch == '*':
			q = "*"
		case ere != esc && (ch == '+' || ch == '?'):
			q = string(ch)
		case ere != esc && ch == '{':
			if atom == -1 && !ere { // a BRE's \{ with nothing before it is a brace
				break
			}
			end := `\}`
			if ere {
				end = "}"
			}
			j := i + 1
			for j < len(p) && p[j] >= '0' && p[j] <= '9' {
				j++
			}
			m := p[i+1 : j]
			k := j
			if j < len(p) && p[j] == ',' {
				for k = j + 1; k < len(p) && p[k] >= '0' && p[k] <= '9'; k++ {
				}
			}
			if !strings.HasPrefix(p[k:], end) || m == "" && k == j {
				if !ere {
					return "", false, false, false // Unmatched \{ or Invalid content of \{\}
				}
				break // an ERE's brace that starts no interval is a brace
			}
			if m == "" {
				m = "0"
			}
			q = "{" + m + p[j:k] + "}"
			i = k + len(end) - 1
		case ere != esc && ch == '(':
			groups = append(groups, b.Len())
			b.WriteByte('(')
			atom, quant, start = -1, false, true
			continue
		case ere != esc && ch == ')' && len(groups) > 0:
			b.WriteByte(')')
			atom, quant, word = groups[len(groups)-1], false, false
			groups = groups[:len(groups)-1]
			continue
		case !ere && esc && ch == ')':
			return "", false, false, false // Unmatched ) or \)
		case ere != esc && ch == '|':
			b.WriteByte('|')
			atom, quant, start = -1, false, true
			continue
		case !esc && ch == '^' && (ere || wasStart):
			anchor("^", -1)
			continue
		case !esc && ch == '$' && (ere || i+1 == len(p) || strings.HasPrefix(p[i+1:], `\)`) || strings.HasPrefix(p[i+1:], `\|`)):
			anchor("$", -2)
			continue
		case esc && ch >= '1' && ch <= '9':
			return "", false, false, false // a backreference
		case esc && strings.IndexByte("wWsS", ch) >= 0:
			atom, quant, word, loc = b.Len(), false, false, true
			b.WriteString(p[i-1 : i+1])
			continue
		case esc && (ch == 'b' || ch == 'B'):
			anchor(p[i-1:i+1], -2)
			loc = true
			continue
		case esc && (ch == '<' && i+1 < len(p) && isWord(p[i+1]) && !quantAt(i+2) || ch == '>' && atom >= 0 && !quant && word):
			anchor(`\b`, -2) // next to a word character, \b is the start or end of a word
			loc = true
			continue
		case esc && (ch == '<' || ch == '>'):
			return "", false, false, false
		case esc && (ch == '`' || ch == '\''):
			anchor(map[byte]string{'`': `\A`, '\'': `\z`}[ch], -2)
			continue
		}
		if q != "" {
			switch {
			case atom == -1 && !ere: // a BRE's quantifier with nothing before it is itself
			case atom < 0:
				return "", false, false, false // grep warns "* at start of expression"
			default:
				if quant { // a quantifier on a quantified atom repeats it
					s := b.String()
					b.Reset()
					b.WriteString(s[:atom] + "(?:" + s[atom:] + ")")
				}
				b.WriteString(q)
				quant, word = true, false
				continue
			}
		}
		_, n := utf8.DecodeRuneInString(p[i:])
		atom, quant, word = b.Len(), false, isWord(ch)
		b.WriteString(regexp.QuoteMeta(p[i : i+n]))
		i += n - 1
	}
	if len(groups) > 0 {
		return "", false, false, false // Unmatched ( or \(
	}
	return b.String(), ctx, loc, true
}
