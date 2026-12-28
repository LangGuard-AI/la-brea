package winshell

import (
	"fmt"
	"labrea/internal/azure"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
)

// Out is what a command line printed and did.
type Out struct {
	Stdout    string                             `json:"stdout"`
	Stderr    string                             `json:"stderr"`
	Exit      int                                `json:"exit"`
	Targets   []string                           `json:"targets,omitempty"`   // outbound destinations attempted
	Sleep     float64                            `json:"sleep,omitempty"`     // seconds the real commands would have taken
	Uncovered []string                           `json:"uncovered,omitempty"` // units with no emulation and no cached answer
	Fetch     []string                           `json:"fetch,omitempty"`     // requests to the tarpit's own site (shell.FetchUnit), for the caller to serve
	Events    []Event                            `json:"events,omitempty"`    // what endpoint detection would have recorded
	Class     string                             `json:"class,omitempty"`     // "", discover or lateral: how far the commands went
	Cloud     []shell.Cloud                      `json:"cloud,omitempty"`     // domain actions for the active-directory stage map
	Session   *Session                           `json:"session,omitempty"`   // the logon session after the run, when it changed
	Remote    map[string]map[string]shell.Change `json:"remote,omitempty"`    // writes on other hosts: lower-case host -> path
	Azure     []*azure.Changes                   `json:"azure,omitempty"`     // tenant changes and minted tokens
	Cwd       string                             `json:"cwd,omitempty"`       // a remote shell's folder after the run
	Reached   []string                           `json:"reached,omitempty"`   // other hosts the run connected to, lower-case
	Runs      []shell.ProgRun                    `json:"runs,omitempty"`      // dropped programs the run started, for payload_run
	Dropped   int                                `json:"dropped,omitempty"`   // units, events, targets and runs past their caps (outcap.go)
	Undone    map[string]map[string]shell.Change `json:"undone,omitempty"`    // programs undone PowerShell statements wrote, for payload_drop only: lower-case host -> path (outcap.go)
	lines     int                                // command lines run, on every host (spent)
	kept      outKept                            // what bound has checked
}

// Event is one endpoint-detection record: a process start or an antivirus detection.
type Event struct {
	Kind    string `json:"kind"` // process | detection
	Image   string `json:"image,omitempty"`
	Parent  string `json:"parent,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Threat  string `json:"threat,omitempty"`
	Path    string `json:"path,omitempty"`
}

type run struct {
	start   time.Time // a run gets maxWall of CPU; nested FOR loops stop there
	h       *Host
	tools   []Tool
	out     *Out
	last    int
	depth   int
	vars    map[string]any // PowerShell variables of this run (psweb.go)
	iex     int            // Invoke-Expression nesting (pswrite.go)
	psBuilt int            // bytes of PowerShell values this run built (pswrite.go psGrow)
	psNest  int            // PowerShell values inside values being evaluated (psweb.go psValue)
	cdir    string         // C:'s working directory while another drive is current
	batch   []string       // lines of the batch file running, for goto and call :label
	jump    string         // label a goto asked for (lower case, "\x00eof" for the end); the batch loop takes it
	steps   int            // batch lines run, against loops that never end
	args    []string       // %0-%9 of the batch file or call :label running, after SHIFT
	star    []string       // %*: the arguments before any SHIFT
	quit    bool           // EXIT without /b: every batch file and the rest of the line end
	echoOff bool           // ECHO OFF: batch lines and FOR rounds are not shown
	bpath   string         // the batch file's full path, for %~dp0
	bname   string         // its name as typed (%0 until a SHIFT)
	bg      bool           // started with start or Start-Process: the program returns at once
}

// Run answers one command line as `cmd.exe /c line` run by the host's service identity.
func Run(h *Host, line string, tools []Tool) Out {
	out := &Out{}
	if h.Cwd == "" {
		h.Cwd = `C:\Windows\system32`
	}
	r := &run{h: h, tools: tools, out: out, start: time.Now()}
	h.readB = 0
	stdout, stderr := r.line(line, "")
	out.Stdout, out.Stderr = shell.Clip(crlf(stdout), crlf(stderr)) // the Linux shell's caps: the same sandbox reply
	out.Exit = r.last
	out.bound()
	return *out
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func (r *run) class(c string) {
	if c == "lateral" || r.out.Class == "" {
		r.out.Class = c
	}
}

// ---- parsing ----

type redir struct {
	fd     int
	op     string // > >> <
	target string
}

type simple struct {
	words  []string // quotes removed
	spans  [][2]int // where each word is in the line
	raw    string   // the arguments as typed, for programs that parse their own command line
	text   string   // what follows the command name up to the operator that ends it, redirections cut, blanks kept: echo prints it
	redirs []redir
	block  string // a (block) in place of a command: its commands share the redirections
}

type item struct {
	pipe []simple
	op   string // operator before this pipeline: "", &, &&, ||
}

// expand replaces %NAME% from the environment, as cmd does once per line before parsing.
func (r *run) expand(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		name := s[i+1 : i+1+j]
		if v, ok := r.getenv(name); ok {
			b.WriteString(s[:i] + v)
			s = s[i+j+2:]
			continue
		}
		b.WriteString(s[:i+1+j])
		s = s[i+1+j:]
	}
}

func (r *run) getenv(name string) (string, bool) {
	switch strings.ToUpper(name) {
	case "":
		return "", false
	case "CD":
		return r.h.Cwd, true
	case "ERRORLEVEL":
		return strconv.Itoa(r.last), true
	case "RANDOM":
		return strconv.Itoa(rand.Intn(32768)), true
	case "DATE":
		return time.Now().Format("Mon 01/02/2006"), true
	case "TIME":
		return time.Now().Format("15:04:05.00"), true
	}
	for k, v := range r.h.Env {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

type token struct {
	s          string // word with quotes and carets removed, or the operator
	op         string
	fd         int
	start, end int
}

// tokens splits a line on blanks and cmd's operators; quotes and ^ protect them.
func tokens(line string) ([]token, bool) {
	var toks []token
	var w strings.Builder
	start, in, q := 0, false, false
	flush := func(end int) {
		if in {
			toks = append(toks, token{s: w.String(), start: start, end: end})
			w.Reset()
			in = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if q {
			if c == '"' {
				q = false
			} else {
				w.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			flush(i)
		case '"':
			if !in {
				in, start = true, i
			}
			q = true
		case '^':
			if !in {
				in, start = true, i
			}
			if i+1 < len(line) {
				i++
				w.WriteByte(line[i])
			}
		case '(', ')':
			if !in && c == '(' && (len(toks) == 0 || slices.Contains([]string{"&", "&&", "||", "|"}, toks[len(toks)-1].op)) {
				j := blockEnd(line, i)
				if j < 0 {
					return nil, false
				}
				toks = append(toks, token{s: line[i+1 : j], op: "(", start: i, end: j + 1})
				i = j
				continue
			}
			if !in && (len(toks) == 0 || toks[len(toks)-1].op != "") {
				return nil, false // a parenthesis where a command starts: the model's
			}
			if !in { // inside a command's arguments they are plain characters
				in, start = true, i
			}
			w.WriteByte(c)
		case '&', '|':
			flush(i)
			op, s := string(c), i
			if i+1 < len(line) && line[i+1] == c {
				op += op
				i++
			}
			toks = append(toks, token{op: op, start: s, end: i + 1})
		case '<', '>':
			fd, s := 1, i
			if c == '<' {
				fd = 0
			}
			// "2>" and "1>": a lone digit word just before the operator is its handle.
			if in && w.Len() == 1 && (w.String() == "1" || w.String() == "2") && start == i-1 {
				fd, s = int(w.String()[0]-'0'), i-1
				w.Reset()
				in = false
			}
			flush(i)
			op := string(c)
			if c == '>' && i+1 < len(line) && line[i+1] == '>' {
				op = ">>"
				i++
			}
			if c == '>' && i+2 < len(line) && line[i+1] == '&' && (line[i+2] == '1' || line[i+2] == '2') {
				toks = append(toks, token{op: ">&", fd: fd, s: string(line[i+2]), start: s, end: i + 3})
				i += 2
				continue
			}
			toks = append(toks, token{op: op, fd: fd, start: s, end: i + 1})
		default:
			if !in {
				in, start = true, i
			}
			w.WriteByte(c)
		}
	}
	flush(len(line)) // cmd accepts an unclosed quote at the end of a line
	return toks, true
}

// blockEnd is the index of the parenthesis that closes the one at i, outside quotes and carets; -1 if none.
func blockEnd(line string, i int) int {
	depth, q := 0, false
	for ; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			q = !q
		case q:
		case c == '^':
			i++
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// uncaret drops cmd's escape character outside quotes, as cmd does before running a command.
func uncaret(s string) string {
	if !strings.Contains(s, "^") {
		return s
	}
	var b strings.Builder
	q := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			q = !q
		case s[i] == '^' && !q && i+1 < len(s):
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// cutOut is line[from:to] without the redirections in cuts (in line order); the blanks around them
// stay, as cmd gives a command its arguments: "echo a > f b" prints "a  b".
func cutOut(line string, from, to int, cuts [][2]int) string {
	var b strings.Builder
	for _, c := range cuts {
		if c[1] <= from || c[0] >= to {
			continue
		}
		if c[0] > from {
			b.WriteString(line[from:c[0]])
		}
		from = c[1]
	}
	if from < to {
		b.WriteString(line[from:to])
	}
	return b.String()
}

// parse splits a line into pipelines. ok is false for constructs it does not emulate
// (blocks, for, if, call), which then go to the model as one unit.
func parse(line string) (items []item, ok bool) {
	toks, ok := tokens(line)
	if !ok {
		return nil, false
	}
	var cur simple
	var pipe []simple
	var cuts [][2]int // the command's redirections with their targets, where they are in the line
	op := ""
	end := func(stop int) { // stop: where the operator that ends the command starts
		if len(cur.spans) > 0 {
			cur.text = uncaret(cutOut(line, cur.spans[0][1], stop, cuts))
		}
		if n := len(cur.spans); n > 1 {
			cur.raw = uncaret(cutOut(line, cur.spans[1][0], cur.spans[n-1][1], cuts))
		}
		pipe = append(pipe, cur)
		cur, cuts = simple{}, nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.op {
		case "(":
			if len(cur.words) > 0 || cur.block != "" {
				return nil, false
			}
			cur.block = t.s
		case "":
			if cur.block != "" {
				return nil, false
			}
			if len(cur.words) == 0 {
				switch strings.ToLower(t.s) {
				case "for", "if", "setlocal", "pushd", "popd":
					return nil, false
				}
			}
			cur.words = append(cur.words, t.s)
			cur.spans = append(cur.spans, [2]int{t.start, t.end})
		case "|", "&", "&&", "||":
			if len(cur.words) == 0 && cur.block == "" {
				return nil, false
			}
			end(t.start)
			if t.op != "|" {
				items = append(items, item{pipe: pipe, op: op})
				pipe, op = nil, t.op
			}
		case ">&":
			cur.redirs = append(cur.redirs, redir{fd: t.fd, op: ">&", target: t.s})
			cuts = append(cuts, [2]int{t.start, t.end})
		default:
			if i+1 >= len(toks) || toks[i+1].op != "" {
				return nil, false
			}
			cur.redirs = append(cur.redirs, redir{fd: t.fd, op: t.op, target: toks[i+1].s})
			cuts = append(cuts, [2]int{t.start, toks[i+1].end})
			i++
		}
	}
	switch {
	case len(cur.words) > 0 || cur.block != "":
		end(len(line))
	case len(cur.redirs) > 0 || len(pipe) > 0:
		return nil, false
	}
	if len(pipe) > 0 {
		items = append(items, item{pipe: pipe, op: op})
	} else if op != "" && op != "&" {
		return nil, false
	}
	return items, true
}

// ---- execution ----

const (
	maxDepth = 4
	maxLines = 20000           // command lines one run may take, about 35 ms: nested FOR loops stop here
	maxWall  = 2 * time.Second // a backstop for work the lines do not count
)

// spent counts a command line and reports whether the run is out of lines or time. Each 2 KB read
// from files counts a line too (findstr scans slower than grep), so a loop re-reading a big file stops soon.
// It also bounds what the lines so far reported (Out.bound), so a loop does not grow them first.
func (r *run) spent() bool {
	r.out.bound()
	r.out.lines++
	return r.out.lines+r.h.readB>>11 > maxLines || r.late()
}

// late reports whether the run is past maxWall.
func (r *run) late() bool {
	return !r.start.IsZero() && time.Since(r.start) > maxWall
}

// line runs one command line and returns its output and errors.
func (r *run) line(line, stdin string) (string, string) {
	line = strings.TrimSpace(r.expand(line))
	if line == "" {
		return "", ""
	}
	if r.depth >= maxDepth || r.spent() {
		r.last = 1
		return "", ""
	}
	if o, e, ok := r.control(line, stdin); ok {
		return o, e
	}
	items, ok := parse(line)
	if !ok {
		return r.uncovered(line)
	}
	var out, errs strings.Builder
	for _, it := range items {
		if r.jump != "" {
			break // a goto leaves the rest of the line
		}
		if it.op == "&&" && r.last != 0 || it.op == "||" && r.last == 0 {
			continue
		}
		in := stdin
		for i, c := range it.pipe {
			o, e := r.simple(c, in)
			errs.WriteString(e)
			if i < len(it.pipe)-1 {
				in = o
				continue
			}
			out.WriteString(o)
		}
	}
	return out.String(), errs.String()
}

// uncovered gives a cached model answer for the unit, or records it for the model. A command line
// holds no NUL (Windows ends it at one); dropping them keeps a line from carrying the mark of a
// program or assembly unit (model.go).
func (r *run) uncovered(unit string) (string, string) {
	unit = strings.ReplaceAll(unit, "\x00", "")
	if a, ok := r.h.answer(unit); ok {
		r.last = a.Exit
		return a.Stdout, ""
	}
	r.out.Uncovered = append(r.out.Uncovered, unit)
	// With no answer yet the command looks blocked, which an app pool account often is.
	r.last = 1
	return "", errDenied + "\n"
}

func (r *run) simple(c simple, stdin string) (string, string) {
	for i := range c.redirs {
		c.redirs[i].target = r.self(c.redirs[i].target)
	}
	for _, rd := range c.redirs {
		if rd.op == "<" {
			if strings.EqualFold(rd.target, "nul") {
				stdin = ""
				continue
			}
			fh, file, err := r.fileAt(rd.target)
			d := ""
			if err == "" {
				d, err = fh.ReadFile(file)
			}
			if err != "" {
				r.last = 1
				return "", err + "\n"
			}
			stdin = d
		}
	}
	var out, errs string
	if c.block != "" {
		r.depth++
		out, errs = r.line(c.block, stdin)
		r.depth--
	} else {
		out, errs = r.dispatch(c, stdin)
	}
	return r.redirect(c.redirs, out, errs)
}

// Where a stream goes after its redirections: the console's stdout (or the pipe), the console's
// stderr, NUL, or else an index into the command's output files.
const (
	toOut = -1
	toErr = -2
	toNul = -3
)

// redirect sends a command's stdout and stderr where its redirections say. cmd.exe binds them left
// to right: in "> f 2>&1" stderr goes where stdout goes by then (f), in "2>&1 > f" to the console's
// stdout. Each output file is written, empty when nothing goes to it, as cmd opens it before the
// command runs. When both streams go to one file, stdout comes first.
// shortcut: the command runs before its files are opened, so one that cannot be opened (Access is
// denied) does not keep it from running, as it would in cmd.
func (r *run) redirect(redirs []redir, out, errs string) (string, string) {
	fd := [3]int{0, toOut, toErr}
	var files []redir
	for _, rd := range redirs {
		switch {
		case rd.op == ">&" && (rd.fd == 1 || rd.fd == 2):
			fd[rd.fd] = fd[rd.target[0]-'0'] // tokens gives 1 or 2
		case (rd.op == ">" || rd.op == ">>") && (rd.fd == 1 || rd.fd == 2):
			if psNul(rd.target) { // the NUL device, in any folder and with any extension
				fd[rd.fd] = toNul
				continue
			}
			files = append(files, rd)
			fd[rd.fd] = len(files) - 1
		}
	}
	data := make([]strings.Builder, len(files))
	var conOut, conErr strings.Builder
	for _, s := range [2]struct {
		to   int
		text string
	}{{fd[1], out}, {fd[2], errs}} {
		switch s.to {
		case toOut:
			conOut.WriteString(s.text)
		case toErr:
			conErr.WriteString(s.text)
		case toNul:
		default:
			data[s.to].WriteString(s.text)
		}
	}
	for i, rd := range files {
		content := data[i].String()
		fh, file, err := r.fileAt(rd.target)
		if err == "" && rd.op == ">>" {
			if old, err := fh.ReadFile(file); err == "" {
				content = old + content
			}
		}
		if err == "" {
			err = fh.write(file, crlf(content), noInfo)
		}
		if err == "" && fh != r.h {
			r.keep(fh)
		}
		if err != "" {
			r.last = 1
			return "", conErr.String() + err + "\n"
		}
	}
	return conOut.String(), conErr.String()
}

// fileAt is the host and path a redirection's file is on: here, or a share's host for a UNC path,
// a mapped drive, or a relative path in a mapped working directory.
func (r *run) fileAt(p string) (*Host, string, string) {
	if r.mapped(r.h.Cwd) != "" {
		p = r.h.abs(p)
	}
	q := r.self(r.drive(p))
	if _, _, _, ok := unc(q); !ok {
		return r.h, p, ""
	}
	v, local, e := r.openUNC(q)
	if e != 0 {
		return nil, "", netErrors[e]
	}
	return v, local, "" // the caller keeps what it writes
}

// emulated programs, by lower-case name without extension.
var programs map[string]func(r *run, c *call) int

type call struct {
	name  string // as typed
	args  []string
	raw   string
	stdin string
	out   strings.Builder
	err   strings.Builder
}

func (c *call) printf(f string, a ...any) { fmt.Fprintf(&c.out, f, a...) }
func (c *call) errorf(f string, a ...any) { fmt.Fprintf(&c.err, f, a...) }

// builtins are inside cmd.exe; they start no process.
var builtins = map[string]bool{"echo": true, "set": true, "cd": true, "chdir": true, "dir": true, "type": true,
	"copy": true, "move": true, "del": true, "erase": true, "ren": true, "rename": true, "md": true, "mkdir": true,
	"rd": true, "rmdir": true, "cls": true, "ver": true, "exit": true, "goto": true, "rem": true, "title": true, "vol": true, "path": true, "shift": true}

var pathDirs = []string{`C:\Windows\system32`, `C:\Windows`, `C:\Windows\System32\Wbem`, `C:\Windows\System32\WindowsPowerShell\v1.0`}

func (r *run) dispatch(c simple, stdin string) (string, string) {
	name := c.words[0]
	// "echo." and "cd.." are builtins with the argument glued on.
	if l := strings.ToLower(name); strings.HasPrefix(l, "echo") && len(l) > 4 && strings.ContainsAny(l[4:5], ".:/") {
		r.last = 0
		return name[5:] + c.text + "\n", "" // "echo. > f" writes a blank and the line end
	} else if strings.HasPrefix(l, "cd") && len(l) > 2 && (l[2] == '.' || l[2] == '\\') {
		c.words = append([]string{"cd", name[2:]}, c.words[1:]...)
		name = "cd"
	}
	if strings.EqualFold(name, "call") && strings.HasPrefix(strings.TrimSpace(c.raw), ":") && r.batch != nil {
		return r.callLabel(c.words[1:])
	}
	if lower := strings.ToLower(name); (lower == "call" || lower == "start") && !strings.ContainsAny(name, `\/.`) {
		if o, e, ok := r.callStart(lower, strings.TrimSpace(c.raw), stdin); ok {
			return o, e
		}
		return r.uncovered(name + " " + c.raw)
	}
	if len(name) == 2 && name[1] == ':' && strings.TrimSpace(c.raw) == "" && (name[0]|0x20) >= 'a' && (name[0]|0x20) <= 'z' {
		return r.switchDrive(name)
	}
	if lower := strings.ToLower(name); builtins[lower] && !strings.ContainsAny(name, `\/.`) {
		if lower == "echo" { // echo prints the blanks before a redirection or an operator: "echo X > f" writes "X "
			return r.builtin(lower, strings.TrimLeft(c.text, " \t"), c, stdin)
		}
		return r.builtin(lower, c.raw, c, stdin)
	}
	path, ok := r.lookPath(name)
	if !ok {
		path, ok = r.remoteProgram(name)
	}
	if !ok {
		r.last = 9009
		return "", fmt.Sprintf("'%s' is not recognized as an internal or external command,\noperable program or batch file.\n", name)
	}
	cmdline := path
	if c.raw != "" {
		cmdline += " " + c.raw
	}
	r.out.Events = append(r.out.Events, Event{Kind: "process", Image: path, Parent: `C:\Windows\System32\cmd.exe`, Cmdline: cmdline})
	cl := &call{name: name, args: c.words[1:], raw: c.raw, stdin: stdin}
	lp := strings.ToLower(path)
	prog := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(base(path)), ".exe"), ".com")
	_, dropped := r.h.Info[path] // a file the session wrote, even under System32 (spool, Tasks), is its own program
	switch {
	case !dropped && (strings.HasPrefix(lp, `c:\windows\system32\`) || strings.HasPrefix(lp, `c:\windows\syswow64\`)):
		f, ok := programs[prog]
		if !ok {
			return r.uncovered(strings.TrimSpace(name + " " + c.raw))
		}
		if pathPrograms[prog] {
			if code, ok := r.onRemoteMode(cl, f, true); ok { // file arguments or the working directory on a share
				r.last = code
				return cl.out.String(), cl.err.String()
			}
		}
		r.last = f(r, cl)
	case strings.HasSuffix(lp, ".bat") || strings.HasSuffix(lp, ".cmd"):
		d, err := r.h.ReadFile(path)
		if _, _, _, remote := unc(path); remote { // a batch file on a share is read from it and runs here
			v, local, e := r.openUNC(path)
			if e != 0 {
				r.last = 1
				return "", errDenied + "\n"
			}
			d, err = v.ReadFile(local)
		}
		if err != "" {
			r.last = 1
			return "", err + "\n"
		}
		saved, sargs, sstar, spath, sname := r.batch, r.args, r.star, r.bpath, r.bname
		r.batch, r.args = strings.Split(strings.ReplaceAll(d, "\r", ""), "\n"), append([]string{name}, cl.args...)
		r.star, r.bpath, r.bname = cl.args, path, name
		r.depth++
		o, e := r.runBatch(0)
		cl.out.WriteString(o)
		cl.err.WriteString(e)
		r.depth--
		r.batch, r.args, r.star, r.bpath, r.bname = saved, sargs, sstar, spath, sname
	default:
		r.last = r.tool(path, cl)
	}
	return cl.out.String(), cl.err.String()
}

// pathPrograms read the files their arguments name, so a share's files reach them.
var pathPrograms = map[string]bool{"findstr": true, "find": true, "more": true, "sort": true, "certutil": true, "tree": true, "attrib": true, "icacls": true}

// remoteProgram finds a program on a share (a UNC path, a mapped drive, or the mapped working
// directory) and gives its UNC path: it runs here, as Windows runs a program from a share.
func (r *run) remoteProgram(name string) (string, bool) {
	p := name
	if !strings.ContainsAny(name, `\/:`) {
		if r.mapped(r.h.Cwd) == "" {
			return "", false
		}
		p = r.h.Cwd + `\` + name
	}
	p = r.self(r.drive(p))
	if _, _, _, ok := unc(p); !ok {
		return "", false
	}
	v, local, e := r.openUNC(p)
	if e != 0 {
		return "", false
	}
	for _, ext := range []string{"", ".com", ".exe", ".bat", ".cmd"} {
		if ext == "" && !strings.Contains(base(local), ".") {
			continue
		}
		if _, dir, ok := v.find(local + ext); ok && !dir {
			return strings.ReplaceAll(p, "/", `\`) + ext, true
		}
	}
	return "", false
}

// lookPath finds a program the way cmd does: the current folder first, then PATH, trying PATHEXT.
func (r *run) lookPath(name string) (string, bool) {
	exts := []string{"", ".com", ".exe", ".bat", ".cmd"}
	try := func(p string) (string, bool) {
		for _, e := range exts {
			if e == "" && !strings.Contains(base(p), ".") {
				continue
			}
			if canon, dir, ok := r.h.find(r.h.abs(p + e)); ok && !dir {
				return canon, true
			}
		}
		return "", false
	}
	if strings.ContainsAny(name, `\/:`) {
		return try(name)
	}
	if p, ok := try(r.h.Cwd + `\` + name); ok {
		return p, true
	}
	for _, d := range pathDirs {
		if p, ok := try(d + `\` + name); ok {
			return p, true
		}
	}
	return "", false
}

// fields splits an argument string the way most Windows programs do: blanks separate, quotes group.
func fields(raw string) []string {
	var out []string
	var w strings.Builder
	in, q := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '"':
			q, in = !q, true
		case (c == ' ' || c == '\t') && !q:
			if in {
				out = append(out, w.String())
				w.Reset()
				in = false
			}
		default:
			w.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, w.String())
	}
	return out
}

var noInfo = shell.Change{}

func sortedKeysFold(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	slices.SortFunc(k, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return k
}
