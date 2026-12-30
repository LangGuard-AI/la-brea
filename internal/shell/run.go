package shell

import (
	"fmt"
	"labrea/internal/azure"
	"labrea/internal/k8s"
	"maps"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Out is what a run printed and what it tried.
type Out struct {
	Stdout    string                       `json:"stdout"`
	Stderr    string                       `json:"stderr"`
	Exit      int                          `json:"exit"`
	Targets   []string                     `json:"targets,omitempty"`   // outbound destinations attempted
	Sleep     float64                      `json:"sleep,omitempty"`     // seconds the real commands would have taken
	Uncovered []string                     `json:"uncovered,omitempty"` // commands with no template and no cached model answer
	PGWrites  []PGWrite                    `json:"pg_writes,omitempty"` // psql scripts that changed a host's own server, for the core to keep
	Cloud     []Cloud                      `json:"cloud,omitempty"`     // calls to emulated cloud services (Kubernetes, Azure)
	Azure     []*azure.Changes             `json:"azure,omitempty"`     // tenant changes for the caller to keep
	Fetch     []string                     `json:"fetch,omitempty"`     // requests to the tarpit's own site, for the caller to serve and run again
	Remote    map[string]map[string]Change `json:"remote,omitempty"`    // writes over ssh: lower-case host -> path
	Reached   []string                     `json:"reached,omitempty"`   // hosts ssh logged on to, lower-case
	Runs      []ProgRun                    `json:"runs,omitempty"`      // dropped programs run, for telemetry
	Missing   []string                     `json:"missing,omitempty"`   // reads under /proc, /sys and /etc that found nothing (missMax)
}

// Cloud is one call to an emulated cloud service.
type Cloud struct {
	Service   string              `json:"service"`         // k8s | azure
	Class     string              `json:"class,omitempty"` // discover, lateral, deep; "" for a call that reached nothing
	Principal string              `json:"principal,omitempty"`
	Call      string              `json:"call"`
	Status    int                 `json:"status"`
	Pods      map[string]*k8s.Pod `json:"pods,omitempty"` // pod changes for the caller to keep: ns/name, nil for a deletion
}

// Limits on what one run may cost the tarpit. Steps stop a loop in milliseconds; only bytes really
// processed buy more (spent), so a loop over a big file finishes and an endless one costs nothing.
const (
	maxOut    = 4 << 20         // one stream: a whole bulk file fits
	maxEsc    = 12 << 20        // stdout and stderr together once JSON-escaped: the sandbox's reply holds 16 MB
	maxSteps  = 20000           // about 40 ms of loop rounds and commands
	maxCredit = 120_000         // the most steps read can earn: a read loop over a whole bulk file
	spentAll  = 1 << 40         // steps once spent: credit earned later does not resume the run
	maxWall   = 2 * time.Second // a backstop for work the steps do not count
	maxDepth  = 8
	maxInput  = 64 << 10
)

// Run answers cmd as /bin/sh -c would on h, as h.User in h.Cwd. Files it writes go to h.Files and
// h.Changes, for the caller to keep.
func Run(h *Host, cmd, stdin string) Out {
	s := newSh(h)
	o, e, code := s.script(cmd, stdin)
	s.out.Stdout, s.out.Stderr, s.out.Exit, s.out.Missing = o, e, code, h.missing
	return *s.out
}

func newSh(h *Host) *sh {
	s := &sh{h: h, cwd: h.Cwd, name: "sh", env: map[string]string{}, out: &Out{}, start: time.Now(), ownPID: new(int)}
	h.readB, h.credit, h.credSets, h.missing = 0, 0, 0, nil
	for k, v := range h.Env {
		s.env[k] = v
	}
	if u := h.user(h.User); u != nil {
		s.env["HOME"], s.env["USER"], s.env["LOGNAME"] = u.Home, u.Name, u.Name
	}
	s.env["PWD"] = s.cwd
	if h.Meta == nil {
		h.Meta = map[string]string{}
	}
	h.clock(&s.out.Sleep)
	return s
}

type sh struct {
	h         *Host
	env       map[string]string
	cwd       string
	name      string // sh (dash) or bash: error message style
	login     bool   // an interactive login shell (ssh): -bash: errors
	args      []string
	out       *Out
	last      int
	steps     int
	forks     int // processes this line has started: each program, each subshell
	depth     int
	exited    bool
	badLine   bool // bash: a $((...)) error ends the rest of the current line, not the script
	scripts   int  // script calls running, so the outermost one can go on after badLine
	start     time.Time
	loops     int               // loops the running command is inside, for break and continue
	brk       bool              // break ran: stop the innermost loop
	cont      bool              // continue ran: go to the innermost loop's next round
	lvl       int               // loops break or continue still has to leave
	took      int               // bytes of its input the last read took: a while loop's input moves on by them
	funcs     map[string]string // function name -> body
	aliasBusy map[string]bool   // aliases being expanded, while an alias value runs as a script
	aliases   map[string]string // an interactive bash's; nil elsewhere, as scripts do not expand them
	inFunc    int
	ret       bool    // return ran: leave the innermost function
	sshpass   string  // the password sshpass hands the ssh it runs
	sessPID   int     // an interactive session's shell pid, kept from its first line
	ownPID    *int    // else the shell's pid, from its start, taken when first asked: its subshells share it
	bg        bool    // the pipeline running was started with &: a program returns at once
	setsid    bool    // setsid runs the program: a new session, no terminal
	bgPID     int     // the program the running pipeline started in the background
	lastBg    int     // the last background job's pid: $!
	tty       [2]bool // stdout and stderr reach the login's terminal (not redirected or piped)
	nullOut   bool    // stdout is /dev/null
	piped     bool    // the running command's stdout goes into a pipe
	notices   []string
	lines     bool              // bash -c: an error names the line of the string it is on (lineno)
	lineno    int               // the line of the string the running command starts on
	ln        int               // the line of the string the next script starts on (a body, a function), else 0
	lnBase    int               // the line of the string the running script starts on; 0: it keeps lineno
	funcLn    map[string]int    // the line of the string each function's body starts on
	env0      map[string]string // ssh's command: the environment sshd gave bash, for /proc/$$/environ
	cflag     bool              // run as bash -c: $- has c
	conn      *conn             // the ssh connection the shell runs for (Exec), else nil
	born      time.Time         // when the shell started, for $SECONDS
	hist      []string          // the login's typed lines, for history
	histClear bool              // history -c dropped the lines read from ~/.bash_history

	// bash -c's exec of its last command (see oneshot): 1 + the depth whose next program bash runs in
	// place of itself, the string of a bash -c that runs as the process at $$, the program bash ran
	// and the forks before it (a program started since is its child).
	execLast  int
	cstr      string
	execd     []string
	execForks int
}

// errUncovered marks input the emulator does not cover; the whole unit goes to the model.
type errUncovered struct{}

// errArith is a bad $((...)): the shell's message, without its prefix.
type errArith string

// script runs a whole command string. A construct the emulator does not parse makes the whole
// string one uncovered unit, so the model sees it entire.
func (s *sh) script(src, stdin string) (stdout, stderr string, code int) {
	base := s.ln // a body's or a function's: the line of the string it starts on
	s.ln = 0
	if len(src) > maxInput || s.depth > maxDepth {
		return "", "", 2
	}
	items, err := lexParse(src, s.name == "bash")
	if _, ok := err.(errUnc); ok {
		return s.uncovered(strings.TrimSpace(src), stdin)
	}
	if err != nil {
		return s.syntaxError(src, stdin, err)
	}
	var o, e strings.Builder
	skip, skipLine := false, false
	last := -1 // the item bash runs in place of itself if its command is a program
	if s.oneshot(src) {
		last = execsLast(src, items)
	}
	s.scripts++
	if s.lines && s.scripts == 1 {
		base = 1
	}
	defer func(b int) { s.scripts--; s.lnBase = b }(s.lnBase)
	s.lnBase = base
	for i, it := range items {
		if skipLine {
			skipLine = !it.nl
			continue
		}
		if s.exited || s.brk || s.cont {
			break
		}
		if s.lines && base > 0 {
			s.lineno = base + it.line - 1
		}
		if !skip {
			s.bg, s.bgPID = it.op == "&", 0
			sleep0, tgt0, n0 := s.out.Sleep, len(s.out.Targets), len(s.h.Started)
			if i == last {
				s.execLast = s.depth + 1
			}
			po, pe := s.pipeline(it.pipe, stdin)
			s.execLast = 0
			if s.bg {
				pe = s.bgJob(it.pipe, sleep0, tgt0, n0, pe)
			}
			s.bg = false
			o.WriteString(po)
			e.WriteString(pe)
			if s.badLine && s.scripts == 1 {
				s.badLine, s.exited, skipLine = false, false, !it.nl
				continue
			}
			stdin = "" // only the first command reads the run's stdin
			if o.Len() > maxOut {
				break
			}
		}
		switch it.op {
		case "&&":
			skip = s.last != 0
		case "||":
			skip = s.last == 0
		default:
			skip = false
		}
	}
	if s.scripts == 1 && s.h.live != nil && s.depth == 0 { // bash reports finished jobs before its next prompt
		e.WriteString(s.jobNotices())
	}
	stdout, stderr = Clip(o.String(), e.String())
	return stdout, stderr, s.last
}

// bgJob finishes a pipeline started with &: bash reports its job number and pid on a terminal,
// and the job runs on without holding the line up. A job the shell ran itself (a /dev/tcp
// connect, curl, sleep) stays in the process table for as long as it would have held; its
// connect errors come later, so they are not shown now.
func (s *sh) bgJob(pipe []simple, sleep0 float64, tgt0, n0 int, pe string) string {
	held := s.out.Sleep - sleep0
	s.out.Sleep = sleep0
	now := s.now()
	pid, code := s.bgPID, s.last
	if pid == 0 {
		pid = s.h.pidAt(now) + s.forks
	}
	if len(s.h.Started) == n0 && held > 0 {
		var dial []string
		for _, t := range s.out.Targets[tgt0:] {
			if ip, ok := ipToken(t); ok && strings.Contains(ip, ":") {
				dial = append(dial, ip)
			}
		}
		var words []string
		for _, c := range pipe {
			words = append(words, c.words...)
		}
		s.startProg("", pid, words, dedupe(dial), false, now, time.Duration(held*float64(time.Second)), "", code)
		if len(dial) > 0 {
			pe = ""
		}
	}
	s.lastBg = pid
	s.last = 0 // a background job's status is not $?
	if s.h.live == nil || s.scripts != 1 || s.depth != 0 {
		return pe
	}
	job := 1
	for _, p := range s.h.Started {
		if p.Job >= job && p.Login == s.h.live.Since && p.alive(now) {
			job = p.Job + 1
		}
	}
	for _, n := range s.notices { // jobs of this line that already finished keep their numbers
		var k int
		if fmt.Sscanf(n, "[%d]", &k); k >= job {
			job = k + 1
		}
	}
	if len(s.h.Started) > n0 {
		for i := n0; i < len(s.h.Started); i++ {
			st := s.h.Started[i]
			st.Job = job
			s.h.Started[i] = st
			s.h.change(fmt.Sprintf("/proc/%d", st.PID), Change{Run: &st})
		}
	} else { // it ended at once: done before the next prompt
		var words []string
		for _, c := range pipe {
			words = append(words, strings.Join(c.words, " "))
		}
		s.notices = append(s.notices, jobLine(job, ' ', exitWord(code), strings.Join(words, " | ")))
	}
	return fmt.Sprintf("[%d] %d\n", job, pid) + pe
}

func exitWord(code int) string {
	if code == 0 {
		return "Done"
	}
	return fmt.Sprintf("Exit %d", code)
}

// jobLine is a line of bash's jobs listing and of its job notices.
func jobLine(n int, mark rune, state, cmd string) string {
	return fmt.Sprintf("[%d]%c  %-24s%s\n", n, mark, state, cmd)
}

// liveJobs are this login's background jobs still running, by job number.
func (s *sh) liveJobs() []Started {
	var out []Started
	if s.h.live == nil {
		return nil
	}
	for _, p := range s.h.Started {
		if p.Job > 0 && p.Login == s.h.live.Since && p.alive(s.now()) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Started) int { return a.Job - b.Job })
	return out
}

// jobNotices are bash's reports of jobs that finished since the last prompt: the ones that gave
// up on their own and the ones this line ended (kill marks them in notices).
func (s *sh) jobNotices() string {
	now := s.now()
	var ended []Started
	for _, p := range s.h.Started {
		if p.Job > 0 && p.Login == s.h.live.Since && !p.alive(now) {
			ended = append(ended, p)
		}
	}
	for _, p := range ended {
		s.h.kill(p.PID)
		state := "Done"
		if p.Code != 0 {
			state = fmt.Sprintf("Exit %d", p.Code)
		}
		s.notices = append(s.notices, jobLine(p.Job, ' ', state, p.Cmd))
	}
	if len(s.notices) == 0 {
		return ""
	}
	// + marks the newest job, - the one before, among those still running and those reported
	nums := []int{}
	for _, p := range s.liveJobs() {
		nums = append(nums, p.Job)
	}
	for _, n := range s.notices {
		var k int
		fmt.Sscanf(n, "[%d]", &k)
		nums = append(nums, k)
	}
	slices.Sort(nums)
	var b strings.Builder
	slices.SortStableFunc(s.notices, func(a, b string) int {
		var x, y int
		fmt.Sscanf(a, "[%d]", &x)
		fmt.Sscanf(b, "[%d]", &y)
		return x - y
	})
	for _, n := range s.notices {
		var k int
		fmt.Sscanf(n, "[%d]", &k)
		mark := " "
		if k == nums[len(nums)-1] {
			mark = "+"
		} else if len(nums) > 1 && k == nums[len(nums)-2] {
			mark = "-"
		}
		i := strings.IndexByte(n, ']')
		b.WriteString(n[:i+1] + mark + n[i+2:])
	}
	s.notices = nil
	return b.String()
}

// ansiC decodes the body of bash's $'...' up to its closing quote: the decoded text and the bytes read, quote included.
func ansiC(w string) (string, int) {
	var b strings.Builder
	i := 0
	for i < len(w) && w[i] != '\'' {
		if w[i] != '\\' || i+1 >= len(w) {
			b.WriteByte(w[i])
			i++
			continue
		}
		i++
		c := w[i]
		i++
		if k := strings.IndexByte("abeEfnrtv\\'\"?", c); k >= 0 {
			b.WriteByte("\a\b\x1b\x1b\f\n\r\t\v\\'\"?"[k])
			continue
		}
		num := func(base, most int) (int, bool) {
			n, d := 0, 0
			for d < most && i < len(w) {
				v, err := strconv.ParseUint(w[i:i+1], base, 8)
				if err != nil {
					break
				}
				n, d, i = n*base+int(v), d+1, i+1
			}
			return n, d > 0
		}
		switch {
		case c >= '0' && c <= '7':
			i--
			n, _ := num(8, 3)
			b.WriteByte(byte(n))
		case c == 'x':
			if n, ok := num(16, 2); ok {
				b.WriteByte(byte(n))
			} else {
				b.WriteString(`\x`)
			}
		case c == 'u' || c == 'U':
			if n, ok := num(16, map[byte]int{'u': 4, 'U': 8}[c]); ok {
				b.WriteRune(rune(n))
			} else {
				b.WriteString(`\` + string(c))
			}
		case c == 'c' && i < len(w):
			b.WriteByte(w[i] & 0x1f)
			i++
		default:
			b.WriteString(`\` + string(c))
		}
	}
	return b.String(), min(i+1, len(w)+1)
}

// Clip cuts a run's streams to maxOut bytes each and to maxEsc together as JSON escapes them: a
// control byte, quote, backslash, <, >, & or byte of invalid UTF-8 can take 6 bytes there, so
// binary output (dd from /dev/urandom in a loop) would otherwise overflow the sandbox's reply.
func Clip(stdout, stderr string) (string, string) {
	stdout, n := clipEsc(stdout, maxEsc)
	stderr, _ = clipEsc(stderr, maxEsc-n)
	return stdout, stderr
}

// clipEsc is s cut to maxOut and to budget escaped bytes, and the escaped size of what is kept.
// It counts any byte from 0x80 as 6, more than valid UTF-8 takes: an upper bound is enough.
func clipEsc(s string, budget int) (string, int) {
	s = s[:min(len(s), maxOut)]
	n := 0
	for i := 0; i < len(s); i++ {
		w := 1
		if c := s[i]; c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			w = 6
		}
		if n+w > budget {
			return s[:i], n
		}
		n += w
	}
	return s, n
}

// prefixLine is prefix naming line n of the script.
func (s *sh) prefixLine(n int) string {
	switch {
	case s.login:
		return s.prefix()
	case s.name == "bash":
		return "bash: line " + strconv.Itoa(n) + ": "
	}
	return "sh: " + strconv.Itoa(n) + ": "
}

// prefix starts the shell's error messages: an interactive login's -bash:, bash -c's line of the
// string (bash: line N:), dash's sh: 1:.
func (s *sh) prefix() string {
	if s.login {
		return "-bash: "
	}
	if s.name == "bash" {
		return "bash: line " + strconv.Itoa(max(1, s.lineno)) + ": "
	}
	return "sh: 1: "
}

// uncovered answers a unit (one command, or a whole script the parser does not cover) from the
// session's cached model answers, or records it for the model and prints what the shell prints for
// a command it cannot run. Piped input is part of the unit (after StdinSep, first 1000 bytes), so
// `cat a | python3 x.py` and `cat b | python3 x.py` get their own answers and the model sees the input.
func (s *sh) uncovered(unit, stdin string) (string, string, int) {
	line := unit
	if s.name == "bash" { // bash's answers and dash's (sh -c) are kept apart
		unit += bashMark
	}
	if stdin != "" {
		unit += StdinSep + truncStr(stdin, 1000)
	}
	if a, ok := s.h.Answers[unit]; ok {
		s.last = a.Exit
		return a.Stdout, "", a.Exit
	}
	if !slices.Contains(s.out.Uncovered, unit) {
		s.out.Uncovered = append(s.out.Uncovered, unit)
	}
	f := strings.Fields(line + " x")
	name, args := f[0], f[1:len(f)-1]
	base := path.Base(name)
	_, installed := s.lookPath(name)
	emulated := (builtins[base] != nil || commands[base] != nil) && !accountTools[base]
	o, e, code := "", "", 0
	switch {
	case !installed && builtins[base] == nil && commandWord(name): // not on the host
		e, code = s.prefix()+name+": not found\n", 127
		if s.name == "bash" {
			e = s.prefix() + name + ": command not found\n"
		}
	case emulated && (base == "awk" || base == "gawk"): // a program the emulator does not run
		e, code = "awk: line 1: syntax error at or near end of line\n", 2
	case emulated && base == "sed":
		e, code = "sed: -e expression #1, char 0: no previous regular expression\n", 1
	case strings.Contains(line, "${") && s.name != "bash": // a bash expansion dash has not
		e, code = s.prefix()+"Syntax error: Bad substitution\n", 2
	case badOption(base, args) != 0:
		x := badOption(base, args)
		e, code = fmt.Sprintf("%s: invalid option -- '%c'\n%s", name, x, coreutilsTry(name)), 2
		if coreutils[base] { // coreutils' usage status, but ls's and sort's 2 and env's 125
			code = 1
			if c, ok := map[string]int{"ls": 2, "dir": 2, "vdir": 2, "sort": 2, "env": 125}[base]; ok {
				code = c
			}
		}
	case len(args) == 0 && needsOperand[base] != "":
		e, code = name+": "+needsOperand[base]+"\n"+coreutilsTry(name), 1
	case fileTools[base] && missingFile(s, args) != "":
		e, code = name+": "+missingFile(s, args)+": No such file or directory\n", 1
	case installed && !emulated && !coreutils[base] && s.h.User != "root":
		// a program the user may not run: root may run whatever is installed
		e, code = s.prefix()+name+": Permission denied\n", 126
	}
	s.last = code
	return o, e, code
}

// uncoveredWords is uncovered for one command's words. The shadow tools' usage texts, useradd -D
// and passwd -S need no model (shadowFixed).
func (s *sh) uncoveredWords(words []string, stdin string) (string, string, int) {
	if o, e, code, ok := shadowFixed(s, words); ok {
		s.last = code
		return o, e, code
	}
	return s.uncovered(strings.Join(words, " "), stdin)
}

// commandWord reports whether w can name a program: not a reserved word, an assignment, an
// expansion or a construct the parser left whole.
func commandWord(w string) bool {
	return !keywords[w] && !strings.ContainsAny(w, "=()[]{}<>|&;$`'\"\\*?!")
}

// badOption is the first short option of args that tool does not have (GNU getopt's invalid option),
// or 0: only for the tools in gnuOpts, whose letters are known. A letter followed by ':' takes a value,
// by '::' an optional one in the same word.
func badOption(tool string, args []string) byte {
	opts, known := gnuOpts[tool]
	if !known {
		return 0
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return 0
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' || isDigits(a[1:]) {
			continue
		}
		for j := 1; j < len(a); j++ {
			if a[j] >= '0' && a[j] <= '9' && (tool == "head" || tool == "tail") {
				break // head -5, tail -20
			}
			k := strings.IndexByte(opts, a[j])
			if k < 0 || a[j] == ':' {
				return a[j]
			}
			if k+1 < len(opts) && opts[k+1] == ':' {
				if j == len(a)-1 && !(k+2 < len(opts) && opts[k+2] == ':') {
					i++ // the value is the next word
				}
				break
			}
		}
	}
	return 0
}

// gnuOpts are the short options (getopt's string) of GNU tools whose letters are known, so an
// unknown one gets the tool's own complaint without asking the model.
var gnuOpts = map[string]string{
	"who": "abdHlmpqrsTtuw", "uname": "asnrvmpio", "id": "agGnruzZ", "cat": "AbeEnstTuv", "wc": "clLmw",
	"ls": "aAbBcCdDfFgGhHiI:klLmnNopqQrRsSt:T:uUvw:xXZ1", "head": "c:n:qvz", "tail": "c:fFn:qs:vz",
	"date": "d:f:I::Rr:s:u", "sleep": "", "whoami": "", "tty": "s", "groups": "", "nproc": "",
	"df": "aB:hHiklPt:Tvx:", "stat": "c:Lft", "readlink": "efmnqsvz", "realpath": "eLmPqsz", "basename": "as:z",
	"dirname": "z", "mkdir": "m:pvZ", "rmdir": "pv", "rm": "dfiIrRv", "cp": "abdfHilLnPprRsS:t:TuvxZ", "mv": "bfint:TuvS:Z",
	"touch": "acd:fhmr:t:", "chmod": "cfvR", "chown": "cfhvRHLP", "chgrp": "cfhvRHLP", "ln": "bdFfiLnPrsS:t:Tv",
	"sort": "bcCdfghik:mMnRo:rsS:t:T:uVz", "uniq": "cdDf:is:uw:z", "cut": "b:c:d:f:nsz", "tr": "cCdst",
	"tee": "aip", "env": "0iu:vC:S:", "printenv": "0", "seq": "f:s:w", "base64": "diw:", "md5sum": "bctwz",
	"sha1sum": "bctwz", "sha256sum": "bctwz", "sha512sum": "bctwz", "users": "", "logname": "", "hostid": "",
}

// needsOperand are coreutils programs that do nothing without an operand, and their complaint.
var needsOperand = map[string]string{"basename": "missing operand", "chmod": "missing operand", "chown": "missing operand",
	"chgrp": "missing operand", "mkdir": "missing operand", "rmdir": "missing operand", "rm": "missing operand",
	"stat": "missing operand", "readlink": "missing operand", "realpath": "missing operand", "dirname": "missing operand",
	"link": "missing operand", "unlink": "missing operand", "mknod": "missing operand", "mkfifo": "missing operand",
	"cp": "missing file operand", "mv": "missing file operand", "ln": "missing file operand", "touch": "missing file operand",
	"install": "missing file operand", "shred": "missing file operand"}

// fileTools are coreutils programs that read the files they are given.
var fileTools = map[string]bool{"b2sum": true, "base32": true, "basenc": true, "cksum": true, "comm": true, "csplit": true,
	"expand": true, "fmt": true, "fold": true, "join": true, "nl": true, "od": true, "paste": true, "pr": true, "ptx": true,
	"shuf": true, "split": true, "sum": true, "tac": true, "tsort": true, "unexpand": true, "sha1sum": true, "sha224sum": true,
	"sha384sum": true, "sha512sum": true, "md5sum": true, "sha256sum": true, "base64": true, "cat": true, "head": true,
	"tail": true, "wc": true, "sort": true, "uniq": true}

// missingFile is the first operand of args that names no file, or "".
func missingFile(s *sh, args []string) string {
	for _, a := range args {
		if a == "-" || strings.HasPrefix(a, "-") {
			continue
		}
		if _, k := s.h.stat(s.h.abs(s.cwd, a)); k == none {
			return a
		}
	}
	return ""
}

// StdinSep separates a command from its piped input in an uncovered unit.
const StdinSep = "\x00stdin\x00"

// ---- lexing ----

type token struct {
	op       string  // operator, or "" for a word
	fd       int     // for redirections: the fd written before the operator, or -1
	word     string  // raw, with quotes, expanded at run time
	pos, end int     // where it is in the source
	body     *string // a heredoc delimiter's body, read at the end of its line
}

type errUnc struct{}

func (errUnc) Error() string { return "uncovered" }

var ops = []string{"&&", "||", ";;", "&>>", "&>", ">>", ">|", ">&", "<<<", "<<-", "<<", "<&", "<>", ";", "&", "|", "(", ")", ">", "<", "\n"}

func lex(src string) ([]token, error) {
	var out []token
	var heres []int // delimiter tokens whose bodies start after the next newline
	readBodies := func(i int) int {
		for _, k := range heres {
			delim, strip := heredocDelim(out[k].word), out[k-1].op == "<<-"
			var b strings.Builder
			for i < len(src) {
				line, rest, found := strings.Cut(src[i:], "\n")
				if strip {
					line = strings.TrimLeft(line, "\t")
				}
				i = len(src) - len(rest)
				if !found {
					i = len(src)
				}
				if line == delim {
					break
				}
				b.WriteString(line + "\n") // a body ended by end of input is kept, as dash does
			}
			body := b.String()
			out[k].body = &body
		}
		heres = heres[:0]
		return i
	}
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			i++
			continue
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
			continue
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if op := opAt(src, i); op != "" {
			out = append(out, token{op: op, fd: -1, pos: i, end: i + len(op)})
			i += len(op)
			if op == "\n" && len(heres) > 0 {
				i = readBodies(i)
			}
			continue
		}
		j, err := scanWord(src, i)
		if err != nil {
			return nil, err
		}
		w := src[i:j]
		if op := opAt(src, j); (strings.HasPrefix(op, ">") || strings.HasPrefix(op, "<")) && isDigits(w) {
			n, _ := strconv.Atoi(w)
			out = append(out, token{op: op, fd: n, pos: i, end: j + len(op)})
			i = j + len(op)
			continue
		}
		out = append(out, token{word: w, fd: -1, pos: i, end: j})
		if n := len(out); n > 1 && (out[n-2].op == "<<" || out[n-2].op == "<<-") {
			heres = append(heres, n-1)
		}
		i = j
	}
	readBodies(i)
	return out, nil
}

// heredocDelim is the line that ends a heredoc: the delimiter word with its quotes removed.
func heredocDelim(w string) string {
	return strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(w)
}

func opAt(src string, i int) string {
	for _, op := range ops {
		if strings.HasPrefix(src[i:], op) {
			return op
		}
	}
	return ""
}

func isDigits(w string) bool {
	if w == "" {
		return false
	}
	for _, c := range w {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// scanWord returns where the word starting at i ends.
func scanWord(src string, i int) (int, error) {
	for i < len(src) {
		c := src[i]
		switch c {
		case ' ', '\t', '\r', '\n', ';', '&', '|', '<', '>', '(', ')':
			return i, nil
		case '\\':
			i += 2
		case '\'':
			j := strings.IndexByte(src[i+1:], '\'')
			if j < 0 {
				return 0, fmt.Errorf("Unterminated quoted string")
			}
			i += j + 2
		case '"':
			j, err := skipDouble(src, i+1)
			if err != nil {
				return 0, err
			}
			i = j
		case '`':
			j, err := skipBacktick(src, i+1)
			if err != nil {
				return 0, err
			}
			i = j
		case '$':
			if i+1 < len(src) && src[i+1] == '\'' { // bash's $'...', where \' does not end it
				j := i + 2
				for j < len(src) && src[j] != '\'' {
					if src[j] == '\\' {
						j++
					}
					j++
				}
				if j >= len(src) {
					return 0, fmt.Errorf("Unterminated quoted string")
				}
				i = j + 1
				continue
			}
			j, err := skipDollar(src, i)
			if err != nil {
				return 0, err
			}
			i = j
		default:
			i++
		}
	}
	return min(i, len(src)), nil
}

// skipDouble returns the index after the closing quote of a "..." whose content starts at i.
func skipDouble(src string, i int) (int, error) {
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1, nil
		case '`':
			j, err := skipBacktick(src, i+1)
			if err != nil {
				return 0, err
			}
			i = j
		case '$':
			j, err := skipDollar(src, i)
			if err != nil {
				return 0, err
			}
			i = j
		default:
			i++
		}
	}
	return 0, fmt.Errorf("Unterminated quoted string")
}

func skipBacktick(src string, i int) (int, error) {
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
		case '`':
			return i + 1, nil
		default:
			i++
		}
	}
	return 0, fmt.Errorf("Unterminated quoted string")
}

// errParen is a ( where dash allows none: in the middle of a command inside $( ).
type errParen struct{}

func (errParen) Error() string { return `"(" unexpected (expecting ")")` }

// skipCmdSubst returns the index after the ) that ends the $( at i. It reads the inside as
// commands, as dash does, so the ) that ends a case pattern does not end it.
func skipCmdSubst(src string, i int) (int, error) {
	depth := 1
	var cases []byte // open case statements: 'w' before in, 'p' at a pattern, 'b' in an arm's body
	start := true    // a command may start here
	fnName := false  // the last word was a lone name at a command's start: name() may follow
	for j := i + 2; j < len(src); {
		c := src[j]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			j++
			continue
		case c == '\\' && j+1 < len(src) && src[j+1] == '\n':
			j += 2
			continue
		case c == '#':
			for j < len(src) && src[j] != '\n' {
				j++
			}
			continue
		}
		top := byte(0)
		if len(cases) > 0 {
			top = cases[len(cases)-1]
		}
		if op := opAt(src, j); op != "" {
			j += len(op)
			switch op {
			case "(":
				switch {
				case top == 'p': // case word in (pattern)
				case start:
					depth++
				case fnName && strings.HasPrefix(strings.TrimLeft(src[j:], " \t"), ")"):
					j = len(src) - len(strings.TrimLeft(src[j:], " \t")) + 1
				default:
					return 0, errParen{}
				}
			case ")":
				if top == 'p' {
					cases[len(cases)-1] = 'b'
				} else if depth--; depth == 0 {
					return j, nil
				}
			case ";;":
				if top == 'b' {
					cases[len(cases)-1] = 'p'
				}
			}
			start, fnName = op[0] != '<' && op[0] != '>' && !strings.HasPrefix(op, "&>"), false
			continue
		}
		k, err := scanWord(src, j)
		if err != nil {
			return 0, err
		}
		w := src[j:k]
		j = k
		switch {
		case top == 'w' && w == "in":
			cases[len(cases)-1] = 'p'
		case w == "esac" && (top == 'p' || top == 'b' && start):
			cases = cases[:len(cases)-1]
		case start && w == "case":
			cases = append(cases, 'w')
		}
		fnName = start && validName(w)
		switch w {
		case "then", "do", "else", "elif", "if", "while", "until", "!", "{":
		default:
			start = false
		}
	}
	return 0, fmt.Errorf("end of file unexpected (expecting \")\")")
}

// lexParse reads src. A ( in the middle of a command is bash's there (an array, a process
// substitution) and goes to the model; under dash it is a syntax error.
func lexParse(src string, bash bool) ([]item, error) {
	toks, err := lex(src)
	if err == nil {
		return parse(src, toks, bash)
	}
	if _, ok := err.(errParen); ok && bash {
		return nil, errUnc{}
	}
	return nil, err
}

// syntaxError answers a script with a syntax error. dash and bash read and run a script one
// complete command at a time, so the lines before the bad one run, then the shell names the
// bad line and stops with status 2. A loop's or a function's body was read whole before any of
// it ran, so a body only reports the error.
func (s *sh) syntaxError(src, stdin string, err error) (string, string, int) {
	msg := err.Error()
	if s.scripts > 0 {
		return "", s.prefix() + "Syntax error: " + msg + "\n", 2
	}
	bash := s.name == "bash"
	ran := 0 // bytes of whole lines that read as complete commands
	if strings.Count(src, "\n") <= 400 {
		for n := strings.IndexByte(src, '\n') + 1; n > 0; {
			if toks, e := lex(src[:n]); e == nil && len(toks) > 0 && toks[len(toks)-1].op == "\n" {
				if _, e = parse(src[:n], toks, bash); e == nil {
					ran = n
				}
			}
			k := strings.IndexByte(src[n:], '\n')
			if k < 0 {
				break
			}
			n += k + 1
		}
	}
	var o, e string
	if ran > 0 {
		var code int
		o, e, code = s.script(src[:ran], stdin)
		if s.exited {
			return o, e, code
		}
	}
	line := strings.Count(src, "\n") + 1 // dash names end of file by the line after the last newline
	if !strings.HasPrefix(msg, "end of file unexpected") {
		rest := src[ran:]
		for n := strings.IndexByte(rest, '\n') + 1; n > 0; {
			if _, e := lexParse(rest[:n], bash); e != nil && e.Error() == msg {
				line = strings.Count(src[:ran], "\n") + strings.Count(rest[:n], "\n")
				break
			}
			k := strings.IndexByte(rest[n:], '\n')
			if k < 0 {
				break
			}
			n += k + 1
		}
	}
	return o, e + s.prefixLine(line) + "Syntax error: " + msg + "\n", 2
}

// skipDollar skips $name, ${...}, $(...) and $((...)) starting at the $.
func skipDollar(src string, i int) (int, error) {
	if i+1 >= len(src) {
		return i + 1, nil
	}
	if src[i+1] == '(' && (i+2 >= len(src) || src[i+2] != '(') {
		return skipCmdSubst(src, i)
	}
	open, close := byte(0), byte(0)
	switch src[i+1] {
	case '(':
		open, close = '(', ')'
	case '{':
		open, close = '{', '}'
	default:
		return i + 1, nil
	}
	depth := 0
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			j++
		case '\'':
			if open == '(' {
				k := strings.IndexByte(src[j+1:], '\'')
				if k < 0 {
					return 0, fmt.Errorf("Unterminated quoted string")
				}
				j += k + 1
			}
		case '"':
			k, err := skipDouble(src, j+1)
			if err != nil {
				return 0, err
			}
			j = k - 1
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return j + 1, nil
			}
		}
	}
	return 0, fmt.Errorf("end of file unexpected (expecting \"%c\")", close)
}

// ---- parsing ----

type redir struct {
	fd     int
	op     string
	target string
	body   *string // heredocs
}

type simple struct {
	words  []string
	redirs []redir
	comp   *compound // a for loop or if statement in place of a command
}

func (c *simple) empty() bool { return len(c.words) == 0 && len(c.redirs) == 0 && c.comp == nil }

// compound is `for name [in words]; do body; done`, `if cond; then body; [elif cond; then body;]... [else body;] fi`,
// `while|until cond; do body; done`, `case word in pat[|pat]) body;; ... esac` or `( list )`.
// Bodies and conditions are kept as source and run as scripts.
type compound struct {
	kind   string   // for | if | while | until | case | sub | { | func
	name   string   // for: the variable; case: the raw word
	words  []string // for: raw words after in
	in     bool     // for: has an in list (else "$@")
	conds  []string // if, while, until: conditions; case: each arm's raw patterns joined by NUL
	bodies []string // for: one body; if: one per condition, plus else
	src    string   // the whole statement, the unit for the model if its words are not covered
	// The line of the parsed source each condition's and body's text starts on, for bash -c's errors.
	condLn, bodyLn []int
}

// condLine is the line of the parsed source condition i starts on, 0 if not known.
func (c *compound) condLine(i int) int {
	if i < len(c.condLn) {
		return c.condLn[i]
	}
	return 0
}

// bodyLine is the line of the parsed source body i starts on, 0 if not known.
func (c *compound) bodyLine(i int) int {
	if i < len(c.bodyLn) {
		return c.bodyLn[i]
	}
	return 0
}

// lineCounter gives the line of src at a byte offset, counting on from the last offset asked.
func lineCounter(src string) func(p int) int {
	at, n := 0, 1
	return func(p int) int {
		if p < at {
			at, n = 0, 1
		}
		n += strings.Count(src[at:p], "\n")
		at = p
		return n
	}
}

type item struct {
	pipe []simple
	op   string // what follows: ; & && ||
	nl   bool   // the last item on its line
	line int    // the line of the source it starts on, for bash -c's errors
}

var keywords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "for": true, "while": true,
	"until": true, "do": true, "done": true, "case": true, "esac": true, "function": true, "select": true, "{": true, "}": true,
	"[[": true, "!": true}

func parse(src string, toks []token, bash bool) ([]item, error) {
	var items []item
	var pipe []simple
	var cur simple
	lineAt := lineCounter(src)
	start, ln, lnAt := -1, 1, 0 // where the item starts, and the line counted up to lnAt
	lineOf := func() int {
		if start > lnAt {
			ln += strings.Count(src[lnAt:start], "\n")
			lnAt = start
		}
		return ln
	}
	endCmd := func() error {
		if cur.empty() {
			return fmt.Errorf("\"%s\" unexpected", "|")
		}
		pipe = append(pipe, cur)
		cur = simple{}
		return nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if start < 0 && t.op != "\n" {
			start = t.pos
		}
		switch t.op {
		case "":
			if cur.comp != nil {
				return nil, fmt.Errorf("word unexpected")
			}
			if len(cur.words) == 0 && (t.word == "for" || t.word == "select" && bash || t.word == "if" || t.word == "while" || t.word == "until" || t.word == "case" || t.word == "{") {
				comp, j, err := parseCompound(src, toks, i)
				if err != nil {
					return nil, err
				}
				cur.comp, i = comp, j
				continue
			}
			if t.word == "function" && cur.empty() && i+1 < len(toks) && toks[i+1].op == "" && validName(toks[i+1].word) { // bash's function NAME [()] BODY
				k := i + 2
				if k+1 < len(toks) && toks[k].op == "(" && toks[k+1].op == ")" {
					k += 2
				}
				body, at, j, err := funcBody(src, toks, k)
				if err != nil {
					return nil, err
				}
				cur.comp = &compound{kind: "func", name: toks[i+1].word, bodies: []string{body}, src: src[t.pos:toks[j].end], bodyLn: []int{lineAt(at)}}
				i = j
				continue
			}
			if len(cur.words) == 0 && keywords[t.word] {
				return nil, errUnc{}
			}
			cur.words = append(cur.words, t.word)
		case "(":
			if len(cur.words) == 1 && cur.comp == nil && len(cur.redirs) == 0 && validName(cur.words[0]) && i+2 < len(toks) && toks[i+1].op == ")" {
				body, at, j, err := funcBody(src, toks, i+2)
				if err != nil {
					return nil, err
				}
				cur.comp = &compound{kind: "func", name: cur.words[0], bodies: []string{body}, src: src[toks[i-1].pos:toks[j].end], bodyLn: []int{lineAt(at)}}
				cur.words, i = nil, j
				continue
			}
			if !cur.empty() {
				if bash { // an array, a process substitution: the model's
					return nil, errUnc{}
				}
				return nil, fmt.Errorf("\"(\" unexpected")
			}
			d, end := 0, -1
			for k := i; k < len(toks) && end < 0; k++ {
				switch toks[k].op {
				case "(":
					d++
				case ")":
					if d--; d == 0 {
						end = k
					}
				}
			}
			if end < 0 {
				return nil, fmt.Errorf("end of file unexpected (expecting \")\")")
			}
			cur.comp = &compound{kind: "sub", bodies: []string{src[t.end:toks[end].pos]}, src: src[t.pos:toks[end].end], bodyLn: []int{lineAt(t.end)}}
			i = end
		case ")", ";;", "<&", "<>":
			return nil, errUnc{}
		case "|":
			if err := endCmd(); err != nil {
				return nil, err
			}
		case ";", "&", "&&", "||", "\n":
			op := t.op
			if op == "\n" {
				op = ";"
			}
			if cur.empty() && len(pipe) == 0 {
				if t.op == "\n" {
					continue // blank line
				}
				return nil, fmt.Errorf("\"%s\" unexpected", t.op)
			}
			if err := endCmd(); err != nil {
				return nil, err
			}
			items = append(items, item{pipe: pipe, op: op, nl: t.op == "\n", line: lineOf()})
			pipe, start = nil, -1
		default: // redirection
			if i+1 >= len(toks) || toks[i+1].op != "" {
				return nil, fmt.Errorf("redirection unexpected")
			}
			fd := t.fd
			if fd < 0 {
				fd = 1
				if strings.HasPrefix(t.op, "<") {
					fd = 0
				}
			}
			cur.redirs = append(cur.redirs, redir{fd, t.op, toks[i+1].word, toks[i+1].body})
			i++
		}
	}
	if !cur.empty() {
		pipe = append(pipe, cur)
	} else if len(pipe) > 0 {
		return nil, fmt.Errorf("end of file unexpected")
	}
	if len(pipe) > 0 {
		items = append(items, item{pipe: pipe, op: ";", nl: true, line: lineOf()})
	}
	return items, nil
}

// cmdPos reports whether toks[k] is where a command (or a reserved word) may start.
func cmdPos(toks []token, k int) bool {
	if k == 0 {
		return true
	}
	p := toks[k-1]
	if k >= 2 && toks[k-2].op == "" && toks[k-2].word == "function" && p.op == "" { // function NAME {
		return true
	}
	switch p.op {
	case ";", "\n", "&", "&&", "||", "|", "(", ")", ";;":
		return true
	case "":
		switch p.word {
		case "then", "do", "else", "elif", "if", "while", "until", "!", "{":
			return true
		}
	}
	return false
}

// funcBody reads a function's body from token k on: a { } group's inside, or a whole if, loop,
// case or ( subshell ), which then runs as the body. It returns the body, the offset in src it
// starts at, and its last token.
func funcBody(src string, toks []token, k int) (string, int, int, error) {
	for k < len(toks) && toks[k].op == "\n" {
		k++
	}
	if k >= len(toks) {
		return "", 0, 0, fmt.Errorf("end of file unexpected")
	}
	if toks[k].op == "(" {
		d := 0
		for j := k; j < len(toks); j++ {
			switch toks[j].op {
			case "(":
				d++
			case ")":
				if d--; d == 0 {
					return src[toks[k].pos:toks[j].end], toks[k].pos, j, nil
				}
			}
		}
		return "", 0, 0, fmt.Errorf("end of file unexpected (expecting \")\")")
	}
	switch w := toks[k].word; {
	case toks[k].op != "":
		return "", 0, 0, errUnc{}
	case w == "{" || w == "if" || w == "while" || w == "until" || w == "for" || w == "select" || w == "case":
		g, j, err := parseCompound(src, toks, k)
		if err != nil {
			return "", 0, 0, err
		}
		if w == "{" {
			return g.bodies[0], toks[k].end, j, nil
		}
		return g.src, toks[k].pos, j, nil
	}
	return "", 0, 0, errUnc{}
}

// parseCompound reads the for loop or if statement starting at toks[i]; it returns the index of
// its closing done or fi. Other compound commands inside it are found when its body is run.
func parseCompound(src string, toks []token, i int) (*compound, int, error) {
	kw := toks[i].word
	depth := 0
	var marks []int // reserved words of this statement at its own depth
	end := -1
	for k := i; k < len(toks) && end < 0; k++ {
		t := toks[k]
		if t.op != "" || !cmdPos(toks, k) {
			continue
		}
		switch t.word {
		case "for", "select", "while", "until", "if", "case", "{":
			depth++
		case "done", "fi", "esac", "}":
			if depth == 1 {
				marks, end = append(marks, k), k
			}
			depth--
		case "do", "then", "elif", "else":
			if depth == 1 {
				marks = append(marks, k)
			}
		}
	}
	if end < 0 {
		return nil, 0, fmt.Errorf("end of file unexpected (expecting \"%s\")", map[string]string{"for": "done", "select": "done", "if": "fi", "while": "done", "until": "done", "case": "esac", "{": "}"}[kw])
	}
	body := func(a, b int) string { return src[toks[a].end:toks[b].pos] }
	lines := lineCounter(src)
	lineAt := func(a int) int { return lines(toks[a].end) } // where body(a, b) starts
	c := &compound{kind: kw, src: src[toks[i].pos:toks[end].end]}
	if kw == "{" { // a group: runs in this shell, unlike ( subshell )
		if len(marks) != 1 || toks[end].word != "}" {
			return nil, 0, fmt.Errorf("\"%s\" unexpected", toks[marks[0]].word)
		}
		if c.bodies = []string{body(i, end)}; strings.Trim(c.bodies[0], " \t\n;") == "" {
			return nil, 0, fmt.Errorf("\"}\" unexpected")
		}
		c.bodyLn = []int{lineAt(i)}
		return c, end, nil
	}
	if kw == "for" || kw == "select" {
		if i+1 >= end || toks[i+1].op != "" || !validName(toks[i+1].word) || len(marks) != 2 || toks[marks[0]].word != "do" || toks[end].word != "done" {
			return nil, 0, fmt.Errorf("Bad for loop variable")
		}
		c.name = toks[i+1].word
		k := i + 2
		if k < marks[0] && toks[k].word == "in" && toks[k].op == "" {
			c.in = true
			for k++; k < marks[0] && toks[k].op == ""; k++ {
				c.words = append(c.words, toks[k].word)
			}
		}
		for ; k < marks[0]; k++ { // only separators may stand between the list and do
			if toks[k].op != ";" && toks[k].op != "\n" {
				return nil, 0, fmt.Errorf("\"%s\" unexpected", toks[k].word+toks[k].op)
			}
		}
		c.bodies, c.bodyLn = []string{body(marks[0], end)}, []int{lineAt(marks[0])}
		return c, end, nil
	}
	if kw == "while" || kw == "until" {
		if len(marks) != 2 || toks[marks[0]].word != "do" || toks[end].word != "done" {
			return nil, 0, fmt.Errorf("\"%s\" unexpected", toks[marks[0]].word)
		}
		c.conds, c.bodies = []string{body(i, marks[0])}, []string{body(marks[0], end)}
		c.condLn, c.bodyLn = []int{lineAt(i)}, []int{lineAt(marks[0])}
		if strings.Trim(c.conds[0], " \t\n;") == "" {
			return nil, 0, fmt.Errorf("\"do\" unexpected")
		}
		return c, end, nil
	}
	if kw == "case" {
		if i+2 >= end || toks[i+1].op != "" || toks[i+2].word != "in" || toks[end].word != "esac" {
			return nil, 0, fmt.Errorf("expecting \"in\"")
		}
		c.name = toks[i+1].word
		for k := i + 3; k < end; {
			if toks[k].op == ";" || toks[k].op == "\n" || toks[k].op == ";;" {
				k++
				continue
			}
			if toks[k].op == "(" {
				k++
			}
			var pats []string
			for ; k < end && toks[k].op != ")"; k++ {
				switch {
				case toks[k].op == "":
					pats = append(pats, toks[k].word)
				case toks[k].op != "|":
					return nil, 0, fmt.Errorf("\"%s\" unexpected", toks[k].op)
				}
			}
			if k >= end || len(pats) == 0 {
				return nil, 0, fmt.Errorf("\")\" expected")
			}
			start, d := k, 0
			for k++; k < end; k++ {
				t := toks[k]
				if t.op == ";;" && d == 0 {
					break
				}
				if t.op == "" && cmdPos(toks, k) {
					switch t.word {
					case "for", "select", "while", "until", "if", "case", "{":
						d++
					case "done", "fi", "esac", "}":
						d--
					}
				}
			}
			c.conds = append(c.conds, strings.Join(pats, "\x00"))
			c.bodies = append(c.bodies, src[toks[start].end:toks[min(k, end)].pos])
			c.bodyLn = append(c.bodyLn, lineAt(start))
		}
		return c, end, nil
	}
	// if: marks alternate then, (elif, then)..., [else], fi
	prev, want := i, "then"
	for _, m := range marks {
		w := toks[m].word
		switch {
		case w == "then" && want == "then":
			c.conds, c.condLn = append(c.conds, body(prev, m)), append(c.condLn, lineAt(prev))
			want = "body"
		case (w == "elif" || w == "else" || w == "fi") && want == "body":
			c.bodies, c.bodyLn = append(c.bodies, body(prev, m)), append(c.bodyLn, lineAt(prev))
			want = map[string]string{"elif": "then", "else": "else", "fi": "end"}[w]
		case w == "fi" && want == "else":
			c.bodies, c.bodyLn = append(c.bodies, body(prev, m)), append(c.bodyLn, lineAt(prev))
			want = "end"
		default:
			return nil, 0, fmt.Errorf("\"%s\" unexpected", w)
		}
		prev = m
	}
	if want != "end" || toks[end].word != "fi" {
		return nil, 0, fmt.Errorf("\"fi\" unexpected")
	}
	return c, end, nil
}

// compound runs a for, while, until, if, case, ( subshell ) or { group }; its output goes through the command's redirections.
func (s *sh) compound(c *compound, stdin string) (string, string) {
	s.depth++
	defer func(ln int) { s.depth--; s.lineno = ln }(s.lineno)
	var o, e strings.Builder
	run := func(src string, line int) {
		s.bodyAt(line)
		po, pe, _ := s.script(src, stdin)
		o.WriteString(po)
		e.WriteString(pe)
		stdin = "" // the first command to read stdin takes it
	}
	switch c.kind {
	case "{":
		run(c.bodies[0], c.bodyLine(0))
		return o.String(), e.String()
	case "func":
		if s.funcs == nil {
			s.funcs = map[string]string{}
		}
		s.funcs[c.name], s.last = c.bodies[0], 0
		if s.funcLn == nil {
			s.funcLn = map[string]int{}
		}
		s.funcLn[c.name] = 0
		if s.lnBase > 0 && c.bodyLine(0) > 0 {
			s.funcLn[c.name] = s.lnBase + c.bodyLine(0) - 1
		}
		return "", ""
	case "sub": // a subshell: its directory, variables, functions and exit stay inside
		env, cwd, funcs, funcLn := maps.Clone(s.env), s.cwd, maps.Clone(s.funcs), maps.Clone(s.funcLn)
		run(c.bodies[0], c.bodyLine(0))
		s.env, s.cwd, s.funcs, s.funcLn, s.exited = env, cwd, funcs, funcLn, false
		return o.String(), e.String()
	case "while", "until":
		s.loops++
		defer func() { s.loops-- }()
		last, in := 0, stdin
		for !s.exited && o.Len() <= maxOut {
			if s.spent() { // each round counts, even an empty one
				break
			}
			// The condition reads the loop's input: read takes a line, anything else all of it.
			// shortcut: the body reads nothing of it (while read l; do cat; done gets no lines in cat); share it if bots rely on that.
			stdin, s.took = in, len(in)
			run(c.conds[0], c.condLine(0))
			in = in[min(s.took, len(in)):]
			if s.exited || s.brk || s.cont {
				s.loopEnd()
				break
			}
			if (s.last == 0) != (c.kind == "while") {
				break
			}
			run(c.bodies[0], c.bodyLine(0))
			last = s.last
			if s.loopEnd() {
				break
			}
		}
		s.last = last
		if o.Len() > maxOut || s.steps >= spentAll { // a loop that never ends: the request hangs until it times out
			s.out.Sleep += 130
		}
		return o.String(), e.String()
	case "case":
		word := strings.Join(s.expand(c.name), " ")
		s.last = 0
		for i, pats := range c.conds {
			for _, p := range strings.Split(pats, "\x00") {
				if caseMatch(s, p, word) {
					run(c.bodies[i], c.bodyLine(i))
					return o.String(), e.String()
				}
			}
		}
		return o.String(), e.String()
	}
	if c.kind == "select" {
		return s.selectLoop(c, stdin)
	}
	if c.kind == "for" {
		s.loops++
		defer func() { s.loops-- }()
		var items []string // "$@": the arguments after $0
		if len(s.args) > 1 {
			items = s.args[1:]
		}
		if c.in {
			items = nil
			for _, w := range c.words {
				items = append(items, s.expand(w)...)
			}
		}
		s.last = 0
		for _, v := range items {
			if s.exited || o.Len() > maxOut || s.spent() {
				break
			}
			s.env[c.name] = v
			run(c.bodies[0], c.bodyLine(0))
			if s.loopEnd() {
				break
			}
		}
		return o.String(), e.String()
	}
	for i, cond := range c.conds {
		run(cond, c.condLine(i))
		if s.exited {
			return o.String(), e.String()
		}
		if s.last == 0 {
			run(c.bodies[i], c.bodyLine(i))
			return o.String(), e.String()
		}
	}
	s.last = 0
	if len(c.bodies) > len(c.conds) {
		run(c.bodies[len(c.conds)], c.bodyLine(len(c.conds)))
	}
	return o.String(), e.String()
}

// bodyAt makes the next script a body that starts on line (of the running script's source), so
// bash -c's errors and $LINENO in it name the line of the string they are on.
func (s *sh) bodyAt(line int) {
	if s.lnBase > 0 && line > 0 {
		s.ln = s.lnBase + line - 1
	}
}

// ---- expansion ----

// expand turns a raw word into fields: quotes removed, parameters and command substitutions
// expanded, unquoted results split on blanks, and unquoted globs matched against the files.
func (s *sh) expand(w string) []string {
	var fields []string
	var cur strings.Builder
	have, glob := false, false
	emit := func() {
		if !have {
			return
		}
		f := cur.String()
		if glob {
			if m := s.glob(f); len(m) > 0 {
				fields = append(fields, m...)
				cur.Reset()
				have, glob = false, false
				return
			}
		}
		fields = append(fields, f)
		cur.Reset()
		have, glob = false, false
	}
	// splitAdd adds unquoted expansion text, breaking fields on blanks.
	splitAdd := func(v string) {
		for i, part := range strings.FieldsFunc(" "+v+" ", func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
			if i > 0 || (len(v) > 0 && strings.ContainsRune(" \t\n", rune(v[0]))) {
				emit()
			}
			cur.WriteString(part)
			have = true
		}
		if len(v) > 0 && strings.ContainsRune(" \t\n", rune(v[len(v)-1])) {
			emit()
		}
	}
	if strings.HasPrefix(w, "~") {
		rest := w[1:]
		if rest == "" || rest[0] == '/' {
			w = s.env["HOME"] + rest
		}
	}
	for i := 0; i < len(w); {
		c := w[i]
		switch c {
		case '\\':
			if i+1 < len(w) {
				cur.WriteByte(w[i+1])
			}
			have = true
			i += 2
		case '\'':
			j := strings.IndexByte(w[i+1:], '\'')
			if j < 0 { // the lexer's ${...} and $$ rules can leave a lone quote ("$${'}"): keep it literal
				j = len(w) - i - 1
			}
			cur.WriteString(w[i+1 : i+1+j])
			have = true
			i += j + 2
		case '"':
			j, err := skipDouble(w, i+1)
			if err != nil || j <= i+1 {
				j = len(w) + 1
			}
			// "$@" is one field per argument, and none for no arguments.
			// shortcut: only a "$@" or "${@}" alone in its quotes; split "x$@y" too if scripts use it.
			if in := w[i+1 : j-1]; in == "$@" || in == "${@}" {
				for k, a := range s.args[min(1, len(s.args)):] {
					if k > 0 {
						emit()
					}
					cur.WriteString(a)
					have = true
				}
				i = j
				continue
			}
			cur.WriteString(s.expandQuoted(w[i+1 : j-1]))
			have = true
			i = j
		case '$', '`':
			if c == '$' && i+1 < len(w) && w[i+1] == '\'' && s.name == "bash" {
				v, n := ansiC(w[i+2:])
				cur.WriteString(v)
				have = true
				i += n + 2
				continue
			}
			v, n := s.dollar(w, i)
			if n == 1 && c == '$' {
				cur.WriteByte('$')
				have = true
			} else {
				splitAdd(v)
			}
			i += n
		case '*', '?', '[':
			glob = true
			cur.WriteByte(c)
			have = true
			i++
		default:
			cur.WriteByte(c)
			have = true
			i++
		}
	}
	emit()
	return fields
}

// expandQuoted expands the inside of "...": parameters and substitutions, no splitting or globs.
func (s *sh) expandQuoted(w string) string {
	var b strings.Builder
	for i := 0; i < len(w); {
		switch c := w[i]; {
		case c == '\\' && i+1 < len(w) && strings.ContainsRune("$`\"\\\n", rune(w[i+1])):
			b.WriteByte(w[i+1])
			i += 2
		case c == '$' || c == '`':
			v, n := s.dollar(w, i)
			if n == 1 && c == '$' {
				b.WriteByte('$')
			} else {
				b.WriteString(v)
			}
			i += n
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// dollar expands the $-form or backtick at w[i] and says how many bytes it took.
func (s *sh) dollar(w string, i int) (string, int) {
	if w[i] == '`' {
		j, err := skipBacktick(w, i+1)
		if err != nil {
			return "", len(w) - i
		}
		return s.subst(strings.ReplaceAll(w[i+1:j-1], "\\`", "`")), j - i
	}
	if i+1 >= len(w) {
		return "", 1
	}
	switch c := w[i+1]; {
	case c == '(':
		j, err := skipDollar(w, i)
		if err != nil {
			return "", len(w) - i
		}
		if strings.HasPrefix(w[i:], "$((") && strings.HasSuffix(w[:j], "))") {
			v, msg := arith(s.expandQuoted(w[i+3:j-2]), s.param, func(n, val string) { s.env[n] = val }, s.name == "bash")
			if msg != "" {
				panic(errArith(msg))
			}
			return strconv.FormatInt(v, 10), j - i
		}
		return s.subst(w[i+2 : j-1]), j - i
	case c == '{':
		j, err := skipDollar(w, i)
		if err != nil {
			return "", len(w) - i
		}
		body := w[i+2 : j-1]
		if name, def, ok := strings.Cut(body, ":-"); ok && validName(name) {
			if v := s.param(name); v != "" {
				return v, j - i
			}
			return s.expandQuoted(def), j - i
		}
		if !validName(body) && !isDigits(body) && body != "#" && body != "?" {
			panic(errUncovered{})
		}
		return s.param(body), j - i
	case strings.ContainsRune("?$#@*!-0123456789", rune(c)):
		return s.param(string(c)), 2
	case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		j := i + 1
		for j < len(w) && (w[j] == '_' || w[j] >= 'a' && w[j] <= 'z' || w[j] >= 'A' && w[j] <= 'Z' || w[j] >= '0' && w[j] <= '9') {
			j++
		}
		return s.param(w[i+1 : j]), j - i
	}
	return "", 1
}

// arith evaluates shell arithmetic as dash does: numbers (0x.., 0..) and variable names (unset or
// non-numeric is 0), unary ! ~ - +, * / %, + -, << >>, comparisons, & ^ |, && ||, ?:, and assignments
// (= += -= *= /= %= <<= >>= &= ^= |=). bash adds ** , ++ --, and the comma. errMsg is the shell's
// complaint when the expression is bad.
func arith(e string, param func(string) string, set func(name, val string), bash bool) (v int64, errMsg string) {
	p := &arithP{s: e, param: param, set: set, bash: bash}
	v = p.comma()
	if p.space(); p.err == "" && p.i < len(p.s) {
		p.fail("expecting EOF", "syntax error in expression")
	}
	if p.err != "" {
		if bash {
			return 0, fmt.Sprintf("%s: %s (error token is \"%s\")", strings.TrimSpace(e), p.err, p.tok)
		}
		return 0, fmt.Sprintf("arithmetic expression: %s: \"%s\"", p.err, strings.TrimSpace(e))
	}
	return v, ""
}

type arithP struct {
	s        string
	i        int
	err, tok string
	depth    int
	noeval   int // inside the branch && || ?: skips: no assignments, no division errors
	bash     bool
	param    func(string) string
	set      func(name, val string)
}

// fail records the first error, in dash's words or bash's.
func (p *arithP) fail(dash, bash string) {
	if p.err == "" {
		p.err, p.tok = dash, strings.TrimSpace(p.s[min(p.i, len(p.s)):])
		if p.bash {
			p.err = bash
		}
	}
	p.i = len(p.s)
}

func (p *arithP) space() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n') {
		p.i++
	}
}

// op eats o when it is next and not the start of a longer operator in excl.
func (p *arithP) op(o string, excl ...string) bool {
	p.space()
	rest := p.s[p.i:]
	if !strings.HasPrefix(rest, o) {
		return false
	}
	for _, x := range excl {
		if strings.HasPrefix(rest, x) {
			return false
		}
	}
	p.i += len(o)
	return true
}

func (p *arithP) comma() int64 {
	v := p.assign()
	for p.bash && p.err == "" && p.op(",") {
		v = p.assign()
	}
	return v
}

var arithAssign = []string{"<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "="}

func (p *arithP) assign() int64 {
	if p.depth++; p.depth > 64 {
		p.fail("expecting primary", "expression recursion level exceeded")
		return 0
	}
	defer func() { p.depth-- }()
	p.space()
	start := p.i // read before name() moves it
	name := p.name()
	if name != "" {
		p.space()
		for _, a := range arithAssign {
			if strings.HasPrefix(p.s[p.i:], a) && !strings.HasPrefix(p.s[p.i:], "==") {
				p.i += len(a)
				r := p.assign()
				v := r
				if a != "=" {
					v = p.binary(a[:len(a)-1], p.lookup(name), r)
				}
				if p.noeval == 0 && p.err == "" {
					p.set(name, strconv.FormatInt(v, 10))
				}
				return v
			}
		}
	}
	p.i = start
	return p.ternary()
}

func (p *arithP) ternary() int64 {
	c := p.binLevel(0)
	if !p.op("?") {
		return c
	}
	if c == 0 {
		p.noeval++
	}
	a := p.assign()
	if c == 0 {
		p.noeval--
	}
	if !p.op(":") {
		p.fail("expecting ':'", "`:' expected for conditional expression")
		return 0
	}
	if c != 0 {
		p.noeval++
	}
	b := p.ternary()
	if c != 0 {
		p.noeval--
		return a
	}
	return b
}

// arithLevels are the binary operators from loosest to tightest, each with longer operators it must not eat.
var arithLevels = [][][]string{
	{{"||"}}, {{"&&"}}, {{"|", "||", "|="}}, {{"^", "^="}}, {{"&", "&&", "&="}},
	{{"==", "==="}, {"!=", "!=="}}, {{"<=", "<<"}, {">=", ">>"}, {"<", "<<", "<="}, {">", ">>", ">="}},
	{{"<<", "<<="}, {">>", ">>="}}, {{"+", "++", "+="}, {"-", "--", "-="}}, {{"*", "*=", "**"}, {"/", "/="}, {"%", "%="}},
}

func (p *arithP) binLevel(n int) int64 {
	if n == len(arithLevels) {
		return p.pow()
	}
	v := p.binLevel(n + 1)
	for p.err == "" {
		var o string
		for _, cand := range arithLevels[n] {
			excl := cand[1:]
			if !p.bash { // dash reads ++ as two +
				excl = slices.DeleteFunc(slices.Clone(excl), func(x string) bool { return x == "++" || x == "--" })
			}
			if p.op(cand[0], excl...) {
				o = cand[0]
				break
			}
		}
		if o == "" {
			return v
		}
		skip := o == "&&" && v == 0 || o == "||" && v != 0
		if skip {
			p.noeval++
		}
		r := p.binLevel(n + 1)
		if skip {
			p.noeval--
		}
		v = p.binary(o, v, r)
	}
	return v
}

func (p *arithP) binary(o string, l, r int64) int64 {
	b := func(x bool) int64 {
		if x {
			return 1
		}
		return 0
	}
	switch o {
	case "||":
		return b(l != 0 || r != 0)
	case "&&":
		return b(l != 0 && r != 0)
	case "|":
		return l | r
	case "^":
		return l ^ r
	case "&":
		return l & r
	case "==":
		return b(l == r)
	case "!=":
		return b(l != r)
	case "<":
		return b(l < r)
	case "<=":
		return b(l <= r)
	case ">":
		return b(l > r)
	case ">=":
		return b(l >= r)
	case "<<":
		return l << (uint64(r) & 63)
	case ">>":
		return l >> (uint64(r) & 63)
	case "+":
		return l + r
	case "-":
		return l - r
	case "*":
		return l * r
	case "/", "%":
		if r == 0 {
			if p.noeval == 0 {
				p.fail("division by zero", "division by 0")
				p.tok = "0" // bash names the zero divisor
			}
			return 0
		}
		if o == "/" {
			return l / r
		}
		return l % r
	case "**":
		if r < 0 {
			p.fail("", "exponent less than 0")
			return 0
		}
		v := int64(1)
		for ; r > 0 && v != 0; r-- {
			v *= l
		}
		return v
	}
	return 0
}

func (p *arithP) pow() int64 {
	v := p.unary()
	if p.bash && p.op("**") {
		return p.binary("**", v, p.pow()) // right-associative
	}
	return v
}

func (p *arithP) unary() int64 {
	switch {
	case p.bash && (p.op("++") || p.op("--")): // bash's pre-increment
		inc := map[byte]int64{'+': 1, '-': -1}[p.s[p.i-1]]
		p.space()
		name := p.name()
		if name == "" {
			p.fail("", "syntax error: operand expected")
			return 0
		}
		v := p.lookup(name) + inc
		if p.noeval == 0 {
			p.set(name, strconv.FormatInt(v, 10))
		}
		return v
	case p.op("!"):
		if p.unary() == 0 {
			return 1
		}
		return 0
	case p.op("~"):
		return ^p.unary()
	case !p.bash && p.op("-", "-=") || p.op("-", "--", "-="): // dash reads -- as two -
		return -p.unary()
	case !p.bash && p.op("+", "+=") || p.op("+", "++", "+="):
		return p.unary()
	case p.op("("):
		v := p.comma()
		if !p.op(")") {
			p.fail("expecting ')'", "missing `)'")
		}
		return v
	}
	p.space()
	if name := p.name(); name != "" {
		v := p.lookup(name)
		if p.bash && (p.op("++") || p.op("--")) { // post-increment
			if p.noeval == 0 {
				p.set(name, strconv.FormatInt(v+map[byte]int64{'+': 1, '-': -1}[p.s[p.i-1]], 10))
			}
		}
		return v
	}
	j := p.i
	for j < len(p.s) && (p.s[j] >= '0' && p.s[j] <= '9' || p.s[j] >= 'a' && p.s[j] <= 'z' || p.s[j] >= 'A' && p.s[j] <= 'Z' || p.s[j] == '_') {
		j++
	}
	w := p.s[p.i:j]
	if w == "" {
		p.fail("expecting primary", "syntax error: operand expected")
		return 0
	}
	v, err := strconv.ParseInt(w, 0, 64)
	if err != nil {
		p.fail("expecting primary", "value too great for base")
		return 0
	}
	p.i = j
	return v
}

// name reads a variable name at the cursor, "" if none is there.
func (p *arithP) name() string {
	j := p.i
	for j < len(p.s) && (p.s[j] == '_' || p.s[j] >= 'a' && p.s[j] <= 'z' || p.s[j] >= 'A' && p.s[j] <= 'Z' || j > p.i && p.s[j] >= '0' && p.s[j] <= '9') {
		j++
	}
	n := p.s[p.i:j]
	p.i = j
	return n
}

// lookup is a variable's value: unset, empty or non-numeric is 0, as in dash.
func (p *arithP) lookup(name string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(p.param(name)), 0, 64)
	if err != nil {
		return 0
	}
	return v
}

func validName(n string) bool {
	if n == "" || n[0] >= '0' && n[0] <= '9' {
		return false
	}
	for _, c := range n {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (s *sh) param(n string) string {
	switch n {
	case "?":
		return strconv.Itoa(s.last)
	case "$":
		return strconv.Itoa(s.pid())
	case "#":
		return strconv.Itoa(max(0, len(s.args)-1))
	case "@", "*":
		if len(s.args) > 1 {
			return strings.Join(s.args[1:], " ")
		}
		return ""
	case "0":
		return s.name
	case "!":
		if s.lastBg > 0 {
			return strconv.Itoa(s.lastBg)
		}
		return ""
	case "-":
		return s.flagsVar()
	}
	if isDigits(n) {
		k, _ := strconv.Atoi(n)
		if k < len(s.args) {
			return s.args[k]
		}
		return ""
	}
	if v, ok := s.env[n]; ok {
		return v
	}
	return s.shellVar(n)
}

// flagsVar is $-: an interactive login's (himBHs), bash reading commands from ssh with no terminal
// (hBs), bash -c's (hBc), a bash script's (hB); dash's -c sets none it shows.
func (s *sh) flagsVar() string {
	switch {
	case s.name != "bash":
		return ""
	case s.login && s.h.live != nil:
		return "himBHs"
	case s.login:
		return "hBs"
	case s.cflag:
		return "hBc"
	}
	return "hB"
}

// shellVar is a variable the shell sets for itself and does not export, so env does not list it.
func (s *sh) shellVar(n string) string {
	switch n {
	case "IFS":
		return " \t\n"
	case "OPTIND":
		return "1"
	case "PPID":
		return strconv.Itoa(s.shellProc().PPID)
	case "PS2":
		return "> "
	case "PS4":
		return "+ "
	}
	if s.name != "bash" {
		return ""
	}
	interactive := s.login && s.h.live != nil
	uid := 0
	if u := s.h.user(s.h.User); u != nil {
		uid = u.UID
	}
	born := s.born
	if born.IsZero() {
		born = s.start
	}
	switch n {
	case "HOSTNAME":
		return s.h.Hostname
	case "UID", "EUID":
		return strconv.Itoa(uid)
	case "BASHPID":
		return strconv.Itoa(s.pid())
	case "SHLVL":
		return "1"
	case "BASH_VERSION":
		return "5.1.16(1)-release"
	case "BASH_VERSINFO":
		return "5"
	case "BASH":
		if p, ok := s.lookPath("bash"); ok { // bash looks its name up on PATH: /usr/bin comes first on Ubuntu's
			return p
		}
		return "/usr/bin/bash"
	case "HOSTTYPE":
		return "x86_64"
	case "OSTYPE":
		return "linux-gnu"
	case "MACHTYPE":
		return "x86_64-pc-linux-gnu"
	case "RANDOM":
		return strconv.Itoa(rand.IntN(32768))
	case "SECONDS":
		return strconv.Itoa(int(s.now().Sub(born).Seconds()))
	case "LINENO":
		return strconv.Itoa(max(1, s.lineno))
	case "EPOCHSECONDS":
		return strconv.FormatInt(s.now().Unix(), 10)
	case "EPOCHREALTIME":
		t := s.now()
		return fmt.Sprintf("%d.%06d", t.Unix(), t.Nanosecond()/1000)
	case "BASH_SUBSHELL":
		return "0"
	case "SHELLOPTS":
		if interactive {
			return "braceexpand:emacs:hashall:histexpand:history:interactive-comments:monitor"
		}
		return "braceexpand:hashall:interactive-comments"
	}
	if interactive { // set by ~/.bashrc and by bash for an interactive shell
		switch n {
		case "HISTFILE":
			return s.env["HOME"] + "/.bash_history"
		case "HISTSIZE":
			return "1000"
		case "HISTFILESIZE":
			return "2000"
		case "HISTCONTROL":
			return "ignoreboth"
		}
	}
	return ""
}

// shellProc is the shell as ps and /proc show it: a terminal login's -bash, ssh's command's
// bash -c under the session's sshd (or the program it ran in place of itself), else the sh -c a
// web shell runs.
func (s *sh) shellProc() Proc {
	if live := s.h.sessProcs(); live != nil {
		return live[len(live)-1]
	}
	if c := s.conn; c != nil && c.line != "" {
		cmd := "bash -c " + c.line
		if s.execd != nil {
			cmd = strings.Join(s.execd, " ")
		}
		return Proc{s.pid(), max(1, c.notty), s.h.User, cmd}
	}
	return Proc{s.pid(), 1, s.h.User, "sh -c -"}
}

// clocked reports whether what the line starts takes its pids from the host's pid clock, after the
// shell's own: a terminal login's line, or ssh's command.
func (s *sh) clocked() bool {
	return s.h.live != nil || s.conn != nil && s.conn.line != ""
}

// bash 5.1 (jammy's) does not fork for the last command of a bash -c string (ONESHOT in
// evalstring.c: should_suppress_fork, and optimize_fork for a list): it execs the program, which
// takes the shell's pid and parent, so ps, pgrep, top and /proc/$$ show the program, not bash -c.

// oneshot reports whether src is the whole string of a bash -c that runs as the process at $$: ssh's
// command, or a bash -c that it ran in place of itself (cstr).
func (s *sh) oneshot(src string) bool {
	own := s.cstr != "" && src == s.cstr
	s.cstr = ""
	top := s.depth == 0 && s.conn != nil && s.conn.line != "" && src == s.conn.line && s.h.live == nil
	return s.name == "bash" && s.scripts == 0 && (top || own)
}

// execsLast is the index of the item bash runs in place of itself when its command is a program,
// else -1: the last command, a simple one with no redirection, not timed, not in a pipeline and not
// in the background, alone in the string's last list or after its last ; (or after only && and ||),
// with nothing left to read after its line and no trap set.
func execsLast(src string, items []item) int {
	n := len(items)
	if n == 0 {
		return -1
	}
	if c := items[n-1].pipe; items[n-1].op == "&" || len(c) != 1 || c[0].comp != nil || len(c[0].redirs) > 0 || len(c[0].words) == 0 || c[0].words[0] == "time" {
		return -1
	}
	for i := n - 2; i >= 0 && !items[i].nl; i-- {
		if op := items[i].op; op == ";" || op == "&" {
			if !listEnds(src, items, i) && (op == "&" || i != n-2) {
				return -1
			}
			break
		}
	}
	toks, err := lex(src)
	if err != nil {
		return -1
	}
	j := -1
	for k, t := range toks {
		if t.op == "" && t.word == "trap" && cmdPos(toks, k) {
			return -1 // shortcut: a trap command anywhere stops it, run or not
		}
		if t.op != "\n" {
			j = k
		}
	}
	here := false // a heredoc on the last line: its body follows the line
	for k := j; k >= 0 && toks[k].op != "\n"; k-- {
		here = here || toks[k].body != nil
	}
	switch after := toks[j+1:]; {
	case len(after) > 1, len(after) == 1 && !here && after[0].end < len(src):
		return -1 // more lines (blank, a comment) after the last command's: bash had not read to the end
	}
	return n - 1
}

// listEnds reports whether a newline after items[k]'s ; or & ends that list, so that the items after
// it are bash's next command: the string up to their line reads as items[:k+1], none left open.
func listEnds(src string, items []item, k int) bool {
	ln := items[k+1].line
	if ln <= items[k].line {
		return false
	}
	at := 0
	for range ln - 1 {
		i := strings.IndexByte(src[at:], '\n')
		if i < 0 {
			return false
		}
		at += i + 1
	}
	pre, err := lexParse(src[:at], true)
	return err == nil && len(pre) == k+1 && pre[k].op != "&&" && pre[k].op != "||"
}

// execNow reports whether the command running is the program bash ran in place of itself, not one
// that program started.
func (s *sh) execNow() bool { return s.execd != nil && s.forks == s.execForks }

// cmdPID is the pid of the command running now, as ps, top and /proc show it: the shell's own for the
// program bash ran in place of itself, else the next after the shell and what the line started.
func (s *sh) cmdPID() int {
	now, self := s.now(), s.pid()
	if s.execNow() {
		return self
	}
	pid := self + 1
	if s.clocked() {
		pid = max(pid, s.h.pidAt(now)+s.forks-1)
	}
	for _, p := range s.h.Started {
		if p.alive(now) {
			pid = max(pid, p.PID+1)
		}
	}
	return pid
}

// now is the session's clock: the real time, plus what the line's sleeps would have taken so far.
func (s *sh) now() time.Time { return s.h.now() }

// pid is the shell's process id: above every listed process, stable within a session's host, and
// fixed for the run (the pid clock at its start), so a sleep does not move it.
func (s *sh) pid() int {
	switch {
	case s.sessPID != 0:
		return s.sessPID
	case s.ownPID == nil: // not a run's shell (newSh)
		return s.h.pidAt(s.now())
	case *s.ownPID == 0:
		*s.ownPID = s.h.pidAt(s.start)
	}
	return *s.ownPID
}

// reader is the command args as /proc shows it while it runs: the pid ps would get in its place
// (cmdPID), under the shell. The program bash ran in place of itself is the shell's process.
func (s *sh) reader(args []string) procReader {
	shell := s.shellProc()
	if s.execNow() {
		return procReader{self: shell, shell: shell, env: s.env, cwd: s.cwd}
	}
	return procReader{self: Proc{s.cmdPID(), shell.PID, s.h.User, strings.Join(args, " ")}, shell: shell, env: s.env, cwd: s.cwd, shellEnv: s.env0}
}

// shellReader is bash itself reading /proc, for a redirection or a glob: /proc/self is the shell.
func (s *sh) shellReader() procReader {
	p := s.shellProc()
	return procReader{self: p, shell: p, env: s.env, cwd: s.cwd, shellEnv: s.env0}
}

// subst runs a command substitution: its output, trailing newlines removed.
func (s *sh) subst(cmd string) string {
	sub := *s
	sub.env = make(map[string]string, len(s.env))
	for k, v := range s.env {
		sub.env[k] = v
	}
	sub.depth++
	sub.exited, sub.scripts, sub.lines = false, 0, false // its errors name the outer line
	o, _, code := sub.script(cmd, "")
	s.steps, s.forks = sub.steps, sub.forks+1
	s.last = code
	return strings.TrimRight(o, "\n")
}

// glob matches pattern against the files; no match leaves the word as typed, as sh does.
func (s *sh) glob(pat string) []string {
	abs := strings.HasPrefix(pat, "/")
	parts := strings.Split(strings.Trim(pat, "/"), "/")
	bases := []string{"/"}
	if !abs {
		bases = []string{s.cwd}
	}
	for _, part := range parts {
		var next []string
		for _, b := range bases {
			if !strings.ContainsAny(part, "*?[") {
				p := path.Join(b, part)
				if _, k := s.h.stat(p); k != none {
					next = append(next, p)
				}
				continue
			}
			r, k := s.h.stat(b)
			if k != dir || !s.h.can(r, k, 4|1) {
				continue
			}
			for _, n := range s.h.children(r) {
				if strings.HasPrefix(n, ".") && !strings.HasPrefix(part, ".") {
					continue
				}
				if ok, _ := path.Match(part, n); ok {
					next = append(next, path.Join(b, n))
				}
			}
		}
		bases = next
		if len(bases) == 0 || len(bases) > 4096 {
			return nil
		}
	}
	if !abs {
		for i, b := range bases {
			bases[i] = strings.TrimPrefix(strings.TrimPrefix(b, s.cwd), "/")
		}
	}
	slices.Sort(bases)
	return bases
}

// ---- execution ----

// sink is where an fd's output goes: the pipe or result stream, the error stream, a file, or nowhere.
type sink struct {
	kind string // out, err, file, null, tcp
	path string
	app  bool
}

// pipeline runs one pipeline.
func (s *sh) pipeline(cmds []simple, stdin string) (stdout, stderr string) {
	var errb strings.Builder
	in := stdin
	defer func(p bool) { s.piped = p }(s.piped)
	for i, c := range cmds {
		if s.spent() {
			s.exited = true
			return "", errb.String()
		}
		s.piped = i < len(cmds)-1
		o, e := s.simple(c, in)
		errb.WriteString(e)
		if i < len(cmds)-1 {
			in = o
		} else {
			stdout = o
		}
	}
	return stdout, errb.String()
}

// simple runs one command with its redirections and returns what reached stdout and stderr.
// A command, or an expansion in it, that the emulator does not cover is one unit for the model.
func (s *sh) simple(c simple, stdin string) (stdout, stderr string) {
	defer func() {
		if r := recover(); r != nil {
			if m, ok := r.(errArith); ok { // dash gives up on the script; bash on the rest of the line
				stdout, stderr = "", s.prefix()+string(m)+"\n"
				s.last, s.exited, s.badLine = map[bool]int{true: 1, false: 2}[s.name == "bash"], true, s.name == "bash"
				return
			}
			if _, ok := r.(errUncovered); !ok {
				panic(r)
			}
			unit := strings.Join(c.words, " ")
			if c.comp != nil {
				unit = c.comp.src
			}
			stdout, stderr, _ = s.uncovered(unit, stdin)
		}
	}()
	words, src, seen := s.unalias(c.words)
	if src != "" && len(c.redirs) > 0 { // the command's redirections apply to the whole value, as to a { } group
		var b strings.Builder
		b.WriteString("{ " + src + "\n}")
		for _, r := range c.redirs {
			if r.body != nil { // the body is gone from the source: it becomes the group's stdin
				if stdin = *r.body; !strings.ContainsAny(r.target, `'"\`) {
					stdin = s.expandQuoted(strings.ReplaceAll(stdin, `\"`, `\\"`))
				}
				continue
			}
			if strings.HasPrefix(r.op, "&") {
				fmt.Fprintf(&b, " %s %s", r.op, r.target)
			} else {
				fmt.Fprintf(&b, " %d%s %s", r.fd, r.op, r.target)
			}
		}
		src, c.redirs = b.String(), nil
	}
	if src != "" && len(c.redirs) == 0 && c.comp == nil {
		saved := s.aliasBusy // names already expanded are not expanded again inside the value
		s.aliasBusy = seen
		stdout, stderr, _ = s.script(src, stdin)
		s.aliasBusy = saved
		return
	}
	c.words = words
	fds := map[int]sink{1: {kind: "out"}, 2: {kind: "err"}}
	var files []sink
	for _, r := range c.redirs {
		target := strings.Join(s.expand(r.target), " ")
		switch r.op {
		case ">&":
			if r.target == "1" || r.target == "2" {
				n, _ := strconv.Atoi(r.target)
				fds[r.fd] = fds[n]
				continue
			}
			if r.target == "-" {
				fds[r.fd] = sink{kind: "null"}
				continue
			}
			fds[1], fds[2] = sink{kind: "file", path: target}, sink{kind: "file", path: target}
		case ">", ">|", ">>", "&>", "&>>":
			sk := sink{kind: "file", path: target, app: strings.HasSuffix(r.op, ">>")}
			if r.op == "&>" || r.op == "&>>" {
				fds[1], fds[2] = sk, sk
			} else {
				fds[r.fd] = sk
			}
		case "<<", "<<-":
			if r.body == nil {
				return "", ""
			}
			stdin = *r.body
			if !strings.ContainsAny(r.target, `'"\`) { // an unquoted delimiter expands the body
				stdin = s.expandQuoted(strings.ReplaceAll(stdin, `\"`, `\\"`))
			}
			continue
		case "<", "<<<":
			if r.op == "<<<" {
				stdin = target + "\n"
				continue
			}
			if strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/") {
				e, ok := s.devTCP(target)
				if !ok {
					s.last = 1
					return "", e
				}
				stdin = "" // shortcut: the service sends nothing (no banner)
				continue
			}
			data, err := s.h.read(s.h.abs(s.cwd, target))
			if err != nil {
				s.last = 2
				return "", s.prefix() + "cannot open " + target + ": " + shortErr(err) + "\n"
			}
			stdin = data
		}
	}
	// Open output files first, as the shell does before running the command.
	for fd := 1; fd <= 2; fd++ {
		sk := fds[fd]
		if sk.kind != "file" {
			continue
		}
		if strings.HasPrefix(sk.path, "/dev/tcp/") || strings.HasPrefix(sk.path, "/dev/udp/") {
			e, ok := s.devTCP(sk.path)
			if !ok {
				s.last = 1
				return "", e
			}
			fds[fd] = sink{kind: "null", path: sk.path} // what is written goes to the service, which says nothing
			continue
		}
		switch sk.path {
		case "/dev/null":
			fds[fd] = sink{kind: "null", path: sk.path}
			continue
		case "/dev/stdout":
			fds[fd] = sink{kind: "out"}
			continue
		case "/dev/stderr":
			fds[fd] = sink{kind: "err"}
			continue
		}
		p := s.h.abs(s.cwd, sk.path)
		if !slices.ContainsFunc(files, func(f sink) bool { return f.path == p }) {
			if err := s.h.write(p, "", sk.app); err != nil {
				s.last = 2
				return "", s.prefix() + "cannot create " + sk.path + ": " + shortErr(err) + "\n"
			}
			files = append(files, sink{kind: "file", path: p})
		}
		fds[fd] = sink{kind: "file", path: p, app: true}
	}
	var o, e string
	ttyOf := func(sk sink) bool { return sk.kind == "out" && s.tty[0] && !s.piped || sk.kind == "err" && s.tty[1] }
	defer func(t [2]bool, p, n bool) { s.tty, s.piped, s.nullOut = t, p, n }(s.tty, s.piped, s.nullOut)
	s.nullOut = fds[1].kind == "null" && fds[1].path != "" || fds[1].kind == "out" && s.nullOut && !s.piped
	s.tty, s.piped = [2]bool{ttyOf(fds[1]), ttyOf(fds[2])}, false
	if c.comp != nil {
		o, e = s.compound(c.comp, stdin)
	} else {
		o, e = s.command(c.words, stdin)
	}
	var so, se strings.Builder
	deliver := func(fd int, data string) {
		if data == "" {
			return
		}
		switch sk := fds[fd]; sk.kind {
		case "out":
			so.WriteString(data)
		case "err":
			se.WriteString(data)
		case "file":
			if err := s.h.write(sk.path, data, true); err != nil {
				se.WriteString(s.prefix() + "write error: " + shortErr(err) + "\n")
				s.last = 1
			}
		}
	}
	deliver(1, o)
	deliver(2, e)
	return so.String(), se.String()
}

// shortErr is the error text dash prints for a failed redirection.
func shortErr(err error) string {
	switch err {
	case enoent:
		return "Directory nonexistent"
	}
	return err.Error()
}

// devTCP opens a bash /dev/tcp connection, and logs it. To a world host (or this one) it opens on a
// port the host listens on and is refused on any other (connect.go); else it fails the way the
// persona's egress firewall would.
func (s *sh) devTCP(p string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimPrefix(p, "/dev/tcp/"), "/dev/udp/"), "/")
	if s.name != "bash" {
		return s.prefix() + "cannot create " + p + ": Directory nonexistent\n", false
	}
	if len(parts) == 2 {
		s.out.Targets = append(s.out.Targets, parts[0]+":"+parts[1])
	}
	if n, err := strconv.Atoi(parts[len(parts)-1]); err == nil && len(parts) == 2 && strings.HasPrefix(p, "/dev/tcp/") {
		if addrs, _, _, res := s.h.lookup(parts[0]); res == resOK {
			if open, known := s.h.portOpen(addrs[0], n); open {
				return "", true
			} else if known {
				return s.connectErr(p, "Connection refused"), false
			}
		}
	}
	msg := "Connection refused"
	switch s.h.Egress {
	case "timeout":
		s.out.Sleep += 130
		msg = "Connection timed out"
	case "dns":
		msg = "Name or service not known"
	}
	return s.connectErr(p, msg), false
}

// connectErr is bash's message for a /dev/tcp redirection that could not connect: the shell's name,
// then the redirection with the line it is on.
func (s *sh) connectErr(p, msg string) string {
	head := "bash: "
	if s.login {
		head = "-bash: "
	}
	return head + "connect: " + msg + "\n" + s.prefix() + p + ": " + msg + "\n"
}

// command expands and runs one command's words.
func (s *sh) command(raw []string, stdin string) (string, string) {
	var words []string
	assigns := map[string]string{}
	for _, r := range raw {
		if len(words) == 0 {
			if k, v, ok := strings.Cut(r, "="); ok && validName(k) {
				assigns[k] = s.expandQuoted(unquote(v))
				continue
			}
		}
		words = append(words, s.expand(r)...)
	}
	if len(words) == 0 {
		for k, v := range assigns {
			s.env[k] = v
		}
		s.last = 0
		return "", ""
	}
	saved := map[string]*string{}
	for k, v := range assigns {
		if old, ok := s.env[k]; ok {
			saved[k] = &old
		} else {
			saved[k] = nil
		}
		s.env[k] = v
	}
	defer func() {
		for k, v := range saved {
			if v == nil {
				delete(s.env, k)
			} else {
				s.env[k] = *v
			}
		}
	}()
	return s.exec(words, stdin)
}

// unquote drops the quote characters of an assignment value; expansion happens after.
func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '\'' && v[len(v)-1] == '\'') {
		return strings.ReplaceAll(v[1:len(v)-1], "$", "\\$")
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

// exec finds and runs a command: builtins, then the files on PATH.
func (s *sh) exec(words []string, stdin string) (string, string) {
	name := words[0]
	if body, ok := s.funcs[name]; ok {
		args, loops := s.args, s.loops
		s.args, s.loops = words, 0
		s.inFunc++
		s.depth++ // bounds recursion (bomb() { bomb | bomb & }; bomb) by maxDepth
		ln := s.lineno
		s.ln = s.funcLn[name] // its errors name the lines where it was defined
		o, e, code := s.script(body, stdin)
		s.depth--
		s.inFunc--
		s.args, s.loops, s.last, s.lineno = args, loops, code, ln
		if s.ret {
			s.ret, s.exited = false, false
		}
		return o, e
	}
	if fn, ok := builtins[name]; ok {
		if name != "exec" && name != "command" { // bash 5.1 drops command as a prefix, so its program may be exec'd
			s.execLast = 0 // it runs in the shell: what it starts is a child
		}
		return s.call(fn, words, stdin)
	}
	p, found := s.lookPath(name)
	if !found {
		s.last = 127
		if s.name == "bash" {
			if strings.Contains(name, "/") {
				return "", s.prefix() + name + ": No such file or directory\n"
			}
			return "", s.prefix() + name + ": command not found\n"
		}
		return "", s.prefix() + name + ": not found\n"
	}
	r, k := s.h.stat(p)
	if k == dir || !s.h.can(r, k, 1) || !s.h.reachable(r) || s.h.noexec(r) { // execve's EACCES, a noexec mount's too
		s.last = 126
		return "", s.prefix() + name + ": Permission denied\n"
	}
	if s.execLast == s.depth+1 { // bash -c's last command: bash execs it, so it keeps the shell's pid
		s.execLast, s.execd, s.execForks = 0, slices.Clone(words), s.forks
	} else {
		s.forks++
	}
	if _, binary := s.h.Sizes[r]; !binary {
		if o, e, ok := s.program(r, words, stdin); ok {
			return o, e
		}
		// A text file run as a program: a script.
		return s.runScript(s.h.content(r), words, stdin)
	}
	// The name it was called by first (sh, which), then what the link points to (mawk).
	names := []string{path.Base(p), path.Base(r)}
	if _, ok := s.h.Copies[r]; ok { // a copy runs as what it is a copy of, whatever its name
		names = []string{s.h.progName(r)}
	}
	for _, base := range names {
		if fn, ok := commands[base]; ok {
			if base == "ld-linux-x86-64.so.2" { // the loader names itself as it was run
				base = words[0]
			}
			return s.call(fn, append([]string{base}, words[1:]...), stdin)
		}
	}
	o, e, _ := s.uncoveredWords(words, stdin)
	return o, e
}

func (s *sh) runScript(src string, words []string, stdin string) (string, string) {
	sub := *s
	sub.depth++
	sub.args, sub.funcs, sub.funcLn, sub.inFunc = words, nil, nil, 0 // a script starts with no functions
	sub.exited, sub.last, sub.scripts, sub.cflag = false, 0, 0, false
	sub.env = make(map[string]string, len(s.env))
	for k, v := range s.env {
		sub.env[k] = v
	}
	if strings.HasPrefix(src, "#!") && strings.Contains(strings.SplitN(src, "\n", 2)[0], "bash") {
		sub.name = "bash"
	}
	o, e, code := sub.script(src, stdin)
	s.steps, s.last = sub.steps, code
	return o, e
}

// lookPath finds a command the way the shell does: a path as given, else each PATH directory.
func (s *sh) lookPath(name string) (string, bool) {
	if strings.Contains(name, "/") {
		p := s.h.abs(s.cwd, name)
		_, k := s.h.stat(p)
		return p, k != none
	}
	dirs, set := s.env["PATH"]
	if !set {
		dirs = "/bin:/usr/bin" // glibc's execvp default with PATH unset (env -i)
	}
	for _, d := range strings.Split(dirs, ":") {
		if d == "" {
			continue
		}
		p := path.Join(d, name)
		if _, k := s.h.stat(p); k == file {
			return p, true
		}
	}
	return "", false
}

// call runs a command function and records its exit status.
func (s *sh) call(fn cmdFn, args []string, stdin string) (string, string) {
	c := &call{s: s, h: s.h, args: args, in: stdin}
	restore := s.h.setReader(func() procReader { return s.reader(args) })
	code := fn(c)
	restore()
	if code == uncov {
		o, e, _ := s.uncoveredWords(args, stdin)
		return o, e
	}
	s.last = code
	return c.out.String(), c.err.String()
}

// caseMatch matches word against a case pattern: quoted parts are literal, $ forms expanded,
// * ? and [...] are wildcards that also match '/'.
func caseMatch(s *sh, pat, word string) bool {
	var re strings.Builder
	re.WriteString("(?s)^")
	for i := 0; i < len(pat); i++ {
		switch ch := pat[i]; ch {
		case '\'', '"':
			j := strings.IndexByte(pat[i+1:], ch)
			if j < 0 {
				j = len(pat) - i - 1
			}
			lit := pat[i+1 : i+1+j]
			if ch == '"' {
				lit = s.expandQuoted(lit)
			}
			re.WriteString(regexp.QuoteMeta(lit))
			i += j + 1
		case '\\':
			if i+1 < len(pat) {
				i++
				re.WriteString(regexp.QuoteMeta(pat[i : i+1]))
			}
		case '$', '`':
			v, n := s.dollar(pat, i)
			re.WriteString(regexp.QuoteMeta(v))
			i += n - 1
		case '*':
			re.WriteString(".*")
		case '?':
			re.WriteString(".")
		case '[':
			j := strings.IndexByte(pat[i+1:], ']')
			if j < 0 {
				re.WriteString(`\[`)
				continue
			}
			class := pat[i+1 : i+1+j]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			re.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += j + 1
		default:
			re.WriteString(regexp.QuoteMeta(pat[i : i+1]))
		}
	}
	m, err := regexp.MatchString(re.String()+"$", word)
	return err == nil && m
}

// spent counts one step and reports whether the run is out of steps or time. Each 4 KB its commands
// read from files counts a step too, and lines read takes earn steps (cmdRead): a run costs the
// tarpit more only as it really processes more bytes.
func (s *sh) spent() bool {
	if s.steps++; s.steps+s.h.readB>>12 > maxSteps+s.h.credit || s.late() {
		s.steps = spentAll
		return true
	}
	return false
}

// late reports whether the run has used its wall clock.
func (s *sh) late() bool { return !s.start.IsZero() && time.Since(s.start) > maxWall }

// loopEnd settles break and continue after a loop's round: whether this loop stops. break N and
// continue N leave N loops (continue resuming the Nth), counted down one loop at a time.
func (s *sh) loopEnd() bool {
	if s.brk || s.cont && s.lvl > 1 {
		if s.lvl--; s.lvl <= 0 {
			s.brk, s.cont = false, false
		}
		return true
	}
	s.cont = false
	return false
}

// unalias expands a command's first word while it is an alias (each name once, as bash does), and
// the word after a value that ends in a blank. A value holding ; | & or redirections comes back as
// src, a script to run in the command's place, with the names seen.
func (s *sh) unalias(words []string) (out []string, src string, seen map[string]bool) {
	seen = map[string]bool{}
	for k := range s.aliasBusy {
		seen[k] = true
	}
	for i := 0; i < len(words) && s.aliases != nil; {
		n, trailing := len(words), false
		for i < len(words) {
			v, ok := s.aliases[words[i]]
			if !ok || seen[words[i]] {
				break
			}
			seen[words[i]] = true
			toks, err := lex(v)
			if err != nil {
				break
			}
			var ws []string
			for _, t := range toks {
				if t.op != "" && t.op != "\n" {
					return words, strings.Join(append(append(slices.Clone(words[:i]), v), words[i+1:]...), " "), seen
				}
				if t.op == "" {
					ws = append(ws, t.word)
				}
			}
			words = append(append(slices.Clone(words[:i]), ws...), words[i+1:]...)
			trailing = trailing || strings.HasSuffix(v, " ") || strings.HasSuffix(v, "\t")
		}
		if !trailing {
			break
		}
		i += len(words) - n + 1
	}
	return words, "", seen
}

// selectLoop runs bash's select: the menu and PS3 prompt go to stderr, each line of stdin picks an
// item (REPLY holds the line), an empty line shows the menu again, and the end of input ends it.
func (s *sh) selectLoop(c *compound, stdin string) (string, string) {
	if s.name != "bash" { // dash has no select: a syntax error for the whole script
		panic(errUncovered{})
	}
	s.loops++
	defer func() { s.loops-- }()
	var items []string
	if len(s.args) > 1 {
		items = s.args[1:]
	}
	if c.in {
		items = nil
		for _, w := range c.words {
			items = append(items, s.expand(w)...)
		}
	}
	var o, e strings.Builder
	s.last = 0
	if len(items) == 0 {
		return "", ""
	}
	ps3, ok := s.env["PS3"]
	if !ok {
		ps3 = "#? "
	}
	cols, err := strconv.Atoi(s.env["COLUMNS"])
	if err != nil || cols <= 0 {
		cols = 80
	}
	menu := true
	for !s.exited && o.Len() <= maxOut && !s.spent() {
		if menu {
			e.WriteString(selectMenu(items, cols))
			menu = false
		}
		e.WriteString(ps3)
		if stdin == "" {
			e.WriteString("\n")
			s.last = 1
			break
		}
		line, rest, _ := strings.Cut(stdin, "\n")
		stdin = rest
		line = strings.Trim(line, " \t")
		if line == "" {
			menu = true
			continue
		}
		s.env["REPLY"], s.env[c.name] = line, ""
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(items) {
			s.env[c.name] = items[n-1]
		}
		s.bodyAt(c.bodyLine(0))
		po, pe, _ := s.script(c.bodies[0], "")
		o.WriteString(po)
		e.WriteString(pe)
		if s.loopEnd() {
			break
		}
	}
	return o.String(), e.String()
}

// selectMenu lays the items out in columns down then across, as bash's print_select_list does.
func selectMenu(items []string, width int) string {
	n, idx := len(items), len(strconv.Itoa(len(items)))
	maxLen := 0
	for _, it := range items {
		maxLen = max(maxLen, utf8.RuneCountInString(it))
	}
	elem := maxLen + idx + 4 // the number, ") " and two blanks between columns
	cols := max(width/elem, 1)
	rows := (n + cols - 1) / cols
	if cols = (n + rows - 1) / rows; rows == 1 {
		rows = n
	}
	first := len(strconv.Itoa(rows))
	var b strings.Builder
	for row := 0; row < rows; row++ {
		pos, w := 0, first
		for ind, col := row, 0; ind < n; ind, col = ind+rows, col+1 {
			if col > 0 {
				for to := col * elem; pos < to; { // tabs while a tab stop fits, then blanks
					if to/8 > pos/8 {
						b.WriteByte('\t')
						pos += 8 - pos%8
					} else {
						b.WriteByte(' ')
						pos++
					}
				}
				w = idx
			}
			item := fmt.Sprintf("%*d) %s", w, ind+1, items[ind])
			b.WriteString(item)
			pos += utf8.RuneCountInString(item)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
