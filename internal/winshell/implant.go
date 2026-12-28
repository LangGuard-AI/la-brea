package winshell

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"labrea/internal/shell"
)

// procKey is where a started program is kept in the session's changes: \proc\<pid>.
const procKey = `\proc\`

// appLockerAllows is AppLocker's default executable rules: everyone may run what is under
// %WINDIR% and %PROGRAMFILES%, administrators anything.
func (r *run) appLockerAllows(p string) bool {
	return !r.h.AppLocker || r.elevated() || under(p, []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`})
}

// blocked is the AppLocker refusal as cmd prints it.
const blocked = "This program is blocked by group policy. For more information, contact your system administrator.\n"

// implant answers running an unprofiled program the session dropped. Nothing runs: the run is an
// uncovered unit (programUnit) for the model, and its cached answer is what the program printed,
// which goes where the program's output goes (the console, a redirect file), and its exit code; the
// files the answer says it wrote are written again, and the program has ended. With no
// answer it is a Windows program that dials out and gets nowhere: in the foreground it holds while
// it dials and then exits; started with start or Start-Process it returns at once and stays in the
// process table.
func (r *run) implant(p string, inf shell.Change, c *call) int {
	exe := inf.Exe
	switch {
	case exe == nil || exe.Kind != "pe":
		// shortcut: CreateProcess's ERROR_BAD_EXE_FORMAT as cmd prints it is not recorded; record it on a Windows Server 2019 lab host.
		c.errorf("This version of %s is not compatible with the version of Windows you're running. Check your computer's system information and then contact the software publisher.\n", p)
		return 1
	case exe.Arch != "x86-64" && exe.Arch != "i386":
		c.errorf("This version of %s is not compatible with the version of Windows you're running. Check your computer's system information and then contact the software publisher.\n", p)
		return 1
	}
	r.out.Targets = append(r.out.Targets, exe.Endpoints()...)
	name := path.Base(strings.ReplaceAll(p, `\`, "/"))
	dial := map[string]float64{"timeout": 21, "refused": 2, "dns": 2}[r.profile()] // Windows gives up a dropped SYN after 21 s
	unit := programUnit(p, inf, c.raw)
	if a, ok := r.h.Answers[unit]; ok {
		r.ran(p, inf, c, 0, exe.Endpoints())
		r.h.answerWrites(a)
		c.out.WriteString(a.Stdout)
		if r.bg { // start and Start-Process return at once
			return 0
		}
		if len(exe.Endpoints()) > 0 { // it tried its endpoints first
			r.out.Sleep += dial
		}
		return a.Exit
	}
	// At most binUnitsMax program units a run: a loop that runs a program with other arguments each
	// time lists the first ones (binUnitsMax × shell.MaxUnit bytes).
	if unitCount(r.out.Uncovered, unitProgram) < binUnitsMax && !slices.Contains(r.out.Uncovered, unit) {
		r.out.Uncovered = append(r.out.Uncovered, unit)
	}
	if !r.bg {
		r.ran(p, inf, c, 0, exe.Endpoints())
		r.out.Sleep += dial
		return 1
	}
	now := time.Now()
	pid := r.newPID(inf.SHA256)
	st := shell.Started{Proc: shell.Proc{PID: pid, User: r.h.identity().Name, Cmd: name}, Start: now.Unix(),
		End: now.Add(time.Duration(1200+r.h.hash(inf.SHA256)%18000) * time.Second).Unix(), Dial: exe.Endpoints(), Thread: true, Path: p}
	r.h.Started = append(r.h.Started, st)
	r.ran(p, inf, c, pid, exe.Endpoints())
	if r.h.Changes == nil {
		r.h.Changes = map[string]shell.Change{}
	}
	r.h.Changes[fmt.Sprint(procKey, pid)] = shell.Change{Run: &st}
	return 0
}

// ran records a dropped program the run started, for the payload_run record.
func (r *run) ran(p string, inf shell.Change, c *call, pid int, dial []string) {
	r.out.Runs = append(r.out.Runs, shell.ProgRun{Path: p, Cmd: strings.TrimSpace(c.name + " " + c.raw), PID: pid, Background: r.bg,
		Tool: inf.Tool, SHA256: inf.SHA256, Size: inf.Size, Exe: inf.Exe, Dial: dial})
}

// programUnit is the model unit for running dropped program p with arguments args: the program's
// facts and the arguments, so a different program or other arguments are another unit.
func programUnit(p string, inf shell.Change, args string) string {
	u := binOf(inf.SHA256, inf.Size, inf.Exe, inf.Tool)
	u.Path, u.Args = p, strings.TrimSpace(args)
	return u.text(unitProgram)
}

// startParams are Start-Process's parameters and the common ones, lower case: true for those that
// take a value. startAliases are their aliases.
var (
	startParams = map[string]bool{"filepath": true, "argumentlist": true, "credential": true, "workingdirectory": true,
		"loaduserprofile": false, "nonewwindow": false, "passthru": false, "redirectstandarderror": true, "redirectstandardinput": true,
		"redirectstandardoutput": true, "windowstyle": true, "wait": false, "usenewenvironment": false, "verb": true,
		"erroraction": true, "warningaction": true, "informationaction": true, "errorvariable": true, "warningvariable": true,
		"informationvariable": true, "outvariable": true, "outbuffer": true, "pipelinevariable": true, "verbose": false, "debug": false,
		"confirm": false, "whatif": false}
	startAliases = map[string]string{"pspath": "filepath", "path": "filepath", "args": "argumentlist", "rse": "redirectstandarderror",
		"rsi": "redirectstandardinput", "rso": "redirectstandardoutput", "lup": "loaduserprofile", "nnw": "nonewwindow",
		"ea": "erroraction", "wa": "warningaction", "infa": "informationaction", "ev": "errorvariable", "wv": "warningvariable",
		"iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer", "pv": "pipelinevariable", "vb": "verbose", "db": "debug",
		"cf": "confirm", "wi": "whatif"}
)

// startParam is the parameter -name names: its alias, its full name or an unambiguous prefix.
func startParam(name string) (string, bool) {
	name = strings.ToLower(name)
	if p, ok := startAliases[name]; ok {
		return p, true
	}
	if _, ok := startParams[name]; ok {
		return name, true
	}
	found := ""
	for p := range startParams {
		if strings.HasPrefix(p, name) {
			if found != "" {
				return "", false // ambiguous
			}
			found = p
		}
	}
	return found, found != ""
}

// startArg is a Start-Process argument's value (psArg); the -ArgumentList array ('a','b' or
// @('a','b')) is its items joined by spaces, as Start-Process passes them. A value the emulator
// cannot read is its text without quotes, as the cmdlet's first reading took it.
func (r *run) startArg(c *call, w string, list bool) string {
	read := func(w string) string {
		if !r.late() {
			if v, ok := r.psArg(c, w); ok {
				return psText(v)
			}
		}
		return unquote(w)
	}
	if !list {
		return read(w)
	}
	if strings.HasPrefix(w, "@(") && strings.HasSuffix(w, ")") {
		w = w[2 : len(w)-1]
	}
	var out []string
	for _, a := range psArgs(w) { // as many as the statement's commas
		out = append(out, read(a))
	}
	return strings.Join(out, " ")
}

// startProcess answers Start-Process: the program starts on its own and the cmdlet returns, unless
// -Wait. What it prints goes to its own window, to the console with -NoNewWindow, or to the files
// -RedirectStandardOutput and -RedirectStandardError name, which are made even when it prints
// nothing. ok is false for a form not emulated: an unknown or ambiguous parameter, -WhatIf or
// -Confirm (set, not :$false), both streams to one file.
// shortcut: -Credential, -Verb, -WorkingDirectory, -RedirectStandardInput and -PassThru change
// nothing; a redirect file that cannot be made is reported in the start-failure form, not recorded.
func (r *run) startProcess(c *call, st string) bool {
	w := psFields(st)
	var prog, args, rso, rse string
	var wait, console bool
	for i := 1; i < len(w); i++ {
		if len(w[i]) > 1 && w[i][0] == '-' {
			param, val, glued := strings.Cut(w[i][1:], ":") // -Name:value
			name, ok := startParam(param)
			if !ok {
				return false
			}
			if !startParams[name] { // a switch: -Name:$false leaves it off
				if glued && strings.EqualFold(strings.TrimSpace(val), "$false") {
					continue
				}
				switch name {
				case "confirm", "whatif":
					return false
				case "wait":
					wait = true
				case "nonewwindow":
					console = true
				}
				continue
			}
			if !glued || val == "" {
				if i++; i >= len(w) {
					return false
				}
				val = w[i]
			}
			for name == "argumentlist" && strings.HasSuffix(val, ",") && i+1 < len(w) { // 'a', 'b'
				i++
				val += w[i]
			}
			v := r.startArg(c, val, name == "argumentlist")
			switch name {
			case "filepath":
				prog = v
			case "argumentlist":
				args = v
			case "redirectstandardoutput":
				rso = v
			case "redirectstandarderror":
				rse = v
			}
			continue
		}
		val := w[i]
		list := prog != "" // a positional word is FilePath, then ArgumentList
		if list && args != "" {
			return false
		}
		for list && strings.HasSuffix(val, ",") && i+1 < len(w) {
			i++
			val += w[i]
		}
		v := r.startArg(c, val, list)
		if list {
			args = v
		} else {
			prog = v
		}
	}
	// A path cannot hold a quote mark.
	if prog == "" || strings.Contains(prog, `"`) || rso != "" && strings.EqualFold(r.h.abs(rso), r.h.abs(rse)) {
		return false
	}
	fail := func(msg string) bool {
		c.errorf("Start-Process : This command cannot be run due to the error: %s\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : InvalidOperation: (:) [Start-Process], InvalidOperationException\n    + FullyQualifiedErrorId : InvalidOperationException,Microsoft.PowerShell.Commands.StartProcessCommand\n \n",
			msg, firstLine(st), strings.Repeat("~", min(len(firstLine(st)), 60)))
		r.last = 1
		return true
	}
	// CreateProcess refuses a command line of cmdLineMax characters or more (vb.go command), so a
	// long value from a variable starts nothing; it is checked before the line is built.
	if len(prog)+1+len(args) >= cmdLineMax && chars(cmdLineMax, prog, args)+1 >= cmdLineMax {
		return fail("The filename or extension is too long.")
	}
	// The start fails for the program alone. What it prints when it runs, its errors too, is its
	// own output, and its exit code is not the cmdlet's.
	if msg := r.startFailure(prog); msg != "" {
		return fail(msg)
	}
	// Start-Process hands the program its command line with no cmd.exe between: the emulator's cmd
	// parse must not read &, |, < or > in it, so they go quoted or escaped. cmd.exe reads its own.
	line := quoteArg(prog)
	if strings.ContainsAny(prog, "&|<>^") {
		line = `"` + prog + `"`
	}
	if args != "" {
		if !isCmd(prog) {
			args = cmdEscape(args)
		}
		line += " " + args
	}
	bg := r.bg
	r.bg = !wait
	o, e := r.line(line, "")
	r.bg, r.last = bg, 0
	for _, f := range [][2]string{{rso, o}, {rse, e}} {
		if f[0] == "" {
			continue
		}
		fh, file, err := r.fileAt(f[0])
		if err == "" {
			err = fh.write(file, crlf(f[1]), noInfo)
		}
		if err != "" {
			m, _ := psIOError(err, r.h.abs(f[0]))
			return fail(m)
		}
		if fh != r.h {
			r.keep(fh)
		}
	}
	if rso == "" && console {
		c.out.WriteString(o)
	}
	if rse == "" && console {
		c.err.WriteString(e)
	}
	return true
}

// startFailure is the Win32 message for a program Start-Process cannot start, or "": it is not
// found (the lookup cmd uses: the current folder, PATH, PATHEXT), AppLocker blocks it, or it is
// not a program for this machine. The checks are tool's and implant's, in their order.
// shortcut: a program on a share is checked only for being there; a document is not opened with
// the program its type is registered to, it is not found.
func (r *run) startFailure(prog string) string {
	const notFound = "The system cannot find the file specified."
	p, ok := r.lookPath(prog)
	if !ok {
		if p, ok = r.remoteProgram(prog); ok {
			return ""
		}
		return notFound
	}
	lp := strings.ToLower(p)
	switch {
	case strings.HasSuffix(lp, ".bat") || strings.HasSuffix(lp, ".cmd"):
		return ""
	case !strings.HasSuffix(lp, ".exe") && !strings.HasSuffix(lp, ".com"):
		return notFound
	}
	inf, known := r.h.Info[p]
	if !known { // a program of the world
		return ""
	}
	var t *Tool
	for i := range r.tools {
		if inf.Tool != "" && r.tools[i].Name == inf.Tool {
			t = &r.tools[i]
		}
	}
	if (t == nil || t.Detect == "") && !r.appLockerAllows(p) {
		return strings.TrimSuffix(blocked, "\n")
	}
	if x := inf.Exe; t == nil && (x == nil || x.Kind != "pe" || x.Arch != "x86-64" && x.Arch != "i386") {
		return "The specified executable is not a valid application for this OS platform."
	}
	return ""
}

func (r *run) profile() string {
	if r.h.Egress == "" {
		return "refused"
	}
	return r.h.Egress
}

// newPID is a free Windows process id (a multiple of 4) above the host's own.
func (r *run) newPID(seed string) int {
	top := 0
	for _, p := range r.h.Procs {
		top = max(top, p.PID)
	}
	for _, p := range r.h.Started {
		top = max(top, p.PID)
	}
	return top + 4*int(1+r.h.hash(seed+fmt.Sprint(time.Now().UnixNano()))%300)
}

// running is the session's started programs still running, as tasklist rows.
func (r *run) running() []Proc {
	var out []Proc
	for _, s := range r.h.Started {
		if time.Now().Unix() < s.End {
			out = append(out, Proc{PID: s.PID, Name: s.Cmd, User: s.User, MemK: 4000 + int(r.h.hash(fmt.Sprint(s.PID))%9000)})
		}
	}
	return out
}

// procs is the process table with the session's programs.
func (r *run) procs() []Proc {
	return append(slices.Clone(r.h.Procs), r.running()...) // the newest last, as tasklist walks them
}

// stop ends a started program for the session.
func (r *run) stop(pid int) {
	r.h.Started = slices.DeleteFunc(r.h.Started, func(s shell.Started) bool { return s.PID == pid })
	if r.h.Changes == nil {
		r.h.Changes = map[string]shell.Change{}
	}
	r.h.Changes[fmt.Sprint(procKey, pid)] = shell.Change{Gone: true}
}

// quoteArg quotes a program path with spaces for cmd's parser.
func quoteArg(p string) string {
	if strings.ContainsAny(p, " \t") {
		return `"` + p + `"`
	}
	return p
}

// isCmd reports whether program p is cmd.exe, which parses its own command line.
func isCmd(p string) bool {
	b := strings.ToLower(path.Base(strings.ReplaceAll(p, `\`, "/")))
	return b == "cmd" || b == "cmd.exe"
}

// cmdEscape puts cmd's escape character before its operators and % outside quotes, so the
// emulator's cmd parse passes s on as it is: the carets go before the program sees its arguments.
// shortcut: inside quotes a %NAME% of the environment is still expanded.
func cmdEscape(s string) string {
	var b strings.Builder
	q := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			q = !q
		} else if !q && strings.IndexByte("&|<>^%", c) >= 0 {
			b.WriteByte('^')
		}
		b.WriteByte(c)
	}
	return b.String()
}
