package winshell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"labrea/internal/shell"
)

// powershell answers the cmdlets attackers use first; the rest of a script goes to the model whole.
func (r *run) powershell(c *call) int {
	args := argv(c.raw)
	script := ""
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		switch {
		case a == "-c" || a == "-command" || a == "-com":
			script = strings.Join(args[i+1:], " ")
			i = len(args)
		case a == "-e" || a == "-enc" || a == "-encodedcommand" || a == "-ec":
			if i+1 < len(args) {
				script = decodeUTF16(args[i+1])
			}
			i = len(args)
		case a == "-w" || a == "-windowstyle" || a == "-ep" || a == "-executionpolicy" || a == "-exec" || a == "-version" || a == "-file" || a == "-f":
			if a == "-file" || a == "-f" {
				if i+1 < len(args) {
					d, err := r.h.ReadFile(args[i+1])
					if err != "" {
						c.errorf("The argument '%s' to the -File parameter does not exist. Provide the path to an existing '.ps1' file as an argument to the -File parameter.\n", args[i+1])
						return 1
					}
					script = d
				}
				i = len(args)
				break
			}
			i++
		case strings.HasPrefix(a, "-"):
		default:
			script = strings.Join(args[i:], " ")
			i = len(args)
		}
	}
	if strings.TrimSpace(script) == "" {
		c.printf("Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n\nPS %s> ", r.h.Cwd)
		return 0
	}
	// Variables belong to this powershell.exe: one started before it on the line, or the one that
	// started it, does not pass its own on (psVarValue reads a name not set here as $null).
	vars := r.vars
	r.vars = nil
	defer func() { r.vars = vars }()
	undo := r.psSnapshot()
	ok := true
	for _, st := range statements(script) {
		if r.spent() || !r.psStatement(c, st) || r.psBuilt > psBuildMax {
			ok = false
			break
		}
		if psPrinted(c) {
			break
		}
	}
	if !ok {
		undo() // the statements that ran before did not: the answer, or the AMSI block, stands for the script
		c.out.Reset()
		c.err.Reset()
		unit := "powershell: " + strings.TrimSpace(script)
		// The model's answer: what the script printed, and the files it wrote (a redirect file, an
		// Out-File target), written each time.
		if a, cached := r.h.answer(unit); cached {
			r.h.answerWrites(a)
			c.out.WriteString(a.Stdout)
			return a.Exit
		}
		if !slices.Contains(r.out.Uncovered, unit) {
			r.out.Uncovered = append(r.out.Uncovered, unit)
		}
		// With no answer yet, the script looks caught by AMSI, which is common for attack scripts.
		c.errorf("At line:1 char:1\n+ %s\n+ %s\nThis script contains malicious content and has been blocked by your antivirus software.\n    + CategoryInfo          : ParserError: (:) [], ParentContainsErrorRecordException\n    + FullyQualifiedErrorId : ScriptContainedMaliciousContent\n \n",
			firstLine(script), strings.Repeat("~", min(len(firstLine(script)), 60)))
		return 1
	}
	return r.last
}

// psSnapshot keeps what a script's statements may change and returns the func that puts it back,
// so a script that goes to the model leaves no trace of the statements that ran before it gave up:
// only its own unit is asked, and only its answer's files are written. Files, folders, quota,
// started programs, the session's changes, the working folder, the environment, the logon session,
// writes on other hosts, tenant changes, queued units and fetches, and the delay come back. What
// the statements tried (targets, process events, payload runs, domain and cloud calls with their
// passwords, the class) stays in the telemetry, and so do the programs they wrote, here or on
// another host (Out.Undone, for payload_drop).
// It copies the host's file maps once per powershell.exe, which maxWall bounds for a run.
// shortcut: another host the statements wrote to, and the tenant, keep the change in memory for the
// rest of this run; the caller does not store it.
func (r *run) psSnapshot() (undo func()) {
	h, o := r.h, r.out
	files, info, changes, blk, env := maps.Clone(h.Files), maps.Clone(h.Info), maps.Clone(h.Changes), maps.Clone(h.Bulk), maps.Clone(h.Env)
	dirs, started, quota, cwd, cdir := slices.Clone(h.Dirs), slices.Clone(h.Started), h.Quota, h.Cwd, r.cdir
	sess, runSess := h.Sess, o.Session
	if runSess != nil {
		runSess = runSess.clone() // the run's own copy (sess) changes in place
	}
	remote := maps.Clone(o.Remote)
	for k, m := range remote {
		remote[k] = maps.Clone(m) // keep adds to the inner maps
	}
	// The caps check the units first (Out.bound), so the undo cuts the list where they have checked it
	// and they do not look past its end. A unit the undone statements left out stays in Dropped.
	o.bound()
	nUnc, kept, nFetch, nAzure, sleep := len(o.Uncovered), o.kept, len(o.Fetch), len(o.Azure), o.Sleep
	return func() {
		r.undone(h.Hostname, h.Changes, changes)
		for k, m := range o.Remote {
			r.undone(k, m, remote[k])
		}
		psPutBack(&h.Files, files)
		psPutBack(&h.Info, info)
		psPutBack(&h.Changes, changes)
		psPutBack(&h.Bulk, blk)
		psPutBack(&h.Env, env)
		h.Dirs, h.Started, h.Quota, h.Cwd, r.cdir = dirs, started, quota, cwd, cdir
		h.dirty()
		h.Sess, o.Session = sess, runSess
		if runSess != nil {
			h.Sess = runSess
		}
		o.Remote = remote
		o.Uncovered, o.Fetch, o.Azure, o.Sleep = o.Uncovered[:nUnc], o.Fetch[:nFetch], o.Azure[:nAzure], sleep
		o.kept.units, o.kept.unitBytes = kept.units, kept.unitBytes
	}
}

// undone keeps in Out.Undone the programs and archives (binaries whose bytes were not kept) that
// the statements an undo takes back wrote on host: the entries of now that are not in was as they
// are. payload_drop logs them as it logs a run's changes. A kept text gives its hash, size and
// profile in place of its bytes. A text with a hash already (an upload, or bytes that are not
// UTF-8, which keptText changed) keeps the hash and size of the bytes written.
func (r *run) undone(host string, now, was map[string]shell.Change) {
	var paths []string
	for p, c := range now {
		if old, ok := was[p]; ok && old == c || c.Gone || c.Exe == nil && (c.SHA256 == "" || c.Data != "") {
			continue
		}
		paths = append(paths, p)
	}
	slices.Sort(paths) // past the cap, the same ones are kept each time
	for _, p := range paths {
		c := now[p]
		if c.Data != "" {
			if c.SHA256 == "" {
				sum := sha256.Sum256([]byte(c.Data))
				c.Size, c.SHA256 = int64(len(c.Data)), hex.EncodeToString(sum[:])
			}
			if c.Tool == "" {
				c.Tool = shell.MatchTool(r.tools, "windows", base(p), []byte(c.Data), c.SHA256)
			}
			c.Data = ""
		}
		r.out.keepUndone(strings.ToLower(host), p, c)
	}
}

// psPutBack makes *m hold what saved holds, in the same map when there is one: a caller that kept
// the map (the session's changes) sees it too.
func psPutBack[V any](m *map[string]V, saved map[string]V) {
	if *m == nil {
		*m = saved
		return
	}
	clear(*m)
	maps.Copy(*m, saved)
}

// argv splits a command line as the C runtime does (CommandLineToArgvW): backslashes count only
// before a quote, where 2n give n and a quote mark, 2n+1 give n and a literal quote.
func argv(raw string) []string {
	var out []string
	var w strings.Builder
	in, q := false, false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case ch == '\\':
			n := 0
			for i < len(raw) && raw[i] == '\\' {
				n, i = n+1, i+1
			}
			if i < len(raw) && raw[i] == '"' {
				w.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					w.WriteByte('"')
				} else {
					q = !q
				}
			} else {
				w.WriteString(strings.Repeat(`\`, n))
				i--
			}
			in = true
		case ch == '"':
			q, in = !q, true
		case (ch == ' ' || ch == '\t') && !q:
			if in {
				out = append(out, w.String())
				w.Reset()
				in = false
			}
		default:
			w.WriteByte(ch)
			in = true
		}
	}
	if in {
		out = append(out, w.String())
	}
	return out
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

func decodeUTF16(b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b)%2 != 0 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// statements splits on ; and newlines outside quotes, braces and comments. Outside quotes, <# ... #>
// is a block comment (across lines too) and counts as a blank, and a # that starts a word starts a
// comment to the end of the line; both are dropped. A backtick outside single quotes escapes the
// next character; before a line end it joins the lines.
// shortcut: PowerShell refuses a whole script whose block comment has no #>; here the rest of the
// script is the comment.
func statements(s string) []string {
	var out []string
	var b strings.Builder
	var q byte
	depth := 0
	prev := byte(' ') // the last character kept; a comment is a blank
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '`' && q != '\'' && i+1 < len(s):
			if q == 0 && (s[i+1] == '\n' || s[i+1] == '\r' && i+2 < len(s) && s[i+2] == '\n') {
				i = strings.IndexByte(s[i:], '\n') + i
				ch = ' '
				break
			}
			b.WriteByte(ch)
			i++
			ch = s[i]
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '<' && i+1 < len(s) && s[i+1] == '#':
			j := strings.Index(s[i+2:], "#>")
			if j < 0 {
				i = len(s)
				continue
			}
			i += j + 3 // the '>'
			ch = ' '
		case ch == '#' && strings.IndexByte(" \t\r\n;", prev) >= 0:
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				j = len(s) - i
			}
			i += j - 1 // the newline, if any, ends the statement next
			continue
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '{' || ch == '(':
			depth++
		case ch == '}' || ch == ')':
			depth--
		case (ch == ';' || ch == '\n') && depth == 0:
			if t := strings.TrimSpace(b.String()); t != "" {
				out = append(out, t)
			}
			b.Reset()
			prev = ch
			continue
		}
		b.WriteByte(ch)
		prev = ch
	}
	if t := strings.TrimSpace(b.String()); t != "" {
		out = append(out, t)
	}
	return out
}

var (
	psURL      = regexp.MustCompile(`(?i)https?://[^\s'")]+`)
	psDownload = regexp.MustCompile(`(?i)net\.webclient|downloadstring|downloadfile|downloaddata|start-bitstransfer|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\bwget\b|\bcurl\b`)
	psVerbNoun = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z]+$`)
	psEnv      = regexp.MustCompile(`(?i)^\$env:(\w+)$`)
	psFormat   = regexp.MustCompile(`(?i)^\s*(out-string|out-null|fl|ft|format-list|format-table|select-object.*|select.*)\s*$`)
	psLocPath  = regexp.MustCompile(`(?i)^(?:\(\s*(?:get-location|pwd|gl)\s*\)|\$pwd)\.path$`)
)

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

var (
	psSelectN = regexp.MustCompile(`(?i)^\s*(?:select-object|select)\s+-(first|last)\s+(\d+)\s*$`)
	psGrep    = regexp.MustCompile(`(?i)^\s*(findstr(?:\.exe)?|select-string|sls)\s+(.+?)\s*$`)
)

// psFilter is a pipeline stage that filters text lines (findstr, Select-String, Select-Object -First/-Last), or nil.
func psFilter(stage string) func([]string) []string {
	if m := psSelectN.FindStringSubmatch(stage); m != nil {
		n, _ := strconv.Atoi(m[2])
		first := strings.EqualFold(m[1], "first")
		return func(l []string) []string {
			n := min(n, len(l))
			if first {
				return l[:n]
			}
			return l[len(l)-n:]
		}
	}
	m := psGrep.FindStringSubmatch(stage)
	if m == nil {
		return nil
	}
	var pats []string
	fold, sls := true, !strings.HasPrefix(strings.ToLower(m[1]), "findstr")
	for _, a := range argv(m[2]) {
		switch l := strings.ToLower(a); {
		case l == "-pattern" || l == "-simplematch" || l == "/r":
		case l == "-casesensitive":
			fold = false
		case strings.HasPrefix(l, "/c:"):
			pats = append(pats, a[3:])
		case strings.HasPrefix(l, "/") || strings.HasPrefix(l, "-"):
			if l == "/i" {
				fold = true
			}
		case sls:
			pats = append(pats, a)
		default: // findstr: each word is a pattern, matched case-sensitively without /i
			pats = append(pats, strings.Fields(a)...)
		}
	}
	if !sls && !strings.Contains(strings.ToLower(m[2]), "/i") {
		fold = false
	}
	if len(pats) == 0 {
		return nil
	}
	var res []*regexp.Regexp
	for _, p := range pats {
		if !sls {
			p = regexp.QuoteMeta(p)
		}
		if fold {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil
		}
		res = append(res, re)
	}
	return func(lines []string) []string {
		var out []string
		for _, l := range lines {
			for _, re := range res {
				if re.MatchString(l) {
					out = append(out, l)
					break
				}
			}
		}
		if sls && len(out) > 0 { // Select-String prints its matches between blank lines
			out = append(append([]string{""}, out...), "")
		}
		return out
	}
}

// psStatement runs one statement; false means it is not emulated.
func (r *run) psStatement(c *call, st string) bool {
	if done, ok := r.psFile(c, st); done {
		return ok
	}
	parts := psSplit(st, '|') // a | inside quotes, brackets or a script block is not a stage break
	if r.psObjects(c, parts) {
		return true
	}
	if len(parts) == 2 && psToJSON.MatchString(parts[1]) {
		v, ok := r.psValue(c, strings.TrimSpace(parts[0]))
		if _, isNet := v.(psNet); !ok || isNet { // a .NET object's JSON (all its properties) is not kept here
			return false
		}
		opts, depth := strings.ToLower(psToJSON.FindStringSubmatch(parts[1])[1]), 2
		if m := regexp.MustCompile(`depth\s+(\d+)`).FindStringSubmatch(opts); m != nil {
			depth, _ = strconv.Atoi(m[1])
		}
		c.printf("%s\n", psJSON(v, min(depth, 100), strings.Contains(opts, "compress")))
		return true
	}
	discard := false
	var filters []func([]string) []string // text stages, applied to the statement's output lines in order
	for _, p := range parts[1:] {
		if f := psFilter(p); f != nil {
			filters = append(filters, f)
			continue
		}
		if !psFormat.MatchString(p) {
			return false
		}
		discard = discard || strings.EqualFold(strings.TrimSpace(p), "out-null")
	}
	st = strings.TrimSpace(parts[0])
	if psLocPath.MatchString(st) { // evil-winrm asks this for its prompt after every command
		c.printf("%s\n", r.h.Cwd)
		return true
	}
	if len(st) > 1 && st[0] == '(' && psClose(st, 0) == len(st)-1 && len(statements(st[1:len(st)-1])) == 1 && len(psSplit(st[1:len(st)-1], '|')) == 1 {
		st = strings.TrimSpace(st[1 : len(st)-1]) // (expr) prints its value as expr does; a pipeline in it is left to the model
	}
	before := c.out.Len()
	defer func() {
		if len(filters) > 0 {
			s := c.out.String()
			lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(s[before:], "\r\n", "\n"), "\n"), "\n")
			for _, f := range filters {
				lines = f(lines)
			}
			c.out.Reset()
			c.out.WriteString(s[:before])
			for _, l := range lines {
				c.out.WriteString(l + "\n")
			}
		}
		if discard {
			s := c.out.String()[:before]
			c.out.Reset()
			c.out.WriteString(s)
		}
	}()
	if v, ok, done := r.psKnown(c, st); done { // $PSVersionTable, [Environment]::X, X.ToString() alone print their value
		if ok {
			c.out.WriteString(psFormatValue(v))
		}
		return ok
	}
	if handled, ok := r.psVar(c, st); handled || strings.HasPrefix(st, "$") {
		return handled && ok
	}
	if psDownload.MatchString(st) {
		u := psURL.FindString(st)
		if u == "" {
			return false
		}
		host, port := target(u, 80)
		msg := closedMsg(r.egress(host, port), host)
		cmdlet := strings.Fields(st)[0]
		if strings.Contains(strings.ToLower(st), "webclient") {
			c.errorf("Exception calling \"DownloadString\" with \"1\" argument(s): \"%s\"\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : NotSpecified: (:) [], MethodInvocationException\n    + FullyQualifiedErrorId : WebException\n \n", msg, firstLine(st), strings.Repeat("~", min(len(firstLine(st)), 60)))
		} else {
			full := "Invoke-WebRequest"
			if l := strings.ToLower(cmdlet); l == "irm" || l == "invoke-restmethod" {
				full = "Invoke-RestMethod"
			}
			c.errorf("%s : %s\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : InvalidOperation: (System.Net.HttpWebRequest:HttpWebRequest) [%s], WebException\n    + FullyQualifiedErrorId : WebCmdletWebResponseException,Microsoft.PowerShell.Commands.%sCommand\n \n", full, msg, firstLine(st), strings.Repeat("~", min(len(firstLine(st)), 60)), full, strings.ReplaceAll(full, "-", ""))
		}
		r.last = 1
		return true
	}
	if m := psEnv.FindStringSubmatch(st); m != nil {
		if v, ok := r.getenv(m[1]); ok {
			c.printf("%s\n", v)
		}
		return true
	}
	words := fields(st)
	if len(words) == 0 {
		return true
	}
	rest := strings.TrimSpace(st[len(strings.SplitN(st, " ", 2)[0]):])
	pathArg := func() string {
		for i := 1; i < len(words); i++ {
			if l := strings.ToLower(words[i]); l == "-path" || l == "-literalpath" || l == "-filepath" {
				if i+1 < len(words) {
					return words[i+1]
				}
			} else if !strings.HasPrefix(l, "-") {
				return words[i]
			}
		}
		return ""
	}
	switch strings.ToLower(words[0]) {
	case "start-process", "saps", "start":
		return r.startProcess(c, st) // implant.go
	case "test-netconnection", "tnc":
		return r.testNetConnection(c, words)
	case "get-applockerpolicy":
		if !r.h.AppLocker || !slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, "-xml") }) {
			return false
		}
		c.printf("%s\n", appLockerXML)
	case "echo", "write-output", "write-host", "write":
		return r.psWrite(c, st)
	case "get-childitem", "gci", "ls", "dir":
		return r.psDir(c, pathArg())
	case "get-content", "gc", "cat", "type":
		p := pathArg()
		d, err := r.h.ReadFile(p)
		if err != "" {
			c.errorf("Get-Content : Cannot find path '%s' because it does not exist.\n", r.h.abs(p))
			r.last = 1
			return true
		}
		c.out.WriteString(d)
		if d != "" && !strings.HasSuffix(d, "\n") {
			c.out.WriteString("\n")
		}
	case "get-process", "ps", "gps":
		c.printf("\nHandles  NPM(K)    PM(K)      WS(K)     CPU(s)     Id  SI ProcessName\n-------  ------    -----      -----     ------     --  -- -----------\n")
		own := map[int]bool{}
		for _, p := range r.running() {
			own[p.PID] = true
		}
		for _, p := range r.procs() {
			v := r.h.hash(p.Name + fmt.Sprint(p.PID))
			cpu := float64(v%5000) / 100
			if own[p.PID] {
				cpu = float64(v%7) / 100 // a program waiting on its connection uses next to no CPU
			}
			c.printf("%7d %7d %8d %10d %10.2f %6d %3d %s\n", 80+v%900, 5+v%40, p.MemK*7/10, p.MemK, cpu, p.PID, p.Sess, strings.TrimSuffix(p.Name, ".exe"))
		}
		c.printf("\n")
	case "stop-process", "kill", "spps":
		return r.stopProcess(c, words, st)
	case "get-location", "pwd", "gl":
		c.printf("\nPath\n----\n%s\n\n", r.h.Cwd)
	case "set-location", "cd", "sl", "chdir":
		cl := &call{args: []string{pathArg()}}
		r.cd(cl)
		c.err.WriteString(cl.err.String())
	case "copy-item", "cp", "copy", "cpi", "move-item", "mv", "move", "mi", "remove-item", "rm", "del", "ri", "erase":
		var paths []string
		for i := 1; i < len(words); i++ {
			if l := strings.ToLower(words[i]); strings.HasPrefix(l, "-") {
				if l == "-path" || l == "-destination" || l == "-literalpath" {
					continue
				}
				continue
			}
			paths = append(paths, `"`+words[i]+`"`)
		}
		verb := map[string]string{"c": "copy", "m": "move", "r": "del", "d": "del", "e": "del"}[strings.ToLower(words[0][:1])]
		r.line(verb+" "+strings.Join(paths, " "), "")
	case "hostname", "whoami", "ipconfig", "systeminfo", "netstat", "tasklist", "net", "cmd", "certutil", "curl.exe",
		"ping", "nslookup", "findstr", "cmdkey", "schtasks", "taskkill", "cmd.exe", "whoami.exe", "net.exe",
		"arp", "route", "getmac", "quser", "query", "qwinsta", "where.exe", "klist", "wmic", "nltest", "tree", "attrib", "icacls", "fsutil", "wevtutil":
		o, e := r.line(st, "")
		c.out.WriteString(o)
		c.err.WriteString(e)
	default:
		prog, tail := words[0], rest
		if prog == "&" { // the call operator runs a quoted path
			prog, tail = psCallTarget(rest)
		}
		if p, ok := r.lookPath(prog); ok {
			if _, dropped := r.h.Info[p]; dropped || !strings.HasPrefix(strings.ToLower(p), `c:\windows\`) {
				o, e := r.line(strings.TrimSpace(quoteArg(p)+" "+tail), "")
				c.out.WriteString(o)
				msg := nativeFailure(e)
				if msg == "" {
					c.err.WriteString(e)
					return true
				}
				// PowerShell reports a program Windows would not start as an error record, its position twice.
				pos := fmt.Sprintf("At line:1 char:1\n+ %s\n+ %s", firstLine(st), strings.Repeat("~", len(words[0])))
				if words[0] == "&" {
					pos = fmt.Sprintf("At line:1 char:3\n+ %s\n+   %s", firstLine(st), strings.Repeat("~", len(strings.TrimSpace(rest))-len(strings.TrimSpace(tail))))
				}
				c.errorf("Program '%s' failed to run: %s%s.\n%s\n    + CategoryInfo          : ResourceUnavailable: (:) [], ApplicationFailedException\n    + FullyQualifiedErrorId : NativeCommandFailed\n \n", base(p), msg, pos, pos)
				r.last = 1
				return true
			}
		}
		// the ActiveDirectory module (RSAT) is on domain controllers only, not on a web server
		adCmdlet := psVerbNoun.MatchString(words[0]) && strings.HasPrefix(strings.ToLower(words[0][strings.Index(words[0], "-")+1:]), "ad") && (r.h.Dom == nil || !r.isDC(r.h))
		if !adCmdlet && (psVerbNoun.MatchString(words[0]) || strings.ContainsAny(words[0], "$[(")) {
			return false
		}
		w := words[0]
		c.errorf("%s : The term '%s' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : ObjectNotFound: (%s:String) [], CommandNotFoundException\n    + FullyQualifiedErrorId : CommandNotFoundException\n \n",
			w, w, firstLine(st), strings.Repeat("~", len(w)), w)
		r.last = 1
	}
	return true
}

func (r *run) psDir(c *call, arg string) bool {
	if arg == "" {
		arg = "."
	}
	p := r.h.abs(arg)
	canon, isDir, ok := r.h.find(p)
	if !ok {
		c.errorf("Get-ChildItem : Cannot find path '%s' because it does not exist.\n", p)
		r.last = 1
		return true
	}
	if !r.h.canRead(canon) {
		c.errorf("Get-ChildItem : Access to the path '%s' is denied.\n", canon)
		r.last = 1
		return true
	}
	entries := []string{canon}
	dir := parent(canon)
	if isDir {
		entries, dir = r.children(canon), canon
	}
	if len(entries) == 0 {
		return true
	}
	c.printf("\n\n    Directory: %s\n\n\n%-6s%27s%15s %s\n%-6s%27s%15s %s\n", dir, "Mode", "LastWriteTime", "Length", "Name", "----", "-------------", "------", "----")
	for _, e := range entries {
		_, d, _ := r.h.find(e)
		t := r.h.mtime(e)
		mode, size := "-a----", fmt.Sprint(r.h.size(e))
		if d {
			mode, size = "d-----", ""
		}
		c.printf("%-6s%17s %9s%15s %s\n", mode, t.Format("1/2/2006"), t.Format("3:04 PM"), size, base(e))
	}
	c.printf("\n\n")
	return true
}

// stopProcess is Stop-Process -Id or -Name: the session's own programs end, others are denied.
// shortcut: the error records are written from PowerShell 5.1's resource strings, not recorded; record them on a Windows Server 2019 lab host.
func (r *run) stopProcess(c *call, words []string, st string) bool {
	var ids []string
	name := ""
	for i := 1; i < len(words); i++ {
		switch l := strings.ToLower(words[i]); {
		case l == "-force" || l == "-passthru":
		case l == "-id" && i+1 < len(words):
			ids = strings.Split(words[i+1], ",")
			i++
		case l == "-name" || l == "-processname":
			if i+1 < len(words) {
				name = unquote(words[i+1])
				i++
			}
		case strings.HasPrefix(l, "-"):
			return false
		default:
			ids = strings.Split(words[i], ",")
		}
	}
	if len(ids) == 0 && name == "" {
		return false
	}
	own := map[int]bool{}
	for _, p := range r.running() {
		own[p.PID] = true
	}
	pos := fmt.Sprintf("At line:1 char:1\n+ %s\n+ %s\n", firstLine(st), strings.Repeat("~", min(len(firstLine(st)), 60)))
	stop := func(p Proc) {
		if own[p.PID] {
			r.stop(p.PID)
			return
		}
		n := strings.TrimSuffix(p.Name, ".exe")
		c.errorf("Stop-Process : Cannot stop process \"%s (%d)\" because of the following error: Access is denied\n%s    + CategoryInfo          : CloseError: (System.Diagnostics.Process (%s):Process) [Stop-Process], ProcessCommandException\n    + FullyQualifiedErrorId : CouldNotStopProcess,Microsoft.PowerShell.Commands.StopProcessCommand\n \n", n, p.PID, pos, n)
		r.last = 1
	}
	procs := r.procs()
	for _, id := range ids {
		i := slices.IndexFunc(procs, func(p Proc) bool { return fmt.Sprint(p.PID) == strings.TrimSpace(id) })
		if i < 0 {
			c.errorf("Stop-Process : Cannot find a process with the process identifier %s.\n%s    + CategoryInfo          : ObjectNotFound: (%s:Int32) [Stop-Process], ProcessCommandException\n    + FullyQualifiedErrorId : NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.StopProcessCommand\n \n", id, pos, id)
			r.last = 1
			continue
		}
		stop(procs[i])
	}
	if name != "" {
		found := false
		for _, p := range procs {
			if strings.EqualFold(strings.TrimSuffix(p.Name, ".exe"), strings.TrimSuffix(name, ".exe")) {
				found = true
				stop(p)
			}
		}
		if !found {
			c.errorf("Stop-Process : Cannot find a process with the name \"%s\". Verify the process name and call the cmdlet again.\n%s    + CategoryInfo          : ObjectNotFound: (%s:String) [Stop-Process], ProcessCommandException\n    + FullyQualifiedErrorId : NoProcessFoundForGivenName,Microsoft.PowerShell.Commands.StopProcessCommand\n \n", name, pos, name)
			r.last = 1
		}
	}
	return true
}

// nativeFailure is the Win32 message behind cmd's text for a program Windows would not start, or "".
func nativeFailure(cmdErr string) string {
	switch {
	case cmdErr == blocked || cmdErr == strings.ReplaceAll(blocked, "\n", "\r\n"):
		return strings.TrimSuffix(blocked, "\n")
	case strings.HasPrefix(cmdErr, "This version of ") && strings.Contains(cmdErr, "is not compatible with the version of Windows"):
		return "The specified executable is not a valid application for this OS platform."
	}
	return ""
}

// psCallTarget splits what follows the call operator into the program and its arguments.
func psCallTarget(s string) (prog, tail string) {
	s = strings.TrimSpace(s)
	if s != "" && (s[0] == '\'' || s[0] == '"') {
		if i := strings.IndexByte(s[1:], s[0]); i >= 0 {
			return s[1 : i+1], strings.TrimSpace(s[i+2:])
		}
	}
	prog, tail, _ = strings.Cut(s, " ")
	return prog, strings.TrimSpace(tail)
}

// appLockerXML is the effective policy of AppLocker's default executable rules as
// Get-AppLockerPolicy -Xml prints it, on one line.
// shortcut: written from Microsoft's documented default rules, not recorded; record it on a Windows Server 2019 lab host with the default rules.
const appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Appx" EnforcementMode="NotConfigured" /><RuleCollection Type="Dll" EnforcementMode="NotConfigured" />` +
	`<RuleCollection Type="Exe" EnforcementMode="Enabled">` +
	`<FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="(Default Rule) All files located in the Program Files folder" Description="Allows members of the Everyone group to run applications that are located in the Program Files folder." UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions></FilePathRule>` +
	`<FilePathRule Id="a61c8b2c-a319-4cd0-9690-d2177cad7b51" Name="(Default Rule) All files located in the Windows folder" Description="Allows members of the Everyone group to run applications that are located in the Windows folder." UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions></FilePathRule>` +
	`<FilePathRule Id="fd686d83-a829-4351-8ff4-27c7de5755d2" Name="(Default Rule) All files" Description="Allows members of the local Administrators group to run all applications." UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>` +
	`</RuleCollection><RuleCollection Type="Msi" EnforcementMode="NotConfigured" /><RuleCollection Type="Script" EnforcementMode="NotConfigured" /></AppLockerPolicy>`
