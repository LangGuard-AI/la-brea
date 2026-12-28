package winshell

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// PowerShell's file writes and the pieces stagers build them from: Out-File, Set-Content and
// Add-Content (alone or at the end of a pipeline), [IO.File]::WriteAllText, AppendAllText,
// WriteAllBytes and ReadAllText, Get-Content as a value, Join-Path and [IO.Path]::Combine, $env:
// values, [Convert]::FromBase64String and [Text.Encoding]::X.GetString/GetBytes, and
// Invoke-Expression of text the script holds. Nothing runs: iex text is read statement by
// statement by this emulator.
// shortcut: the error records are written from PowerShell 5.1's and .NET's resource strings, not
// recorded, and always point at char 1; record them on a Windows Server 2019 lab host.

const (
	psIexDepth = 4       // Invoke-Expression inside Invoke-Expression: stagers use one or two layers
	psTextMax  = 1 << 20 // a value a script builds, decodes or writes: a stager's text is far smaller
	psBuildMax = 8 << 20 // bytes of values one run builds in all: a stager decodes its payload two or three times
	psNestMax  = 32      // values inside values (calls, parentheses, + terms): stagers nest a few deep
	psStageMax = 16      // pipeline stages in front of a writer or iex: scripts use two or three
	psOutMax   = 4 << 20 // text a script prints: the reply keeps 4 MiB of a stream (shell.Clip)
	psListMax  = 1 << 16 // values in one comma list: a byte array spelled out as numbers is the longest a stager sends
)

// psGrow charges n bytes of a value the script builds to the run. It is false when the value is
// over psTextMax or the run is over psBuildMax; from then on no value of the run is emulated.
func (r *run) psGrow(n int) bool {
	if n > psTextMax {
		n = psBuildMax + 1
	}
	r.psBuilt = min(r.psBuilt+n, psBuildMax+1)
	return r.psBuilt <= psBuildMax
}

// psSize is the length of a string or byte array value.
func psSize(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case psBytes:
		return len(x)
	}
	return 0
}

// psBytes is a byte array value ([Convert]::FromBase64String, GetBytes): the string of its bytes.
type psBytes string

var (
	psStaticHead = regexp.MustCompile(`(?i)^\[\s*(?:system\s*\.\s*)?([a-z][\w.]*?)\s*\]\s*::\s*(\w+(?:\s*\.\s*\w+)?)\s*\(`)
	psEnvRef     = regexp.MustCompile(`(?i)^\$(?:env:(\w+)|\{env:(\w+)\})$`)
	psEncArg     = regexp.MustCompile(`(?i)^\[\s*(?:system\s*\.\s*)?text\s*\.\s*encoding\s*\]\s*::\s*(\w+)$`)
)

// psWriters are the cmdlets that write a file, by lower-case name or alias.
var psWriters = map[string]string{"out-file": "Out-File", "set-content": "Set-Content", "sc": "Set-Content", "add-content": "Add-Content", "ac": "Add-Content"}

// psParams are the parameters each cmdlet takes here.
var psParams = map[string][]string{
	"Out-File":    {"filepath", "path", "literalpath", "encoding", "append", "force", "nonewline", "width", "inputobject", "erroraction"},
	"Set-Content": {"path", "literalpath", "value", "encoding", "force", "nonewline", "erroraction"},
	"Add-Content": {"path", "literalpath", "value", "encoding", "force", "nonewline", "erroraction"},
	"Join-Path":   {"path", "childpath"},
	"Get-Content": {"path", "literalpath", "raw", "encoding", "erroraction"},
}

// psEncodings are the -Encoding names PowerShell 5.1 takes.
var psEncodings = map[string]bool{"unicode": true, "bigendianunicode": true, "utf8": true, "utf7": true, "utf32": true, "ascii": true,
	"default": true, "oem": true, "string": true, "unknown": true, "byte": true}

// psFile runs the statements this file emulates; done is false for any other statement.
func (r *run) psFile(c *call, st string) (done, ok bool) {
	if len(st) > 1 && st[0] == '(' && psClose(st, 0) == len(st)-1 { // (expr) prints its value as expr does
		st = strings.TrimSpace(st[1 : len(st)-1])
	}
	if left, target, appendTo, ok := psRedirect(st); ok { // > and >> are Out-File
		in, ok := r.psInput(c, left)
		if !ok {
			return true, false
		}
		if strings.EqualFold(target, "$null") { // > $null and >> $null discard the output
			return true, true
		}
		v, ok := r.psArg(c, target)
		if !ok {
			return true, false
		}
		if psNul(psText(v)) {
			return true, true
		}
		lines, ok := r.psInLines(&in, true)
		if !ok {
			return true, false
		}
		if p, e := r.psPut(psText(v), psJoinLines(lines, "\r\n"), "unicode", appendTo); e != "" {
			r.last = 1
			psWriteErr(c, "Out-File", st, p, e)
		}
		return true, true
	}
	stages := psSplit(st, '|')
	last := stages[len(stages)-1]
	head := strings.ToLower(psHead(last))
	iex := head == "iex" || head == "invoke-expression"
	cmdlet, writer := psWriters[head]
	if len(stages) > 1 {
		if !writer && !(iex && last == psHead(last)) {
			return false, false
		}
		if len(stages) > psStageMax { // each stage in front evaluates the ones before it again
			return true, false
		}
		in, ok := r.psInput(c, strings.Join(stages[:len(stages)-1], "|"))
		switch {
		case !ok:
			return true, false
		case iex:
			lines, ok := r.psInLines(&in, false)
			return true, ok && r.psScript(c, strings.Join(lines, "\n"))
		}
		return true, r.psWriteCmd(c, cmdlet, last, st, &in)
	}
	switch {
	case writer:
		return true, r.psWriteCmd(c, cmdlet, last, st, nil)
	case iex:
		arg := strings.TrimSpace(last[len(psHead(last)):])
		if name, rest, found := strings.Cut(arg, " "); found && len(name) > 1 && strings.HasPrefix("-command", strings.ToLower(name)) {
			arg = strings.TrimSpace(rest)
		}
		v, ok := r.psValue(c, arg)
		if !ok {
			return false, false // a download, say: the egress answer in psStatement
		}
		return true, r.psScript(c, psText(v))
	case head == "join-path":
		p, ok := r.psJoinPath(c, psFields(last)[1:])
		if ok {
			c.printf("%s\n", p)
		}
		return true, ok
	case psEnvRef.MatchString(st):
		v, _ := r.psValue(c, st)
		c.out.WriteString(psFormatValue(v))
		return true, true
	}
	if class, member, args, isCall := psStaticCall(st); isCall {
		v, ok := r.psCall(c, st, class, member, args)
		if !ok {
			return false, false
		}
		c.out.WriteString(psFormatValue(v))
		return true, true
	}
	if len(st) >= 2 && (st[0] == '\'' || st[0] == '"') && st[len(st)-1] == st[0] && len(psPlus(st)) == 1 { // a string alone prints itself
		v, ok := r.psWord(c, st) // a variable or $(...) with no value here leaves it to the model (psecho.go)
		if ok {
			c.out.WriteString(psFormatValue(v))
		}
		return true, ok
	}
	return false, false
}

// psScript runs text as Invoke-Expression does: its statements in order, here.
func (r *run) psScript(c *call, text string) bool {
	if r.iex >= psIexDepth || len(text) > psTextMax {
		return false
	}
	r.iex++
	defer func() { r.iex-- }()
	for _, st := range statements(text) {
		if r.spent() || !r.psStatement(c, st) || r.psBuilt > psBuildMax {
			return false
		}
		if psPrinted(c) {
			break
		}
	}
	return true
}

// psPrinted reports whether a script printed more than the reply keeps; the script stops there.
// shortcut: the statements after that point do not run, so their file writes are lost.
func psPrinted(c *call) bool {
	return c.out.Len()+c.err.Len() > psOutMax
}

// psIn is what the left side of a pipeline gives the last stage: a value, or the text a command printed.
type psIn struct {
	v      any
	out    string
	isText bool
}

// psInput evaluates the left side of a pipeline.
func (r *run) psInput(c *call, left string) (psIn, bool) {
	if v, ok := r.psValue(c, left); ok {
		return psIn{v: v}, true
	}
	sub := &call{}
	if !r.psStatement(sub, left) {
		return psIn{}, false
	}
	c.err.WriteString(sub.err.String())
	return psIn{out: sub.out.String(), isText: true}, true
}

// psInLines are the input's objects as text lines (see psLines).
func (r *run) psInLines(in *psIn, formatted bool) ([]string, bool) {
	if !in.isText {
		return r.psLines(in.v, formatted)
	}
	if in.out == "" {
		return nil, true
	}
	if len(in.out) > 2*psTextMax { // CR LF to LF at most halves it
		return nil, false
	}
	t := strings.TrimSuffix(strings.ReplaceAll(in.out, "\r\n", "\n"), "\n")
	if len(t)+strings.Count(t, "\n")+2 > psTextMax { // the lines and a CR LF each
		return nil, false
	}
	return strings.Split(t, "\n"), true
}

// psByteText is each byte's number as text.
var psByteText = func() (t [256]string) {
	for i := range t {
		t[i] = strconv.Itoa(i)
	}
	return t
}()

// psLines are v's objects as text lines: a byte array a number a line, an object as a table when
// formatted is set (Out-File). ok is false when the lines with a CR LF each pass psTextMax (a value
// given many times in a list must not build more), or the run is past its time.
func (r *run) psLines(v any, formatted bool) ([]string, bool) {
	var out []string
	n := 0
	add := func(l string) bool {
		if n += len(l) + 2; n > psTextMax {
			return false
		}
		out = append(out, l)
		return true
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case nil:
			return true
		case []any:
			for _, e := range x {
				if r.late() || !walk(e) {
					return false
				}
			}
			return true
		case psBytes:
			for i := 0; i < len(x); i++ {
				if !add(psByteText[x[i]]) {
					return false
				}
			}
			return true
		case map[string]any, psNet:
			if formatted {
				for _, l := range strings.Split(strings.TrimSuffix(psFormatValue(x), "\n"), "\n") {
					if !add(l) {
						return false
					}
				}
				return true
			}
		}
		return add(psText(v))
	}
	if !walk(v) {
		return nil, false
	}
	return out, true
}

// psJoinLines is lines, each ended by nl.
func psJoinLines(lines []string, nl string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteString(nl)
	}
	return b.String()
}

// psWriteCmd runs Out-File, Set-Content or Add-Content: stage is its words, in the pipeline's input
// (nil when it starts the statement).
func (r *run) psWriteCmd(c *call, cmdlet, stage, st string, in *psIn) bool {
	words := psFields(stage)[1:]
	var path, enc, nullParam string
	var vals []any
	hasVal, appendTo, noNL, quiet, pos := false, cmdlet == "Add-Content", false, false, 0
	pathName := map[bool]string{true: "FilePath", false: "Path"}[cmdlet == "Out-File"]
	for i := 0; i < len(words); i++ {
		w := words[i]
		if len(w) > 1 && w[0] == '-' && !psNum.MatchString(w) {
			name, a, colon := strings.Cut(w[1:], ":")
			p := psParam(cmdlet, name)
			if p == "append" || p == "force" || p == "nonewline" {
				appendTo, noNL = appendTo || p == "append", noNL || p == "nonewline"
				continue
			}
			if !colon {
				if i+1 >= len(words) {
					return false
				}
				i++
				a = words[i]
			}
			if (p == "filepath" || p == "path" || p == "literalpath") && strings.EqualFold(a, "$null") {
				nullParam = map[bool]string{true: "LiteralPath", false: pathName}[p == "literalpath"]
				continue
			}
			switch p {
			case "filepath", "path", "literalpath", "encoding":
				v, ok := r.psArg(c, a)
				if !ok {
					return false
				}
				if p == "encoding" {
					enc = strings.ToLower(psText(v))
				} else {
					path = psText(v)
				}
			case "value", "inputobject":
				var ok bool
				if vals, ok = r.psList(c, a); !ok {
					return false
				}
				hasVal = true
			case "width":
			case "erroraction":
				l := strings.ToLower(a)
				quiet = l == "silentlycontinue" || l == "ignore" || l == "0"
			default:
				return false
			}
			continue
		}
		switch {
		case pos == 0 && strings.EqualFold(w, "$null"):
			nullParam = pathName
		case pos == 0:
			v, ok := r.psArg(c, w)
			if !ok {
				return false
			}
			path = psText(v)
		case pos == 1 && cmdlet == "Out-File":
			v, ok := r.psArg(c, w)
			if !ok {
				return false
			}
			enc = strings.ToLower(psText(v))
		case pos == 1:
			var ok bool
			if vals, ok = r.psList(c, w); !ok {
				return false
			}
			hasVal = true
		default:
			return false
		}
		pos++
	}
	if nullParam != "" { // a binding error: the cmdlet does not run, whatever -ErrorAction says
		r.last = 1
		psRecord(c, st, cmdlet+" : Cannot bind argument to parameter '"+nullParam+"' because it is null.", "InvalidData: (:) ["+cmdlet+"], ParameterBindingValidationException",
			"ParameterArgumentValidationErrorNullNotAllowed,Microsoft.PowerShell.Commands."+strings.ReplaceAll(cmdlet, "-", "")+"Command")
		return true
	}
	if enc == "" {
		enc = map[bool]string{true: "unicode", false: "default"}[cmdlet == "Out-File"]
	}
	if path == "" || !psEncodings[enc] || cmdlet != "Out-File" && !hasVal && in == nil {
		return false // Set-Content and Add-Content would prompt for the value they need
	}
	if psNul(path) { // the NUL device takes the text and keeps nothing
		// shortcut: Set-Content and Add-Content to nul are taken to act as Out-File; record them on a lab host.
		return true
	}
	var text string
	if enc == "byte" { // -Encoding Byte writes a byte array's bytes as they are
		b, ok := r.psRaw(vals, in)
		if !ok {
			return false
		}
		text = b
	} else {
		var lines []string
		var ok bool
		if !hasVal && in != nil {
			lines, ok = r.psInLines(in, cmdlet == "Out-File")
		} else {
			lines, ok = r.psLines(vals, cmdlet == "Out-File")
		}
		if !ok {
			return false
		}
		nl := "\r\n"
		if noNL {
			nl = ""
		}
		text = psJoinLines(lines, nl)
	}
	if p, e := r.psPut(path, text, enc, appendTo); e != "" {
		r.last = 1
		if !quiet {
			psWriteErr(c, cmdlet, st, p, e)
		}
	}
	return true
}

// psByteList is a byte array's numbers joined by sep, at most psTextMax bytes of them: PowerShell
// prints a byte array one number a line.
func psByteList(b psBytes, sep string) string {
	var out strings.Builder
	for i := 0; i < len(b) && out.Len() < psTextMax; i++ {
		if i > 0 {
			out.WriteString(sep)
		}
		out.WriteString(strconv.Itoa(int(b[i])))
	}
	return out.String()
}

// psRaw is the bytes a byte array input holds: the values given, or the pipeline's. ok is false
// past psTextMax bytes or the run's time.
func (r *run) psRaw(vals []any, in *psIn) (string, bool) {
	if vals == nil && in != nil && !in.isText {
		vals = []any{in.v}
	}
	var b strings.Builder
	for _, v := range vals {
		if r.late() {
			return "", false
		}
		switch x := v.(type) {
		case psBytes:
			if b.Len()+len(x) > psTextMax {
				return "", false
			}
			b.WriteString(string(x))
		case float64:
			if x < 0 || x > 255 || x != float64(int(x)) || b.Len() >= psTextMax {
				return "", false
			}
			b.WriteByte(byte(x))
		default:
			return "", false
		}
	}
	return b.String(), len(vals) > 0
}

// psParam is the parameter of cmdlet that name abbreviates (PowerShell takes any unambiguous
// prefix), or "".
func psParam(cmdlet, name string) string {
	name = strings.ToLower(name)
	switch name {
	case "ea":
		return "erroraction"
	case "lp":
		return "literalpath"
	}
	found := ""
	for _, p := range psParams[cmdlet] {
		if p == name {
			return p
		}
		if strings.HasPrefix(p, name) {
			if found != "" {
				return ""
			}
			found = p
		}
	}
	return found
}

// psArg is a command argument's value: a bare word is a string, and one holding $ expands as a
// double-quoted string does.
func (r *run) psArg(c *call, w string) (any, bool) {
	switch {
	case w == "":
		return "", true
	case w[0] == '\'' || w[0] == '"' || w[0] == '(' || w[0] == '[' || psNum.MatchString(w):
		return r.psValue(c, w)
	case w[0] == '$':
		if v, ok := r.psValue(c, w); ok {
			return v, true
		}
	}
	if strings.Contains(w, "$") {
		s := r.psExpand(w)
		return s, r.psBuilt <= psBuildMax
	}
	return w, true
}

// psList is an argument that may be an array: values separated by commas, at most psListMax.
func (r *run) psList(c *call, w string) ([]any, bool) {
	args := psArgs(w)
	if len(args) > psListMax {
		return nil, false
	}
	var out []any
	for _, a := range args {
		if r.late() {
			return nil, false
		}
		v, ok := r.psArg(c, a)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// psPut writes text to path as the service identity: appended to what is there when appendTo is
// set. The file's size is that of text in enc, with the preamble (BOM) a new file gets; Byte writes
// the bytes as they are.
// shortcut: the file keeps the text, not its encoded bytes, so readers that decode the BOM
// (Get-Content, type, File.ReadAllText) see what PowerShell's would; a byte-exact read differs.
func (r *run) psPut(path, text, enc string, appendTo bool) (p, err string) {
	p = r.h.abs(path)
	canon, dir, exists := r.h.find(p)
	old, size := "", int64(0)
	if appendTo && exists && !dir {
		d, e := r.h.ReadFile(p)
		if e != "" {
			return p, e
		}
		old, size = d, r.h.size(canon)
	}
	if len(old)+len(text) > psTextMax {
		return p, errDiskFull
	}
	inf := FileInfo(r.tools, base(p), []byte(old+text))
	inf.Size = size + psEncoded(text, enc, size == 0)
	return p, r.h.write(p, inf.Data, inf)
}

// psEncoded is the size text takes in enc, with the encoding's preamble when bom is set.
func psEncoded(text, enc string, bom bool) int64 {
	n, pre := int64(utf8.RuneCountInString(text)), int64(0) // ANSI and OEM: a byte a character
	switch enc {
	case "unicode", "bigendianunicode", "string", "unknown":
		n, pre = 0, 2
		for _, ch := range text {
			n += 2
			if ch > 0xffff {
				n += 2
			}
		}
	case "utf8":
		n, pre = int64(len(text)), 3
	case "utf8nobom", "byte":
		n = int64(len(text))
	case "utf32":
		n, pre = 4*n, 4
	}
	if bom {
		n += pre
	}
	return n
}

// psWriteErr prints the error record a failed write gives: a cmdlet's, or a .NET method's
// exception (cmdlet is then "Name/argument count").
func psWriteErr(c *call, cmdlet, st, p, e string) {
	msg, exc := psIOError(e, p)
	switch cmdlet {
	case "Out-File":
		psRecord(c, st, cmdlet+" : "+msg, "OpenError: (:) [Out-File], "+exc, "FileOpenFailure,Microsoft.PowerShell.Commands.OutFileCommand")
	case "Set-Content", "Add-Content":
		cat, id := "PermissionDenied", "GetContentWriterUnauthorizedAccessError"
		switch exc {
		case "DirectoryNotFoundException":
			cat, id = "ObjectNotFound", "GetContentWriterDirectoryNotFoundError"
		case "PathTooLongException":
			cat, id = "InvalidArgument", "GetContentWriterPathTooLongError"
		case "IOException":
			cat, id = "WriteError", "GetContentWriterIOError"
		}
		psRecord(c, st, cmdlet+" : "+msg, cat+": ("+p+":String) ["+cmdlet+"], "+exc, id+",Microsoft.PowerShell.Commands."+strings.ReplaceAll(cmdlet, "-", "")+"Command")
	default:
		psException(c, st, cmdlet, msg, exc)
	}
}

// psException prints a .NET method's exception as PowerShell reports it; method is "Name/argument count".
func psException(c *call, st, method, msg, exc string) {
	name, n, _ := strings.Cut(method, "/")
	psRecord(c, st, `Exception calling "`+name+`" with "`+n+`" argument(s): "`+msg+`"`, "NotSpecified: (:) [], MethodInvocationException", exc)
}

func psRecord(c *call, st, head, category, id string) {
	line := firstLine(st)
	c.errorf("%s\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : %s\n    + FullyQualifiedErrorId : %s\n \n", head, line, strings.Repeat("~", min(len(line), 60)), category, id)
}

// psIOError is .NET's message and exception class for a failed file operation.
func psIOError(e, p string) (msg, exc string) {
	switch e {
	case errNoPath:
		return "Could not find a part of the path '" + p + "'.", "DirectoryNotFoundException"
	case errNotFound:
		return "Could not find file '" + p + "'.", "FileNotFoundException"
	case errDenied:
		return "Access to the path '" + p + "' is denied.", "UnauthorizedAccessException"
	case errDiskFull:
		return "There is not enough space on the disk.", "IOException"
	case errNameLong:
		return msgPathLong, "PathTooLongException"
	case errBadName:
		return msgBadPath, "ArgumentException"
	}
	return "The process cannot access the file '" + p + "' because it is being used by another process.", "IOException"
}

// psJoinPath is Join-Path [-Path] a [-ChildPath] b.
func (r *run) psJoinPath(c *call, words []string) (string, bool) {
	var parts [2]string
	var set [2]bool
	for i := 0; i < len(words); i++ {
		w, slot := words[i], 0
		if len(w) > 1 && w[0] == '-' {
			name, val, colon := strings.Cut(w[1:], ":")
			switch psParam("Join-Path", name) {
			case "path":
			case "childpath":
				slot = 1
			default:
				return "", false
			}
			if !colon {
				if i+1 >= len(words) {
					return "", false
				}
				i++
				val = words[i]
			}
			w = val
		} else if set[0] {
			slot = 1
		}
		if set[slot] {
			return "", false
		}
		v, ok := r.psArg(c, w)
		if !ok {
			return "", false
		}
		parts[slot], set[slot] = psText(v), true
	}
	if !set[0] || !set[1] || !r.psGrow(len(parts[0])+len(parts[1])+1) {
		return "", false
	}
	return psJoin(parts[0], parts[1]), true
}

// psNul reports whether path names the NUL device: Windows takes nul, with any extension, in any folder.
func psNul(path string) bool {
	name := strings.TrimRight(strings.ReplaceAll(path, "/", `\`), " ")
	name = name[strings.LastIndexByte(name, '\\')+1:]
	name, _, _ = strings.Cut(name, ".")
	return strings.EqualFold(strings.TrimSpace(name), "nul")
}

// psJoin joins two path parts with one backslash, as the FileSystem provider does.
func psJoin(a, b string) string {
	a, b = strings.ReplaceAll(a, "/", `\`), strings.ReplaceAll(b, "/", `\`)
	if a == "" {
		return b
	}
	return strings.TrimRight(a, `\`) + `\` + strings.TrimLeft(b, `\`)
}

// psStaticCall splits [Class]::Member(args) when the parenthesis after Member closes at the end of
// e. Class and member come lower-case, without "System." and blanks.
func psStaticCall(e string) (class, member, args string, ok bool) {
	m := psStaticHead.FindStringSubmatchIndex(e)
	if m == nil {
		return "", "", "", false
	}
	open := m[1] - 1
	if psClose(e, open) != len(e)-1 {
		return "", "", "", false
	}
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	return norm(e[m[2]:m[3]]), norm(e[m[4]:m[5]]), e[open+1 : len(e)-1], true
}

// psClose is the index of the parenthesis that closes the one at i, outside quotes; -1 if none.
func psClose(s string, i int) int {
	depth := 0
	var q byte
	for ; i < len(s); i++ {
		switch ch := s[i]; {
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '(':
			depth++
		case ch == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// psCall runs a static .NET call: Convert's Base64, Encoding's GetString and GetBytes, File's reads
// and writes, and Path.Combine. ok is false for a call it does not know.
func (r *run) psCall(c *call, st, class, member, args string) (any, bool) {
	a := psArgs(args)
	str := func(i int) (string, bool) {
		if i >= len(a) {
			return "", false
		}
		v, ok := r.psValue(c, a[i])
		if _, isBytes := v.(psBytes); isBytes {
			return "", false
		}
		return psText(v), ok
	}
	switch class + "::" + member {
	case "convert::frombase64string":
		s, ok := str(0)
		if !ok || len(a) != 1 || len(s) > psTextMax || !r.psGrow(base64.StdEncoding.DecodedLen(len(s))) {
			return nil, false
		}
		b, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' { // .NET skips white space
				return -1
			}
			return r
		}, s))
		if err != nil {
			psException(c, st, "FromBase64String/1", "The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters. ", "FormatException")
			r.last = 1
			return nil, true
		}
		return psBytes(b), true
	case "convert::tobase64string":
		if len(a) != 1 {
			return nil, false
		}
		v, ok := r.psValue(c, a[0])
		b, isBytes := v.(psBytes)
		if !ok || !isBytes || !r.psGrow(base64.StdEncoding.EncodedLen(len(b))) {
			return nil, false
		}
		return base64.StdEncoding.EncodeToString([]byte(b)), true
	case "io.file::readalltext":
		p, ok := str(0)
		if !ok || len(a) != 1 {
			return nil, false
		}
		d, e := r.h.ReadFile(p)
		if e != "" {
			msg, exc := psIOError(e, r.h.abs(p))
			psException(c, st, "ReadAllText/1", msg, exc)
			r.last = 1
			return nil, true
		}
		return d, r.psGrow(len(d))
	case "io.file::writealltext", "io.file::appendalltext", "io.file::writeallbytes":
		p, ok := str(0)
		if !ok || len(a) < 2 || len(a) > 3 || len(a) == 3 && member == "writeallbytes" {
			return nil, false
		}
		v, ok := r.psValue(c, a[1])
		b, isBytes := v.(psBytes)
		if !ok || isBytes != (member == "writeallbytes") {
			return nil, false // .NET would convert the argument or fail: the model's
		}
		text, enc := psText(v), "utf8nobom" // File.WriteAllText writes UTF-8 with no BOM
		if isBytes {
			text, enc = string(b), "byte"
		}
		if len(a) == 3 {
			m := psEncArg.FindStringSubmatch(strings.TrimSpace(a[2]))
			if m == nil {
				return nil, false
			}
			enc = map[string]string{"utf8": "utf8", "unicode": "unicode", "bigendianunicode": "unicode", "utf32": "utf32", "ascii": "ascii", "default": "default"}[strings.ToLower(m[1])]
			if enc == "" {
				return nil, false
			}
		}
		if q, e := r.psPut(p, text, enc, member == "appendalltext"); e != "" {
			name := map[string]string{"writealltext": "WriteAllText", "appendalltext": "AppendAllText", "writeallbytes": "WriteAllBytes"}[member]
			psWriteErr(c, name+"/"+strconv.Itoa(len(a)), st, q, e)
			r.last = 1
		}
		return nil, true
	case "io.path::combine":
		if len(a) < 2 {
			return nil, false
		}
		out := ""
		for i := range a {
			s, ok := str(i)
			if !ok {
				return nil, false
			}
			if !r.psGrow(len(out) + len(s) + 1) {
				return nil, false
			}
			switch s = strings.ReplaceAll(s, "/", `\`); {
			case strings.HasPrefix(s, `\`) || len(s) > 1 && s[1] == ':' || out == "":
				out = s // a rooted part starts again
			default:
				out = strings.TrimRight(out, `\`) + `\` + s
			}
		}
		return out, true
	}
	if enc, method, ok := strings.Cut(member, "."); ok && class == "text.encoding" && len(a) == 1 {
		v, ok := r.psValue(c, a[0])
		if !ok || psSize(v) > psTextMax {
			return nil, false
		}
		b, isBytes := v.(psBytes)
		switch {
		case method == "getstring" && isBytes:
			v, ok = psDecode(string(b), enc)
		case method == "getbytes" && !isBytes:
			v, ok = psEncode(psText(v), enc)
		default:
			return nil, false
		}
		return v, ok && r.psGrow(psSize(v)) // at most three times the input's size
	}
	return nil, false
}

// psDecode is Encoding.GetString for the encodings scripts use.
// shortcut: Default (the ANSI code page, 1252 here) decodes as UTF-8, which differs above 0x7F only.
func psDecode(b, enc string) (any, bool) {
	switch enc {
	case "utf8", "default":
		return strings.ToValidUTF8(b, "\uFFFD"), true
	case "ascii":
		return psASCII(strings.ToValidUTF8(b, "?")), true
	case "unicode", "bigendianunicode":
		u := make([]uint16, len(b)/2)
		for i := range u {
			lo, hi := b[2*i], b[2*i+1]
			if enc == "bigendianunicode" {
				lo, hi = hi, lo
			}
			u[i] = uint16(lo) | uint16(hi)<<8
		}
		s := string(utf16.Decode(u))
		if len(b)%2 == 1 {
			s += "\uFFFD"
		}
		return s, true
	}
	return nil, false
}

// psEncode is Encoding.GetBytes for the same encodings.
func psEncode(s, enc string) (any, bool) {
	switch enc {
	case "utf8", "default":
		return psBytes(s), true
	case "ascii":
		return psBytes(psASCII(s)), true
	case "unicode":
		return psBytes(utf16le(s)), true
	}
	return nil, false
}

// psASCII replaces each character above 0x7F with '?', as the ASCII encoding does.
func psASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 0x7f {
			return '?'
		}
		return r
	}, s)
}

// psValueMore gives the values psValue does not: $env: variables, static .NET calls, Join-Path and
// Get-Content.
func (r *run) psValueMore(c *call, e string) (any, bool) {
	if m := psEnvRef.FindStringSubmatch(e); m != nil {
		v, ok := r.getenv(m[1] + m[2])
		if !ok {
			return nil, true // an unset variable is $null
		}
		return v, true
	}
	if class, member, args, ok := psStaticCall(e); ok {
		return r.psCall(c, e, class, member, args)
	}
	w := psFields(e)
	if len(w) == 0 {
		return nil, false
	}
	switch strings.ToLower(w[0]) {
	case "join-path":
		p, ok := r.psJoinPath(c, w[1:])
		return p, ok
	case "get-content", "gc", "cat", "type":
		return r.psGetContent(c, e, w[1:])
	}
	return nil, false
}

// psGetContent is Get-Content's value: the file's lines, or with -Raw its whole text.
func (r *run) psGetContent(c *call, st string, words []string) (any, bool) {
	path, raw, quiet := "", false, false
	for i := 0; i < len(words); i++ {
		w := words[i]
		if len(w) > 1 && w[0] == '-' {
			name, a, colon := strings.Cut(w[1:], ":")
			p := psParam("Get-Content", name)
			if p == "raw" {
				raw = true
				continue
			}
			if !colon {
				if i+1 >= len(words) {
					return nil, false
				}
				i++
				a = words[i]
			}
			switch p {
			case "path", "literalpath":
				w = a
			case "encoding":
				continue
			case "erroraction":
				l := strings.ToLower(a)
				quiet = l == "silentlycontinue" || l == "ignore" || l == "0"
				continue
			default:
				return nil, false
			}
		}
		if path != "" {
			return nil, false
		}
		v, ok := r.psArg(c, w)
		if !ok {
			return nil, false
		}
		path = psText(v)
	}
	if path == "" {
		return nil, false
	}
	d, e := r.h.ReadFile(path)
	if e != "" {
		r.last = 1
		if !quiet {
			p := r.h.abs(path)
			psRecord(c, st, "Get-Content : Cannot find path '"+p+"' because it does not exist.", "ObjectNotFound: ("+p+":String) [Get-Content], ItemNotFoundException", "PathNotFound,Microsoft.PowerShell.Commands.GetContentCommand")
		}
		return nil, true
	}
	if raw {
		return d, r.psGrow(len(d))
	}
	if !r.psGrow(len(d) + 32*strings.Count(d, "\n")) { // each line is a value of its own
		return nil, false
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(d, "\r\n", "\n"), "\n"), "\n")
	if len(lines) == 1 {
		return lines[0], true
	}
	out := make([]any, len(lines))
	for i, l := range lines {
		out[i] = l
	}
	return out, true
}

// psExpand expands $x, $($x.prop) and $env:X in the body of a double-quoted string. A result over
// psTextMax uses up the run's budget (psGrow) and is "".
func (r *run) psExpand(body string) string {
	if !strings.Contains(body, "$") {
		return body
	}
	n, over := len(body), false
	s := psSub.ReplaceAllStringFunc(body, func(x string) string {
		if over {
			return ""
		}
		m := psSub.FindStringSubmatch(x)
		var v string
		switch {
		case m[3] != "" || m[4] != "":
			v, _ = r.getenv(m[3] + m[4])
		case m[5] != "":
			v = psText(r.vars[strings.ToLower(m[5])])
		default:
			v = psText(psMember(r.vars[strings.ToLower(m[1])], m[2]))
		}
		if n += len(v); n > psTextMax {
			over = true
			return ""
		}
		return v
	})
	if over {
		s = ""
		r.psGrow(psTextMax + 1)
	} else if !r.psGrow(len(s)) {
		s = ""
	}
	return s
}

// psArgs splits a method's arguments or an array on commas outside quotes and brackets.
func psArgs(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return psSplit(s, ',')
}

// psSplit splits s on sep outside quotes, parentheses, braces and brackets.
func psSplit(s string, sep byte) []string {
	var out []string
	var q byte
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '(' || ch == '{' || ch == '[':
			depth++
		case ch == ')' || ch == '}' || ch == ']':
			depth--
		case ch == sep && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// psFields splits a command into its words: on blanks outside quotes, parentheses, braces and brackets.
func psFields(s string) []string {
	var out []string
	var q byte
	depth, start := 0, -1
	for i := 0; i <= len(s); i++ {
		ch := byte(' ')
		if i < len(s) {
			ch = s[i]
		}
		switch {
		case q != 0:
			if ch == q {
				q = 0
			}
			continue
		case (ch == ' ' || ch == '\t') && depth <= 0:
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
			continue
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '(' || ch == '{' || ch == '[':
			depth++
		case ch == ')' || ch == '}' || ch == ']':
			depth--
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 { // an open quote runs to the end
		out = append(out, s[start:])
	}
	return out
}

// psRedirect splits "left > target" and "left >> target" (also 1>), outside quotes and brackets;
// ok is false for any other statement, and for the other streams' redirections (2>, *>), which the
// rest of the emulator answers.
func psRedirect(st string) (left, target string, appendTo, ok bool) {
	var q byte
	depth := 0
	for i := 0; i < len(st); i++ {
		switch ch := st[i]; {
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '(' || ch == '{' || ch == '[':
			depth++
		case ch == ')' || ch == '}' || ch == ']':
			depth--
		case ch == '>' && depth == 0:
			left = st[:i]
			if strings.HasSuffix(left, "1") && (len(left) == 1 || left[len(left)-2] == ' ') {
				left = left[:len(left)-1]
			} else if l := strings.TrimRight(left, "23456*"); len(l) < len(left) && (l == "" || strings.HasSuffix(l, " ")) {
				return "", "", false, false
			}
			rest := st[i+1:]
			if appendTo = strings.HasPrefix(rest, ">"); appendTo {
				rest = rest[1:]
			}
			w := psFields(rest)
			if strings.TrimSpace(left) == "" || len(w) != 1 || strings.HasPrefix(w[0], "&") {
				return "", "", false, false
			}
			return strings.TrimSpace(left), w[0], appendTo, true
		}
	}
	return "", "", false, false
}

// psHead is a stage's first word: up to a blank or a parenthesis.
func psHead(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t("); i >= 0 {
		return s[:i]
	}
	return s
}
