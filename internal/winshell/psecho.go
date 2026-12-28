package winshell

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Write-Output (echo, write) and Write-Host take their arguments as PowerShell's argument mode
// does, and the values recon one-liners print are known: [Environment]'s architecture, names and
// versions, [IntPtr]::Size, $PSVersionTable's versions, $true, $false, $null and .ToString(). An
// argument this file cannot evaluate leaves the statement to the model (uncovered): its text is
// never printed as it stands.

// psNet is a .NET object: its text (ToString, "$x"), how the console shows it alone, and the
// properties a script can read.
type psNet struct {
	text, shown string
	props       map[string]any
}

func (n psNet) String() string { return n.text }

const (
	psVersionNum      = "5.1.17763.6532"
	psVersionTableTxt = "\nName                           Value\n----                           -----\nPSVersion                      5.1.17763.6532\nPSEdition                      Desktop\nPSCompatibleVersions           {1.0, 2.0, 3.0, 4.0...}\nBuildVersion                   10.0.17763.6532\nCLRVersion                     4.0.30319.42000\nWSManStackVersion              3.0\nPSRemotingProtocolVersion      2.3\nSerializationVersion           1.1.0.1\n\n\n"
)

// psVersion is a System.Version: a missing part is -1, as .NET gives it.
func psVersion(s string) psNet {
	n := [4]int{-1, -1, -1, -1}
	for i, p := range strings.SplitN(s, ".", 4) {
		n[i], _ = strconv.Atoi(p)
	}
	return psNet{text: s, shown: fmt.Sprintf("\nMajor  Minor  Build  Revision\n-----  -----  -----  --------\n%-5d  %-5d  %-5d  %d\n\n\n", n[0], n[1], n[2], n[3]),
		props: map[string]any{"Major": float64(n[0]), "Minor": float64(n[1]), "Build": float64(n[2]), "Revision": float64(n[3])}}
}

// psVersionTable is $PSVersionTable on Windows Server 2019's PowerShell 5.1.
var psVersionTable = psNet{text: "System.Management.Automation.PSVersionHashTable", shown: psVersionTableTxt, props: map[string]any{
	"PSVersion": psVersion(psVersionNum), "PSEdition": "Desktop", "BuildVersion": psVersion("10.0.17763.6532"),
	"CLRVersion": psVersion("4.0.30319.42000"), "WSManStackVersion": psVersion("3.0"),
	"PSRemotingProtocolVersion": psVersion("2.3"), "SerializationVersion": psVersion("1.1.0.1"),
}}

// psOSVersion is [Environment]::OSVersion.
// shortcut: its table is written from memory of PowerShell 5.1's output, not recorded; record it on a Windows Server 2019 lab host.
var psOSVersion = psNet{text: "Microsoft Windows NT " + osVersion,
	shown: "\nPlatform ServicePack Version      VersionString\n-------- ----------- -------      -------------\n Win32NT             " + osVersion + " Microsoft Windows NT " + osVersion + "\n\n\n",
	props: map[string]any{"Platform": "Win32NT", "ServicePack": "", "Version": psVersion(osVersion), "VersionString": "Microsoft Windows NT " + osVersion}}

var (
	psToStr      = regexp.MustCompile(`(?is)^(.+)\.\s*tostring\s*\(\s*\)$`)
	psStaticProp = regexp.MustCompile(`(?i)^\[\s*(?:system\s*\.\s*)?(environment|intptr)\s*\]\s*::\s*(\w+)((?:\s*\.\s*\w+)*)$`)
	psAutoVar    = regexp.MustCompile(`(?i)^\$(null|true|false|psversiontable|host)((?:\s*\.\s*\w+)*)$`)
	psVarPath    = regexp.MustCompile(`(?i)^\$(?:\w+:)?\w+(?:\.\w+)*$`)
	psDotted     = regexp.MustCompile(`^\d+(?:\.\d+){2,}$`)
	// psNumLit is a number in argument mode in a form not emulated here: hex, an exponent, a type
	// suffix (l, d), a multiplier (kb ... pb), a + sign or a lone point.
	psNumLit = regexp.MustCompile(`(?i)^[-+]?(?:0x[0-9a-f]+|(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?)[ld]?(?:[kmgtp]b)?$`)
)

// psKnownMax is the longest expression psKnown reads; recon expressions are far shorter. psValue
// nests at most psNestMax deep, so one statement costs psKnown at most psNestMax+1 scans of this
// many bytes. A longer expression takes psValue's other paths.
const psKnownMax = 4 << 10

// psKnown gives the values this file knows: [Environment]::X and [IntPtr]::Size with their
// properties, $true, $false, $null, $PSVersionTable and $Host.Version with theirs, and X.ToString().
// done is false for any other expression, or one over psKnownMax; ok is false for one of these
// forms it does not know.
func (r *run) psKnown(c *call, e string) (v any, ok, done bool) {
	if e == "" || len(e) > psKnownMax || e[0] != '[' && e[0] != '$' && e[len(e)-1] != ')' {
		return nil, false, false
	}
	if m := psToStr.FindStringSubmatch(e); m != nil && psUnit(strings.TrimSpace(m[1])) {
		v, ok := r.psValue(c, strings.TrimSpace(m[1]))
		if !ok {
			return nil, false, true
		}
		s, ok := psToString(v)
		return s, ok, true
	}
	if m := psStaticProp.FindStringSubmatch(e); m != nil {
		v, ok := r.psStatic(strings.ToLower(m[1]), strings.ToLower(m[2]))
		if !ok {
			return nil, false, true
		}
		v, ok = psProps(v, m[3])
		return v, ok, true
	}
	if m := psAutoVar.FindStringSubmatch(e); m != nil {
		var v any
		path := strings.Join(strings.Fields(m[2]), "")
		switch strings.ToLower(m[1]) {
		case "true":
			v = true
		case "false":
			v = false
		case "psversiontable":
			v = psVersionTable
		case "host": // the console host's version is PowerShell's; the rest of $Host is not known here
			l := strings.ToLower(path)
			if l != ".version" && !strings.HasPrefix(l, ".version.") {
				return nil, false, true
			}
			v, path = psVersion(psVersionNum), path[len(".version"):]
		}
		v, ok := psProps(v, path)
		return v, ok, true
	}
	return nil, false, false
}

// psStatic is a static property of [Environment] or [IntPtr] that the host's records give.
func (r *run) psStatic(class, name string) (any, bool) {
	if class == "intptr" {
		return float64(8), name == "size" // a 64-bit process
	}
	switch name {
	case "is64bitoperatingsystem", "is64bitprocess": // the pool runs 64-bit (vb.go), and so does the powershell.exe it starts
		return true, true
	case "machinename":
		return r.h.Hostname, true
	case "username":
		u := r.h.identity().Name
		return u[strings.LastIndexByte(u, '\\')+1:], true
	case "userdomainname":
		d, _, found := strings.Cut(r.h.identity().Name, `\`)
		if !found || strings.EqualFold(d, "nt authority") {
			return nil, false // shortcut: the domain a service account reports is not recorded; the model answers
		}
		return strings.ToUpper(d), true
	case "processorcount":
		v, _ := r.getenv("NUMBER_OF_PROCESSORS")
		n, err := strconv.Atoi(v)
		return float64(n), err == nil
	case "currentdirectory":
		return r.h.Cwd, true
	case "systemdirectory":
		return `C:\Windows\system32`, true
	case "osversion":
		return psOSVersion, true
	case "version": // .NET Framework 4.8's CLR
		return psVersion("4.0.30319.42000"), true
	}
	return nil, false
}

// psProps follows a property path (".A.B"): an object's property ($null when it has none, as
// PowerShell gives it), a .NET value's known property, $null's $null. ok is false for a property
// not known here, such as a string's Length.
func psProps(v any, path string) (any, bool) {
	for _, p := range strings.Split(strings.Join(strings.Fields(path), ""), ".")[1:] {
		switch x := v.(type) {
		case nil:
		case map[string]any:
			v = nil
			for k, e := range x { // PowerShell property names ignore case
				if strings.EqualFold(k, p) {
					v = e
				}
			}
		case psNet:
			found := false
			for k, e := range x.props {
				if strings.EqualFold(k, p) {
					v, found = e, true
				}
			}
			if !found {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return v, true
}

// psToString is the value's ToString(); ok is false for $null (an error) and objects whose text is not known.
func psToString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool, float64:
		return psText(x), true
	case psNet:
		return x.text, true
	case psBytes:
		return "System.Byte[]", true
	case []any:
		return "System.Object[]", true
	}
	return "", false
}

// psUnit reports whether e is one operand a method call can follow: a quoted string, an
// expression in parentheses, a variable or property path, a static property, or a number.
func psUnit(e string) bool {
	switch {
	case e == "":
		return false
	case e[0] == '(':
		return psClose(e, 0) == len(e)-1
	case e[0] == '\'' || e[0] == '"':
		return psQuoteEnd(e) == len(e)-1
	case e[0] == '$':
		return psVarPath.MatchString(e)
	case e[0] == '[':
		return psStaticProp.MatchString(e)
	}
	return psNum.MatchString(e)
}

// psQuoteEnd is the index of the quote that closes the one at s[0]: a doubled quote, and in double
// quotes a backtick, escape; -1 if none.
func psQuoteEnd(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '`':
			i++
		case s[i] == q && i+1 < len(s) && s[i+1] == q:
			i++
		case s[i] == q:
			return i
		}
	}
	return -1
}

// psVarsKnown reports whether every variable s names outside single quotes has a value here (see
// psVarValue). A script that uses one PowerShell sets itself ($PID, $HOME, $_ ...) goes to the model.
func (r *run) psVarsKnown(s string) bool {
	dq := false
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '`':
			i++
		case ch == '"':
			dq = !dq
		case ch == '\'' && !dq:
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return true // an open quote: the value fails later
			}
			i += j + 1
		case ch == '$':
			name, n, ok := psVarName(s[i+1:])
			if !ok {
				return false
			}
			if name != "" && !r.psVarKnown(name) {
				return false
			}
			i += n
		}
	}
	return true
}

// psVarName reads the variable name after a $: name, ${name} or scope:name. n is the bytes read;
// name is "" when no name follows ($( or a lone $).
func psVarName(s string) (name string, n int, ok bool) {
	if strings.HasPrefix(s, "{") {
		j := strings.IndexByte(s, '}')
		if j < 0 {
			return "", 0, false
		}
		return s[1:j], j + 1, true
	}
	if s != "" && strings.ContainsAny(s[:1], "$?^") { // $$, $? and $^: automatic values not kept here
		return "", 0, false
	}
	word := func(i int) int {
		for i < len(s) && (s[i] == '_' || s[i] >= '0' && s[i] <= '9' || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z') {
			i++
		}
		return i
	}
	n = word(0)
	if n > 0 && n+1 < len(s) && s[n] == ':' {
		if m := word(n + 1); m > n+1 {
			n = m
		}
	}
	return s[:n], n, true
}

// psVarKnown reports whether the variable has a value here.
func (r *run) psVarKnown(name string) bool {
	_, ok := r.psVarValue(nil, name)
	return ok
}

// psVarValue is a variable's value inside a string: the script's, $env:X ($null when unset), one
// psKnown gives, or $null for one this powershell.exe never set (Set-StrictMode is off). ok is false
// for a variable PowerShell sets itself (psAutoVars) and for a drive-qualified name ($variable:x,
// ${C:\file}), whose values are not kept here.
// shortcut: a variable a common parameter sets (Start-Process -ErrorVariable e) is not kept, so it
// reads as $null.
func (r *run) psVarValue(c *call, name string) (any, bool) {
	l := strings.ToLower(name)
	for _, scope := range []string{"global:", "script:", "local:", "private:"} {
		l = strings.TrimPrefix(l, scope)
	}
	if strings.HasPrefix(l, "env:") {
		v, set := r.psGetenv(l[4:])
		if !set {
			return nil, true
		}
		return v, true
	}
	if v, found := r.vars[l]; found {
		return v, true
	}
	if m := psAutoVar.FindStringSubmatch("$" + l); m != nil && m[2] == "" && l != "host" {
		v, ok, _ := r.psKnown(c, "$"+l)
		return v, ok
	}
	if strings.Contains(l, ":") || psAutoVars[l] || strings.HasSuffix(l, "preference") {
		return nil, false
	}
	return nil, true
}

// psAutoVars are the variables Windows PowerShell 5.1 sets itself, lower case, besides the
// *Preference ones and those psKnown gives: their values are not kept here.
var psAutoVars = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`_ args input pid home pwd pshome profile psscriptroot pscommandpath myinvocation error
		lastexitcode executioncontext shellid psculture psuiculture psboundparameters matches stacktrace ofs host psitem this
		foreach switch sender event eventargs eventsubscriber pscmdlet psdebugcontext pssenderinfo consolefilename
		nestedpromptlevel psedition psemailserver psdefaultparametervalues pssessionapplicationname
		pssessionconfigurationname pssessionoption outputencoding formatenumerationlimit errorview maximumaliascount
		maximumdrivecount maximumerrorcount maximumfunctioncount maximumhistorycount maximumvariablecount transcript
		logcommandhealthevent logcommandlifecycleevent logenginehealthevent logenginelifecycleevent
		logproviderhealthevent logproviderlifecycleevent`) {
		m[n] = true
	}
	return m
}()

// psGetenv is $env:NAME: the process environment, without cmd's dynamic variables (%CD%, %DATE% ...).
func (r *run) psGetenv(name string) (string, bool) {
	for k, v := range r.h.Env {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// psEscape is the character a backtick escape gives in Windows PowerShell 5.1.
func psEscape(ch byte) string {
	if s, ok := map[byte]string{'0': "\x00", 'a': "\a", 'b': "\b", 'f': "\f", 'n': "\n", 'r': "\r", 't': "\t", 'v': "\v"}[ch]; ok {
		return s
	}
	return string(ch)
}

// psExpandAll expands an expandable string's body as PowerShell does: $x, ${x}, $env:X, $(expr),
// backtick escapes and doubled quotes. ok is false for a variable or subexpression with no value
// here, or a result over psTextMax.
func (r *run) psExpandAll(c *call, body string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		switch ch := body[i]; {
		case ch == '`' && i+1 < len(body):
			i++
			b.WriteString(psEscape(body[i]))
		case ch == '"' && i+1 < len(body) && body[i+1] == '"':
			b.WriteByte('"')
			i++
		case ch == '$' && i+1 < len(body) && body[i+1] == '(':
			end := psClose(body, i+1)
			if end < 0 {
				return "", false
			}
			v, ok := r.psValue(c, strings.TrimSpace(body[i+2:end]))
			if !ok || !r.psAppend(&b, v) {
				return "", false
			}
			i = end
		case ch == '$':
			name, n, ok := psVarName(body[i+1:])
			if !ok {
				return "", false
			}
			if name == "" {
				b.WriteByte('$')
				continue
			}
			v, ok := r.psVarValue(c, name)
			if !ok || !r.psAppend(&b, v) {
				return "", false
			}
			i += n
		default:
			b.WriteByte(ch)
		}
		if b.Len() > psTextMax {
			r.psGrow(psTextMax + 1)
			return "", false
		}
	}
	s := b.String()
	return s, r.psGrow(len(s))
}

// psAppend adds v's text to an expansion. It is false, and uses up the run's budget, when the text
// is too long (psTextCap) or makes the expansion longer than psTextMax.
func (r *run) psAppend(b *strings.Builder, v any) bool {
	s, fits := psTextCap(v)
	if !fits || b.Len()+len(s) > psTextMax {
		r.psGrow(psTextMax + 1)
		return false
	}
	b.WriteString(s)
	return true
}

// psTextCap is psText for a value that may be an array of many long items, such as a comma list
// that names one long variable psListMax times. It stops joining once the text passes psTextMax,
// so it holds at most psTextMax plus one item's text (a value is at most psTextMax when built).
// fits is false then, and for arrays nested deeper than psNestMax.
func psTextCap(v any) (s string, fits bool) {
	var b strings.Builder
	fits = psTextTo(&b, v, 0)
	return b.String(), fits
}

func psTextTo(b *strings.Builder, v any, depth int) bool {
	a, isArr := v.([]any)
	switch {
	case !isArr:
		b.WriteString(psText(v))
	case depth > psNestMax:
		return false
	default:
		for i, e := range a {
			if i > 0 {
				b.WriteByte(' ') // $OFS, as psText joins
			}
			if !psTextTo(b, e, depth+1) {
				return false
			}
		}
	}
	return b.Len() <= psTextMax
}

// psWord is one argument's value in argument mode: a quoted string, a variable or an expression
// in parentheses, a number, or a bare word as text (a $ in it expands), such as an address with
// its port, a path, a status marker ([+]) or a variable with a path glued on. ok is false for forms
// not emulated (@(...), {...}, backticks, a word glued to a quote, numbers such as 0x10 or 1kb).
func (r *run) psWord(c *call, w string) (any, bool) {
	if w == "" || !r.psVarsKnown(w) {
		return nil, false
	}
	switch {
	case w[0] == '\'':
		if psQuoteEnd(w) != len(w)-1 {
			return nil, false
		}
		return strings.ReplaceAll(w[1:len(w)-1], "''", "'"), true
	case w[0] == '"':
		if psQuoteEnd(w) != len(w)-1 {
			return nil, false
		}
		return r.psExpandAll(c, w[1:len(w)-1])
	case w[0] == '(':
		if psClose(w, 0) != len(w)-1 {
			return nil, false
		}
		if a := psArgs(w[1 : len(w)-1]); len(a) > 1 { // (a, b) is an array
			if len(a) > psListMax {
				return nil, false
			}
			out := make([]any, 0, len(a))
			for _, e := range a {
				v, ok := r.psValue(c, e)
				if !ok || e == "" {
					return nil, false
				}
				out = append(out, v)
			}
			return out, true
		}
		return r.psValue(c, w)
	case w[0] == '$':
		if name, n, ok := psVarName(w[1:]); ok && name != "" && 1+n < len(w) && strings.ContainsAny(w[1+n:2+n], `\/`) {
			// $env:USERPROFILE\Desktop: a variable with a path glued on is one expandable string
			if strings.ContainsAny(w[1+n:], "`'\"(){}[]<>&,;|@") {
				return nil, false
			}
			return r.psExpandAll(c, w)
		}
		return r.psValue(c, w)
	case psNum.MatchString(w):
		return r.psValue(c, w)
	case psDotted.MatchString(w): // an address or a version is not a number: it stays text
		return w, true
	case psNumLit.MatchString(w):
		return nil, false
	case strings.ContainsAny(w[:1], "@{#") || strings.ContainsAny(w, "`'\"(){}<>&,;| \t"):
		// [ is not special in argument mode: [+] and [math]::pi are text. A blank is in a word only
		// inside brackets (psFields), where PowerShell ends the word.
		return nil, false
	case strings.Contains(w, "$"):
		return r.psExpandAll(c, w)
	}
	return w, true
}

// psWordList is an argument that may be an array: words separated by commas.
func (r *run) psWordList(c *call, w string) (any, bool) {
	a := psArgs(w)
	if len(a) == 1 {
		return r.psWord(c, w)
	}
	if len(a) > psListMax {
		return nil, false
	}
	out := make([]any, 0, len(a))
	for _, e := range a {
		v, ok := r.psWord(c, e)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// psWriteParams are the cmdlets' own parameters; psCommonParams are the common ones, which are
// not emulated. A parameter name may be any prefix that names one of them alone.
var (
	psWriteParams = map[bool][]string{
		false: {"inputobject", "noenumerate"},
		true:  {"object", "nonewline", "separator", "foregroundcolor", "backgroundcolor"},
	}
	psCommonParams = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction", "errorvariable",
		"warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable"}
	psColors = []string{"black", "darkblue", "darkgreen", "darkcyan", "darkred", "darkmagenta", "darkyellow", "gray",
		"darkgray", "blue", "green", "cyan", "red", "magenta", "yellow", "white"}
)

// psWriteParam is the cmdlet's own parameter that name names, or "" (a common parameter, an
// ambiguous prefix, or none).
func psWriteParam(host bool, name string) string {
	name = strings.ToLower(name)
	found := ""
	for _, p := range append(slices.Clone(psWriteParams[host]), psCommonParams...) {
		if p == name {
			found = p
			break
		}
		if strings.HasPrefix(p, name) {
			if found != "" {
				return ""
			}
			found = p
		}
	}
	if slices.Contains(psCommonParams, found) {
		return ""
	}
	return found
}

// psParamWord reports whether an argument-mode word names a parameter: a - followed by a letter,
// _ or ?. Any other word that starts with - is a value, such as -5 or ---.
func psParamWord(w string) bool {
	return len(w) >= 2 && w[0] == '-' && (w[1]|0x20 >= 'a' && w[1]|0x20 <= 'z' || w[1] == '_' || w[1] == '?')
}

// psWrite runs Write-Output (echo, write) or Write-Host; false leaves the statement to the model.
func (r *run) psWrite(c *call, st string) bool {
	words := psFields(st)
	host := strings.EqualFold(words[0], "write-host")
	var vals []any
	sep, newline, named, pos := " ", true, false, false
	for i := 1; i < len(words); i++ {
		w := words[i]
		switch l := strings.ToLower(w); {
		case l == "2>&1" || l == "2>$null": // the error stream: these cmdlets write none to it
			continue
		case l == "2>" && i+1 < len(words) && strings.EqualFold(words[i+1], "$null"):
			i++
			continue
		case w == "--" || w == "--%": // end of parameters, stop-parsing: not emulated
			return false
		}
		if !psParamWord(w) {
			if w[0] == '#' { // a comment statements() left: not one that starts a word
				return false
			}
			v, ok := r.psWordList(c, w)
			if !ok {
				return false
			}
			vals, pos = append(vals, v), true
			continue
		}
		name, arg, colon := strings.Cut(w[1:], ":")
		p := psWriteParam(host, name)
		switch p {
		case "":
			return false // PowerShell's binding error, or a common parameter
		case "noenumerate", "nonewline":
			on := true
			if colon {
				switch strings.ToLower(arg) {
				case "$true":
				case "$false":
					on = false
				default:
					return false
				}
			}
			if p == "nonewline" {
				newline = !on
			}
			continue
		}
		if !colon {
			if i+1 >= len(words) {
				return false
			}
			i++
			arg = words[i]
		}
		v, ok := r.psWordList(c, arg)
		if !ok {
			return false
		}
		switch p {
		case "inputobject", "object":
			if named {
				return false
			}
			vals, named = append(vals, v), true
		case "separator":
			var b strings.Builder
			if !r.psAppend(&b, v) {
				return false
			}
			sep = b.String()
		default: // a colour changes nothing in the text
			if n, isNum := v.(float64); isNum && n >= 0 && n < 16 && n == float64(int(n)) {
				continue
			}
			if s, isStr := v.(string); !isStr || !slices.Contains(psColors, strings.ToLower(s)) {
				return false
			}
		}
	}
	if named && pos { // the value is bound once: another one is a binding error
		return false
	}
	if host {
		return r.psHostText(c, vals, sep, newline)
	}
	if len(vals) == 0 {
		return false // -InputObject is mandatory: PowerShell would prompt for it
	}
	return r.psOutput(c, vals)
}

// psOutput prints what Write-Output passes on: each item of its arrays a line, or one object alone
// (a .NET value, a web cmdlet's result) as the console formats it. Objects mixed with other values
// are formatted in ways not kept here: false. The text stops past psOutMax.
func (r *run) psOutput(c *call, vals []any) bool {
	if len(vals) == 1 {
		switch x := vals[0].(type) {
		case psNet, map[string]any, psBytes:
			c.out.WriteString(psFormatValue(x))
			return true
		case []any:
			if len(x) > 0 && !slices.ContainsFunc(x, func(e any) bool { _, obj := e.(map[string]any); return !obj }) {
				if _, fits := psTextCap(x); !fits { // many references to one large object: its table is not built here
					return false
				}
				c.out.WriteString(psFormatValue(x))
				return true
			}
		}
	}
	return psWalk(c, vals, 0, func(v any) bool {
		switch x := v.(type) {
		case nil:
		case string, bool, float64:
			c.out.WriteString(psText(x) + "\n")
		case psBytes:
			c.out.WriteString(psFormatValue(x))
		default:
			return false
		}
		return true
	})
}

// psHostText prints Write-Host's values: the items of its arrays as text, joined by sep.
func (r *run) psHostText(c *call, vals []any, sep string, newline bool) bool {
	first, one := true, len(vals) == 1
	ok := psWalk(c, vals, 0, func(v any) bool {
		var s string
		switch x := v.(type) {
		case nil:
			if !one {
				return false // how Write-Host spaces a $null among other values is not recorded
			}
		case string, bool, float64, psNet:
			s = psText(x)
		case psBytes:
			s = psByteList(x, sep)
		default:
			return false
		}
		if !first {
			c.out.WriteString(sep)
		}
		c.out.WriteString(s)
		first = false
		return true
	})
	if ok && newline {
		c.out.WriteString("\n")
	}
	return ok
}

// psWalk calls f on each value, going into arrays (at most psNestMax deep); it stops with true when
// the text printed passes psOutMax, as the script does then (psPrinted).
func psWalk(c *call, vals []any, depth int, f func(any) bool) bool {
	if depth > psNestMax {
		return false
	}
	for _, v := range vals {
		if psPrinted(c) {
			return true
		}
		if a, isArr := v.([]any); isArr {
			if !psWalk(c, a, depth+1, f) {
				return false
			}
			continue
		}
		if !f(v) {
			return false
		}
	}
	return true
}
