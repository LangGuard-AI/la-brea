package winshell

import (
	"cmp"
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"labrea/internal/shell"
)

// InjectRequest is a request whose path may carry injected VB.NET (NemesIIS, CVE-2026-142748).
type InjectRequest struct {
	Host    *Host             `json:"host"`
	Path    string            `json:"path"`              // decoded request path
	Headers map[string]string `json:"headers,omitempty"` // lower-case name -> first value, for Request.Headers(...)
	Query   map[string]string `json:"query,omitempty"`   // lower-case name -> first value, for Request.QueryString(...)
	Form    map[string]string `json:"form,omitempty"`    // the urlencoded body, likewise, for Request.Form(...)
	Cookies map[string]string `json:"cookies,omitempty"` // likewise, for Request.Cookies(...)
	Root    string            `json:"root,omitempty"`    // the site's folder, for HttpRuntime.AppDomainAppPath
	Vars    map[string]string `json:"vars,omitempty"`    // upper-case name -> the server variables IIS sets (REMOTE_ADDR, URL...)
	Tools   []Tool            `json:"tools"`
	Body    *InjectBody       `json:"body,omitempty"` // the request body, as the core read it; nil when none was sent
	// App is the session's app domain on the site. Nil (tests of the engine alone) keeps no state
	// between requests: a built page's Shared Sub New then never runs again.
	App *AppDomain `json:"app,omitempty"`
}

// InjectBody is what the core read of the request body: never the bytes of a binary.
type InjectBody struct {
	Length int64      `json:"length"`           // Content-Length (0 when unsized): Request.ContentLength
	Read   int        `json:"read"`             // bytes read: Request.TotalBytes
	Kind   string     `json:"kind,omitempty"`   // dotnet, pe, elf, script, or "" for data (the sandbox's file inspection)
	Text   string     `json:"text,omitempty"`   // the first 64 KiB, when the body is UTF-8 text without NUL
	SHA256 string     `json:"sha256,omitempty"` // of the bytes read, which the cache keeps for bytes stored there
	Exe    *shell.Exe `json:"exe,omitempty"`    // the sandbox's inspection, likewise
}

// Load is one Assembly.Load call of the code: where its bytes came from and what they are.
type Load struct {
	Source string     `json:"source"`           // body or code: the request body (this one's, or an earlier one's from the cache) or bytes the code made
	Size   int        `json:"size"`             // bytes given
	SHA256 string     `json:"sha256,omitempty"` // code bytes and bytes from the cache (the core hashed this request's body)
	Exe    *shell.Exe `json:"exe,omitempty"`    // likewise, inspected in the sandbox
	OK     bool       `json:"ok"`               // a .NET assembly: the load succeeded
	Cache  string     `json:"cache,omitempty"`  // the HttpRuntime.Cache key the bytes came from
}

// LoadsMax bounds the Assembly.Load calls inspected per request; a later one is logged as unparsed.
const LoadsMax = 4

// InjectResponse is what the injected code would have done. Nothing is compiled or run: the code
// is read statement by statement and only known effects are emulated.
type InjectResponse struct {
	Out
	Signs    []string                `json:"signs"`
	Injected bool                    `json:"injected"`
	Cached   bool                    `json:"cached,omitempty"` // an earlier request built the page: its Shared Sub New does not run again
	Error    string                  `json:"error,omitempty"`  // a compile error, or an exception the page did not catch
	Code     string                  `json:"code,omitempty"`
	Headers  [][2]string             `json:"headers,omitempty"`
	Body     string                  `json:"body,omitempty"`
	Unparsed []string                `json:"unparsed,omitempty"` // statements with no emulation
	Changes  map[string]shell.Change `json:"changes,omitempty"`
	Loads    []Load                  `json:"loads,omitempty"`   // the first LoadsMax Assembly.Load calls
	App      *AppChange              `json:"app,omitempty"`     // what the code changed in its app domain
	Inputs   []Input                 `json:"inputs,omitempty"`  // the request values the code read, the first InputsMax
	Invokes  []Invoke                `json:"invokes,omitempty"` // calls on loaded assemblies, the first InvokesMax: none ran
}

var (
	reCookieless = regexp.MustCompile(`\([SXAF]\([^)]*\)\)`)
	reDots       = regexp.MustCompile(`(^|/)\.{3,}(/|$)`)
	smartQuotes  = strings.NewReplacer("\u201c", `"`, "\u201d", `"`, "\u2018", `'`, "\u2019", `'`, "\uff02", `"`)
)

// Signs lists TrustedSec's request signs present in a path.
func Signs(path string) []string {
	var s []string
	lp := strings.ToLower(path)
	if reCookieless.MatchString(path) {
		s = append(s, "cookieless")
	}
	if reDots.MatchString(path) {
		s = append(s, "dots")
	}
	if strings.Contains(lp, "winsxs") && strings.Contains(lp, "aspnet_webadmin") {
		s = append(s, "webadmin")
	}
	if strings.ContainsAny(path, "\u201c\u201d\uff02") {
		s = append(s, "unicode_quote")
	}
	if strings.ContainsAny(path, "\u2028\u2029") {
		s = append(s, "line_separator")
	}
	return s
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Inject reads the VB.NET a NemesIIS request carries and emulates its effects as the app pool account.
func Inject(req InjectRequest) (resp InjectResponse) {
	h := req.Host
	h.Cwd, h.Conn = `C:\Windows\System32\inetsrv`, HTTPConn(req.Vars)
	resp.Signs = Signs(req.Path)
	// The page is the path up to its .aspx, without the cookieless token; what follows is path info.
	page := reToken.ReplaceAllString(req.Path, "")
	loc := reASPX.FindStringIndex(page)
	if loc == nil {
		return resp
	}
	page = page[:loc[1]]
	s := Signs(page)
	if !has(s, "dots") || !has(s, "unicode_quote") && !has(s, "line_separator") {
		return resp
	}
	// Legacy path handling reads a segment of three or more dots as "..": the page must exist where
	// that lands from the web root (the default site's if none is given), else IIS answers 404 (a
	// WinSxS name from another build, say).
	segs := strings.Split(page, "/")
	for i, g := range segs {
		if len(g) > 2 && strings.Trim(g, ".") == "" {
			segs[i] = ".."
		}
	}
	target, dir, found := h.find(h.abs(cmp.Or(req.Root, `C:\inetpub\wwwroot`) + strings.Join(segs, `\`)))
	code := extractVB(req.Path)
	if !found || dir || code == "" {
		return resp
	}
	resp.Injected, resp.Code = true, code
	body, framed, ok := vbFrame(vbStatements(code))
	// A page with no Language directive (the WinSxS copies) builds as VB, ASP.NET's default; on a C#
	// page the quote does not end the #line string, so the build fails.
	if m := langRe.FindStringSubmatch(h.Files[target]); !ok || m != nil && !strings.EqualFold(m[1], "vb") {
		resp.Error = "compilation error" // the failed build leaves no assembly, so the next request compiles again
		return resp
	}
	defer func() { resp.Changes = h.Changes }()
	// The page builds once per virtual path, which the cookieless token is not part of.
	const directive = `<%@ Page Language="VB" %>`
	built, id := h.compile(page, directive), h.buildID(page, directive)
	// A type initialiser runs once per build and app domain: again after the app pool recycles,
	// from the assembly already built.
	if framed && len(built) == 0 && (req.App == nil || slices.Contains(req.App.Inited, id)) {
		resp.Cached = true
		return resp
	}
	resp.Events = append(resp.Events, built...)
	e := &vbEval{h: h, req: &req, resp: &resp, vars: map[string]string{}, objs: map[string]vbObj{}, items: map[string]string{},
		asm: "App_Web_" + id + ", Version=0.0.0.0, Culture=neutral, PublicKeyToken=null", app: req.App.Clone(), chg: &AppChange{}}
	if framed {
		e.app.init(id)
		e.chg.Inited = []string{id}
	}
	e.run(body)
	resp.Out.bound() // the request's own events and units, with its runs' (outcap.go)
	resp.Error = e.exc
	if req.App != nil && !e.chg.empty() {
		resp.App = e.chg
	}
	return resp
}

var (
	reToken     = regexp.MustCompile(`/\([SXAF]\([^)]*\)\)`)
	reASPX      = regexp.MustCompile(`(?i)\.aspx(/|$)`)
	rePragmaEnd = regexp.MustCompile(`^,\s*\d+\s*\)$`)
	reIfSym     = regexp.MustCompile(`(?i)^#If\s+([A-Za-z_]\w*)\s*=\s*0$`)
	reEndSub    = regexp.MustCompile(`(?i)^End\s+Sub$`)
	reSubNew    = regexp.MustCompile(`(?i)^Shared\s+Sub\s+New(\s*\(\s*\))?$`)
	reSubCtrl   = regexp.MustCompile(`(?i)^Sub\s+[A-Za-z_]\w*\s*\(\s*(ByVal\s+)?__ctrl(\s+As\s+[\w.]+)?\s*\)$`)
	reConstSym  = regexp.MustCompile(`(?i)^#Const\s+([A-Za-z_]\w*)\s*=\s*0*[1-9]\d*$`)
	reEndIf     = regexp.MustCompile(`(?i)^#End\s*If$`)
	reFramed    = regexp.MustCompile(`(?i)^(#|(Shared\s+)?Sub\b|End\s+Sub$)`)
	reTry       = regexp.MustCompile(`(?i)^Try$`)
	reCatch     = regexp.MustCompile(`(?i)^Catch(?:\s+([A-Za-z_]\w*)(?:\s+As\s+([\w.]+))?)?$`)
	reFinally   = regexp.MustCompile(`(?i)^Finally$`)
	reEndTry    = regexp.MustCompile(`(?i)^End\s+Try$`)
)

// vbFrame unwraps the frame every public NemesIIS tool injects. The path is written into the
// generated page source more than once: ",1)" closes the first #ExternalSource, "#If P=0" ...
// "#Const P=1" "#EndIf" hides the later copies, "End Sub" ends the generated method, the payload is
// the body of "Shared Sub New" (the page type's initialiser), and "Sub R(__ctrl)" takes the rest of
// the method. Code with none of these lines is read as bare statements. ok is false for code that
// would not compile.
func vbFrame(st []string) (body []string, framed, ok bool) {
	if !slices.ContainsFunc(st, reFramed.MatchString) {
		return st, false, blocksOK(st)
	}
	n := len(st)
	if n < 8 || !rePragmaEnd.MatchString(st[0]) || !reEndSub.MatchString(st[2]) || !reSubNew.MatchString(st[3]) {
		return nil, true, false
	}
	sym := reIfSym.FindStringSubmatch(st[1])
	k := slices.IndexFunc(st[4:], reEndSub.MatchString) + 4
	if sym == nil || k < 4 || k+4 != n || !reSubCtrl.MatchString(st[k+1]) || !reEndIf.MatchString(st[k+3]) {
		return nil, true, false
	}
	if c := reConstSym.FindStringSubmatch(st[k+2]); c == nil || !strings.EqualFold(c[1], sym[1]) {
		return nil, true, false // the later copies of the path would compile a second Shared Sub New
	}
	return st[4:k], true, blocksOK(st[4:k])
}

// blocksOK reports whether every Try has its End Try and no Catch or Finally stands outside one.
func blocksOK(st []string) bool {
	depth := 0
	for _, s := range st {
		switch {
		case reTry.MatchString(s):
			depth++
		case reEndTry.MatchString(s):
			depth--
		case depth == 0 && (reCatch.MatchString(s) || reFinally.MatchString(s)):
			return false
		}
		if depth < 0 {
			return false
		}
	}
	return depth == 0
}

// run reads statements in order; the first Catch of a Try block that names the exception's class
// (or a base of it, or none) takes an exception a statement raised.
func (e *vbEval) run(st []string) {
	for i := 0; i < len(st) && !e.stop && e.exc == "" && e.steps < maxStatements; i++ {
		e.steps++
		if !reTry.MatchString(st[i]) {
			e.memo, e.failed = nil, nil // a load is read once a statement
			if !e.statement(st[i]) && e.exc == "" {
				e.resp.Unparsed = append(e.resp.Unparsed, st[i])
			}
			continue
		}
		var catches []int
		fin, end := -1, i
		for depth := 0; ; end++ { // blocksOK has checked that the End Try is there
			s := st[end]
			if reTry.MatchString(s) {
				depth++
			} else if reEndTry.MatchString(s) {
				if depth--; depth == 0 {
					break
				}
			} else if depth == 1 && fin < 0 && reCatch.MatchString(s) {
				catches = append(catches, end)
			} else if depth == 1 && fin < 0 && reFinally.MatchString(s) {
				fin = end
			}
		}
		tail := end
		if fin >= 0 {
			tail = fin
		}
		bounds := append(catches, tail) // each clause's body ends where the next clause starts
		e.run(st[i+1 : bounds[0]])
		for k, c := range catches {
			m := reCatch.FindStringSubmatch(st[c])
			if e.exc == "" || !e.caught(m[2]) {
				continue
			}
			if m[1] != "" {
				e.vars[strings.ToLower(m[1])+".message"] = e.exc
			}
			e.exc, e.excType = "", ""
			e.run(st[c+1 : bounds[k+1]])
			break
		}
		if fin >= 0 {
			exc, typ := e.exc, e.excType
			e.exc, e.excType = "", ""
			e.run(st[fin+1 : end])
			if e.exc == "" {
				e.exc, e.excType = exc, typ
			}
		}
		i = end
	}
}

// extractVB takes the code that follows the quote breaking out of the generated string literal,
// up to the next path separator outside a string.
func extractVB(path string) string {
	p := smartQuotes.Replace(path)
	i := strings.IndexAny(p, "\"\u2028\u2029")
	if i < 0 {
		return ""
	}
	rest := p[i+1:]
	if p[i] != '"' {
		rest = p[i:]
	}
	var b strings.Builder
	inStr := false
	for j := 0; j < len(rest); j++ {
		c := rest[j]
		if c == '"' {
			inStr = !inStr
		}
		if c == '/' && !inStr {
			break
		}
		b.WriteByte(c)
	}
	code := strings.TrimSpace(b.String())
	// The generated source continues after the injection; a trailing comment marker or quote closes it.
	code = strings.TrimRight(code, `"'`)
	return strings.TrimSpace(code)
}

// maxStatements bounds the work one request can ask for: a real injected segment (at most 260
// characters, http.sys's UrlSegmentMaxLength) holds far fewer. Statements past it are dropped, and
// a request runs no more than it in all (vbEval.steps), the bodies of single-line Ifs included.
const maxStatements = 256

// Bounds on the strings injected code makes and on what it puts in the reply, so a big form value
// cannot be copied without end:
//   - vbMax: one value. It is the core's largest body read (10 MiB), so a form value as big as the
//     site takes works (a stage posted as base64).
//   - vbBuilt: the bytes one request builds or copies in all: concatenation, Base64, GetString,
//     file writes (FileInfo hashes and inspects a copy) and the assembly call arguments read for the
//     model (argValue inspects a copy). A value the request carries is not copied when it is read,
//     stored in a variable, the cache or Items, or written to the reply.
//   - vbReplyMax: the reply body.
//   - headerMax: a response header value (the core sends 1024 bytes of it).
//   - cmdLineMax: a command line, CreateProcess's limit in UTF-16 characters with its NUL. A longer
//     one raises Win32Exception and starts nothing.
//   - cmdTotal: the command lines one request runs in all. A command past it does not run and its
//     statement is unparsed. The process events, uncovered units, targets and program runs the
//     commands give have their own caps for the whole request (outcap.go).
//   - pathMax: a path a file call takes. A longer one raises PathTooLongException before it is
//     copied, so a big value used as a path costs no copy.
//   - excMax: an exception's message (the reply's error and a Catch's ex.Message), which can name a
//     path or a type from the request.
//
// So the reply carries at most vbReplyMax of body, maxStatements × headerMax of headers and excMax
// of error (six times that as JSON at worst), about 1.2 MiB of events, units, targets and runs
// (outcap.go), and the text of the files written: plain text only, within the session's quota (8
// MiB), at most twice that as JSON. The cache has its own bounds. TestVBReplyBounded measures 6 MiB
// for 250 headers of control characters.
// shortcut: at worst (8 MiB of quotes in files and 1 MiB each of escaped headers and body) the
// reply passes the sandbox's 16 MiB, and the request fails as an engine error.
// The child holds its input line (sandbox.MaxLine, up to one and a half times while its buffer
// grows), the request decoded from it, vbBuilt and the reply as it is encoded: about 250 MiB at
// most, near the 256 MiB its garbage collector aims for (its address space is capped at 2 GiB).
const (
	vbMax      = 10 << 20
	vbBuilt    = 3 * vbMax
	vbReplyMax = 1 << 20
	headerMax  = 4 << 10
	cmdLineMax = 32767
	cmdTotal   = 256 << 10
	pathMax    = 32767
	excMax     = 4 << 10
)

// grow counts n more bytes the request builds; it is false, and counts nothing, past vbMax or vbBuilt.
func (e *vbEval) grow(n int) bool {
	if n > vbMax || e.built+n > vbBuilt {
		return false
	}
	e.built += n
	return true
}

// command is the command line of file and args, checked before it starts: one over CreateProcess's
// limit raises Win32Exception, and one past the request's cmdTotal is not run (false with no
// exception, so its statement is unparsed). Nothing is copied before the check.
// shortcut: VB's Shell and WScript.Shell raise this Win32Exception too; their own exceptions for
// it are not checked against Windows.
func (e *vbEval) command(file, args string) (string, bool) {
	n := len(file) + 1 + len(args)
	if n >= cmdLineMax && chars(cmdLineMax, file, args)+1 >= cmdLineMax {
		e.raise("Win32Exception", "The filename or extension is too long")
		return "", false
	}
	if e.cmds+n > cmdTotal {
		return "", false
	}
	e.cmds += n
	return strings.TrimSpace(file + " " + args), true
}

// chars is the length of the strings in UTF-16 characters (utf16Len), counted no further than most.
func chars(most int, ss ...string) int {
	n := 0
	for _, s := range ss {
		for _, r := range s {
			if n++; r > 0xffff {
				n++
			}
			if n >= most {
				return n
			}
		}
	}
	return n
}

// longPath reports whether p is too long for a file call: 32767 UTF-16 characters or more (.NET
// Framework 4.6.2 and later take long paths up to that). It is checked before p is copied.
// shortcut: the length is that of p as given, not of its full form, so a long p that folds short
// (a\..\ many times) is too long here.
func longPath(p string) bool { return len(p) >= pathMax && chars(pathMax, p) >= pathMax }

// msgPathLong is PathTooLongException's message (written from documentation, not recorded).
const msgPathLong = "The specified path, file name, or both are too long. The fully qualified file name must be less than 260 characters, and the directory name must be less than 248 characters."

// msgBadPath is the ArgumentException .NET Framework raises for a path with a control character
// (written from documentation, not recorded).
const msgBadPath = "Illegal characters in path."

// pathOK raises the PathTooLongException a file call gives for a path longer than it takes.
func (e *vbEval) pathOK(p string) bool {
	if longPath(p) {
		e.raise("PathTooLongException", msgPathLong)
		return false
	}
	return true
}

// cutText is s cut to at most n bytes, at the start of a character.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// vbStatements splits on line separators, newlines and colons outside strings. The colons of a
// single-line If (If c Then a : b) are its own: the line is one statement.
func vbStatements(code string) []string {
	code = strings.NewReplacer("\u2028", "\n", "\u2029", "\n", "\r", "\n").Replace(code)
	var out []string
	var b strings.Builder
	inStr, inIf := false, false
	flush := func() {
		if t := strings.TrimSpace(b.String()); t != "" && !strings.HasPrefix(t, "'") && len(out) < maxStatements {
			out = append(out, t)
		}
		b.Reset()
		inIf = false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '"':
			inStr = !inStr
		case c == ':' && !inStr && !inIf:
			if _, _, _, inIf = splitIf(strings.TrimSpace(b.String())); !inIf { // read once a statement: the line stays linear
				flush()
				continue
			}
		case c == '\n' && !inStr:
			flush()
			continue
		}
		b.WriteByte(c)
	}
	flush()
	return out
}

type vbEval struct {
	h    *Host
	req  *InjectRequest
	resp *InjectResponse
	vars map[string]string // lower-case name (or catch variable + ".message") -> string value
	objs map[string]vbObj  // lower-case name -> object
	stop bool              // Response.End
	exc  string            // the message of an exception no Catch has taken yet
	// excType is its class, a key of vbExcBase.
	excType string
	// items is HttpContext.Items: key, as written, -> value (bodyRef for the request body).
	items map[string]string
	// asm is the page's assembly, which a failed Assembly.Load names as the one loading the bytes.
	asm string
	// ran is set once the code ran a command: its class, or none (the command outcome), goes before
	// a load's, in either order.
	ran bool
	// app is the app domain as this request sees it, chg what it changed there.
	app *AppDomain
	chg *AppChange
	// blobs are the bytes items read from the cache as values (blob), outVar the local StringWriter
	// Console.SetOut gave, and memo the loads of the statement being read (loadAsm).
	blobs  []CacheItem
	outVar string
	memo   map[string]memoLoad
	depth  int             // single-line Ifs read inside one another
	steps  int             // statements the request has run, the bodies of single-line Ifs included
	rdepth int             // object expressions read inside one another (reflect)
	adepth int             // assembly call arguments evaluated inside one another (argText)
	edepth int             // expressions evaluated inside one another (eval)
	failed map[string]bool // the object expressions of the statement being read that failed
	built  int             // bytes of strings the request built (grow)
	cmds   int             // bytes of the command lines the request ran (command)
}

// ifDepthMax bounds single-line Ifs nested in one another; a deeper one is not read.
const ifDepthMax = 8

// evalDepthMax bounds the expressions eval reads inside one another: call arguments, parentheses
// and the parts of a concatenation. Each level reads its whole text again, so the work grows with
// the square of the depth (calls 8000 deep took 10 s); with the bound a statement costs at most 64
// readings of its length. A real payload rarely nests 64 deep. A deeper statement is unparsed.
const evalDepthMax = 64

// vbObj is an object injected code holds: the response or request ("response", "request"),
// HttpContext.Current ("context"), a ProcessStartInfo ("psi"), a process that has run ("proc"), or a Process object ("process"),
// whose StartInfo the fields hold until its Start runs it (ran). The flags are ProcessStartInfo's
// UseShellExecute (True unless set, as in .NET Framework) and Redirect*; on a process, whether its
// output can be read. dir is the WorkingDirectory. The kinds vbapp.go adds: Nothing ("nothing"),
// a string ("string", in out), bytes from the cache ("bytes": sum, size, exe, body), a loaded
// assembly ("asm") and what reflection gives of it ("types", "type", "method", "instance": name),
// a StringWriter ("writer": what it holds in out), WindowsIdentity.GetCurrent ("identity"), the
// worker process itself ("self"), and HttpRuntime.Cache itself ("cache"). ref is the cache key an object read from the cache, or stored
// there, is held under: a change to it shows there.
type vbObj struct {
	kind, file, args, dir, out, errOut      string
	shell, redirIn, redirOut, redirErr, ran bool
	name, sum, ref                          string
	size                                    int
	exe                                     *shell.Exe
	body                                    bool
}

// vbExcBase maps each exception class the emulation raises to its base class.
var vbExcBase = map[string]string{"FileNotFoundException": "IOException", "DirectoryNotFoundException": "IOException", "PathTooLongException": "IOException",
	"IOException": "SystemException", "UnauthorizedAccessException": "SystemException", "InvalidOperationException": "SystemException",
	"Win32Exception": "ExternalException", "ExternalException": "SystemException", "SystemException": "Exception",
	"BadImageFormatException": "SystemException", "ArgumentNullException": "ArgumentException", "ArgumentException": "SystemException",
	"NullReferenceException": "SystemException", "InvalidCastException": "SystemException"}

// caught reports whether a Catch naming class typ (any class if empty) takes the pending exception.
func (e *vbEval) caught(typ string) bool {
	typ = typ[strings.LastIndexByte(typ, '.')+1:] // System.IO.IOException is IOException
	for t := e.excType; t != ""; t = vbExcBase[t] {
		if strings.EqualFold(t, typ) {
			return true
		}
	}
	return typ == ""
}

// raise sets the pending exception. Its message keeps excMax bytes.
// shortcut: .NET keeps the whole message; a path near pathMax gives one of up to 32 KiB there.
func (e *vbEval) raise(typ, msg string) { e.exc, e.excType = cutText(msg, excMax), typ }

var (
	reName    = regexp.MustCompile(`^(?:[A-Za-z_]\w*\s*\.\s*)*[A-Za-z_]\w*\s*$`)
	reChain   = regexp.MustCompile(`^(?:\s*\.\s*\w+(?:\s*\(\s*\))?)*\s*$`)
	reIdent   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	reDim     = regexp.MustCompile(`(?is)^Dim\s+(.+)$`)
	reDecl    = regexp.MustCompile(`(?is)^([A-Za-z_]\w*)(?:\s+As\s+(New\s+.+|[\w.]+(?:\s*\(\s*\))?))?(?:\s*=\s*(.+))?$`)
	reNewPSI  = regexp.MustCompile(`(?is)^New\s+(?:System\s*\.\s*)?(?:Diagnostics\s*\.\s*)?ProcessStartInfo\s*(?:\((.*?)\))?\s*(?:With\s*\{(.*)\})?$`)
	reNewProc = regexp.MustCompile(`(?is)^New\s+(?:System\s*\.\s*)?(?:Diagnostics\s*\.\s*)?Process\s*(?:\(\s*\))?\s*(?:With\s*\{(.*)\})?$`)
	reProcRun = regexp.MustCompile(`(?i)^([A-Za-z_]\w*)\s*\.\s*(Start|Close|Dispose)\s*(?:\(\s*\))?$`)
	reStream  = regexp.MustCompile(`(?is)^(.*)\.\s*(StdOut|StdErr|StandardOutput|StandardError)\s*\.\s*(?:ReadAll|ReadToEnd)\s*(?:\(\s*\))?$`)
	reWait    = regexp.MustCompile(`(?is)^(.*)\.\s*WaitForExit\s*(?:\(\s*\d*\s*\))?$`)
	headerTok = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	reReader  = regexp.MustCompile(`(?is)^New\s+(?:System\s*\.\s*)?(?:IO\s*\.\s*)?StreamReader\s*\((.*)\)\s*\.\s*ReadToEnd\s*(?:\(\s*\))?$`)
)

// bodyRef stands for the request body's bytes, which the engine never holds, and bodyNone for the
// empty array or stream a request without a body gives: Request.BinaryRead and Request.InputStream
// give them, and only Assembly.Load, Encoding.GetString, StreamReader.ReadToEnd, a variable and an
// Items slot take them (a value holding bodyMark goes nowhere else). Code can build the same
// strings (Chr, FromBase64String), and then reads no more than its own request's body.
const (
	bodyMark = "\x00\x00labrea:"
	bodyRef  = bodyMark + "body\x00\x00"
	bodyNone = bodyMark + "none\x00\x00"
)

// loaders are the calls that load an assembly from bytes.
var loaders = map[string]bool{"assembly.load": true, "appdomain.currentdomain.load": true}

// splitCall splits name(args)rest at the parenthesis that closes the first one.
func splitCall(s string) (name, args, rest string, ok bool) {
	open := strings.IndexByte(s, '(')
	if open < 0 || !reName.MatchString(s[:open]) {
		return "", "", "", false
	}
	depth, inStr := 0, false
	for i := open; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(s[:open]), s[open+1 : i], s[i+1:], true
			}
		}
	}
	return "", "", "", false
}

// parseCall splits name(args).Chain.Of().Members; it returns nil if s is not one call.
// The result has the regexp-match shape [whole, name, args, chain].
func parseCall(s string) []string {
	name, args, chain, ok := splitCall(s)
	if !ok || !reChain.MatchString(chain) {
		return nil
	}
	return []string{s, name, args, chain}
}

// callee strips namespaces so System.Diagnostics.Process.Start and Process.Start match alike.
func callee(name string) string {
	name = strings.ToLower(strings.Join(strings.Fields(name), ""))
	for _, p := range []string{"system.diagnostics.", "system.io.", "system.web.", "system.text.", "system.reflection.", "system.security.principal.",
		"system.", "diagnostics.", "io.", "text.", "reflection.", "security.principal.", "httpcontext.current.", "microsoft.visualbasic.interaction.",
		"interaction.", "microsoft.visualbasic."} {
		name = strings.TrimPrefix(name, p)
	}
	return name
}

// callee also reads a variable holding the response, request or cache as the object itself
// (r.Write is Response.Write, c("k") is Cache("k")), and one holding HttpContext.Current as the
// context (t.Request.BinaryRead is Request.BinaryRead, t.Items is Items).
func (e *vbEval) callee(name string) string {
	c := callee(name)
	head, rest, _ := strings.Cut(c, ".")
	if o, ok := e.objs[head]; ok && (o.kind == "response" || o.kind == "request" || o.kind == "cache") {
		return strings.TrimSuffix(o.kind+"."+rest, ".")
	} else if ok && o.kind == "context" {
		return cmp.Or(rest, "httpcontext.current")
	}
	return c
}

func (e *vbEval) statement(st string) bool {
	if c, body, other, ok := splitIf(st); ok { // If c Then a [: b] [Else d [: e]]
		v, ok := e.cond(c)
		if !ok {
			return false
		}
		if !v {
			body = other
		}
		sub := vbStatements(body)
		if !blocksOK(sub) || e.depth >= ifDepthMax {
			return false
		}
		e.depth++
		e.run(sub)
		e.depth--
		return true
	}
	switch strings.TrimSuffix(e.callee(st), "()") {
	case "response.end":
		e.stop = true
		return true
	case "response.flush":
		return true // the body goes out as it is written
	}
	if m := reDim.FindStringSubmatch(st); m != nil {
		for _, d := range splitArgs(m[1]) {
			if !e.declare(d) {
				return false
			}
		}
		return true
	}
	if lhs, rhs, ok := splitAssign(st); ok {
		return e.assign(lhs, rhs)
	}
	if m := reWait.FindStringSubmatch(st); m != nil { // the emulated process has already ended
		o, ok := e.object(m[1])
		if ok && o.kind == "process" && !o.ran {
			e.raise("InvalidOperationException", "No process is associated with this object.")
			return false
		}
		return ok
	}
	if m := reProcRun.FindStringSubmatch(st); m != nil { // a Process object's Start, Close or Dispose
		if o, ok := e.objs[strings.ToLower(m[1])]; ok && o.kind == "process" {
			return !strings.EqualFold(m[2], "start") || e.startProc(strings.ToLower(m[1]), o)
		}
	}
	if m := parseCall(st); m != nil {
		args := splitArgs(m[2])
		c := e.callee(m[1])
		if head, meth, _ := strings.Cut(c, "."); strings.TrimSpace(m[3]) == "" && (meth == "write" || meth == "writeline") {
			if o, ok := e.objVar(head); ok && o.kind == "writer" && len(args) == 1 { // a StringWriter's Write
				v, ok := e.text(args[0])
				if ok && len(v) <= writerMax { // a longer one is lost (appendTo): no copy
					e.appendTo(head, o, v+map[bool]string{true: "\r\n"}[meth == "writeline"])
				}
				return ok
			}
		}
		if op := cacheOp(c); op != "" && strings.TrimSpace(m[3]) == "" && e.cacheCall(op, args) {
			return true
		} else if e.exc != "" {
			return false
		}
		switch c {
		case "response.write", "response.output.write":
			if len(args) != 1 {
				return false
			}
			v, ok := e.text(args[0])
			if ok {
				e.write(v)
			}
			return ok
		case "console.setout":
			return len(args) == 1 && e.setOut(args[0])
		case "console.write", "console.writeline", "console.out.write", "console.out.writeline":
			return len(args) <= 1 && e.consoleWrite(args, strings.HasSuffix(c, "line"))
		case "response.addheader", "response.appendheader", "response.headers.add", "response.headers.set", "response.setheader":
			return len(args) == 2 && e.header(args[0], args[1])
		case "response.writefile":
			if len(args) != 1 {
				return false
			}
			p, ok := e.expr(args[0])
			if !ok || !e.pathOK(p) {
				return false
			}
			d, err := e.h.ReadFile(p)
			if err != "" {
				e.throw(err, p)
				return false
			}
			e.write(d)
			return true
		case "file.writealltext", "file.appendalltext", "file.writeallbytes":
			if len(args) < 2 {
				return false
			}
			p, ok1 := e.expr(args[0])
			v, ok2 := e.expr(args[1])
			if !ok1 || !ok2 || !e.pathOK(p) {
				return false
			}
			old := ""
			if strings.HasSuffix(c, "appendalltext") {
				if d, err := e.h.ReadFile(p); err == "" {
					old = d
				}
			}
			if !e.grow(len(old) + len(v)) { // FileInfo hashes and inspects a copy
				return false
			}
			v = old + v
			inf := FileInfo(e.req.Tools, base(e.h.abs(p)), []byte(v))
			if err := e.h.write(p, inf.Data, inf); err != "" {
				e.throw(err, p)
				return false
			}
			return true
		}
	}
	if _, ok := e.object(st); ok || e.exc != "" { // a bare call that starts a process
		return ok
	}
	_, ok := e.expr(st)
	return ok
}

// declare reads one declarator of a Dim: x = v, x As T = v, x As New T(...), or x As T.
func (e *vbEval) declare(d string) bool {
	m := reDecl.FindStringSubmatch(strings.TrimSpace(d))
	if m == nil {
		return false
	}
	name, init := strings.ToLower(m[1]), m[3]
	if len(m[2]) > 3 && strings.EqualFold(m[2][:3], "new") {
		init = m[2]
	}
	delete(e.vars, name)
	delete(e.objs, name)
	if init == "" {
		e.vars[name] = ""
		return true
	}
	if o, ok := e.object(init); ok && o.kind == "string" {
		e.vars[name] = o.out
		return true
	} else if ok {
		e.objs[name] = o
		return true
	} else if e.exc != "" {
		return false
	}
	v, ok := e.value(init)
	if ok {
		e.vars[name] = v
	}
	return ok
}

// assign sets a variable, a response header (r.Headers("X") = v), an HttpContext.Items slot or a
// ProcessStartInfo property.
func (e *vbEval) assign(lhs, rhs string) bool {
	lhs = strings.TrimSpace(lhs)
	if reIdent.MatchString(lhs) {
		return e.declare(lhs + "=" + rhs)
	}
	if m := parseCall(lhs); m != nil && strings.TrimSpace(m[3]) == "" {
		switch c := e.callee(m[1]); {
		case c == "response.headers":
			return e.header(m[2], rhs)
		case c == "items", c == "items.item":
			k, ok1 := e.expr(m[2])
			v, ok2 := e.value(rhs)
			if ok1 && ok2 {
				e.items[k] = v
			}
			return ok1 && ok2
		case cacheOp(c) == "item": // HttpRuntime.Cache(k) = v
			return len(splitArgs(m[2])) == 1 && e.cacheSet(m[2], rhs)
		}
	}
	if i := strings.LastIndexByte(lhs, '.'); i > 0 && strings.HasSuffix(strings.TrimSpace(lhs[:i]), ")") { // HttpRuntime.Cache("pi").UseShellExecute = False
		o, ok := e.object(lhs[:i])
		if !ok || o.ref == "" || o.kind != "psi" && o.kind != "process" {
			return false
		}
		if o.kind == "psi" {
			ok = e.set(&o, lhs[i+1:], rhs)
		} else {
			ok = e.setProc(&o, lhs[i+1:], rhs)
		}
		e.through(o)
		return ok
	}
	k := strings.ToLower(strings.Join(strings.Fields(lhs), ""))
	obj, prop, _ := strings.Cut(k, ".")
	o, ok := e.objVar(obj)
	switch {
	case ok && o.kind == "psi":
		ok = e.set(&o, prop, rhs)
	case ok && o.kind == "process":
		ok = e.setProc(&o, prop, rhs)
	default:
		return false
	}
	e.objs[obj] = o
	e.through(o)
	return ok
}

// setProc gives a Process object's StartInfo, or one of its properties, a value.
func (e *vbEval) setProc(o *vbObj, prop, v string) bool {
	prop = strings.ToLower(strings.Join(strings.Fields(prop), ""))
	if p, ok := strings.CutPrefix(prop, "startinfo."); ok {
		return e.set(o, p, v)
	}
	if prop != "startinfo" {
		return false
	}
	psi, ok := e.object(v)
	if !ok || psi.kind != "psi" {
		return false
	}
	o.file, o.args, o.dir, o.shell, o.redirIn, o.redirOut, o.redirErr = psi.file, psi.args, psi.dir, psi.shell, psi.redirIn, psi.redirOut, psi.redirErr
	return true
}

func (e *vbEval) header(name, value string) bool {
	k, ok1 := e.expr(name)
	v, ok2 := e.expr(value)
	if !ok1 || !ok2 || !headerTok.MatchString(k) {
		return false
	}
	e.resp.Headers = append(e.resp.Headers, [2]string{k, cutText(v, headerMax)})
	return true
}

func (e *vbEval) write(v string) {
	if len(e.resp.Body)+len(v) <= vbReplyMax {
		e.resp.Body += v
	}
}

// throw raises the .NET exception a failed file read or write gives.
func (e *vbEval) throw(err, p string) {
	p = e.h.abs(p)
	switch err {
	case errNotFound:
		e.raise("FileNotFoundException", "Could not find file '"+p+"'.")
	case errNoPath:
		e.raise("DirectoryNotFoundException", "Could not find a part of the path '"+p+"'.")
	case errDenied:
		e.raise("UnauthorizedAccessException", "Access to the path '"+p+"' is denied.")
	case errDiskFull:
		e.raise("IOException", errDiskFull+"\r\n") // the system message, as .NET Framework passes it on
	case errNameLong: // a name longer than NTFS takes: .NET's path check refuses it
		e.raise("PathTooLongException", msgPathLong)
	case errBadName: // a control character: .NET's path check refuses it
		e.raise("ArgumentException", msgBadPath)
	default:
		e.raise("IOException", "The process cannot access the file '"+p+"' because it is being used by another process.")
	}
}

// splitAssign splits a statement at its first = outside strings and parentheses.
func splitAssign(s string) (string, string, bool) {
	depth, inStr := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '{':
			depth++
		case c == ')' || c == '}':
			depth--
		case c == '=' && depth == 0:
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// splitArgs splits on commas outside strings, parentheses and braces.
func splitArgs(s string) []string {
	var out []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '{':
			depth++
		case c == ')' || c == '}':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if t := strings.TrimSpace(s[start:]); t != "" || len(out) > 0 {
		out = append(out, t)
	}
	return out
}

// splitConcat splits an expression on & and + outside strings, parentheses and braces.
func splitConcat(s string) []string {
	var out []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '{':
			depth++
		case c == ')' || c == '}':
			depth--
		case (c == '&' || c == '+') && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

var vbConsts = map[string]string{"vbcrlf": "\r\n", "vbnewline": "\r\n", "vblf": "\n", "vbcr": "\r", "vbtab": "\t", "string.empty": "", "nothing": "",
	"true": "True", "false": "False", "vbmethod": "1", "vbget": "2", "vblet": "4", "vbset": "8", "calltype.method": "1", "calltype.get": "2",
	"calltype.let": "4", "calltype.set": "8", "appwinstyle.hide": "0", "vbhide": "0", "appwinstyle.normalfocus": "1", "vbnormalfocus": "1"}

// expr evaluates string expressions: literals, concatenation, Chr, a few properties, the
// request's headers, query string, form, cookies and body, Base64, and the output of processes the
// code starts. ok is false for anything else, and for the request body's bytes (bodyMark): only
// value gives those.
func (e *vbEval) expr(s string) (string, bool) {
	v, ok := e.value(s)
	return v, ok && !strings.Contains(v, bodyMark)
}

// value is expr that may give the request body's bytes, for the calls that take a byte array.
func (e *vbEval) value(s string) (string, bool) {
	v, ok := e.eval(s)
	return v, ok && len(v) <= vbMax
}

func (e *vbEval) eval(s string) (string, bool) {
	if e.edepth >= evalDepthMax {
		return "", false
	}
	e.edepth++
	defer func() { e.edepth-- }()
	parts := splitConcat(strings.TrimSpace(s))
	if len(parts) > 1 {
		vals, n := make([]string, len(parts)), 0
		for i, p := range parts {
			v, ok := e.expr(p)
			if n += len(v); !ok || n > vbMax {
				return "", false
			}
			vals[i] = v
		}
		if !e.grow(n) {
			return "", false
		}
		return strings.Join(vals, ""), true
	}
	s = parts[0]
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && !strings.Contains(strings.ReplaceAll(s[1:len(s)-1], `""`, ""), `"`) {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`), true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return strconv.Itoa(n), true
	}
	ls := strings.ToLower(s)
	if v, ok := vbConsts[ls]; ok {
		return v, true
	}
	if v, ok := e.vars[ls]; ok {
		return v, true
	}
	if o, ok := e.objs[ls]; ok && o.kind == "nothing" { // concatenation reads Nothing as ""
		return "", true
	}
	if m := reStream.FindStringSubmatch(s); m != nil {
		o, ok := e.object(m[1])
		if !ok || o.kind != "proc" && o.kind != "process" {
			return "", false
		}
		if o.kind == "process" && !o.ran { // a Process object has no streams before its Start
			o.redirOut, o.redirErr = false, false
		}
		switch l := strings.ToLower(m[2]); {
		case l == "stderr" || l == "standarderror":
			if !o.redirErr {
				e.raise("InvalidOperationException", "StandardError has not been redirected.")
			}
			return o.errOut, o.redirErr
		case !o.redirOut:
			e.raise("InvalidOperationException", "StandardOut has not been redirected or the process hasn't started yet.")
		}
		return o.out, o.redirOut
	}
	if m := reReader.FindStringSubmatch(s); m != nil { // New StreamReader(Request.InputStream).ReadToEnd()
		a := splitArgs(m[1])
		if len(a) == 0 || len(a) > 2 || len(a) == 2 && !reName.MatchString(a[1]) { // the second, an Encoding
			return "", false
		}
		v, ok := e.value(a[0])
		if !ok || v != bodyRef && v != bodyNone {
			return "", false
		}
		return e.bodyText(v), true
	}
	switch strings.TrimSuffix(e.callee(s), "()") {
	case "request.contentlength":
		if b := e.req.Body; b != nil {
			return strconv.FormatInt(b.Length, 10), true
		}
		return "0", true
	case "request.totalbytes":
		if b := e.req.Body; b != nil {
			return strconv.Itoa(b.Read), true
		}
		return "0", true
	case "request.inputstream":
		if b := e.req.Body; b != nil && b.Read > 0 {
			return bodyRef, true
		}
		return bodyNone, true
	case "environment.machinename":
		return e.h.Hostname, true
	case "environment.username":
		u := e.h.identity().Name
		return u[strings.LastIndexByte(u, '\\')+1:], true
	case "environment.userdomainname":
		return "IIS APPPOOL", true
	case "environment.currentdirectory":
		return e.h.Cwd, true
	case "path.gettemppath":
		return strings.TrimSuffix(e.h.Env["TMP"], `\`) + `\`, true
	case "httpruntime.appdomainapppath":
		return strings.TrimSuffix(e.req.Root, `\`) + `\`, e.req.Root != ""
	case "httpruntime.appdomainappid": // the default site's root application
		return "/LM/W3SVC/1/ROOT", true
	case "httpruntime.appdomainappvirtualpath":
		return "/", true
	case "environment.is64bitprocess", "environment.is64bitoperatingsystem": // the pool runs 64-bit, as IIS 10 sets it
		return "True", true
	case "environment.osversion.version", "environment.osversion.version.tostring":
		return osVersion, true
	case "environment.osversion", "environment.osversion.tostring", "environment.osversion.versionstring":
		return "Microsoft Windows NT " + osVersion, true
	case "environment.osversion.platform", "environment.osversion.platform.tostring":
		return "Win32NT", true
	case "environment.version", "environment.version.tostring": // .NET Framework 4.8's CLR
		return "4.0.30319.42000", true
	case "httpruntime.cache.count", "cache.count":
		return strconv.Itoa(len(e.app.Cache)), true
	}
	if strings.HasPrefix(ls, "(") && strings.HasSuffix(ls, ")") {
		return e.expr(s[1 : len(s)-1])
	}
	if o, ok, done := e.reflect(s); done { // a cache read, a loaded assembly's members, CType...
		switch {
		case !ok:
			return "", false
		case o.kind == "string" || o.kind == "nothing":
			return o.out, true
		case o.kind == "bytes":
			return e.blob(o.item()), true
		}
		return "", false
	}
	m := parseCall(s)
	if m == nil || strings.HasPrefix(ls, "new ") {
		return "", false
	}
	args := splitArgs(m[2])
	vals := make([]string, len(args))
	c := e.callee(m[1])
	bytesIn := strings.HasPrefix(c, "encoding.") && strings.HasSuffix(c, ".getstring") // the one call here that takes the body
	for i, a := range args {
		v, ok := e.value(a)
		if !ok || !bytesIn && strings.Contains(v, bodyMark) {
			return "", false
		}
		vals[i] = v
	}
	switch c {
	case "items", "items.item": // HttpContext.Items: Nothing when not set
		if len(vals) == 1 {
			return e.items[vals[0]], true
		}
	case "request.binaryread":
		if len(vals) == 1 {
			n, err := strconv.Atoi(vals[0])
			if err != nil {
				return "", false
			}
			if b := e.req.Body; n > 0 && b != nil && b.Read > 0 {
				return bodyRef, true
			}
			return bodyNone, true
		}
	case "encoding.utf8.getstring", "encoding.default.getstring", "encoding.ascii.getstring":
		if len(vals) == 1 {
			v := vals[0]
			if v == bodyRef || v == bodyNone {
				v = e.bodyText(v)
			} else if strings.Contains(v, bodyMark) {
				return "", false
			}
			if c == "encoding.ascii.getstring" {
				v = strings.Map(func(r rune) rune {
					if r > 0x7f {
						return '?'
					}
					return r
				}, v)
			} else if !utf8.ValidString(v) {
				v = strings.ToValidUTF8(v, "\uFFFD")
			} else {
				return v, true // no copy
			}
			return v, e.grow(len(v))
		}
	case "chr", "chrw":
		if len(vals) != 1 {
			return "", false
		}
		if n, err := strconv.Atoi(vals[0]); err == nil && n >= 0 && n < 0x110000 {
			return string(rune(n)), true
		}
	case "file.readalltext":
		if len(vals) == 1 && e.pathOK(vals[0]) {
			d, err := e.h.ReadFile(vals[0])
			if err != "" {
				e.throw(err, vals[0])
			}
			return d, err == ""
		}
	case "convert.frombase64string":
		if len(vals) == 1 && e.grow(base64.StdEncoding.DecodedLen(len(vals[0]))) {
			b, err := base64.StdEncoding.DecodeString(vals[0])
			return string(b), err == nil
		}
	case "convert.tobase64string":
		if len(vals) == 1 && e.grow(base64.StdEncoding.EncodedLen(len(vals[0]))) {
			return base64.StdEncoding.EncodeToString([]byte(vals[0])), true
		}
	case "encoding.utf8.getbytes", "encoding.ascii.getbytes", "encoding.default.getbytes":
		if len(vals) == 1 { // a byte array, held as the string of its bytes
			return vals[0], true
		}
	case "request.headers", "request.headers.get", "request.headers.item":
		if len(vals) == 1 {
			e.input("header", vals[0])
			return e.req.Headers[strings.ToLower(vals[0])], true
		}
	case "request.querystring", "request.querystring.get", "request.querystring.item":
		if len(vals) == 1 {
			e.input("query", vals[0])
			return e.req.Query[strings.ToLower(vals[0])], true
		}
	case "request.form", "request.form.get", "request.form.item":
		if len(vals) == 1 {
			e.input("form", vals[0])
			return e.req.Form[strings.ToLower(vals[0])], true
		}
	case "request.cookies", "request.cookies.get", "request.cookies.item": // the cookie, or its .Value
		if len(vals) == 1 {
			e.input("cookie", vals[0])
			return e.req.Cookies[strings.ToLower(vals[0])], true
		}
	case "request.servervariables", "request.servervariables.get", "request.servervariables.item":
		if len(vals) == 1 {
			if v, ok := e.serverVar(vals[0]); ok {
				return v, true
			}
		}
	case "request", "request.item", "request.params", "request.params.get", "request.params.item":
		if len(vals) == 1 {
			return e.param(vals[0]), true
		}
	case "shell":
		if len(vals) >= 1 && len(vals) <= 4 {
			if _, ok := e.command(vals[0], ""); ok {
				return e.vbShell(vals), true
			}
		}
	}
	return "", false
}

// osVersion is Environment.OSVersion.Version on Windows Server 2019 (build 17763).
const osVersion = "10.0.17763.0"

// bodyText is the text of v, the request body (bodyRef) or nothing: the body's first 64 KiB when it
// is text, else empty. shortcut: a binary body decodes to nothing, where .NET gives replacement
// characters; a text body over 64 KiB is cut.
func (e *vbEval) bodyText(v string) string {
	if b := e.req.Body; v == bodyRef && b != nil {
		return b.Text
	}
	return ""
}

// param reads Request("x") as ASP.NET does: the query string first, then the form, the cookies
// and the server variables. A name in none of them is Nothing.
func (e *vbEval) param(name string) string {
	k := strings.ToLower(name)
	for i, c := range []map[string]string{e.req.Query, e.req.Form, e.req.Cookies} {
		if v, ok := c[k]; ok {
			e.input([]string{"query", "form", "cookie"}[i], name)
			return v
		}
	}
	v, ok := e.serverVar(name)
	if !ok {
		e.input("param", name)
	}
	return v
}

// serverVar reads a server variable: HTTP_X_CMD is header X-Cmd, and the others come from the
// request's table (Vars). ok is false for a name the table lacks, so the read is logged as unparsed.
func (e *vbEval) serverVar(name string) (string, bool) {
	if h, ok := strings.CutPrefix(strings.ToLower(name), "http_"); ok {
		h = strings.ReplaceAll(h, "_", "-")
		e.input("header", h)
		return e.req.Headers[h], true
	}
	v, ok := e.req.Vars[strings.ToUpper(name)]
	return v, ok
}

// object evaluates the objects injected code works with: the response and request, a
// ProcessStartInfo, a Process object (New Process, run later by its Start), and a process started
// by Process.Start or WScript.Shell's Exec or Run, whose command line runs through the cmd emulator
// here, once.
func (e *vbEval) object(s string) (vbObj, bool) {
	s = strings.TrimSpace(s)
	if o, ok := e.objVar(strings.ToLower(s)); ok {
		return o, true
	}
	switch c := e.callee(s); c {
	case "response", "request":
		return vbObj{kind: c}, true
	case "httpcontext.current":
		return vbObj{kind: "context"}, true
	case "cache", "httpruntime.cache": // Page.Cache, unless a variable of that name hides it
		if _, v := e.vars[strings.ToLower(s)]; !v {
			return vbObj{kind: "cache"}, true
		}
	case "nothing":
		return vbObj{kind: "nothing"}, true
	}
	if reNewWriter.MatchString(s) {
		return vbObj{kind: "writer"}, true
	}
	if o, ok, done := e.reflect(s); done {
		return o, ok
	}
	if m := reNewPSI.FindStringSubmatch(s); m != nil {
		o := vbObj{kind: "psi", shell: true}
		args := splitArgs(m[1])
		ok := len(args) <= 2
		if len(args) > 0 {
			o.file, ok = e.expr(args[0])
		}
		if len(args) == 2 && ok {
			o.args, ok = e.expr(args[1])
		}
		for _, it := range splitArgs(m[2]) {
			k, v, _ := strings.Cut(it, "=")
			k = strings.TrimSpace(k)
			ok = ok && strings.HasPrefix(k, ".") && e.set(&o, k[1:], v)
		}
		return o, ok
	}
	if m := reNewProc.FindStringSubmatch(s); m != nil {
		o, ok := vbObj{kind: "process", shell: true}, true
		for _, it := range splitArgs(m[1]) {
			k, v, _ := strings.Cut(it, "=")
			k = strings.TrimSpace(k)
			ok = ok && strings.HasPrefix(k, ".") && e.setProc(&o, k[1:], v)
		}
		return o, ok
	}
	name, args, rest, ok := splitCall(s)
	if !ok {
		return vbObj{}, false
	}
	vals, rest := splitArgs(args), strings.TrimSpace(rest)
	switch e.callee(name) {
	case "process.start":
		if rest != "" || len(vals) == 0 || len(vals) > 2 {
			return vbObj{}, false
		}
		if p, ok := e.object(vals[0]); ok && p.kind == "psi" && len(vals) == 1 {
			return e.start(p.file, p.args, p)
		} else if ok && p.kind == "nothing" && p.ref != "" { // a cache key that is not there: unparsed, as for Assembly.Load
			return vbObj{}, false
		}
		file, ok := e.expr(vals[0])
		argv := ""
		if ok && len(vals) == 2 {
			argv, ok = e.expr(vals[1])
		}
		if !ok {
			return vbObj{}, false
		}
		return e.start(file, argv, vbObj{shell: true})
	case "createobject":
		if prog, ok := e.expr(args); !ok || !strings.EqualFold(prog, "wscript.shell") || !strings.HasPrefix(rest, ".") {
			return vbObj{}, false
		}
		method, margs, tail, ok := splitCall(rest[1:])
		if m := strings.ToLower(method); !ok || (m != "exec" && m != "run") || strings.TrimSpace(tail) != "" {
			return vbObj{}, false
		}
		a := splitArgs(margs)
		if len(a) == 0 {
			return vbObj{}, false
		}
		line, ok := e.expr(a[0])
		if !ok {
			return vbObj{}, false
		}
		return e.start(line, "", vbObj{redirOut: true, redirErr: true}) // Exec's streams are always there
	}
	return vbObj{}, false
}

// start runs the process ProcessStartInfo p describes, with the command line of file and args
// (command). .NET refuses to redirect the streams of a process the shell starts, and starts nothing.
func (e *vbEval) start(file, args string, p vbObj) (vbObj, bool) {
	if p.shell && (p.redirIn || p.redirOut || p.redirErr) {
		e.raise("InvalidOperationException", "The Process object must have the UseShellExecute property set to false in order to redirect IO streams.")
		return vbObj{}, false
	}
	line, ok := e.command(file, args)
	if !ok {
		return vbObj{}, false
	}
	if p.dir != "" { // the command runs there; a folder that is not there, or too long a path, starts nothing
		d, dir, ok := "", false, false
		if !longPath(p.dir) {
			d, dir, ok = e.h.Stat(p.dir)
		}
		if !ok || !dir {
			e.raise("Win32Exception", "The directory name is invalid")
			return vbObj{}, false
		}
		defer func(cwd string) { e.h.Cwd = cwd }(e.h.Cwd)
		e.h.Cwd = d
	}
	out, errOut := e.exec(line)
	return vbObj{kind: "proc", out: out, errOut: errOut, redirOut: p.redirOut, redirErr: p.redirErr}, true
}

// startProc runs what a Process object's StartInfo describes, as its Start does, and keeps the result.
func (e *vbEval) startProc(name string, o vbObj) bool {
	if o.file == "" {
		e.raise("InvalidOperationException", "Cannot start process because a file name has not been provided.")
		return false
	}
	p, ok := e.start(o.file, o.args, o)
	if ok {
		o.ran, o.out, o.errOut = true, p.out, p.errOut
		e.objs[name] = o
	}
	return ok
}

// set gives a ProcessStartInfo property its value.
func (e *vbEval) set(o *vbObj, prop, v string) (ok bool) {
	flags := map[string]*bool{"useshellexecute": &o.shell, "redirectstandardinput": &o.redirIn,
		"redirectstandardoutput": &o.redirOut, "redirectstandarderror": &o.redirErr}
	switch p := strings.ToLower(strings.TrimSpace(prop)); {
	case p == "filename":
		o.file, ok = e.expr(v)
	case p == "arguments":
		o.args, ok = e.expr(v)
	case p == "workingdirectory":
		o.dir, ok = e.expr(v)
	case flags[p] != nil: // True, False, or a number (VB converts 0 to False, any other to True)
		*flags[p], ok = vbBool(v)
	default:
		ok = true // CreateNoWindow and the like change nothing the emulation shows
	}
	return ok
}

// exec runs a command line the injected code starts, through the cmd emulator.
func (e *vbEval) exec(line string) (stdout, stderr string) {
	low := strings.ToLower(line)
	for _, p := range []string{"cmd.exe /c ", "cmd /c ", "cmd.exe /q /c ", "cmd /q /c "} {
		if strings.HasPrefix(low, p) {
			line = line[len(p):]
			break
		}
	}
	e.resp.Events = append(e.resp.Events, Event{Kind: "process", Image: `C:\Windows\System32\cmd.exe`, Parent: `C:\Windows\System32\inetsrv\w3wp.exe`, Cmdline: "cmd.exe /c " + line})
	o := Run(e.h, line, e.req.Tools)
	r := e.resp
	r.Sleep += o.Sleep
	r.Out.merge(o) // targets, uncovered units and events, within the request's caps (outcap.go)
	// its domain and cloud calls, and the passwords it typed: the core logs them (cloud, cred_tried)
	r.Cloud, r.Azure = append(r.Cloud, o.Cloud...), append(r.Azure, o.Azure...)
	if o.Class == "lateral" || r.Class == "" || r.Class == "loader" { // a command's class, or none, goes before a load's
		r.Class = o.Class
	}
	e.ran = true
	return o.Stdout, o.Stderr
}
