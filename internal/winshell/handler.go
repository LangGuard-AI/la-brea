package winshell

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
)

// Handler is what an uploaded web shell does, read from its code.
type Handler struct {
	Role   string   `json:"role"` // command | put | file | fetch | unknown
	Params []string `json:"params"`
	Arg    string   `json:"arg"`  // the parameter carrying the command, path or URL
	Data   string   `json:"data"` // put: the parameter carrying the content, "" for a file part or the body
	Shell  string   `json:"shell"`
	Base64 bool     `json:"base64"`
	Plain  bool     `json:"plain"` // sets ContentType text/plain
}

var (
	reParam = regexp.MustCompile(`(?i)Request(?:\s*\.\s*(?:QueryString|Form|Params|Headers|Item))?\s*[\[\(]\s*"([^"]+)"\s*[\]\)]`)
	roles   = []struct {
		role      string
		code, arg *regexp.Regexp
	}{
		{"command", regexp.MustCompile(`(?i)ProcessStartInfo|Process\s*\.\s*Start|WScript\.Shell|\.Exec\s*\(|\bShell\s*\(`), regexp.MustCompile(`(?i)Arguments|Start\s*\(|Exec\s*\(|/c|Shell\s*\(`)},
		{"fetch", regexp.MustCompile(`(?i)WebClient|HttpWebRequest|WebRequest\s*\.\s*Create|HttpClient|XMLHTTP|DownloadData|DownloadString`), regexp.MustCompile(`(?i)Download|Create\s*\(|GetAsync|GetString|Open\s*\(`)},
		{"put", regexp.MustCompile(`(?i)SaveAs\s*\(|WriteAllBytes|WriteAllText|AppendAllText|FileMode\s*\.\s*(Create|Append)|Request\s*\.\s*Files|InputStream|BinaryRead`), regexp.MustCompile(`(?i)SaveAs|WriteAll|AppendAll|FileStream|MapPath`)},
		{"file", regexp.MustCompile(`(?i)TransmitFile|Response\s*\.\s*WriteFile|ReadAllBytes|ReadAllText|BinaryWrite|OpenRead`), regexp.MustCompile(`(?i)TransmitFile|WriteFile|ReadAll|OpenRead|MapPath`)},
	}
)

// Detect reads a handler's code. Obfuscated or unfamiliar code is "unknown".
func Detect(code string) Handler {
	var hd Handler
	seen := map[string]bool{}
	for _, m := range reParam.FindAllStringSubmatch(code, -1) {
		if k := strings.ToLower(m[1]); !seen[k] {
			seen[k] = true
			hd.Params = append(hd.Params, k)
		}
	}
	hd.Role = "unknown"
	for _, r := range roles {
		if !r.code.MatchString(code) {
			continue
		}
		hd.Role = r.role
		for _, line := range strings.Split(code, "\n") {
			if r.arg.MatchString(line) {
				if m := reParam.FindStringSubmatch(line); m != nil {
					hd.Arg = strings.ToLower(m[1])
					break
				}
			}
		}
		break
	}
	if hd.Role == "unknown" {
		return hd
	}
	if hd.Arg == "" && len(hd.Params) > 0 {
		hd.Arg = hd.Params[0]
	}
	if hd.Role == "put" && !regexp.MustCompile(`(?i)Request\s*\.\s*Files|InputStream|BinaryRead`).MatchString(code) {
		for _, p := range hd.Params {
			if p != hd.Arg {
				hd.Data = p
				break
			}
		}
	}
	lc := strings.ToLower(code)
	hd.Shell = "cmd"
	if strings.Contains(lc, "powershell") && !strings.Contains(lc, "cmd") {
		hd.Shell = "powershell"
	}
	hd.Base64 = strings.Contains(lc, "frombase64string")
	hd.Plain = strings.Contains(lc, "text/plain")
	return hd
}

// Request is one HTTP request to an uploaded handler.
type Request struct {
	Host   *Host             `json:"host"`
	Path   string            `json:"path"` // the handler's file on the host
	Method string            `json:"method"`
	Params map[string]string `json:"params"` // query string and form, names lower-cased as ASP.NET's Request[] matches them
	Body   []byte            `json:"body,omitempty"`
	File   []byte            `json:"file,omitempty"` // first file part of a multipart request
	Tools  []Tool            `json:"tools"`
}

// Response is what the handler would have sent. Status 500 means an unhandled exception:
// the caller renders the server's error page.
type Response struct {
	Out
	Status      int                     `json:"status"`
	ContentType string                  `json:"content_type"`
	Body        string                  `json:"body"`
	Handler     Handler                 `json:"handler"`
	Arg         string                  `json:"arg,omitempty"` // the command, path or URL the attacker sent
	Error       string                  `json:"error,omitempty"`
	Changes     map[string]shell.Change `json:"changes,omitempty"`
}

// Serve answers a request to a handler the session uploaded.
func Serve(req Request) (resp Response) {
	h := req.Host
	h.Cwd = `C:\Windows\System32\inetsrv`
	resp = Response{Status: 200, ContentType: "text/html"}
	canon, _, ok := h.find(h.abs(req.Path))
	code := h.Files[canon]
	if !ok || code == "" {
		resp.Status, resp.Error = 500, "handler code not readable"
		return resp
	}
	if strings.HasSuffix(strings.ToLower(canon), ".ashx") && !regexp.MustCompile(`(?i)<%@\s*WebHandler`).MatchString(code) {
		resp.Status, resp.Error = 500, "parser error: no WebHandler directive"
		return resp
	}
	hd := Detect(code)
	resp.Handler = hd
	resp.Events = append(resp.Events, h.compile(canon, code)...)
	if hd.Plain {
		resp.ContentType = "text/plain"
	}
	arg, present := req.Params[hd.Arg]
	resp.Arg = arg
	defer func() { resp.Changes = h.Changes }()
	switch {
	case hd.Role == "unknown":
		resp.Status, resp.Error = 500, "handler not understood"
	case !present || arg == "":
		// The handler's own code would find nothing to do (or throw); an empty page is the common case.
	case hd.Role == "command":
		line := arg
		if hd.Shell == "powershell" {
			line = "powershell -c " + arg
		}
		o := Run(h, line, req.Tools)
		o.Events = append(append(resp.Events, Event{Kind: "process", Image: `C:\Windows\System32\cmd.exe`, Parent: `C:\Windows\System32\inetsrv\w3wp.exe`, Cmdline: `cmd.exe /c ` + arg}), o.Events...)
		resp.Out, resp.Body = o, o.Stdout+o.Stderr
		resp.Out.Stdout, resp.Out.Stderr = "", ""
	case hd.Role == "put":
		data := req.File
		if hd.Data != "" {
			data = []byte(req.Params[hd.Data])
		} else if data == nil {
			data = req.Body
		}
		if hd.Base64 {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
			if err != nil {
				resp.Status, resp.Error = 500, "FormatException: invalid base64"
				return resp
			}
			data = b
		}
		p := arg
		if !strings.Contains(p, ":") && !strings.HasPrefix(p, `\`) {
			p = parent(canon) + `\` + p // Server.MapPath is relative to the handler's folder
		}
		inf := FileInfo(req.Tools, base(p), data)
		if e := h.write(p, inf.Data, inf); e != "" {
			resp.Status, resp.Error = 500, "IOException: "+e
		}
	case hd.Role == "file":
		p := arg
		if !strings.Contains(p, ":") && !strings.HasPrefix(p, `\`) {
			p = parent(canon) + `\` + p
		}
		pc, _, _ := h.find(h.abs(p))
		if strings.EqualFold(base(pc), "web.config") || strings.HasSuffix(strings.ToLower(pc), ".config") {
			resp.Out.Class = "discover"
		}
		if sz := h.Sizes[pc]; sz > 0 && h.Files[pc] == "" {
			resp.Status, resp.Error = 500, "IOException: "+errSharing
			return resp
		}
		d, err := h.ReadFile(p)
		if err != "" {
			resp.Status, resp.Error = 500, "IOException: "+err
			return resp
		}
		resp.ContentType, resp.Body = "application/octet-stream", d
	case hd.Role == "fetch":
		host, port := target(arg, 80)
		if host == "" {
			resp.Status, resp.Error = 500, "UriFormatException"
			return resp
		}
		r := &run{h: h, out: &resp.Out}
		mode := r.egress(host, port)
		if mode == "open" { // the service closes without a reply
			mode = "closed"
		}
		resp.Status, resp.Error = 500, "WebException: "+mode
	}
	return resp
}

var langRe = regexp.MustCompile(`(?i)<%@[^>]*Language\s*=\s*"?(vb|c#|csharp)`)

// buildID names the assembly ASP.NET builds for handler canon: App_Web_ and this.
func (h *Host) buildID(canon, code string) string {
	return strconv.FormatUint(h.hash(canon+"\x00"+code)%0xffffffffff, 36)
}

// compile is ASP.NET's first-request build of a handler: the compiler runs under w3wp.exe and the
// assembly lands in Temporary ASP.NET Files, so later requests (until the file changes) start nothing.
func (h *Host) compile(canon, code string) []Event {
	fw := `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\`
	app := strconv.FormatUint(h.hash("app")%0xffffffff, 16)
	dir := fw + `Temporary ASP.NET Files\root\` + app[:min(8, len(app))] + `\` + strconv.FormatUint(h.hash("site")%0xffffffff, 16) + `\`
	id := h.buildID(canon, code)
	dll := dir + "App_Web_" + id + ".dll"
	if _, _, ok := h.find(dll); ok {
		return nil
	}
	if h.Changes == nil {
		h.Changes = map[string]shell.Change{}
	}
	if h.Info == nil {
		h.Info = map[string]shell.Change{}
	}
	// Written by the worker, not the handler's identity: no permission or quota check.
	c := shell.Change{Size: 4096 + int64(len(code))/2, Mtime: time.Now().Unix()}
	// shortcut: a session keeps 256 built assemblies, as session state travels with each request; past
	// that a page builds on every request, so a repeated NemesIIS path runs again. Raise it if tools repeat paths that late.
	kept := 0
	for p := range h.Info {
		if strings.HasPrefix(p, dir) {
			kept++
		}
	}
	if kept < 256 {
		h.Files[dll], h.Changes[dll], h.Info[dll] = "", c, c
		h.dirty()
	}
	compiler := "csc.exe"
	if m := langRe.FindStringSubmatch(code); m != nil && strings.EqualFold(m[1], "vb") {
		compiler = "vbc.exe"
	}
	return []Event{{Kind: "process", Image: fw + compiler, Parent: `C:\Windows\System32\inetsrv\w3wp.exe`,
		Cmdline: `"` + fw + compiler + `" /noconfig /fullpaths @"` + dir + id + `.cmdline"`}}
}

// ExecRequest is one command line for a remote shell (WinRM's WinRS) on the host.
type ExecRequest struct {
	Host   *Host  `json:"host"`
	Line   string `json:"line"`
	Tools  []Tool `json:"tools"`
	Parent string `json:"parent,omitempty"` // the process that starts cmd.exe; WinRM's wsmprovhost.exe if empty
}

// Exec runs a command line as WinRS does: cmd.exe /c under wsmprovhost.exe, as the host's identity.
func Exec(req ExecRequest) Response {
	h := req.Host
	o := Run(h, req.Line, req.Tools)
	o.Cwd = h.Cwd
	parent := req.Parent
	if parent == "" {
		parent = `C:\Windows\System32\wsmprovhost.exe`
	}
	o.Events = append([]Event{{Kind: "process", Image: `C:\Windows\System32\cmd.exe`, Parent: parent, Cmdline: `cmd.exe /c ` + req.Line}}, o.Events...)
	return Response{Out: o, Status: 200, Changes: h.Changes}
}
