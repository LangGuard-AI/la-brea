package vite

import (
	"fmt"
	"html"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Config is the dev server: its root and what the plug-in recorded of it.
type Config struct {
	Root string            `json:"root"`
	Deps map[string]string `json:"deps,omitempty"` // bare specifier -> the optimized dependency's URL
	Site []string          `json:"site,omitempty"` // URLs the core answers from recordings
}

// State is what the dev server keeps between requests: the allow list import analysis grows,
// the transform cache, the last error (replayed to the next HMR client), and the global
// properties payloads' code set.
type State struct {
	Allow   []string           `json:"allow,omitempty"`
	Cache   map[string]string  `json:"cache,omitempty"`
	Err     string             `json:"err,omitempty"`
	Fail    []string           `json:"fail,omitempty"`    // URLs whose transform failed: their module stays in the graph
	Globals map[string]*Global `json:"globals,omitempty"` // globalThis.x = ...: they live as long as the process
}

// Request is one HTTP request that reached Vite's middlewares (host check and CORS passed).
type Request struct {
	Method string  `json:"method"`
	URL    string  `json:"url"`
	Accept *string `json:"accept,omitempty"` // nil: no Accept header
	Dest   string  `json:"dest,omitempty"`   // Sec-Fetch-Dest
	INM    string  `json:"inm,omitempty"`    // If-None-Match
	Range  string  `json:"range,omitempty"`
	Config Config  `json:"config"`
	State  State   `json:"state"`
	// GlobalCap is the most memory of global data (GlobalCost of State.Globals) the caller's
	// budget across all sessions lets this one hold: 0 is no such budget, below 0 is none left.
	GlobalCap int `json:"global_cap,omitempty"`
}

// Date and Conn mark where Node puts the Date and Connection headers.
const (
	Date = "\x00date"
	Conn = "\x00conn"
)

// Response is the answer: Head lines in order (after CORS's), with Date and Conn markers.
type Response struct {
	Status   int      `json:"status"`
	Head     []string `json:"head,omitempty"`
	Body     string   `json:"body,omitempty"`
	Site     string   `json:"site,omitempty"`    // answer with this recorded URL's response
	SiteAs   string   `json:"site_as,omitempty"` // ... for this URL: the same module with a query it ignores
	VaryDest bool     `json:"vary_dest,omitempty"`
	Crash    bool     `json:"crash,omitempty"`   // the dev server process dies: reset the connection
	Exit     bool     `json:"exit,omitempty"`    // the process exits after this answer (none when Status is 0)
	Restart  bool     `json:"restart,omitempty"` // a watched file changed: the server restarts
	Calls    []Call   `json:"calls,omitempty"`
	Allowed  []string `json:"allowed,omitempty"` // paths added to the allow list
	Error    string   `json:"error,omitempty"`   // the error broadcast to HMR clients
	Class    string   `json:"class,omitempty"`   // probe | exploit | command
	State    State    `json:"state"`
}

const maxCache = 128

type run struct {
	h     Host
	cfg   Config
	root  string
	st    *State
	g     *globals // st's global properties, with this request's bounds
	req   Request
	calls []Call
	added []string
	sink  bool   // a payload reached an evaluating sink
	exit  string // the payload ended the process: evaluator.exit
	out   bool   // a file outside the root was loaded for a transform
}

// watched are the files whose change restarts the dev server: the config and the mode's .env files.
var watched = []string{"vite.config.js", ".env", ".env.local", ".env.development", ".env.development.local"}

func (c *run) watchedFiles() []string {
	out := make([]string, len(watched))
	for i, f := range watched {
		d, err := c.h.Read(c.root + "/" + f)
		if err != nil {
			d = "\x00" + err.Error()
		}
		out[i] = d
	}
	return out
}

// maxAllowBytes bounds the allow list: an /@fs/ import adds any path, and the list goes to the
// sandbox with every request.
const maxAllowBytes = 256 << 10

func (c *run) allow(p string) {
	if len(p) >= 4096 { // PATH_MAX: Node cannot open it anyway
		return
	}
	n := len(p)
	for _, a := range c.st.Allow {
		if a == p {
			return
		}
		n += len(a)
	}
	if len(c.st.Allow) < 4096 && n <= maxAllowBytes {
		c.st.Allow = append(c.st.Allow, p)
		c.added = append(c.added, p)
	}
}

func (c *run) allowed(p string) bool {
	for _, a := range c.st.Allow {
		if a == p {
			return true
		}
	}
	return false
}

// Serve answers one request as the Vite 7.3.7 dev server's middleware stack does.
func Serve(h Host, r Request) Response {
	st := r.State
	if st.Cache == nil {
		st.Cache = map[string]string{}
	}
	c := &run{h: h, cfg: r.Config, root: strings.TrimSuffix(r.Config.Root, "/"), st: &st, req: r}
	c.g = newGlobals(&st, globalLimit(r.GlobalCap))
	before := c.watchedFiles()
	res := c.serve()
	switch c.exit {
	case "exit": // gone before it answered
		res = Response{Exit: true, Class: res.Class}
	case "kill": // SIGTERM: the answer goes out, then the server closes
		res.Exit = true
	}
	if after := c.watchedFiles(); !res.Exit && !slices.Equal(before, after) {
		// shortcut: a config that es-module-lexer cannot parse stands for one esbuild cannot bundle (the
		// restart fails and the old server stays); a config that bundles but throws restarts here
		res.Restart = after[0] == before[0] || !parseFailsQuiet(after[0])
	}
	if res.Exit || res.Crash || res.Restart {
		// the process is gone, and its globals with it.
		// shortcut: Vite restarts in the same Node process, which keeps its globals; core starts a
		// restarted server with an empty State, so they go here too
		st.Globals = nil
	}
	res.State, res.Calls, res.Allowed = st, c.calls, c.added
	if res.Class == "" {
		res.Class = "probe"
		if c.sink || len(c.added) > 0 || c.out {
			res.Class = "exploit"
		}
		for _, k := range c.calls {
			if k.API != "" && !IsCode(k.API) && !IsDecoded(k.API) { // a Function body or inflated text: no command ran
				res.Class = "command"
			}
		}
	}
	return res
}

func (c *run) serve() Response {
	u := c.req.URL
	if strings.Contains(u, "#") {
		return Response{Status: 400, Head: []string{Date, Conn, "Transfer-Encoding: chunked"}}
	}
	if !strings.HasPrefix(u, "/") {
		return c.notFound()
	}
	if c.req.Accept != nil && *c.req.Accept == "text/x-vite-ping" {
		return Response{Status: 204, Head: []string{Date, Conn}}
	}
	varyDest := isDocDest(c.req.Dest)
	res, done := c.chain(u)
	if done {
		res.VaryDest = varyDest
		return res
	}
	res = c.notFound()
	res.VaryDest = varyDest
	return res
}

func (c *run) notFound() Response {
	return Response{Status: 404, Head: []string{Date, Conn, "Content-Length: 0"}}
}

func isDocDest(d string) bool {
	return d == "document" || d == "iframe" || d == "frame" || d == "fencedframe"
}

func (c *run) getOrHead() bool { return c.req.Method == "GET" || c.req.Method == "HEAD" }

// chain runs the middlewares after CORS, proxy and the ping check.
func (c *run) chain(u string) (Response, bool) {
	if strings.HasPrefix(u, "/api") {
		// the proxy to the payments API: its target does not answer
		return Response{Status: 500, Head: []string{"Content-Type: text/plain", Date, Conn, "Transfer-Encoding: chunked"}}, true
	}
	if r, ok := c.public(u); ok {
		return r, true
	}
	if r, ok := c.transformMW(u); ok {
		return r, true
	}
	if strings.HasPrefix(u, "/@fs/") {
		if r, ok := c.rawFs(u); ok {
			return r, true
		}
	} else if r, ok := c.static(u); ok {
		return r, true
	}
	u = c.htmlFallback(u)
	return c.indexHTML(u)
}

// public serves files under public/, as servePublicMiddleware does.
func (c *run) public(u string) (Response, bool) {
	if !c.getOrHead() {
		return Response{}, false
	}
	p := cleanURL(u)
	if strings.Contains(p, "%") {
		if d, ok := decodeURI(p); ok {
			p = d
		}
	}
	p = path.Clean(p)
	f := path.Join(c.root, "public", p)
	if !strings.HasPrefix(f, c.root+"/public/") || importQueryRE.MatchString(u) || isInternal(u) || urlQueryRE.MatchString(u) {
		return Response{}, false
	}
	info, ok := c.h.Stat(f)
	if !ok || info.Dir {
		return Response{}, false
	}
	return c.sirvSend(f, p, info, "public")
}

var (
	importQueryRE  = regexp.MustCompile(`(\?|&)import=?(?:&|$)`)
	directQueryRE  = regexp.MustCompile(`(\?|&)direct=?(?:&|$)`)
	urlQueryRE     = regexp.MustCompile(`(\?|&)url(?:&|$)`)
	rawQueryRE     = regexp.MustCompile(`(\?|&)raw(?:&|$)`)
	urlRE1         = regexp.MustCompile(`[?&]url\b`)
	inlineRE       = regexp.MustCompile(`[?&]inline\b`)
	svgRE          = regexp.MustCompile(`\.svg\b`)
	timestampRE    = regexp.MustCompile(`\bt=\d{13}&?\b`)
	trailingSepRE  = regexp.MustCompile(`[?&]$`)
	knownJsSrcRE   = regexp.MustCompile(`\.(?:[jt]sx?|m[jt]s|vue|marko|svelte|astro|imba|mdx)(?:$|\?)`)
	cssLangsRE     = regexp.MustCompile(`\.(css|less|sass|scss|styl|stylus|pcss|postcss|sss)(?:$|\?)`)
	knownJSExtRE   = regexp.MustCompile(`\.(?:[tj]sx?|[cm][tj]s)$`)
	depVersionRE   = regexp.MustCompile(`[?&]v=([\w.-]+)\b`)
	specialQueryRE = regexp.MustCompile(`[?&](?:worker|sharedworker|raw|url|inline)\b`)
	htmlProxyRE    = regexp.MustCompile(`\?html-proxy=?(?:&inline-css)?(?:&style-attr)?&index=\d+\.(?:js|css)$`)
)

func cleanURL(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

// jsCleanURL is Vite's cleanUrl to the letter: /[?#].*$/ cannot cross a line break, so a postfix
// with one stays on the path.
func jsCleanURL(u string) string {
	start := 0
	if i := strings.LastIndexAny(u, "\n\r\u2028\u2029"); i >= 0 {
		_, n := utf8.DecodeRuneInString(u[i:])
		start = i + n
	}
	return u[:start] + cleanURL(u[start:])
}

func splitPostfix(u string) (string, string) {
	f := cleanURL(u)
	return f, u[len(f):]
}

func injectQuery(u, q string) string {
	f, post := splitPostfix(u)
	if strings.HasPrefix(post, "?") {
		return f + "?" + q + "&" + post[1:]
	}
	return f + "?" + q + post
}

func removeImportQuery(u string) string {
	return trailingSepRE.ReplaceAllString(importQueryRE.ReplaceAllString(u, "$1"), "")
}

func removeTimestamp(u string) string {
	return trailingSepRE.ReplaceAllString(timestampRE.ReplaceAllString(u, ""), "")
}

func isInternal(u string) bool {
	return strings.HasPrefix(u, "/@fs/") || strings.HasPrefix(u, "/@id/") || strings.HasPrefix(u, "/@vite/client") || strings.HasPrefix(u, "/@vite/env")
}

// extname is Node's path.extname.
func extname(p string) string {
	b := path.Base(p)
	if strings.HasSuffix(p, "/") {
		b = path.Base(strings.TrimRight(p, "/"))
	}
	i := strings.LastIndexByte(b, '.')
	if i <= 0 || strings.Trim(b, ".") == "" {
		return ""
	}
	return b[i:]
}

func isJSRequest(u string) bool {
	u = cleanURL(u)
	if knownJsSrcRE.MatchString(u) {
		return true
	}
	return extname(u) == "" && !strings.HasSuffix(u, "/")
}

func isCSSRequest(u string) bool { return cssLangsRE.MatchString(u) }

// transformMW is the transform middleware.
func (c *run) transformMW(raw string) (Response, bool) {
	if !c.getOrHead() || raw == "/" || raw == "/favicon.ico" || isDocDest(c.req.Dest) {
		return Response{}, false
	}
	u, ok := decodeURI(removeTimestamp(raw))
	if !ok {
		return Response{}, false
	}
	u = strings.ReplaceAll(u, "__x00__", "\x00")
	if strings.HasSuffix(cleanURL(u), ".map") {
		return Response{}, false
	}
	if !(c.req.Dest == "script" || isJSRequest(u) || importQueryRE.MatchString(u) || isCSSRequest(u) || htmlProxyRE.MatchString(u)) {
		return Response{}, false
	}
	if strings.HasPrefix(u, "/node_modules/.vite/deps/") {
		for _, s := range c.cfg.Site {
			if cleanURL(s) != cleanURL(u) {
				continue
			}
			if v, sv := depVersionRE.FindStringSubmatch(u), depVersionRE.FindStringSubmatch(s); v != nil && sv != nil && v[1] != sv[1] {
				return Response{Status: 504, Head: []string{Date, Conn, "Content-Length: 0"}}, true // a stale browser hash
			}
			return Response{Site: s, SiteAs: removeTimestamp(raw)}, true
		}
	}
	for _, s := range c.cfg.Site {
		if s == removeTimestamp(raw) || s == removeImportQuery(removeTimestamp(raw)) {
			key := s
			if isCSSRequest(s) && c.req.Accept != nil && strings.Contains(*c.req.Accept, "text/css") {
				key += "#direct"
			}
			return Response{Site: key}, true
		}
	}
	u = removeImportQuery(u)
	if strings.HasPrefix(u, "/@id/") {
		u = strings.Replace(u[5:], "__x00__", "\x00", 1)
	}
	direct := false
	if isCSSRequest(u) && c.req.Accept != nil && strings.Contains(*c.req.Accept, "text/css") && !directQueryRE.MatchString(u) {
		u = injectQuery(u, "direct")
		direct = true
	}
	code, mapping, res, ok := c.transformRequest(u, raw)
	if !ok {
		return res, res.Status != 0 || res.Site != ""
	}
	etag := ETag(code)
	if c.req.INM == etag {
		return Response{Status: 304, Head: []string{Date, Conn}}, true
	}
	typ := "text/javascript"
	body := code
	switch {
	case direct:
		typ = "text/css"
	case mapping == "":
		body = withMap(code, path.Base(removeTimestamp(raw)))
	case mapping != "-":
		body += mapping
	}
	cc := "no-cache"
	if depVersionRE.MatchString(u) || strings.HasPrefix(u, "/node_modules/.vite/deps") { // isOptimizedDepUrl: the deps cache dir
		cc = "max-age=31536000,immutable"
	}
	head := []string{"Content-Type: " + typ, "Cache-Control: " + cc, "Etag: " + etag, Date, Conn}
	if c.req.Method == "HEAD" {
		return Response{Status: 200, Head: head}, true
	}
	return Response{Status: 200, Head: append(head, "Content-Length: "+strconv.Itoa(len(body))), Body: body}, true
}

// transformRequest resolves, loads and transforms url. ok false with a zero Response: the
// middleware passes the request on. mapping is the source map: "" Vite's own of the code, "-"
// none, else the comment to append.
func (c *run) transformRequest(u, raw string) (code, mapping string, res Response, ok bool) {
	if cached, hit := c.st.Cache[u]; hit {
		if id, virtual := c.resolveID(u); !virtual {
			c.out = c.outside(id)
		}
		i := strings.LastIndexByte(cached, 0)
		return cached[:i], cached[i+1:], Response{}, true
	}
	id, virtual := c.resolveID(u)
	if id == "" {
		return "", "", Response{}, false
	}
	if !virtual && strings.HasPrefix(id, c.root+"/") {
		k := id[len(c.root):]
		for _, s := range c.cfg.Site {
			if s == k {
				return "", "", Response{Site: k}, false
			}
			if s == cleanURL(k) && !isCSSRequest(s) && !specialQueryRE.MatchString(k) { // ?v=1: the same transform, its ids carrying the query
				return "", "", Response{Site: s, SiteAs: u}, false
			}
		}
	}
	if !virtual && id[0] != 0 && c.deniedForTransform(id) {
		access := c.checkAccess(cleanURL(id))
		if access == "allowed" {
			access = c.checkAccess(id)
		}
		if access == "denied" {
			return "", "", c.restricted(id), false
		}
		return "", "", Response{}, false
	}
	var src string
	if virtual {
		src, _ = stub(id)
		if esbuildRE.MatchString(cleanURL(id)) {
			src, mapping = esbuildStub(id, src)
		}
	} else {
		file := cleanURL(id)
		if !c.loadAllowed(file) {
			return "", "", Response{}, false
		}
		if strings.Contains(file, "\x00") { // readFile checks the path before it opens anything
			received := inspectStr(file)
			if u := u16(received); len(u) > 128 { // ERR_INVALID_ARG_VALUE cuts it
				received = str16(u[:128]) + "..."
			}
			msg := "The argument 'path' must be a string, Uint8Array, or URL without null bytes. Received " + received
			return "", "", c.errorPage(&viteErr{Message: msg, Stack: frames(c.root, "open (node:internal/fs/promises:636:10)",
				"Object.readFile (node:internal/fs/promises:1242:20)", "loadAndTransform ({vite}:22877:22)")}), false
		}
		data, err := c.h.Read(file)
		if err == ErrAccess {
			msg := "EACCES: permission denied, open '" + file + "'"
			return "", "", c.errorPage(&viteErr{Message: msg, Stack: frames(c.root, "async open (node:internal/fs/promises:639:25)",
				"async Object.readFile (node:internal/fs/promises:1242:14)", "async loadAndTransform ({vite}:22877:12)")}), false
		}
		if err != nil || data == "" {
			return "", "", Response{}, false
		}
		c.out = c.outside(file)
		src = toValid(data)
		if code, mapping, done, verr := c.loadAs(src, id); done {
			if verr != nil {
				return "", "", c.errorPage(verr), false
			}
			c.cache(u, code, mapping)
			return code, mapping, Response{}, true
		}
	}
	if isCSSRequest(id) {
		if strings.Contains(u, "?direct") || directQueryRE.MatchString(u) {
			code = src
		} else {
			code = "import { createHotContext as __vite__createHotContext } from \"/@vite/client\";import.meta.hot = __vite__createHotContext(" + jsonStr(wrapID(u)) + ");" +
				"import { updateStyle as __vite__updateStyle, removeStyle as __vite__removeStyle } from \"/@vite/client\"\n" +
				"const __vite__id = " + jsonStr(id) + "\n" +
				"const __vite__css = " + jsonStr(src) + "\n" +
				"__vite__updateStyle(__vite__id, __vite__css)\nimport.meta.hot.accept()\nimport.meta.hot.prune(() => __vite__removeStyle(__vite__id))"
		}
		c.cache(u, code, "-")
		return code, "-", Response{}, true
	}
	code, verr := c.pipeline(src, id, wrapID(u))
	if verr != nil {
		// A module already in the graph skips a resolve await, so Node keeps the middleware's frame (up to its 10).
		if slices.Contains(c.st.Fail, u) {
			if strings.HasSuffix(verr.Stack, "22914:26)") && strings.Count(verr.Stack, "\n") < 9 {
				verr.Stack += "\n" + frames(c.root, "async viteTransformMiddleware ({vite}:24790:20)")
			}
		} else if len(c.st.Fail) < maxCache {
			c.st.Fail = append(c.st.Fail, u)
		}
		return "", "", c.errorPage(verr), false
	}
	c.cache(u, code, mapping)
	return code, mapping, Response{}, true
}

// outside is a module id for a file outside the root: reading one is an exploit, as sirvSend counts it.
func (c *run) outside(id string) bool {
	f := cleanURL(id)
	return strings.HasPrefix(f, "/") && !strings.HasPrefix(f, c.root+"/")
}

func (c *run) cache(u, code, mapping string) {
	if len(c.st.Cache) >= maxCache {
		for k := range c.st.Cache {
			delete(c.st.Cache, k)
			break
		}
	}
	c.st.Cache[u] = code + "\x00" + mapping // the last NUL ends the code: a map has none
}

func wrapID(u string) string {
	if strings.HasPrefix(u, "/") {
		return u
	}
	return "/@id/" + strings.Replace(u, "\x00", "__x00__", 1)
}

func (c *run) pipeline(src, id, url string) (string, *viteErr) {
	code, err := c.worker(src, id)
	if err != nil {
		return "", err
	}
	if code, err = c.glob(code, id); err != nil {
		return "", err
	}
	if strings.Contains(src, "import.meta.glob") || workerFilterRE.MatchString(src) {
		c.sink = true
	}
	if bad, at := parseFails(code); bad {
		msg, show := parseErrorInfo(id, code)
		e := &viteErr{Message: msg, Stack: frames(c.root, "TransformPluginContext._formatLog ({vite}:29250:43)",
			"TransformPluginContext.error ({vite}:29247:14)", "TransformPluginContext.transform ({vite}:27333:10)",
			"async EnvironmentPluginContainer.transform ({vite}:29048:14)", "async loadAndTransform ({vite}:22914:26)"),
			ID: id, Plugin: "vite:import-analysis", PluginCode: code}
		if show {
			e.Loc = true
			e.Line, e.Col = pos(code, at)
			e.Frame = codeFrame(code, at)
		}
		return "", e
	}
	return c.imports(code, id, url)
}

func parseFailsQuiet(code string) bool { bad, _ := parseFails(code); return bad }

// parseFails is es-module-lexer's failure: an unterminated string, template or comment, or
// unbalanced brackets.
func parseFails(code string) (bool, int) {
	toks, _ := tokens(u16(code))
	var stack []token
	for _, t := range toks {
		if (t.kind == tStr || t.kind == tTmpl || t.kind == tRegex) && !t.ok {
			return true, t.start
		}
		if t.kind != tPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			stack = append(stack, t)
		case ")", "]", "}":
			if len(stack) == 0 {
				return true, t.start
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 {
		return true, 0 // es-module-lexer reports an unclosed bracket at 0
	}
	return false, 0
}

func parseErrorInfo(importer, source string) (string, bool) {
	msg := "Failed to parse source for import analysis because the content contains invalid JS syntax. "
	isJSX := strings.HasSuffix(importer, ".jsx") || strings.HasSuffix(importer, ".tsx")
	switch {
	case strings.HasSuffix(importer, ".vue"):
		msg += "Install @vitejs/plugin-vue to handle .vue files."
	case isJSRequest(importer) && isJSX:
		msg += "If you use tsconfig.json, make sure to not set jsx to preserve."
	case isJSRequest(importer):
		msg += "If you are using JSX, make sure to name the file with the .jsx or .tsx extension."
	default:
		e := extname(importer)
		msg += "You may need to install appropriate plugins to handle the " + e + " file format, or if it's an asset, add \"**/*" + e + "\" to `assetsInclude` in your configuration."
	}
	return msg, !strings.Contains(source, "\uFFFD")
}

// resolveID is the resolver for a request URL: the id to load, "" when nothing resolves.
func (c *run) resolveID(u string) (string, bool) {
	if strings.HasPrefix(u, browserExternal) || strings.HasPrefix(u, optionalPeerDep) {
		if slices.Contains(strings.Split(u, "/"), "..") {
			return "", false
		}
		// the plug-in container runs every resolved id through path.posix.normalize: "//" and "/./" collapse
		id := path.Clean(u)
		if strings.HasSuffix(u, "/") {
			id += "/"
		}
		return id, true
	}
	if strings.HasPrefix(u, "/@fs/") {
		f, post := splitPostfix(u)
		p := path.Clean(f[4:])
		return p + post, false
	}
	if strings.HasPrefix(u, "/") {
		f, post := splitPostfix(u)
		if fr, ok := c.resolveFile(f, ""); ok {
			return fr + post, false
		}
		return u, false
	}
	return "", false
}

func (c *run) deniedForTransform(id string) bool {
	if rawQueryRE.MatchString(id) || urlRE1.MatchString(id) || inlineRE.MatchString(id) || svgRE.MatchString(id) {
		return c.checkAccess(cleanURL(id)) != "allowed" || c.checkAccess(id) != "allowed"
	}
	return false
}

// fsDenied is server.fs.deny: .env, .env.*, *.{crt,pem}, **/.git/**, case-insensitive.
func fsDenied(p string) bool {
	p = strings.ToLower(strings.TrimSuffix(p, "/"))
	b := path.Base(p)
	if b == ".env" || strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".crt") || strings.HasSuffix(b, ".pem") {
		return true
	}
	for _, s := range strings.Split(p, "/") {
		if s == ".git" {
			return true
		}
	}
	return false
}

func (c *run) loadAllowed(p string) bool {
	if strings.Contains(p, ":") || fsDenied(p) {
		return false
	}
	if c.allowed(p) {
		return true
	}
	return p == c.root || strings.HasPrefix(p, c.root+"/")
}

func (c *run) checkAccess(p string) string {
	if c.loadAllowed(p) {
		return "allowed"
	}
	if info, ok := c.h.Stat(p); ok && info.Readable {
		return "denied"
	}
	return "fallback"
}

func (c *run) restricted(id string) Response {
	msg := `The request id "` + id + `" is outside of Vite serving allow list.` + "\n\n- " + c.root + "\n\nRefer to docs https://vite.dev/config/server-options.html#server-fs-allow for configurations and more details."
	body := "\n    <body>\n      <h1>403 Restricted</h1>\n      <p>" + strings.ReplaceAll(escapeHTML(msg), "\n", "<br/>") +
		"</p>\n      <style>\n        body {\n          padding: 1em 2em;\n        }\n      </style>\n    </body>\n  "
	return Response{Status: 403, Head: []string{Date, Conn, "Transfer-Encoding: chunked"}, Body: body, Class: "exploit"}
}

// inspectStr is util.inspect of a string: single quotes unless it holds one, control characters,
// the quote and backslash escaped.
func inspectStr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") {
		if !strings.Contains(s, `"`) {
			q = '"'
		} else if !strings.Contains(s, "`") && !strings.Contains(s, "${") {
			q = '`'
		}
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == rune(q) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r >= 0x7f && r <= 0x9f:
			fmt.Fprintf(&b, `\x%02X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

// escapeHTML is the escape-html package: & < > " '.
func escapeHTML(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

var _ = html.EscapeString

// errorPage is the error middleware's 500 page; the error also goes to HMR clients.
func (c *run) errorPage(e *viteErr) Response {
	j := e.json()
	c.st.Err = j
	body := "\n        <!DOCTYPE html>\n        <html lang=\"en\">\n          <head>\n            <meta charset=\"UTF-8\" />\n            <title>Error</title>\n            <script type=\"module\">\n              const error = " +
		strings.ReplaceAll(j, "<", "\\u003c") +
		"\n              try {\n                const { ErrorOverlay } = await import(\"/@vite/client\")\n                document.body.appendChild(new ErrorOverlay(error))\n              } catch {\n                const h = (tag, text) => {\n                  const el = document.createElement(tag)\n                  el.textContent = text\n                  return el\n                }\n                document.body.appendChild(h('h1', 'Internal Server Error'))\n                document.body.appendChild(h('h2', error.message))\n                document.body.appendChild(h('pre', error.stack))\n                document.body.appendChild(h('p', '(Error overlay failed to load)'))\n              }\n            </script>\n          </head>\n          <body>\n          </body>\n        </html>\n      "
	r := Response{Status: 500, Head: []string{Date, Conn, "Content-Length: " + strconv.Itoa(len(body))}, Body: body, Error: j}
	if c.req.Method == "HEAD" {
		r.Body = ""
	}
	return r
}

// urlPath is the WHATWG URL parser's path for a request target: backslashes become slashes,
// dot segments (also percent-encoded) are resolved, and the path set is percent-encoded.
func urlPath(target string) (string, string) {
	p, q := target, ""
	if i := strings.IndexByte(target, '?'); i >= 0 {
		p, q = target[:i], target[i:]
	}
	p = strings.ReplaceAll(p, "\\", "/")
	segs := strings.Split(p, "/")[1:]
	var out []string
	for i, s := range segs {
		l := strings.ToLower(s)
		last := i == len(segs)-1
		switch l {
		case ".", "%2e":
			if last {
				out = append(out, "")
			}
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	var b strings.Builder
	for _, ch := range []byte("/" + strings.Join(out, "/")) {
		if ch <= 0x20 || ch >= 0x7f || strings.IndexByte("\"#<>?`{}", ch) >= 0 {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(ch)|0x100, 16)[1:]))
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String(), q
}

// encodeURI is JavaScript's encodeURI over a decoded path.
func encodeURI(s string) string {
	var b strings.Builder
	for _, ch := range []byte(s) {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.IndexByte(";,/?:@&=+$-_.!~*'()#", ch) >= 0 {
			b.WriteByte(ch)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(ch)|0x100, 16)[1:]))
		}
	}
	return b.String()
}

// rawFs serves /@fs/ paths from the file system root.
func (c *run) rawFs(u string) (Response, bool) {
	p, q := urlPath(u)
	d, ok := decodeURI(p)
	if !ok {
		return Response{}, false
	}
	np := encodeURI(d[len("/@fs"):])
	return c.sirv("/", np+q, "rawfs")
}

// static serves files under the root.
func (c *run) static(u string) (Response, bool) {
	cu := cleanURL(u)
	if strings.HasSuffix(cu, "/") || extname(cu) == ".html" || isInternal(u) || strings.HasPrefix(u, "//") {
		return Response{}, false
	}
	p, _ := urlPath(u)
	if _, ok := decodeURI(p); !ok {
		return Response{}, false
	}
	return c.sirv(c.root, u, "static")
}

// sirv is the static server in dev mode: the path decoded, joined to dir, served when it is a
// file the access check passes.
func (c *run) sirv(dir, u, mw string) (Response, bool) {
	if !c.getOrHead() {
		return Response{}, false
	}
	p := cleanURL(u)
	if i := strings.IndexByte(u, '?'); i >= 0 {
		p = u[:i]
	}
	if strings.Contains(p, "%") {
		if d, ok := decodeURI(p); ok {
			p = d
		}
	}
	trimmed := strings.TrimSuffix(p, "/")
	for _, name := range []string{trimmed, trimmed + "/index"} {
		if name == "" {
			continue
		}
		abs := path.Join(dir, name)
		base := strings.TrimSuffix(dir, "/") + "/"
		if !strings.HasPrefix(abs, base) && abs+"/" != base {
			continue
		}
		info, ok := c.h.Stat(abs)
		if !ok || info.Dir {
			continue
		}
		switch c.checkAccess(abs) {
		case "denied":
			return c.restricted(abs), true
		case "fallback":
			continue
		}
		if !info.Readable {
			return Response{Crash: true, Class: "exploit"}, true
		}
		return c.sirvSend(abs, name, info, mw)
	}
	return Response{}, false
}

// sirvSend is sirv's answer for a file: 304 for its ETag, else the file or, for a Range, a part of it.
// mw is the middleware that called it (public, static or rawfs), for a throw's stack.
func (c *run) sirvSend(abs, name string, info Info, mw string) (Response, bool) {
	ctype := mimeOf(name)
	if ctype == "text/html" {
		ctype += ";charset=utf-8"
	}
	if knownJSExtRE.MatchString(name) {
		ctype = "text/javascript"
	}
	mt := time.UnixMilli(info.Mtime).UTC()
	head := []string{"Content-Length: " + strconv.FormatInt(info.Size, 10), "Content-Type: " + ctype,
		"Last-Modified: " + mt.Format(time.RFC1123[:len(time.RFC1123)-3]+"GMT"),
		"ETag: W/\"" + strconv.FormatInt(info.Size, 10) + "-" + strconv.FormatInt(info.Mtime, 10) + "\"",
		"Cache-Control: no-cache", Date, Conn}
	if c.req.INM == "W/\""+strconv.FormatInt(info.Size, 10)+"-"+strconv.FormatInt(info.Mtime, 10)+"\"" {
		return Response{Status: 304, Head: []string{Date, Conn}}, true
	}
	r := Response{Status: 200, Head: head}
	from, to := int64(0), info.Size
	if rg := c.req.Range; rg != "" {
		// sirv: [x, y] = range.replace("bytes=", "").split("-"); end = parseInt(y) || size-1; start = parseInt(x) || 0
		x, y, _ := strings.Cut(strings.Replace(rg, "bytes=", "", 1), "-")
		y, _, _ = strings.Cut(y, "-")
		size := info.Size
		end, ok := jsParseInt(y)
		if !ok || end == 0 {
			end = size - 1
		}
		start, _ := jsParseInt(x)
		end = min(end, size-1)
		if start >= size {
			return Response{Status: 416, Head: []string{"Content-Range: bytes */" + strconv.FormatInt(size, 10), Date, Conn, "Content-Length: 0"}}, true
		}
		head[0] = "Content-Length: " + strconv.FormatInt(end-start+1, 10)
		r.Status, r.Head = 206, append(head[:5:5], "Content-Range: bytes "+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10)+"/"+strconv.FormatInt(size, 10), "Accept-Ranges: bytes", Date, Conn)
		if start > end { // fs.createReadStream throws after the head went out: the error page follows it
			e := c.errorPage(&viteErr{Message: `The value of "start" is out of range. It must be <= "end" (here: ` + strconv.FormatInt(end, 10) + "). Received " + strconv.FormatInt(start, 10),
				Stack: frames(c.root, sendFrames(mw)...)})
			e.Status, e.Head = r.Status, r.Head
			return e, true
		}
		from, to = start, end+1
	}
	if c.req.Method == "GET" {
		data, _ := c.h.Read(abs)
		if info.Size == 0 && c.req.Range == "" {
			// A procfs file reports size 0: sirv sends Content-Length: 0, and fs.createReadStream still
			// reads the file to its end. Node does not check the length, so the bytes follow the head.
			to = int64(len(data))
		}
		r.Body = data[min(int(from), len(data)):min(int(to), len(data))]
	}
	if !strings.HasPrefix(abs, c.root+"/") {
		r.Class = "exploit"
	}
	return r, true
}

// jsParseInt is JavaScript's parseInt(s, 10): ok false for NaN.
func jsParseInt(s string) (int64, bool) {
	s = strings.TrimLeft(s, " \t\n\v\f\r\u00a0\ufeff")
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	n, i := int64(0), 0
	for ; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		if n < 1e15 { // past any file's size: the value only has to stay that large
			n = n*10 + int64(s[i]-'0')
		}
	}
	if neg {
		n = -n
	}
	return n, i > 0
}

// sendFrames is the stack of a throw in sirv's send, called from the public, static or rawfs middleware.
func sendFrames(mw string) []string {
	f := []string{"new ReadStream (node:internal/fs/streams:219:13)", "Module.createReadStream (node:fs:3174:10)", "send$1 ({vite}:22538:7)", "{vite}:22613:3"}
	next := []string{"call ({vite}:10621:5)", "next ({vite}:10574:4)"}
	viaTransform := append(append([]string{"viteTransformMiddleware ({vite}:24854:3)"}, next...), append([]string{"viteServePublicMiddleware ({vite}:22660:157)"}, next...)...)
	switch mw {
	case "public":
		f = append(f, "viteServePublicMiddleware ({vite}:22661:3)")
		f = append(f, next...)
	case "static":
		f = append(append(append(f, "viteServeStaticMiddleware ({vite}:22692:4)"), next...), "viteServeRawFsMiddleware ({vite}:22725:10)")
		f = append(append(f, next...), viaTransform...)
	default: // shortcut: rawfs's own frame is read off the source (22717:5); not recorded, as static's and public's are
		f = append(append(f, "viteServeRawFsMiddleware ({vite}:22717:5)"), next...)
		f = append(f, viaTransform...)
	}
	return append(f, "viteHMRPingMiddleware ({vite}:25864:8)", "call ({vite}:10621:5)", "next ({vite}:10574:4)", "next ({vite}:10563:86)",
		"viteProxyMiddleware ({vite}:22250:3)", "call ({vite}:10621:5)", "next ({vite}:10574:4)", "viteCachedTransformMiddleware ({vite}:24725:3)",
		"call ({vite}:10621:5)", "next ({vite}:10574:4)", "hostValidationMiddleware$1$1 ({vite}:20568:3)", "call ({vite}:10621:5)", "next ({vite}:10574:4)",
		"cors ({vite}:10925:5)", "{vite}:10948:9", "originCallback ({vite}:10942:8)", "{vite}:10944:27", "optionsCallback ({vite}:10932:5)",
		"corsMiddleware$2 ({vite}:10935:5)", "call ({vite}:10621:5)", "next ({vite}:10574:4)", "viteRejectInvalidRequestMiddleware ({vite}:25596:10)",
		"call ({vite}:10621:5)", "next ({vite}:10574:4)", "Function.handle ({vite}:10576:3)", "Server.app ({vite}:10483:8)",
		"Server.emit (node:events:519:28)", "parserOnIncoming (node:_http_server:1186:12)", "HTTPParser.parserOnHeadersComplete (node:_http_common:125:17)")
}

func mimeOf(name string) string {
	t := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexByte(t, '.'); i >= 0 {
		t = t[i+1:]
	}
	return mimes[t]
}

func (c *run) htmlFallback(u string) string {
	if !c.getOrHead() || u == "/favicon.ico" {
		return u
	}
	if a := c.req.Accept; a != nil && *a != "" && !strings.Contains(*a, "text/html") && !strings.Contains(*a, "*/*") {
		return u
	}
	cu := cleanURL(u)
	p, ok := decodeURIComponent(cu)
	if !ok {
		return u
	}
	exists := func(f string) bool { _, ok := c.h.Stat(path.Join(c.root, f)); return ok }
	switch {
	case strings.HasSuffix(p, ".html"):
		if exists(p) {
			return cu
		}
	case strings.HasSuffix(p, "/"):
		if exists(p + "index.html") {
			return cu + "index.html"
		}
	default:
		if exists(p + ".html") {
			return cu + ".html"
		}
	}
	return "/index.html"
}

func (c *run) indexHTML(u string) (Response, bool) {
	cu := cleanURL(u)
	if !strings.HasSuffix(cu, ".html") || c.req.Dest == "script" {
		return Response{}, false
	}
	var fp string
	if strings.HasPrefix(cu, "/@fs/") {
		d, _ := decodeURIComponent(cu)
		fp = path.Clean(d[4:])
	} else {
		d, ok := decodeURIComponent(cu)
		if !ok {
			return Response{}, false
		}
		fp = path.Join(c.root, d)
	}
	switch c.checkAccess(fp) {
	case "denied":
		return c.restricted(fp), true
	case "fallback":
		return Response{}, false
	}
	if _, ok := c.h.Stat(fp); !ok {
		return Response{}, false
	}
	if fp == c.root+"/index.html" {
		return Response{Site: "/index.html"}, true
	}
	return Response{}, false
}

// decodeURIComponent decodes every escape; false for a malformed one.
func decodeURIComponent(s string) (string, bool) {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b = append(b, s[i])
			continue
		}
		v, ok := hexByte(s, i)
		if !ok {
			return "", false
		}
		b = append(b, v)
		i += 2
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}
