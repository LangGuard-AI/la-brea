package vite

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The dev server's front: Node's HTTP/1.1 parser and writer, the middlewares before the
// transform stack (invalid request, CORS, host check, ping), the HMR WebSocket upgrade, and the
// recorded answers for the project's own modules.

// HTTPRequest is a parsed request: its head, and its body (chunks joined).
type HTTPRequest struct {
	Method, Target, Proto string
	Header                [][2]string
	Body                  []byte
}

// Get is the first value of a header (case-insensitive); ok false when absent.
func (r *HTTPRequest) Get(name string) (string, bool) {
	for _, h := range r.Header {
		if strings.EqualFold(h[0], name) {
			return h[1], true
		}
	}
	return "", false
}

// Errors ReadRequest returns; each has Node's answer.
var (
	ErrTooLarge = errors.New("header overflow")
	ErrBad      = errors.New("bad request")
)

// Answers Node writes for unparseable requests, then it closes the connection.
const (
	TooLarge   = "HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n"
	BadRequest = "HTTP/1.1 400 Bad Request\r\n\r\n"
)

const maxHead = 16 << 10 // Node's --max-http-header-size
const maxBody = 1 << 20

var tokenRE = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

// methodFirst holds every byte llhttp lets a request start with: the first letters of its methods
// (ACL, BIND, CONNECT, DELETE, GET, HEAD, LINK, M-SEARCH, NOTIFY, OPTIONS, PUT, QUERY, REPORT,
// SEARCH, TRACE, UNLOCK...). Any other first byte fails at once, with no wait for a line end.
const methodFirst = "ABCDGHLMNOPQRSTU"

// ReadRequest reads one request (head and any body) as llhttp accepts it.
func ReadRequest(br *bufio.Reader) (*HTTPRequest, error) {
	var lines []string
	n := 0
	for {
		if len(lines) == 0 {
			if b, err := br.Peek(1); err == nil && b[0] != '\r' && b[0] != '\n' && strings.IndexByte(methodFirst, b[0]) < 0 {
				return nil, ErrBad // a TLS hello or other binary, as llhttp's "Invalid method encountered"
			}
		}
		line, err := br.ReadSlice('\n')
		n += len(line)
		if n > maxHead {
			return nil, ErrTooLarge
		}
		if err == bufio.ErrBufferFull {
			// a line longer than the reader's buffer: keep reading it, bounded
			rest := append([]byte(nil), line...)
			for err == bufio.ErrBufferFull {
				line, err = br.ReadSlice('\n')
				n += len(line)
				if n > maxHead {
					return nil, ErrTooLarge
				}
				rest = append(rest, line...)
			}
			line = rest
		}
		if err != nil {
			if len(lines) == 0 && n == 0 {
				return nil, io.EOF
			}
			return nil, ErrBad
		}
		l := strings.TrimRight(string(line), "\r\n")
		if l == "" {
			if len(lines) == 0 {
				continue // a blank line before the request line is skipped
			}
			break
		}
		lines = append(lines, l)
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || !tokenRE.MatchString(parts[0]) || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/1.") || len(parts[2]) != 8 {
		return nil, ErrBad
	}
	for _, c := range []byte(parts[1]) {
		if c <= 0x20 || c == 0x7f {
			return nil, ErrBad
		}
	}
	r := &HTTPRequest{Method: parts[0], Target: parts[1], Proto: parts[2]}
	for _, l := range lines[1:] {
		i := strings.IndexByte(l, ':')
		if i <= 0 || !tokenRE.MatchString(l[:i]) {
			return nil, ErrBad
		}
		r.Header = append(r.Header, [2]string{l[:i], strings.Trim(l[i+1:], " \t")})
	}
	if te, ok := r.Get("Transfer-Encoding"); ok && strings.EqualFold(strings.TrimSpace(te), "chunked") {
		total := 0
		for {
			sz, err := br.ReadString('\n')
			if err != nil || len(sz) > 64 {
				return nil, ErrBad
			}
			k, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(sz, ";", 2)[0]), 16, 32)
			if err != nil || k < 0 {
				return nil, ErrBad
			}
			total += int(k)
			if total > maxBody {
				return nil, ErrBad
			}
			b := make([]byte, k+2)
			if _, err := io.ReadFull(br, b); err != nil {
				return nil, ErrBad
			}
			if k == 0 {
				break
			}
			r.Body = append(r.Body, b[:k]...)
		}
	} else if cl, ok := r.Get("Content-Length"); ok {
		k, err := strconv.Atoi(strings.TrimSpace(cl))
		if err != nil || k < 0 || k > maxBody {
			return nil, ErrBad
		}
		r.Body = make([]byte, k)
		if _, err := io.ReadFull(br, r.Body); err != nil {
			return nil, ErrBad
		}
	}
	return r, nil
}

// Recorded is a lab response: status line, header lines, decoded body.
type Recorded struct {
	Status string
	Head   []string
	Body   []byte
}

// ParseRecorded reads a recorded response.
func ParseRecorded(b []byte) (*Recorded, error) {
	i := bytes.Index(b, []byte("\r\n\r\n"))
	if i < 0 {
		return nil, errors.New("no head")
	}
	lines := strings.Split(string(b[:i]), "\r\n")
	r := &Recorded{Status: lines[0], Head: lines[1:]}
	body := b[i+4:]
	chunked := false
	for _, h := range r.Head {
		if strings.EqualFold(h, "Transfer-Encoding: chunked") {
			chunked = true
		}
	}
	if chunked {
		var out []byte
		for {
			j := bytes.Index(body, []byte("\r\n"))
			if j < 0 {
				break
			}
			k, err := strconv.ParseInt(string(body[:j]), 16, 32)
			if err != nil || k < 0 || int(k)+2 > len(body)-j-2 { // the chunk and its CRLF
				return nil, errors.New("bad chunk")
			}
			if k == 0 {
				break
			}
			out = append(out, body[j+2:j+2+int(k)]...)
			body = body[j+2+int(k)+2:]
		}
		body = out
	}
	r.Body = body
	return r, nil
}

const mapPrefix = "\n//# sourceMappingURL=data:application/json;base64,"

// Refit recomputes a recorded transform answer's Etag and Content-Length after its body was
// changed (the deployment's token, the persona's names); identity regenerates an identity
// source map, for modules whose recorded map is one.
func (r *Recorded) Refit(identity string) {
	code := string(r.Body)
	if i := strings.LastIndex(code, mapPrefix); i >= 0 {
		code = code[:i]
		if identity != "" {
			r.Body = []byte(withMap(code, identity))
		}
	}
	for k, h := range r.Head {
		switch {
		case strings.HasPrefix(h, "Etag: "):
			r.Head[k] = "Etag: " + ETag(code)
		case strings.HasPrefix(h, "Content-Length: "):
			r.Head[k] = "Content-Length: " + strconv.Itoa(len(r.Body))
		}
	}
}

// Front answers requests for one dev server.
type Front struct {
	Token  string               // the HMR WebSocket token
	Site   map[string]*Recorded // recorded answers by URL ("/index.html" for the app page)
	Config Config
	Serve  func(Request) Response // the emulation (the core runs it sandboxed)
}

// Reply is what to write and what to do next.
type Reply struct {
	Out     []byte
	Close   bool
	Crash   bool   // reset the connection: the process died
	Exit    bool   // the process exits once Out (maybe empty) is written: close every connection
	Restart bool   // the server restarts: a new token and state, HMR clients dropped
	WS      string // "hmr" or "ping": an upgraded connection; "hold": keep it open, silent
	Res     *Response
}

// Retoken is site with the recorded HMR token replaced by token in each answer holding it; identity
// names the sources of answers whose identity map is regenerated (as Refit's).
func Retoken(site map[string]*Recorded, recorded, token string, identity map[string]string) map[string]*Recorded {
	out := maps.Clone(site)
	for u, r := range site {
		if bytes.Contains(r.Body, []byte(recorded)) {
			c := &Recorded{Status: r.Status, Head: slices.Clone(r.Head), Body: bytes.ReplaceAll(r.Body, []byte(recorded), []byte(token))}
			c.Refit(identity[u])
			out[u] = c
		}
	}
	return out
}

var originRE = regexp.MustCompile(`^https?://(?:(?:[^:]+\.)?localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$`)

// HostAllowed is Vite's host check with no allowedHosts configured.
func HostAllowed(host string, present bool) bool {
	if !present {
		return true
	}
	h := strings.TrimSpace(host)
	if regexp.MustCompile(`(?i)^(?:file|.+-extension):`).MatchString(h) {
		return true
	}
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return false
		}
		ip := net.ParseIP(h[1:end])
		return ip != nil && ip.To4() == nil
	}
	name := h
	if i := strings.IndexByte(h, ':'); i >= 0 {
		name = h[:i]
	}
	if ip := net.ParseIP(name); ip != nil && ip.To4() != nil && strings.Count(name, ".") == 3 {
		return true
	}
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

func statusText(code int) string {
	switch code {
	case 200:
		return "OK"
	case 204:
		return "No Content"
	case 206:
		return "Partial Content"
	case 304:
		return "Not Modified"
	case 400:
		return "Bad Request"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 416:
		return "Range Not Satisfiable"
	case 500:
		return "Internal Server Error"
	case 504:
		return "Outdated Optimize Dep" // Vite's statusMessage for a stale optimized dependency
	}
	return ""
}

// Handle answers one request.
func (f *Front) Handle(r *HTTPRequest, st *State, now time.Time) Reply {
	keep := r.Proto == "HTTP/1.1"
	if c, ok := r.Get("Connection"); ok {
		lc := strings.ToLower(c)
		if strings.Contains(lc, "close") {
			keep = false
		} else if strings.Contains(lc, "keep-alive") {
			keep = true
		}
	}
	if up, ok := r.Get("Upgrade"); ok && strings.EqualFold(up, "websocket") && r.Method == "GET" {
		return f.upgrade(r, st)
	}
	date := "Date: " + now.UTC().Format(time.RFC1123[:len(time.RFC1123)-3]+"GMT")
	conn := "Connection: close"
	if keep {
		conn = "Connection: keep-alive\r\nKeep-Alive: timeout=5"
	}
	write := func(status int, cors []string, head []string, body []byte, head2 bool) Reply {
		var b bytes.Buffer
		b.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " " + statusText(status) + "\r\n")
		chunked := false
		for _, h := range append(cors, head...) {
			switch h {
			case Date:
				h = date
			case Conn:
				h = conn
			}
			if h == "Transfer-Encoding: chunked" {
				chunked = true
			}
			b.WriteString(h + "\r\n")
		}
		b.WriteString("\r\n")
		if r.Method != "HEAD" {
			if chunked {
				if len(body) > 0 {
					b.WriteString(strconv.FormatInt(int64(len(body)), 16) + "\r\n")
					b.Write(body)
					b.WriteString("\r\n")
				}
				b.WriteString("0\r\n\r\n")
			} else {
				b.Write(body)
			}
		}
		return Reply{Out: b.Bytes(), Close: !keep}
	}
	if strings.Contains(r.Target, "#") {
		return write(400, nil, []string{Date, Conn, "Transfer-Encoding: chunked"}, nil, false)
	}
	origin, hasOrigin := r.Get("Origin")
	var cors []string
	if hasOrigin && originRE.MatchString(origin) {
		cors = append(cors, "Access-Control-Allow-Origin: "+origin)
	}
	if r.Method == "OPTIONS" {
		vary := "Vary: Origin, Access-Control-Request-Headers"
		head := []string{vary, "Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE"}
		if h, ok := r.Get("Access-Control-Request-Headers"); ok {
			head = append(head, "Access-Control-Allow-Headers: "+h)
		}
		head = append(head, "Content-Length: 0", Date, Conn)
		return write(204, cors, head, nil, false)
	}
	cors = append(cors, "Vary: Origin")
	host, hasHost := r.Get("Host")
	if !HostAllowed(host, hasHost) {
		name := regexp.MustCompile(`:\d+$`).ReplaceAllString(host, "")
		q := jsonStr(name)
		msg := "Blocked request. This host (" + q + ") is not allowed.\nTo allow this host, add " + q + " to `server.allowedHosts` in vite.config.js."
		return write(403, cors, []string{"Content-Type: text/plain", Date, Conn, "Transfer-Encoding: chunked"}, []byte(msg), false)
	}
	req := Request{Method: r.Method, URL: r.Target, Config: f.Config, State: *st}
	if a, ok := r.Get("Accept"); ok {
		req.Accept = &a
	}
	req.Dest, _ = r.Get("Sec-Fetch-Dest")
	req.INM, _ = r.Get("If-None-Match")
	req.Range, _ = r.Get("Range")
	res := f.Serve(req)
	*st = res.State
	if res.Crash {
		return Reply{Crash: true, Res: &res}
	}
	if res.Exit && res.Status == 0 && res.Site == "" {
		return Reply{Close: true, Exit: true, Res: &res}
	}
	out := f.answer(r, req, &res, cors, write)
	out.Res, out.Restart = &res, res.Restart
	if res.Exit {
		out.Exit, out.Close = true, true
	}
	return out
}

// answer writes res: from a recording when it names one.
func (f *Front) answer(r *HTTPRequest, req Request, res *Response, cors []string, write func(int, []string, []string, []byte, bool) Reply) Reply {
	if res.VaryDest {
		cors = append(cors, "Vary: Sec-Fetch-Dest")
	}
	if res.Site != "" {
		rec := f.Site[res.Site]
		if rec == nil {
			rec = f.Site["/index.html"]
		}
		if rec == nil {
			return write(404, cors, []string{Date, Conn, "Content-Length: 0"}, nil, false)
		}
		if res.SiteAs != "" && res.SiteAs != res.Site {
			rec = f.siteAs(rec, res.Site, res.SiteAs)
		}
		for _, h := range rec.Head {
			if (strings.HasPrefix(h, "Etag: ") || strings.HasPrefix(h, "ETag: ")) && req.INM == h[6:] {
				return write(304, cors, []string{Date, Conn}, nil, false)
			}
		}
		code, _ := strconv.Atoi(strings.SplitN(rec.Status, " ", 3)[1])
		var head []string
		afterConn := false
		for _, h := range rec.Head {
			switch {
			case strings.HasPrefix(h, "Vary: "), strings.HasPrefix(h, "Access-Control-Allow-Origin:"):
				continue
			case strings.HasPrefix(h, "Date: "):
				head = append(head, Date)
				continue
			case strings.HasPrefix(h, "Connection: "):
				head = append(head, Conn)
				afterConn = true
				continue
			case strings.HasPrefix(h, "Keep-Alive: "):
				continue
			case afterConn && strings.HasPrefix(h, "Content-Length: ") && r.Method == "HEAD":
				continue
			}
			head = append(head, h)
		}
		return write(code, cors, head, rec.Body, false)
	}
	return write(res.Status, cors, res.Head, []byte(res.Body), false)
}

// siteAs is rec, the answer for key, answered for as (key with a query the module's plug-ins ignore):
// the hot context and module ids carry the query, and a map Vite made itself names the URL.
func (f *Front) siteAs(rec *Recorded, key, as string) *Recorded {
	code, m := string(rec.Body), ""
	if i := strings.LastIndex(code, mapPrefix); i >= 0 {
		code, m = code[:i], code[i+len(mapPrefix):]
	}
	code = strings.ReplaceAll(code, "__vite__createHotContext("+jsonStr(key)+")", "__vite__createHotContext("+jsonStr(as)+")")
	for _, end := range []string{`"`, ` `} { // a quoted id, and React Refresh's "id " + name
		code = strings.ReplaceAll(code, `"`+f.Config.Root+key+end, `"`+f.Config.Root+as+end)
	}
	if j, err := base64.StdEncoding.DecodeString(m); err == nil && m != "" {
		if !bytes.Contains(j, []byte(`"file":`)) { // a plug-in's map (babel's) keeps its file name
			j = bytes.Replace(j, []byte(`"sources":[`+jsonStr(path.Base(key))+`]`), []byte(`"sources":[`+jsonStr(path.Base(as))+`]`), 1)
		}
		code += mapPrefix + base64.StdEncoding.EncodeToString(j)
	}
	c := &Recorded{Status: rec.Status, Head: slices.Clone(rec.Head), Body: []byte(code)}
	if depVersionRE.MatchString(as) { // ?v= is a dependency's version: browsers may keep it
		for i, h := range c.Head {
			if h == "Cache-Control: no-cache" {
				c.Head[i] = "Cache-Control: max-age=31536000,immutable"
			}
		}
	}
	c.Refit("")
	return c
}

// upgrade is the HMR WebSocket server's upgrade handling.
func (f *Front) upgrade(r *HTTPRequest, st *State) Reply {
	proto, _ := r.Get("Sec-WebSocket-Protocol")
	p, _ := urlPath(r.Target)
	if (proto != "vite-hmr" && proto != "vite-ping") || p != "/" {
		return Reply{WS: "hold"}
	}
	bad := Reply{Out: []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nBad Request"), Close: true}
	if proto != "vite-ping" {
		host, hasHost := r.Get("Host")
		if !HostAllowed(host, hasHost) {
			return bad
		}
		if _, ok := r.Get("Origin"); ok {
			q := ""
			if i := strings.IndexByte(r.Target, '?'); i >= 0 {
				q = r.Target[i+1:]
			}
			if queryParam(q, "token") != f.Token {
				return bad
			}
		}
	}
	key, _ := r.Get("Sec-WebSocket-Key")
	k, err := base64.StdEncoding.DecodeString(key)
	if v, _ := r.Get("Sec-WebSocket-Version"); err != nil || len(k) != 16 || (v != "13" && v != "8") {
		return bad
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\nSec-WebSocket-Protocol: " + proto + "\r\n\r\n")
	if proto == "vite-ping" {
		b.Write([]byte{0x88, 0x02, 0x03, 0xe8})
		return Reply{Out: b.Bytes(), WS: "ping"}
	}
	b.Write(Frame(`{"type":"connected"}`))
	if st.Err != "" {
		b.Write(Frame(`{"type":"error","err":` + st.Err + `}`))
		st.Err = ""
	}
	return Reply{Out: b.Bytes(), WS: "hmr"}
}

func queryParam(q, name string) string {
	for _, kv := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if dk, ok := decodeURIComponent(strings.ReplaceAll(k, "+", " ")); ok && dk == name {
			dv, _ := decodeURIComponent(strings.ReplaceAll(v, "+", " "))
			return dv
		}
	}
	return ""
}

// Frame is an unmasked WebSocket text frame.
func Frame(s string) []byte {
	n := len(s)
	var h []byte
	switch {
	case n < 126:
		h = []byte{0x81, byte(n)}
	case n < 1<<16:
		h = []byte{0x81, 126, byte(n >> 8), byte(n)}
	default:
		h = []byte{0x81, 127, 0, 0, 0, 0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(h, s...)
}
