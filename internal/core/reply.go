package core

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"labrea/internal/sqlengine"
)

// An action's reply (Action.Reply) is what La Brea sent back for it, for the admin page's last
// actions: one line of text of at most replyMax bytes. A caller puts it on the event under
// replyKey; Log takes it out before anything else sees the event, so it goes only to the page and
// tracker.jsonl, never to the event log, the collector, webhooks or the feed.
const (
	replyKey  = "_reply"
	replyMax  = 160 // bytes
	replyRead = 512 // bytes of a body or an output read to make a reply
)

// replyText is s as one line of at most n bytes: a run of white space with a line break in it
// shows as " ⏎ ", another run as one space, another control character as its symbol (␛) and
// a byte that is not UTF-8 as U+FFFD. A longer one is cut on a character boundary and ends in
// "…", as is one whose s is over replyRead bytes: only those are read. The string is new, so it
// keeps none of s in memory.
func replyText(s string, n int) string {
	more, k := len(s) > replyRead, min(len(s), replyRead)
	for k > 0 && k < len(s) && !utf8.RuneStart(s[k]) { // no half character at the cut
		k--
	}
	var b strings.Builder
	space := ""
	for _, r := range strings.TrimSpace(s[:k]) {
		switch {
		case r == '\n' || r == '\r':
			space = " ⏎ "
		case r == ' ' || r == '\t' || r == '\v' || r == '\f':
			if space == "" {
				space = " "
			}
		default:
			b.WriteString(space)
			space = ""
			switch {
			case r < 0x20:
				b.WriteRune(0x2400 + r)
			case r == 0x7f:
				b.WriteRune('␡')
			case r >= 0x80 && r < 0xa0:
				b.WriteRune(utf8.RuneError)
			default:
				b.WriteRune(r) // RuneError for a byte that is not UTF-8
			}
		}
		if b.Len() > n {
			more = true
			break
		}
	}
	t := b.String()
	if !more {
		return t
	}
	if k := n - len("…"); len(t) > k {
		for k > 0 && !utf8.RuneStart(t[k]) {
			k--
		}
		t = strings.TrimRight(t[:k], " ")
	}
	return t + "…"
}

// replyHead is the start of b that replyText reads, as a string: a copy of replyRead+1 bytes at
// most, so replyText still sees whether there is more.
func replyHead(b []byte) string { return string(b[:min(len(b), replyRead+1)]) }

// htmlHeader is the header of an HTML page, for httpReply.
var htmlHeader = http.Header{"Content-Type": {"text/html; charset=utf-8"}}

// httpReply is an HTTP response's reply: its status, then a redirect's Location, an upgrade's
// protocol, the start of a text body or the size and type of any other body (binary, compressed,
// an image). body holds at least the first replyRead+1 bytes of the body; size is its length.
func httpReply(status int, h http.Header, body string, size int) string {
	st := strconv.Itoa(status)
	if loc := h.Get("Location"); loc != "" && status/100 == 3 {
		return st + " → " + replyText(loc, replyMax-len(st)-len(" → "))
	}
	if up := h.Get("Upgrade"); up != "" && status == http.StatusSwitchingProtocols {
		return st + " → " + replyText(up, replyMax-len(st)-len(" → "))
	}
	st += " · "
	if size == 0 || status/100 == 1 || status == http.StatusNoContent || status == http.StatusNotModified { // no body goes out
		return st + "empty"
	}
	return st + bodyReply(body, size, h.Get("Content-Type"), h.Get("Content-Encoding"), replyMax-len(st))
}

// bodyReply is the start of a body as text in at most n bytes, or its size and type when it is not
// text. With no type, the type is sniffed from the body's start, as a browser does.
func bodyReply(body string, size int, ctype, enc string, n int) string {
	if ctype == "" {
		ctype = http.DetectContentType([]byte(body[:min(len(body), replyRead)]))
	}
	mt, _, _ := strings.Cut(ctype, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	if enc == "" || strings.EqualFold(enc, "identity") {
		if textType(mt) {
			return replyText(body, n)
		}
		enc = ""
	}
	s := count(size, "byte")
	for _, x := range []string{mt, enc} {
		if x != "" {
			s += ", " + x
		}
	}
	return replyText(s, n)
}

// textType says whether a body of media type mt is text the page can show.
func textType(mt string) bool {
	return strings.HasPrefix(mt, "text/") || mt == "application/x-www-form-urlencoded" ||
		strings.HasSuffix(mt, "json") || strings.HasSuffix(mt, "xml") || strings.HasSuffix(mt, "javascript")
}

// grouped is n with a comma every three digits: 9,728.
func grouped(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// count is n units in words: "1 byte", "9,728 bytes".
func count(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return grouped(n) + " " + unit + "s"
}

// rawReply is the reply of a response written out whole (Vite's) to a request of method: see
// httpReply. Only the head and the first replyRead+1 bytes of the body are copied.
func rawReply(out []byte, method string) string {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(out)), &http.Request{Method: method})
	if err != nil {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, replyRead+1))
	size := int(resp.ContentLength)
	switch {
	case method == http.MethodHead: // its Content-Length is the GET's: no body goes out
		size = 0
	case size < 0: // chunked
		n, _ := io.Copy(io.Discard, resp.Body)
		size = len(body) + int(n)
	}
	return httpReply(resp.StatusCode, resp.Header, string(body), size)
}

// outReply is a run's reply: the start of its output (stderr when stdout is empty), and its exit
// code when it is not 0. Only the start of the output is copied.
func outReply[T string | []byte](stdout, stderr T, exit int) string {
	head := func(s T) string { return string(s[:min(len(s), replyRead+1)]) }
	s := stdout
	if strings.TrimSpace(head(s)) == "" {
		s = stderr
	}
	suf := ""
	if exit != 0 {
		suf = " (exit " + strconv.Itoa(exit) + ")"
	}
	if strings.TrimSpace(head(s)) == "" {
		return "no output" + suf
	}
	return bodyReply(head(s), len(s), "", "", replyMax-len(suf)) + suf
}

// sqlReply is a query's reply: its error, or head (its command tag or row count) and its first row.
func sqlReply(head string, res *sqlengine.Result) string {
	if res.Error != "" {
		return replyText("ERROR: "+truncate(res.Error, replyRead), replyMax)
	}
	if len(res.Rows) == 0 {
		return head
	}
	var b strings.Builder
	b.WriteString(head + " · ")
	for i, c := range res.Rows[0] {
		if b.Len() > replyRead {
			break
		}
		if i > 0 {
			b.WriteString(" | ")
		}
		if c != nil { // NULL shows empty, as psql shows it
			b.WriteString(truncate(*c, replyRead))
		}
	}
	return replyText(b.String(), replyMax)
}
