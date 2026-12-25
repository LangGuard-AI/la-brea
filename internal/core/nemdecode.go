package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"net/url"
	"strings"

	"labrea/internal/shell"
)

// NemesIIS bodies hold text too: uploaders post a program as base64 text, the whole body or a form
// field, and operators send tasks and forms. A program is decoded here (a static decoder), hashed,
// and its type read in the sandbox, as a load's is; its bytes are never kept, logged or run.

const (
	nemesiisLog      = 16 << 10 // body text logged at most, cleaned: a task or a form fits
	nemesiisPEMax    = 4        // programs decoded from one body: an uploader sends one a request
	nemesiisPEFields = 256      // form fields looked at in one body: an uploader's form has a few
	nemesiisNameLog  = 64       // bytes of a form field's name logged as its source
	nemesiisPartHead = 1 << 10  // bytes of a multipart part's headers read for its name: a form's are a line or two
)

// nemProg is a program decoded from a body's base64: where it was (its source, and the bytes of the
// body its text took), its size and SHA-256, the sandbox's inspection and the tool profile it matches.
type nemProg struct {
	source     string // "body", or "form:" and the field's name
	start, end int
	size       int
	sum        string
	exe        *shell.Exe
	tool       string
	cut        bool // its text runs to the end of a body cut short: the bytes are a part of a program
}

// nemesiisPEs decodes the base64 programs in a body read, in body order: the whole body, else each
// part of a multipart form, else each value of an urlencoded form. Only text that starts with "TV"
// (MZ in base64) is decoded. A program sent twice is inspected once. cut says the read stopped
// before the body's end: a program whose text runs to the end of the bytes read is marked cut.
func (s *Server) nemesiisPEs(a *Adversary, body []byte, cut bool) []nemProg {
	var out []nemProg
	add := func(source string, text []byte, start, end int) {
		b := decodePE(text)
		if b == nil || len(out) >= nemesiisPEMax {
			return
		}
		h := sha256.Sum256(b)
		p := nemProg{source: source, start: start, end: end, size: len(b), sum: hex.EncodeToString(h[:]), cut: cut && end >= len(body)}
		for _, q := range out {
			if q.sum == p.sum {
				p.exe, p.tool = q.exe, q.tool
			}
		}
		if p.exe == nil {
			info := s.fileInfo(a, "decoded", b)
			p.exe, p.tool = info.Exe, info.Tool
			if p.exe == nil { // the sandbox did not answer: the bytes start with MZ all the same
				p.exe = &shell.Exe{Kind: "pe", Arch: "unknown"}
			}
		}
		out = append(out, p)
	}
	if add("body", body, 0, len(body)); len(out) > 0 || bytes.IndexByte(body, '=') < 0 {
		return out
	}
	if nemParts(body, func(name string, start, end int) {
		add("form:"+clean(name, nemesiisNameLog), body[start:end], start, end)
	}) > 0 {
		return out
	}
	for i, off := 0, 0; i < nemesiisPEFields && off < len(body); i++ {
		pair, _, _ := bytes.Cut(body[off:], []byte("&"))
		start := off
		off += len(pair) + 1
		k, v, ok := bytes.Cut(pair, []byte("="))
		if !ok || !bytes.HasPrefix(bytes.TrimSpace(v), []byte("TV")) {
			continue
		}
		start += len(k) + 1
		end := start + len(v)
		if bytes.IndexByte(v, '%') >= 0 {
			if u, err := url.PathUnescape(string(v)); err == nil { // + stays +: base64 holds no blank
				v = []byte(u)
			}
		}
		name := string(k)
		if u, err := url.QueryUnescape(name); err == nil {
			name = u
		}
		add("form:"+clean(name, nemesiisNameLog), v, start, end)
	}
	return out
}

// nemParts calls each for the parts of a multipart/form-data body, at most nemesiisPEFields, with
// the part's field name and where its value is in body, and gives the number of parts. The boundary
// comes from the body's first line, so the request's Content-Type is not needed. Lines end in CR
// LF, as clients send them.
func nemParts(body []byte, each func(name string, start, end int)) int {
	first, _, ok := bytes.Cut(body, []byte("\r\n"))
	if !ok || len(first) < 3 || len(first) > 72 || !bytes.HasPrefix(first, []byte("--")) { // a boundary is 1 to 70 characters
		return 0
	}
	delim := append([]byte("\r\n"), first...)
	n, off := 0, len(first)
	for n < nemesiisPEFields && bytes.HasPrefix(body[off:], []byte("\r\n")) { // "--" after the boundary ends the form
		head := bytes.Index(body[off:], []byte("\r\n\r\n"))
		if head < 0 {
			break
		}
		start, end := off+head+4, len(body) // a body cut short: its last value runs to the end
		if i := bytes.Index(body[start:], delim); i >= 0 {
			end = start + i
		}
		each(nemPartName(body[off+min(2, head):off+head]), start, end)
		n++
		if end == len(body) {
			break
		}
		off = end + len(delim)
	}
	return n
}

// nemPartName is the field name in a multipart part's Content-Disposition header, or "".
func nemPartName(head []byte) string {
	for _, line := range bytes.Split(head[:min(len(head), nemesiisPartHead)], []byte("\r\n")) {
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok || !strings.EqualFold(string(bytes.TrimSpace(k)), "content-disposition") {
			continue
		}
		if _, params, err := mime.ParseMediaType(string(v)); err == nil {
			return params["name"]
		}
	}
	return ""
}

// decodePE is the program text holds in base64 (standard or URL alphabet, padded or not, broken
// into lines or with + sent as a blank), or nil when it holds none.
func decodePE(text []byte) []byte {
	t := bytes.TrimSpace(text)
	if !bytes.HasPrefix(t, []byte("TV")) {
		return nil
	}
	t = bytes.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return -1
		}
		return r
	}, t)
	b := make([]byte, len(t)) // room for each decoding, used in turn
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		in := t
		if enc == base64.RawStdEncoding || enc == base64.RawURLEncoding {
			in = bytes.TrimRight(t, "=")
		}
		if n, err := enc.Decode(b, in); err == nil && n >= 2 && b[0] == 'M' && b[1] == 'Z' {
			return b[:n]
		}
	}
	return nil
}

// wholePE reports whether the body itself is a program in base64: its text is then that program's
// bytes, which are not logged.
func (nb *nemBody) wholePE() bool {
	return len(nb.pes) > 0 && nb.pes[0].source == "body"
}

// decoded is the nemesiis event's record of the programs decoded from the body, or nil.
func (nb *nemBody) decoded() []map[string]any {
	var out []map[string]any
	for _, p := range nb.pes {
		d := map[string]any{"source": p.source, "size": p.size, "sha256": p.sum, "kind": p.exe.Kind, "arch": p.exe.Arch, "dotnet": p.exe.DotNet}
		if p.cut {
			d["truncated"] = true
		}
		out = append(out, d)
	}
	return out
}

// shownText is the body's text as the event shows it, with the base64 of each program in it
// replaced by a mark that names the program's SHA-256 (the event keeps a program's hash, never its
// bytes), and whether it holds all the body read: text stops at nemesiisText bytes.
func (nb *nemBody) shownText() (string, bool) {
	var b strings.Builder
	at, all := 0, len(nb.text) == nb.read
	for _, p := range nb.pes {
		if p.start > len(nb.text) {
			break
		}
		b.WriteString(nb.text[at:p.start] + "[program sha256:" + p.sum + "]")
		at, all = min(p.end, len(nb.text)), all || p.end >= nb.read
	}
	b.WriteString(nb.text[at:])
	return b.String(), all
}

// loggedText is a body's text as logged: cleaned and cut at nemesiisLog bytes, and whether it is
// cut, by that or because the text did not hold all the body (all is false).
func loggedText(text string, all bool) (string, bool) {
	logged := clean(text, nemesiisLog)
	return logged, !all || len(logged) < len(clean(text, 3*len(text))) // clean at most triples a byte
}
