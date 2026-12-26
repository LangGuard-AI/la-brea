package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"labrea/internal/vite"
)

// What is kept of the body of a request no module handled (a 404, a POST to a page): bots post
// their loaders there (GPON's dest_host, boaform, an MCP client's JSON-RPC), and no responder reads it.
const (
	unmatchedRead = 8 << 10 // bytes read at most: one buffer per request
	unmatchedLog  = 2 << 10 // bytes of it logged at most, cleaned
	// bytes of a raw engine's body (vite, node) kept: its parser read all of it already, and the
	// implant posts there (/_sw_rpc) more than 8 KiB
	unmatchedRawRead = 64 << 10
	unmatchedB64     = 12 << 10 // bytes of a body that is not UTF-8 logged as base64 (body_b64): 16 KiB of text
	// A body declared larger is not read: net/http replies without reading it, and a client that
	// sends none of it would otherwise hold the reply until the body's deadline.
	unmatchedSkip = 256 << 10
	// apiBodyRead is what is kept of the body of a request an API module answers without reading
	// it (a static reply to POST /sdk): enough to name the call.
	apiBodyRead = 512
)

// notGet reports whether a request is neither GET nor HEAD: a page that answers any method has
// handled no body it carries.
func notGet(r *http.Request) bool { return r.Method != http.MethodGet && r.Method != http.MethodHead }

// readUnmatched reads the body of a request no module handled: at most unmatchedRead bytes, never
// past its Content-Length, within the read deadline its listener set (BodyDeadline). A request that
// expects 100-continue is not read: reading would send the interim reply, which these paths never
// sent; nor is one declared over unmatchedSkip. cut says the body was longer than what was read;
// an unsized body that fills the buffer, or that the deadline ends, counts as cut.
func readUnmatched(r *http.Request) (body []byte, cut bool) { return readBody(r, unmatchedRead) }

// readBody is readUnmatched with at most limit bytes read.
func readBody(r *http.Request, limit int64) (body []byte, cut bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil, false
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Expect")), "100-continue") || r.ContentLength > unmatchedSkip {
		return nil, true
	}
	n := limit
	if r.ContentLength > 0 {
		n = min(n, r.ContentLength)
	}
	buf := make([]byte, n)
	k, err := io.ReadFull(r.Body, buf)
	ended := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	return buf[:k], r.ContentLength > int64(k) || r.ContentLength < 0 && !ended
}

// unmatchedRaw is unmatched for a raw engine's request (vite, node). Its parser has read the whole
// body already (1 MiB at most), so only the first unmatchedRawRead bytes are taken. The declared
// length is its Content-Length, -1 for a chunked or unsized body.
func (s *Server) unmatchedRaw(a *Adversary, service string, r *vite.HTTPRequest, ev map[string]any) {
	declared := int64(-1)
	if te, ok := r.Get("Transfer-Encoding"); !ok || !strings.EqualFold(strings.TrimSpace(te), "chunked") {
		if cl, ok := r.Get("Content-Length"); ok {
			declared, _ = strconv.ParseInt(strings.TrimSpace(cl), 10, 64) // ReadRequest checked it
		} else if len(r.Body) == 0 {
			declared = 0
		}
	}
	body := r.Body[:min(len(r.Body), unmatchedRawRead)]
	_, query, _ := strings.Cut(r.Target, "?")
	s.unmatched(a, service, query, body, declared, len(r.Body) > len(body), ev)
}

// unmatched adds to ev, the request's event, the body of a request no module handled: body_len
// (declared, -1 unknown, and read), body_sha256 of the bytes read, body_truncated and body,
// cleaned and cut. A body that is not UTF-8 adds body_b64, its first unmatchedB64 bytes as base64:
// the cleaned text loses them. A request without a body gets none of them. The network addresses in its query
// and body (and in the layers they carry encoded) become the adversary's IOCs, as an exploit
// payload's do (textIntel). Nothing ran: no ATT&CK technique is recorded, and the stage stays the
// trigger's.
func (s *Server) unmatched(a *Adversary, service, query string, body []byte, declared int64, cut bool, ev map[string]any) {
	if declared != 0 || len(body) > 0 {
		sum := sha256.Sum256(body)
		ev["body_len"] = map[string]int64{"declared": declared, "read": int64(len(body))}
		ev["body_sha256"] = hex.EncodeToString(sum[:])
		ev["body_truncated"] = cut
		ev["body"] = clean(string(body), unmatchedLog)
		if !utf8Text(body, cut) {
			ev["body_b64"] = base64.StdEncoding.EncodeToString(body[:min(len(body), unmatchedB64)])
		}
	}
	for _, t := range [][2]string{{"query", query}, {"body", string(body)}} {
		if t[1] != "" {
			s.textIntel(a, service, t[0], formText(t[1]), false)
		}
	}
}

// utf8Text reports whether b is UTF-8; when it was cut, a rune the cut split at its end counts.
func utf8Text(b []byte, cut bool) bool {
	for i := len(b) - 1; cut && i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				b = b[:i]
			}
			break
		}
	}
	return utf8.Valid(b)
}

// formEscape is one %XX escape of a form.
var formEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// formText is text and, when its form escapes (+, %XX) change it, the text they decode to, as a
// form decodes (a malformed escape stays as sent): a loader URL posted urlencoded is found either
// way. In the text kept as sent each %XX becomes a space, so its hex digits do not join the host
// name after it (%2Fevil.example.com is not the domain 2fevil.example.com); a '+' in a base64 run
// stays.
func formText(text string) string {
	if !strings.ContainsAny(text, "%+") {
		return text
	}
	kept := formEscape.ReplaceAllString(text, " ")
	d := formEscape.ReplaceAllStringFunc(strings.ReplaceAll(text, "+", " "), func(e string) string {
		b, _ := hex.DecodeString(e[1:])
		return string(b)
	})
	if d == kept {
		return kept
	}
	return kept + "\n" + d
}
