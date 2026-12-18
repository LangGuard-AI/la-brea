package drupal

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
)

// Exchange is one recorded request and its reply, as a lab recording file holds them.
type Exchange struct {
	Method, Target string
	ReqHeader      http.Header
	ReqBody        string
	Status         int
	Header         []HeaderLine // in recorded order and casing
	Body           string       // de-chunked
	Chunked        bool
}

// HeaderLine is one recorded response header, spelled as the server sent it.
type HeaderLine struct{ Name, Value string }

// Get is the first recorded value of name.
func (x *Exchange) Get(name string) string {
	for _, h := range x.Header {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

const maxRecording = 4 << 20

// ParseExchange reads a recording: "### REQUEST", the request bytes, "### RESPONSE", the reply
// bytes as sent (a chunked body still chunked).
func ParseExchange(raw string) (*Exchange, error) {
	if len(raw) > maxRecording {
		return nil, errors.New("recording too large")
	}
	req, resp, ok := strings.Cut(raw, "### RESPONSE\r\n")
	if !ok || !strings.HasPrefix(req, "### REQUEST\r\n") {
		return nil, errors.New("not a recording")
	}
	req = strings.TrimPrefix(req, "### REQUEST\r\n")
	x := &Exchange{}
	head, body, _ := strings.Cut(req, "\r\n\r\n")
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(head + "\r\n\r\n")))
	line, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	f := strings.Fields(line)
	if len(f) != 3 {
		return nil, errors.New("bad request line")
	}
	x.Method, x.Target = f[0], f[1]
	mh, err := tp.ReadMIMEHeader()
	if err != nil && err != io.EOF {
		return nil, err
	}
	x.ReqHeader, x.ReqBody = http.Header(mh), body

	head, body, _ = strings.Cut(resp, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	f = strings.SplitN(lines[0], " ", 3)
	if len(f) < 2 {
		return nil, errors.New("bad status line")
	}
	if x.Status, err = strconv.Atoi(f[1]); err != nil {
		return nil, err
	}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return nil, errors.New("bad header line")
		}
		x.Header = append(x.Header, HeaderLine{k, strings.TrimSpace(v)})
	}
	x.Body = body
	if strings.EqualFold(x.Get("Transfer-Encoding"), "chunked") {
		x.Chunked = true
		if x.Body, err = dechunk(body); err != nil {
			return nil, err
		}
	}
	return x, nil
}

func dechunk(s string) (string, error) {
	var b strings.Builder
	for {
		line, rest, ok := strings.Cut(s, "\r\n")
		if !ok {
			return "", errors.New("bad chunk")
		}
		line, _, _ = strings.Cut(line, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
		if err != nil || n < 0 || int(n) > len(rest) {
			return "", errors.New("bad chunk size")
		}
		if n == 0 {
			return b.String(), nil
		}
		b.WriteString(rest[:n])
		s = strings.TrimPrefix(rest[n:], "\r\n")
	}
}

var (
	loggedIn  = regexp.MustCompile(`/user/(\d+)\?check_logged_in=1$`)
	jsonLogin = regexp.MustCompile(`^\{"current_user":\{"uid":"(\d+)"`)
)

// Viewers says who was logged in for each of a recording set's exchanges, in order: the uid the
// last login (its redirect, or a JSON login's answer) named while the request carries a cookie, 0
// for none.
func Viewers(xs []*Exchange) []int {
	out := make([]int, len(xs))
	uid := 0
	for i, x := range xs {
		if x.ReqHeader.Get("Cookie") != "" {
			out[i] = uid
		}
		if m := loggedIn.FindStringSubmatch(x.Get("Location")); m != nil && x.Status == 303 {
			uid, _ = strconv.Atoi(m[1])
		}
		if m := jsonLogin.FindStringSubmatch(x.Body); m != nil && x.Status == 200 && x.Get("Set-Cookie") != "" {
			uid, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(x.Get("Set-Cookie"), "=deleted;") {
			uid = 0
		}
	}
	return out
}
