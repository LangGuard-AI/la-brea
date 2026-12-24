package vite

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

// once gives its bytes in one read, then fails the test on the next: a parser that waits for a line
// end reads again.
type once struct {
	t    *testing.T
	b    string
	done bool
}

func (o *once) Read(p []byte) (int, error) {
	if o.done {
		o.t.Error("read past the first byte's verdict")
		return 0, errors.New("read again")
	}
	o.done = true
	return copy(p, o.b), nil
}

// llhttp refuses a request whose first byte cannot start a method (a TLS hello on the plain port)
// at once, with no wait for a line end; a byte that can start one, or a leading CRLF, still waits.
func TestViteInvalidFirstByte(t *testing.T) {
	for _, b := range []string{"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", "\x00\x00", "get / HTTP/1.1", "{\"a\":1}"} {
		if _, err := ReadRequest(bufio.NewReader(&once{t: t, b: b})); err != ErrBad {
			t.Errorf("%q: %v", b, err)
		}
	}
	for _, b := range []string{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n", "DELETE /x HTTP/1.1\r\nHost: x\r\n\r\n"} {
		r, err := ReadRequest(bufio.NewReader(strings.NewReader(b)))
		if err != nil || r == nil {
			t.Errorf("%q: %v", b, err)
		}
	}
	if _, err := ReadRequest(bufio.NewReader(strings.NewReader("\r\n\x16\x03\x01"))); err != ErrBad {
		t.Errorf("after a CRLF: %v", err)
	}
	if _, err := ReadRequest(bufio.NewReader(strings.NewReader(""))); err != io.EOF {
		t.Errorf("empty: %v", err)
	}
}
