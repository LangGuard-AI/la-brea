package world

import (
	"strings"
	"testing"

	"labrea/internal/shell"
)

// A cached answer counts the files it writes against the overlay cap; replacing it or dropping it
// gives the bytes back.
func TestOverlayAnswerSize(t *testing.T) {
	o := &Overlay{}
	defer o.Release()
	a := shell.Answer{Stdout: "done\n", Writes: map[string]string{`C:\Users\Public\x.txt`: strings.Repeat("x", 4096)}}
	want := len("unit") + len("done\n") + len(`C:\Users\Public\x.txt`) + 4096
	o.PutAnswer("web", "unit", a)
	if o.bytes != want {
		t.Errorf("put: %d bytes, want %d", o.bytes, want)
	}
	o.PutAnswer("web", "unit", a)
	if o.bytes != want {
		t.Errorf("replaced: %d bytes, want %d", o.bytes, want)
	}
	o.DropAnswer("web", "unit")
	if o.bytes != 0 {
		t.Errorf("dropped: %d bytes", o.bytes)
	}
}
