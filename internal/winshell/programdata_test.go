package winshell

import (
	"strings"
	"testing"

	"labrea/internal/shell"
)

// The app pool identity may add files and folders to C:\ProgramData, as BUILTIN\Users may, and
// change what it added (CREATOR OWNER), also in a later run; the vendor folders already there, and
// an entry another account added, stay read-only.
func TestProgramDataCreate(t *testing.T) {
	h := testHost(t)
	o := Run(h, `echo T1>> C:/ProgramData/wuauclt.tmp & echo T2>> C:\ProgramData\wuauclt.tmp & md C:\ProgramData\Agent\cfg & echo x> C:\ProgramData\Agent\cfg\a.ini`, nil)
	if o.Stderr != "" || o.Exit != 0 {
		t.Fatalf("create: exit %d %q", o.Exit, o.Stderr)
	}
	if c := h.Changes[`C:\ProgramData\wuauclt.tmp`]; c.Data != "T1 \r\nT2 \r\n" || !strings.EqualFold(c.Meta, `iis apppool\bwpay`) {
		t.Errorf("wuauclt.tmp change: %+v", c)
	}
	h2 := testHost(t)
	h2.Apply(h.Changes)
	o = Run(h2, `echo T3>> C:\ProgramData\wuauclt.tmp & type C:\ProgramData\wuauclt.tmp & type C:\ProgramData\Agent\cfg\a.ini & echo y> C:\ProgramData\Agent\b.ini & del C:\ProgramData\Agent\cfg\a.ini`, nil)
	if o.Stdout != "T1 \r\nT2 \r\nT3 \r\nx\r\n" || o.Stderr != "" { // echo keeps the blank before &
		t.Errorf("a later run: %q %q", o.Stdout, o.Stderr)
	}
	// the owner survives a run that only adds to a folder it made
	h3 := testHost(t)
	h3.Apply(h.Changes)
	h3.Apply(h2.Changes)
	if c := h2.Changes[`C:\ProgramData\Agent`]; !c.Dir || !strings.EqualFold(c.Meta, `iis apppool\bwpay`) {
		t.Errorf("Agent folder change: %+v", c)
	}
	if o := Run(h3, `echo z> C:\ProgramData\Agent\c.ini & rd /s /q C:\ProgramData\Agent`, nil); o.Stderr != "" {
		t.Errorf("own folder: %q", o.Stderr)
	}
	for _, line := range []string{`echo x> C:\ProgramData\Microsoft\x.txt`, `md C:\ProgramData\Microsoft\Evil`, `rd /s /q C:\ProgramData\Microsoft`,
		`echo x> C:\ProgramData\Microsoft\Windows Defender\x.txt`, `rd /s /q C:\ProgramData`} {
		if o := Run(testHost(t), line, nil); !strings.Contains(o.Stderr, errDenied) {
			t.Errorf("%s: %q %q", line, o.Stdout, o.Stderr)
		}
	}
	other := testHost(t)
	other.Apply(map[string]shell.Change{`C:\ProgramData\Shared`: {Dir: true, Mtime: 1, Meta: `bwpay\n.okafor`}, `C:\ProgramData\Shared\s.txt`: {Data: "s", Meta: `bwpay\n.okafor`},
		`C:\ProgramData\note.txt`: {Data: "n", Meta: `bwpay\n.okafor`}})
	for _, line := range []string{`echo x>> C:\ProgramData\note.txt`, `echo x> C:\ProgramData\Shared\t.txt`, `del C:\ProgramData\Shared\s.txt`} {
		if o := Run(other, line, nil); !strings.Contains(o.Stderr, errDenied) {
			t.Errorf("another account's entry: %s: %q", line, o.Stderr)
		}
	}
	if o := Run(other, `type C:\ProgramData\note.txt`, nil); o.Stdout != "n" {
		t.Errorf("another account's file is readable: %q %q", o.Stdout, o.Stderr)
	}
}
