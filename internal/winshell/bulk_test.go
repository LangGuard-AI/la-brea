package winshell_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"labrea/internal/bulk"
	"labrea/internal/winshell"
	"labrea/internal/world"
)

// fileServer is the persona's host with the card token export, and the export.
func fileServer(t *testing.T) (*winshell.Host, string, bulk.Spec) {
	w, err := world.Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range w.WinHosts {
		for p, s := range h.Bulk {
			h = h.Clone()
			h.Quota = 1 << 20
			return h, p, s
		}
	}
	t.Fatal("no bulk file on a windows host")
	return nil, "", bulk.Spec{}
}

// type, findstr and Get-Content read the whole export, as the bytes the share serves.
func TestBulkRead(t *testing.T) {
	h, f, s := fileServer(t)
	data := bulk.Get(s)
	lines := strings.SplitAfter(data, "\r\n")
	var amex []string
	for _, l := range lines {
		if strings.Contains(l, ",AMEX,") {
			amex = append(amex, l)
		}
	}
	for _, c := range []struct{ line, want string }{
		{`type F`, data},
		{`findstr /c:",AMEX," F`, strings.Join(amex, "")},
		{`powershell -c "Get-Content F | select -first 3"`, strings.Join(lines[:3], "")},
		{`dir F`, fmt.Sprintf(" %s card_tokens_", commas(len(data)))},
	} {
		out := winshell.Run(h.Clone(), strings.ReplaceAll(c.line, "F", f), nil)
		if !strings.Contains(out.Stdout, c.want) || c.line[0] != 'd' && out.Stdout != c.want {
			t.Errorf("%s: exit %d, stderr %q, %d bytes: %q", c.line, out.Exit, out.Stderr, len(out.Stdout), out.Stdout[:min(300, len(out.Stdout))])
		}
	}
}

func commas(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Nested FOR loops, and loops re-reading the export, cost the tarpit milliseconds, not the run's
// 2 s wall clock: a run's command lines are counted, each 2 KB read as one more.
func TestEndlessForCheap(t *testing.T) {
	h, f, _ := fileServer(t)
	for _, cmd := range []string{
		"for /L %a in (1,1,1000) do @for /L %b in (1,1,1000) do @rem",
		"for /L %a in (1,1,1000) do @type FILE >nul",
		"for /L %a in (1,1,100) do @for /L %b in (1,1,100) do @findstr x FILE >nul",
	} {
		start := time.Now()
		winshell.Run(h.Clone(), strings.ReplaceAll(cmd, "FILE", f), nil)
		if took := time.Since(start); took > time.Second {
			t.Errorf("%s: %v", cmd, took)
		}
	}
}
