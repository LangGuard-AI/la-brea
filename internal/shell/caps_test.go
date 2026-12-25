package shell

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestCapSpec: a directive's width and precision are cut to fmtWidthMax; flags and small numbers stay.
func TestCapSpec(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"-10":                        "-10",
		"0999999":                    "04096",
		"-5.999999999999999999999":   "-5.4096",
		"#+ 0" + "4096":              "#+ 04096",
		".05":                        ".05",
		"99999999999999999999999999": "4096",
	} {
		if got := capSpec(in); got != want {
			t.Errorf("capSpec(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestStatExpandStops: stat's format expansion stops once its text is longer than maxOut.
func TestStatExpandStops(t *testing.T) {
	h := rootHost(t)
	st := h.statOf("/etc/passwd", "/etc/passwd", file)
	if n := len(st.expand(h, strings.Repeat("%4096n", 2000))); n <= maxOut || n > maxOut+fmtWidthMax {
		t.Errorf("expand gave %d bytes, want just over maxOut (%d)", n, maxOut)
	}
}

// TestOutputCaps: attacker-chosen field widths, file lists and -exec commands cannot make one run
// allocate much more than its output cap, or run much past maxWall.
func TestOutputCaps(t *testing.T) {
	const allocMax = 100 << 20 // a few times maxOut: the stream, its copies and one command's own text
	files := strings.TrimSpace(strings.Repeat("/etc/passwd ", 400))
	for _, cmd := range []string{
		"stat -c '" + strings.Repeat("%999999n", 300) + "' /etc/passwd /etc/passwd /etc/passwd /etc/passwd",
		"stat --printf='" + strings.Repeat("%999999.999999n", 300) + "' /etc/passwd /etc/passwd",
		"stat -c '" + strings.Repeat("%4096n", 75) + "' " + files,
		"printf '" + strings.Repeat("%999999s", 600) + "' x",
		"find /etc -maxdepth 1 -exec seq 700000 \\;",
		"find /etc -maxdepth 1 -exec sh -c 'seq 700000' \\;",
		"find /etc -exec seq 700000 \\; -exec seq 700000 \\;",
	} {
		h := rootHost(t)
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		start := time.Now()
		out := Run(h, cmd, "")
		took := time.Since(start)
		runtime.ReadMemStats(&m1)
		name := cmd[:min(len(cmd), 60)]
		alloc := m1.TotalAlloc - m0.TotalAlloc
		t.Logf("%s: %d MB, %v", name, alloc>>20, took)
		if alloc > allocMax {
			t.Errorf("%s: allocated %d MB, want under %d MB", name, alloc>>20, allocMax>>20)
		}
		if took > maxWall+time.Second {
			t.Errorf("%s: took %v", name, took)
		}
		if len(out.Stdout) > maxOut || len(out.Stdout) < maxOut/2 || len(out.Uncovered) > 0 {
			t.Errorf("%s: %d bytes of output (uncovered %q)", name, len(out.Stdout), out.Uncovered)
		}
	}
}
