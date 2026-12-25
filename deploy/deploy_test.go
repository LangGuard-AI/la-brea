//go:build linux

// Package deploy holds the tests of the deploy scripts (install.sh, flags.sh, ec2.sh, package.sh)
// and of the labrea flags they write.
package deploy

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// flag_set (flags.sh) gives LABREA_FLAGS -floor=VALUE at its end, in place of any -floor it has, in
// each form, and keeps the other flags and lines as they are.
func TestFlagSetFloor(t *testing.T) {
	const base = "-listen=192.0.2.10:80 -dns-zone=floor -admin-listen=198.51.100.10:9090"
	const head = "# La Brea's flags; -floor=9s in a comment stays\n"
	want := `LABREA_FLAGS="` + base + ` -floor=1s"`
	mid := func(f string) string { // f between -listen and -dns-zone
		return `LABREA_FLAGS="-listen=192.0.2.10:80 ` + f + ` -dns-zone=floor -admin-listen=198.51.100.10:9090"`
	}
	for _, c := range []struct{ in, out string }{
		{`LABREA_FLAGS="` + base + `"`, want},
		{`LABREA_FLAGS="-floor=750ms ` + base + `"`, want},
		{mid("-floor=2s"), want},
		{mid("-floor 2s"), want},
		{`LABREA_FLAGS="` + base + ` --floor=3s"`, want},
		{mid("--floor 4s"), want},
		{`LABREA_FLAGS="-floor=2s ` + base + ` -floor 3s "`, want},
		{`LABREA_FLAGS=""`, `LABREA_FLAGS="-floor=1s"`},
	} {
		in, out := c.in, c.out
		f := filepath.Join(t.TempDir(), "labrea.conf")
		if err := os.WriteFile(f, []byte(head+in+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if b, err := exec.Command("sh", "-c", `. ./flags.sh && flag_set "$1" floor "$2"`, "sh", f, "1s").CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", in, err, b)
		}
		if b, _ := os.ReadFile(f); string(b) != head+out+"\n" {
			t.Errorf("%s:\n got %q\nwant %q", in, b, head+out+"\n")
		}
	}
}

// install.sh writes LABREA_FLOOR at a first install and sets it in labrea.conf at an upgrade, after
// labrea's own flag parser took it; the package holds flags.sh, and ec2.sh passes LABREA_FLOOR on.
func TestFloorWiring(t *testing.T) {
	for _, c := range []struct {
		file  string
		wants []string
	}{
		{"install.sh", []string{`. ./flags.sh`, `./bin/labrea -floor="$LABREA_FLOOR" -h`, `f="$f -floor=$LABREA_FLOOR"`,
			`elif [ -n "${LABREA_FLOOR:-}" ]; then`, `flag_set "$conf" floor "$LABREA_FLOOR"`}},
		{"package.sh", []string{`cp install.sh flags.sh `}},
		{"ec2.sh", []string{`go run ./cmd/labrea -floor="$LABREA_FLOOR" -h`, `env="$env LABREA_FLOOR=$LABREA_FLOOR"`}},
	} {
		file, wants := c.file, c.wants
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s has no %s", file, w)
			}
		}
	}
	// the check comes before the first change (the useradd), the upgrade's flag_set after it
	b, _ := os.ReadFile("install.sh")
	s := string(b)
	if c, u := strings.Index(s, `-floor="$LABREA_FLOOR" -h`), strings.Index(s, "useradd"); c < 0 || c > u {
		t.Error("install.sh checks LABREA_FLOOR after it changes the host")
	}
}

var floorLine = regexp.MustCompile(`floor \S+ \(to \S+ with jitter\)`)

// labrea takes -floor as install.sh and ec2.sh check it (-h exits 0 for a good value, 2 with the
// range for a bad one), and logs the floor in use at start.
func TestFloorFlagBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	bin := filepath.Join(t.TempDir(), "labrea")
	if b, err := exec.Command(gobin, "build", "-o", bin, "../cmd/labrea").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	check := func(v string) (int, string) {
		cmd := exec.Command(bin, "-floor="+v, "-h")
		b, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), strings.SplitN(string(b), "\n", 2)[0]
		}
		return 0, ""
	}
	for _, v := range []string{"750ms", "1s", "10s"} {
		if code, line := check(v); code != 0 {
			t.Errorf("-floor=%s: exit %d: %s", v, code, line)
		}
	}
	for v, msg := range map[string]string{"0": "at most 10s", "-1s": "at most 10s", "11s": "at most 10s", "abc": "750ms or 1s"} {
		if code, line := check(v); code != 2 || !strings.Contains(line, "-floor") || !strings.Contains(line, msg) {
			t.Errorf("-floor=%s: exit %d, %q; want 2 and an error naming %q", v, code, line, msg)
		}
	}

	persona, _ := filepath.Abs("../personas/brindlewood/persona.yaml")
	plugins, _ := filepath.Abs("../plugins")
	for args, want := range map[string]string{"": "floor 750ms (to 937.5ms with jitter)", "-floor=1s": "floor 1s (to 1.25s with jitter)"} {
		a := []string{"-persona", persona, "-plugins", plugins, "-listen", "127.0.0.1:0", "-telemetry", os.DevNull}
		if args != "" {
			a = append(a, args)
		}
		cmd := exec.Command(bin, a...)
		cmd.Dir = t.TempDir()                                 // nothing it writes lands in the tree
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its sandbox workers end with it
		errp, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line := make(chan string, 1) // the floor line, or "" when stderr ends without one
		go func() {
			sc := bufio.NewScanner(errp)
			for sc.Scan() {
				if floorLine.MatchString(sc.Text()) {
					line <- sc.Text()
					return
				}
			}
			line <- ""
		}()
		select {
		case l := <-line:
			if !strings.HasSuffix(l, " "+want) {
				t.Errorf("%q: start log line %q, want %q", args, l, want)
			}
		case <-time.After(2 * time.Minute):
			t.Errorf("%q: no floor line in 2 minutes", args)
		}
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
	}
}
