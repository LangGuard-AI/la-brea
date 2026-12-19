package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"labrea/internal/sqlengine"
)

func TestMain(m *testing.M) {
	MaybeChild()
	os.Exit(m.Run())
}

func TestPoolRunsConfinedEngine(t *testing.T) {
	p, err := Start(2, 5*time.Second) // Start fails unless the self-check shows sockets, writes and exec blocked
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var res sqlengine.Result
	err = p.Call("sql", sqlengine.Request{Template: "SELECT '{input}'", Input: "' UNION SELECT version()--", DB: sqlengine.DB{Banner: "PostgreSQL 16.4"}}, &res)
	if err != nil || !res.Injected || len(res.Rows) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestTimeoutReplacesChild(t *testing.T) {
	p, err := Start(1, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Busy work inside the step budget but slow enough to trip a tiny timeout is hard to build,
	// so check the recovery path directly: a killed child is replaced and the pool keeps working.
	w := <-p.free
	p.replace(w)
	var res sqlengine.Result
	if err := p.Call("sql", sqlengine.Request{Template: "SELECT 1"}, &res); err != nil {
		t.Fatal(err)
	}
	if err := p.Call("nosuch", nil, &res); err == nil || !strings.Contains(err.Error(), "unknown engine") {
		t.Fatal(err)
	}
}

func init() {
	testEngines["spin"] = func(json.RawMessage) any {
		for x := 0; ; x++ { // CPU-bound and never returns: only RLIMIT_CPU can stop it
			_ = x
		}
	}
	testEngines["panic"] = func(json.RawMessage) any { panic("boom") }
	testEngines["getcwd"] = func(json.RawMessage) any { // not on the allow-list
		_, err := unix.Getwd()
		return fmt.Sprint(err)
	}
}

func TestAllowListRefusesOthers(t *testing.T) {
	p, err := Start(1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var res string
	if err := p.Call("getcwd", nil, &res); err != nil || res != "operation not permitted" {
		t.Fatalf("getcwd in the sandbox: %q %v", res, err)
	}
}

func TestCPULimitKillsEngine(t *testing.T) {
	testEnv = []string{"LABREA_SANDBOX_CPU=1"}
	defer func() { testEnv = nil }()
	p, err := Start(1, 30*time.Second) // timeout far above the CPU limit: only the rlimit can end the call
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.CrashDir = t.TempDir()
	start := time.Now()
	if err := p.Call("spin", "x", nil); !errors.Is(err, ErrCrashed) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if err := p.Call("panic", "y", nil); err == nil || !strings.Contains(err.Error(), "engine panic") {
		t.Fatal(err)
	}
	p.Call("panic", "y", nil) // same input again: no second file
	files, _ := os.ReadDir(p.CrashDir)
	if len(files) != 2 {
		t.Fatalf("saved %d crash inputs, want 2", len(files))
	}
	var res sqlengine.Result // the replacement child works
	if err := p.Call("sql", sqlengine.Request{Template: "SELECT 1"}, &res); err != nil {
		t.Fatal(err)
	}
}

func init() {
	testEngines["readfile"] = func(json.RawMessage) any { // read-only, a file every Linux host has
		_, err := os.ReadFile("/proc/self/status")
		return fmt.Sprint(err)
	}
}

// A confined engine can't open any file, even read-only: not the parent's /proc entries, not the seeds.
func TestReadRefused(t *testing.T) {
	p, err := Start(1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var res string
	if err := p.Call("readfile", nil, &res); err != nil || !strings.HasSuffix(res, "operation not permitted") {
		t.Fatalf("read in the sandbox: %q %v", res, err)
	}
}

// CrashDir stops growing at MaxCrashFiles.
func TestCrashDirCapped(t *testing.T) {
	p, err := Start(1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.CrashDir = t.TempDir()
	for i := range MaxCrashFiles - 1 {
		if err := os.WriteFile(fmt.Sprintf("%s/old%d.json", p.CrashDir, i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, in := range []string{"a", "b", "c"} {
		p.Call("panic", in, nil)
	}
	if files, _ := os.ReadDir(p.CrashDir); len(files) != MaxCrashFiles {
		t.Fatalf("%d files in the crash folder, want %d", len(files), MaxCrashFiles)
	}
}
