package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"labrea/internal/sqlengine"
)

func init() {
	testEngines["len"] = func(raw json.RawMessage) any { // the length of the string sent
		var s string
		json.Unmarshal(raw, &s)
		return len(s)
	}
	testEngines["big"] = func(json.RawMessage) any { return strings.Repeat("x", maxReply) }
}

// A line as long as MaxLine allows reaches the engine; a longer one is refused before it is sent,
// with no crash file, and the child stays.
func TestLineLimit(t *testing.T) {
	p, err := Start(1, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.CrashDir = t.TempDir()
	fits := strings.Repeat("\x01", (MaxLine-64)/6) // each byte escapes to 6 in JSON
	if line, err := Line("len", fits); err != nil || len(line) > MaxLine || len(line) < MaxLine-1<<10 {
		t.Fatalf("line %d bytes, %v", len(line), err)
	}
	var n int
	if err := p.Call("len", fits, &n); err != nil || n != len(fits) {
		t.Fatalf("a line near MaxLine: %d %v", n, err)
	}
	if err := p.Call("len", fits+strings.Repeat("\x01", 20), &n); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a line past MaxLine: %v", err)
	}
	if err := p.Call("len", "ok", &n); err != nil || n != 2 {
		t.Fatalf("after the refusal: %d %v", n, err)
	}
	if files, _ := os.ReadDir(p.CrashDir); len(files) != 0 {
		t.Errorf("%d crash files", len(files))
	}
	// HTML characters are not escaped: the line is the input's size
	if line, _ := Line("len", strings.Repeat("<&>", 100)); len(line) > 400 {
		t.Errorf("HTML escaped: %d bytes", len(line))
	}
}

// A reply longer than the parent reads is an error from a live child, not a crash.
func TestReplyTooLarge(t *testing.T) {
	p, err := Start(1, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.CrashDir = t.TempDir()
	var s string
	if err := p.Call("big", nil, &s); err == nil || errors.Is(err, ErrCrashed) || !strings.Contains(err.Error(), "reply too large") {
		t.Fatalf("got %v", err)
	}
	if files, _ := os.ReadDir(p.CrashDir); len(files) != 0 {
		t.Errorf("%d crash files", len(files))
	}
	var res sqlengine.Result
	if err := p.Call("sql", sqlengine.Request{Template: "SELECT 1"}, &res); err != nil {
		t.Fatal(err)
	}
}

// A saved crash input is at most crashMax bytes however long the line: long strings give their
// length and hash, short ones stay, and the file is still JSON.
func TestCrashInputBounded(t *testing.T) {
	p, err := Start(1, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.CrashDir = t.TempDir()
	in := map[string]string{"form": strings.Repeat(`a"b\c`+"\x01", 1<<20), "keep": `short \"quoted\" value`}
	p.Call("panic", in, nil)
	files, _ := os.ReadDir(p.CrashDir)
	if len(files) != 1 {
		t.Fatalf("%d crash files", len(files))
	}
	b, _ := os.ReadFile(filepath.Join(p.CrashDir, files[0].Name()))
	var got struct {
		Engine string            `json:"engine"`
		Req    map[string]string `json:"req"`
	}
	if len(b) > crashMax || json.Unmarshal(b, &got) != nil {
		t.Fatalf("%d bytes: %.300q", len(b), b)
	}
	if got.Engine != "panic" || got.Req["keep"] != in["keep"] || !strings.HasPrefix(got.Req["form"], "[") || !strings.Contains(got.Req["form"], " bytes, sha256 ") {
		t.Errorf("%+v", got)
	}
	// many short strings: cut, still bounded
	many := make([]string, 0, 1<<16)
	for i := range cap(many) {
		many = append(many, fmt.Sprint("value ", i))
	}
	line, _ := Line("panic", many)
	if c := crashInput(line); len(line) <= crashMax || len(c) > crashMax || !strings.Contains(string(c), "[cut at ") {
		t.Errorf("many strings: %d of %d bytes", len(c), len(line))
	}
	if c := crashInput([]byte(`{"a":"x"}` + "\n")); string(c) != `{"a":"x"}`+"\n" {
		t.Errorf("a short line changed: %q", c)
	}
}
