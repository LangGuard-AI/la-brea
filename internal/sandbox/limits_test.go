package sandbox

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"labrea/internal/winshell"
)

func init() {
	testEngines["len"] = func(raw json.RawMessage) any { // the length of the string sent
		var s string
		json.Unmarshal(raw, &s)
		return len(s)
	}
	testEngines["big"] = func(json.RawMessage) any { return strings.Repeat("x", maxReply) }
	testEngines["html"] = func(json.RawMessage) any { return strings.Repeat("<&>", maxReply/12) }
	testEngines["heap"] = func(json.RawMessage) any { // the child's live heap after a collection
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse
	}
}

type sizeInner struct {
	A    string         `json:"a,omitempty"`
	B    []byte         `json:"b"`
	C    *sizeInner     `json:"c,omitempty"`
	F    float64        `json:"f"`
	G    float32        `json:"g"`
	M    map[string]int `json:"m"`
	K    map[int]bool   `json:"k,omitempty"`
	S    []string       `json:"s"`
	X    any            `json:"x"`
	T    bool           `json:"-"`
	skip int
}

type sizeOuter struct {
	sizeInner
	*sizeLeaf
	N   int64           `json:"n"`
	U   uint8           `json:""`
	R   json.RawMessage `json:"r,omitempty"`
	Arr [3]byte         `json:"arr"`
	Z   struct{}        `json:"z,omitzero"`
	E   []int           `json:"e"`
	P   *int            `json:"p"`
}

type sizeLeaf struct{ L string }

// sizePtr encodes itself only when encoding/json can take its address.
type sizePtr struct{ X int }

func (p *sizePtr) MarshalJSON() ([]byte, error) { return []byte(`"a longer custom value"`), nil }

// jsonSize gives the length Line's encoding has, escapes included, without building it.
func TestJSONSizeExact(t *testing.T) {
	esc := "\x00\x01\b\f\n\r\t\"\\<>& \u2028\u2029 é \xff\xfe 日本"
	seven := 7
	vals := []any{
		nil, "", esc, 0, -12345, uint64(1 << 63), 3.25, 1e-7, 1e21, -2.5e-9, float32(1.5e-7), true, false,
		[]byte{}, []byte(esc), []string(nil), []string{}, map[string]string{esc: esc, "b": ""},
		sizeOuter{},
		sizeOuter{sizeInner: sizeInner{A: esc, B: []byte("xyz"), C: &sizeInner{S: []string{"a", esc}}, F: 0.1, G: 2.5, M: map[string]int{"x": -1, esc: 1 << 40},
			K: map[int]bool{-3: true, 9: false}, X: map[string]any{"n": nil, "l": []any{1, "two", 3.5}}}, sizeLeaf: &sizeLeaf{L: esc}, N: -1, U: 255,
			R: json.RawMessage(`{"raw":[1,2]}`), Arr: [3]byte{1, 2, 3}, E: []int{}, P: &seven},
		[]sizePtr{{1}, {2}}, map[string]sizePtr{"k": {3}}, &sizePtr{4}, sizePtr{5}, []json.RawMessage{nil, json.RawMessage(`[1]`)},
		winshell.InjectRequest{Path: esc, Form: map[string]string{"d": esc}, Host: &winshell.Host{Hostname: "WEB01", Files: map[string]string{`C:\a.txt`: esc},
			Info: map[string]shell.Change{`C:\a.txt`: {Size: 9, SHA256: "ab", Mtime: 1700000000}}}},
	}
	for i, v := range vals {
		e, n, err := prepare("x", v)
		line, err2 := encode(e)
		if err != nil || err2 != nil || n != len(line) {
			t.Errorf("%d: sized %d, encoded %d (%v %v): %.300s", i, n, len(line), err, err2, line)
		}
	}
	if n := jsonSize(strings.Repeat("\x01", 1000), 100); n <= 100 {
		t.Errorf("past the limit: %d", n)
	}
}

// A request too long to send is refused before any of it is encoded: it costs no copy.
func TestLineRefusedBeforeBuilt(t *testing.T) {
	big := strings.Repeat("\x01", 12<<20) // 72 MiB as JSON
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := Line("len", big)
	runtime.ReadMemStats(&m1)
	if alloc := m1.TotalAlloc - m0.TotalAlloc; !errors.Is(err, ErrTooLarge) || alloc > 1<<20 {
		t.Fatalf("%v, %d bytes allocated", err, alloc)
	}
}

// lateValue is a Late request that counts how often it is made and marshalled.
type lateValue struct {
	v                *string
	values, marshals *int
}

func (l lateValue) Value() any                   { *l.values++; return *l.v }
func (l lateValue) MarshalJSON() ([]byte, error) { *l.marshals++; return json.Marshal(*l.v) }

// A late request is made once and sized as its value before anything is built: past MaxLine it is
// refused with no copy, and one that fits is encoded with no HTML escaping. It is never marshalled.
func TestLateRequestSized(t *testing.T) {
	big := strings.Repeat("\x01", MaxLine/6+1)
	var values, marshals int
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := Line("len", lateValue{&big, &values, &marshals})
	runtime.ReadMemStats(&m1)
	if alloc := m1.TotalAlloc - m0.TotalAlloc; !errors.Is(err, ErrTooLarge) || values != 1 || marshals != 0 || alloc > 1<<20 {
		t.Fatalf("%v: made %d, marshalled %d, %d bytes allocated", err, values, marshals, alloc)
	}
	small := "<&>"
	line, err := Line("len", lateValue{&small, &values, &marshals})
	if err != nil || values != 2 || marshals != 0 || !strings.Contains(string(line), `"req":"<&>"`) {
		t.Fatalf("%v: made %d, marshalled %d: %s", err, values, marshals, line)
	}
}

// A call holds its line's room in MaxLineBytes until it has the reply: with no room left, a call
// waits as long as it waits for a worker, then fails busy, and gives its worker back.
func TestLineRoom(t *testing.T) {
	p, err := Start(1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	takeLine(MaxLineBytes, 0) // all of it
	var n int
	start := time.Now()
	if err := p.Call("len", strings.Repeat("x", 1<<20), &n); !errors.Is(err, ErrBusy) || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("with no room: %v after %v", err, time.Since(start))
	}
	giveLine(MaxLineBytes)
	if err := p.Call("len", strings.Repeat("x", 1<<20), &n); err != nil || n != 1<<20 {
		t.Fatalf("with room: %d %v", n, err)
	}
	lines.Lock()
	used := lines.used
	lines.Unlock()
	if used != 0 {
		t.Errorf("%d bytes still held", used)
	}
}

// A child does not keep the buffer a long line grew, and its replies are not HTML escaped, so
// < > & take a byte each against the reply limit.
func TestChildBuffers(t *testing.T) {
	p, err := Start(1, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var n int
	if err := p.Call("len", strings.Repeat("x", 40<<20), &n); err != nil || n != 40<<20 {
		t.Fatalf("long line: %d %v", n, err)
	}
	var heap uint64
	if err := p.Call("heap", nil, &heap); err != nil || heap > 32<<20 {
		t.Errorf("child heap after a 40 MiB line: %d MiB, %v", heap>>20, err)
	}
	var s string
	if err := p.Call("html", nil, &s); err != nil || len(s) != 3*(maxReply/12) {
		t.Errorf("reply of HTML characters: %d bytes, %v", len(s), err)
	}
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
	fits := strings.Repeat("\x01", (MaxLine-128)/6) // each byte escapes to 6 in JSON; 128 for the envelope and its seeds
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
	// the whole sha256, as README says, of the string as the line has it
	full, _ := Line("panic", in)
	esc, _ := json.Marshal(in["form"])
	if !strings.Contains(string(full), string(esc[1:len(esc)-1])) {
		t.Fatal("the line escapes the form differently")
	}
	sum := sha256.Sum256(esc[1 : len(esc)-1])
	if want := fmt.Sprintf("[%d bytes, sha256 %x]", len(esc)-2, sum); got.Req["form"] != want {
		t.Errorf("note %q, want %q", got.Req["form"], want)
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
