package nodeapi

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/shell"
)

func testHost() *shell.Host {
	h := &shell.Host{Hostname: "bwp-rules01", Addr: "10.20.5.42", Umask: "0022",
		Users:  []shell.User{{Name: "rules", UID: 998, GID: 998, Home: "/opt/rules-runner", Shell: "/usr/sbin/nologin"}},
		Groups: []shell.Group{{Name: "rules", GID: 998}},
		Meta:   map[string]string{"/opt/rules-runner": "0755 rules rules"},
		Files:  map[string]string{"/opt/rules-runner/server.js": "// rules\n"}}
	if err := h.Fill(); err != nil {
		panic(err)
	}
	h.User, h.Cwd, h.Egress, h.Quota = "rules", "/opt/rules-runner", "timeout", 1<<20
	return h
}

// replayGaps are lab exchanges the emulation answers differently, and why.
var replayGaps = map[string]string{}

// The values that differ between real runs, and between the lab machine and the emulated host.
var volatile = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`base=0x[0-9a-f]+ backing=0x[0-9a-f]+`), "base=ADDR backing=ADDR"},
	{regexp.MustCompile(`code=0x[0-9a-f]+`), "code=ADDR"},
	{regexp.MustCompile(`uid=\d+\(\w+\) gid=\d+\(\w+\) groups=[^\\]*`), "ID"},
	{regexp.MustCompile(`Linux \S+ \S+ #[^\\]*GNU/Linux`), "UNAME"},
	{regexp.MustCompile(`pid: \d+`), "pid: N"},
}

func normalize(s string) string {
	for _, v := range volatile {
		s = v.re.ReplaceAllString(s, v.with)
	}
	return s
}

// TestReplay sends the lab's POSTs to the run and validate routes through the emulation: plugins/
// node-rules-runner/recordings are node 26.15.0's answers (NNN.req as sent, NNN.resp as answered).
func TestReplay(t *testing.T) {
	reqs, _ := filepath.Glob("../../plugins/node-rules-runner/recordings/*.req")
	if len(reqs) == 0 {
		t.Fatal("no recordings")
	}
	pocFile := regexp.MustCompile(`/tmp/poc_(\d+)\.js`)
	for _, rq := range reqs {
		name := strings.TrimSuffix(filepath.Base(rq), ".req")
		raw, _ := os.ReadFile(rq)
		resp, err := os.ReadFile(strings.TrimSuffix(rq, ".req") + ".resp")
		if err != nil {
			t.Fatal(err)
		}
		head, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
		f := strings.Fields(string(head))
		route := map[string]string{"/api/process": "run", "/api/validate": "validate"}[f[1]]
		if f[0] != "POST" || route == "" || replayGaps[name] != "" {
			continue
		}
		var now int64
		if m := pocFile.FindSubmatch(resp); m != nil {
			now, _ = strconv.ParseInt(string(m[1]), 10, 64)
		}
		got := Serve(Request{Host: testHost(), Route: route, Body: body, Now: now, Seed: 7})
		if len(resp) == 0 {
			if !got.Crash {
				t.Errorf("%s: the process should die without answering; got %d %s", name, got.Status, got.Body)
			}
			continue
		}
		status, _ := strconv.Atoi(strings.Fields(string(resp))[1])
		_, chunked, _ := bytes.Cut(resp, []byte("\r\n\r\n"))
		want := dechunk(chunked)
		if got.Status != status || normalize(got.Body) != normalize(want) {
			t.Errorf("%s:\n got %d %s\nwant %d %s", name, got.Status, got.Body, status, want)
		}
	}
}

func dechunk(b []byte) string {
	var out []byte
	for {
		line, rest, ok := bytes.Cut(b, []byte("\r\n"))
		n, err := strconv.ParseInt(string(line), 16, 64)
		if !ok || err != nil || n == 0 {
			return string(out)
		}
		out = append(out, rest[:n]...)
		b = rest[n+2:]
	}
}

func TestChainVaries(t *testing.T) {
	body := []byte(`{"customLogic":"console.log('[MARKER_STAGE_0] Starting exploit chain');\nlet CMD = 'echo RCE_OK';","cmd":"id"}`)
	a := Serve(Request{Host: testHost(), Route: "run", Body: body, Seed: 1})
	b := Serve(Request{Host: testHost(), Route: "run", Body: body, Seed: 2})
	if a.Status != 200 || a.Body == b.Body || !strings.Contains(a.Body, `Shellcode built (112 bytes)`) { // 96 + len("echo RCE_OK"), to 8
		t.Fatalf("got %s / %s", a.Body, b.Body)
	}
	if !strings.Contains(a.Body, `Calling wf(41) to trigger execve...\nRCE_OK\n"`) || a.Class != "command" {
		t.Errorf("the command's output should follow the stages: %s (%s)", a.Body, a.Class)
	}
	if !regexp.MustCompile(`base=0x[0-9a-f]{6,9}1c[07]4 backing=0x5[56][0-9a-f]{10}\)`).MatchString(a.Body) || !regexp.MustCompile(`code=0x[0-9a-f]{7,10}9c0\)`).MatchString(a.Body) {
		t.Errorf("addresses unlike a real run's: %s", a.Body)
	}
}

func TestGenericJS(t *testing.T) {
	for _, c := range []struct{ code, want string }{
		{`const out = require('child_process').execSync('whoami');\nconsole.log(out.toString().trim() + '!')`, `"output":"rules!\n"`},
		{`const { execSync } = require('child_process'); console.log("a", 1, execSync(process.argv[3]).toString())`, `"output":"a 1 rules\n\n"`},
		{`require('child_process').execSync('touch /tmp/x')`, `"output":""`},
		{`const x = 1; for (;;) {}`, `"output":""`},
	} {
		body := []byte(`{"customLogic":"` + strings.ReplaceAll(c.code, `"`, `\"`) + `","cmd":"whoami"}`)
		got := Serve(Request{Host: testHost(), Route: "run", Body: body})
		if !strings.Contains(got.Body, c.want) {
			t.Errorf("%s:\n got %s\nwant %s", c.code, got.Body, c.want)
		}
	}
}

func TestInspectBytes(t *testing.T) {
	stderr := []byte("ls: cannot access '/nonexistent': No such file or directory\n")
	want := "Buffer(60) [Uint8Array] [\n    108, 115,  58,  32,  99,  97, 110, 110, 111, 116,\n     32,  97,  99,  99, 101, 115, 115,  32,  39,  47,\n    110, 111, 110, 101, 120, 105, 115, 116, 101, 110,\n    116,  39,  58,  32,  78, 111,  32, 115, 117,  99,\n    104,  32, 102, 105, 108, 101,  32, 111, 114,  32,\n    100, 105, 114, 101,  99, 116, 111, 114, 121,  10\n  ]"
	if got := inspectBytes(stderr, 2); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := inspectBytes([]byte("ab\n"), 2); got != "Buffer(3) [Uint8Array] [ 97, 98, 10 ]" {
		t.Errorf("got %s", got)
	}
	if got := inspectOutput(nil, nil); got != "[ null, Buffer(0) [Uint8Array] [], Buffer(0) [Uint8Array] [] ]" {
		t.Errorf("got %s", got)
	}
}

func FuzzServe(f *testing.F) {
	f.Add("run", `{"customLogic":"console.log(require('child_process').execSync('id').toString())","cmd":"id"}`)
	f.Add("validate", `{"a":[1,2]}`)
	f.Add("run", `{"customLogic":"let CMD = 'id'; // [MARKER_STAGE_0]","cmd":1}`)
	f.Fuzz(func(t *testing.T, route, body string) {
		if route != "run" {
			route = "validate"
		}
		r := Serve(Request{Host: testHost(), Route: route, Body: []byte(body)})
		if r.Status != 0 && !isJSON(r.Body) {
			t.Fatalf("not JSON: %s", r.Body)
		}
	})
}

func isJSON(s string) bool { _, err := Parse(jsStr(s)); return err == nil }

// Uncaught throws and syntax errors read as node v26.15.0 printed them for the same scripts
// (testdata/node-errors.json, recorded in the lab with the app's argv line first).
func TestNodeErrors(t *testing.T) {
	b, err := os.ReadFile("testdata/node-errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]struct {
		Code, Stdout, Stderr string
		Exit                 int
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	gaps := map[string]bool{"let-empty": true, "if-paren": true, "ref": true, "ref2": true} // need a grammar or scope: shortcut in syntaxError
	for name, c := range cases {
		p := &proc{h: testHost(), file: "/tmp/poc_" + name + ".js", argv3: "id", rng: rand.New(rand.NewPCG(1, 2))}
		p.js(c.Code)
		if got := p.stderr.String(); (got != c.Stderr || p.stdout.String() != c.Stdout || p.exit != c.Exit) != gaps[name] {
			t.Errorf("%s (gap %v):\n got %d %q %q\nwant %d %q %q", name, gaps[name], p.exit, p.stdout.String(), got, c.Exit, c.Stdout, c.Stderr)
		}
	}
	for _, ok := range []string{"const re = /['(]/; console.log('x')", "console.log(1 / 2, 'a(')", "// it's fine\nconsole.log(`a\nb`)"} {
		if _, _, msg := syntaxError(ok); msg != "" {
			t.Errorf("%q: %s", ok, msg)
		}
	}
}
