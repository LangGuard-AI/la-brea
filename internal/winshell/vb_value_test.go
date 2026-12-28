package winshell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A form value as big as the site takes (a stage of several MiB posted as base64) is read, decoded
// and loaded: one value may be vbMax long.
func TestVBLargeFormValue(t *testing.T) {
	asm := dotnetPE(0x8664, strings.Repeat("made-up section bytes ", 5<<20/22))
	sum := sha256.Sum256(asm)
	form := map[string]string{"a": base64.StdEncoding.EncodeToString(asm)}
	if len(form["a"]) <= 1<<20 || len(form["a"]) > vbMax {
		t.Fatalf("form value %d bytes", len(form["a"]))
	}
	r := injectBody(t, nil, form, `Assembly.Load(Convert.FromBase64String(Request.Form("a")))`, `Response.Write("ok")`)
	if len(r.Loads) != 1 || r.Body != "ok" || len(r.Unparsed) > 0 {
		t.Fatalf("%q %v %+v", r.Body, r.Unparsed, r.Loads)
	}
	if l := r.Loads[0]; !l.OK || l.Size != len(asm) || l.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("load %+v", l)
	}
}

// The strings a request builds are bounded in all (vbBuilt), not only one by one, and the reply
// body stays at vbReplyMax.
func TestVBBuiltBudget(t *testing.T) {
	big := strings.Repeat("A", 8<<20)
	form := map[string]string{"d": big}
	r := injectBody(t, nil, form, `Dim a=Request.Form("d") & "1"`, `Dim b=Request.Form("d") & "2"`, `Dim c=Request.Form("d") & "3"`,
		`Dim x=Request.Form("d") & "4"`, `Response.Write(a.Length & "/" & c.Length)`)
	if r.Body != "8388609/8388609" || len(r.Unparsed) != 1 || !strings.Contains(r.Unparsed[0], `"4"`) {
		t.Errorf("concatenation: %q %v", r.Body, r.Unparsed)
	}
	// Base64 counts too: 8 MiB each from 6 MiB
	enc := `=Convert.ToBase64String(Encoding.UTF8.GetBytes(Request.Form("d")))`
	r = injectBody(t, nil, map[string]string{"d": strings.Repeat("B", 6<<20)}, "Dim a"+enc, "Dim b"+enc, "Dim c"+enc, "Dim x"+enc, `Response.Write(c.Length)`)
	if r.Body != "8388608" || len(r.Unparsed) != 1 || !strings.HasPrefix(r.Unparsed[0], "Dim x") {
		t.Errorf("Base64: %q %v", r.Body, r.Unparsed)
	}
	r = injectBody(t, nil, map[string]string{"d": strings.Repeat("x", 2<<20)}, `Response.Write(Request.Form("d"))`, `Response.Write("tail")`)
	if r.Body != "tail" || len(r.Unparsed) > 0 {
		t.Errorf("reply: %d bytes %v", len(r.Body), r.Unparsed)
	}
}

// replyText is the size of the reply's fields that can carry values the code chose, before JSON.
func replyText(r InjectResponse) int {
	n := len(r.Body) + len(r.Error)
	for _, h := range r.Headers {
		n += len(h[0]) + len(h[1])
	}
	for _, e := range r.Events {
		n += len(e.Image) + len(e.Cmdline) + len(e.Path)
	}
	for _, l := range [][]string{r.Unparsed, r.Uncovered, r.Targets} {
		for _, s := range l {
			n += len(s)
		}
	}
	for _, c := range r.Changes {
		n += len(c.Data)
	}
	return n
}

// The sinks that copy a value into the reply or into a new string are bounded however big the
// form: 250 statements that each give an 8 MiB form value (or a 32000-character one) to a header, a
// command, a file, a writer, a path or an exception's message give a reply of a few MiB, and the
// run allocates a bounded amount.
func TestVBReplyBounded(t *testing.T) {
	const tooLong = "The specified path, file name, or both are too long. The fully qualified file name must be less than 260 characters, and the directory name must be less than 248 characters."
	cl := strings.Repeat("\x01", 32000) // each byte escapes to 6 in JSON
	form := map[string]string{"d": strings.Repeat("\x01", 8<<20), "c": cl, "a": base64.StdEncoding.EncodeToString(dotnetPE(0x8664, "lab-bounded")),
		"k": strings.Repeat("\x01", 64<<10)}
	control := []string{`Dim k="C:\Windows\Temp\k"`}
	for i := range 32 {
		control = append(control, fmt.Sprintf(`IO.File.WriteAllText(k & "%d.txt", Request.Form("k"))`, i))
	}
	// a loop of 20000 uncovered lines of 750 bytes; and 1000 runs in one statement, each starting a
	// dropped program 8 times with other arguments
	form["w"] = `for /L %a in (1,1,1000) do @for /L %b in (1,1,1000) do @wevtutil qe Application /q:%a-%b ` + strings.Repeat("j", 700)
	var progs []string
	for _, a := range "abcdefgh" {
		progs = append(progs, `C:\Windows\Temp\x.exe `+string(a))
	}
	form["x"] = "cmd /c " + strings.Join(progs, " & ")
	var calls []string
	for i := range 1000 {
		calls = append(calls, fmt.Sprintf(`Shell(x & "%d")`, i))
	}
	bounded := func(r InjectResponse) bool {
		n := 0
		for _, u := range r.Uncovered {
			n += len(u)
		}
		return len(r.Uncovered) <= unitsMax && n <= unitsBytes && len(r.Events) <= eventsMax && len(r.Targets) <= targetsMax && r.Dropped > 0
	}
	rep := func(n int, st ...string) []string {
		var out []string
		for range n {
			out = append(out, st...)
		}
		return out
	}
	procs := func(r InjectResponse) (n int) {
		for _, e := range r.Events {
			if e.Kind == "process" && !strings.HasSuffix(e.Image, `\vbc.exe`) && !strings.HasSuffix(e.Image, `\cvtres.exe`) {
				n++
			}
		}
		return n
	}
	try := func(st string) []string {
		return []string{"Try", st, "Catch ex As Exception", `Response.Write(ex.Message & "|")`, "End Try"}
	}
	for _, c := range []struct {
		name string
		code []string
		ok   func(r InjectResponse) bool
	}{
		{"header", rep(250, `Response.AddHeader("X-A", Request.Form("d"))`), func(r InjectResponse) bool {
			return len(r.Headers) == 250 && len(r.Headers[249][1]) == headerMax && r.Error == ""
		}},
		// a command line over CreateProcess's limit raises Win32Exception and starts nothing
		{"long", rep(12, slices.Concat(try(`Shell(Request.Form("d"))`), try(`Process.Start("cmd.exe", Request.Form("d"))`),
			try(`CreateObject("WScript.Shell").Exec(Request.Form("d"))`), try(`Process.Start(New ProcessStartInfo(Request.Form("d")))`))...),
			func(r InjectResponse) bool {
				return procs(r) == 0 && r.Error == "" && len(r.Unparsed) == 0 && r.Body == strings.Repeat("The filename or extension is too long|", 48)
			}},
		// the request's command lines stop at cmdTotal: 8 of 32001 bytes run, the rest are unparsed
		{"commands", rep(250, `Shell(Request.Form("c"))`), func(r InjectResponse) bool {
			return procs(r) >= 8 && len(r.Unparsed) == 242 && r.Error == ""
		}},
		// three 8 MiB writes fit vbBuilt; the rest are unparsed
		{"files", append([]string{`Dim f="C:\Windows\Temp\f.txt"`}, rep(249, `IO.File.WriteAllText(f, Request.Form("d"))`)...), func(r InjectResponse) bool {
			return len(r.Unparsed) == 246 && r.Error == "" && r.Changes[`C:\Windows\Temp\f.txt`].Size == 8<<20
		}},
		// a file of control characters is binary: its size and hash are kept, not its bytes
		{"control", control, func(r InjectResponse) bool {
			for i := range 32 {
				if c := r.Changes[fmt.Sprintf(`C:\Windows\Temp\k%d.txt`, i)]; c.Data != "" || c.SHA256 == "" || c.Size != 64<<10 {
					return false
				}
			}
			return len(r.Unparsed) == 0 && r.Error == ""
		}},
		// the uncovered units, events and targets of a request stay within their caps (outcap.go)
		{"loop", []string{`Shell(Request.Form("w"))`}, func(r InjectResponse) bool {
			return bounded(r) && len(r.Uncovered) == unitsMax && r.Error == ""
		}},
		{"programs", []string{`Dim x=Request.Form("x")`, `Response.Write(` + strings.Join(calls, " & ") + `)`}, func(r InjectResponse) bool {
			return bounded(r) && unitCount(r.Uncovered, unitProgram) > binUnitsMax && procs(r) > 100 && r.Error == "" && len(r.Unparsed) == 0
		}},
		// a write longer than a writer holds is lost, with no copy
		{"writer", append([]string{`Dim w As New IO.StringWriter`, `Console.SetOut(w)`},
			rep(124, `w.WriteLine(Request.Form("d"))`, `Console.WriteLine(Request.Form("d"))`)...), func(r InjectResponse) bool {
			return len(r.Unparsed) == 0 && r.Error == ""
		}},
		// a path of 32767 characters or more is refused before it is copied: Exists is False, a file
		// call raises PathTooLongException, a working directory starts nothing
		{"exists", rep(120, `If File.Exists(Request.Form("d")) Then Response.Write("y") Else Response.Write("n")`), func(r InjectResponse) bool {
			return r.Body == strings.Repeat("n", 120) && len(r.Unparsed) == 0 && r.Error == ""
		}},
		{"paths", rep(16, slices.Concat(try(`Response.WriteFile(Request.Form("d"))`), try(`Response.Write(IO.File.ReadAllText(Request.Form("d")))`),
			try(`IO.File.WriteAllText(Request.Form("d"), "x")`))...), func(r InjectResponse) bool {
			for p := range r.Changes {
				if len(p) > 1<<10 {
					return false
				}
			}
			return r.Body == strings.Repeat(tooLong+"|", 48) && len(r.Unparsed) == 0 && r.Error == ""
		}},
		{"uncaught", []string{`Response.WriteFile(Request.Form("d"))`}, func(r InjectResponse) bool { return r.Error == tooLong }},
		// an assembly call's arguments are read for the model: the copy that inspects a value counts
		// against vbBuilt, so three 8 MiB values are read and the rest are their source text
		{"calls", append([]string{`Dim o=CallByName(Reflection.Assembly.Load(Convert.FromBase64String(Request.Form("a"))),"CreateInstance",1,"ES")`},
			rep(240, `Response.Write(CallByName(o,"Run",1,Request.Form("d")))`)...), func(r InjectResponse) bool {
			return unitCount(r.Uncovered, unitAssembly) == 2 && len(r.Unparsed) == 0 && r.Error == ""
		}},
		{"workdir", append([]string{`Dim p As New Process()`, `p.StartInfo.FileName = "cmd.exe"`, `p.StartInfo.UseShellExecute = False`},
			rep(40, slices.Concat([]string{`p.StartInfo.WorkingDirectory = Request.Form("d")`}, try(`p.Start()`))...)...), func(r InjectResponse) bool {
			return procs(r) == 0 && r.Body == strings.Repeat("The directory name is invalid|", 40) && len(r.Unparsed) == 0 && r.Error == ""
		}},
		// a message that names a path under that limit keeps excMax bytes, caught or not
		{"message", append(rep(48, try(`Response.WriteFile(Request.Form("c"))`)...), `Response.Write(IO.File.ReadAllText(Request.Form("c")))`),
			func(r InjectResponse) bool {
				return len(r.Error) == excMax && strings.HasPrefix(r.Error, "Could not find ") && len(r.Body) == 48*(excMax+1) &&
					strings.HasPrefix(r.Body, r.Error+"|") && len(r.Unparsed) == 0
			}},
	} {
		h := testHost(t)
		put(t, h, `C:\Windows\Temp\x.exe`, mkPE(0x8664, "\x00made-up program\x00"))
		req := InjectRequest{Host: h, Path: "/(S(ab12cd34ef56gh78))/x\u201c\u2028" + strings.Join(c.code, "\u2028") + "\u2028'" + webadminPath,
			Tools: tools, Form: form}
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		r := Inject(req)
		if n := replyText(r); n > 2<<20 { // checked before the reply is marshalled
			t.Fatalf("%s: %d bytes of values in the reply", c.name, n)
		}
		b, err := json.Marshal(r)
		runtime.ReadMemStats(&m1)
		alloc := m1.TotalAlloc - m0.TotalAlloc
		if !c.ok(r) {
			t.Errorf("%s: %d processes, %d unparsed, error %.200q, %d headers, body %.200q", c.name, procs(r), len(r.Unparsed), r.Error, len(r.Headers), r.Body)
		}
		// measured: 6 MiB of reply for the headers (1 MiB of values, escaped), 3 MiB for the commands;
		// at most 54 MB allocated. The loop's 20000 lines of 750 bytes allocate about 230 MB as cmd
		// parses them, none of it kept: maxLines bounds that work, not this test.
		limit := uint64(128 << 20)
		if c.name == "loop" {
			limit = 512 << 20
		}
		if err != nil || len(b) > 8<<20 || alloc > limit {
			t.Errorf("%s: reply %d bytes, %d bytes allocated, %v", c.name, len(b), alloc, err)
		}
	}
}
