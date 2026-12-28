package winshell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// A script that goes to the model leaves no trace of the statements that ran before the one it
// cannot emulate: no file or folder, no started program, no program unit, no working folder. Only
// the script's unit is asked, and only its answer's files are written.
func TestPSFallbackUndo(t *testing.T) {
	h := testHost(t)
	h.Cwd = `C:\Windows\system32`
	exe := `C:\Users\Public\p1m.exe`
	put(t, h, exe, mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00"))
	h.Changes = nil // the upload is an earlier run's
	bad := `Write-Output ($wc.Foo())`
	for _, first := range []string{
		`Set-Content -Path C:\Users\Public\j1.txt -Value 'side effect'`,
		`Start-Process ` + exe + ` -RedirectStandardOutput C:\Users\Public\j2.txt -Wait`,
		`Start-Process ` + exe,
		`cd C:\Users\Public; cmd /c md C:\Users\Public\jd; 'x' > C:\Users\Public\j3.txt`,
		"iex \"'y' | Out-File C:\\Users\\Public\\j4.txt\"",
	} {
		script := first + "\n" + bad
		v := h.Clone()
		o := Run(v, psEnc(script), tools)
		if !slices.Equal(o.Uncovered, []string{"powershell: " + script}) || o.Stdout != "" || !strings.Contains(o.Stderr, "malicious content") || o.Sleep != 0 {
			t.Errorf("%s: %+v", first, o)
		}
		if len(v.Changes) != 0 || len(v.Started) != 0 || v.Cwd != h.Cwd {
			t.Errorf("%s: changes %q, started %v, cwd %s", first, slices.Sorted(maps.Keys(v.Changes)), v.Started, v.Cwd)
		}
		if _, _, ok := v.find(`C:\Users\Public\jd`); ok {
			t.Errorf("%s: the folder is still there", first)
		}
	}

	// The cached answer writes its own files only, not those of a program answer a statement before
	// it used.
	script := `Start-Process ` + exe + ` -Wait` + "\n" + bad
	h.Answers = map[string]shell.Answer{
		programUnit(exe, h.Info[exe], ""): {Stdout: "beacon\n", Writes: map[string]string{`C:\Users\Public\prog.txt`: "p"}},
		"powershell: " + script:           {Stdout: "answer\n", Writes: map[string]string{`C:\Users\Public\ans.txt`: "a"}},
	}
	v := h.Clone()
	o := Run(v, psEnc(script), tools)
	if o.Stdout != "answer\r\n" || len(o.Uncovered) != 0 || v.Changes[`C:\Users\Public\ans.txt`].Data != "a" {
		t.Errorf("answer: %+v %q", o, slices.Sorted(maps.Keys(v.Changes)))
	}
	if _, ok := v.Changes[`C:\Users\Public\prog.txt`]; ok {
		t.Errorf("the program answer's file was written: %q", slices.Sorted(maps.Keys(v.Changes)))
	}
	// a script that runs whole keeps what it did
	if o := Run(v, psEnc(`Start-Process `+exe+` -Wait; 'ok'`), tools); o.Stdout != "ok\r\n" || len(o.Uncovered) != 0 || v.Changes[`C:\Users\Public\prog.txt`].Data != "p" {
		t.Errorf("covered script: %+v %q", o, slices.Sorted(maps.Keys(v.Changes)))
	}
}

// The programs that undone statements dropped stay in the reply's Undone, for payload_drop only:
// with their hash, size and type, without their bytes, on this host and on another one. The hosts
// do not keep them, and a run keeps at most undoneMax.
func TestPSFallbackUndoPayload(t *testing.T) {
	pe := mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00")
	sum := sha256.Sum256(pe)
	sh := "#!/bin/sh\necho undone\n"
	shSum := sha256.Sum256([]byte(sh))
	script := "echo " + base64.StdEncoding.EncodeToString(pe) + ` > C:\Users\Public\a.txt; certutil -decode C:\Users\Public\a.txt C:\Users\Public\x.exe` +
		"\necho " + base64.StdEncoding.EncodeToString([]byte(sh)) + ` > C:\Users\Public\b.txt; certutil -decode C:\Users\Public\b.txt C:\Users\Public\s.sh` +
		"\nInvoke-Frobnicate"
	check := func(name string, o Out, ch map[string]shell.Change) {
		t.Helper()
		got := o.Undone["bwp-web01"]
		x, s := got[`C:\Users\Public\x.exe`], got[`C:\Users\Public\s.sh`]
		if x.SHA256 != hex.EncodeToString(sum[:]) || x.Size != int64(len(pe)) || x.Exe == nil || x.Exe.Kind != "pe" || len(got) != 2 {
			t.Errorf("%s: undone %+v", name, got)
		}
		if s.Data != "" || s.SHA256 != hex.EncodeToString(shSum[:]) || s.Size != int64(len(sh)) || s.Exe == nil {
			t.Errorf("%s: undone script %+v", name, s)
		}
		if len(ch) != 0 {
			t.Errorf("%s: the host kept %q", name, slices.Sorted(maps.Keys(ch)))
		}
	}
	h := testHost(t)
	o := Run(h, psEnc(script), tools)
	check("run", o, h.Changes)
	if d := Run(h, `dir C:\Users\Public\x.exe`, tools); !strings.Contains(d.Stdout+d.Stderr, "File Not Found") {
		t.Errorf("dir: %q %q", d.Stdout, d.Stderr)
	}

	// injected code that starts the script
	h = testHost(t)
	r := Inject(InjectRequest{Host: h, Tools: tools, Headers: map[string]string{"x-c": psEnc(script)},
		Path: "/(S(ab12cd34ef56gh78))/x\u201c\u2028" + `HttpContext.Current.Response.Write(Shell(HttpContext.Current.Request.Headers("X-C"), 0, True))` + "\u2028'" + webadminPath})
	public := map[string]shell.Change{} // the build's assembly stays
	for p, c := range r.Changes {
		if strings.HasPrefix(p, `C:\Users\Public`) {
			public[p] = c
		}
	}
	check("inject", r.Out, public)

	// a copy to another host
	h = domainHost(t)
	put(t, h, `C:\Users\Public\p.exe`, pe)
	Run(h, `net use \\bwp-fs01\c$ /user:BWPAY\svc pw-svc`, adTools)
	o = Run(h, psEnc(`cmd /c copy C:\Users\Public\p.exe \\bwp-fs01\c$\Windows\Temp\p.exe`+"\nInvoke-Frobnicate"), adTools)
	if c := o.Undone["bwp-fs01"][`C:\Windows\Temp\p.exe`]; c.SHA256 != hex.EncodeToString(sum[:]) || c.Exe == nil || len(o.Remote) != 0 {
		t.Errorf("remote: undone %+v, remote %+v", o.Undone, o.Remote)
	}

	// the cap
	var b strings.Builder
	b.WriteString("echo " + base64.StdEncoding.EncodeToString(pe) + ` > C:\Users\Public\a.txt`)
	for i := range undoneMax + 3 {
		fmt.Fprintf(&b, "\ncertutil -decode C:\\Users\\Public\\a.txt C:\\Users\\Public\\x%d.exe", i)
	}
	b.WriteString("\nInvoke-Frobnicate")
	if o := Run(testHost(t), psEnc(b.String()), tools); len(o.Undone["bwp-web01"]) != undoneMax || o.Dropped != 3 {
		t.Errorf("cap: %d undone, %d dropped", len(o.Undone["bwp-web01"]), o.Dropped)
	}
}

// A script with bytes that are not UTF-8 is kept as text with U+FFFD, but its undone write keeps
// the hash and size of the bytes written, not of that text.
func TestPSUndoneCodePageText(t *testing.T) {
	sh := "#!/bin/sh\n# \xd6\xd0\necho undone\n"
	sum := sha256.Sum256([]byte(sh))
	h := testHost(t)
	o := Run(h, psEnc("echo "+base64.StdEncoding.EncodeToString([]byte(sh))+` > C:\Users\Public\b.txt; certutil -decode C:\Users\Public\b.txt C:\Users\Public\s.sh`+"\nInvoke-Frobnicate"), tools)
	if c := o.Undone["bwp-web01"][`C:\Users\Public\s.sh`]; c.SHA256 != hex.EncodeToString(sum[:]) || c.Size != int64(len(sh)) || c.Data != "" || c.Exe == nil {
		t.Errorf("undone %+v", o.Undone)
	}
}

// Units that statements added, and that the run's caps already checked (each statement's spent
// does), go with the undo too: the run lists only the script's unit, once, and does not panic.
func TestPSFallbackUndoBounded(t *testing.T) {
	h := testHost(t)
	script := "wevtutil qe Application /q:1\nwevtutil qe Application /q:2\nwevtutil qe Application /q:3\nWrite-Output ($wc.Foo())"
	for _, line := range []string{psEnc(script), psEnc(script) + " & " + psEnc(script) + " & wevtutil qe Application /q:9"} {
		o := Run(h.Clone(), line, tools)
		want := []string{"powershell: " + script}
		if strings.Contains(line, "/q:9") {
			want = append(want, "wevtutil qe Application /q:9")
		}
		if !slices.Equal(o.Uncovered, want) || o.Dropped != 0 {
			t.Errorf("units %q, dropped %d", o.Uncovered, o.Dropped)
		}
	}
}
