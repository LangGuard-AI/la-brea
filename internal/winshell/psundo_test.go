package winshell

import (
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
