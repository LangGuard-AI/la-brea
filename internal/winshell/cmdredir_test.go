package winshell

import (
	"strings"
	"testing"
)

// cmd binds redirections left to right: "> f 2>&1" sends both streams to f, "2>&1 > f" sends
// stderr where stdout was (the console) and stdout to f.
func TestCmdRedirectOrder(t *testing.T) {
	const dir = `C:\inetpub\bwpay\uploads\`
	who, miss := "iis apppool\\bwpay\r\n", errNotFound+"\r\n"
	for _, tc := range []struct {
		line, stdout, stderr string
		files                map[string]string
	}{
		{`(whoami & type nope) > U\f 2>&1`, "", "", map[string]string{"f": who + miss}},
		{`(whoami & type nope) 2>&1 > U\f`, miss, "", map[string]string{"f": who}},
		{`(whoami & type nope) > U\f 2>nul`, "", "", map[string]string{"f": who}},
		{`(whoami & type nope) 2> U\f >nul`, "", "", map[string]string{"f": miss}},
		{`(whoami & type nope) 1> U\f 2> U\g`, "", "", map[string]string{"f": who, "g": miss}},
		{`(whoami & type nope) 2>U\g`, who, "", map[string]string{"g": miss}},
		{`echo one> U\f& (whoami & type nope) >> U\f 2>&1`, "", "", map[string]string{"f": "one\r\n" + who + miss}},
		{`(whoami & type nope) 2>&1 | findstr system`, miss, "", nil},
		{`(whoami & type nope) 1>&2`, "", who + miss, nil},
		{`(whoami & type nope) > U\f > U\g`, "", miss, map[string]string{"f": "", "g": who}},
		{`whoami > nul & whoami > U\nul.txt`, "", "", nil},
	} {
		h := testHost(t)
		o := Run(h, strings.ReplaceAll(tc.line, `U\`, dir), nil)
		if o.Stdout != tc.stdout || o.Stderr != tc.stderr {
			t.Errorf("%s: stdout %q stderr %q, want %q %q", tc.line, o.Stdout, o.Stderr, tc.stdout, tc.stderr)
		}
		for f, want := range tc.files {
			if c, ok := h.Changes[dir+f]; !ok || c.Data != want {
				t.Errorf("%s: %s holds %q (%v), want %q", tc.line, f, c.Data, ok, want)
			}
		}
	}
	// a script with no answer yet is AMSI's block on stderr: "> o 2>&1" keeps it in the file,
	// and the marker appended after it follows
	h := testHost(t)
	Run(h, `powershell -c "Invoke-Unknown -Fast" > `+dir+`o 2>&1 & echo DONE>> `+dir+`o`, nil)
	if d := h.Changes[dir+"o"].Data; !strings.Contains(d, "ScriptContainedMaliciousContent") || !strings.HasSuffix(d, "\r\nDONE\r\n") {
		t.Errorf("uncovered script's output file: %q", d)
	}
}

// echo prints its text up to the redirection or operator that ends it, blanks included: a
// redirection is cut out and the blanks around it stay.
func TestCmdEchoBlanks(t *testing.T) {
	const dir = `C:\inetpub\bwpay\uploads\`
	for _, tc := range []struct{ line, stdout, file string }{
		{`echo X > U\f`, "", "X \r\n"},
		{`echo X> U\f`, "", "X\r\n"},
		{`echo X>U\f`, "", "X\r\n"},
		{`echo X 1> U\f`, "", "X \r\n"},
		{`echo X 2> U\f`, "X \r\n", ""},
		{`echo X 2>&1 > U\f`, "", "X  \r\n"},
		{`echo a > U\f b`, "", "a  b\r\n"},
		{`echo a> U\f & echo b`, "b\r\n", "a \r\n"},
		{`echo T2>> U\f`, "", "T2\r\n"},
		{`echo. > U\f`, "", " \r\n"},
		{`echo.>U\f`, "", "\r\n"},
		{`echo > U\f`, "", "ECHO is on.\r\n"},
		{`echo X & echo Y`, "X \r\nY\r\n", ""},
		{`echo X && echo Y || echo Z`, "X \r\nY \r\n", ""},
		{`echo X | findstr X`, "X \r\n", ""},
		{`echo X| findstr X`, "X\r\n", ""},
	} {
		h := testHost(t)
		o := Run(h, strings.ReplaceAll(tc.line, `U\`, dir), nil)
		if o.Stdout != tc.stdout || o.Stderr != "" {
			t.Errorf("%s: stdout %q stderr %q, want %q", tc.line, o.Stdout, o.Stderr, tc.stdout)
		}
		if c, ok := h.Changes[dir+"f"]; strings.Contains(tc.line, `U\f`) && (!ok || c.Data != tc.file) {
			t.Errorf("%s: file %q (%v), want %q", tc.line, c.Data, ok, tc.file)
		}
	}
}
