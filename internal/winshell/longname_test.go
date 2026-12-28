package winshell

import (
	"strings"
	"testing"
)

// A name longer than NTFS takes (255 UTF-16 characters) is refused on every write path, as
// Windows refuses it (ERROR_FILENAME_EXCED_RANGE; .NET raises PathTooLongException), and nothing
// is stored under it. A name of 255 characters is written.
func TestLongNameRefused(t *testing.T) {
	const dir = `C:\Windows\Temp\`
	long := strings.Repeat("a", 256)
	wide := strings.Repeat("\U0001F600", 128) // 256 UTF-16 characters
	stored := func(h *Host) []string {
		var bad []string
		for p := range h.Changes {
			if longName(p) {
				bad = append(bad, p)
			}
		}
		return bad
	}
	for _, tc := range []struct{ line, want string }{
		{`echo x > ` + dir + long, errNameLong},
		{`echo x > ` + dir + wide, errNameLong},
		{`md ` + dir + long + `\sub`, errNameLong},
		{`echo x > ` + dir + `s.txt & copy ` + dir + `s.txt ` + dir + long, errNameLong},
		{`echo x > ` + dir + `r.txt & ren ` + dir + `r.txt ` + long, errNameLong},
		{psEnc(`Set-Content -Path ` + dir + long + ` -Value x`), "InvalidArgument: (" + dir + long + ":String) [Set-Content], PathTooLongException"},
		{psEnc(`'x' | Out-File ` + dir + long), "Out-File : " + msgPathLong},
		{psEnc(`whoami > ` + dir + long), "PathTooLongException"},
		{psEnc(`[IO.File]::WriteAllText('` + dir + long + `', 'x')`), `Exception calling "WriteAllText" with "2" argument(s): "` + msgPathLong + `"`},
	} {
		h := testHost(t)
		o := Run(h, tc.line, nil)
		if !strings.Contains(o.Stderr, tc.want) || len(stored(h)) > 0 {
			t.Errorf("%.80s: stored %.80q\n%s", tc.line, stored(h), o.Stderr)
		}
		if c, ok := h.Changes[dir+"r.txt"]; strings.Contains(tc.line, "ren ") && (!ok || c.Gone) {
			t.Errorf("ren to a long name moved the file: %+v", c)
		}
	}
	for _, name := range []string{strings.Repeat("b", 255), strings.Repeat("\U0001F600", 127) + "b"} {
		h := testHost(t)
		if o := Run(h, `echo x > `+dir+name, nil); o.Stderr != "" || h.Changes[dir+name].Data != "x \r\n" {
			t.Errorf("a name of 255 characters: %q %+v", o.Stderr, h.Changes[dir+name])
		}
	}
	r := inject(t, `IO.File.WriteAllText("`+dir+long+`", "x")`)
	for p := range r.Changes {
		if longName(p) {
			t.Errorf("VB stored %.80s", p)
		}
	}
	if r.Error != msgPathLong {
		t.Errorf("VB write: %q", r.Error)
	}
}
