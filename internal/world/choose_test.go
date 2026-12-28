package world

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"labrea/internal/salt"
)

func TestChoices(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "layouts"), 0o755)
	os.WriteFile(filepath.Join(dir, "choices.yaml"), []byte("hero: [First, Second, Third, Fourth, Fifth, Sixth]\nindent: [\"    \", \"\\t\"]\ncss_compact: [no, yes]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "layouts", "site.html"), []byte(`{%define "site"%}<body>
    <h1>{%c "hero"%}</h1>{%template "content" .%}</body>{%end%}`), 0o644)
	c, err := LoadChoices(dir, RootOpts())
	if err != nil {
		t.Fatal(err)
	}
	page := []byte(`{%define "content"%}<p>{%c "hero"%} {%num "n" 5 9%} {%rnd "id" "HEX" 8%}</p>{%end%}{%template "site" .%}`)
	run := func(name string, b []byte) string {
		out, err := c.Expand(name, b)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if got := run("a.html", page); !strings.Contains(got, "<h1>First</h1><p>First 5 ") || !strings.HasPrefix(got, "<body>\n    <h1>") {
		t.Errorf("unseeded is not the persona as written: %q", got)
	}
	if got := run("h.html", []byte("<div>\n    <p>a</p>{%habits \"\" \"strong>\" \"b>\"%}\n    <p><strong>b</strong></p>{%habits%}\n    <p><strong>c</strong></p>\n</div>")); got != "<div>\n    <p>a</p>\n<p><b>b</b></p>\n    <p><strong>c</strong></p>\n</div>" {
		t.Errorf("another hand's habits: %q", got)
	}
	if plain := []byte("no actions {{.X}}\n    kept"); !bytes.Equal([]byte(run("b.html", plain)), plain) {
		t.Error("a file without actions changed")
	}
	if _, err := c.Expand("c.yaml", []byte(`{%c "nosuch"%}`)); err == nil {
		t.Error("an unknown choice loaded")
	}
	seen := map[string]bool{}
	for _, s := range []string{"one-seed-0123456789", "two-seed-0123456789", "three-seed-012345678", "four-seed-0123456789"} {
		salt.Set([]byte(s))
		got := run("a.html", page)
		h := got[strings.Index(got, "<h1>")+4 : strings.Index(got, "</h1>")]
		if !strings.Contains(got, "<p>"+h+" ") {
			t.Errorf("one name, two answers: %q", got)
		}
		seen[h] = true
		css := run("s.css", []byte("{%/* x */%}a {\n    color: red;\n    margin: 0;\n}\n"))
		if css != "a {\n\tcolor: red;\n\tmargin: 0;\n}\n" && css != "a { color: red; margin: 0; }\n" && css != "a {\n    color: red;\n    margin: 0;\n}\n" {
			t.Errorf("code style: %q", css)
		}
	}
	salt.Set(nil)
	if len(seen) < 2 {
		t.Error("seeds did not change the choice")
	}
	// page state comes serialized, with no MAC: the server protects it for each session
	vs, err := viewstate(salt.For(""), "login", "")
	b, _ := base64.StdEncoding.DecodeString(vs)
	if err != nil || !strings.HasPrefix(vs, "/wEPDwU") || !bytes.HasSuffix(b, []byte("dd")) || len(b) != 6+int(b[5])+2 {
		t.Errorf("viewstate %q %v", vs, err)
	}
	ev := evalidation(salt.For(""), "login", 4)
	if b, _ := base64.StdEncoding.DecodeString(ev); !strings.HasPrefix(ev, "/wEdAA") || len(b) != 5+4*16 {
		t.Errorf("eventvalidation %q", ev)
	}
}
