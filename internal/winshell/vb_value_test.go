package winshell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
