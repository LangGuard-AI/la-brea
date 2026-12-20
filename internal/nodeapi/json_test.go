package nodeapi

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// testdata/v8json-corpus.json is node 26.15.0's verdict on each input: [input, e.message or null,
// JSON.stringify(JSON.parse(input)) when valid]. Lone surrogates compare as U+FFFD.
func TestV8Corpus(t *testing.T) {
	b, err := os.ReadFile("testdata/v8json-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][]*string
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	bad := 0
	for _, c := range cases {
		v, perr := Parse(jsStr(*c[0]))
		var got, want string
		switch {
		case c[1] != nil && perr == nil:
			got, want = "valid: "+v.Stringify().String(), "error: "+*c[1]
		case c[1] != nil:
			got, want = perr.Error(), *c[1]
		case perr != nil:
			got, want = "error: "+perr.Error(), "valid: "+*c[2]
		default:
			got, want = v.Stringify().String(), *c[2]
		}
		if got != want {
			if bad++; bad <= 25 {
				t.Errorf("JSON.parse(%q):\n got %q\nwant %q", *c[0], got, want)
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d cases differ", bad, len(cases))
	}
}

func TestTriggers(t *testing.T) {
	for _, c := range []struct {
		src  string
		want bool
	}{
		{strings.Repeat("[1,\n", 10000) + "1]", true},
		{strings.Repeat("[1,\r\n", 7200) + "1", true},
		{strings.Repeat("[1,\n", 7199) + "1", false},
		{strings.Repeat("[1,", 20000) + "1", false},                              // no line breaks: nothing reuses the freed memory
		{strings.Repeat("[1,", 10000) + "1" + strings.Repeat("]", 10000), false}, // valid
		{strings.Repeat("[", 20000), false},                                      // no elements on the stack
		{strings.Repeat(`{"a":`, 20000), false},
		{"[1,2", false},
	} {
		if got := Triggers(jsStr(c.src)); got != c.want {
			t.Errorf("Triggers(%.20q... %d bytes) = %v", c.src, len(c.src), got)
		}
	}
}

func TestLoneSurrogateEscaped(t *testing.T) {
	v, err := Parse(jsStr(`"\ud800x"`))
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Stringify().String(); got != `"\ud800x"` {
		t.Errorf("got %s", got)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{`{"a":[1,2,{"b":null}]}`, `[1,`, `"\u12`, `-0.5e+3`, `tru`, "\r\n{}x", `{"1":1,"0":2}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Parse(jsStr(s))
		if (err == nil) != json.Valid([]byte(s)) && strings.ToValidUTF8(s, "") == s {
			t.Fatalf("Parse(%q) err=%v, json.Valid=%v", s, err, json.Valid([]byte(s)))
		}
		if err == nil {
			if _, err := Parse(v.Stringify()); err != nil {
				t.Fatalf("stringify of %q does not parse: %v", s, err)
			}
		}
		Triggers(jsStr(s))
	})
}
