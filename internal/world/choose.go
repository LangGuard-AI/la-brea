package world

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"labrea/internal/salt"
)

// Choices are a persona's per-deployment decisions. Its files may hold {% ... %} actions (Go template
// syntax) that choose among real alternatives the persona lists, so each deployment is a different
// company whose site, hosts and files still read as written by people:
//
//	{% c "name" %}                 one of the alternatives choices*.yaml lists for name
//	{% pick "name" "a" "b" %}      one of the alternatives given in place
//	{% num "name" 100 400 %}       a number in [lo, hi]
//	{% rnd "name" "HEX" 8 %}       characters from digit, hex, HEX, upper, lower, alnum or the alphabet given
//	{% podhash "name" %}           a Kubernetes pod-template hash, as vary.go draws one
//	{% viewstate "name" "ZGQ=" %}  an ASP.NET __VIEWSTATE, serialized: the page hash, the state given (base64)
//	{% evalidation "name" 4 %}     an ASP.NET __EVENTVALIDATION for that many entries, serialized
//	{% fields "a b" %}             the words of a string, for alternatives that travel together
//	{% habits "\t" "a" "b" %}     to the next {% habits %}: another hand's indent unit, and a written as b
//
// An answer depends on its name and the seed alone, so every file that asks for a name gets the same
// answer: one decision per fact, kept everywhere. Without a seed c, pick and num give the first
// alternative and the low end, so tests and replays see the persona as written. Templates in the
// persona's layouts/ folder (page masters) can be used from every file. A file with no actions is
// read as written.
type Choices struct {
	table map[string][]string
	base  *template.Template
	salt  salt.S
}

// LoadChoices reads a persona folder's choices*.yaml files and layouts/, for the world o loads.
func LoadChoices(dir string, o Opts) (*Choices, error) {
	c := &Choices{table: map[string][]string{}, salt: o.Salt()}
	files, _ := filepath.Glob(filepath.Join(dir, "choices*.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var t map[string][]string
		if err := yaml.Unmarshal(b, &t); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for k, v := range t {
			if _, dup := c.table[k]; dup || len(v) == 0 {
				return nil, fmt.Errorf("%s: %q is listed twice or has no alternatives", f, k)
			}
			c.table[k] = v
		}
	}
	c.base = template.New("").Delims("{%", "%}").Funcs(template.FuncMap{
		"c": func(name string) (string, error) {
			v, ok := c.table[name]
			if !ok {
				return "", fmt.Errorf("no choice %q", name)
			}
			return v[c.index(name, len(v))], nil
		},
		"pick":        func(name string, v ...string) string { return v[c.index(name, len(v))] },
		"num":         func(name string, lo, hi int) int { return lo + c.index(name, hi-lo+1) },
		"rnd":         func(name, alphabet string, n int) string { return rnd(c.salt, name, alphabet, n) },
		"podhash":     func(name string) string { return podHash(rng(c.salt, "podhash\x00"+name)) },
		"viewstate":   func(name, state string) (string, error) { return viewstate(c.salt, name, state) },
		"evalidation": func(name string, n int) string { return evalidation(c.salt, name, n) },
		"fields":      strings.Fields,
		"habits":      habits,
		"phone":       func() string { return o.Phone },
		"telhref":     func() string { return telHref(o.Phone) },
	})
	layouts, _ := filepath.Glob(filepath.Join(dir, "layouts", "*"))
	for _, f := range layouts {
		b, err := os.ReadFile(f)
		if err == nil {
			_, err = c.base.New(f).Parse(string(b))
		}
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Choices) index(name string, n int) int {
	if !c.salt.Active() || n <= 1 {
		return 0
	}
	k := c.salt.Key("choice\x00" + name)
	return int(binary.BigEndian.Uint64(k[:]) % uint64(n))
}

// Expand runs a file's actions. Web files then take this deployment's code style (choices indent:
// what replaces each four spaces of indentation, and css_compact: "yes" puts each rule on one line).
func (c *Choices) Expand(name string, b []byte) ([]byte, error) {
	if c == nil || !bytes.Contains(b, []byte("{%")) {
		return b, nil
	}
	t, err := c.base.Clone()
	if err == nil {
		t, err = t.New(name).Parse(string(b))
	}
	var out bytes.Buffer
	if err == nil {
		err = t.Execute(&out, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	ext := filepath.Ext(name)
	if ext != ".html" && ext != ".css" && ext != ".js" {
		return out.Bytes(), nil
	}
	unit := "    "
	if v := c.table["indent"]; v != nil {
		unit = v[c.index("indent", len(v))]
	}
	parts := strings.Split(out.String(), "\x00") // odd parts are habits marks
	var sb strings.Builder
	for i := 0; i < len(parts); i += 2 {
		seg, u := parts[i], unit
		if i > 0 && strings.HasPrefix(parts[i-1], "=") {
			r := strings.Split(parts[i-1][1:], "\x01")
			u = r[0]
			if len(r)%2 == 1 {
				seg = strings.NewReplacer(r[1:]...).Replace(seg)
			}
		}
		sb.WriteString(indent4.ReplaceAllStringFunc(seg, func(m string) string { return strings.Repeat(u, len(m)/4) }))
	}
	s := sb.String()
	if v := c.table["css_compact"]; ext == ".css" && v != nil && v[c.index("css_compact", len(v))] == "yes" {
		s = cssRule.ReplaceAllStringFunc(s, func(m string) string {
			return "{ " + strings.Join(strings.Fields(cssRule.FindStringSubmatch(m)[1]), " ") + " }"
		})
	}
	return []byte(s), nil
}

var (
	indent4 = regexp.MustCompile(`(?m)^(    )+`)
	cssRule = regexp.MustCompile(`\{\s*([^{}]*?)\s*\}`)
)

// habits marks where text another hand wrote starts (its indent unit, then pairs of spellings it
// uses: "<strong>", "<b>") and, with no arguments, where the deployment's own style resumes.
func habits(v ...string) string {
	if len(v) == 0 {
		return "\x00\x00"
	}
	return "\x00=" + strings.Join(v, "\x01") + "\x00"
}

func rng(s salt.S, purpose string) *mrand.Rand { return mrand.New(mrand.NewChaCha8(s.Key(purpose))) }

var alphabets = map[string]string{"digit": "0123456789", "hex": "0123456789abcdef", "HEX": "0123456789ABCDEF",
	"upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "lower": "abcdefghijklmnopqrstuvwxyz", "alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}

// rnd is n characters for name; seeded or not it is random-looking, and stable.
func rnd(s salt.S, name, alphabet string, n int) string {
	if a, ok := alphabets[alphabet]; ok {
		alphabet = a
	}
	r, b := rng(s, "rnd\x00"+name), make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// viewstate is ObjectStateFormatter's output for a page with no other state than given, base64: the
// version marker and Pair(Pair(page hash, ...state), ...). It has no MAC: the server protects it for
// each session under the machine key that session's web.config shows (core's signState). The same
// page has the same hash on every request, as on a real server.
func viewstate(s salt.S, name, state string) (string, error) {
	r := rng(s, "viewstate\x00"+name)
	h := strconv.Itoa(int(int32(r.Uint32())))
	if state == "" {
		state = "ZGQ=" // "dd": no child state, no control state
	}
	st, err := base64.StdEncoding.DecodeString(state)
	if err != nil {
		return "", fmt.Errorf("viewstate %q: %w", name, err)
	}
	b := append(append([]byte{0xff, 0x01, 0x0f, 0x0f, 0x05, byte(len(h))}, h...), st...)
	return base64.StdEncoding.EncodeToString(b), nil
}

// evalidation is an __EVENTVALIDATION for n entries (the page and its postback controls), base64:
// an EventValidationStore of n 16-byte hashes, with no MAC (as viewstate).
// shortcut: entry bytes are random, not the real per-control hashes; fine until someone decodes them against a page.
func evalidation(s salt.S, name string, n int) string {
	r := rng(s, "evalidation\x00"+name)
	b := append([]byte{0xff, 0x01, 0x1d, 0x00, byte(n)}, seedBytes(r, 16*n)...)
	return base64.StdEncoding.EncodeToString(b)
}

func seedBytes(r *mrand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; i += 8 {
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], r.Uint64())
		copy(b[i:], w[:])
	}
	return b
}

// telHref turns the operator's number as written ("020 7123 4567") into its tel: form (+442071234567).
// shortcut: a leading 0 is read as a UK trunk prefix, pass -phone in +CC form for other countries.
func telHref(phone string) string {
	d := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r == '+' {
			return r
		}
		return -1
	}, phone)
	if strings.HasPrefix(d, "0") && !strings.HasPrefix(d, "00") {
		return "+44" + d[1:]
	}
	return d
}
