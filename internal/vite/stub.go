package vite

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

const (
	browserExternal = "__vite-browser-external:"
	optionalPeerDep = "__vite-optional-peer-dep:"
)

// stub is what resolvePlugin's load hook returns for a virtual id in Vite 7.3.7 (dev): the id's
// text interpolated into a template literal, which is the vulnerability.
func stub(id string) (string, bool) {
	if s, ok := strings.CutPrefix(id, browserExternal); ok {
		return "  export default new Proxy({}, {\n    get(_, key) {\n      throw new Error(" + externalMsg(s) + ")\n    }\n  })", true
	}
	if s, ok := strings.CutPrefix(id, optionalPeerDep); ok {
		parts := strings.Split(s, ":") // id.split(":"): a payload cannot hold ':'
		peer, parent := "undefined", "undefined"
		if len(parts) > 0 {
			peer = parts[0]
		}
		if len(parts) > 1 {
			parent = parts[1]
		}
		return "export default {};throw new Error(`Could not resolve \"" + peer + "\" imported by \"" + parent + "\". Is it installed?`)", true
	}
	return "", false
}

func externalMsg(s string) string {
	return "`Module \"" + s + "\" has been externalized for browser compatibility. Cannot access \"" + s + ".${key}\" in client code.  See https://vite.dev/guide/troubleshooting.html#module-externalized-for-browser-compatibility for more details.`"
}

// esbuildStub is the stub of an id ending in one of esbuild's extensions as esbuild reprints it,
// with the source map: esbuild's for .ts and .mts, React's Babel's after it for .jsx and .tsx.
// shortcut: the map assumes a suffix on one line, and the peer-dependency stub keeps Vite's own map;
// a suffix's expressions are not reprinted as esbuild would (known differences in the replay test).
func esbuildStub(id, src string) (string, string) {
	s, ok := strings.CutPrefix(id, browserExternal)
	if !ok {
		return strings.Replace(strings.TrimRight(src, ")"), "};throw", "};\nthrow", 1) + ");\n", ""
	}
	msg := externalMsg(s)
	code := "export default new Proxy({}, {\n  get(_, key) {\n    throw new Error(" + msg + ");\n  }\n});\n"
	l := len(u16(msg[:strings.Index(msg, "${key}")+2])) // the backtick to key
	t := len(u16(msg)) - l - 3                          // key's } to the end of the literal
	jsx := !strings.HasSuffix(cleanURL(id), "ts")
	n := func(i int) int { // a name's index, for Babel's map
		if jsx {
			return i
		}
		return -1
	}
	lines := [][][5]int{ // generated column, source line, source column, name (-1: none)
		{{0, 0, 2, -1}, {15, 0, 17, -1}, {19, 0, 21, n(0)}, {25, 0, 27, -1}, {26, 0, 28, -1}, {29, 0, 31, -1}},
		{{0, 0, 31, -1}, {2, 1, 4, n(1)}, {6, 1, 8, n(2)}, {9, 1, 11, n(3)}, {14, 1, 16, -1}},
		{{0, 2, 6, -1}, {10, 2, 12, -1}, {14, 2, 16, n(4)}, {20, 2, 22, -1}, {20 + l, 2, 22 + l, n(3)}, {23 + l, 2, 25 + l, -1}, {23 + l + t, 2, 25 + l + t, -1}},
		{{0, 2, 25 + l + t, -1}, {2, 3, 4, -1}},
		{{0, 4, 2, -1}, {1, 4, 3, -1}},
	}
	m := encodeMappings(lines)
	if jsx {
		m = `{"version":3,"mappings":"` + m + `","names":["Proxy","get","_","key","Error"],"ignoreList":[],"sources":[` + jsonStr(id) + `],"sourcesContent":[` + jsonStr(src) + `],"file":` + jsonStr(id) + `}`
	} else {
		m = `{"version":3,"sources":[` + jsonStr(id) + `],"sourcesContent":[` + jsonStr(src) + `],"mappings":"` + m + `;","names":[]}`
	}
	return code, mapPrefix + base64.StdEncoding.EncodeToString([]byte(m))
}

// encodeMappings is a source map's mappings from absolute segments (one source).
func encodeMappings(lines [][][5]int) string {
	var b strings.Builder
	sl, sc, nm := 0, 0, 0
	for i, segs := range lines {
		if i > 0 {
			b.WriteByte(';')
		}
		gc := 0
		for j, g := range segs {
			if j > 0 {
				b.WriteByte(',')
			}
			vlq(&b, g[0]-gc)
			vlq(&b, 0)
			vlq(&b, g[1]-sl)
			vlq(&b, g[2]-sc)
			gc, sl, sc = g[0], g[1], g[2]
			if g[3] >= 0 {
				vlq(&b, g[3]-nm)
				nm = g[3]
			}
		}
	}
	return b.String()
}

// decodeURI is JavaScript's decodeURI: escapes of reserved characters (# $ & + , / : ; = ? @)
// stay as they are; a malformed escape or invalid UTF-8 is an error (URIError).
func decodeURI(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '%' {
			b.WriteByte(s[i])
			i++
			continue
		}
		v, ok := hexByte(s, i)
		if !ok {
			return "", false
		}
		if v < 0x80 {
			if strings.IndexByte("#$&+,/:;=?@", v) >= 0 {
				b.WriteString(s[i : i+3])
			} else {
				b.WriteByte(v)
			}
			i += 3
			continue
		}
		n := 0
		switch {
		case v&0xe0 == 0xc0:
			n = 2
		case v&0xf0 == 0xe0:
			n = 3
		case v&0xf8 == 0xf0:
			n = 4
		default:
			return "", false
		}
		seq := []byte{v}
		for k := 1; k < n; k++ {
			c, ok := hexByte(s, i+3*k)
			if !ok || c&0xc0 != 0x80 {
				return "", false
			}
			seq = append(seq, c)
		}
		if r, _ := utf8.DecodeRune(seq); r == utf8.RuneError {
			return "", false
		}
		b.Write(seq)
		i += 3 * n
	}
	return b.String(), true
}

func hexByte(s string, i int) (byte, bool) {
	if i+3 > len(s) || s[i] != '%' {
		return 0, false
	}
	h := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	a, ok1 := h(s[i+1])
	c, ok2 := h(s[i+2])
	return a<<4 | c, ok1 && ok2
}
