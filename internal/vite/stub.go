package vite

import (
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
		return "  export default new Proxy({}, {\n    get(_, key) {\n      throw new Error(`Module \"" + s + "\" has been externalized for browser compatibility. Cannot access \"" + s + ".${key}\" in client code.  See https://vite.dev/guide/troubleshooting.html#module-externalized-for-browser-compatibility for more details.`)\n    }\n  })", true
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
