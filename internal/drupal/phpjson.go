package drupal

import (
	"strconv"
	"strings"
)

// jstr is a string as Drupal's serializer writes it: PHP's json_encode with JSON_HEX_TAG, APOS, AMP
// and QUOT, so < > & ' " are \u escapes, / is \/ and anything past ASCII is a \u escape.
func jstr(s string) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch r {
		case '<':
			b.WriteString(`\u003C`)
		case '>':
			b.WriteString(`\u003E`)
		case '&':
			b.WriteString(`\u0026`)
		case '\'':
			b.WriteString(`\u0027`)
		case '"':
			b.WriteString(`\u0022`)
		case '\\':
			b.WriteString(`\\`)
		case '/':
			b.WriteString(`\/`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r >= 0x20 && r < 0x80 {
				b.WriteRune(r)
				continue
			}
			var u [2]rune
			n := 1
			u[0] = r
			if r > 0xFFFF {
				r -= 0x10000
				u[0], u[1], n = 0xD800+(r>>10), 0xDC00+(r&0x3FF), 2
			}
			for _, x := range u[:n] {
				b.WriteString(`\u`)
				for s := 12; s >= 0; s -= 4 {
					b.WriteByte(hex[(x>>s)&15])
				}
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// obj writes a JSON object from ordered pairs whose values are already encoded.
func obj(kv ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(jstr(kv[i]))
		b.WriteByte(':')
		b.WriteString(kv[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

func arr(items []string) string { return "[" + strings.Join(items, ",") + "]" }

func href(u string) string { return obj("href", jstr(u)) }

func itoa(n int) string { return strconv.Itoa(n) }
