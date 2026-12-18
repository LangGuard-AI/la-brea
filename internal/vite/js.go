// Package vite emulates the Vite 7.3.7 dev server's transform pipeline for the requests an
// attacker controls: the __vite-browser-external: and __vite-optional-peer-dep: virtual modules
// (CVE-2026-140097), /@fs/ reads and the older Vite file-read CVEs. It reads what a payload
// asks for and answers as Vite would; nothing in a request is ever evaluated. Replies are
// shaped after lab recordings of Vite 7.3.7 (the vite-dev-server plug-in's recordings).
package vite

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// jsonStr is JSON.stringify of a string: only ", \ and control characters are escaped.
func jsonStr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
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
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// u16 is s as a JavaScript string: UTF-16 code units, which JS lengths and columns count.
func u16(s string) []uint16 { return utf16.Encode([]rune(s)) }

func str16(u []uint16) string { return string(utf16.Decode(u)) }

// wordChar is magic-string's /\w/.
func wordChar(c uint16) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

const b64vlq = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func vlq(b *strings.Builder, n int) {
	v := n << 1
	if n < 0 {
		v = -n<<1 | 1
	}
	for {
		d := v & 31
		v >>= 5
		if v > 0 {
			d |= 32
		}
		b.WriteByte(b64vlq[d])
		if v == 0 {
			return
		}
	}
}

// boundaryMappings is magic-string's generateMap({hires: "boundary"}) for unedited code: a
// segment at every non-word character and at the start of every word.
func boundaryMappings(code string) string {
	var b strings.Builder
	line, prevLine, prevCol := 0, 0, 0
	col, segs, inWord := 0, 0, false
	for _, c := range u16(code) {
		if c == '\n' {
			b.WriteByte(';')
			line, col, segs, inWord = line+1, 0, 0, false
			continue
		}
		if !wordChar(c) || !inWord {
			if segs > 0 {
				b.WriteByte(',')
			}
			prevGen := 0
			if segs > 0 {
				prevGen = prevCol // identity: the generated column is the source column
				if line != prevLine {
					prevGen = 0
				}
			}
			vlq(&b, col-prevGen)
			vlq(&b, 0)
			vlq(&b, line-prevLine)
			vlq(&b, col-prevCol)
			prevLine, prevCol = line, col
			segs++
		}
		inWord = wordChar(c)
		col++
	}
	return b.String()
}

// withMap appends Vite's inline source map: the identity map of code, named source.
func withMap(code, source string) string {
	m := `{"version":3,"sources":[` + jsonStr(source) + `],"sourcesContent":[` + jsonStr(code) + `],"names":[],"mappings":"` + boundaryMappings(code) + `"}`
	return code + "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(m))
}

// ETag is the etag package's weak tag of code as Vite computes it for transformed modules and HTML.
func ETag(code string) string {
	sum := sha1.Sum([]byte(code))
	return `W/"` + strconv.FormatInt(int64(len(code)), 16) + "-" + base64.StdEncoding.EncodeToString(sum[:])[:27] + `"`
}

// codeFrame is Vite's generateCodeFrame(source, start) for a single position.
func codeFrame(source string, start int) string {
	const maxLen, ell, rng = 120, "...", 2
	lines := splitLines(source)
	end := start
	if n := len(u16(source)); end > n {
		end = n
	}
	lastLine := lineOf(source, start) + rng
	width := max(3, len(strconv.Itoa(lastLine))+1)
	count := 0
	var res []string
	for i := 0; i < len(lines); i++ {
		count += len(lines[i])
		if count < start {
			count++
			continue
		}
		for j := i - rng; j <= i+rng || end > count; j++ {
			if j < 0 || j >= len(lines) {
				continue
			}
			ln := strconv.Itoa(j + 1)
			ll := len(lines[j])
			pad := max(start-(count-ll), 0)
			ul := max(1, end-start)
			if end > count {
				ul = max(1, ll-pad)
			}
			disp, upad := lines[j], pad
			if ll > maxLen {
				si := 0
				if j == i {
					if ul > maxLen {
						si = pad
					} else {
						si = max(0, pad+ul/2-maxLen/2)
					}
					upad = max(0, pad-si)
					if si > 0 {
						upad += 3
					}
				}
				pre, suf := "", ""
				if si > 0 {
					pre = ell
				}
				if ll-si > maxLen {
					suf = ell
				}
				n := maxLen - len(pre) - len(suf)
				disp = append(append(u16(pre), disp[si:min(si+n, ll)]...), u16(suf)...)
			}
			res = append(res, ln+strings.Repeat(" ", width-len(ln))+"|  "+str16(disp))
			if j == i {
				res = append(res, strings.Repeat(" ", width)+"|  "+strings.Repeat(" ", upad)+strings.Repeat("^", min(ul, maxLen)))
			} else if j > i {
				if end > count {
					n := max(min(end-count, ll), 1)
					res = append(res, strings.Repeat(" ", width)+"|  "+strings.Repeat("^", min(n, maxLen)))
				}
				count += ll + 1
			}
		}
		break
	}
	return strings.Join(res, "\n")
}

// splitLines is source.split(/\r?\n/) in UTF-16 units.
func splitLines(source string) [][]uint16 {
	var out [][]uint16
	for _, l := range strings.Split(source, "\n") {
		out = append(out, u16(strings.TrimSuffix(l, "\r")))
	}
	return out
}

// lineOf and colOf are Vite's numberToPos: 1-based line, 0-based UTF-16 column.
func lineOf(source string, off int) int {
	l, _ := pos(source, off)
	return l
}

func pos(source string, off int) (line, col int) {
	u := u16(source)
	off = min(off, len(u))
	lines := splitLines(str16(u[:off]))
	return len(lines), len(lines[len(lines)-1])
}

// toValid is what Buffer#toString("utf8") makes of bytes: invalid sequences become U+FFFD.
func toValid(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}
