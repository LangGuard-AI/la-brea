package shell

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Limits on DecodeLayers.
const (
	layerMin  = 16       // characters of an encoded run worth decoding
	layerMax  = 64 << 10 // bytes of one decoded layer
	layersMax = 16       // layers kept
)

// DecodeLayers returns the text written inside text as base64 (either alphabet) or hex that
// decodes to printable text, and the text inside that, up to depth levels: the commands and code
// a payload carries encoded (Buffer.from('...','base64'), atob, echo ... | base64 -d, PowerShell's
// -EncodedCommand, whose base64 holds UTF-16LE). Results
// that are not text (hashes, keys) are dropped. At most layersMax layers of layerMax bytes each.
func DecodeLayers(text string, depth int) []string {
	var out []string
	var walk func(s string, d int)
	walk = func(s string, d int) {
		for _, run := range encodedRuns(s) {
			if len(out) >= layersMax {
				return
			}
			dec, ok := decodeRun(run)
			if !ok || slices.Contains(out, dec) {
				continue
			}
			out = append(out, dec)
			if d > 1 {
				walk(dec, d-1)
			}
		}
	}
	if depth > 0 {
		walk(text, depth)
	}
	return out
}

func b64Char(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

// encodedRuns are the runs of base64 characters, with their = padding, at least layerMin long.
func encodedRuns(s string) []string {
	var runs []string
	for i := 0; i < len(s); {
		if !b64Char(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && b64Char(s[j]) {
			j++
		}
		k := j
		for k < len(s) && k-j < 2 && s[k] == '=' {
			k++
		}
		if j-i >= layerMin && j-i <= 2*layerMax {
			runs = append(runs, s[i:k])
		}
		i = k
	}
	return runs
}

// decodeRun decodes a run as hex (hex digits are base64 digits too), else as base64.
func decodeRun(run string) (string, bool) {
	body := strings.TrimRight(run, "=")
	if len(body)%2 == 0 && strings.Trim(body, "0123456789abcdefABCDEF") == "" {
		if b, err := hex.DecodeString(body); err == nil && text(b) {
			return string(b), true
		}
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(body, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(body)
	if err != nil {
		return "", false
	}
	if text(b) {
		return string(b), true
	}
	return utf16LE(b)
}

// utf16LE decodes b as UTF-16LE text, as PowerShell's -EncodedCommand carries a command. The text
// must be mostly ASCII: at most one code unit in 20 has a high byte, so binary is no layer.
func utf16LE(b []byte) (string, bool) {
	if len(b)%2 != 0 || len(b) < 16 {
		return "", false
	}
	u, high := make([]uint16, len(b)/2), 0
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		if b[2*i+1] != 0 {
			high++
		}
	}
	s := string(utf16.Decode(u))
	return s, high*20 <= len(u) && text([]byte(s))
}

// text is at least 8 bytes of valid UTF-8, at most one character in 20 neither printable nor
// whitespace.
func text(b []byte) bool {
	if len(b) < 8 || len(b) > layerMax || !utf8.Valid(b) {
		return false
	}
	bad, n := 0, 0
	for _, r := range string(b) {
		n++
		if !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			bad++
		}
	}
	return bad*20 <= n
}
