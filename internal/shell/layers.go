package shell

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Limits on DecodeLayers.
const (
	layerMin  = 16       // characters of an encoded run worth decoding
	layerMax  = 64 << 10 // bytes of one decoded layer
	layersMax = 16       // layers kept
	// bytes all the inflates of one budget make: many runs that inflate to binary (a deflate bomb
	// of zeros in each) cost no more than four layers
	inflateBudget = 4 * layerMax
	// what each inflate try costs at least: a try that fails at once makes nothing, but allocates a
	// decompressor (a 32 KiB window and its tables), so one budget makes at most 64 tries
	inflateTry = 4 << 10
)

// LayerBudget is what the inflates of DecodeLayersIn calls may still cost, in bytes made, each try
// costing inflateTry at least. A caller that reads several texts of one request shares one.
type LayerBudget int

// NewLayerBudget is a full budget: inflateBudget.
func NewLayerBudget() *LayerBudget {
	b := LayerBudget(inflateBudget)
	return &b
}

// DecodeLayers returns the text written inside text as base64 (either alphabet) or hex that
// decodes to printable text, and the text inside that, up to depth levels: the commands and code
// a payload carries encoded (Buffer.from('...','base64'), atob, echo ... | base64 -d, PowerShell's
// -EncodedCommand, whose base64 holds UTF-16LE, and a stage deflated before its base64, as
// zlib.inflateRawSync reads it). Results that are not text (hashes, keys) are dropped. At most
// layersMax layers of layerMax bytes each, with a budget of its own.
func DecodeLayers(text string, depth int) []string {
	return DecodeLayersIn(text, depth, NewLayerBudget(), false)
}

// DecodeLayersIn is DecodeLayers with the inflates charged to budget. With whole, a stream cut
// short gives no layer, as Node's zlib refuses it: in a text nothing cut, such a stream is a chunk
// of an upload not yet whole.
func DecodeLayersIn(text string, depth int, budget *LayerBudget, whole bool) []string {
	var out []string
	var walk func(s string, d int)
	walk = func(s string, d int) {
		for _, run := range encodedRuns(s) {
			if len(out) >= layersMax {
				return
			}
			dec, ok := decodeRun(run, budget, whole)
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

// decodeRun decodes a run as hex (hex digits are base64 digits too), else as base64: text, UTF-16LE
// text, or a raw deflate, zlib or gzip stream of text (a whole one only, with whole). budget is what
// inflates may still cost.
func decodeRun(run string, budget *LayerBudget, whole bool) (string, bool) {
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
	if s, ok := utf16LE(b); ok {
		return s, true
	}
	if *budget <= 0 || !maybeDeflate(b) {
		return "", false
	}
	inflateTries.Add(1)
	s, ok, n := inflatedText(b, min(layerMax, int(*budget)), whole)
	*budget -= LayerBudget(max(n, inflateTry))
	return s, ok
}

// maybeDeflate says b may start a gzip, zlib or raw deflate stream. It reads at most 5 bytes and
// allocates nothing: a raw stream's first block cannot have the reserved type 3, and a stored first
// block's LEN and NLEN must agree (12 zero bytes, a run of 16 A's, fail that).
func maybeDeflate(b []byte) bool {
	switch {
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return true
	case len(b) >= 2 && b[0]&0x0f == 8 && b[0]>>4 <= 7 && (uint16(b[0])<<8|uint16(b[1]))%31 == 0:
		return true // a zlib header (InflateAny tries it as raw too)
	case len(b) == 0:
		return false
	}
	switch b[0] >> 1 & 3 {
	case 3:
		return false
	case 0:
		return len(b) >= 5 && uint16(b[1])|uint16(b[2])<<8 == ^(uint16(b[3])|uint16(b[4])<<8)
	}
	return true
}

// inflateTries counts the inflates decodeRun tries (tests read it).
var inflateTries atomic.Int64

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
