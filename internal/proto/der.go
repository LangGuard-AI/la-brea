// Package proto parses and builds the wire formats of the own-address listeners: SMB2, Kerberos,
// RDP (X.224 and CredSSP), NTLM and SPNEGO. Parse runs in the sandbox; builders and the crypto that
// checks issued secrets run in the core on fields Parse already extracted.
package proto

import (
	"errors"
	"time"
)

// tlv is one DER element.
type tlv struct {
	Tag  byte
	Body []byte
}

var errDER = errors.New("bad DER")

// readTLV reads one element from b; rest is what follows it. Only definite lengths up to 4 bytes.
func readTLV(b []byte) (t tlv, rest []byte, err error) {
	if len(b) < 2 {
		return t, nil, errDER
	}
	t.Tag = b[0]
	if t.Tag&0x1f == 0x1f {
		return t, nil, errDER // high tag numbers are not used by these protocols
	}
	n, i := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k {
			return t, nil, errDER
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		i += k
		if n < 0 {
			return t, nil, errDER
		}
	}
	if len(b)-i < n {
		return t, nil, errDER
	}
	return tlv{t.Tag, b[i : i+n]}, b[i+n:], nil
}

// children splits a constructed element's body into its elements.
func children(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 {
		t, rest, err := readTLV(b)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		b = rest
		if len(out) > 256 {
			return nil, errDER
		}
	}
	return out, nil
}

// field finds the context-tagged [n] element among a SEQUENCE's children and returns its inner element.
func field(kids []tlv, n int) (tlv, bool) {
	for _, k := range kids {
		if k.Tag == 0xa0|byte(n) {
			in, _, err := readTLV(k.Body)
			return in, err == nil
		}
	}
	return tlv{}, false
}

func derInt(t tlv) (int64, bool) {
	if t.Tag != 0x02 || len(t.Body) == 0 || len(t.Body) > 8 {
		return 0, false
	}
	v := int64(int8(t.Body[0]))
	for _, c := range t.Body[1:] {
		v = v<<8 | int64(c)
	}
	return v, true
}

// ---- writing ----

func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// der builds an element from a tag and the concatenation of parts.
func der(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := append([]byte{tag}, derLen(n)...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func seq(parts ...[]byte) []byte        { return der(0x30, parts...) }
func ctx(n int, parts ...[]byte) []byte { return der(0xa0|byte(n), parts...) }
func app(n int, parts ...[]byte) []byte { return der(0x60|byte(n), parts...) }
func octets(b []byte) []byte            { return der(0x04, b) }
func genStr(s string) []byte            { return der(0x1b, []byte(s)) }
func genTime(t time.Time) []byte        { return der(0x18, []byte(t.UTC().Format("20060102150405Z"))) }
func enumerated(v byte) []byte          { return der(0x0a, []byte{v}) }
func bitString(flags uint32) []byte {
	return der(0x03, []byte{0, byte(flags >> 24), byte(flags >> 16), byte(flags >> 8), byte(flags)})
}
func intDER(v int64) []byte {
	b := []byte{byte(v)}
	for x := v >> 8; !(x == 0 && b[0]&0x80 == 0) && !(x == -1 && b[0]&0x80 != 0); x >>= 8 {
		b = append([]byte{byte(x)}, b...)
	}
	return der(0x02, b)
}
