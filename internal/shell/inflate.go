package shell

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"unicode/utf8"
)

// ErrInflateLong says a compressed stream holds more than the caller's bound: the output is cut
// at the bound.
var ErrInflateLong = errors.New("inflated data past its bound")

// Inflate decodes b as a compressed stream of kind raw (deflate), zlib or gzip, with Go's own
// decoders: nothing runs. It keeps at most max bytes of output; past that it answers the first max
// bytes and ErrInflateLong. A stream cut short answers what came before the cut and
// io.ErrUnexpectedEOF.
func Inflate(b []byte, kind string, max int) ([]byte, error) {
	var r io.Reader
	var err error
	src := bytes.NewReader(b)
	switch kind {
	case "zlib":
		var zr io.ReadCloser
		if zr, err = zlib.NewReader(src); err != nil {
			return nil, eof(err)
		}
		defer zr.Close()
		r = zr
	case "gzip":
		var gr *gzip.Reader
		if gr, err = gzip.NewReader(src); err != nil {
			return nil, eof(err)
		}
		defer gr.Close()
		r = gr
	default:
		fr := flate.NewReader(src)
		defer fr.Close()
		r = fr
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if len(out) > max {
		return out[:max], ErrInflateLong
	}
	return out, eof(err)
}

// eof makes an end of data inside a stream (or before its header) io.ErrUnexpectedEOF.
func eof(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// InflateAny is Inflate with the kind found from b's first bytes: gzip's magic, a zlib header,
// else raw deflate.
func InflateAny(b []byte, max int) ([]byte, error) {
	kind := "raw"
	switch {
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		kind = "gzip"
	case len(b) >= 2 && b[0]&0x0f == 8 && b[0]>>4 <= 7 && (uint16(b[0])<<8|uint16(b[1]))%31 == 0:
		kind = "zlib"
	}
	out, err := Inflate(b, kind, max)
	if kind == "zlib" && err != nil && len(out) == 0 { // a raw stream can start with what looks like a zlib header
		return Inflate(b, "raw", max)
	}
	return out, err
}

// InflatedText is b as a deflate, zlib or gzip stream that holds text, its first layerMax bytes at
// most: a payload that carries its next stage compressed (zlib.inflateRawSync). A stream cut short
// gives the text before the cut, unless whole: an upload in chunks that is not whole yet gives
// nothing.
func InflatedText(b []byte, whole bool) (string, bool) {
	s, ok, _ := inflatedText(b, layerMax, whole)
	return s, ok
}

// inflatedText is InflatedText with at most max bytes out; n is the bytes the inflate made.
func inflatedText(b []byte, max int, whole bool) (s string, ok bool, n int) {
	out, err := InflateAny(b, max)
	if err != nil && (whole || !errors.Is(err, io.ErrUnexpectedEOF)) && !errors.Is(err, ErrInflateLong) {
		return "", false, len(out)
	}
	n = len(out)
	out = wholeRunes(out)
	return string(out), text(out), n
}

// wholeRunes is b without a UTF-8 character that a cut split at its end.
func wholeRunes(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if c := b[len(b)-i]; c < 0x80 || utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}
