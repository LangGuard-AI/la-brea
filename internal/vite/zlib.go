package vite

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"

	"labrea/internal/shell"
)

// IsDecoded says a call's argument is the text a payload inflated with zlib (inflateRawSync and
// the rest): the next stage it carries compressed. It ran nothing.
func IsDecoded(api string) bool { return strings.HasPrefix(api, "zlib.") }

// zlib is Node's zlib module, as far as payloads use it: its sync calls. Inflate and gunzip use
// Go's decoders (nothing runs) and make at most maxDecoded bytes; deflate and gzip make such data.
func (ev *evaluator) zlib() value {
	o := hostObj(nodeZlib)
	for _, d := range [][2]string{{"inflateRawSync", "raw"}, {"inflateSync", "zlib"}, {"gunzipSync", "gzip"}, {"unzipSync", "auto"}} {
		name, kind := d[0], d[1]
		o.set(name, native(name, func(_ value, args []value) (value, error) { return ev.inflate(name, kind, args) }))
	}
	for _, d := range [][2]string{{"deflateRawSync", "raw"}, {"deflateSync", "zlib"}, {"gzipSync", "gzip"}} {
		name, kind := d[0], d[1]
		o.set(name, native(name, func(_ value, args []value) (value, error) { return ev.deflate(kind, args) }))
	}
	return objv(o)
}

// zlibInput is a zlib call's data: a Buffer, or a string as UTF-8.
func zlibInput(args []value) ([]byte, error) {
	var a value
	if len(args) > 0 {
		a = args[0]
	}
	switch a.k {
	case vBuf:
		return a.buf, nil
	case vStr:
		return []byte(a.s), nil
	}
	return nil, throwf(`TypeError [ERR_INVALID_ARG_TYPE]: The "buffer" argument must be of type string or an instance of Buffer, TypedArray, DataView, or ArrayBuffer. Received ` + received(a))
}

// inflate is zlib.inflateRawSync and the rest (kind raw, zlib, gzip, or auto for unzipSync). The
// text it makes is recorded (IsDecoded), also the part before a fault. The work is a step for each
// KiB in and out.
func (ev *evaluator) inflate(name, kind string, args []value) (value, error) {
	in, err := zlibInput(args)
	if err != nil {
		return undef, err
	}
	if kind == "auto" { // Node's unzip finds gzip by its magic, else reads zlib: raw deflate is a header error
		kind = "zlib"
		if len(in) >= 2 && in[0] == 0x1f && in[1] == 0x8b {
			kind = "gzip"
		}
	}
	out, err := shell.Inflate(in, kind, maxDecoded)
	ev.steps += (len(in) + len(out)) >> 10
	if rerr := ev.record("zlib."+name, toValid(string(out)), errExit(err)); rerr != nil {
		return undef, rerr
	}
	switch {
	case errors.Is(err, shell.ErrInflateLong):
		return undef, unsupported("too long")
	case err != nil:
		return undef, throwf(zlibMessage(err))
	case ev.steps > maxSteps:
		return undef, unsupported("too long")
	}
	return value{k: vBuf, buf: out}, nil
}

// zlibMessage is the error Node's zlib throws for a decoder's fault.
func zlibMessage(err error) string {
	var corrupt flate.CorruptInputError
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "Error: unexpected end of file"
	case errors.Is(err, zlib.ErrHeader), errors.Is(err, gzip.ErrHeader):
		return "Error: incorrect header check"
	case errors.Is(err, zlib.ErrChecksum), errors.Is(err, gzip.ErrChecksum):
		return "Error: incorrect data check"
	case errors.Is(err, zlib.ErrDictionary):
		return "Error: Missing dictionary"
	case errors.As(err, &corrupt):
		return "Error: invalid block type" // shortcut: zlib names the exact fault, Go only where it is
	}
	return "Error: " + err.Error()
}

// deflate is zlib.deflateRawSync, deflateSync and gzipSync, a step for each KiB in and out.
// shortcut: Go's compressor; its bytes differ from zlib's, and inflate to the same data.
func (ev *evaluator) deflate(kind string, args []value) (value, error) {
	in, err := zlibInput(args)
	if err != nil {
		return undef, err
	}
	var b bytes.Buffer
	var w io.WriteCloser
	switch kind {
	case "zlib":
		w = zlib.NewWriter(&b)
	case "gzip":
		w = gzip.NewWriter(&b)
	default:
		w, _ = flate.NewWriter(&b, flate.DefaultCompression)
	}
	w.Write(in)
	w.Close()
	if ev.steps += (len(in) + b.Len()) >> 10; ev.steps > maxSteps {
		return undef, unsupported("too long")
	}
	return value{k: vBuf, buf: b.Bytes()}, nil
}
