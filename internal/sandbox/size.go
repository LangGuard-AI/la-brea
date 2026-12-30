package sandbox

import (
	"encoding"
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// jsonSize is the length of v as JSON with no HTML escaping, as Line encodes it, counted no further
// than limit: past it the result is only known to be over limit. It walks v without building
// anything, so Line can refuse a request too long to send before it encodes it. It is exact for
// the types requests use (strings with their escapes, numbers, []byte as base64, maps, slices and
// structs with their json tags); a field encoding/json drops as a name clash of embedded structs
// is still counted, so the result is never less than the real length. A value with its own
// MarshalJSON or MarshalText is sized by calling it, so it runs again when the line is built.
func jsonSize(v any, limit int) int {
	s := sizer{limit: limit}
	s.value(reflect.ValueOf(v), 0)
	return s.n
}

type sizer struct{ n, limit int }

// maxDepth is how deep jsonSize follows values: encoding/json refuses a cycle, and no request nests
// this deep, so a deeper value counts as over the limit.
const maxDepth = 1000

var (
	marshalerType     = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	rawMessageType    = reflect.TypeFor[json.RawMessage]()
)

func (s *sizer) value(v reflect.Value, depth int) {
	if s.n > s.limit {
		return
	}
	if depth > maxDepth {
		s.n = s.limit + 1
		return
	}
	if !v.IsValid() {
		s.n += 4 // null
		return
	}
	t := v.Type()
	switch {
	case t.Kind() != reflect.Pointer && v.CanAddr() && reflect.PointerTo(t).Implements(marshalerType): // as encoding/json, first
		if b, err := v.Addr().Interface().(json.Marshaler).MarshalJSON(); err == nil {
			s.n += len(b)
		}
		return
	case t.Kind() != reflect.Pointer && v.CanAddr() && !t.Implements(marshalerType) && reflect.PointerTo(t).Implements(textMarshalerType):
		if b, err := v.Addr().Interface().(encoding.TextMarshaler).MarshalText(); err == nil {
			s.n += quotedLen(string(b))
		}
		return
	case t == rawMessageType:
		if v.IsNil() {
			s.n += 4
		} else {
			s.n += v.Len() // compacted as it is copied: never longer
		}
		return
	case t.Implements(marshalerType) && v.CanInterface():
		if v.Kind() == reflect.Pointer && v.IsNil() {
			s.n += 4
			return
		}
		b, err := v.Interface().(json.Marshaler).MarshalJSON()
		if err == nil {
			s.n += len(b)
		}
		return
	case t.Implements(textMarshalerType) && v.CanInterface():
		if v.Kind() == reflect.Pointer && v.IsNil() {
			s.n += 4
			return
		}
		b, err := v.Interface().(encoding.TextMarshaler).MarshalText()
		if err == nil {
			s.n += quotedLen(string(b))
		}
		return
	}
	var num [64]byte
	switch v.Kind() {
	case reflect.Bool:
		if v.Bool() {
			s.n += 4
		} else {
			s.n += 5
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		s.n += len(strconv.AppendInt(num[:0], v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		s.n += len(strconv.AppendUint(num[:0], v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		s.n += floatLen(v.Float(), t.Bits())
	case reflect.String:
		s.n += quotedLen(v.String())
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			s.n += 4
			return
		}
		s.value(v.Elem(), depth+1)
	case reflect.Map:
		if v.IsNil() {
			s.n += 4
			return
		}
		s.n += 1 + max(v.Len(), 1) // the braces and the commas
		for it := v.MapRange(); it.Next() && s.n <= s.limit; {
			s.key(it.Key())
			s.n++ // the colon
			s.value(it.Value(), depth+1)
		}
	case reflect.Slice:
		if v.IsNil() {
			s.n += 4
			return
		}
		if et := t.Elem(); et.Kind() == reflect.Uint8 && !et.Implements(marshalerType) && !et.Implements(textMarshalerType) &&
			!reflect.PointerTo(et).Implements(marshalerType) && !reflect.PointerTo(et).Implements(textMarshalerType) {
			s.n += 2 + base64.StdEncoding.EncodedLen(v.Len())
			return
		}
		fallthrough
	case reflect.Array:
		s.n += 1 + max(v.Len(), 1) // the brackets and the commas
		for i := 0; i < v.Len() && s.n <= s.limit; i++ {
			s.value(v.Index(i), depth+1)
		}
	case reflect.Struct:
		s.n++ // the opening brace
		first := true
		for _, f := range fieldsOf(t) {
			fv, err := v.FieldByIndexErr(f.index)
			if err != nil { // a nil embedded pointer: its fields are left out
				continue
			}
			if f.omitEmpty && empty(fv) || f.omitZero && fv.IsZero() {
				continue
			}
			if !first {
				s.n++ // the comma
			}
			first = false
			s.n += len(f.name) + 3 // "name":
			if f.quoted && fv.Kind() != reflect.String {
				s.n += 2
			} else if f.quoted {
				s.n += quotedLen(fv.String()) // quoted twice: at most twice the length
			}
			s.value(fv, depth+1)
			if s.n > s.limit {
				return
			}
		}
		s.n++ // the closing brace
	default: // a func, a channel or a complex number: encoding/json refuses it, and Line then fails
	}
}

// key sizes a map key as encoding/json writes it: always a quoted string.
func (s *sizer) key(k reflect.Value) {
	if k.Kind() == reflect.String {
		s.n += quotedLen(k.String())
		return
	}
	if k.Type().Implements(textMarshalerType) && k.CanInterface() {
		if b, err := k.Interface().(encoding.TextMarshaler).MarshalText(); err == nil {
			s.n += quotedLen(string(b))
		}
		return
	}
	var num [32]byte
	switch k.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		s.n += 2 + len(strconv.AppendInt(num[:0], k.Int(), 10))
	default:
		s.n += 2 + len(strconv.AppendUint(num[:0], k.Uint(), 10))
	}
}

// quotedLen is the length of s as a JSON string with no HTML escaping, as encoding/json writes it:
// a control character takes 6 bytes (\b, \f, \n, \r and \t take 2), as do U+2028 and U+2029 and a
// byte that is not UTF-8 (the escape \ufffd). shortcut: with GOEXPERIMENT=jsonv2, encoding/json
// writes that byte as U+FFFD itself (3 bytes), so the size is 3 more than the line per such byte.
func quotedLen(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c >= 0x20 && c != '"' && c != '\\':
				n++
			case c == '"', c == '\\', c == '\b', c == '\f', c == '\n', c == '\r', c == '\t':
				n += 2
			default:
				n += 6
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// floatLen is the length of f as encoding/json writes it.
func floatLen(f float64, bits int) int {
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return 0 // refused
	}
	format := byte('f')
	if abs := math.Abs(f); abs != 0 && (bits == 64 && (abs < 1e-6 || abs >= 1e21) || bits == 32 && (float32(abs) < 1e-6 || float32(abs) >= 1e21)) {
		format = 'e'
	}
	var b [64]byte
	out := strconv.AppendFloat(b[:0], f, format, -1, bits)
	if n := len(out); format == 'e' && n >= 4 && out[n-4] == 'e' && out[n-3] == '-' && out[n-2] == '0' {
		return n - 1 // e-09 is written e-9
	}
	return len(out)
}

// empty is encoding/json's test for omitempty.
func empty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Interface, reflect.Pointer:
		return v.IsZero()
	}
	return false
}

type field struct {
	name                        string
	index                       []int
	omitEmpty, omitZero, quoted bool
}

var fieldCache sync.Map // reflect.Type -> []field

// fieldsOf lists the fields encoding/json writes for struct type t: exported ones not tagged "-",
// with the fields of embedded structs in their place.
func fieldsOf(t reflect.Type) []field {
	if f, ok := fieldCache.Load(t); ok {
		return f.([]field)
	}
	var out []field
	var walk func(t reflect.Type, index []int, depth int)
	walk = func(t reflect.Type, index []int, depth int) {
		for i := range t.NumField() {
			sf := t.Field(i)
			tag := sf.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, opts, _ := strings.Cut(tag, ",")
			idx := append(append([]int(nil), index...), i)
			if sf.Anonymous && name == "" {
				ft := sf.Type
				if ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct && depth < 16 {
					walk(ft, idx, depth+1)
					continue
				}
			}
			if !sf.IsExported() {
				continue
			}
			if name == "" {
				name = sf.Name
			}
			f := field{name: name, index: idx}
			for o := range strings.SplitSeq(opts, ",") {
				switch o {
				case "omitempty":
					f.omitEmpty = true
				case "omitzero":
					f.omitZero = true
				case "string":
					f.quoted = true
				}
			}
			out = append(out, f)
		}
	}
	walk(t, nil, 0)
	fieldCache.Store(t, out)
	return out
}
