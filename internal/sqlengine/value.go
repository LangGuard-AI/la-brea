package sqlengine

import (
	"encoding/hex"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type typ uint8

const (
	tyNull    typ = iota
	tyUnknown     // untyped string literal
	tyText
	tyVarchar
	tyName
	tyInt4
	tyInt8
	tyNum
	tyFloat
	tyBool
	tyTs
	tyDate
	tyVoid
	tyBytea
	tyInet
)

var typNames = [...]string{"unknown", "unknown", "text", "character varying", "name", "integer", "bigint", "numeric", "double precision", "boolean", "timestamp without time zone", "date", "void", "bytea", "inet"}

func (t typ) String() string { return typNames[t] }

func (t typ) cat() byte {
	switch t {
	case tyInt4, tyInt8, tyNum, tyFloat:
		return 'N'
	case tyText, tyVarchar, tyName, tyUnknown:
		return 'S'
	case tyBool:
		return 'B'
	case tyTs, tyDate:
		return 'D'
	case tyNull:
		return '-'
	}
	return byte(t) // void, bytea, inet: only equal to themselves
}

// Value is a dynamically typed SQL value. Ints use I, numeric keeps its text in S, bools use I.
type Value struct {
	T typ
	S string
	I int64
	F float64
}

func boolV(b bool) Value {
	if b {
		return Value{T: tyBool, I: 1}
	}
	return Value{T: tyBool}
}
func textV(s string) Value { return Value{T: tyText, S: s} }
func intV(i int64) Value {
	if i >= math.MinInt32 && i <= math.MaxInt32 {
		return Value{T: tyInt4, I: i}
	}
	return Value{T: tyInt8, I: i}
}
func numV(f float64, scale int) Value {
	return Value{T: tyNum, F: f, S: strconv.FormatFloat(f, 'f', scale, 64)}
}
func floatV(f float64) Value { return Value{T: tyFloat, F: f} }

func numLit(s string) Value {
	if !strings.ContainsAny(s, ".eE") {
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return intV(i)
		}
	}
	f, _ := strconv.ParseFloat(s, 64)
	return Value{T: tyNum, F: f, S: s}
}

func (v Value) null() bool { return v.T == tyNull }

func (v Value) text() string {
	switch v.T {
	case tyInt4, tyInt8:
		return strconv.FormatInt(v.I, 10)
	case tyNum:
		return v.S
	case tyFloat:
		if math.IsInf(v.F, 0) {
			if v.F > 0 {
				return "Infinity"
			}
			return "-Infinity"
		}
		return strconv.FormatFloat(v.F, 'g', 15, 64)
	case tyBool:
		if v.I != 0 {
			return "t"
		}
		return "f"
	}
	return v.S
}

func (v Value) num() float64 {
	switch v.T {
	case tyInt4, tyInt8:
		return float64(v.I)
	}
	return v.F
}

func scaleOf(v Value) int {
	if v.T != tyNum {
		return 0
	}
	if _, frac, ok := strings.Cut(v.S, "."); ok {
		return len(frac)
	}
	return 0
}

// typeByName maps a SQL type name to an engine type.
func typeByName(name string) (typ, bool) {
	switch strings.TrimSuffix(name, "[]") {
	case "int", "integer", "int4", "smallint", "int2", "serial":
		return tyInt4, true
	case "bigint", "int8", "bigserial":
		return tyInt8, true
	case "numeric", "decimal", "money":
		return tyNum, true
	case "float8", "float4", "real", "float", "double precision":
		return tyFloat, true
	case "text", "json", "jsonb", "xml", "uuid", "regclass", "citext":
		return tyText, true
	case "varchar", "character varying", "char", "character", "bpchar":
		return tyVarchar, true
	case "name":
		return tyName, true
	case "bool", "boolean":
		return tyBool, true
	case "timestamp", "timestamptz", "timestamp without time zone", "timestamp with time zone":
		return tyTs, true
	case "date":
		return tyDate, true
	case "bytea":
		return tyBytea, true
	case "inet", "cidr":
		return tyInet, true
	case "void":
		return tyVoid, true
	}
	return 0, false
}

// columnType reads a world column type such as "character varying(64) NOT NULL".
func columnType(def string) typ {
	d := strings.ToLower(def)
	for _, stop := range []string{" not null", " default", " primary", " unique", " references", "("} {
		if i := strings.Index(d, stop); i >= 0 {
			d = d[:i]
		}
	}
	if t, ok := typeByName(strings.TrimSpace(d)); ok {
		return t
	}
	return tyText
}

func badInput(t typ, s string) *PGError {
	return pgErr("22P02", "invalid input syntax for type %s: \"%s\"", t, s)
}

var tsLayouts = []string{"2006-01-02 15:04:05.999999", "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02", "01/02/2006"}

// cast converts v to type t (with optional modifier, e.g. varchar(10), numeric(12,2)).
// It panics with a PGError where PostgreSQL would raise one.
func cast(v Value, t typ, mod []int) Value {
	if v.T == tyNull {
		return Value{T: tyNull}
	}
	if v.T == t && mod == nil {
		return v
	}
	src := v.T
	str := v.text()
	if src.cat() == 'S' {
		str = v.S
	}
	cannot := func() { panic(pgErr("42846", "cannot cast type %s to %s", src, t)) }
	switch t {
	case tyInt4, tyInt8:
		var i int64
		switch src.cat() {
		case 'N':
			if src == tyInt4 || src == tyInt8 {
				i = v.I
			} else {
				f := math.Round(v.num())
				if f > math.MaxInt64 || f < math.MinInt64 {
					panic(pgErr("22003", "%s out of range", t))
				}
				i = int64(f)
			}
		case 'S':
			var err error
			if i, err = strconv.ParseInt(strings.TrimSpace(str), 10, 64); err != nil {
				if ne, ok := err.(*strconv.NumError); ok && ne.Err == strconv.ErrRange {
					panic(pgErr("22003", "value \"%s\" is out of range for type %s", str, t))
				}
				panic(badInput(t, str))
			}
		case 'B':
			i = v.I
		default:
			cannot()
		}
		if t == tyInt4 && (i > math.MaxInt32 || i < math.MinInt32) {
			if src.cat() == 'S' {
				panic(pgErr("22003", "value \"%s\" is out of range for type integer", str))
			}
			panic(pgErr("22003", "integer out of range"))
		}
		return Value{T: t, I: i}
	case tyNum, tyFloat:
		var f float64
		switch src.cat() {
		case 'N':
			f = v.num()
		case 'S':
			var err error
			s := strings.TrimSpace(str)
			if f, err = strconv.ParseFloat(s, 64); err != nil || strings.ContainsAny(s, "xXpP_") || strings.EqualFold(s, "nan") && t == tyNum {
				panic(badInput(t, str))
			}
		default:
			cannot()
		}
		if t == tyFloat {
			return floatV(f)
		}
		scale := scaleOf(v)
		if src.cat() == 'S' {
			if _, frac, ok := strings.Cut(strings.TrimSpace(str), "."); ok {
				scale = len(frac)
			}
		}
		if len(mod) == 2 {
			scale = mod[1]
		}
		if src == tyFloat && len(mod) < 2 {
			return Value{T: tyNum, F: f, S: strconv.FormatFloat(f, 'f', -1, 64)}
		}
		return numV(f, scale)
	case tyText, tyName:
		if src == tyBytea {
			return Value{T: t, S: v.S}
		}
		return Value{T: t, S: str}
	case tyVarchar:
		if len(mod) == 1 && utf8.RuneCountInString(str) > mod[0] {
			str = string([]rune(str)[:mod[0]])
		}
		return Value{T: t, S: str}
	case tyBool:
		switch src.cat() {
		case 'S':
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "t", "true", "y", "yes", "on", "1":
				return boolV(true)
			case "f", "false", "n", "no", "off", "0":
				return boolV(false)
			}
			panic(badInput(t, str))
		case 'N':
			if src == tyInt4 {
				return boolV(v.I != 0)
			}
		}
		cannot()
	case tyTs, tyDate:
		if src.cat() == 'D' {
			s := v.S
			if t == tyDate && len(s) >= 10 {
				s = s[:10]
			} else if t == tyTs && src == tyDate {
				s += " 00:00:00"
			}
			return Value{T: t, S: s}
		}
		if src.cat() != 'S' {
			cannot()
		}
		s := strings.TrimSpace(str)
		switch strings.ToLower(s) {
		case "now", "today":
			s = time.Now().UTC().Format("2006-01-02 15:04:05")
		}
		for _, l := range tsLayouts {
			if tm, err := time.Parse(l, s); err == nil {
				if t == tyDate {
					return Value{T: t, S: tm.Format("2006-01-02")}
				}
				return Value{T: t, S: tm.Format("2006-01-02 15:04:05")}
			}
		}
		panic(badInput(t, str))
	case tyBytea:
		return Value{T: t, S: "\\x" + hex.EncodeToString([]byte(str))}
	case tyInet:
		if src.cat() != 'S' {
			cannot()
		}
		if net.ParseIP(strings.TrimSpace(str)) == nil {
			panic(badInput(t, str))
		}
		return Value{T: t, S: strings.TrimSpace(str)}
	case tyVoid:
		return Value{T: tyVoid}
	}
	cannot()
	return Value{}
}
