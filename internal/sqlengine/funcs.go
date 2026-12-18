package sqlengine

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

var aggregates = map[string]bool{"count": true, "sum": true, "avg": true, "min": true, "max": true, "string_agg": true, "array_agg": true, "bool_and": true, "bool_or": true, "every": true}

// maxText caps any string the engine builds (repeat, lpad, ||); PostgreSQL's limit is 1 GB.
const maxText = 1 << 20

func (x *exec) limitText(s string) Value {
	if len(s) > maxText {
		panic(pgErr("54000", "requested length too large"))
	}
	return textV(s)
}

func noFunc(name string, args []Value) *PGError {
	var ts []string
	for _, a := range args {
		ts = append(ts, a.T.String())
	}
	return pgErr("42883", "function %s(%s) does not exist", name, strings.Join(ts, ", "))
}

func (x *exec) call(f *eFunc, sc *scope) Value {
	defer func() { // PostgreSQL points an unknown function's error at its name
		if r := recover(); r != nil {
			if e, ok := r.(*PGError); ok && e.Code == "42883" && e.Pos == 0 && strings.HasPrefix(e.Msg, "function ") {
				e.Pos = f.pos
			}
			panic(r)
		}
	}()
	if aggregates[f.name] {
		return x.aggregate(f, sc)
	}
	args := make([]Value, len(f.args))
	for i, a := range f.args {
		args[i] = x.eval(a, sc)
	}
	db := x.db
	need := func(n ...int) {
		for _, k := range n {
			if len(args) == k {
				return
			}
		}
		panic(noFunc(f.name, args))
	}
	strict := func() bool {
		for _, a := range args {
			if a.null() {
				return true
			}
		}
		return false
	}
	str := func(i int) string { return cast(args[i], tyText, nil).S }
	num := func(i int) int64 { return cast(args[i], tyInt8, nil).I }
	null := Value{T: tyNull}

	switch f.name {
	case "version":
		need(0)
		return textV(db.Banner)
	case "current_user", "session_user", "user", "current_role":
		return Value{T: tyName, S: db.User}
	case "current_database", "current_catalog":
		need(0)
		return Value{T: tyName, S: db.Database}
	case "current_schema":
		return Value{T: tyName, S: "public"}
	case "inet_server_addr":
		need(0)
		return Value{T: tyInet, S: db.Addr}
	case "inet_client_addr":
		need(0)
		return Value{T: tyInet, S: db.ClientAddr}
	case "inet_server_port":
		need(0)
		return intV(5432)
	case "pg_table_is_visible": // psql's \d commands
		need(1)
		return boolV(true)
	case "pg_get_userbyid":
		need(1)
		if num(0) == 10 {
			return Value{T: tyName, S: db.User}
		}
		return Value{T: tyName, S: fmt.Sprintf("unknown (OID=%d)", num(0))}
	case "pg_encoding_to_char":
		need(1)
		return Value{T: tyName, S: map[bool]string{true: "UTF8", false: ""}[num(0) == 6]}
	case "array_to_string": // only for NULL arrays: the engine has no array values
		need(2, 3)
		return null
	case "pg_backend_pid":
		need(0)
		return intV(int64(18000 + len(db.Database)*37))
	case "now", "current_timestamp", "localtimestamp", "clock_timestamp", "statement_timestamp", "transaction_timestamp":
		return Value{T: tyTs, S: time.Now().UTC().Format("2006-01-02 15:04:05.000000")}
	case "current_date":
		return Value{T: tyDate, S: time.Now().UTC().Format("2006-01-02")}
	case "current_setting":
		need(1, 2)
		switch strings.ToLower(str(0)) {
		case "server_version":
			return textV(db.Version)
		case "server_version_num":
			return textV(versionNum(db.Version))
		case "data_directory":
			return textV(db.DataDir)
		case "is_superuser":
			return textV("on")
		case "server_encoding", "client_encoding":
			return textV("UTF8")
		}
		if len(args) == 2 && cast(args[1], tyBool, nil).I != 0 {
			return null
		}
		panic(pgErr("42704", "unrecognized configuration parameter \"%s\"", str(0)))
	case "pg_sleep":
		need(1)
		if strict() {
			return Value{T: tyVoid}
		}
		x.res.Sleep += math.Max(0, cast(args[0], tyFloat, nil).F)
		return Value{T: tyVoid}
	case "pg_read_file", "pg_read_binary_file":
		need(1, 2, 3, 4)
		if strict() {
			return null
		}
		p := str(0)
		if !strings.HasPrefix(p, "/") {
			p = path.Join(db.DataDir, p)
		}
		x.res.FilesRead = append(x.res.FilesRead, p)
		content, err := db.Host.ReadFile(p)
		if err != nil {
			panic(fileErr(err, "reading", p))
		}
		if len(args) >= 3 {
			off, n := num(1), num(2)
			if n < 0 {
				panic(pgErr("22023", "requested length cannot be negative"))
			}
			off = min(max(off, 0), int64(len(content)))
			content = content[off:min(off+n, int64(len(content)))]
		}
		if f.name == "pg_read_binary_file" {
			return cast(textV(content), tyBytea, nil)
		}
		return textV(content)
	case "pg_ls_dir":
		panic(pgErr("0A000", "set-valued function called in context that cannot accept a set"))
	case "dblink_connect", "dblink_connect_u", "dblink", "dblink_exec", "dblink_send_query":
		if !x.hasExt("dblink") {
			panic(noFunc(f.name, args))
		}
		if strict() {
			return null
		}
		conn := str(0)
		if f.name == "dblink_connect" || f.name == "dblink_connect_u" {
			conn = str(len(args) - 1)
		}
		host := connHost(conn)
		x.res.Connects = append(x.res.Connects, host)
		if db.Host.Egress == "timeout" {
			x.res.Sleep += 130
		}
		panic(pgErr("08001", "could not establish connection"))
	case "chr":
		need(1)
		if strict() {
			return null
		}
		n := num(0)
		switch {
		case n == 0:
			panic(pgErr("54000", "null character not permitted"))
		case n < 0 || n > utf8.MaxRune:
			panic(pgErr("54000", "requested character too large for encoding: %d", n))
		}
		return textV(string(rune(n)))
	case "ascii":
		need(1)
		if strict() {
			return null
		}
		r, _ := utf8.DecodeRuneInString(str(0))
		if r == utf8.RuneError {
			return intV(0)
		}
		return intV(int64(r))
	case "length", "char_length", "character_length":
		need(1)
		if strict() {
			return null
		}
		return intV(int64(utf8.RuneCountInString(str(0))))
	case "octet_length":
		need(1)
		if strict() {
			return null
		}
		return intV(int64(len(str(0))))
	case "host":
		need(1)
		if strict() {
			return null
		}
		h, _, _ := strings.Cut(str(0), "/")
		return textV(h)
	case "upper", "lower", "reverse", "md5", "initcap", "quote_ident", "quote_literal":
		need(1)
		if strict() {
			if f.name == "quote_ident" || f.name == "quote_literal" {
				return null
			}
			return null
		}
		s := str(0)
		switch f.name {
		case "upper":
			return textV(strings.ToUpper(s))
		case "lower":
			return textV(strings.ToLower(s))
		case "reverse":
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			return textV(string(r))
		case "md5":
			h := md5.Sum([]byte(s))
			return textV(hex.EncodeToString(h[:]))
		case "initcap":
			return textV(strings.Title(strings.ToLower(s))) //nolint:staticcheck // ASCII titles are enough here
		case "quote_ident":
			if s != "" && strings.ToLower(s) == s && !reserved[s] && strings.IndexFunc(s, func(r rune) bool { return !(r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) < 0 {
				return textV(s)
			}
			return textV(`"` + strings.ReplaceAll(s, `"`, `""`) + `"`)
		case "quote_literal":
			return textV("'" + strings.ReplaceAll(s, "'", "''") + "'")
		}
	case "quote_nullable":
		need(1)
		if strict() {
			return textV("NULL")
		}
		return textV("'" + strings.ReplaceAll(str(0), "'", "''") + "'")
	case "substring", "substr":
		need(2, 3)
		if strict() {
			return null
		}
		r := []rune(str(0))
		start := num(1)
		end := int64(len(r)) + 1
		if len(args) == 3 {
			n := num(2)
			if n < 0 {
				panic(pgErr("22011", "negative substring length not allowed"))
			}
			end = start + n
		}
		start = max(start, 1)
		end = min(end, int64(len(r))+1)
		if start >= end {
			return textV("")
		}
		return textV(string(r[start-1 : end-1]))
	case "left", "right":
		need(2)
		if strict() {
			return null
		}
		r, n := []rune(str(0)), num(1)
		if n < 0 {
			n = max(int64(len(r))+n, 0)
		}
		n = min(n, int64(len(r)))
		if f.name == "left" {
			return textV(string(r[:n]))
		}
		return textV(string(r[int64(len(r))-n:]))
	case "strpos":
		need(2)
		if strict() {
			return null
		}
		i := strings.Index(str(0), str(1))
		if i < 0 {
			return intV(0)
		}
		return intV(int64(utf8.RuneCountInString(str(0)[:i]) + 1))
	case "replace":
		need(3)
		if strict() {
			return null
		}
		return x.limitText(strings.ReplaceAll(str(0), str(1), str(2)))
	case "repeat":
		need(2)
		if strict() {
			return null
		}
		s, n := str(0), num(1)
		if n <= 0 {
			return textV("")
		}
		if int64(len(s))*n > maxText {
			panic(pgErr("54000", "requested length too large"))
		}
		return textV(strings.Repeat(s, int(n)))
	case "lpad", "rpad":
		need(2, 3)
		if strict() {
			return null
		}
		s, n, fill := []rune(str(0)), num(1), " "
		if len(args) == 3 {
			fill = str(2)
		}
		if n > maxText {
			panic(pgErr("54000", "requested length too large"))
		}
		if n <= int64(len(s)) {
			return textV(string(s[:max(n, 0)]))
		}
		if fill == "" {
			return textV(string(s))
		}
		pad := []rune(strings.Repeat(fill, int(n)))[:n-int64(len(s))]
		if f.name == "lpad" {
			return textV(string(pad) + string(s))
		}
		return textV(string(s) + string(pad))
	case "btrim", "ltrim", "rtrim":
		need(1, 2)
		if strict() {
			return null
		}
		cut := " "
		if len(args) == 2 {
			cut = str(1)
		}
		switch f.name {
		case "ltrim":
			return textV(strings.TrimLeft(str(0), cut))
		case "rtrim":
			return textV(strings.TrimRight(str(0), cut))
		}
		return textV(strings.Trim(str(0), cut))
	case "concat":
		var b strings.Builder
		for i, a := range args {
			if !a.null() {
				b.WriteString(str(i))
			}
		}
		return x.limitText(b.String())
	case "concat_ws":
		if len(args) == 0 {
			panic(noFunc(f.name, args))
		}
		if args[0].null() {
			return null
		}
		var parts []string
		for i, a := range args[1:] {
			if !a.null() {
				parts = append(parts, str(i+1))
			}
		}
		return x.limitText(strings.Join(parts, str(0)))
	case "coalesce":
		for _, a := range args {
			if !a.null() {
				return a
			}
		}
		return null
	case "nullif":
		need(2)
		if eq, _ := truth(x.compare("=", args[0], args[1]), ""); eq {
			return null
		}
		return args[0]
	case "greatest", "least":
		var best Value
		for _, a := range args {
			if a.null() {
				continue
			}
			if best.T == tyNull {
				best = a
				continue
			}
			bigger, _ := truth(x.compare(">", a, best), "")
			if bigger == (f.name == "greatest") {
				best = a
			}
		}
		return best
	case "convert_to", "convert_from":
		need(2)
		if strict() {
			return null
		}
		if f.name == "convert_to" {
			return cast(textV(str(0)), tyBytea, nil)
		}
		return textV(str(0))
	case "encode":
		need(2)
		if strict() {
			return null
		}
		return textV(hex.EncodeToString([]byte(str(0))))
	case "random":
		need(0)
		return floatV(rand.Float64())
	case "abs", "floor", "ceil", "ceiling", "round", "sqrt":
		need(1, 2)
		if strict() {
			return null
		}
		v := args[0]
		if v.T == tyUnknown {
			v = cast(v, tyFloat, nil)
		}
		if v.T.cat() != 'N' {
			panic(noFunc(f.name, args))
		}
		if v.T == tyInt4 || v.T == tyInt8 {
			if f.name == "abs" && v.I < 0 {
				return intV(-v.I)
			}
			if f.name != "sqrt" {
				return v
			}
		}
		fv := v.num()
		switch f.name {
		case "abs":
			fv = math.Abs(fv)
		case "floor":
			fv = math.Floor(fv)
		case "ceil", "ceiling":
			fv = math.Ceil(fv)
		case "round":
			p := 0.0
			if len(args) == 2 {
				p = float64(num(1))
			}
			fv = math.Round(fv*math.Pow(10, p)) / math.Pow(10, p)
			if v.T == tyNum {
				return numV(fv, int(max(p, 0)))
			}
		case "sqrt":
			if fv < 0 {
				panic(pgErr("2201F", "cannot take square root of a negative number"))
			}
			return floatV(math.Sqrt(fv))
		}
		if v.T == tyNum {
			return numV(fv, 0)
		}
		return floatV(fv)
	case "mod":
		need(2)
		return arith("%", args[0], args[1])
	case "power", "pow":
		need(2)
		return arith("^", args[0], args[1])
	case "pg_typeof":
		need(1)
		return textV(args[0].T.String())
	case "has_database_privilege", "has_table_privilege", "has_schema_privilege", "pg_has_role":
		return boolV(true) // the app connects as a superuser
	}
	panic(noFunc(f.name, args))
}

func (x *exec) aggregate(f *eFunc, sc *scope) Value {
	if sc == nil || sc.group == nil {
		panic(pgErr("42803", "aggregate functions are not allowed in this context"))
	}
	var vals []Value
	seen := map[string]bool{}
	for _, row := range sc.group {
		if f.star {
			vals = append(vals, boolV(true))
			continue
		}
		if len(f.args) == 0 {
			panic(noFunc(f.name, nil))
		}
		v := x.eval(f.args[0], row)
		if v.null() {
			continue
		}
		if f.distinct {
			k := v.text()
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		vals = append(vals, v)
	}
	null := Value{T: tyNull}
	switch f.name {
	case "count":
		return Value{T: tyInt8, I: int64(len(vals))}
	case "min", "max":
		if len(vals) == 0 {
			return null
		}
		best := vals[0]
		for _, v := range vals[1:] {
			c := cmpSame(cast(v, best.T, nil), best)
			if (f.name == "max") == (c > 0) && c != 0 {
				best = v
			}
		}
		return best
	case "sum", "avg":
		if len(vals) == 0 {
			return null
		}
		total := Value{T: tyInt8}
		for _, v := range vals {
			total = arith("+", total, v)
		}
		if f.name == "avg" {
			return arith("/", cast(total, tyNum, nil), intV(int64(len(vals))))
		}
		if total.T == tyInt4 || total.T == tyInt8 {
			return Value{T: tyInt8, I: total.I}
		}
		return total
	case "string_agg", "array_agg":
		if len(vals) == 0 {
			return null
		}
		sep := ","
		if f.name == "string_agg" {
			if len(f.args) != 2 {
				panic(noFunc(f.name, vals[:1]))
			}
			sep = cast(x.eval(f.args[1], sc.group[0]), tyText, nil).S
		}
		var parts []string
		for _, v := range vals {
			parts = append(parts, v.text())
		}
		if f.name == "array_agg" {
			return x.limitText("{" + strings.Join(parts, ",") + "}")
		}
		return x.limitText(strings.Join(parts, sep))
	case "bool_and", "every", "bool_or":
		if len(vals) == 0 {
			return null
		}
		r := f.name != "bool_or"
		for _, v := range vals {
			b, _ := truth(v, f.name)
			if f.name == "bool_or" {
				r = r || b
			} else {
				r = r && b
			}
		}
		return boolV(r)
	}
	return null
}

func hasAgg(e expr) bool {
	switch e := e.(type) {
	case *eFunc:
		if aggregates[e.name] {
			return true
		}
		for _, a := range e.args {
			if hasAgg(a) {
				return true
			}
		}
	case *eBin:
		return hasAgg(e.l) || hasAgg(e.r)
	case *eUnary:
		return hasAgg(e.x)
	case *eCast:
		return hasAgg(e.x)
	case *eCase:
		if e.operand != nil && hasAgg(e.operand) || e.els != nil && hasAgg(e.els) {
			return true
		}
		for _, w := range e.whens {
			if hasAgg(w[0]) || hasAgg(w[1]) {
				return true
			}
		}
	case *eIs:
		return hasAgg(e.x)
	}
	return false
}

func versionNum(v string) string {
	maj, minor, _ := strings.Cut(v, ".")
	if len(minor) == 1 {
		minor = "0" + minor
	}
	return maj + "00" + minor
}

func connHost(conn string) string {
	for _, kv := range strings.Fields(conn) {
		if k, v, ok := strings.Cut(kv, "="); ok && (k == "host" || k == "hostaddr") {
			return v
		}
	}
	return ""
}
