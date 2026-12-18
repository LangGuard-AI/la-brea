// Package drupal emulates the newsroom CMS's Drupal 11.4.14 JSON:API as the lab ran it: PHP's query
// parsing, the JSON:API filter, sort and page parameters, the field resolver with the
// SA-CORE-2026-020 flaws, and an entity query over the plug-in's content. Nothing a request sends is
// executed: values are compared, never evaluated.
package drupal

import (
	"sort"
	"strconv"
	"strings"
)

// Limits are PHP's (max_input_vars, max_input_nesting_level), so oversized queries lose the same vars.
const (
	maxInputVars    = 1000
	maxInputNesting = 64
	maxQuery        = 64 << 10
)

// Val is a PHP query value: a string, or an ordered array (Arr non-nil).
type Val struct {
	S   string
	Arr *Arr
}

// Arr is a PHP array: keys in insertion order. Integer keys are kept in canonical decimal form.
type Arr struct {
	Keys []string
	M    map[string]*Val
	next int64
}

func newArr() *Arr { return &Arr{M: map[string]*Val{}} }

func (a *Arr) Get(k string) *Val {
	if a == nil {
		return nil
	}
	return a.M[k]
}

func (a *Arr) set(k string, v *Val) {
	if _, ok := a.M[k]; !ok {
		a.Keys = append(a.Keys, k)
	}
	a.M[k] = v
	if n, ok := intKey(k); ok && n >= a.next {
		a.next = n + 1
	}
}

func (a *Arr) push(v *Val) string {
	k := strconv.FormatInt(a.next, 10)
	a.set(k, v)
	return k
}

// intKey reports whether PHP stores k as an integer key ("12", "-3"; not "012", "-0", "1.0").
func intKey(k string) (int64, bool) {
	if k == "" || len(k) > 20 {
		return 0, false
	}
	s := strings.TrimPrefix(k, "-")
	if s == "" || (s[0] == '0' && (len(s) > 1 || k[0] == '-')) {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(k, 10, 64)
	return n, err == nil
}

// urldecode is PHP's urldecode: + is a space, a bad % escape stays as it is.
func urldecode(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && ishex(s[i+1]) && ishex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func ishex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// ParseQuery is PHP's parse of a query string into $_GET. keepDots is Symfony's HeaderUtils::parseQuery,
// which keeps dots and spaces in names (the self link's normal form).
func ParseQuery(qs string, keepDots bool) *Arr {
	top := newArr()
	if len(qs) > maxQuery {
		qs = qs[:maxQuery]
	}
	n := 0
	for _, pair := range strings.Split(qs, "&") {
		if pair == "" {
			continue
		}
		if n++; n > maxInputVars {
			break
		}
		name, val, _ := strings.Cut(pair, "=")
		name, val = urldecode(name), urldecode(val)
		if keepDots { // HeaderUtils cuts at a NUL; PHP's own parse stops the name there too
			if i := strings.IndexByte(val, 0); i >= 0 {
				val = val[:i]
			}
		}
		if i := strings.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		register(top, name, val, keepDots)
	}
	return top
}

// register is php_register_variable_ex.
func register(top *Arr, name, val string, keepDots bool) {
	name = strings.TrimLeft(name, " ")
	if name == "" {
		return
	}
	b := []byte(name)
	base := len(b)
	for i, c := range b {
		if c == '[' {
			base = i
			break
		}
		if !keepDots && (c == ' ' || c == '.') {
			b[i] = '_'
		}
	}
	if base == 0 { // a name starting with [ is no variable
		return
	}
	index := string(b[:base])
	if base == len(b) {
		top.set(canonKey(index), &Val{S: val})
		return
	}
	sym, ip, nest := top, base, 0
	hasIndex := true
	for {
		// at b[ip] == '['
		start := ip + 1
		var idx string
		append_ := false
		if start < len(b) && b[start] == ']' {
			append_ = true
			ip = start
		} else {
			end := strings.IndexByte(string(b[start:]), ']')
			if end < 0 {
				if nest == 0 { // not an index: the name goes on, with ' ', '.' and '[' as '_'
					sep := "_"
					if keepDots { // HeaderUtils hex-encodes the name before the '[' and puts the '[' back
						sep = "["
					}
					index = string(b[:base]) + sep + strings.Map(func(r rune) rune {
						if r == ' ' || r == '.' || r == '[' {
							return '_'
						}
						return r
					}, string(b[base+1:]))
				}
				break
			}
			idx = string(b[start : start+end])
			ip = start + end
		}
		if nest++; nest > maxInputNesting {
			return
		}
		var child *Val
		if !hasIndex {
			child = &Val{Arr: newArr()}
			sym.push(child)
		} else {
			k := canonKey(index)
			child = sym.Get(k)
			if child == nil || child.Arr == nil {
				child = &Val{Arr: newArr()}
				sym.set(k, child)
			}
		}
		sym = child.Arr
		index, hasIndex = idx, !append_
		ip++
		if ip >= len(b) || b[ip] != '[' {
			break
		}
	}
	if !hasIndex {
		sym.push(&Val{S: val})
		return
	}
	sym.set(canonKey(index), &Val{S: val})
}

// canonKey is the key as PHP's symbol table holds it (integer-like strings become integers).
func canonKey(k string) string {
	if n, ok := intKey(k); ok {
		return strconv.FormatInt(n, 10)
	}
	return k
}

// rawurlencode is PHP's: everything but A-Z a-z 0-9 - _ . ~ is escaped.
func rawurlencode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// NormalQuery is Symfony's Request::normalizeQueryString: keys sorted at the top level, then
// http_build_query with RFC 3986 escaping. It is the query of the request's own URI.
func NormalQuery(qs string) string {
	a := ParseQuery(qs, true)
	keys := append([]string(nil), a.Keys...)
	sort.SliceStable(keys, func(i, j int) bool { return phpCompare(keys[i], keys[j]) < 0 })
	var parts []string
	for _, k := range keys {
		parts = buildHTTP(parts, rawurlencode(k), a.M[k])
	}
	return strings.Join(parts, "&")
}

func buildHTTP(parts []string, key string, v *Val) []string {
	if v.Arr == nil {
		return append(parts, key+"="+rawurlencode(v.S))
	}
	for _, k := range v.Arr.Keys {
		parts = buildHTTP(parts, key+"%5B"+rawurlencode(k)+"%5D", v.Arr.M[k])
	}
	return parts
}

// buildQuery is Drupal's UrlHelper::buildQuery: keys escaped with their brackets, / left as it is in values.
func buildQuery(a *Arr, parent string) string {
	var params []string
	for _, k := range a.Keys {
		key := rawurlencode(k)
		if parent != "" {
			key = parent + rawurlencode("["+k+"]")
		}
		v := a.M[k]
		if v.Arr != nil {
			params = append(params, buildQuery(v.Arr, key))
			continue
		}
		params = append(params, key+"="+strings.ReplaceAll(rawurlencode(v.S), "%2F", "/"))
	}
	return strings.Join(params, "&")
}

// phpNumeric parses a PHP numeric string (leading and trailing whitespace allowed).
func phpNumeric(s string) (float64, bool) {
	t := strings.Trim(s, " \t\n\r\v\f")
	if t == "" {
		return 0, false
	}
	t = strings.TrimSuffix(t, " ")
	if strings.ContainsAny(t, "xX_") || strings.HasPrefix(strings.ToLower(t), "inf") || strings.Contains(strings.ToLower(t), "nan") {
		return 0, false
	}
	f, err := strconv.ParseFloat(t, 64)
	return f, err == nil
}

// phpCompare is PHP 8's loose comparison of two keys or strings: numerically when both are numeric.
func phpCompare(a, b string) int {
	if x, ok := phpNumeric(a); ok {
		if y, ok := phpNumeric(b); ok {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		}
	}
	return strings.Compare(a, b)
}

// looseEq is PHP 8's ==.
func looseEq(a, b string) bool { return phpCompare(a, b) == 0 }
