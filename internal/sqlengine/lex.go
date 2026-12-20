// Package sqlengine is the core SQL parsing engine: it parses and evaluates attacker-shaped
// PostgreSQL against a fake database snapshot. It never touches a real database.
// It runs inside the parser sandbox (internal/sandbox), never in the server process.
package sqlengine

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PGError is an error as PostgreSQL reports it; Error() is what Npgsql puts in an exception message.
type PGError struct {
	Code, Msg string
	Pos       int    // 1-based character position in the query, for syntax errors; 0 if none
	Detail    string // the DETAIL line, "" if none
}

func (e *PGError) Error() string { return e.Code + ": " + e.Msg }

func pgErr(code, f string, a ...any) *PGError { return &PGError{Code: code, Msg: fmt.Sprintf(f, a...)} }

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tQIdent // "quoted"
	tString
	tNumber
	tOp
	tPunct
)

type token struct {
	k   tokKind
	s   string // value: lowercased ident, unescaped string, operator text
	raw string // source text, for "syntax error at or near"
	pos int    // 1-based character position, for the error's POSITION
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 0x80 || (c|0x20 >= 'a' && c|0x20 <= 'z')
}
func isIdentChar(c byte) bool { return isIdentStart(c) || c == '$' || (c >= '0' && c <= '9') }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }

const opChars = "+-*/<>=~!@#%^&|`?"

func lex(src string) ([]token, error) {
	var out []token
	i, n := 0, len(src)
	near := func(at int) string { return src[at:] }
	mark, at := 0, 0 // the token this iteration may add, and where it starts
	runEnd, lastPlain, lastSpecial := 0, -1, -1
	chars, charsAt := 1, 0 // charPos counted incrementally: offsets only grow
	charPos := func(src string, to int) int {
		chars += utf8.RuneCountInString(src[charsAt:to])
		charsAt = to
		return chars
	}
	errAt := func(e *PGError) ([]token, error) { // with the tokens before it, ended where it starts
		e.Pos = charPos(src, at)
		return append(out, token{k: tEOF, pos: e.Pos}), e
	}
	for i < n {
		if len(out) > mark {
			out[mark].pos = charPos(src, at)
		}
		mark, at = len(out), i
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < n && src[i+1] == '-':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			start, depth := i, 0
			for i < n {
				if strings.HasPrefix(src[i:], "/*") {
					depth++
					i += 2
				} else if strings.HasPrefix(src[i:], "*/") {
					depth--
					i += 2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
			if depth != 0 {
				return errAt(pgErr("42601", "unterminated /* comment at or near \"%s\"", near(start)))
			}
		case c == '\'' || ((c == 'e' || c == 'E') && i+1 < n && src[i+1] == '\''):
			start, esc := i, c != '\''
			if esc {
				i++
			}
			i++
			var b strings.Builder
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				if esc && ch == '\\' && i+1 < n {
					i++
					switch e := src[i]; e {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'b':
						b.WriteByte('\b')
					case 'f':
						b.WriteByte('\f')
					case 'x':
						j := i + 1
						for j < n && j < i+3 && strings.IndexByte("0123456789abcdefABCDEF", src[j]) >= 0 {
							j++
						}
						if v, err := strconv.ParseUint(src[i+1:j], 16, 8); err == nil && j > i+1 {
							b.WriteByte(byte(v))
							i = j - 1
						} else {
							b.WriteByte('x')
						}
					default:
						if e >= '0' && e <= '7' {
							j := i
							for j < n && j < i+3 && src[j] >= '0' && src[j] <= '7' {
								j++
							}
							v, _ := strconv.ParseUint(src[i:j], 8, 16)
							b.WriteByte(byte(v))
							i = j - 1
						} else {
							b.WriteByte(e)
						}
					}
					i++
					continue
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return errAt(pgErr("42601", "unterminated quoted string at or near \"%s\"", near(start)))
			}
			out = append(out, token{tString, b.String(), src[start:i], 0})
		case c == '$' && i+1 < n && (src[i+1] == '$' || isIdentStart(src[i+1])):
			j := i + 1
			for j < n && src[j] != '$' && isIdentChar(src[j]) {
				j++
			}
			if j >= n || src[j] != '$' {
				return errAt(pgErr("42601", "syntax error at or near \"%s\"", "$"))
			}
			tag := src[i : j+1]
			end := strings.Index(src[j+1:], tag)
			if end < 0 {
				return errAt(pgErr("42601", "unterminated dollar-quoted string at or near \"%s\"", near(i)))
			}
			out = append(out, token{tString, src[j+1 : j+1+end], src[i : j+1+end+len(tag)], 0})
			i = j + 1 + end + len(tag)
		case c == '"':
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < n {
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						b.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(src[i])
				i++
			}
			if !closed {
				return errAt(pgErr("42601", "unterminated quoted identifier at or near \"%s\"", near(start)))
			}
			if b.Len() == 0 {
				return errAt(pgErr("42601", "zero-length delimited identifier at or near \"%s\"", src[start:i]))
			}
			out = append(out, token{tQIdent, b.String(), src[start:i], 0})
		case isIdentStart(c):
			start := i
			for i < n && isIdentChar(src[i]) {
				i++
			}
			out = append(out, token{tIdent, strings.ToLower(src[start:i]), src[start:i], 0})
		case isDigit(c) || (c == '.' && i+1 < n && isDigit(src[i+1])):
			start := i
			for i < n && isDigit(src[i]) {
				i++
			}
			if i < n && src[i] == '.' && !(i+1 < n && src[i+1] == '.') {
				i++
				for i < n && isDigit(src[i]) {
					i++
				}
			}
			if i < n && (src[i] == 'e' || src[i] == 'E') {
				j := i + 1
				if j < n && (src[j] == '+' || src[j] == '-') {
					j++
				}
				if j < n && isDigit(src[j]) {
					i = j
					for i < n && isDigit(src[i]) {
						i++
					}
				} else if j > i+1 { // 1e+ with no digits
					return errAt(pgErr("42601", "trailing junk after numeric literal at or near \"%s\"", src[start:j]))
				}
			}
			if i < n && isIdentStart(src[i]) { // PostgreSQL quotes the number and the whole word after it
				j := i
				for j < n && isIdentChar(src[j]) {
					j++
				}
				return errAt(pgErr("42601", "trailing junk after numeric literal at or near \"%s\"", src[start:j]))
			}
			out = append(out, token{tNumber, src[start:i], src[start:i], 0})
		case strings.IndexByte("(),;[].", c) >= 0:
			out = append(out, token{tPunct, string(c), string(c), 0})
			i++
		case c == ':':
			if i+1 < n && src[i+1] == ':' {
				out = append(out, token{tOp, "::", "::", 0})
				i += 2
			} else {
				out = append(out, token{tPunct, ":", ":", 0})
				i++
			}
		case strings.IndexByte(opChars, c) >= 0:
			start := i
			if start >= runEnd { // scan each run of operator characters once, so a long run stays linear
				runEnd, lastPlain, lastSpecial = i, -1, -1
				for runEnd < n && strings.IndexByte(opChars, src[runEnd]) >= 0 {
					if runEnd > start && (strings.HasPrefix(src[runEnd:], "--") || strings.HasPrefix(src[runEnd:], "/*")) {
						break
					}
					if src[runEnd] != '+' && src[runEnd] != '-' {
						lastPlain = runEnd
					}
					if strings.IndexByte("~!@#%^&|`?", src[runEnd]) >= 0 {
						lastSpecial = runEnd
					}
					runEnd++
				}
			}
			// PostgreSQL: a multi-char operator can't end in + or - unless it has one of ~!@#%^&|`?
			end := runEnd
			if lastSpecial < start {
				end = max(lastPlain+1, start+1)
			}
			op := src[start:end]
			i = start + len(op)
			out = append(out, token{tOp, op, op, 0})
		default:
			return errAt(pgErr("42601", "syntax error at or near \"%s\"", string(c)))
		}
	}
	if len(out) > mark {
		out[mark].pos = charPos(src, at)
	}
	return append(out, token{k: tEOF, pos: charPos(src, n)}), nil
}
