package nodeapi

import "strings"

// maxRead caps what one read returns.
// shortcut: Node reads the whole file; past 1 MiB the rest is left out.
const maxRead = 1 << 20

// readFile is fs.readFileSync(path, 'utf8') as the service user, for the MCP server's
// read_rule_file tool (mcp.js): Body is the file's text with Status 200, or the message of the
// error Node throws with Status 500. The path comes joined to the rules directory already.
func readFile(r Request) Result {
	p := string(r.Body)
	if strings.IndexByte(p, 0) >= 0 {
		return Result{Status: 500, Body: "The argument 'path' must be a string, Uint8Array, or URL without null bytes. Received " + quoteInspect(p), Class: "probe"}
	}
	b, err := r.Host.ReadFile(p)
	if err != nil {
		return Result{Status: 500, Body: fsError(err.Error(), p), Class: "probe"}
	}
	if len(b) > maxRead {
		b = b[:maxRead]
	}
	return Result{Status: 200, Body: strings.ToValidUTF8(b, "\uFFFD"), Class: "probe"}
}

// fsError is the message of the error readFileSync throws, from the emulator's strerror text.
func fsError(msg, p string) string {
	switch msg {
	case "No such file or directory":
		return "ENOENT: no such file or directory, open '" + p + "'"
	case "Permission denied":
		return "EACCES: permission denied, open '" + p + "'"
	case "Is a directory":
		return "EISDIR: illegal operation on a directory, read"
	case "Not a directory":
		return "ENOTDIR: not a directory, open '" + p + "'"
	case "File name too long":
		return "ENAMETOOLONG: name too long, open '" + p + "'"
	}
	return "EIO: i/o error, read"
}

// quoteInspect is util.inspect of a string in an error message: single quotes, control
// characters escaped, cut at 128 characters.
func quoteInspect(s string) string {
	more := ""
	if r := []rune(s); len(r) > 128 {
		s, more = string(r[:128]), "..."
	}
	var b strings.Builder
	b.WriteByte('\'')
	for _, c := range s {
		switch {
		case c == '\'':
			b.WriteString(`\'`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\b' || c == '\t' || c == '\n' || c == '\f' || c == '\r':
			b.WriteString(map[rune]string{'\b': `\b`, '\t': `\t`, '\n': `\n`, '\f': `\f`, '\r': `\r`}[c])
		case c < 0x20 || c == 0x7f:
			b.WriteString(`\x` + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
		default:
			b.WriteRune(c)
		}
	}
	return b.String() + "'" + more
}
