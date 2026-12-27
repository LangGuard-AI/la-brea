package winshell

import (
	"encoding/json"
	"fmt"
	"labrea/internal/azure"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PowerShell's web cmdlets against the emulated tenant, with just enough variables for the usual
// chain: $t = Invoke-RestMethod <IMDS>; Invoke-RestMethod <vault> -Headers @{Authorization="Bearer $($t.access_token)"}.
// Variables hold cmdlet results, strings and numbers for this one run; + adds numbers and joins
// strings, and a value can be piped into ConvertTo-Json.

var (
	psAssign = regexp.MustCompile(`^\$(\w+)\s*=\s*(.+)$`)
	psRef    = regexp.MustCompile(`^\$(\w+)((?:\.\w+)*)$`)
	psSub    = regexp.MustCompile(`\$\(\$(\w+)((?:\.\w+)*)\)|\$(?:(?i:env):(\w+)|\{(?i:env):(\w+)\})|\$(\w+)`)
	psWebCmd = regexp.MustCompile(`(?i)^(invoke-restmethod|irm|invoke-webrequest|iwr|curl|wget)\s`)
)

// psVar runs `$x = ...`, `$x.prop` and web cmdlets to the tenant; handled is false for anything else.
func (r *run) psVar(c *call, st string) (handled, ok bool) {
	if m := psAssign.FindStringSubmatch(st); m != nil {
		v, ok := r.psValue(c, strings.TrimSpace(m[2]))
		if ok {
			if r.vars == nil {
				r.vars = map[string]any{}
			}
			r.vars[strings.ToLower(m[1])] = v
		}
		return true, ok
	}
	if m := psRef.FindStringSubmatch(st); m != nil {
		v, found := r.vars[strings.ToLower(m[1])]
		if !found {
			return false, false
		}
		v, known := psProps(v, m[2])
		if known {
			c.out.WriteString(psFormatValue(v))
		}
		return true, known
	}
	if len(psPlus(st)) > 1 || psNum.MatchString(st) {
		v, ok := r.psValue(c, st)
		if ok {
			c.out.WriteString(psFormatValue(v))
		}
		return ok, ok
	}
	if (r.h.Tenant != nil || r.h.Web != "") && psWebCmd.MatchString(st) {
		v, ok := r.psWeb(c, st)
		if ok && v != nil {
			c.out.WriteString(psFormatValue(v))
		}
		return ok, ok
	}
	return false, false
}

var psNum = regexp.MustCompile(`^-?\d+(\.\d+)?$`)

// psPlus splits an expression on + outside quotes, parentheses and braces.
func psPlus(e string) []string {
	var out []string
	var q byte
	depth, start := 0, 0
	for i := 0; i < len(e); i++ {
		switch ch := e[i]; {
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '(' || ch == '{':
			depth++
		case ch == ')' || ch == '}':
			depth--
		case ch == '+' && depth == 0:
			out, start = append(out, strings.TrimSpace(e[start:i])), i+1
		}
	}
	return append(out, strings.TrimSpace(e[start:]))
}

func (r *run) psValue(c *call, e string) (any, bool) {
	if r.psNest >= psNestMax || r.psBuilt > psBuildMax || r.late() {
		return nil, false
	}
	r.psNest++
	defer func() { r.psNest-- }()
	if terms := psPlus(e); len(terms) > 1 { // the left operand's type decides: numbers add, strings join
		var acc any
		for i, t := range terms {
			v, ok := r.psValue(c, t)
			if !ok || t == "" {
				return nil, false
			}
			a, num := acc.(float64)
			b, bnum := v.(float64)
			switch {
			case i == 0:
				acc = v
			case num && bnum:
				acc = a + b
			case num: // PowerShell converts the right side to a number or fails
				return nil, false
			default:
				x, y := psText(acc), psText(v)
				if !r.psGrow(len(x) + len(y)) {
					return nil, false
				}
				acc = x + y
			}
		}
		return acc, true
	}
	if psNum.MatchString(e) {
		f, err := strconv.ParseFloat(e, 64)
		return f, err == nil
	}
	if v, ok, done := r.psKnown(c, e); done { // [Environment]::X, $PSVersionTable, X.ToString() (psecho.go)
		return v, ok
	}
	if len(e) > 2 && e[0] == '(' && psClose(e, 0) == len(e)-1 {
		return r.psValue(c, strings.TrimSpace(e[1:len(e)-1]))
	}
	if len(e) >= 2 && (e[0] == '"' || e[0] == '\'') && e[len(e)-1] == e[0] {
		s := r.psString(e)
		return s, r.psBuilt <= psBuildMax // an expansion over psTextMax uses up the budget
	}
	if m := psRef.FindStringSubmatch(e); m != nil {
		v, found := r.vars[strings.ToLower(m[1])]
		v, known := psProps(v, m[2])
		return v, found && known
	}
	if (r.h.Tenant != nil || r.h.Web != "") && psWebCmd.MatchString(e+" ") {
		return r.psWeb(c, e)
	}
	return r.psValueMore(c, e)
}

// psString is a quoted string's value: double quotes expand $x, $($x.prop) and $env:X.
func (r *run) psString(s string) string {
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') || s[len(s)-1] != s[0] {
		if m := psRef.FindStringSubmatch(s); m != nil {
			return psText(psMember(r.vars[strings.ToLower(m[1])], m[2]))
		}
		return s
	}
	body := s[1 : len(s)-1]
	if s[0] == '\'' {
		return body
	}
	return r.psExpand(body)
}

func psMember(v any, path string) any {
	for _, p := range strings.Split(strings.TrimPrefix(path, "."), ".") {
		if p == "" {
			continue
		}
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = nil
		for k, x := range obj { // PowerShell property names ignore case
			if strings.EqualFold(k, p) {
				v = x
			}
		}
	}
	return v
}

// psWords splits a statement on spaces outside quotes and @{...}, keeping the quotes.
func psWords(s string) []string {
	var out []string
	var b strings.Builder
	var q byte
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case q != 0:
			if ch == q {
				q = 0
			}
		case ch == '\'' || ch == '"':
			q = ch
		case ch == '{':
			depth++
		case ch == '}':
			depth--
		case (ch == ' ' || ch == '\t') && depth == 0:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteByte(ch)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// psWeb runs Invoke-RestMethod or Invoke-WebRequest against the tenant; other hosts are not handled.
func (r *run) psWeb(c *call, st string) (any, bool) {
	w := psWords(st)
	cmdlet := map[string]string{"irm": "Invoke-RestMethod", "invoke-restmethod": "Invoke-RestMethod", "iwr": "Invoke-WebRequest", "invoke-webrequest": "Invoke-WebRequest", "curl": "Invoke-WebRequest", "wget": "Invoke-WebRequest"}[strings.ToLower(w[0])]
	var raw, method, body, outFile string
	hdr := map[string]string{}
	for i := 1; i < len(w); i++ {
		a := strings.ToLower(w[i])
		next := func() string {
			if i+1 < len(w) {
				i++
				return r.psString(w[i])
			}
			return ""
		}
		switch a {
		case "-uri", "-u":
			raw = next()
		case "-method":
			method = strings.ToUpper(next())
		case "-body":
			body = next()
		case "-outfile":
			outFile = next()
		case "-contenttype":
			hdr["content-type"] = next()
		case "-headers", "-h":
			if i+1 >= len(w) {
				return nil, false
			}
			i++
			h := strings.TrimSpace(w[i])
			if !strings.HasPrefix(h, "@{") || !strings.HasSuffix(h, "}") {
				return nil, false // a header variable or expression: the model's
			}
			for _, kv := range strings.FieldsFunc(h[2:len(h)-1], func(r rune) bool { return r == ';' || r == '\n' }) {
				k, v, found := strings.Cut(kv, "=")
				if !found {
					return nil, false
				}
				hdr[strings.ToLower(strings.Trim(strings.TrimSpace(k), `"'`))] = r.psString(strings.TrimSpace(v))
			}
		case "-usebasicparsing", "-usedefaultcredentials":
		case "-erroraction", "-ea", "-timeoutsec", "-useragent":
			next()
		default:
			if strings.HasPrefix(a, "-") || raw != "" {
				return nil, false
			}
			raw = r.psString(w[i])
		}
	}
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	web := r.h.webTarget(u.Hostname()) && (u.Port() == "" || u.Port() == "80" || u.Port() == "443")
	if !web && (r.h.Tenant == nil || !azure.Endpoint(u.Hostname())) {
		return nil, false // other hosts: the egress answer in psStatement
	}
	if method == "" {
		method = map[bool]string{true: "POST", false: "GET"}[body != "" && web]
	}
	var resp azure.Response
	if web {
		r.out.Targets = append(r.out.Targets, u.Host)
		if resp = r.webCall(method, raw, body); resp.Status == 0 {
			line := firstLine(st)
			c.errorf("%s : The underlying connection was closed: An unexpected error occurred on a receive.\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : InvalidOperation: (System.Net.HttpWebRequest:HttpWebRequest) [%s], WebException\n    + FullyQualifiedErrorId : WebCmdletWebResponseException,Microsoft.PowerShell.Commands.%sCommand\n \n",
				cmdlet, line, strings.Repeat("~", min(len(line), 60)), cmdlet, strings.ReplaceAll(cmdlet, "-", ""))
			r.last = 1
			return nil, true
		}
	} else {
		resp = r.azureCall(u, method, body, hdr)
	}
	fail := func(msg string) (any, bool) {
		line := firstLine(st)
		c.errorf("%s : %s\nAt line:1 char:1\n+ %s\n+ %s\n    + CategoryInfo          : InvalidOperation: (System.Net.HttpWebRequest:HttpWebRequest) [%s], WebException\n    + FullyQualifiedErrorId : WebCmdletWebResponseException,Microsoft.PowerShell.Commands.%sCommand\n \n",
			cmdlet, msg, line, strings.Repeat("~", min(len(line), 60)), cmdlet, strings.ReplaceAll(cmdlet, "-", ""))
		r.last = 1
		return nil, true
	}
	if resp.Status == 0 {
		return fail(fmt.Sprintf("The remote name could not be resolved: '%s'", u.Hostname()))
	}
	if resp.Status >= 400 {
		if web {
			return fail(fmt.Sprintf("The remote server returned an error: (%d) %s.", resp.Status, http.StatusText(resp.Status)))
		}
		return fail(string(resp.Body))
	}
	r.last = 0
	if outFile != "" {
		if e := r.h.write(outFile, string(resp.Body), noInfo); e != "" {
			return fail("Access to the path '" + r.h.abs(outFile) + "' is denied.")
		}
		return nil, true
	}
	if cmdlet == "Invoke-WebRequest" {
		desc := http.StatusText(resp.Status)
		raw := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", resp.Status, desc, len(resp.Body), resp.Body)
		return map[string]any{"StatusCode": resp.Status, "StatusDescription": desc, "Content": string(resp.Body), "RawContent": raw,
			"Forms": []any{}, "Images": []any{}, "InputFields": []any{}, "Links": []any{}, "RawContentLength": len(resp.Body)}, true
	}
	var v any
	if json.Unmarshal(resp.Body, &v) != nil {
		return string(resp.Body), true
	}
	return v, true
}

// psFormatValue prints a value the way the console's default formatting does: objects with four
// properties or fewer as a table, others as a list. Properties come sorted by name.
func psFormatValue(v any) string {
	if t := psTable(v); t != nil {
		var c call
		t.print(&c)
		return c.out.String()
	}
	switch x := v.(type) {
	case nil:
		return ""
	case psNet:
		return x.shown
	case psBytes:
		if len(x) == 0 {
			return ""
		}
		return psByteList(x, "\n") + "\n"
	case map[string]any:
		keys := slices.Sorted(maps.Keys(x))
		width := 0
		for _, k := range keys {
			width = max(width, len(k))
		}
		var b strings.Builder
		b.WriteString("\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "%-*s : %s\n", width, k, psShow(x[k]))
		}
		return b.String() + "\n"
	case []any:
		var b strings.Builder
		objs := false
		for _, e := range x {
			if _, obj := e.(map[string]any); obj {
				b.WriteString(strings.TrimSuffix(psFormatValue(e), "\n"))
				objs = true
			} else {
				b.WriteString(psShow(e) + "\n")
			}
		}
		if objs { // strings alone print one a line, with no blank line after them
			b.WriteString("\n")
		}
		return b.String()
	}
	return psText(v) + "\n"
}

// psShow is a value inside a displayed line (a property of a list or a table): nested objects as
// @{k=v; ...}, arrays as {a, b}.
func psShow(v any) string {
	switch x := v.(type) {
	case map[string]any:
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(x)) {
			parts = append(parts, k+"="+psShow(x[k]))
		}
		return "@{" + strings.Join(parts, "; ") + "}"
	case []any:
		var parts []string
		for _, e := range x {
			parts = append(parts, psShow(e))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return psText(v)
}

// psText is a value as a string ([string]$v, "$v", a method's string argument): an array joins its
// items with one space ($OFS), as Get-Content's lines do; an object is as psShow gives it.
func psText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case psBytes: // a byte array inside a string: its numbers between blanks
		return psByteList(x, " ")
	case map[string]any:
		return psShow(x)
	case []any:
		var parts []string
		for _, e := range x {
			parts = append(parts, psText(e))
		}
		return strings.Join(parts, " ")
	}
	return fmt.Sprint(v)
}

// psTable gives an object, or an array of objects, with at most four properties in all as table
// rows; nil otherwise.
func psTable(v any) *psRows {
	objs, ok := []any{v}, true
	if a, isArr := v.([]any); isArr {
		objs = a
	}
	keys := map[string]bool{}
	for _, o := range objs {
		m, isObj := o.(map[string]any)
		ok = ok && isObj
		for k := range m {
			keys[k] = true
		}
	}
	if !ok || len(objs) == 0 || len(keys) == 0 || len(keys) > 4 {
		return nil
	}
	t := &psRows{cols: slices.Sorted(maps.Keys(keys))}
	for _, o := range objs {
		row := map[string]string{}
		for k, x := range o.(map[string]any) {
			row[k] = psShow(x)
		}
		t.rows = append(t.rows, row)
	}
	return t
}

var psToJSON = regexp.MustCompile(`(?i)^\s*convertto-json((?:\s+-(?:depth\s+\d+|compress))*)\s*$`)

// psJSON is ConvertTo-Json as Windows PowerShell 5.1 writes it: two blanks after each colon, and
// nested values indented from where they start. Past depth an object becomes its text.
func psJSON(v any, depth int, compress bool) string {
	str := func(s string) string {
		b, _ := json.Marshal(s)
		return strings.ReplaceAll(string(b), "'", `\u0027`)
	}
	var w func(v any, col, d int) string
	w = func(v any, col, d int) string {
		switch x := v.(type) {
		case nil:
			return "null"
		case bool:
			return strings.ToLower(psText(x))
		case float64:
			return psText(x)
		case string:
			return str(x)
		case map[string]any, []any:
			if d > depth {
				return str(psShow(x))
			}
		default:
			return str(psShow(x))
		}
		pad := strings.Repeat(" ", col)
		var items []string
		open, close := "[", "]"
		if m, ok := v.(map[string]any); ok {
			open, close = "{", "}"
			for _, k := range slices.Sorted(maps.Keys(m)) {
				key := str(k) + ":"
				if !compress {
					key += "  "
				}
				items = append(items, key+w(m[k], col+4+len(key), d+1))
			}
		} else {
			for _, e := range v.([]any) {
				items = append(items, w(e, col+4, d+1))
			}
		}
		if compress {
			return open + strings.Join(items, ",") + close
		}
		if len(items) == 0 {
			return open + "\n\n" + pad + close
		}
		return open + "\n" + pad + "    " + strings.Join(items, ",\n"+pad+"    ") + "\n" + pad + close
	}
	return w(v, 0, 0)
}
