package winshell

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A small object pipeline for the cmdlets operators filter most: a source cmdlet gives rows,
// Where-Object, Select-Object, Sort-Object and Measure-Object work on them, and the result prints
// as PowerShell would: a table for four or fewer properties, a list otherwise.
// Properties are strings; numeric comparisons parse both sides, which is all a filter needs.

type psRows struct {
	cols   []string // properties shown by default, in order
	rows   []map[string]string
	list   bool     // Format-List asked for
	view   bool     // the type has a table view whatever its width (until Select-Object picks properties)
	header string   // printed before a table, e.g. Get-ChildItem's "Directory:"
	lcols  []string // Format-List's view, when the type has its own
}

var (
	psWhere   = regexp.MustCompile(`(?i)^\s*(?:where-object|where|\?)\s+(?:\{\s*\$_\.(\w+)\s+(-\w+)\s+(.+?)\s*\}|(\w+)\s+(-\w+)\s+(.+?))\s*$`)
	psSelect  = regexp.MustCompile(`(?i)^\s*(?:select-object|select)\s+(.+?)\s*$`)
	psSort    = regexp.MustCompile(`(?i)^\s*(?:sort-object|sort)(?:\s+(?:-property\s+)?(\w+))?(\s+-desc\w*)?\s*$`)
	psMeasure = regexp.MustCompile(`(?i)^\s*(?:measure-object|measure)((?:\s+-?[\w*]+)*)\s*$`)
	psFmt     = regexp.MustCompile(`(?i)^\s*(fl|ft|format-list|format-table|out-string|out-default)(?:\s+(.+?))?\s*$`)
)

// psObjects runs "source | stage | ..." when every stage is an object stage; false leaves it to the text path.
func (r *run) psObjects(c *call, parts []string) bool {
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts[1:] {
		if !psWhere.MatchString(p) && !psSelect.MatchString(p) && !psSort.MatchString(p) && !psMeasure.MatchString(p) && !psFmt.MatchString(p) {
			return false
		}
	}
	src, ok := r.psSource(c, strings.TrimSpace(parts[0]))
	if !ok {
		return false
	}
	if src == nil {
		return true // the source printed its error
	}
	var expand []string
	for _, p := range parts[1:] {
		switch {
		case psWhere.MatchString(p):
			m := psWhere.FindStringSubmatch(p)
			prop, op, val := m[1], m[2], m[3]
			if prop == "" {
				prop, op, val = m[4], m[5], m[6]
			}
			keep, ok := psCompare(op, unquote(val))
			if !ok {
				return false
			}
			src.rows = slices.DeleteFunc(src.rows, func(row map[string]string) bool { return !keep(psProp(row, prop)) })
		case psSort.MatchString(p):
			m := psSort.FindStringSubmatch(p)
			prop := m[1]
			if prop == "" && len(src.cols) > 0 {
				prop = src.cols[len(src.cols)-1]
			}
			slices.SortStableFunc(src.rows, func(a, b map[string]string) int {
				x, y := psProp(a, prop), psProp(b, prop)
				fx, ex := strconv.ParseFloat(x, 64)
				fy, ey := strconv.ParseFloat(y, 64)
				c := strings.Compare(strings.ToLower(x), strings.ToLower(y))
				if ex == nil && ey == nil {
					c = map[bool]int{true: -1, false: 1}[fx < fy]
					if fx == fy {
						c = 0
					}
				}
				if m[2] != "" {
					return -c
				}
				return c
			})
		case psMeasure.MatchString(p):
			var prop string
			want := map[string]bool{}
			f := strings.Fields(psMeasure.FindStringSubmatch(p)[1])
			for i := 0; i < len(f); i++ {
				switch a := strings.ToLower(f[i]); {
				case len(a) > 1 && strings.HasPrefix("-property", a) && i+1 < len(f):
					i++
					prop = f[i]
				case len(a) > 1 && a[0] == '-':
					for _, k := range []string{"Sum", "Average", "Maximum", "Minimum"} {
						if strings.HasPrefix(strings.ToLower(k), a[1:]) && len(a) >= 3 || a == "-s" && k == "Sum" {
							want[k] = true
						}
					}
				default:
					prop = f[i]
				}
			}
			var vals []float64
			if expand != nil {
				for _, v := range expand {
					x, err := strconv.ParseFloat(v, 64)
					if err != nil && len(want) > 0 {
						return false // a string in a sum: PowerShell's own error, the model's
					}
					vals = append(vals, x)
				}
			} else {
				for _, row := range src.rows {
					v := row[prop]
					if prop != "" {
						v = psProp(row, prop)
					}
					x, err := strconv.ParseFloat(v, 64)
					if len(want) > 0 && err != nil {
						return false
					}
					vals = append(vals, x)
				}
			}
			row := map[string]string{"Count": fmt.Sprint(len(vals)), "Property": prop}
			if len(vals) > 0 {
				sum, lo, hi := 0.0, vals[0], vals[0]
				for _, x := range vals {
					sum, lo, hi = sum+x, min(lo, x), max(hi, x)
				}
				for k, x := range map[string]float64{"Sum": sum, "Average": sum / float64(len(vals)), "Maximum": hi, "Minimum": lo} {
					if want[k] {
						row[k] = strconv.FormatFloat(x, 'f', -1, 64)
					}
				}
			}
			src = &psRows{cols: []string{"Count", "Average", "Sum", "Maximum", "Minimum", "Property"}, rows: []map[string]string{row}, list: true}
			expand = nil
		case psFmt.MatchString(p):
			m := psFmt.FindStringSubmatch(p)
			l := strings.ToLower(m[1])
			if l == "fl" || l == "format-list" {
				src.list = true
			}
			if l == "ft" || l == "format-table" {
				src.list = false
			}
			if m[2] != "" && m[2] != "*" && !strings.HasPrefix(m[2], "-") {
				src.cols, src.header = psPropList(m[2], src), ""
				src.view = !src.list
			}
		default:
			args := argv(psSelect.FindStringSubmatch(p)[1])
			for i := 0; i < len(args); i++ {
				a := strings.ToLower(args[i])
				next := ""
				if i+1 < len(args) {
					next = args[i+1]
				}
				switch {
				case strings.HasPrefix(a, "-exp"):
					expand = []string{}
					for _, row := range src.rows {
						if v := psProp(row, next); v != "" {
							expand = append(expand, v)
						}
					}
					i++
				case a == "-first" || a == "-last":
					n, err := strconv.Atoi(next)
					if err != nil {
						return false
					}
					if expand != nil {
						n = min(n, len(expand))
						expand = map[bool][]string{true: expand[:n], false: expand[len(expand)-n:]}[a == "-first"]
					} else {
						n = min(n, len(src.rows))
						src.rows = map[bool][]map[string]string{true: src.rows[:n], false: src.rows[len(src.rows)-n:]}[a == "-first"]
					}
					i++
				case a == "-unique":
				case a == "-property":
				case strings.HasPrefix(a, "-"):
					return false
				default:
					if args[i] != "*" {
						src.cols, src.view, src.header = psPropList(args[i], src), false, ""
					}
					src.list = src.list || args[i] == "*"
				}
			}
		}
	}
	if expand != nil {
		for _, v := range expand {
			c.printf("%s\n", v)
		}
		return true
	}
	src.print(c)
	return true
}

func psPropList(s string, src *psRows) []string {
	var cols []string
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if len(src.rows) > 0 {
			for k := range src.rows[0] {
				if strings.EqualFold(k, f) {
					f = k
				}
			}
		}
		if f != "" {
			cols = append(cols, f)
		}
	}
	return cols
}

func psProp(row map[string]string, name string) string {
	if v, ok := row[name]; ok {
		return v
	}
	for k, v := range row {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// psCompare is a Where-Object comparison operator against a constant.
func psCompare(op, want string) (func(string) bool, bool) {
	op = strings.ToLower(op)
	neg := strings.HasPrefix(op, "-not") || op == "-ne"
	num := func(v string, f func(a, b float64) bool) bool {
		a, e1 := strconv.ParseFloat(v, 64)
		b, e2 := strconv.ParseFloat(want, 64)
		return e1 == nil && e2 == nil && f(a, b)
	}
	switch op {
	case "-eq", "-ne", "-ieq", "-ine":
		return func(v string) bool { return strings.EqualFold(v, want) != neg }, true
	case "-like", "-notlike", "-ilike":
		re, err := regexp.Compile("(?is)^" + strings.ReplaceAll(strings.ReplaceAll(regexp.QuoteMeta(want), `\*`, ".*"), `\?`, ".") + "$")
		if err != nil {
			return nil, false
		}
		return func(v string) bool { return re.MatchString(v) != neg }, true
	case "-match", "-notmatch", "-imatch":
		re, err := regexp.Compile("(?i)" + want)
		if err != nil {
			return nil, false
		}
		return func(v string) bool { return re.MatchString(v) != neg }, true
	case "-gt":
		return func(v string) bool { return num(v, func(a, b float64) bool { return a > b }) }, true
	case "-ge":
		return func(v string) bool { return num(v, func(a, b float64) bool { return a >= b }) }, true
	case "-lt":
		return func(v string) bool { return num(v, func(a, b float64) bool { return a < b }) }, true
	case "-le":
		return func(v string) bool { return num(v, func(a, b float64) bool { return a <= b }) }, true
	}
	return nil, false
}

func (t *psRows) print(c *call) {
	if len(t.rows) == 0 {
		return
	}
	if t.list || len(t.cols) > 4 && !t.view {
		if t.list && t.view && t.lcols != nil {
			t.cols = t.lcols
		}
		w := 0
		for _, k := range t.cols {
			w = max(w, len(k))
		}
		c.printf("\n")
		for _, row := range t.rows {
			c.printf("\n")
			for _, k := range t.cols {
				c.printf("%-*s : %s\n", w, k, psProp(row, k))
			}
		}
		c.printf("\n\n\n")
		return
	}
	w := make([]int, len(t.cols))
	right := make([]bool, len(t.cols)) // numbers align right, header included
	for i, k := range t.cols {
		w[i], right[i] = len(k), true
		for _, row := range t.rows {
			v := psProp(row, k)
			w[i] = max(w[i], len(v))
			if _, err := strconv.ParseFloat(v, 64); err != nil && v != "" {
				right[i] = false
			}
		}
	}
	line := func(get func(i int, k string) string) {
		var b strings.Builder
		for i, k := range t.cols {
			switch {
			case right[i]:
				fmt.Fprintf(&b, "%*s ", w[i], get(i, k))
			case i == len(t.cols)-1:
				b.WriteString(get(i, k))
			default:
				fmt.Fprintf(&b, "%-*s ", w[i], get(i, k))
			}
		}
		c.printf("%s\n", strings.TrimRight(b.String(), " "))
	}
	c.printf("%s\n", t.header)
	line(func(_ int, k string) string { return k })
	line(func(i int, k string) string { return strings.Repeat("-", len(k)) })
	for _, row := range t.rows {
		line(func(_ int, k string) string { return psProp(row, k) })
	}
	c.printf("\n\n")
}

// psSource gives the rows of a source cmdlet. nil rows with ok means the cmdlet printed an error.
func (r *run) psSource(c *call, st string) (*psRows, bool) {
	words := fields(st)
	if len(words) == 0 {
		return nil, false
	}
	arg := ""
	for i := 1; i < len(words); i++ {
		if l := strings.ToLower(words[i]); l == "-path" || l == "-literalpath" || l == "-name" {
			if i+1 < len(words) {
				arg = words[i+1]
			}
			i++
		} else if !strings.HasPrefix(l, "-") && arg == "" {
			arg = words[i]
		}
	}
	h := r.h
	switch strings.ToLower(words[0]) {
	case "get-process", "ps", "gps":
		t := &psRows{cols: []string{"Handles", "NPM(K)", "PM(K)", "WS(K)", "CPU(s)", "Id", "SI", "ProcessName"}}
		for _, p := range r.procs() {
			v := h.hash(p.Name + fmt.Sprint(p.PID))
			name := strings.TrimSuffix(p.Name, ".exe")
			if arg != "" && !strings.EqualFold(arg, name) {
				continue
			}
			t.rows = append(t.rows, map[string]string{"Handles": fmt.Sprint(80 + v%900), "NPM(K)": fmt.Sprint(5 + v%40), "PM(K)": fmt.Sprint(p.MemK * 7 / 10),
				"WS(K)": fmt.Sprint(p.MemK), "CPU(s)": fmt.Sprintf("%.2f", float64(v%5000)/100), "Id": fmt.Sprint(p.PID), "SI": fmt.Sprint(p.Sess),
				"ProcessName": name, "Name": name, "CPU": fmt.Sprintf("%.6f", float64(v%5000)/100), "SessionId": fmt.Sprint(p.Sess), "WorkingSet": fmt.Sprint(p.MemK * 1024)})
		}
		t.view, t.lcols = true, []string{"Id", "Handles", "CPU", "SI", "Name"}
		return t, true
	case "get-service", "gsv":
		t := &psRows{cols: []string{"Status", "Name", "DisplayName"}}
		all, running := allServices(r.h.AppLocker)
		for _, s := range all {
			st, start := "Stopped", "Manual"
			if running[s[0]] {
				st, start = "Running", "Automatic"
			}
			t.rows = append(t.rows, map[string]string{"Status": st, "Name": s[0], "DisplayName": s[1], "ServiceName": s[0], "StartType": start})
		}
		return t, true
	case "get-localuser":
		t := &psRows{cols: []string{"Name", "Enabled", "Description"}}
		for _, u := range h.Local {
			en, desc := "True", ""
			switch strings.ToLower(u) {
			case "administrator":
				desc = "Built-in account for administering the computer/domain"
			case "guest":
				en, desc = "False", "Built-in account for guest access to the computer/domain"
			case "defaultaccount":
				en, desc = "False", "A user account managed by the system."
			case "wdagutilityaccount":
				en, desc = "False", "A user account managed and used by the system for Windows Defender Application Guard scenarios."
			}
			t.rows = append(t.rows, map[string]string{"Name": u, "Enabled": en, "Description": desc})
		}
		return t, true
	case "get-childitem", "gci", "ls", "dir":
		if arg == "" {
			arg = "."
		}
		p := h.abs(arg)
		canon, isDir, ok := h.find(p)
		if !ok || !h.canRead(canon) {
			r.psDir(c, arg) // prints the error
			return nil, true
		}
		entries := []string{canon}
		if isDir {
			entries = r.children(canon)
		}
		dir := parent(canon)
		if isDir {
			dir = canon
		}
		t := &psRows{cols: []string{"Mode", "LastWriteTime", "Length", "Name"}, view: true, header: "\n    Directory: " + dir + "\n\n"}
		for _, e := range entries {
			_, d, _ := h.find(e)
			tm := h.mtime(e)
			mode, size := "-a----", fmt.Sprint(h.size(e))
			if d {
				mode, size = "d-----", ""
			}
			ext := ""
			if i := strings.LastIndexByte(base(e), '.'); i > 0 && !d {
				ext = base(e)[i:]
			}
			t.rows = append(t.rows, map[string]string{"Mode": mode, "LastWriteTime": tm.Format("1/2/2006   3:04 PM"), "Length": size, "Name": base(e),
				"FullName": e, "Extension": ext, "PSIsContainer": map[bool]string{true: "True", false: "False"}[d], "DirectoryName": parent(e)})
		}
		return t, true
	}
	return nil, false
}
