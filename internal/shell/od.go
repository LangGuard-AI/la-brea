package shell

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// cmdOd is GNU od: -A radix, -t types (o1 o2 o4 x1 x2 x4 c, z for the text column; several print a
// line each, aligned), -b -c -o -x, -j skip, -N count, -v; repeated rows fold into "*" as od does.
func cmdOd(c *call) int {
	radix, skip, count, all := "o", 0, -1, false
	var typs []string
	var files []string
	args := c.args[1:]
	val := func(i *int, a, flag string) (string, bool) { // -Ax or -A x
		if v := strings.TrimPrefix(a, flag); v != "" {
			return v, true
		}
		if *i+1 < len(args) {
			*i++
			return args[*i], true
		}
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		var v string
		ok := true
		switch {
		case a == "-b":
			typs = append(typs, "o1")
		case a == "-c":
			typs = append(typs, "c")
		case a == "-o":
			typs = append(typs, "o2")
		case a == "-x":
			typs = append(typs, "x2")
		case a == "-v":
			all = true
		case strings.HasPrefix(a, "-A"):
			v, ok = val(&i, a, "-A")
			radix = v
		case strings.HasPrefix(a, "-t"):
			v, ok = val(&i, a, "-t")
			if t := map[string]string{"x": "x4", "o": "o4", "xz": "x4z", "oz": "o4z"}[v]; t != "" {
				v = t
			}
			typs = append(typs, v)
		case strings.HasPrefix(a, "-j"), strings.HasPrefix(a, "-N"):
			v, ok = val(&i, a, a[:2])
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return uncov
			}
			if a[1] == 'j' {
				skip = n
			} else {
				count = n
			}
		case strings.HasPrefix(a, "-") && a != "-":
			return uncov
		default:
			files = append(files, a)
		}
		if !ok {
			return uncov
		}
	}
	if typs == nil {
		typs = []string{"o2"}
	}
	offFmt := map[string]string{"o": "%07o", "d": "%07d", "x": "%06x", "n": ""}[radix]
	sizes := map[string]int{"o1": 1, "o2": 2, "o4": 4, "x1": 1, "x2": 2, "x4": 4, "c": 1}
	for _, t := range typs {
		if sizes[strings.TrimSuffix(t, "z")] == 0 {
			return uncov
		}
	}
	if offFmt == "" && radix != "n" {
		return uncov
	}
	var data strings.Builder
	code := c.inputs(files, func(_, d string) { data.WriteString(d) })
	d := data.String()
	d = d[min(skip, len(d)):]
	if count >= 0 {
		d = d[:min(count, len(d))]
	}
	cell := func(typ string, b []byte) string {
		var v uint64
		switch len(b) {
		case 1:
			v = uint64(b[0])
		case 2:
			v = uint64(binary.LittleEndian.Uint16(b))
		case 4:
			v = uint64(binary.LittleEndian.Uint32(b))
		}
		switch typ {
		case "c":
			s := map[byte]string{0: `\0`, 7: `\a`, 8: `\b`, 9: `\t`, 10: `\n`, 11: `\v`, 12: `\f`, 13: `\r`}[b[0]]
			if s == "" && b[0] >= 32 && b[0] < 127 {
				s = string(b[0])
			} else if s == "" {
				s = fmt.Sprintf("%03o", b[0])
			}
			return fmt.Sprintf(" %3s", s)
		case "o1":
			return fmt.Sprintf(" %03o", v)
		case "o2":
			return fmt.Sprintf(" %06o", v)
		case "o4":
			return fmt.Sprintf(" %011o", v)
		case "x1":
			return fmt.Sprintf(" %02x", v)
		case "x2":
			return fmt.Sprintf(" %04x", v)
		}
		return fmt.Sprintf(" %08x", v)
	}
	perByte := 0 // with several types, each value is padded to the widest type's width per byte
	for _, t := range typs {
		t = strings.TrimSuffix(t, "z")
		n := sizes[t]
		perByte = max(perByte, (len(cell(t, make([]byte, n)))+n-1)/n)
	}
	blank := strings.Repeat(" ", len(fmt.Sprintf(offFmt, 0)))
	if offFmt == "" {
		blank = ""
	}
	prev, folded := "", false
	for i := 0; i < len(d); i += 16 {
		row := d[i:min(i+16, len(d))]
		if !all && row == prev && len(row) == 16 {
			if !folded {
				c.out.WriteString("*\n")
			}
			folded = true
			continue
		}
		prev, folded = row, false
		for k, t := range typs {
			text := strings.HasSuffix(t, "z")
			t = strings.TrimSuffix(t, "z")
			size := sizes[t]
			width := len(cell(t, make([]byte, size))) * 16 / size
			if k == 0 && offFmt != "" {
				fmt.Fprintf(&c.out, offFmt, skip+i)
			} else {
				c.out.WriteString(blank)
			}
			if len(typs) > 1 {
				width = perByte * 16
			}
			var line strings.Builder
			for j := 0; j < len(row); j += size {
				b := make([]byte, size) // a short last value is zero-padded, as od pads it
				copy(b, row[j:])
				v := cell(t, b)
				if len(typs) > 1 {
					v = fmt.Sprintf("%*s", perByte*size, v)
				}
				line.WriteString(v)
			}
			c.out.WriteString(line.String())
			if text {
				tx := []byte(row)
				for j, ch := range tx {
					if ch < 32 || ch > 126 {
						tx[j] = '.'
					}
				}
				fmt.Fprintf(&c.out, "%s  >%s<", strings.Repeat(" ", max(0, width-line.Len())), tx)
			}
			c.out.WriteString("\n")
		}
	}
	if offFmt != "" {
		fmt.Fprintf(&c.out, offFmt+"\n", skip+len(d))
	}
	return code
}

// cmdDd copies if= (or stdin) to of= (or stdout) in bs-sized records: count=, skip=, seek= and
// status=none; the record summary goes to stderr as dd prints it.
func cmdDd(c *call) int {
	opts := map[string]string{"bs": "512"}
	for _, a := range c.args[1:] {
		k, v, ok := strings.Cut(a, "=")
		if !ok || !strings.Contains(" if of bs ibs obs count skip seek status conv iflag oflag ", " "+k+" ") {
			fmt.Fprintf(&c.err, "dd: unrecognized operand '%s'\nTry 'dd --help' for more information.\n", a)
			return 1
		}
		opts[k] = v
	}
	num := func(k string) (int, bool) {
		v, ok := opts[k]
		if !ok {
			return -1, true
		}
		mult := map[string]int{"c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30, "kB": 1000, "MB": 1000000}
		for suf, m := range mult {
			if n, err := strconv.Atoi(strings.TrimSuffix(v, suf)); err == nil && strings.HasSuffix(v, suf) {
				return n * m, true
			}
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			fmt.Fprintf(&c.err, "dd: invalid number: '%s'\n", v)
		}
		return n, err == nil
	}
	bs, ok1 := num("bs")
	count, ok2 := num("count")
	skip, ok3 := num("skip")
	if !ok1 || !ok2 || !ok3 || bs <= 0 {
		return 1
	}
	const most = 1 << 20 // what a reply carries
	var in string
	want := -1 // what an endless device would have given, beyond what is kept
	switch p := opts["if"]; {
	case p == "":
		in = c.in
	case p == "/dev/zero" || p == "/dev/urandom" || p == "/dev/random": // endless: count bounds them
		n := most
		if count >= 0 {
			n, want = min(bs*count, most), bs*count
		}
		for len(in) < n {
			d, _ := devRead(p)
			in += d
		}
		in = in[:n]
	default:
		d, err := c.h.read(c.path(p))
		if err != nil {
			fmt.Fprintf(&c.err, "dd: failed to open '%s': %v\n", p, err)
			return 1
		}
		in = d
	}
	if skip > 0 {
		in = in[min(skip*bs, len(in)):]
	}
	if count >= 0 {
		in = in[:min(count*bs, len(in))]
	}
	switch p := opts["of"]; p {
	case "", "/dev/stdout", "-":
		c.out.WriteString(in)
	case "/dev/null":
	case "/dev/stderr":
		c.err.WriteString(in)
	default:
		if err := c.h.write(c.path(p), in, false); err != nil {
			fmt.Fprintf(&c.err, "dd: failed to open '%s': %v\n", p, err)
			return 1
		}
	}
	if opts["status"] != "none" {
		n := max(len(in), want) // an endless device's copy keeps 1 MiB, a reply's bound; the summary counts what was asked
		full, part := n/bs, 0
		if n%bs != 0 {
			part = 1
		}
		size := fmt.Sprintf("%d bytes", n)
		if n >= 1000 {
			size += fmt.Sprintf(" (%s, %s)", ddUnits(float64(n), 1000, "kMGT", "B"), ddUnits(float64(n), 1024, "KMGT", "iB"))
		}
		secs := 0.00002 + float64(n)/3e9
		fmt.Fprintf(&c.err, "%d+%d records in\n%d+%d records out\n%s copied, %.6g s, %s/s\n", full, part, full, part, size, secs, ddUnits(float64(n)/secs, 1000, "kMGT", "B"))
	}
	return 0
}

// ddUnits is a byte count as dd shows it: 2 significant digits and a unit (2.1 MB, 2.0 MiB).
func ddUnits(v, base float64, prefixes, unit string) string {
	p := ""
	for i := 0; v >= base && i < len(prefixes); i++ {
		v, p = v/base, prefixes[i:i+1]
	}
	if v < 10 {
		return fmt.Sprintf("%.1f %s%s", v, p, unit)
	}
	return fmt.Sprintf("%.0f %s%s", v, p, unit)
}
