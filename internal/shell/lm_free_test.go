package shell

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// lmFree runs free with args and gives what it printed and the memory it read. The memory moves
// every memBucket, so a run that crossed one is run again.
func lmFree(t *testing.T, h *Host, args string) (Out, memInfo) {
	t.Helper()
	for range 5 {
		m := h.mem()
		o := Run(h.Clone(), "free "+args, "")
		if h.mem() == m {
			return o, m
		}
	}
	t.Fatalf("free %s: the memory moved on every try", args)
	return Out{}, memInfo{}
}

// lmRows are free's rows by label, their fields after it.
func lmRows(out string) map[string][]string {
	rows := map[string][]string{}
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n")[1:] {
		f := strings.Fields(l)
		rows[f[0]] = f[1:]
	}
	return rows
}

// free's units and -l, -t and -w rows and columns are procps-ng 3.3.17's, from the memory -k and
// /proc/meminfo show, so none go to the model.
func TestLmFreeUnits(t *testing.T) {
	h := mfxHost(t)
	const header = "               total        used        free      shared  buff/cache   available\n"
	const wide = "               total        used        free      shared     buffers       cache   available\n"
	for _, c := range []struct {
		args string
		kb   func(int64) int64 // a size in kB as the unit shows it
	}{
		{"", func(k int64) int64 { return k }},
		{"-k", func(k int64) int64 { return k }},
		{"--kibi", func(k int64) int64 { return k }},
		{"-b", func(k int64) int64 { return k * 1024 }},
		{"--bytes", func(k int64) int64 { return k * 1024 }},
		{"--si -b", func(k int64) int64 { return k * 1024 }},
		{"-m", func(k int64) int64 { return k / 1024 }},
		{"--mebi", func(k int64) int64 { return k / 1024 }},
		{"-g", func(k int64) int64 { return k >> 20 }},
		{"--gibi", func(k int64) int64 { return k >> 20 }},
		{"--tebi", func(k int64) int64 { return k >> 30 }},
		{"--pebi", func(k int64) int64 { return k >> 40 }},
		{"--kilo", func(k int64) int64 { return k * 1024 / 1000 }},
		{"--si -k", func(k int64) int64 { return k * 1024 / 1000 }},
		{"--mega", func(k int64) int64 { return k * 1024 / 1e6 }},
		{"--si -m", func(k int64) int64 { return k * 1024 / 1e6 }},
		{"-m --si", func(k int64) int64 { return k * 1024 / 1e6 }},
		{"--giga", func(k int64) int64 { return k * 1024 / 1e9 }},
		{"--si -g", func(k int64) int64 { return k * 1024 / 1e9 }},
		{"--tera", func(k int64) int64 { return k * 1024 / 1e12 }},
		{"--peta", func(k int64) int64 { return k * 1024 / 1e15 }},
		{"-mt", func(k int64) int64 { return k / 1024 }},
		{"-t -m", func(k int64) int64 { return k / 1024 }},
		{"--total --mebi", func(k int64) int64 { return k / 1024 }},
		{"-gw", func(k int64) int64 { return k >> 20 }},
		{"-w", func(k int64) int64 { return k }},
		{"--wide --giga", func(k int64) int64 { return k * 1024 / 1e9 }},
		{"-bt", func(k int64) int64 { return k * 1024 }},
		{"-twm", func(k int64) int64 { return k / 1024 }},
		{"-l", func(k int64) int64 { return k }},
		{"--lohi -m", func(k int64) int64 { return k / 1024 }},
		{"-lt --mega", func(k int64) int64 { return k * 1024 / 1e6 }},
		{"--to --gib", func(k int64) int64 { return k >> 20 }}, // getopt takes a unique abbreviation
		{"--w --by", func(k int64) int64 { return k * 1024 }},
	} {
		o, m := lmFree(t, h, c.args)
		if o.Exit != 0 || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("free %s: exit %d %q uncovered %q", c.args, o.Exit, o.Stderr, o.Uncovered)
			continue
		}
		has := func(short byte, name string) bool { // -w or a --wide abbreviation
			for _, w := range strings.Fields(c.args) {
				if strings.HasPrefix(w, "--") && strings.HasPrefix(name, w[2:]) || !strings.HasPrefix(w, "--") && strings.IndexByte(w, short) > 0 {
					return true
				}
			}
			return false
		}
		isWide, isTotal, isLohi := has('w', "wide"), has('t', "total"), has('l', "lohi")
		want := []string{"Mem:"}
		mem := []int64{m.total, m.used(), m.free, m.shared, m.buffers + m.cached + m.slab, m.avail}
		if isWide {
			mem = []int64{m.total, m.used(), m.free, m.shared, m.buffers, m.cached + m.slab, m.avail}
		}
		rows := map[string][]int64{"Mem:": mem, "Swap:": {m.swap, 0, m.swap}}
		if isLohi {
			rows["Low:"], rows["High:"] = []int64{m.total, m.total - m.free, m.free}, []int64{0, 0, 0}
			want = append(want, "Low:", "High:")
		}
		want = append(want, "Swap:")
		if isTotal {
			rows["Total:"] = []int64{m.total + m.swap, m.used(), m.free + m.swap}
			want = append(want, "Total:")
		}
		lines := strings.Split(strings.TrimSuffix(o.Stdout, "\n"), "\n")
		if wantHead := map[bool]string{false: header, true: wide}[isWide]; lines[0]+"\n" != wantHead {
			t.Errorf("free %s header: %q", c.args, lines[0])
		}
		got := lmRows(o.Stdout)
		if len(lines) != len(want)+1 || len(got) != len(want) {
			t.Errorf("free %s: rows %q, want %q", c.args, o.Stdout, want)
			continue
		}
		for i, label := range want {
			var w []string
			for _, kb := range rows[label] {
				w = append(w, fmt.Sprint(c.kb(kb)))
			}
			if !strings.HasPrefix(lines[i+1], label) || strings.Join(got[label], " ") != strings.Join(w, " ") {
				t.Errorf("free %s %s %q, want %q", c.args, label, got[label], w)
			}
		}
	}
	// procps's columns: the label in 9, the first size in 11, the others in 12.
	sp := strings.Repeat
	if o, _ := lmFree(t, h, "-b"); !strings.Contains(o.Stdout, "\nSwap:"+sp(" ", 5)+"2147479552"+sp(" ", 11)+"0"+sp(" ", 2)+"2147479552\n") {
		t.Errorf("free -b:\n%s", o.Stdout)
	}
	if o, _ := lmFree(t, h, "-lt"); !strings.Contains(o.Stdout, "\nHigh:"+sp(" ", 14)+"0"+sp(" ", 11)+"0"+sp(" ", 11)+"0\nSwap:"+sp(" ", 8)+"2097148"+sp(" ", 11)+"0"+sp(" ", 5)+"2097148\nTotal:") {
		t.Errorf("free -lt:\n%s", o.Stdout)
	}
}

// free -h is procps 3.3.17's scale_size: x.y if it fits, else the whole part, in the smallest unit
// that fits in 5 characters (IEC, Gi) or, with --si, 4 (G); B for a size under 10000 bytes.
func TestLmFreeHuman(t *testing.T) {
	h := mfxHost(t)
	if m := h.mem(); m.total != 8135660 || m.shared != 12544 || m.swap != 2097148 {
		t.Fatalf("memory %+v", m)
	}
	iec, si := regexp.MustCompile(`^(?:\d+B|\d+(?:\.\d)?[KMGTP]i)$`), regexp.MustCompile(`^(?:\d+B|\d+(?:\.\d)?[KMGTP])$`)
	for _, c := range []struct {
		args                 string
		total, shared, swap0 string
		re                   *regexp.Regexp
		width                int
	}{
		{"-h", "7.8Gi", "12Mi", "2.0Gi", iec, 5},
		{"--human", "7.8Gi", "12Mi", "2.0Gi", iec, 5},
		{"-hm", "7.8Gi", "12Mi", "2.0Gi", iec, 5},
		{"-h --si", "8.3G", "12M", "2.1G", si, 4},
		{"--si -h", "8.3G", "12M", "2.1G", si, 4},
		{"-ht", "7.8Gi", "12Mi", "2.0Gi", iec, 5},
		{"-hw", "7.8Gi", "12Mi", "2.0Gi", iec, 5},
	} {
		o, _ := lmFree(t, h, c.args)
		rows := lmRows(o.Stdout)
		if o.Exit != 0 || len(o.Uncovered) > 0 || len(rows["Mem:"]) < 6 || len(rows["Swap:"]) != 3 {
			t.Errorf("free %s: %+v", c.args, o)
			continue
		}
		mem, swap := rows["Mem:"], rows["Swap:"]
		if mem[0] != c.total || mem[3] != c.shared || swap[0] != c.swap0 || swap[1] != "0B" || swap[2] != c.swap0 {
			t.Errorf("free %s:\n%s", c.args, o.Stdout)
		}
		for _, r := range rows {
			for _, v := range r {
				if !c.re.MatchString(v) || len(v) > c.width {
					t.Errorf("free %s: %q", c.args, v)
				}
			}
		}
		if tot := rows["Total:"]; strings.Contains(c.args, "t") && (len(tot) != 3 || tot[0] != "9.8Gi") {
			t.Errorf("free %s Total: %q", c.args, tot)
		}
	}
}

// Two units are free's own error; the repeat options, --help, -V, an ambiguous abbreviation and an
// operand go to the model.
func TestLmFreeErrors(t *testing.T) {
	h := mfxHost(t)
	for _, args := range []string{"-m -g", "-mg", "--kilo --mega", "-b --kibi", "-k -k"} {
		if o := Run(h.Clone(), "free "+args, ""); o.Exit != 1 || o.Stdout != "" || o.Stderr != "free: Multiple unit options doesn't make sense.\n" || len(o.Uncovered) > 0 {
			t.Errorf("free %s: %+v", args, o)
		}
	}
	for _, args := range []string{"-s 1", "-c 2", "-s1", "--seconds=1", "--help", "-V", "--version", "--g", "--gi", "--t", "x", "-x", "--kilo=1"} {
		if o := Run(h.Clone(), "free "+args, ""); len(o.Uncovered) != 1 {
			t.Errorf("free %s: %+v", args, o)
		}
	}
}
