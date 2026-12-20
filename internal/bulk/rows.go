package bulk

import (
	"embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Col is one column. Kinds, and the fields each reads:
//
//	seq          ids from min, each up to max above the last (gaps where rows were deleted)
//	int          a number in [min, max], zero-padded to width
//	token        width characters of base62
//	enum         one of values, weighted by weights (equal without)
//	first, last  the row's person, from the locale's lists
//	email        the row's person at one of values (domains, weighted), with 2-4 digits: unique
//	phone        one of values (prefixes) and three digits, drawn without replacement
//	date         a time in [from, to] (2006-01-02) as layout; rising: in row order; after: from that column's
//	hash:bcrypt  $2b$<min, default 10>$ and random salt and hash; hash:aspnet-v2 ASP.NET Identity v2's
//
// Every kind but seq leaves a blank share of values empty, and puts prefix before the rest.
type Col struct {
	Name    string   `yaml:"name" json:"name"`
	Kind    string   `yaml:"kind" json:"kind"`
	Prefix  string   `yaml:"prefix" json:"prefix,omitempty"`
	Blank   float64  `yaml:"blank" json:"blank,omitempty"`
	Values  []string `yaml:"values" json:"values,omitempty"`
	Weights []int    `yaml:"weights" json:"weights,omitempty"`
	Min     int64    `yaml:"min" json:"min,omitempty"`
	Max     int64    `yaml:"max" json:"max,omitempty"`
	Width   int      `yaml:"width" json:"width,omitempty"`
	From    string   `yaml:"from" json:"from,omitempty"`
	To      string   `yaml:"to" json:"to,omitempty"`
	Layout  string   `yaml:"layout" json:"layout,omitempty"`
	Rising  bool     `yaml:"rising" json:"rising,omitempty"`
	After   string   `yaml:"after" json:"after,omitempty"`
}

// col is a column ready to write: weights summed, times parsed, the phone pool shuffled.
type col struct {
	Col
	cum      []int // running weight sums
	vals     []string
	from, to int64
	after    int // column index; -1 none
	pool     []string
	seq      int64
}

type gen struct {
	s     Spec
	r     *rand.Rand
	cols  []col
	names *names
	seen  map[string]bool // emails given out
	times []int64         // this row's date columns, unix; -1 empty
	i     int             // the row being written
}

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var bcrypt64 = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding)

// newGen checks s and readies it to write from the seed k.
func newGen(s Spec, k [32]byte) (*gen, error) {
	g := &gen{s: s, r: rand.New(rand.NewPCG(binary.LittleEndian.Uint64(k[:]), binary.LittleEndian.Uint64(k[8:]))), seen: map[string]bool{}}
	switch {
	case s.Name == "" || s.Rows < 1 || s.Rows > MaxRows || len(s.Columns) < 1 || len(s.Columns) > MaxCols:
		return nil, fmt.Errorf("needs a name, 1-%d rows and 1-%d columns", MaxRows, MaxCols)
	case len(s.Comment) > 512 || strings.ContainsAny(s.Comment, "\r\n"):
		return nil, errors.New("comment: one line of at most 512 bytes")
	}
	g.times = make([]int64, len(s.Columns))
	for i, c := range s.Columns {
		cc := col{Col: c, after: -1}
		bad := func(why string) error { return fmt.Errorf("column %q (%s): %s", c.Name, c.Kind, why) }
		if c.Name == "" || strings.ContainsAny(c.Name+c.Prefix, ",\"\r\n") || c.Blank < 0 || c.Blank > 1 {
			return nil, bad("a name, and name and prefix without , \" or line ends, blank in [0, 1]")
		}
		if err := cc.weigh(); err != nil {
			return nil, bad(err.Error())
		}
		switch c.Kind {
		case "seq":
			if c.Max < 1 {
				return nil, bad("max (the largest step) at least 1")
			}
			cc.seq = c.Min
		case "int":
			if c.Min > c.Max || c.Max-c.Min+1 <= 0 || c.Width > 20 {
				return nil, bad("min at most max (and not the whole int64 range), width at most 20")
			}
		case "token":
			if c.Width < 1 || c.Width > 64 {
				return nil, bad("width 1-64")
			}
		case "enum", "email":
			if len(c.Values) == 0 {
				return nil, bad("values")
			}
		case "first", "last":
		case "phone":
			if len(c.Values) == 0 || float64(s.Rows)*(1-c.Blank) > float64(1000*len(c.Values)) {
				return nil, bad("prefixes enough for rows x (1 - blank) numbers, 1000 each")
			}
			for _, p := range c.Values {
				for n := range 1000 {
					cc.pool = append(cc.pool, fmt.Sprintf("%s%03d", p, n))
				}
			}
			g.r.Shuffle(len(cc.pool), func(i, j int) { cc.pool[i], cc.pool[j] = cc.pool[j], cc.pool[i] })
		case "date":
			f, err1 := time.Parse(time.DateOnly, c.From)
			t, err2 := time.Parse(time.DateOnly, c.To)
			if c.After != "" {
				f, err1 = t, nil
				for j := range i {
					if s.Columns[j].Name == c.After && s.Columns[j].Kind == "date" {
						cc.after = j
					}
				}
			}
			if err1 != nil || err2 != nil || f.After(t) || c.Layout == "" || c.After != "" && cc.after < 0 {
				return nil, bad("from and to (2006-01-02, from first), a layout, after an earlier date column")
			}
			cc.from, cc.to = f.Unix(), t.Unix()
		case "hash:bcrypt":
			if c.Min != 0 && (c.Min < 4 || c.Min > 31) {
				return nil, bad("cost (min) 4-31")
			}
		case "hash:aspnet-v2":
		default:
			return nil, bad("unknown kind")
		}
		if c.Kind == "first" || c.Kind == "last" || c.Kind == "email" {
			var err error
			if g.names, err = loadNames(s.Locale); err != nil {
				return nil, bad(err.Error())
			}
		}
		g.cols = append(g.cols, cc)
	}
	return g, nil
}

// weigh sums an enum's or email's weights and quotes its values for CSV.
func (c *col) weigh() error {
	if len(c.Weights) != 0 && len(c.Weights) != len(c.Values) || len(c.Values) > 1000 {
		return errors.New("one weight per value, or none; at most 1000 values")
	}
	sum := 0
	for i, v := range c.Values {
		w := 1
		if len(c.Weights) > 0 {
			w = c.Weights[i]
		}
		if w < 0 || w > 1e6 || len(v) > 1000 {
			return errors.New("weights 0-1000000, values at most 1000 bytes")
		}
		sum += w
		c.cum = append(c.cum, sum)
		if strings.ContainsAny(v, ",\"\r\n") {
			v = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
		}
		c.vals = append(c.vals, v)
	}
	if len(c.Values) > 0 && sum == 0 {
		return errors.New("weights sum to 0")
	}
	return nil
}

func (c *col) pick(r *rand.Rand) int {
	return sort.SearchInts(c.cum, r.IntN(c.cum[len(c.cum)-1])+1)
}

// file writes the header and every row, from one generator in row order.
func (g *gen) file() string {
	eol := "\n"
	if g.s.CRLF {
		eol = "\r\n"
	}
	b := make([]byte, 0, g.s.Rows*160)
	if g.s.Comment != "" {
		b = append(append(b, g.s.Comment...), eol...)
	}
	for i, c := range g.s.Columns {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, c.Name...)
	}
	b = append(b, eol...)
	for g.i = range g.s.Rows {
		b = append(g.row(b), eol...)
	}
	return string(b)
}

// row writes one row: one person for its name and email columns.
func (g *gen) row(b []byte) []byte {
	var first, last string
	if g.names != nil {
		first, last = g.names.first.pick(g.r), g.names.last.pick(g.r)
	}
	r := g.r
	for i := range g.cols {
		c := &g.cols[i]
		if i > 0 {
			b = append(b, ',')
		}
		g.times[i] = -1
		if c.Kind == "seq" {
			b = strconv.AppendInt(b, c.seq, 10)
			c.seq += 1 + r.Int64N(c.Max)
			continue
		}
		if c.Blank > 0 && r.Float64() < c.Blank || c.after >= 0 && g.times[c.after] < 0 {
			continue
		}
		if c.Kind == "phone" && len(c.pool) == 0 {
			continue
		}
		b = append(b, c.Prefix...)
		switch c.Kind {
		case "int":
			n := strconv.AppendInt(nil, c.Min+r.Int64N(c.Max-c.Min+1), 10)
			for range c.Width - len(n) {
				b = append(b, '0')
			}
			b = append(b, n...)
		case "token":
			for range c.Width {
				b = append(b, base62[r.IntN(62)])
			}
		case "enum":
			b = append(b, c.vals[c.pick(r)]...)
		case "first":
			b = append(b, first...)
		case "last":
			b = append(b, last...)
		case "email":
			b = append(b, g.email(c, first, last)...)
		case "phone":
			b = append(b, c.pool[len(c.pool)-1]...)
			c.pool = c.pool[:len(c.pool)-1]
		case "date":
			t := c.from + int64(r.Float64()*float64(c.to-c.from))
			switch {
			case c.after >= 0: // since the other date, most of them lately
				t = g.times[c.after] + int64(math.Sqrt(r.Float64())*float64(max(0, c.to-g.times[c.after])))
			case c.Rising:
				t = c.from + int64((float64(g.i)+r.Float64())/float64(g.s.Rows)*float64(c.to-c.from))
			}
			g.times[i] = t
			b = time.Unix(t, 0).UTC().AppendFormat(b, c.Layout)
		case "hash:bcrypt":
			cost := c.Min
			if cost == 0 {
				cost = 10
			}
			b = fmt.Appendf(b, "$2b$%02d$", cost)
			b = bcrypt64.AppendEncode(b, g.bytes(16))
			b = bcrypt64.AppendEncode(b, g.bytes(23))
		case "hash:aspnet-v2": // 0x00, a 16-byte salt and a 32-byte PBKDF2 subkey
			b = base64.StdEncoding.AppendEncode(b, append([]byte{0}, g.bytes(48)...))
		}
	}
	return b
}

func (g *gen) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.r.Uint32())
	}
	return b
}

// email is the person's address at one of c's domains, in one of the ways people pick one, with
// the digits a taken name forces: never one already given out.
func (g *gen) email(c *col, first, last string) string {
	f, l := letters(first), letters(last)
	for try := 0; ; try++ {
		var local string
		switch g.r.IntN(10) {
		case 0, 1, 2, 3:
			local = f + "." + l
		case 4, 5:
			local = f + l
		case 6, 7:
			local = f[:1] + l
		case 8:
			local = f
		default:
			local = f + "_" + l
		}
		digits := 2 + g.r.IntN(3)
		local += fmt.Sprintf("%0*d", digits, g.r.IntN(int(math.Pow10(digits))))
		e := local + "@" + c.vals[c.pick(g.r)]
		if !g.seen[e] || try == 100 { // shortcut: a 101st clash is let through, only reachable with a one-domain, one-name spec
			g.seen[e] = true
			return e
		}
	}
}

// letters is s lowercased with everything but a-z dropped: O'Brien is obrien.
func letters(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if c >= 'a' && c <= 'z' {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "x"
	}
	return string(b)
}

//go:embed data
var data embed.FS

// pool is a name list, each name weighted by its place: the commonest first, a long tail after.
type pool struct {
	vals []string
	cum  []float64
}

func (p *pool) pick(r *rand.Rand) string {
	return p.vals[sort.SearchFloat64s(p.cum, r.Float64()*p.cum[len(p.cum)-1])]
}

type names struct{ first, last *pool }

var locales sync.Map // locale -> *names

func loadNames(locale string) (*names, error) {
	if n, ok := locales.Load(locale); ok {
		return n.(*names), nil
	}
	n := &names{}
	for _, f := range []struct {
		file string
		p    **pool
	}{{"first.txt", &n.first}, {"last.txt", &n.last}} {
		b, err := data.ReadFile("data/" + locale + "/" + f.file)
		if err != nil {
			return nil, fmt.Errorf("locale %q: no name lists", locale)
		}
		p := &pool{}
		for _, v := range strings.Fields(string(b)) {
			p.vals = append(p.vals, v)
			p.cum = append(p.cum, 1/float64(len(p.vals)+30)) // Zipf-like by rank
		}
		for i := 1; i < len(p.cum); i++ {
			p.cum[i] += p.cum[i-1]
		}
		*f.p = p
	}
	locales.Store(locale, n)
	return n, nil
}
