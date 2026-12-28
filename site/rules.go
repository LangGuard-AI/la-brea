package main

import (
	"bytes"
	"fmt"
	"html"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/yuin/goldmark/ast"
	east "github.com/yuin/goldmark/extension/ast"
)

// rules are what the public site must never hold: denylist.txt's terms, and terms read from the
// repository at build time (the personas' names and people, their host names, the plug-ins'
// names), so a new host or plug-in is covered without an edit here. Any IPv4 address outside the
// documentation ranges is a hit too.
type rules struct {
	rules []rule
}

type rule struct {
	name string
	re   *regexp.Regexp
}

var (
	ipv4    = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	okNets  = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/32")}
	flowSeq = regexp.MustCompile(`\[([^\]]*)\]`)
	tags    = regexp.MustCompile(`<[^>]*>`)
)

// term matches t without regard to case. A whole term must not touch a letter or digit at an end
// that is a letter or digit; a substring term matches anywhere ("brand" inside "brandpay.example").
func term(t string, substring bool) rule {
	q := regexp.QuoteMeta(t)
	alnum := func(c byte) bool { return c < 128 && (c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z') }
	if !substring && alnum(t[0]) {
		q = `(?:^|[^A-Za-z0-9])` + q
	}
	if !substring && alnum(t[len(t)-1]) {
		q += `(?:$|[^A-Za-z0-9])`
	}
	return rule{t, regexp.MustCompile(`(?i)` + q)}
}

// loadRules reads denylist.txt (a term a line; ~term matches as a substring, re:EXPR is a regular
// expression, !word keeps a common word the repository gives from being a term, # starts a
// comment) and the terms the repository at repo gives.
func loadRules(repo string) (*rules, error) {
	r := &rules{}
	allow := map[string]bool{}
	b, err := os.ReadFile("denylist.txt")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		switch l = strings.TrimSpace(l); {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "re:"):
			re, err := regexp.Compile(`(?i)` + l[3:])
			if err != nil {
				return nil, fmt.Errorf("denylist.txt: %w", err)
			}
			r.rules = append(r.rules, rule{l, re})
		case strings.HasPrefix(l, "!"):
			allow[strings.ToLower(l[1:])] = true
		case strings.HasPrefix(l, "~"):
			r.rules = append(r.rules, term(l[1:], true))
		default:
			r.rules = append(r.rules, term(l, false))
		}
	}
	n := len(r.rules)
	if err := r.derive(repo, allow); err != nil {
		return nil, err
	}
	if len(r.rules) == n {
		return nil, fmt.Errorf("no terms read from the personas in %s", repo)
	}
	return r, nil
}

// derive adds the personas' directory names, identity (brand, initials, partners, people), host
// names (world.yaml's hostname and host_names) and the hyphenated plug-in names, but not the words
// in allow.
func (r *rules) derive(repo string, allow map[string]bool) error {
	seen := allow
	add := func(t string, substring bool) {
		t = strings.Trim(strings.TrimSpace(t), `"'`)
		if len(t) < 3 || seen[strings.ToLower(t)] {
			return
		}
		seen[strings.ToLower(t)] = true
		r.rules = append(r.rules, term(t, substring))
	}
	list := func(v string) []string { return strings.Split(strings.Trim(strings.TrimSpace(v), "[]"), ",") }
	personas, err := os.ReadDir(filepath.Join(repo, "personas"))
	if err != nil {
		return err
	}
	for _, p := range personas {
		if !p.IsDir() {
			continue
		}
		add(p.Name(), true)
		y, err := os.ReadFile(filepath.Join(repo, "personas", p.Name(), "persona.yaml"))
		if err != nil {
			return err
		}
		for _, l := range block(string(y), "identity") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
			switch k {
			case "brand", "partners", "people":
				for _, t := range list(v) {
					add(t, true)
				}
			case "initials":
				add(v, false)
			}
		}
		w, err := os.ReadFile(filepath.Join(repo, "personas", p.Name(), "world.yaml"))
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(w), "\n") {
			if v, ok := strings.CutPrefix(l, "hostname:"); ok {
				add(v, false)
			}
		}
		for _, m := range flowSeq.FindAllStringSubmatch(strings.Join(block(string(w), "host_names"), "\n"), -1) {
			for _, t := range list(m[1]) {
				add(t, false)
			}
		}
	}
	plugins, err := os.ReadDir(filepath.Join(repo, "plugins"))
	if err != nil {
		return err
	}
	for _, p := range plugins {
		if p.IsDir() && strings.Contains(p.Name(), "-") {
			add(p.Name(), false)
		}
	}
	return nil
}

// block is the lines of the top-level YAML key k's value, up to the next top-level line.
func block(y, k string) []string {
	var out []string
	in := false
	for _, l := range strings.Split(y, "\n") {
		if l != "" && l[0] != ' ' && l[0] != '#' {
			if in {
				break
			}
			in = strings.HasPrefix(l, k+":")
			continue
		}
		if in {
			out = append(out, l)
		}
	}
	return out
}

// check returns the rules s breaks, sorted.
func (r *rules) check(s string) []string {
	hit := map[string]bool{}
	for _, x := range r.rules {
		if x.re.MatchString(s) {
			hit[x.name] = true
		}
	}
	for _, m := range ipv4.FindAllString(s, -1) {
		a, err := netip.ParseAddr(m)
		if err != nil {
			continue
		}
		ok := false
		for _, p := range okNets {
			ok = ok || p.Contains(a)
		}
		if !ok {
			hit["address "+m+" (use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24)"] = true
		}
	}
	out := make([]string, 0, len(hit))
	for h := range hit {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// filter removes from n's tree each block (a paragraph, list item, table row, code block, heading
// or quote) whose text breaks a rule, and lists and tables left empty. It returns what it removed.
func (r *rules) filter(n ast.Node, src []byte) (dropped []string) {
	for c := n.FirstChild(); c != nil; {
		next := c.NextSibling()
		if hits := r.check(string(nodeText(c, src))); len(hits) > 0 {
			switch c.(type) {
			case *ast.List, *east.Table:
				dropped = append(dropped, r.filter(c, src)...)
			default:
				dropped = append(dropped, fmt.Sprintf("%s %q: %s", c.Kind(), clip(plainText(c, src)), strings.Join(hits, ", ")))
				r.keepLabel(c, src)
				n.RemoveChild(n, c)
				c = next
				continue
			}
		}
		if empty(c) {
			n.RemoveChild(n, c)
		}
		c = next
	}
	return dropped
}

// keepLabel moves a table row's first cell to the next row when that row's first cell is empty: the
// docs' tables name a group once, in its first row.
func (r *rules) keepLabel(row ast.Node, src []byte) {
	next, ok := row.NextSibling().(*east.TableRow)
	if _, isRow := row.(*east.TableRow); !isRow || !ok || row.FirstChild() == nil || next.FirstChild() == nil {
		return
	}
	from, to := row.FirstChild(), next.FirstChild()
	if to.HasChildren() || len(r.check(string(nodeText(from, src)))) > 0 {
		return
	}
	for c := from.FirstChild(); c != nil; {
		n := c.NextSibling()
		to.AppendChild(to, c)
		c = n
	}
}

// empty is a list with no item left, or a table with no row.
func empty(n ast.Node) bool {
	switch n.(type) {
	case *ast.List:
		return n.ChildCount() == 0
	case *east.Table:
		return n.ChildCount() < 2
	}
	return false
}

// nodeText is everything of n's source a reader could see: its lines, its text and its links'
// destinations, a segment a line so that a rule's ends see a break.
func nodeText(n ast.Node, src []byte) []byte {
	var b bytes.Buffer
	ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if c.Type() == ast.TypeBlock {
			for i := 0; i < c.Lines().Len(); i++ {
				seg := c.Lines().At(i)
				b.Write(seg.Value(src))
				b.WriteByte('\n')
			}
		}
		switch t := c.(type) {
		case *ast.Text:
			b.Write(t.Segment.Value(src))
		case *ast.String:
			b.Write(t.Value)
		case *ast.Link:
			b.Write(t.Destination)
		case *ast.Image:
			b.Write(t.Destination)
		case *ast.AutoLink:
			b.Write(t.URL(src))
		}
		b.WriteByte('\n')
		return ast.WalkContinue, nil
	})
	return b.Bytes()
}

// plainText is n's text as it reads, for headings and the build log.
func plainText(n ast.Node, src []byte) string {
	var b strings.Builder
	ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			switch t := c.(type) {
			case *ast.Text:
				b.Write(t.Segment.Value(src))
				if t.SoftLineBreak() {
					b.WriteByte(' ')
				}
			case *ast.String:
				b.Write(t.Value)
			}
		}
		return ast.WalkContinue, nil
	})
	if b.Len() == 0 && n.Lines().Len() > 0 { // a code block
		seg := n.Lines().At(0)
		b.Write(seg.Value(src))
	}
	return strings.TrimSpace(b.String())
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// scanDir checks every text file under dir, as written and as its text reads with the tags out.
func (r *rules) scanDir(dir string) (bad []string) {
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			bad = append(bad, err.Error())
			return nil
		}
		switch filepath.Ext(path) {
		case ".html", ".css", ".js", ".svg", ".txt", ".xml", ".json":
		default:
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			bad = append(bad, err.Error())
			return nil
		}
		s := string(b)
		hits := append(r.check(s), r.check(html.UnescapeString(tags.ReplaceAllString(s, " ")))...)
		if len(hits) > 0 {
			bad = append(bad, fmt.Sprintf("%s: %s", path, strings.Join(hits, ", ")))
		}
		return nil
	})
	return bad
}
