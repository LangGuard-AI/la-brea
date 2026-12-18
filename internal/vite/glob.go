package vite

import (
	"path"
	"sort"
	"strings"
)

// Glob matching as import.meta.glob does it (tinyglobby and picomatch): absolute patterns,
// files only, dot files only with exhaustive, node_modules skipped unless exhaustive.

const (
	maxGlobFiles = 2000
	maxGlobWalk  = 20000
	maxGlobDepth = 16
)

// braces expands {a,b} groups, at most 32 results.
func braces(p string) []string {
	i := strings.IndexByte(p, '{')
	if i < 0 {
		return []string{p}
	}
	depth := 0
	var parts []string
	last := i + 1
	for j := i; j < len(p); j++ {
		switch p[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				parts = append(parts, p[last:j])
				if len(parts) < 2 {
					// {x} is literal in picomatch
					rest := braces(p[j+1:])
					var out []string
					for _, r := range rest {
						out = append(out, p[:j+1]+r)
					}
					return out
				}
				var out []string
				for _, alt := range parts {
					for _, r := range braces(p[:i] + alt + p[j+1:]) {
						if len(out) < 32 {
							out = append(out, r)
						}
					}
				}
				return out
			}
		case ',':
			if depth == 1 {
				parts = append(parts, p[last:j])
				last = j + 1
			}
		}
	}
	return []string{p}
}

// segMatch matches one path segment against a pattern segment with * ? and [...].
func segMatch(pat, name string, dot bool) bool {
	if !dot && strings.HasPrefix(name, ".") && !strings.HasPrefix(pat, ".") {
		return false
	}
	ok, err := path.Match(pat, name)
	return err == nil && ok
}

type globPat struct {
	segs []string
	neg  bool
}

func compileGlob(p string) []globPat {
	neg := strings.HasPrefix(p, "!")
	p = strings.TrimPrefix(p, "!")
	var out []globPat
	for _, e := range braces(p) {
		out = append(out, globPat{segs: strings.Split(strings.Trim(e, "/"), "/"), neg: neg})
	}
	return out
}

func (g globPat) match(segs []string, dot bool) bool {
	var rec func(pi, si int, steps *int) bool
	rec = func(pi, si int, steps *int) bool {
		*steps++
		if *steps > 10000 {
			return false
		}
		if pi == len(g.segs) {
			return si == len(segs)
		}
		if g.segs[pi] == "**" {
			for k := si; k <= len(segs); k++ {
				if k > si && !dot && strings.HasPrefix(segs[k-1], ".") {
					return false
				}
				if rec(pi+1, k, steps) {
					return true
				}
			}
			return false
		}
		if si == len(segs) || !segMatch(g.segs[pi], segs[si], dot) {
			return false
		}
		return rec(pi+1, si+1, steps)
	}
	n := 0
	return rec(0, 0, &n)
}

func isMagic(s string) bool { return strings.ContainsAny(s, "*?[{") }

// globFiles lists the files that match patterns.
func globFiles(h Host, patterns []string, exhaustive bool) []string {
	var pos, negs []globPat
	bases := map[string]bool{}
	for _, p := range patterns {
		for _, g := range compileGlob(p) {
			if g.neg {
				negs = append(negs, g)
				continue
			}
			pos = append(pos, g)
			var b []string
			for _, s := range g.segs {
				if isMagic(s) {
					break
				}
				b = append(b, s)
			}
			bases["/"+strings.Join(b, "/")] = true
		}
	}
	found := map[string]bool{}
	walked := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxGlobDepth || walked > maxGlobWalk || len(found) >= maxGlobFiles {
			return
		}
		names, err := h.List(dir)
		if err != nil {
			return
		}
		for _, n := range names {
			walked++
			p := path.Join(dir, n)
			if !exhaustive && n == "node_modules" {
				continue
			}
			info, ok := h.Stat(p)
			if !ok {
				continue
			}
			if info.Dir {
				walk(p, depth+1)
				continue
			}
			segs := strings.Split(strings.Trim(p, "/"), "/")
			hit := false
			for _, g := range pos {
				if g.match(segs, exhaustive) {
					hit = true
					break
				}
			}
			for _, g := range negs {
				if hit && g.match(segs, exhaustive) {
					hit = false
				}
			}
			if hit {
				found[p] = true
			}
		}
	}
	for b := range bases {
		if info, ok := h.Stat(b); ok && !info.Dir {
			// a pattern with no magic names one file
			segs := strings.Split(strings.Trim(b, "/"), "/")
			for _, g := range pos {
				if g.match(segs, true) {
					found[b] = true
				}
			}
			continue
		}
		walk(b, strings.Count(b, "/"))
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return lessU16(out[i], out[j]) })
	return out
}

// lessU16 is JavaScript's default sort order: UTF-16 code units.
func lessU16(a, b string) bool {
	x, y := u16(a), u16(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}
