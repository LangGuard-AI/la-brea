// Command site builds La Brea's public web site into -out: the hand-written pages in pages/, and
// docs.html, rendered at build time from the sections of the repository's own markdown that docs
// lists. La Brea is a deception server and the site is public, so every block of rendered docs that
// would help someone spot a running La Brea is left out (rules.go), and every file written is
// checked again before the build passes.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
)

// page is one page of the site, in nav order: pages/<File>.md, or the generated docs.
type page struct{ File, Title, Description string }

var pages = []page{
	{"index", "Home", "La Brea is a tarpit: a deception server that poses as a whole fake company and keeps attack bots busy."},
	{"quickstart", "Quickstart", "From a clone to a running La Brea on your own machine."},
	{"docs", "Documentation", "Operator documentation, rendered from the La Brea source."},
	{"architecture", "Architecture", "How La Brea is built: listeners, tracker, world, telemetry and the threat intelligence feed."},
	{"deploy", "Deploy", "Run La Brea locally, in Docker, or on a cloud host."},
	{"network", "LaBrea Network", "A planned, opt-in network to share IOCs anonymously on a public TAXII feed."},
}

// docs are the sections of the repository's markdown that the documentation page renders, by
// heading. A heading that is gone fails the build, so a renamed section is noticed, not dropped.
// Sections left out on purpose: the persona, the maze, credentials, the delay scheduler, the
// emulators, telemetry event fields, ports and limits (README.md, deploy/*.md, IMPROVEMENTS.md).
// They describe what attackers see in such detail that they would fingerprint a running La Brea.
var docs = []struct {
	File     string
	Sections []string
}{
	{"README.md", []string{"Docker", "Telemetry export and webhook", "Threat intelligence feed (STIX 2.1 / TAXII 2.1)", "Configuration reference"}},
	{"deploy/ec2.md", []string{"Isolation", "Prerequisites", "Inputs", "Delete"}},
}

func main() {
	repo := flag.String("repo", "..", "the repository's root")
	out := flag.String("out", "_site", "output folder")
	flag.Parse()
	r, err := loadRules(*repo)
	if err != nil {
		log.Fatal(err)
	}
	layout := template.Must(template.ParseFiles("layout.html"))
	if err := os.RemoveAll(*out); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	for _, p := range pages {
		var body []byte
		if p.File == "docs" {
			body, err = buildDocs(*repo, r)
		} else {
			body, err = renderPage(filepath.Join("pages", p.File+".md"))
		}
		if err != nil {
			log.Fatal(err)
		}
		// code blocks and tables scroll sideways on a phone: keyboard users must be able to focus them
		body = bytes.ReplaceAll(body, []byte("<pre>"), []byte(`<pre tabindex="0">`))
		body = bytes.ReplaceAll(body, []byte("<table>"), []byte(`<table tabindex="0">`))
		var b bytes.Buffer
		if err := layout.Execute(&b, map[string]any{"Page": p, "Pages": pages, "Body": template.HTML(body)}); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(*out, p.File+".html"), b.Bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if err := copyDir("static", *out); err != nil {
		log.Fatal(err)
	}
	// GitHub Pages runs Jekyll on an artifact without this file
	if err := os.WriteFile(filepath.Join(*out, ".nojekyll"), nil, 0o644); err != nil {
		log.Fatal(err)
	}
	if bad := r.scanDir(*out); len(bad) > 0 {
		for _, b := range bad {
			log.Print("fingerprint check: ", b)
		}
		log.Fatalf("fingerprint check failed: %d hits; the site is not built", len(bad))
	}
	log.Printf("site built in %s: %d pages, fingerprint check passed (%d rules)", *out, len(pages), len(r.rules))
}

// renderPage renders a hand-written page. Its raw HTML (the architecture diagram) is kept: these
// pages are written for the site.
func renderPage(path string) ([]byte, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	md := goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithParserOptions(parser.WithAutoHeadingID()), goldmark.WithRendererOptions(html.WithUnsafe()))
	var b bytes.Buffer
	err = md.Convert(src, &b)
	return b.Bytes(), err
}

// buildDocs renders the docs sections as one page: a contents list, then each section under an h2
// that names its source. Raw HTML in the docs is not rendered.
func buildDocs(repo string, r *rules) ([]byte, error) {
	var all strings.Builder
	for _, d := range docs {
		src, err := os.ReadFile(filepath.Join(repo, d.File))
		if err != nil {
			return nil, err
		}
		for _, h := range d.Sections {
			sec, err := section(string(src), h)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", d.File, err)
			}
			head, rest, _ := strings.Cut(sec, "\n")
			all.WriteString(head + "\n\n*Source: `" + d.File + "`*\n" + rest + "\n\n")
		}
	}
	src := []byte(all.String())
	md := goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	doc := md.Parser().Parse(text.NewReader(src))
	for _, d := range r.filter(doc, src) {
		log.Print("docs: left out ", d)
	}
	unlink(doc)
	toc := contents(doc, src)
	var b bytes.Buffer
	if err := md.Renderer().Render(&b, src, doc); err != nil {
		return nil, err
	}
	head := `<h1>Documentation</h1>
<p class="lead">This page is built from the operator docs in the La Brea source each time the site is built, so it matches the code. It shows only the parts that are safe to publish. Lines that would help someone spot a running La Brea are left out, and so are whole sections such as ports, timings and the default company. The full manual ships with the source.</p>
<nav aria-label="On this page" class="toc"><h2 class="toc-title">On this page</h2><ul>` + toc + `</ul></nav>`
	return append([]byte(head), b.Bytes()...), nil
}

// section returns the markdown of the section under the heading h, its heading moved to level 2
// and its sub-headings with it. Headings inside fenced code do not count.
func section(src, h string) (string, error) {
	lines := strings.Split(src, "\n")
	start, level, fence := -1, 0, ""
	var out []string
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if fence != "" {
			if strings.HasPrefix(t, fence) {
				fence = ""
			}
		} else if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			fence = t[:3]
		} else if n := headingLevel(l); n > 0 {
			if start >= 0 && n <= level {
				break
			}
			if start < 0 && strings.TrimSpace(l[n:]) == h {
				start, level = i, n
			}
			if start >= 0 {
				l = strings.Repeat("#", n-level+2) + l[n:]
			}
		}
		if start >= 0 {
			out = append(out, l)
		}
	}
	if start < 0 {
		return "", fmt.Errorf("no section %q", h)
	}
	return strings.Join(out, "\n"), nil
}

// headingLevel is the level of an ATX heading line, or 0.
func headingLevel(l string) int {
	n := len(l) - len(strings.TrimLeft(l, "#"))
	if n == 0 || n > 6 || len(l) == n || l[n] != ' ' {
		return 0
	}
	return n
}

// unlink replaces every link that does not leave the site with its text, and removes images: the
// docs link to files and sections that are not published.
func unlink(doc ast.Node) {
	var links []ast.Node
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch l := n.(type) {
		case *ast.Link:
			if d := string(l.Destination); !strings.HasPrefix(d, "https://") {
				links = append(links, l)
			}
		case *ast.Image:
			links = append(links, l)
		}
		return ast.WalkContinue, nil
	})
	for _, l := range links {
		p := l.Parent()
		if _, img := l.(*ast.Image); !img {
			for c := l.FirstChild(); c != nil; {
				next := c.NextSibling()
				p.InsertBefore(p, l, c)
				c = next
			}
		}
		p.RemoveChild(p, l)
	}
}

// contents lists the h2 headings as links, for the docs page.
func contents(doc ast.Node, src []byte) string {
	var b strings.Builder
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		h, ok := n.(*ast.Heading)
		if !ok || h.Level != 2 {
			continue
		}
		id, _ := h.AttributeString("id")
		idb, _ := id.([]byte)
		fmt.Fprintf(&b, `<li><a href="#%s">%s</a></li>`, template.HTMLEscapeString(string(idb)), template.HTMLEscapeString(plainText(h, src)))
	}
	return b.String()
}

// copyDir copies the files of dir into out.
func copyDir(dir, out string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dst := filepath.Join(out, strings.TrimPrefix(path, dir+string(filepath.Separator)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
}
