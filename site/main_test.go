package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
)

func TestRules(t *testing.T) {
	r, err := loadRules("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"listens on 10.0.2.10", "a floor of 750ms", "port 9090", "see BWP-WEB01",
		"the brindlewoodpay.co.uk site", "CVE-2026-123456", "Server: Microsoft-IIS/10.0", "FIN-FS03",
	} {
		if len(r.check(bad)) == 0 {
			t.Errorf("%q passed", bad)
		}
	}
	for _, ok := range []string{
		"curl http://127.0.0.1:8080/", "from 203.0.113.10 and 198.51.100.7", "a corporate network",
		"30,000 relationships", "SHA-256 and P-256", "Go 1.24.7",
	} {
		if hits := r.check(ok); len(hits) > 0 {
			t.Errorf("%q: %v", ok, hits)
		}
	}
}

func TestSection(t *testing.T) {
	src := "# Top\n## A\nkeep\n```\n# not a heading\n```\n### Sub\nalso\n## B\nno\n"
	got, err := section(src, "A")
	if err != nil {
		t.Fatal(err)
	}
	want := "## A\nkeep\n```\n# not a heading\n```\n### Sub\nalso"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := section(src, "Gone"); err == nil {
		t.Error("a missing section passed")
	}
}

func TestFilter(t *testing.T) {
	r, err := loadRules("..")
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("- fine\n- the admin page on 9090\n\n| Group | Flag |\n|---|---|\n| Core | `-floor` (default `750ms`) |\n| | `-listen` |\n\nSee [the maze](#the-maze).\n")
	md := goldmark.New(goldmark.WithExtensions(extension.GFM))
	doc := md.Parser().Parse(text.NewReader(src))
	if d := r.filter(doc, src); len(d) != 2 {
		t.Errorf("dropped %v, want 2 blocks", d)
	}
	unlink(doc)
	var b bytes.Buffer
	if err := md.Renderer().Render(&b, src, doc); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"fine", "<td>Core</td>", "See the maze."} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if hits := r.check(out); len(hits) > 0 {
		t.Errorf("output still breaks %v:\n%s", hits, out)
	}
}
