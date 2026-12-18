package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
	"labrea/internal/world"
)

var (
	reRef     = regexp.MustCompile(`(?:href|src|action)="([^"#?]*)[^"]*"`)
	reTag     = regexp.MustCompile(`<([a-zA-Z][a-zA-Z0-9]*)`)
	reComment = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// crawl fetches every page the company's site links to from its home page, as a spider would.
// LABREA_DUMP_DIR=dir writes each deployment's site there for reading.
func crawl(t *testing.T, s *Server, seed string) map[string]*httptest.ResponseRecorder {
	got := map[string]*httptest.ResponseRecorder{}
	todo := []string{"/"}
	for len(todo) > 0 {
		u := todo[0]
		todo = todo[1:]
		if _, ok := got[u]; ok {
			continue
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", u, nil))
		got[u] = rec
		if rec.Code != 200 && rec.Code != 302 {
			t.Errorf("seed %q: %s links to %s, which answers %d", seed, "the site", u, rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			continue
		}
		for _, m := range reRef.FindAllStringSubmatch(reComment.ReplaceAllString(rec.Body.String(), ""), -1) { // a browser follows no link in a comment
			l := m[1]
			if l == "" || strings.Contains(l, ":") || strings.HasPrefix(l, "//") || strings.Contains(l, "{{") {
				continue // another site, mailto:, tel:, or a serve-time value
			}
			if !strings.HasPrefix(l, "/") {
				l = path.Join(path.Dir(u), l)
			}
			todo = append(todo, path.Clean(l))
		}
	}
	if dir := os.Getenv("LABREA_DUMP_DIR"); dir != "" {
		for u, rec := range got {
			f := filepath.Join(dir, "seed-"+seed, strings.TrimPrefix(u, "/"))
			if u == "/" {
				f = filepath.Join(f, "index")
			}
			os.MkdirAll(filepath.Dir(f), 0o755)
			os.WriteFile(f, rec.Body.Bytes(), 0o644)
		}
	}
	return got
}

// Every link on the site leads somewhere real, and deployments differ in the site itself: its set of
// pages, the links on them and the markup, not only in names and colours.
func TestSiteVaries(t *testing.T) {
	defer salt.Set(nil)
	shapes, sizes := map[string]bool{}, map[int]bool{}
	for _, seed := range []string{"", "site-seed-one-0123456789", "site-seed-two-0123456789", "site-seed-three-012345678",
		"site-seed-four-0123456789", "site-seed-five-0123456789", "site-seed-six-01234567890"} {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		site := crawl(t, s, seed)
		home := site["/"].Body.String()
		shapes[strings.Join(reTag.FindAllString(home, -1), "")] = true
		sizes[len(site)*100+strings.Count(home, "<a ")] = true
	}
	if len(shapes) < 4 || len(sizes) < 3 {
		t.Errorf("7 deployments gave %d home page structures and %d site sizes", len(shapes), len(sizes))
	}
}

var (
	reClass    = regexp.MustCompile(`class="([^"{}]+)"`)
	reCSSCmt   = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reCSSRule  = regexp.MustCompile(`([^{};]+)\{`)
	reCSSName  = regexp.MustCompile(`([.#])([A-Za-z][\w-]*)`)
	reCSSType  = regexp.MustCompile(`^[a-z][a-z0-9]*`)
	reHTMLTag  = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*?)(/?)>`)
	reHTMLSkip = regexp.MustCompile(`(?s)<script\b.*?</script>|<!--.*?-->`)
	reID       = regexp.MustCompile(` id="([^"{}]+)"`)
	reJSID     = regexp.MustCompile(`(?:getElementById|byId)\(['"]([^'"]+)['"]\)|\$\(['"]#([^'"]+)['"]\)`)
	reCSSLink  = regexp.MustCompile(`<link[^>]*href="([^"]+\.css)"`)
	reTitle    = regexp.MustCompile(`(?s)<title>\s*(.*?)\s*</title>`)
	reStub     = regexp.MustCompile(`Title="([^"]*)"`)
	reMaster   = regexp.MustCompile(`MasterPageFile="~/([^"]+)"`)
	reNav      = regexp.MustCompile(`(?s)<(?:nav|ul)\b[^>]*>(.*?)</(?:nav|ul)>`) // the first menu on the page
	reMonth    = regexp.MustCompile(`\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* (20\d\d)\b`)
	reForm     = regexp.MustCompile(`<form method="post" action="\./[^"]+\.aspx" id="[^"]+"`)
)

// Across many deployments the site holds together as one developer's work: every class a page uses
// is styled by the stylesheet it links, every element the site's script looks for is on the site,
// and each page served is the page on the web server's disk with the same Title and master (and
// no other page is there).
func TestSiteConsistent(t *testing.T) {
	defer salt.Set(nil)
	n := 40
	if testing.Short() {
		n = 8
	}
	sizes := map[[2]int]int{}
	for i := range n {
		seed := fmt.Sprintf("consistency-seed-%02d-0123456789", i)
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		site := crawl(t, s, seed)
		host := p.world.WinHost(p.world.Web.Host)
		ids, used, sheets, inside := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
		for u, rec := range site {
			body := rec.Body.String()
			if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Code != 200 {
				continue
			}
			for _, m := range reID.FindAllStringSubmatch(body, -1) {
				ids[m[1]] = true
			}
			nest(body, inside)
			href := reCSSLink.FindStringSubmatch(body)
			if href == nil {
				t.Errorf("seed %q: %s links no stylesheet", seed, u)
				continue
			}
			ref := href[1]
			if !strings.HasPrefix(ref, "/") {
				ref = path.Join(path.Dir(u), ref)
			}
			css := site[path.Clean(ref)]
			sheets[path.Clean(ref)] = true
			for _, m := range reClass.FindAllStringSubmatch(body, -1) {
				for _, c := range strings.Fields(m[1]) {
					used[c] = true
					if c != "aspNetHidden" && (css == nil || !strings.Contains(css.Body.String(), "."+c+" ")) {
						t.Errorf("seed %q: %s uses class %q that %s does not style", seed, u, c, href[1])
					}
				}
			}
			// a Web Forms page: one server form posting back to itself, with its view state
			if strings.Count(body, "<form") != 1 || !reForm.MatchString(body) || !strings.Contains(body, `id="__VIEWSTATE"`) {
				t.Errorf("seed %q: %s is not one server form with view state", seed, u)
			}
			// the public master's head is the same on every page, plug-in pages (html/template) included
			home := site["/"].Body.String()
			head := func(b string) []string { return reComment.FindAllString(b[:max(strings.Index(b, "</head>"), 0)], -1) }
			if reCSSLink.FindString(body) == reCSSLink.FindString(home) && !slices.Equal(head(body), head(home)) {
				t.Errorf("seed %q: %s's head comments differ from the home page's", seed, u)
			}
			// the page on disk: Default.aspx for the site root
			file := u
			if strings.HasSuffix(file, "/") {
				file += "Default.aspx"
			}
			e, ok := host.Lookup(p.Identity.WebRoot + strings.ReplaceAll(file, "/", `\`))
			stub := host.Files[e.Path]
			if !ok {
				t.Errorf("seed %q: %s is served but not on the web server's disk", seed, u)
				continue
			}
			title := reTitle.FindStringSubmatch(body)
			if st := reStub.FindStringSubmatch(stub); st == nil || title == nil || !strings.Contains(title[1], st[1]) {
				t.Errorf("seed %q: %s: title %q, page directive %q", seed, u, title, stub)
			}
			if mf := reMaster.FindStringSubmatch(stub); mf != nil {
				if _, ok := host.Lookup(p.Identity.WebRoot + `\` + strings.ReplaceAll(mf[1], "/", `\`)); !ok {
					t.Errorf("seed %q: %s's master %s is not on disk", seed, u, mf[1])
				}
			}
		}
		for sheet := range sheets { // rules for markup no page has: a few for states a crawl doesn't reach, not every variant's
			var dead []string
			for _, r := range reCSSRule.FindAllStringSubmatch(reCSSCmt.ReplaceAllString(site[sheet].Body.String(), ""), -1) {
				if strings.HasPrefix(strings.TrimSpace(r[1]), "@") {
					continue
				}
				for _, m := range reCSSName.FindAllStringSubmatch(r[1], -1) {
					if m[1] == "." && !used[m[2]] && !slices.Contains(dead, m[2]) {
						dead = append(dead, m[2])
					}
				}
				// another form of a component the site serves: ".features dt" when its features are a list
				if sel := altForm(r[1], used, ids, inside); sel != "" {
					t.Errorf("seed %q: %s styles %q, which no page's markup has", seed, sheet, sel)
				}
			}
			if len(dead) > 9 {
				t.Errorf("seed %q: %s styles %d classes no page uses: %v", seed, sheet, len(dead), dead)
			}
		}
		for u, rec := range site { // a static file's own header is not dated after the file's time
			lm, err := http.ParseTime(rec.Header().Get("Last-Modified"))
			if m := reMonth.FindStringSubmatch(rec.Body.String()); m != nil && err == nil {
				if d, _ := time.Parse("Jan 2006", m[1][:3]+" "+m[2]); d.After(lm) {
					t.Errorf("seed %q: %s says %q but was last modified %s", seed, u, m[0], lm.Format(time.DateOnly))
				}
			}
			if !strings.HasSuffix(u, ".js") {
				continue
			}
			for _, m := range reJSID.FindAllStringSubmatch(rec.Body.String(), -1) {
				if id := m[1] + m[2]; !ids[id] {
					t.Errorf("seed %q: %s looks for #%s, which no page has", seed, u, id)
				}
			}
		}
		for f := range host.Files { // no page on disk that the site does not serve
			rel, ok := strings.CutPrefix(f, p.Identity.WebRoot+`\`)
			if !ok || !strings.HasSuffix(f, ".aspx") || strings.Contains(rel, `\`) {
				continue
			}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest("GET", "/"+rel, nil))
			if rec.Code != 200 {
				t.Errorf("seed %q: %s is on disk but the site answers %d", seed, rel, rec.Code)
			}
		}
		// a commented-out menu link is not in the menu
		if m := reNav.FindStringSubmatch(reComment.ReplaceAllString(site["/"].Body.String(), "")); m == nil || strings.Count(m[1], "<a ") < 3 || strings.Count(m[1], "<a ") > 8 {
			t.Errorf("seed %q: the home page's menu is %q; a real site's has 3 to 8 links", seed, m)
		}
		sizes[[2]int{len(site), strings.Count(site["/"].Body.String(), "<a ")}]++
	}
	t.Logf("(pages, home page links): deployments %v", sizes)
}

// nest records which elements and classes each class or ID on the page has inside it, as ".c tag",
// ".c .d" and "#id tag", ignoring scripts and comments.
func nest(body string, inside map[string]bool) {
	type el struct {
		tag   string
		names []string
	}
	var open []el
	for _, m := range reHTMLTag.FindAllStringSubmatch(reHTMLSkip.ReplaceAllString(body, ""), -1) {
		tag := strings.ToLower(m[2])
		if m[1] == "/" {
			for i := len(open) - 1; i >= 0; i-- {
				if open[i].tag == tag {
					open = open[:i]
					break
				}
			}
			continue
		}
		var names []string
		for _, a := range reClass.FindAllStringSubmatch(m[3], -1) {
			for _, c := range strings.Fields(a[1]) {
				names = append(names, "."+c)
			}
		}
		if a := reID.FindStringSubmatch(m[3]); a != nil {
			names = append(names, "#"+a[1])
		}
		for _, o := range open {
			for _, n := range o.names {
				inside[n+" "+tag] = true
				for _, c := range names {
					inside[n+" "+c] = true
				}
			}
		}
		if m[4] == "" && !slices.Contains([]string{"br", "hr", "img", "input", "link", "meta", "col", "source", "wbr"}, tag) {
			open = append(open, el{tag, names})
		}
	}
}

// altForm returns the first selector in a rule's selector list that styles something inside a class
// or ID the site serves which no page has inside it there: the CSS of another markup variant.
func altForm(sels string, used, ids, inside map[string]bool) string {
	for _, sel := range strings.Split(sels, ",") {
		var outer []string
		for _, part := range strings.FieldsFunc(sel, func(r rune) bool { return r == ' ' || r == '\n' || r == '\t' || r == '>' || r == '+' || r == '~' }) {
			var names []string // the served classes and IDs this part names
			for _, m := range reCSSName.FindAllStringSubmatch(part, -1) {
				if (m[1] == "." && used[m[2]]) || (m[1] == "#" && ids[m[2]]) {
					names = append(names, m[1]+m[2])
				}
			}
			here := names
			if tag := reCSSType.FindString(part); tag != "" {
				here = append([]string{tag}, names...)
			}
			for _, o := range outer {
				for _, h := range here {
					if !inside[o+" "+h] {
						return strings.TrimSpace(sel)
					}
				}
			}
			outer = append(outer, names...)
		}
	}
	return ""
}

// The site shows a phone number only when the operator gives one: an invented number could be a real person's.
// Without one, no copy asks the reader to call.
func TestPhoneOptional(t *testing.T) {
	reCall := regexp.MustCompile(`(?i)\bcall (us|or email)\b|answers the phone|picks up|you can (call|phone)|speak to|request a callback|book a call`)
	defer salt.Set(nil)
	defer func() { world.Phone = "" }()
	for i, phone := range []string{"", "020 7123 4567"} {
		world.Phone = phone
		seen := false
		for j := range 6 {
			seed := fmt.Sprintf("phone-seed-%d-%d-0123456789", i, j)
			salt.Set([]byte(seed))
			p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(p, nil)
			s.Pool, s.NoDelay = pool, true
			for u, rec := range crawl(t, s, seed) {
				body := rec.Body.String()
				if phone == "" && (strings.Contains(body, "tel:") || reCall.MatchString(body)) {
					t.Errorf("seed %q: %s shows a phone with none given: %q", seed, u, reCall.FindString(body))
				}
				if phone != "" && strings.Contains(body, phone) {
					seen = true
					if strings.Contains(body, "tel:") && !strings.Contains(body, "tel:+442071234567") {
						t.Errorf("seed %q: %s has a bad tel: link", seed, u)
					}
				}
			}
		}
		if phone != "" && !seen {
			t.Errorf("no page shows the operator's number")
		}
	}
}

// A stray quote on the Track page leaks the PostgreSQL error, as ASP.NET's own 500 page or printed by
// the page, and the 500 page names the page's compiled class after the path this deployment serves.
func TestSQLErrorPage(t *testing.T) {
	defer salt.Set(nil)
	kinds := map[int]int{}
	for i := range 8 {
		seed := fmt.Sprintf("sql-error-seed-%d-0123456789", i)
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		page, param := "Track", "ref"
		if g := p.Generated(); g != nil && g.Paths["track.aspx"] != "" {
			page = strings.TrimSuffix(g.Paths["track.aspx"], ".aspx")
		}
		if b, err := p.ch.Expand("param", []byte(`{%c "track_param"%}`)); err == nil {
			param = string(b)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", "/"+page+".aspx?"+param+"=%27", nil))
		body := rec.Body.String()
		kinds[rec.Code]++
		if !strings.Contains(body, "42601: unterminated quoted string") || strings.Contains(body, "Brindlewood") {
			t.Errorf("seed %q: %d without the error, or with the persona's name: %.300s", seed, rec.Code, body)
		}
		if rec.Code == 500 && !strings.Contains(body, "ASP."+strings.ToLower(page)+"_aspx.ProcessRequest") {
			t.Errorf("seed %q: 500 page does not name ASP.%s_aspx", seed, strings.ToLower(page))
		}
	}
	if kinds[500] == 0 || kinds[200] == 0 {
		t.Errorf("error pages do not vary across deployments: %v", kinds)
	}
}
