package drupal

import (
	"strings"
	"testing"
)

func dumpArr(a *Arr) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range a.Keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + k + `":`)
		if v := a.M[k]; v.Arr != nil {
			b.WriteString(dumpArr(v.Arr))
		} else {
			b.WriteString(`"` + v.S + `"`)
		}
	}
	b.WriteByte('}')
	return b.String()
}

// The expected values are php8.3's own output.
func TestPHPReference(t *testing.T) {
	got := dumpArr(ParseQuery("a[b=1&c.d=2&e[x][y=3&f[]=1&f[]=2&f[5]=3&f[]=4&g[01]=1&g[1]=2&h[a]b=5& k=6&[z]=7&m[n.o][p q]=8", false))
	if want := `{"a_b":"1","c_d":"2","e":{"x":"3"},"f":{"0":"1","1":"2","5":"3","6":"4"},"g":{"01":"1","1":"2"},"h":{"a":"5"},"k":"6","m":{"n.o":{"p q":"8"}}}`; got != want {
		t.Errorf("parse_str:\n got %s\nwant %s", got, want)
	}
	for in, want := range map[string]string{
		"filter[a][condition][path]=x/y&sort=title&1=z&filter[a][condition][value][]=%242y&a.b=1": "1=z&a.b=1&filter%5Ba%5D%5Bcondition%5D%5Bpath%5D=x%2Fy&filter%5Ba%5D%5Bcondition%5D%5Bvalue%5D%5B0%5D=%242y&sort=title",
		"page[limit]=2&page[offset]=2&include=uid":                                                "include=uid&page%5Blimit%5D=2&page%5Boffset%5D=2",
		"b=2&a=1&a=3&c[]=x&c[]=y":                                                                 "a=3&b=2&c%5B0%5D=x&c%5B1%5D=y",
		"x%5Bq=1&z+y=2":                                                                           "x%5Bq=1&z%20y=2",
	} {
		if got := NormalQuery(in); got != want {
			t.Errorf("normalizeQueryString(%q) = %q, want %q", in, got, want)
		}
	}
	if got, want := jstr("a/b<c>&'\"é😀\x01"), `"a\/b\u003Cc\u003E\u0026\u0027\u0022\u00e9\ud83d\ude00\u0001"`; got != want {
		t.Errorf("json_encode = %s, want %s", got, want)
	}
	for _, c := range []struct {
		a, b string
		want int
	}{{"abc", "50", 1}, {"!", "50", -1}, {"100", "50", 1}, {"2", "50", -1}, {"50", "50", 0}} {
		if got := phpCompare(c.a, c.b); got != c.want {
			t.Errorf("%q <=> %q = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if _, bad := phpInt("abc"); !bad {
		t.Error(`"abc"+1 must be a TypeError`)
	}
	if n, bad := phpInt("2abc"); bad || n != 2 {
		t.Errorf(`(int)"2abc" = %d, %v`, n, bad)
	}
}

// The pager's links: array_merge renumbers integer keys, UrlHelper::buildQuery keeps '/'.
func TestPagerLinks(t *testing.T) {
	s := labSite(t)
	res := Eval(Request{Method: "GET", Target: "/jsonapi/node/article?filter[a][condition][path]=x/y&sort=title&1=z&page[limit]=1", Site: s})
	if res.Err == nil || res.Err.Status != 400 {
		t.Fatalf("unknown field: %+v", res.Err)
	}
	res = Eval(Request{Method: "GET", Target: "/jsonapi/node/article?sort=title&1=z&page[limit]=1&page[offset]=1", Site: s})
	if len(res.Links) != 3 || res.Links[1][0] != "next" || res.Links[1][1] != "sort=title&0=z&page%5Boffset%5D=2&page%5Blimit%5D=1" {
		t.Fatalf("links %q", res.Links)
	}
}

// The draft names its host; the smuggled path reads a user's mail and hash.
func TestSmuggle(t *testing.T) {
	s := labSite(t)
	h := "$2y$10$abcdefghijklmnopqrstuv"
	s.Users[2].Pass = &h
	hit := Eval(Request{Method: "GET", Target: "/jsonapi/node/article?filter[uid.meta.drupal_internal__target_id.entity.pass][operator]=STARTS_WITH&filter[uid.meta.drupal_internal__target_id.entity.pass][value]=%242y%2410%24abc", Site: s})
	miss := Eval(Request{Method: "GET", Target: "/jsonapi/node/article?filter[uid.meta.drupal_internal__target_id.entity.pass][operator]=STARTS_WITH&filter[uid.meta.drupal_internal__target_id.entity.pass][value]=%242y%2410%24abd", Site: s})
	if hit.Class != "smuggle" || hit.Matched == 0 || miss.Matched != 0 {
		t.Fatalf("hit %d %s, miss %d", hit.Matched, hit.Class, miss.Matched)
	}
	direct := Eval(Request{Method: "GET", Target: "/jsonapi/node/article?filter[uid.entity.mail]=x", Site: s})
	if direct.Err == nil || direct.Err.Status != 403 {
		t.Fatalf("direct mail filter: %+v", direct.Err)
	}
}

func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{"a[b=1&c.d=2", "f[]=1&f[]=2&f[5]=3", "filter[a][condition][path]=x", "%5B%5D=1&a[[[[=2", strings.Repeat("a[", 100) + "=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ParseQuery(s, false)
		ParseQuery(s, true)
		NormalQuery(s)
	})
}

func FuzzEval(f *testing.F) {
	for _, s := range []string{
		"/jsonapi/node/article?filter[uid.meta.drupal_internal__target_id.entity.mail]=x",
		"/jsonapi/node/article?filter[a][condition][path]=title&filter[a][condition][operator]=IN&filter[a][condition][value][]=x&sort=-uid.meta.drupal_internal__target_id.entity.pass",
		"/jsonapi/user/user?filter[g][group][conjunction]=OR&filter[x][condition][memberOf]=g&page[limit]=abc&include=roles",
		"/jsonapi/node/article/e80c187b-9a5c-46b9-ab92-5b7eb62fa737/field_tags",
		"/jsonapi?_format=json",
	} {
		f.Add("GET", s, 0)
	}
	s := &Site{}
	f.Fuzz(func(t *testing.T, method, target string, viewer int) {
		if s.Users == nil {
			*s = *labSite(t)
		}
		res := Eval(Request{Method: method, Target: target, Viewer: viewer, Site: s})
		var o Objects
		o.Compose(res, viewer, labBase, labBase, nil)
	})
}

func FuzzSplitObject(f *testing.F) {
	for _, s := range []string{`{"a":1,"b":[1,{"c":"d\"}"}],"e":null}`, `{}`, `{"a":"\u00e9"}`, `{"a":`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ms, err := splitObject(s); err == nil {
			joinObject(ms)
		}
	})
}

func FuzzParseExchange(f *testing.F) {
	f.Add("### REQUEST\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n### RESPONSE\r\nHTTP/1.1 500 X\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
	f.Fuzz(func(t *testing.T, s string) { ParseExchange(s) })
}
