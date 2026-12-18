package drupal

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const recDir = "../../plugins/drupal-newsroom/recordings"
const labBase = "http://newsroom.brindlewoodpay.example"

type recorded struct {
	name   string
	viewer int
	x      *Exchange
}

// loadRecordings reads every recording, in order, with who was logged in when it was made.
func loadRecordings(t testing.TB) []recorded {
	var out []recorded
	for _, set := range []string{"set1", "set2", "set3"} {
		files, err := filepath.Glob(filepath.Join(recDir, set, "*.http"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no recordings in %s", set)
		}
		sort.Strings(files)
		var xs []*Exchange
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			x, err := ParseExchange(string(b))
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			xs = append(xs, x)
		}
		for i, v := range Viewers(xs) {
			out = append(out, recorded{set + "/" + filepath.Base(files[i]), v, xs[i]})
		}
	}
	return out
}

func labSite(t testing.TB) *Site {
	b, err := os.ReadFile(filepath.Join(recDir, "..", "site.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var s Site
	if err := yaml.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	for i := range s.Users {
		s.Users[i].Pass = s.Users[i].LabPass
	}
	return &s
}

func labObjects(t testing.TB, recs []recorded) *Objects {
	o := &Objects{}
	for _, r := range recs {
		if !strings.HasPrefix(r.x.Target, "/jsonapi") || r.x.Status != 200 {
			continue
		}
		if p, _, _ := strings.Cut(r.x.Target, "?"); strings.TrimRight(p, "/") == "/jsonapi" {
			if r.viewer == 0 {
				o.Entry = r.x.Body
			}
			continue
		}
		if err := o.AddDocument(r.viewer, r.x.Body); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
	}
	return o
}

var itemKey = regexp.MustCompile(`"item--[A-Za-z0-9_-]{7}"`)
var omittedItem = regexp.MustCompile(`"item--":\{"href":"[^"]*","meta":\{"rel":"item","detail":"[^"]*"\}\}`)

// normal drops what Drupal randomizes: omitted items' keys, and their order (config entities come
// in no fixed order).
func normal(s string) string {
	s = itemKey.ReplaceAllString(s, `"item--"`)
	items := omittedItem.FindAllString(s, -1)
	if len(items) < 2 {
		return s
	}
	sorted := append([]string(nil), items...)
	sort.Strings(sorted)
	i := 0
	return omittedItem.ReplaceAllStringFunc(s, func(string) string { i++; return sorted[i-1] })
}

// TestReplay runs every recorded JSON:API exchange through the emulation and compares the reply
// with what Drupal sent: status, body byte for byte (omitted items' random keys aside), and the
// headers Drupal set.
func TestReplay(t *testing.T) {
	recs := loadRecordings(t)
	site := labSite(t)
	objs := labObjects(t, recs)
	caches := map[string]*Cache{}
	n := 0
	for _, r := range recs {
		set, _, _ := strings.Cut(r.name, "/")
		if caches[set] == nil {
			caches[set] = &Cache{}
		}
		if !strings.HasPrefix(r.x.Target, "/jsonapi") {
			continue
		}
		res := Eval(Request{Method: r.x.Method, Target: r.x.Target, Viewer: r.viewer, Site: site})
		if res.Doc == "notfound" {
			if r.x.Status != 404 || !strings.HasPrefix(r.x.Get("Content-Type"), "text/html") {
				t.Errorf("%s: emulation says not found, Drupal sent %d", r.name, r.x.Status)
			}
			continue
		}
		n++
		got := objs.Respond(res, r.viewer, labBase, labBase, r.x.Method, r.x.Target, caches[set], nil)
		if got.Status != r.x.Status {
			t.Errorf("%s: status %d, want %d (%s)", r.name, got.Status, r.x.Status, got.Body)
			continue
		}
		if a, b := normal(got.Body), normal(r.x.Body); a != b {
			i := 0
			for i < len(a) && i < len(b) && a[i] == b[i] {
				i++
			}
			t.Errorf("%s: body differs at %d:\n got %.300s\nwant %.300s", r.name, i, a[max(0, i-80):], b[max(0, i-80):])
		}
		if got.Chunked != r.x.Chunked {
			t.Errorf("%s: chunked %v, want %v", r.name, got.Chunked, r.x.Chunked)
		}
		want := map[string]string{}
		for _, h := range r.x.Header {
			switch h.Name {
			case "Server", "Date", "Connection", "Content-Length", "Transfer-Encoding":
			default:
				want[h.Name] = h.Value
			}
		}
		have := map[string]string{}
		for _, h := range got.Header {
			have[h.Name] = h.Value
		}
		for k, v := range want {
			if have[k] != v {
				t.Errorf("%s: header %s = %q, want %q", r.name, k, have[k], v)
			}
		}
		for k := range have {
			if _, ok := want[k]; !ok {
				t.Errorf("%s: extra header %s", r.name, k)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d JSON:API exchanges replayed", n)
	}
}
