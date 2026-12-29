package core

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	seepjs "labrea/clients/node/seep"
)

// The status page serves labrea-seep as an npm tarball to a signed-in operator only, and lists each
// seep site with its profile, state, bait files, and its app's last health check and package.
func TestAdminSeep(t *testing.T) {
	const tok = "admin-token-0123456789"
	s, _ := seepBaitServer(t, "shop@1 quiet 198.51.100.8 shop.example.com off\nacme-www@3 bait 198.51.100.7 acme.example.com\n")
	h := s.Admin(tok, "", &[]Listening{})
	do := func(path string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if auth {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, p := range []string{"/api/seep", "/api/seep/package"} {
		if r := do(p, false); r.Code != 401 || r.Body.Len() > len("unauthorized\n") {
			t.Errorf("%s with no token: %d", p, r.Code)
		}
	}
	file, data, err := seepjs.Tarball()
	if err != nil {
		t.Fatal(err)
	}
	r := do("/api/seep/package", true)
	if r.Code != 200 || r.Header().Get("Content-Type") != "application/gzip" || r.Header().Get("Content-Disposition") != `attachment; filename="`+file+`"` ||
		!bytes.Equal(r.Body.Bytes(), data) || file != "labrea-seep-"+seepjs.Version()+".tgz" {
		t.Fatalf("package: %d %v, %d bytes", r.Code, r.Header(), r.Body.Len())
	}

	type view struct {
		File      string         `json:"file"`
		Version   string         `json:"version"`
		On        bool           `json:"on"`
		Error     string         `json:"error"`
		Sites     []seepSiteView `json:"sites"`
		SitesFile string         `json:"sites_file"`
		Port      string         `json:"port"`
	}
	get := func(h http.Handler) view {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/seep", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var v view
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
			t.Fatalf("/api/seep: %d %s", rec.Code, rec.Body)
		}
		return v
	}
	v := get(h)
	if v.File != file || v.Version != seepjs.Version() || !v.On || v.Error != "" || len(v.Sites) != 2 {
		t.Fatalf("view %+v", v)
	}
	if a, b := v.Sites[0], v.Sites[1]; a.Site != "acme-www@3" || a.Profile != "bait" || a.State != "on" || a.Bait == 0 || a.Health != nil ||
		b.Site != "shop@1" || b.Profile != "quiet" || b.State != "off" || b.Bait != 0 || b.Health != nil {
		t.Fatalf("sites before a health check: %+v", v.Sites)
	}
	before := time.Now()
	hr := seepReqFor("acme-www", "3", "GET", seepHealthPath, "-", "", "")
	hr.Header.Set("User-Agent", "labrea-seep/"+seepjs.Version())
	if w := seepServeFrom(s, "198.51.100.7", hr); w.Code != 200 {
		t.Fatalf("health: %d", w.Code)
	}
	v = get(h)
	if a := v.Sites[0]; a.Health == nil || a.Health.Before(before.Add(-time.Second)) || a.Package != "labrea-seep/"+seepjs.Version() || v.Sites[1].Health != nil {
		t.Fatalf("sites after acme-www's health check: %+v", v.Sites)
	}

	// with -seep-listen off: the package still downloads, and the card says seep is off
	bare, _ := trackServer(t)
	fs := flag.NewFlagSet("labrea", flag.ContinueOnError)
	fs.String("seep-listen", "", "")
	fs.String("seep-sites", "", "")
	bare.Flags = fs
	bh := bare.Admin(tok, "", &[]Listening{})
	if v := get(bh); v.On || len(v.Sites) != 0 || v.File != file || v.SitesFile != "" || v.Port != "" {
		t.Fatalf("with seep off: %+v", v)
	}
	// with the listener on and a sites file that lists no site: the file and the port, which the
	// card's steps name
	fs.Set("seep-listen", "192.0.2.10:9443")
	fs.Set("seep-sites", "/etc/labrea/seep-sites")
	bare.seepSites.Store(&SeepSites{})
	if v := get(bh); !v.On || len(v.Sites) != 0 || v.SitesFile != "/etc/labrea/seep-sites" || v.Port != "9443" {
		t.Fatalf("with no seep site: %+v", v)
	}
	page := do("/", false).Body.String()
	js := do("/app.js", false).Body.String()
	if !strings.Contains(page, `id="seep-dl" class="btn" href="/api/seep/package" download`) || !strings.Contains(js, `fetch("/api/seep"`) ||
		!strings.Contains(js, `"npm install ./" + v.file`) {
		t.Fatal("the page has no 404 seep card")
	}
	if !strings.Contains(page, `id="seep-off"`) || !strings.Contains(page, "LABREA_SEEP=1") || !strings.Contains(page, `id="seep-empty"`) ||
		!strings.Contains(page, "SIGHUP") || !strings.Contains(js, `$("seep-empty").hidden = !v.on || v.sites.length > 0`) || !strings.Contains(js, "v.sites_file") {
		t.Fatal("the 404 seep card does not tell seep off from no sites")
	}
	// seep off names the Docker steps too; no site names the documented kit command (as the labrea
	// user, with the key loaded), not a short one that cannot run as shown
	para := func(id string) string {
		_, p, _ := strings.Cut(page, `<p id="`+id+`"`)
		p, _, _ = strings.Cut(p, "</p>")
		return p
	}
	if off := para("seep-off"); !strings.Contains(off, "compose.yaml") || !strings.Contains(off, "LABREA_SEEP_KEY") {
		t.Errorf("seep off has no Docker steps: %s", off)
	}
	if empty := para("seep-empty"); strings.Contains(empty, "labrea -seep-kit") || !strings.Contains(empty, "labrea user") ||
		!strings.Contains(empty, "deploy/aws.md, Seep sites") || strings.Contains(js, "seep-kit-cmd") {
		t.Errorf("no seep site: %s", empty)
	}
}
