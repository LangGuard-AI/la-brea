package core

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func settingsFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("labrea", flag.ContinueOnError)
	floor := FloorFlag(DefaultLimits.Floor())
	fs.Var(&floor, "floor", "reply floor")
	fs.String("feed-tlp", "white", "feed TLP")
	fs.String("lures", "", "lures")
	fs.String("listen", ":8080", "listen address")
	return fs
}

// A saved setting is tried at the next service start and kept once the start finishes; a start that
// never finishes has it dropped at the start after. Offline runs read the settings in effect and
// write nothing.
func TestSettingsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	load := func(service bool) (*Settings, *flag.FlagSet) {
		t.Helper()
		fs := settingsFlags()
		if err := fs.Parse([]string{"-floor=900ms"}); err != nil {
			t.Fatal(err)
		}
		s, err := LoadSettings(fs, dir, service)
		if err != nil {
			t.Fatal(err)
		}
		return s, fs
	}
	tlp := func(fs *flag.FlagSet) string { return fs.Lookup("feed-tlp").Value.String() }

	if _, err := LoadSettings(settingsFlags(), "", true); err != nil {
		t.Fatal(err)
	}
	if err := (&Settings{}).Save(map[string]string{"feed-tlp": "red"}, false); err == nil {
		t.Fatal("saved with no -seed-file")
	}
	s, _ := load(true)
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a start with nothing saved wrote the file")
	}
	for _, bad := range []map[string]string{{"listen": ":1"}, {"floor": "soon"}, {"feed-tlp": "pink"}, {"lures": "shop"}, {"feed-tlp": "x\ny"}} {
		if err := s.Save(bad, false); err == nil {
			t.Fatalf("saved %v", bad)
		}
	}
	if err := s.Save(map[string]string{"lures": "shop,web-2"}, true); err != nil {
		t.Fatal(err)
	}
	// floor equal to labrea.conf's is no override
	if err := s.Save(map[string]string{"feed-tlp": "amber", "floor": "900ms"}, false); err != nil {
		t.Fatal(err)
	}
	if _, fs := load(false); tlp(fs) != "white" {
		t.Fatalf("offline run used the pending settings: %s", tlp(fs))
	}
	s, fs := load(true)
	if tlp(fs) != "amber" || fs.Lookup("floor").Value.String() != "900ms" {
		t.Fatalf("service start: tlp %s floor %s", tlp(fs), fs.Lookup("floor").Value)
	}
	if err := s.Started(); err != nil {
		t.Fatal(err)
	}
	var f settingsFile
	b, _ := os.ReadFile(path)
	if json.Unmarshal(b, &f); f.Applied["feed-tlp"] != "amber" || f.Next != nil || f.Trying {
		t.Fatalf("after the start: %s", b)
	}

	// red stops the start (no Started): the start after drops it and runs with amber
	if err := s.Save(map[string]string{"feed-tlp": "red"}, false); err != nil {
		t.Fatal(err)
	}
	if _, fs := load(true); tlp(fs) != "red" {
		t.Fatal("red not tried")
	}
	s, fs = load(true)
	v := s.View(fs)
	if tlp(fs) != "amber" || v["failed"] == nil || v["dropped"].(map[string]string)["feed-tlp"] != "red" || v["pending"] != false {
		t.Fatalf("after a failed start: tlp %s, view %v", tlp(fs), v)
	}
}

func TestAdminSettings(t *testing.T) {
	const tok = "admin-token-0123456789"
	fs := settingsFlags()
	fs.Parse(nil)
	set, err := LoadSettings(fs, t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	restarted := make(chan bool, 1)
	s := &Server{P: &Persona{pluginDir: t.TempDir()}, Settings: set, Flags: fs, Restart: func() { restarted <- true }}
	s.Lure = func(name, host string) (*LureKit, error) {
		if !LureName.MatchString(name) {
			return nil, io.ErrUnexpectedEOF
		}
		return &LureKit{Name: name, Host: host, LoginURL: "http://" + host + "/login", Env: "APP_KEY=x\n"}, nil
	}
	h := s.Admin(tok, "", &[]Listening{})
	do := func(method, path, ctype, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	anon := httptest.NewRecorder()
	if h.ServeHTTP(anon, httptest.NewRequest("GET", "/api/settings", nil)); anon.Code != 401 {
		t.Fatalf("no token: %d", anon.Code)
	}
	var v struct {
		Path    string `json:"path"`
		Pending bool   `json:"pending"`
		Restart bool   `json:"restart"`
		Lure    bool   `json:"lure"`
		Groups  []struct {
			Group    string        `json:"group"`
			Settings []settingView `json:"settings"`
		} `json:"groups"`
		Fixed []map[string]string `json:"fixed"`
	}
	r := do("GET", "/api/settings", "", "")
	if json.Unmarshal(r.Body.Bytes(), &v); v.Path == "" || !v.Restart || !v.Lure || len(v.Groups) != len(settingGroups) || len(v.Fixed) != 1 || v.Fixed[0]["value"] != ":8080" {
		t.Fatalf("settings: %s", r.Body)
	}
	// a cross-site form cannot save: JSON only
	if r := do("POST", "/api/settings", "application/x-www-form-urlencoded", "settings=x"); r.Code != 400 {
		t.Fatalf("form post: %d", r.Code)
	}
	if r := do("POST", "/api/settings", "application/json", `{"settings":{"listen":":22"}}`); r.Code != 400 || !strings.Contains(r.Body.String(), "command line") {
		t.Fatalf("listener saved: %d %s", r.Code, r.Body)
	}
	r = do("POST", "/api/settings", "application/json", `{"settings":{"feed-tlp":"green","lures":"shop"}}`)
	if json.Unmarshal(r.Body.Bytes(), &v); r.Code != 200 || !v.Pending {
		t.Fatalf("save: %d %s", r.Code, r.Body)
	}
	for _, x := range v.Groups[2].Settings {
		if x.Name == "feed-tlp" && (x.Now != "white" || x.Next == nil || *x.Next != "green") {
			t.Fatalf("feed-tlp: %+v", x)
		}
	}

	if r := do("POST", "/api/lure", "application/json", `{"name":"Bad Name","host":"a.example.com"}`); r.Code != 400 {
		t.Fatalf("bad lure name: %d", r.Code)
	}
	r = do("POST", "/api/lure", "application/json", `{"name":"shop","host":"backoffice.example.com"}`)
	if r.Code != 200 || r.Header().Get("Content-Type") != "application/zip" || r.Header().Get("Content-Disposition") != `attachment; filename="lure-shop.zip"` {
		t.Fatalf("lure: %d %v", r.Code, r.Header())
	}
	z, err := zip.NewReader(bytes.NewReader(r.Body.Bytes()), int64(r.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range z.File {
		names[f.Name] = true
	}
	if !names["lure-shop/env"] || !names["lure-shop/README.txt"] || !names["lure-shop/nginx.conf"] {
		t.Fatalf("zip: %v", names)
	}

	if r := do("POST", "/api/restart", "", ""); r.Code != 400 {
		t.Fatalf("restart without JSON: %d", r.Code)
	}
	if r := do("POST", "/api/restart", "application/json", "{}"); r.Code != 202 || !<-restarted {
		t.Fatalf("restart: %d", r.Code)
	}
	s.Restart, s.Lure = nil, nil
	if r := do("POST", "/api/restart", "application/json", "{}"); r.Code != 503 {
		t.Fatalf("restart with no supervisor: %d", r.Code)
	}
	if r := do("POST", "/api/settings", "application/json", `{"settings":{"lures":"shop"}}`); r.Code != 400 {
		t.Fatalf("lures saved with no key: %d", r.Code)
	}
}

// The System view lists every plug-in in the folder: serving, refused at start (with why) or off.
func TestShippedPlugins(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(io.Discard))
	s.enabled = slices.DeleteFunc(s.enabled, func(pl *Plugin) bool { return pl.Name == "azure" })
	s.refused = []Refusal{{"azure", "token", io.ErrUnexpectedEOF}}
	got := map[string]map[string]string{}
	for _, r := range s.shippedState(shippedPlugins("../../plugins")) {
		got[r["name"]] = r
	}
	if r := got["exposed-backups"]; r["state"] != "serving" || r["about"] != "Exposed backup files." {
		t.Errorf("exposed-backups: %v", r)
	}
	if r := got["azure"]; r["state"] != "refused" || r["why"] != `test "token": unexpected EOF` {
		t.Errorf("azure: %v", r)
	}
	if r := got["worlds"]; r["state"] != "serving" || !strings.HasPrefix(r["about"], "Worlds inside the maze:") {
		t.Errorf("worlds: %v", r)
	}
	if r := got["drupal-newsroom"]; r["state"] != "off" || !strings.HasPrefix(r["about"], "Drupal newsroom") {
		t.Errorf("drupal-newsroom: %v", r)
	}
	if r := got["seep-bait"]; r["state"] != "off" || r["about"] != "Seep bait files." {
		t.Errorf("seep-bait: %v", r)
	}
	if len(got) != 16 {
		t.Errorf("%d plug-ins, want the folder's 16", len(got))
	}
}
