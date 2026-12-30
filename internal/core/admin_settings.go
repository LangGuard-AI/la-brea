package core

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// shippedPlugins lists the plug-ins in dir (-plugins), each with the first sentence of its
// manifest's opening comment.
func shippedPlugins(dir string) []map[string]string {
	files, _ := filepath.Glob(filepath.Join(dir, "*", "plugin.yaml")) // sorted
	var out []map[string]string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var about []string
		for _, l := range strings.Split(string(b), "\n") {
			c, ok := strings.CutPrefix(l, "#")
			if !ok {
				break
			}
			about = append(about, strings.TrimSpace(c))
		}
		a := strings.Join(about, " ")
		if i := strings.Index(a, ". "); i >= 0 {
			a = a[:i+1]
		}
		out = append(out, map[string]string{"name": filepath.Base(filepath.Dir(f)), "about": a})
	}
	return out
}

// shippedState is each shipped plug-in's state now: serving, refused (its tests failed at start,
// with why), or off (neither the persona's list nor -enable-plugins names it).
func (s *Server) shippedState(shipped []map[string]string) []map[string]string {
	on := s.Enabled()
	out := make([]map[string]string, len(shipped))
	for i, p := range shipped {
		r := map[string]string{"name": p["name"], "about": p["about"], "state": "off"}
		if slices.Contains(on, p["name"]) {
			r["state"] = "serving"
		} else if slices.ContainsFunc(s.P.plugins, func(pl *Plugin) bool { return pl.Name == p["name"] }) {
			r["state"] = "refused"
			for _, x := range s.refused {
				if x.Plugin == p["name"] && x.Test != "" {
					r["why"] = fmt.Sprintf("test %q: %v", x.Test, x.Err)
				} else if x.Plugin == p["name"] {
					r["why"] = x.Err.Error()
				}
			}
		}
		out[i] = r
	}
	return out
}

// adminJSON reads an admin POST into v: it needs the admin token or cookie, and JSON, as
// /api/whitelist does, so a cross-site form cannot send it. When it returns false it has answered.
func adminJSON(w http.ResponseWriter, r *http.Request, authed func(*http.Request) bool, v any) bool {
	if !authed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v) != nil {
		http.Error(w, "send JSON", http.StatusBadRequest)
		return false
	}
	return true
}

// settingsAPI serves the Settings view: the settings (settings.go), a lure kit to download, and a
// restart to apply them. The POSTs take JSON only (adminJSON).
func (s *Server) settingsAPI(mux *http.ServeMux, authed func(*http.Request) bool, started time.Time) {
	read := func(w http.ResponseWriter, r *http.Request, v any) bool { return adminJSON(w, r, authed, v) }
	view := func(w http.ResponseWriter) {
		v := map[string]any{"restart": s.Restart != nil, "lure": s.Lure != nil, "started": started.UTC()}
		if s.Settings != nil && s.Flags != nil {
			maps.Copy(v, s.Settings.View(s.Flags))
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		view(w)
	})
	// POST {"settings": {"floor": "1s", ...}}: every setting that is to differ from the command line's at the next start.
	mux.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Settings map[string]string `json:"settings"`
		}
		if !read(w, r, &req) {
			return
		}
		if s.Settings == nil {
			http.Error(w, "no settings here", http.StatusServiceUnavailable)
			return
		}
		if req.Settings == nil {
			req.Settings = map[string]string{}
		}
		if err := s.Settings.Save(req.Settings, s.Lure != nil); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("status page: settings saved for the next start: %s", strings.Join(slices.Sorted(maps.Keys(req.Settings)), ", "))
		view(w)
	})
	// POST {"name": "backoffice", "host": "backoffice.example.com"}: the lure kit as a zip, made as
	// labrea -lure makes it, with the flags this process runs with.
	mux.HandleFunc("POST /api/lure", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Name, Host string }
		if !read(w, r, &req) {
			return
		}
		if s.Lure == nil {
			http.Error(w, "lure kits need $LABREA_LURE_KEY (secrets.env, compose.yaml's environment:) and -seed-file", http.StatusServiceUnavailable)
			return
		}
		k, err := s.Lure(req.Name, req.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		files := k.Files()
		for _, n := range slices.Sorted(maps.Keys(files)) {
			f, err := z.CreateHeader(&zip.FileHeader{Name: "lure-" + k.Name + "/" + n, Method: zip.Deflate, Modified: time.Now()})
			if err == nil {
				_, err = f.Write([]byte(files[n]))
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if err := z.Close(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("status page: lure kit %s made for %s", k.Name, k.Host)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="lure-`+k.Name+`.zip"`) // LureName: [a-z0-9-]
		w.Write(b.Bytes())
	})
	// POST {}: end the process once the answer is sent; systemd or Docker starts it again.
	mux.HandleFunc("POST /api/restart", func(w http.ResponseWriter, r *http.Request) {
		var req struct{}
		if !read(w, r, &req) {
			return
		}
		if s.Restart == nil {
			http.Error(w, "La Brea is not run by systemd or Docker here: restart it yourself", http.StatusServiceUnavailable)
			return
		}
		log.Print("status page: restart")
		w.WriteHeader(http.StatusAccepted)
		time.AfterFunc(300*time.Millisecond, s.Restart)
	})
}
