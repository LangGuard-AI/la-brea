package core

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	seepjs "labrea/clients/node/seep"
)

// seepSiteView is one -seep-sites line on the status page.
type seepSiteView struct {
	Site    string     `json:"site"` // NAME@GEN
	Profile string     `json:"profile"`
	State   string     `json:"state"`
	Bait    int        `json:"bait"`              // the bait files its manifest lists now
	Health  *time.Time `json:"health,omitempty"`  // its app's last health check (any generation of the site)
	Package string     `json:"package,omitempty"` // that check's User-Agent: labrea-seep/VERSION
}

// seepView is the 404 seep card's data: the package to download and the seep sites in use. on says
// that the seep listener is on (-seep-listen); with it, sites_file and port are -seep-sites and the
// listener's port, which the card's steps name when the file lists no site.
func (s *Server) seepView() map[string]any {
	file, _, err := seepjs.Tarball()
	v := map[string]any{"file": file, "version": seepjs.Version(), "on": false, "sites": []seepSiteView{}}
	if err != nil {
		v["error"] = err.Error()
	}
	g := s.seepSites.Load()
	if g == nil {
		return v
	}
	sites := make([]seepSiteView, 0, len(g.list))
	for _, x := range g.list {
		r := seepSiteView{Site: x.name + "@" + strconv.Itoa(x.gen), Profile: x.profile, State: x.state, Bait: len(s.seepManifest(x))}
		if t, pkg := s.SeepHealth(x.name); !t.IsZero() {
			t = t.UTC()
			r.Health, r.Package = &t, pkg
		}
		sites = append(sites, r)
	}
	slices.SortFunc(sites, func(a, b seepSiteView) int { return strings.Compare(a.Site, b.Site) })
	v["on"], v["sites"] = true, sites
	if s.Flags != nil {
		if f := s.Flags.Lookup("seep-sites"); f != nil {
			v["sites_file"] = f.Value.String()
		}
		if f := s.Flags.Lookup("seep-listen"); f != nil {
			if _, port, err := net.SplitHostPort(f.Value.String()); err == nil {
				v["port"] = port
			}
		}
	}
	return v
}

// seepAPI serves the 404 seep card: GET /api/seep, and GET /api/seep/package, the package as an npm
// tarball for npm install ./FILE. A download needs the admin token as every other call does.
func (s *Server) seepAPI(mux *http.ServeMux, authed func(*http.Request) bool) {
	mux.HandleFunc("GET /api/seep", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.seepView())
	})
	mux.HandleFunc("GET /api/seep/package", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		file, data, err := seepjs.Tarball()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("status page: %s downloaded", file)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`) // seepjs checks the name and version: letters, digits, . _ -
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
	})
}
