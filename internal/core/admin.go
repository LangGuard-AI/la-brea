package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"labrea/internal/outbound"
)

//go:embed admin
var adminFiles embed.FS

// scannerNets are internet scanning services' published ranges (scanners.txt), for the status page.
//
//go:embed scanners.txt
var scannersFile string

var scannerNets = func() (m map[netip.Prefix]string) {
	m = map[netip.Prefix]string{}
	for _, l := range strings.Split(scannersFile, "\n") {
		if c, name, ok := strings.Cut(l, " "); ok && !strings.HasPrefix(l, "#") {
			m[netip.MustParsePrefix(c)] = name
		}
	}
	return m
}()

// scannerOf names the internet scanning service whose published ranges hold one of ips; "" if none.
func scannerOf(ips []string) string {
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil {
			for p, name := range scannerNets {
				if p.Contains(a.Unmap()) {
					return name
				}
			}
		}
	}
	return ""
}

// Listening is one listener the process serves, for the admin page.
type Listening struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// Admin serves the operator's status page. It runs on its own listener, never behind s.handle, so
// nothing an attacker reaches can get to it. token guards it: a Bearer header, or the cookie /login sets.
// listeners is read on each request; fill it before serving. With feedToken (and the tracker's IOC
// store), it also serves the threat intelligence feed (taxii.go) under that token alone.
func (s *Server) Admin(token, feedToken string, listeners *[]Listening) http.Handler {
	started := time.Now()
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("labrea-admin-session"))
	session := hex.EncodeToString(mac.Sum(nil)) // the cookie never holds the token itself
	authed := func(r *http.Request) bool {
		if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			return subtle.ConstantTimeCompare([]byte(b), []byte(token)) == 1
		}
		c, err := r.Cookie("labrea_admin")
		return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(session)) == 1
	}
	mux := http.NewServeMux()
	files, _ := fs.Sub(adminFiles, "admin")
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("token")), []byte(token)) != 1 {
			time.Sleep(time.Second) // slows guessing; the token is long anyway
			http.Redirect(w, r, "/?bad=1", http.StatusSeeOther)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "labrea_admin", Value: session, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 12 * 3600})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	if feedToken != "" && s.T.IOC != nil {
		s.feed(mux, feedToken)
	}
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "labrea_admin", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		events, counts := s.Tel.Recent()
		advs := s.T.Snapshot()
		for i := range advs {
			advs[i].Last = s.Tel.Activity(advs[i].ID)
			advs[i].Whitelisted = s.T.IOC != nil && s.T.IOC.Whitelisted(advs[i].IPs)
			advs[i].Scanner = scannerOf(advs[i].IPs)
		}
		st := map[string]any{
			"persona": s.P.Name, "started": started.UTC(), "now": time.Now().UTC(),
			"plugins": s.Enabled(), "listeners": *listeners, "inflight": s.inflight.Load(),
			"adversaries": advs, "events": events, "counts": counts,
			"export": sinkStats(s.Tel, false), "webhook": sinkStats(s.Tel, true),
		}
		if s.Push != nil {
			st["feed_push"] = s.Push.Stats()
		}
		if g := s.P.Generated(); g != nil {
			st["company"] = g.Brand // what this deployment's seed made the persona
		}
		if s.T.IOC != nil {
			st["whitelist"] = s.T.IOC.Whitelist()
		}
		if s.P.world != nil && len(s.P.world.Gateways()) > 0 {
			st["worlds"] = s.worlds.Loaded() // the worlds inside the maze loaded now, and their pins
		}
		if s.Model != nil { // host and model name only: never the key
			st["model"] = map[string]string{"host": outbound.Host(s.Model.URL), "name": s.Model.Model}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
	})
	// POST {"entry": "198.51.100.7" or a CIDR, "on": true to whitelist, false to take it off}. JSON only:
	// a cross-site form cannot send it, and the cookie is SameSite=Strict besides.
	mux.HandleFunc("POST /api/whitelist", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.T.IOC == nil {
			http.Error(w, "no feed store", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Entry string `json:"entry"`
			On    bool   `json:"on"`
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "send JSON", http.StatusBadRequest)
			return
		}
		if err := s.T.IOC.SetWhitelisted(req.Entry, req.On); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Tel.Log("whitelist", map[string]any{"entry": truncate(req.Entry, 64), "on": req.On})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.T.IOC.Whitelist())
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' "+lookupHosts+"; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// lookupHosts are the services the admin page's browser asks about an adversary's address (app.js):
// reverse DNS over HTTPS, RDAP (rdap.org sends it on to the registry that holds the address), and the
// threat intelligence lookups. La Brea itself never contacts them.
const lookupHosts = "https://cloudflare-dns.com https://rdap.org https://rdap.arin.net https://rdap.db.ripe.net https://rdap.apnic.net " +
	"https://rdap.lacnic.net https://rdap.registro.br https://rdap.afrinic.net https://internetdb.shodan.io https://otx.alienvault.com " +
	"https://www.virustotal.com https://isc.sans.edu"

func sinkStats(t *Telemetry, hook bool) map[string]any {
	if t == nil {
		return nil
	}
	k := t.export
	if hook {
		k = t.hook
	}
	if k == nil {
		return nil
	}
	return map[string]any{"host": outbound.Host(k.url), "pending": k.pending.Load(), "dropped": k.Dropped.Load(), "spooled": k.spooled.Load()}
}

// CheckAdminAddr keeps the admin page off the tarpit's address: it fails if admin names a host
// rather than an IP, or an IP a tarpit listener uses. warn is set when one of them listens on every
// address, so only the firewall (a security group, Docker's published IP) keeps them apart.
func CheckAdminAddr(admin string, ls []Listening) (warn string, err error) {
	h, _, err := net.SplitHostPort(admin)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(h)
	if h != "" && ip == nil {
		return "", fmt.Errorf("-admin-listen %s: give an IP address, not a name", admin)
	}
	wild := ip == nil || ip.IsUnspecified()
	var every []string
	for _, l := range ls {
		lh, _, _ := net.SplitHostPort(l.Addr)
		lip := net.ParseIP(lh)
		if lip == nil || lip.IsUnspecified() {
			every = append(every, l.Name)
		} else if !wild && !ip.IsLoopback() && lip.Equal(ip) {
			return "", fmt.Errorf("-admin-listen %s shares its IP with the %s listener (%s); give the admin page the management IP", admin, l.Name, l.Addr)
		}
	}
	switch {
	case wild:
		return fmt.Sprintf("-admin-listen %s listens on every address; only the firewall (or Docker's published IP) keeps it off the tarpit's", admin), nil
	case !ip.IsLoopback() && len(every) > 0:
		return fmt.Sprintf("%s listen on every address, the admin IP %s included; give them the tarpit's IP", strings.Join(every, ", "), h), nil
	}
	return "", nil
}
