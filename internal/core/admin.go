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
	"slices"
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

// floorMS is the floor the tarpit listeners hold every reply to, in ms, for the status page; 0 when
// it is off (NoDelay).
func (s *Server) floorMS() int64 {
	if s.NoDelay {
		return 0
	}
	return s.Lim.Floor().Milliseconds()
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
	shipped := shippedPlugins(s.P.pluginDir) // read once: the folder is read at start only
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
	s.settingsAPI(mux, authed, started)
	s.seepAPI(mux, authed)
	s.modelAPI(mux, authed)
	s.otxAPI(mux, authed)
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
		places := map[[3]string]*Place{} // most adversaries are at a few places (the web site, ssh): each is worked out once
		at := func(world, kind, node string) *Place {
			k := [3]string{world, kind, node}
			if places[k] == nil {
				p := s.place(world, kind, node)
				places[k] = &p
			}
			return places[k]
		}
		for i := range advs {
			advs[i].Last = s.Tel.Activity(advs[i].ID)
			if l := advs[i].Last; l != nil {
				for j := range l.Recent { // the replies go with ?adv= alone, as the path does
					l.Recent[j].Reply = ""
				}
				if l.Where != "" {
					advs[i].At = at(l.World, l.kind, l.Where)
				}
			}
			advs[i].Whitelisted = s.T.IOC != nil && s.T.IOC.Whitelisted(advs[i].IPs)
			advs[i].Scanner = scannerOf(advs[i].IPs)
		}
		s.T.IOC.fillOTX(advs) // the 0-Day check, under one lock for all
		st := map[string]any{
			"persona": s.P.Name, "started": started.UTC(), "now": time.Now().UTC(),
			"plugins": s.Enabled(), "shipped": s.shippedState(shipped), "listeners": *listeners, "inflight": s.inflight.Load(),
			"adversaries": advs, "events": events, "counts": counts,
			// the counts run from counts_since, kept across a restart in tracker.jsonl; the tracker
			// keeps an adversary until it is idle for adversary_window_s
			"counts_since": s.Tel.CountsSince(), "adversary_window_s": int(IdleTTL / time.Second),
			"export": sinkStats(s.Tel, false), "webhook": sinkStats(s.Tel, true),
			"floor_ms": s.floorMS(),
		}
		if s.Push != nil {
			st["feed_push"] = s.Push.Stats()
		}
		if s.OTX != nil { // the 0-Day check's state: never the key
			st["otx"] = s.OTX.view()
		}
		if g := s.P.Generated(); g != nil {
			st["company"] = g.Brand // what this deployment's seed made the persona
		}
		if s.T.IOC != nil {
			st["whitelist"] = s.T.IOC.Whitelist()
		}
		// track lane: the operator's own traffic, counted apart; the saved tracker state
		st["operator_counts"], st["operator_nets"] = s.Tel.OperatorCounts(), s.T.OperatorNets()
		if s.Store != nil {
			st["tracker_store"] = s.Store.Stats()
		}
		// ?adv=ID: where that adversary has been, the credentials it tried and its last actions with
		// their replies. Only on request: every path on each poll is too much.
		// One the idle sweep dropped has none, as it has no row: its path stays in memory until
		// actMax newer adversaries push it out.
		if id := r.URL.Query().Get("adv"); id != "" && slices.ContainsFunc(advs, func(v AdversaryView) bool { return v.ID == id }) {
			if hops, dropped, ok := s.Tel.Path(id); ok {
				ph := make([]pathHop, len(hops))
				for i, h := range hops {
					ph[i] = pathHop{Hop: h, At: *at(h.World, h.Kind, h.Node)}
				}
				st["path"] = map[string]any{"id": id, "hops": ph, "dropped": dropped}
			}
			st["creds"] = s.Tel.Creds(id) // passwords in clear: they are IOCs
			if x := s.Tel.Activity(id); x != nil {
				st["recent"] = x.Recent // its last actions with their replies
			}
		}
		if s.T.IOC != nil && s.T.IOC.ASN != nil { // -asn-db: each listed address's network, for the Networks view
			asn := map[string]any{}
			for _, v := range advs {
				for _, ip := range v.IPs { // keyed by the entry; a seep entry by the address its site attested
					if as, name, cc, ok := s.T.asOf(listedAddr(ip)); ok {
						asn[ip] = map[string]any{"as": as, "name": name, "country": cc}
					}
				}
			}
			st["asn"] = asn
		}
		if s.P.world != nil && len(s.P.world.Gateways()) > 0 {
			st["worlds"] = s.worlds.Loaded() // the worlds inside the maze loaded now, and their pins
		}
		if c := s.llm(); c != nil { // host, model name and API only: never the key
			st["model"] = map[string]string{"host": outbound.Host(c.URL), "name": c.Model, "api": c.Kind()}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
	})
	// The map's places. They change only as worlds inside the maze are described, so the page asks
	// rarely; which worlds are loaded now stays in /api/status.
	mux.HandleFunc("GET /api/world", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.worldMap(*listeners))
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
// threat intelligence lookups. La Brea itself makes none of these lookups: its own 0-Day check
// (otx.go) is a separate request to OTX from the server, made only when an OTX API key is set.
// GreyNoise and AbuseIPDB are not here: their APIs turn away requests from other web pages, so
// their tabs only link to them.
const lookupHosts = "https://cloudflare-dns.com https://rdap.org https://rdap.arin.net https://rdap.db.ripe.net https://rdap.apnic.net " +
	"https://rdap.lacnic.net https://rdap.registro.br https://rdap.afrinic.net https://internetdb.shodan.io https://otx.alienvault.com " +
	"https://www.virustotal.com https://isc.sans.edu https://ipinfo.io https://api.ipinfo.io"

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
