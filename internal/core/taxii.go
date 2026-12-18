package core

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The threat intelligence feed over HTTP, on the admin listener only (never through s.handle): a
// read-only TAXII 2.1 server (discovery, one API root, one collection with its objects and manifest)
// and the whole feed as one bundle at bundlePath, behind the feed's own token.

const (
	taxiiType  = "application/taxii+json;version=2.1"
	stixType   = "application/stix+json;version=2.1"
	taxiiRoot  = "/taxii2/feed/"
	bundlePath = "/stix/bundle.json"
	taxiiLimit = 1000 // objects per page, at most
)

// feed adds the feed's endpoints to the admin mux. token is $LABREA_FEED_TOKEN, as a Bearer token or
// as HTTP Basic's password (any user name), which is what threat intelligence platforms ask for.
func (s *Server) feed(mux *http.ServeMux, token string) {
	c := s.T.IOC
	coll := c.CollectionID()
	authed := func(r *http.Request) bool {
		if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			return subtle.ConstantTimeCompare([]byte(b), []byte(token)) == 1
		}
		_, pw, ok := r.BasicAuth()
		return ok && subtle.ConstantTimeCompare([]byte(pw), []byte(token)) == 1
	}
	route := func(pattern, media string, f func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case !authed(r):
				w.Header().Add("WWW-Authenticate", `Basic realm="La Brea feed"`)
				w.Header().Add("WWW-Authenticate", `Bearer realm="La Brea feed"`)
				taxiiError(w, http.StatusUnauthorized, "unauthorized")
			case !accepts(r.Header.Get("Accept"), media):
				taxiiError(w, http.StatusNotAcceptable, "this endpoint serves "+media)
			case r.PathValue("coll") != "" && r.PathValue("coll") != coll:
				taxiiError(w, http.StatusNotFound, "no such collection")
			default:
				f(w, r)
			}
		})
	}
	collection := map[string]any{"id": coll, "title": "La Brea indicators", "can_read": true, "can_write": false, "media_types": []string{stixType},
		"description": "Indicators of attackers seen by this La Brea sensor: addresses, unusual clients, dropped programs."}
	route("/taxii2/{$}", "application/taxii+json", func(w http.ResponseWriter, r *http.Request) {
		taxiiJSON(w, map[string]any{"title": "La Brea threat intelligence feed", "default": taxiiRoot, "api_roots": []string{taxiiRoot}})
	})
	route(taxiiRoot+"{$}", "application/taxii+json", func(w http.ResponseWriter, r *http.Request) {
		taxiiJSON(w, map[string]any{"title": "La Brea", "versions": []string{taxiiType}, "max_content_length": 0})
	})
	route(taxiiRoot+"collections/{$}", "application/taxii+json", func(w http.ResponseWriter, r *http.Request) {
		taxiiJSON(w, map[string]any{"collections": []any{collection}})
	})
	route(taxiiRoot+"collections/{coll}/{$}", "application/taxii+json", func(w http.ResponseWriter, r *http.Request) {
		taxiiJSON(w, collection)
	})
	objects := func(manifest bool) func(w http.ResponseWriter, r *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			page, more, next, err := taxiiPage(r, c.Feed())
			if err != nil {
				taxiiError(w, http.StatusBadRequest, err.Error())
				return
			}
			if oid := r.PathValue("oid"); oid != "" && len(page) == 0 {
				taxiiError(w, http.StatusNotFound, "no such object")
				return
			}
			env := map[string]any{"more": more}
			if more {
				env["next"] = next
			}
			var list []any
			for _, f := range page {
				if manifest {
					list = append(list, map[string]any{"id": f.id(), "date_added": stixTime(f.added), "version": f.version(), "media_type": stixType})
				} else {
					list = append(list, f.raw)
				}
			}
			if len(list) > 0 {
				env["objects"] = list
				h := w.Header() // the spec's spelling
				h["X-TAXII-Date-Added-First"] = []string{stixTime(page[0].added)}
				h["X-TAXII-Date-Added-Last"] = []string{stixTime(page[len(page)-1].added)}
			}
			taxiiJSON(w, env)
		}
	}
	route(taxiiRoot+"collections/{coll}/objects/{$}", "application/taxii+json", objects(false))
	route(taxiiRoot+"collections/{coll}/objects/{oid}/{$}", "application/taxii+json", objects(false))
	route(taxiiRoot+"collections/{coll}/manifest/{$}", "application/taxii+json", objects(true))
	route(bundlePath, "application/stix+json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", stixType)
		writeBundle(w, c.Feed())
	})
}

// accepts reports whether an Accept header takes media (any version 2.1 of it, or a wildcard).
// TAXII clients send one; a missing header takes anything.
func accepts(accept, media string) bool {
	if strings.TrimSpace(accept) == "" {
		return true
	}
	for _, a := range strings.Split(accept, ",") {
		t, p, err := mime.ParseMediaType(a)
		if err == nil && (t == "*/*" || t == "application/*" || t == media && (p["version"] == "" || p["version"] == "2.1") ||
			media == "application/stix+json" && t == "application/json") {
			return true
		}
	}
	return false
}

// taxiiPage filters and pages the feed as TAXII 2.1 asks (5.3): added_after, match[id], match[type],
// limit, and next, a cursor this server made (the last object's date_added and ID).
func taxiiPage(r *http.Request, all []feedObj) (page []feedObj, more bool, next string, err error) {
	q := r.URL.Query()
	var after time.Time
	if s := q.Get("added_after"); s != "" {
		if after, err = time.Parse(time.RFC3339Nano, s); err != nil {
			return nil, false, "", err
		}
	}
	limit := taxiiLimit
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 {
			return nil, false, "", errBadParam("limit")
		}
		limit = min(limit, taxiiLimit)
	}
	var curT time.Time
	var curID string
	if s := q.Get("next"); s != "" {
		b, e := base64.RawURLEncoding.DecodeString(s)
		t, id, ok := strings.Cut(string(b), "|")
		if curT, err = time.Parse(time.RFC3339Nano, t); e != nil || !ok || err != nil {
			return nil, false, "", errBadParam("next")
		}
		curID = id
	}
	list := func(k string) []string {
		if s := q.Get(k); s != "" {
			return strings.Split(s, ",")
		}
		return nil
	}
	ids, types := list("match[id]"), list("match[type]")
	if oid := r.PathValue("oid"); oid != "" {
		ids = []string{oid}
	}
	for _, f := range all {
		switch {
		case !after.IsZero() && !f.added.After(after),
			!curT.IsZero() && (f.added.Before(curT) || f.added.Equal(curT) && f.id() <= curID),
			ids != nil && !slices.Contains(ids, f.id()),
			types != nil && !slices.Contains(types, f.typ()):
			continue
		}
		if len(page) == limit {
			last := page[len(page)-1]
			return page, true, base64.RawURLEncoding.EncodeToString([]byte(last.added.Format(time.RFC3339Nano) + "|" + last.id())), nil
		}
		page = append(page, f)
	}
	return page, false, "", nil
}

type errBadParam string

func (e errBadParam) Error() string { return "bad " + string(e) }

func taxiiJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", taxiiType)
	json.NewEncoder(w).Encode(v)
}

// taxiiError is TAXII's error message (3.6.1).
func taxiiError(w http.ResponseWriter, status int, title string) {
	w.Header().Set("Content-Type", taxiiType)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"title": title, "http_status": strconv.Itoa(status)})
}
