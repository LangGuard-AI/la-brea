package drupal

import "strings"

// Reply is a JSON:API response as Drupal behind nginx sends it (nginx adds Server, Date and
// Connection).
type Reply struct {
	Status  int
	Header  []HeaderLine
	Body    string
	Chunked bool // a 500: PHP streamed it
}

// Cache is a session's view of Drupal's two caches: the page cache (anonymous, keyed by the
// request URI) and the dynamic page cache (keyed by route, query and permissions).
type Cache struct {
	page  map[string]Reply
	dyn   map[string]bool
	order []string
}

const maxCache = 256

func (c *Cache) remember(k string) {
	c.order = append(c.order, k)
	if len(c.order) > maxCache {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.page, old)
		delete(c.dyn, old)
	}
}

// Get is the page cache's reply to an anonymous GET of uri: as stored, marked a hit.
func (c *Cache) Get(uri string) (Reply, bool) {
	r, ok := c.page["P"+uri]
	if !ok {
		return r, false
	}
	r.Header = append([]HeaderLine(nil), r.Header...)
	for i := range r.Header {
		if r.Header[i].Name == "X-Drupal-Cache" {
			r.Header[i].Value = "HIT"
		}
	}
	return r, true
}

// Put keeps r as the page cache's reply to uri.
func (c *Cache) Put(uri string, r Reply) {
	if c.page == nil {
		c.page = map[string]Reply{}
	}
	if _, ok := c.page["P"+uri]; !ok {
		c.remember("P" + uri)
	}
	c.page["P"+uri] = r
}

// Respond composes the reply to res for viewer. uri is the URL as sent, scheme and host too (the page cache's
// key). A nil cache keeps nothing; content is Compose's.
func (o *Objects) Respond(res Result, viewer int, base, recorded, method, uri string, c *Cache, content func(string) string) Reply {
	if c != nil && viewer == 0 && method == "GET" {
		if r, ok := c.Get(uri); ok {
			return r
		}
	}
	status, body := o.Compose(res, viewer, base, recorded, content)
	r := Reply{Status: status, Body: body, Chunked: status == 500}
	add := func(k, v string) { r.Header = append(r.Header, HeaderLine{k, v}) }
	add("Content-Type", "application/vnd.api+json")
	if status == 405 {
		add("Allow", "GET")
	}
	add("Cache-Control", "must-revalidate, no-cache, private")
	if status != 405 {
		dyn := "MISS"
		switch {
		case res.Err != nil && res.Err.Status == 404:
			dyn = "UNCACHEABLE (404)"
		case res.Poor || status == 500:
			dyn = "UNCACHEABLE (poor cacheability)"
		case c != nil:
			path, qs, _ := strings.Cut(res.Self, "?")
			k := "D" + itoa(min(viewer, 1)) + method + " " + strings.TrimRight(path, "/") + "?" + qs
			if c.dyn == nil {
				c.dyn = map[string]bool{}
			}
			if c.dyn[k] {
				dyn = "HIT"
			} else {
				c.dyn[k] = true
				c.remember(k)
			}
		}
		add("X-Drupal-Dynamic-Cache", dyn)
	}
	if res.Err != nil && res.Err.Link != "" {
		add("Link", strings.ReplaceAll(res.Err.Link, "{self}", base+res.Self))
	}
	add("Content-language", "en")
	add("X-Content-Type-Options", "nosniff")
	add("X-Frame-Options", "SAMEORIGIN")
	add("Expires", "Sun, 19 Nov 1978 05:00:00 GMT")
	add("X-Generator", "Drupal 11 (https://www.drupal.org)")
	switch {
	case status == 405:
	case status == 500:
		add("X-Drupal-Cache", "UNCACHEABLE (response policy)")
	case viewer != 0:
		add("X-Drupal-Cache", "UNCACHEABLE (request policy)")
	default:
		add("X-Drupal-Cache", "MISS")
		if c != nil && method == "GET" && !res.Poor && status != 404 {
			c.Put(uri, r)
		}
	}
	return r
}
