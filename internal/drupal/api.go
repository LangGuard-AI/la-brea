package drupal

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Request is one JSON:API request as the sandbox gets it: the request line, who is logged in,
// and the session's content.
type Request struct {
	Method string `json:"method"`
	Target string `json:"target"` // the request target as sent: path and query
	Viewer int    `json:"viewer"` // the logged-in user's uid, 0 for anonymous
	Site   *Site  `json:"site"`
}

// Ref names a resource: its type and uuid. Label marks a user shown by label only; Detail is why
// an omitted resource was left out.
type Ref struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Label  bool   `json:"label,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Error is a JSON:API error response.
type Error struct {
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Plain  bool   `json:"plain,omitempty"` // not a cacheable JSON:API exception (Symfony's, PHP's)
	Src    bool   `json:"src,omitempty"`   // source.pointer /data
	Link   string `json:"link,omitempty"`  // a Link header
}

// Result is what the request asked for, as references the core composes into the recorded
// resource objects.
type Result struct {
	Doc      string              `json:"doc"` // entry, collection, individual, related, relationship, error, notfound
	Type     string              `json:"type,omitempty"`
	Data     []Ref               `json:"data,omitempty"`
	Single   bool                `json:"single,omitempty"`
	Omitted  []Ref               `json:"omitted,omitempty"`
	Included []Ref               `json:"included,omitempty"`
	Links    [][2]string         `json:"links,omitempty"` // pager links: name, path and query
	Self     string              `json:"self"`            // path and normal query
	Fields   map[string][]string `json:"fields,omitempty"`
	Field    string              `json:"field,omitempty"` // relationship: its public name
	Err      *Error              `json:"err,omitempty"`
	Poor     bool                `json:"poor,omitempty"`
	Class    string              `json:"class"`           // probe, enum, oracle, smuggle
	Paths    []string            `json:"paths,omitempty"` // filter and sort paths as given
	Matched  int                 `json:"matched"`
	Me       string              `json:"me,omitempty"` // the logged-in user's uuid, for the entry point
	rawQS    string
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// rawurldecode is PHP's: %XX only.
func rawurldecode(s string) string { return urldecode(strings.ReplaceAll(s, "+", "%2B")) }

// Eval answers one JSON:API request. Nothing in it is run: the query string is parsed as PHP
// parses it and compared with the content.
func Eval(req Request) (res Result) {
	path, qs, _ := strings.Cut(req.Target, "?")
	if len(path) > 8192 || len(qs) > maxQuery {
		return Result{Doc: "notfound", Class: "probe"}
	}
	res.Self, res.rawQS = path, qs
	if n := NormalQuery(qs); n != "" {
		res.Self += "?" + n
	}
	res.Class = "probe"
	segs := strings.Split(strings.TrimRight(rawurldecode(path), "/"), "/")
	if len(segs) < 2 || segs[0] != "" || !strings.EqualFold(segs[1], "jsonapi") {
		res.Doc = "notfound"
		return res
	}
	segs = segs[2:]
	c := &cx{st: newStore(req.Site), viewer: req.Viewer, budget: 200000}
	fail := func(e *apiErr) Result {
		res.Doc, res.Err = "error", &Error{Status: e.status, Detail: e.detail, Plain: e.plain, Src: e.src, Link: e.link}
		res.Poor = res.Poor || e.poor || c.poor || e.plain
		res.Data, res.Omitted, res.Included, res.Links = nil, nil, nil, nil
		return res
	}
	var rt *resourceType
	if len(segs) >= 2 {
		for _, r := range resourceTypes {
			if strings.EqualFold(r.path, "/jsonapi/"+segs[0]+"/"+segs[1]) {
				rt = r
			}
		}
		if rt == nil {
			res.Doc = "notfound"
			return res
		}
		res.Type = rt.name
	}
	q := ParseQuery(qs, false)
	if err := validParams(q); err != nil {
		return fail(err)
	}
	read := req.Method == "GET" || req.Method == "HEAD"
	if !read && len(segs) >= 2 {
		return fail(&apiErr{status: 405, detail: "JSON:API is configured to accept only read operations. Site administrators can configure this at {base}/admin/config/services/jsonapi."})
	}
	switch {
	case len(segs) == 0:
		res.Doc = "entry"
		for _, u := range req.Site.Users {
			if req.Viewer != 0 && u.UID == req.Viewer {
				res.Me, res.Poor = u.UUID, true
			}
		}
		return res
	case len(segs) == 2:
		res.Class = "enum"
		r, err := c.collection(rt, q, &res)
		if err != nil {
			return fail(err)
		}
		return r
	}
	if rt == nil {
		res.Doc = "notfound"
		return res
	}
	notConverted := func(route, p string) Result {
		return fail(&apiErr{status: 404, detail: fmt.Sprintf("The \"entity\" parameter was not converted for the path \"%s\" (route name: \"%s\")", p, route)})
	}
	base := rt.path
	e := c.st.byUUID(rt, strings.ToLower(segs[2]))
	if e == nil || !uuidRE.MatchString(strings.ToLower(segs[2])) {
		switch {
		case len(segs) == 3:
			return notConverted("jsonapi."+rt.name+".individual", base+"/{entity}")
		case len(segs) == 4 && rt.field(segs[3]) != nil && rt.field(segs[3]).isRef():
			return notConverted("jsonapi."+rt.name+"."+segs[3]+".related", base+"/{entity}/"+segs[3])
		case len(segs) == 5 && segs[3] == "relationships" && rt.field(segs[4]) != nil && rt.field(segs[4]).isRef():
			return notConverted("jsonapi."+rt.name+"."+segs[4]+".relationship.get", base+"/{entity}/relationships/"+segs[4])
		}
		res.Doc = "notfound"
		return res
	}
	if rt.entity == "user" {
		c.poor = true
	}
	ok, label, detail := c.visible(rt, e)
	switch len(segs) {
	case 3:
		res.Doc, res.Single = "individual", true
		if !ok && !label {
			return fail(&apiErr{status: 403, detail: detail, src: true})
		}
		res.Data = []Ref{{Type: rt.name, ID: e.uuid, Label: label}}
		if err := c.includes(rt, q, &res); err != nil {
			return fail(err)
		}
		res.Fields = fieldsets(q)
		res.Poor = res.Poor || c.poor
		return res
	case 4, 5:
		name := segs[3]
		if len(segs) == 5 {
			if segs[3] != "relationships" {
				res.Doc = "notfound"
				return res
			}
			name = segs[4]
		}
		f := rt.field(name)
		if f == nil || !f.isRef() {
			res.Doc = "notfound"
			return res
		}
		if !ok && !label {
			return fail(&apiErr{status: 403, detail: detail, src: true})
		}
		res.Field = name
		if len(segs) == 5 {
			res.Doc, res.Data = "relationship", []Ref{{Type: rt.name, ID: e.uuid}}
			return res
		}
		res.Doc, res.Single = "related", !f.multi
		for _, t := range c.targets(e, f) {
			if t.Detail != "" {
				res.Omitted = append(res.Omitted, t)
			} else {
				res.Data = append(res.Data, t)
			}
			if t.Type == "user--user" {
				c.poor = true
			}
		}
		res.Poor = res.Poor || c.poor
		return res
	}
	res.Doc = "notfound"
	return res
}

var memberRE = regexp.MustCompile(`^[a-zA-Z0-9\x{80}-\x{10FFFF}]([a-zA-Z0-9\x{80}-\x{10FFFF}\-_ ]*[a-zA-Z0-9\x{80}-\x{10FFFF}])?$`)
var nonAZ = regexp.MustCompile(`[^a-z]`)

// validParams is JsonApiRequestValidator::validateQueryParams.
func validParams(q *Arr) *apiErr {
	var badp []string
	for _, k := range q.Keys {
		switch k {
		case "filter", "sort", "page", "fields", "include", "resourceVersion":
			continue
		}
		if !memberRE.MatchString(k) || !nonAZ.MatchString(k) {
			badp = append(badp, k)
		}
	}
	if len(badp) == 0 {
		return nil
	}
	if slices.Contains(badp, "_format") {
		return &apiErr{status: 400, detail: "JSON:API does not need that ugly '_format' query string! 🤘 Use the URL provided in 'links' 🙏", link: "{self}"}
	}
	return &apiErr{status: 400, detail: fmt.Sprintf("The following query parameters violate the JSON:API spec: '%s'.", strings.Join(badp, "', '")), link: "https://jsonapi.org/format/#query-parameters"}
}

// visible is entity access for this request's user: viewable, viewable by label only (users), and
// the 403 detail otherwise.
func (c *cx) visible(rt *resourceType, e *ent) (ok, label bool, detail string) {
	switch e.typ {
	case "node":
		if e.status != 1 && c.viewer != 0 {
			c.poor = true // "view own unpublished content" varies by user
		}
		return e.status == 1 || (c.viewer != 0 && e.owner == c.viewer), false, rt.detail
	case "taxonomy_term":
		return e.status == 1, false, rt.detail
	case "node_type":
		return true, false, ""
	case "user":
		if c.viewer != 0 && e.owner == c.viewer {
			return true, false, ""
		}
		return false, true, ""
	}
	return false, false, rt.detail
}

// targets are the resources a reference field of e points to, accessible or omitted.
func (c *cx) targets(e *ent, f *field) []Ref {
	var out []Ref
	for _, r := range e.vals[f.name] {
		v := r["target_id"]
		switch f.target {
		case "node_type":
			if id := c.st.site.NodeTypes[textOf(v)]; id != "" {
				out = append(out, Ref{Type: "node_type--node_type", ID: id})
			}
		case "taxonomy_vocabulary":
			if id := c.st.site.Vocabularies[textOf(v)]; id != "" {
				out = append(out, Ref{Type: "taxonomy_vocabulary--taxonomy_vocabulary", ID: id, Detail: notAllowed})
			}
		case "user_role":
			for _, ro := range c.st.site.Roles {
				if ro.ID == textOf(v) {
					out = append(out, Ref{Type: "user_role--user_role", ID: ro.UUID, Detail: typeByName("user_role--user_role").detail})
				}
			}
		default:
			t := c.target(f.target, v)
			if t == nil {
				continue
			}
			rt := typeOfEnt(t)
			ok, label, detail := c.visible(rt, t)
			ref := Ref{Type: rt.name, ID: t.uuid, Label: label}
			if !ok && !label {
				ref.Detail = detail
			}
			out = append(out, ref)
		}
	}
	return out
}

func typeByName(n string) *resourceType {
	for _, r := range resourceTypes {
		if r.name == n {
			return r
		}
	}
	return nil
}

func typeOfEnt(e *ent) *resourceType {
	for _, r := range resourceTypes {
		if r.entity == e.typ && (r.bundle == "" || r.bundle == e.bundle) {
			return r
		}
	}
	return nil
}

// phpInt is a query string as PHP's (int) cast and + see it: the number, and whether arithmetic
// on it fails (a non-numeric string).
func phpInt(s string) (n int64, nonNumeric bool) {
	t := strings.TrimLeft(s, " \t\n\r\v\f")
	end := 0
	if end < len(t) && (t[end] == '-' || t[end] == '+') {
		end++
	}
	digits := end
	for end < len(t) && t[end] >= '0' && t[end] <= '9' {
		end++
	}
	if end == digits {
		return 0, true
	}
	if f, ok := phpNumeric(s); ok {
		return int64(f), false
	}
	v, _ := strconv.ParseInt(t[:min(end, 19)], 10, 64)
	return v, false
}

// collection is EntityResource::getCollection.
func (c *cx) collection(rt *resourceType, q *Arr, res *Result) (Result, *apiErr) {
	var filter *cond
	if fv := q.Get("filter"); fv != nil {
		f, paths, err := c.parseFilter(rt, fv)
		if err != nil {
			return *res, err
		}
		filter, res.Paths = f, paths
		res.Class = "oracle"
	}
	var sorts [][2]string
	if sv := q.Get("sort"); sv != nil {
		s, err := parseSort(sv)
		if err != nil {
			return *res, err
		}
		sorts = s
	}
	offsetS, sizeS := "0", "50"
	if pv := q.Get("page"); pv != nil {
		if pv.Arr == nil {
			return *res, &apiErr{status: 400, detail: `Unexpected value for parameter "page": expecting "array", got "string".`, poor: true, plain: true}
		}
		if o := pv.Arr.Get("offset"); o != nil {
			offsetS = scalar(o)
		}
		if l := pv.Arr.Get("limit"); l != nil {
			sizeS = scalar(l)
			if phpCompare(sizeS, "50") > 0 {
				sizeS = "50"
			}
		}
	}
	if fv := q.Get("fields"); fv != nil && fv.Arr == nil {
		return *res, &apiErr{status: 400, detail: `Unexpected value for parameter "fields": expecting "array", got "string".`, poor: true, plain: true}
	}
	// getCollectionQuery: the filter and its access groups, the sorts, the range
	var groups []*cond
	if filter != nil {
		groups = append(groups, filter)
		groups = append(groups, c.guard(rt, filter)...)
	}
	var keys []sortKey
	var sortPaths []string
	for _, s := range sorts {
		p, err := c.resolve(rt, s[0], "")
		if err != nil {
			return *res, err
		}
		res.Paths, sortPaths = append(res.Paths, s[0]), append(sortPaths, p)
		keys = append(keys, sortKey{desc: strings.ToUpper(s[1]) == "DESC"})
	}
	size, sizeBad := phpInt(sizeS)
	offset, offBad := phpInt(offsetS)
	if sizeBad {
		return *res, fatal("Unsupported operand types: string + int")
	}
	// execute: conditions compile first, then the sorts
	for i, g := range groups {
		if err := c.prepare(rt.entity, g, "."+strconv.Itoa(i), false); err != nil {
			return *res, err
		}
	}
	for i := range keys {
		col, err := compile(rt.entity, sortPaths[i], "")
		if err != nil {
			return *res, err
		}
		keys[i].col = col
	}
	for _, p := range res.Paths {
		if strings.Contains(p, "drupal_internal__target_id.") || strings.Contains(p, "target_id.entity") {
			res.Class = "smuggle"
		}
	}
	var hits []*ent
	for _, e := range c.st.all(rt) {
		ok := true
		for _, g := range groups {
			m, err := c.match(e, g)
			if err != nil {
				return *res, err
			}
			if !m {
				ok = false
				break
			}
		}
		if ok {
			hits = append(hits, e)
		}
	}
	if len(keys) > 0 {
		type kv struct {
			v  any
			ok bool
		}
		vals := map[*ent][]kv{}
		for _, e := range hits {
			for _, k := range keys {
				v, ok := c.sortVal(e, k.col, k.desc)
				vals[e] = append(vals[e], kv{v, ok})
			}
		}
		sortStable(hits, func(a, b *ent) bool {
			for i, k := range keys {
				x, y := vals[a][i], vals[b][i]
				var d int
				switch {
				case !x.ok && !y.ok:
					d = 0
				case !x.ok:
					d = -1
				case !y.ok:
					d = 1
				default:
					d = compareVals(x.v, y.v, k.col)
				}
				if k.desc {
					d = -d
				}
				if d != 0 {
					return d < 0
				}
			}
			return false
		})
	}
	res.Matched = len(hits)
	// range(offset, size+1): SQLite takes a negative offset as 0 and a negative limit as none
	lo := max(offset, 0)
	page := hits[min(int(lo), len(hits)):]
	if lim := size + 1; lim >= 0 && int(lim) < len(page) {
		page = page[:lim]
	}
	hasNext := int(size) < len(page)
	if hasNext {
		page = page[:len(page)-1]
	}
	for _, e := range page {
		ok, label, detail := c.visible(rt, e)
		ref := Ref{Type: rt.name, ID: e.uuid, Label: label}
		if label {
			c.poor = true
		}
		if !ok && !label {
			ref.Detail = detail
			res.Omitted = append(res.Omitted, ref)
			continue
		}
		res.Data = append(res.Data, ref)
	}
	res.Doc = "collection"
	if err := c.includes(rt, q, res); err != nil {
		return *res, err
	}
	// pager links
	if size <= 0 {
		return *res, bad("The page size needs to be a positive integer.")
	}
	sub := func(off int64) string {
		orig := ParseQuery(res.rawQS, false)
		page := newArr()
		page.set("offset", &Val{S: strconv.FormatInt(off, 10)})
		page.set("limit", &Val{S: strconv.FormatInt(size, 10)})
		merged := newArr()
		var next int64
		for _, k := range orig.Keys {
			if _, isInt := intKey(k); isInt { // array_merge renumbers integer keys
				merged.set(strconv.FormatInt(next, 10), orig.M[k])
				next++
				continue
			}
			if k == "page" {
				merged.set(k, &Val{Arr: page})
				continue
			}
			merged.set(k, orig.M[k])
		}
		if merged.Get("page") == nil {
			merged.set("page", &Val{Arr: page})
		}
		return buildQuery(merged, "")
	}
	if hasNext {
		if offBad {
			return *res, fatal("Unsupported operand types: string + int")
		}
		res.Links = append(res.Links, [2]string{"next", sub(offset + size)})
	}
	if phpCompare(offsetS, "0") > 0 {
		if offBad {
			return *res, fatal("Unsupported operand types: string - int")
		}
		res.Links = append(res.Links, [2]string{"first", sub(0)}, [2]string{"prev", sub(max(offset-size, 0))})
	}
	slices.SortStableFunc(res.Links, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	res.Fields = fieldsets(q)
	res.Poor = res.Poor || c.poor
	return *res, nil
}

// fieldsets is the fields parameter: resource type -> its fields.
func fieldsets(q *Arr) map[string][]string {
	fv := q.Get("fields")
	if fv == nil || fv.Arr == nil {
		return nil
	}
	out := map[string][]string{}
	for _, k := range fv.Arr.Keys {
		v := fv.Arr.M[k]
		if v.Arr != nil {
			continue
		}
		out[k] = strings.Split(v.S, ",")
	}
	return out
}

// includes resolves the include parameter: each path's targets, from the primary data on.
func (c *cx) includes(rt *resourceType, q *Arr, res *Result) *apiErr {
	iv := q.Get("include")
	if iv == nil {
		return nil
	}
	if iv.Arr != nil {
		return &apiErr{status: 400, detail: `Input value "include" contains a non-scalar value.`, poor: true, plain: true}
	}
	if len(res.Data) == 0 { // IncludeResolver walks the accessible data's types: none, nothing checked
		return nil
	}
	seen := map[string]bool{}
	for _, r := range append(append([]Ref(nil), res.Data...), res.Omitted...) {
		seen[r.Type+r.ID] = true
	}
	for _, p := range strings.Split(iv.S, ",") {
		from := []Ref{}
		for _, d := range res.Data {
			from = append(from, d)
		}
		for _, name := range strings.Split(p, ".") {
			var possible []string
			var next []Ref
			types := map[string]bool{}
			for _, d := range from {
				types[d.Type] = true
			}
			if len(from) == 0 {
				types[rt.name] = true
			}
			found := false
			for tn := range types {
				t := typeByName(tn)
				if t == nil {
					continue
				}
				possible = append(possible, t.relationshipNames()...)
				if f := t.field(name); f != nil && f.isRef() {
					found = true
				}
			}
			if !found {
				return bad("`%s` is not a valid relationship field name. Possible values: %s.", name, strings.Join(possible, ", "))
			}
			for _, d := range from {
				t := typeByName(d.Type)
				f := t.field(name)
				if f == nil || d.Label || t.et().config {
					continue
				}
				e := c.st.byUUID(t, d.ID)
				if e == nil {
					continue
				}
				for _, x := range c.targets(e, f) {
					if x.Type == "user--user" {
						c.poor = true
					}
					if seen[x.Type+x.ID] {
						continue
					}
					seen[x.Type+x.ID] = true
					if x.Detail != "" {
						res.Omitted = append(res.Omitted, x)
						continue
					}
					res.Included = append(res.Included, x)
					next = append(next, x)
				}
			}
			from = next
		}
	}
	return nil
}
