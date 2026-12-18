package drupal

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// apiErr is an error JSON:API answers with: a status and the exception's message.
type apiErr struct {
	status int
	detail string
	poor   bool     // the response carries the user cache context: Dynamic Page Cache won't keep it
	link   string   // a Link header (query parameter errors)
	plain  bool     // thrown by Symfony or PHP, not a cacheable JSON:API exception
	src    bool     // source.pointer /data (entity access)
	extra  []string // headers
}

func (e *apiErr) Error() string { return e.detail }

func bad(f string, a ...any) *apiErr { return &apiErr{status: 400, detail: fmt.Sprintf(f, a...)} }

func fatal(msg string) *apiErr { return &apiErr{status: 500, detail: msg, poor: true, plain: true} }

// cx is one request's evaluation: who asks, the content, and what the response's cacheability became.
type cx struct {
	st     *store
	viewer int // uid, 0 anonymous
	poor   bool
	// budget bounds the work a request can make (condition groups, join assignments).
	budget int
}

func phpEmpty(s string) bool { return s == "" || s == "0" }

var deltaRE = regexp.MustCompile(`^[0-9]+$`)

// internalName is ResourceType::getInternalName: a public name's field, else the name itself.
func internalName(public string, rts []*resourceType) string {
	for _, r := range rts {
		for _, f := range r.et().fields {
			if f.pub != "" && f.pub == public && !r.omit[f.name] {
				return f.name
			}
		}
	}
	return public
}

func filterable(part string, rts []*resourceType) bool {
	if part == "id" {
		return true
	}
	for _, r := range rts {
		if f := r.fieldByName(internalName(part, []*resourceType{r})); f != nil && f.enabled {
			return true
		}
	}
	return false
}

func traversable(rts []*resourceType) bool {
	for _, r := range rts {
		if !r.et().config {
			return true
		}
	}
	return false
}

type def struct {
	rt *resourceType
	f  *field
}

func propName(p *prop) string {
	if p.target {
		return "drupal_internal__" + p.name
	}
	return p.name
}

func pathPart(part string) string { p, _, _ := strings.Cut(part, ":"); return p }

func isCandProp(part string, defs []def) bool {
	p := pathPart(part)
	for _, d := range defs {
		for i := range d.f.props {
			if propName(&d.f.props[i]) == p {
				return true
			}
		}
	}
	return false
}

func isCandRefProp(part string, defs []def) bool {
	p := pathPart(part)
	for _, d := range defs {
		if pr := d.f.prop(p); pr != nil && pr.ref {
			return true
		}
	}
	return false
}

func allRefNames(defs []def) ([]string, *apiErr) {
	var out []string
	for _, d := range defs {
		for _, p := range d.f.props {
			if !p.ref {
				continue
			}
			if d.f.target == "" { // a language reference: no entity type to name
				return nil, fatal("Call to undefined method Drupal\\Core\\TypedData\\DataDefinition::getEntityTypeId()")
			}
			if n := p.name + ":" + d.f.target; !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

func construct(crumbs, props []string) string {
	var fp []string
	for _, p := range props {
		fp = append(fp, strings.ReplaceAll(p, "drupal_internal__", ""))
	}
	path := strings.Join(crumbs, ".")
	if f := strings.Join(fp, "."); !phpEmpty(f) {
		return path + "." + f
	}
	return path
}

// resolve is FieldResolver::resolveInternalEntityQueryPath as 11.4.14 has it: the path a filter or
// sort names, as the entity query's internal path. After a reference's target_id property the rest
// is returned unchecked, which is how ...meta.drupal_internal__target_id.entity.<field> reaches
// fields the user may not filter on.
func (c *cx) resolve(rt *resourceType, ext string, op string) (string, *apiErr) {
	if phpEmpty(ext) {
		return "", bad("No field name was provided for the filter.")
	}
	parts := strings.Split(ext, ".")
	unresolved := parts
	var crumbs []string
	rts := []*resourceType{rt}
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if !filterable(part, rts) {
			return "", bad("Invalid nested filtering. The field `%s`, given in the path `%s`, does not exist.", part, ext)
		}
		name := internalName(part, rts)
		if !traversable(rts) {
			crumbs = append(crumbs, name)
			return construct(crumbs, parts), nil
		}
		var defs []def
		var kept []*resourceType
		for _, r := range rts {
			if f := r.fieldByName(name); f != nil {
				defs, kept = append(defs, def{r, f}), append(kept, r)
			}
		}
		crumbs = append(crumbs, name)
		for _, d := range defs {
			if d.f.perUser {
				c.poor = true
			}
			if d.f.access == "deny" {
				return "", &apiErr{status: 403, poor: c.poor, detail: fmt.Sprintf("The current user is not authorized to filter by the `%s` field, given in the path `%s`.", name, strings.Join(crumbs, "."))}
			}
		}
		var next []*resourceType
		for _, d := range defs {
			if d.f.isRef() {
				for _, t := range typesOf(d.f.target) {
					if !slices.Contains(next, t) {
						next = append(next, t)
					}
				}
			}
		}
		rts = next
		refField := false
		var names []string
		for _, d := range defs {
			for _, p := range d.f.props {
				if !p.internal {
					n := p.name
					if p.target {
						n = "id"
					}
					if !slices.Contains(names, n) {
						names = append(names, n)
					}
				}
				if p.target {
					refField = true
					if n := "drupal_internal__" + p.name; !slices.Contains(names, n) {
						names = append(names, n)
					}
				}
			}
		}
		needed := refField || len(names) > 1
		if len(parts) == 0 {
			if needed && (!refField || (op != "IS NULL" && op != "IS NOT NULL")) {
				spec := make([]string, len(names))
				for i, n := range names {
					spec[i] = n
					if refField && n != "id" {
						spec[i] = "meta." + n
					}
				}
				return "", bad("Invalid nested filtering. The field `%s`, given in the path `%s` is incomplete, it must end with one of the following specifiers: `%s`.", part, ext, strings.Join(spec, "`, `"))
			}
			return construct(crumbs, nil), nil
		}
		if deltaRE.MatchString(parts[0]) {
			crumbs = append(crumbs, parts[0])
			parts = parts[1:]
		}
		if len(parts) == 0 {
			return construct(crumbs, nil), nil
		}
		if refField && parts[0] != "id" {
			if parts[0] == "meta" {
				parts = parts[1:]
			} else if slices.Contains(names, parts[0]) && !isCandRefProp(parts[0], defs) {
				return "", bad("Invalid nested filtering. The property `%s`, given in the path `%s` belongs to the meta object of a relationship and must be preceded by `meta`.", parts[0], ext)
			}
		}
		first := ""
		if len(parts) > 0 {
			first = parts[0]
		}
		if !isCandProp(first, defs) {
			refs, err := allRefNames(defs)
			if err != nil {
				return "", err
			}
			if len(refs) > 0 {
				if len(refs) > 1 {
					prior := unresolved[:len(unresolved)-len(parts)]
					var choices []string
					for _, r := range refs {
						choices = append(choices, strings.Join(append(append(slices.Clone(prior), r), parts...), "."))
					}
					return "", bad("Ambiguous path. Try one of the following: %s, in place of the given path: %s", strings.Join(choices, ", "), strings.Join(unresolved, "."))
				}
				crumbs = append(crumbs, refs[0])
				continue
			}
		}
		if !isCandRefProp(first, defs) {
			if len(names) == 1 {
				return "", bad("Invalid nested filtering. The property `%s`, given in the path `%s`, does not exist. Filter by `%s`, not `%s` (the JSON:API module elides property names from single-property fields).", first, ext, ext[:max(0, len(ext)-len(first)-1)], ext)
			}
			if !slices.Contains(names, first) {
				return "", bad("Invalid nested filtering. The property `%s`, given in the path `%s`, does not exist. Must be one of the following property names: `%s`.", first, ext, strings.Join(names, "`, `"))
			}
			return construct(crumbs, parts), nil
		}
		crumbs = append(crumbs, first)
		parts = parts[1:]
	}
	return construct(crumbs, nil), nil
}

// hop is one field the entity query joins on its way to a column.
type hop struct {
	f     *field
	typ   string // the entity type the field is on
	delta int    // a fixed delta, -1 for any row
	join  string // the join a multi-valued field's rows come from, "" for a single row
	col   string // the property read, or followed when next is set
	next  string // the entity type a reference leads to ("" for the end)
}

// column is an internal path compiled as Drupal\Core\Entity\Query\Sql\Tables::addField compiles it.
type column struct {
	hops   []hop
	cs     int
	nocase bool
	num    bool
	never  bool // a delta past 0 of a single-valued field: the query is always false
	delta  bool // the path ends at %delta
}

// compile is Tables::addField over the schema: errors are the ones the query throws.
func compile(entity, path, prefix string) (*column, *apiErr) {
	specs := strings.Split(path, ".")
	count := len(specs) - 1
	spec := func(i int) string {
		if i >= 0 && i <= count {
			return specs[i]
		}
		return ""
	}
	out := &column{}
	index := ""
	t := types[entity]
	for key := 0; key <= count; key++ {
		s := specs[key]
		f := t.field(s)
		col := ""
		if f != nil {
			col = f.main
		}
		h := hop{f: f, typ: t.id, delta: -1, col: col}
		var relSpec, nextIndex string
		haveRel := false
		if f != nil && f.dedicated {
			if key < count {
				nx := spec(key + 1)
				if isNumericPHP(nx) {
					h.delta = atoiSafe(nx)
					index += "." + nx
					key++
					nx = spec(key + 1)
				} else if nx == "%delta" {
					index += "%delta"
					key++
					if key < count {
						nx = spec(key + 1)
					} else {
						out.delta = true
						h.col = ""
					}
				}
				if p := f.prop(nx); p != nil && p.column {
					h.col = nx
					key++
				}
				if key < count {
					relSpec, nextIndex, haveRel = spec(key+1), spec(key+1)+"."+h.col, true
				}
			}
			jp := index
			if jp == "" && f.multi {
				jp = prefix
			}
			h.join = jp + "|" + t.id + "." + s
		} else {
			sqlCol := s
			if key < count {
				nx := spec(key + 1)
				if nx == "%delta" {
					key++
					if key < count {
						nx = spec(key + 1)
					} else {
						out.hops = append(out.hops, h)
						out.delta = true
						return out, nil
					}
				}
				if isNumericPHP(nx) {
					if n, _ := phpNumeric(nx); n > 0 {
						out.never = true
					}
					key++
					nx = spec(key + 1)
				}
				if f != nil {
					if p := f.prop(nx); p != nil && p.column {
						sqlCol = f.colName(nx, f.columns())
						h.col = nx
						key++
					}
				}
			} else if f != nil && col != "" {
				if p := f.prop(col); p != nil && p.column {
					sqlCol = f.colName(col, f.columns())
				}
			}
			if !t.baseCols[sqlCol] {
				return nil, fatal(fmt.Sprintf("'%s' not found", sqlCol))
			}
		}
		if f != nil && h.col != "" {
			if p := f.prop(h.col); p != nil {
				out.cs, out.nocase, out.num = p.cs, p.nocase, p.num
			}
		}
		if f != nil && key < count {
			if !haveRel {
				relSpec, nextIndex = spec(key+1), spec(key+1)
			}
			rel, target, _ := strings.Cut(relSpec, ":")
			p := f.prop(rel)
			if p == nil || !p.ref {
				return nil, fatal(fmt.Sprintf("Invalid specifier '%s'", relSpec))
			}
			if target == "" {
				target = f.target
			}
			nt := types[target]
			if nt == nil {
				return nil, fatal(fmt.Sprintf("The \"%s\" entity type does not exist.", target))
			}
			if nt.config {
				return nil, &apiErr{status: 400, detail: fmt.Sprintf("Filtering on config entities is not supported by Drupal's entity API. You tried to filter on a %s config entity.", nt.label)}
			}
			h.col, h.next = "target_id", target
			t = nt
			key++
			index += nextIndex + "."
		}
		out.hops = append(out.hops, h)
	}
	return out, nil
}

func isNumericPHP(s string) bool { _, ok := phpNumeric(s); return ok && s != "" }

func atoiSafe(s string) int {
	n, _ := phpNumeric(s)
	if n < 0 || n > 1e6 {
		return 1 << 30
	}
	return int(n)
}
