package drupal

// The entity schema of the lab's site: Drupal 11.4's standard profile with the article_tags,
// page_content_type and content_editor_role recipes. This is the software's shape (field names,
// property definitions, storage, collation), not the persona's content, which is Site.

// Case sensitivity of a property, as its 'case_sensitive' setting says (NULL, FALSE or TRUE).
const (
	csNull = iota
	csFalse
	csTrue
)

// prop is a field property: its JSON:API name comes from the property name, or "id" and
// "drupal_internal__target_id" for a reference's target_id.
type prop struct {
	name     string
	target   bool // DataReferenceTargetDefinition (target_id)
	ref      bool // DataReferenceDefinition (entity)
	internal bool // computed properties are internal unless the field type says otherwise
	column   bool // stored: a column of the field's table
	cs       int
	nocase   bool // the column's collation is NOCASE (SQLite)
	num      bool // an integer column
}

// field is a field storage definition of an entity type.
type field struct {
	name      string // internal name
	pub       string // JSON:API public name; "" is the same as name
	props     []prop
	target    string // reference fields: the target entity type
	dedicated bool   // its own table (configurable fields, multi-valued base fields)
	multi     bool   // cardinality > 1
	main      string // main property
	// access is the filter access for a user without 'administer users' and not the owner:
	// "" allowed, "deny" forbidden or neutral (403). perUser: the result carries the user cache context.
	access  string
	perUser bool
	noQuery bool // no storage the entity query knows (display_name): "'name' not found"
	enabled bool // enabled in the JSON:API resource type
}

func (f *field) publicName() string {
	if f.pub != "" {
		return f.pub
	}
	return f.name
}

func (f *field) prop(name string) *prop {
	for i := range f.props {
		if f.props[i].name == name {
			return &f.props[i]
		}
	}
	return nil
}

func (f *field) isRef() bool { return f.target != "" }

// colName is the column the entity table stores property p in: the field's name, or name__p when
// the field has several columns.
func (f *field) colName(p string, cols int) string {
	if cols > 1 {
		return f.name + "__" + p
	}
	return f.name
}

func (f *field) columns() int {
	n := 0
	for _, p := range f.props {
		if p.column {
			n++
		}
	}
	return n
}

type entityType struct {
	id       string
	label    string // the label config entities are named by in "Filtering on config entities" errors
	config   bool
	fields   []*field
	byName   map[string]*field
	baseCols map[string]bool // columns of the entity's own tables (base, data, revision)
}

func (t *entityType) field(name string) *field {
	if t == nil {
		return nil
	}
	return t.byName[name]
}

// scalar property sets
func pv(cs int, nocase, num bool) []prop {
	return []prop{{name: "value", column: true, cs: cs, nocase: nocase, num: num}}
}

var (
	pInt    = pv(csNull, false, true)
	pStr    = pv(csFalse, false, false)
	pNocase = pv(csFalse, true, false)
	pMail   = pv(csNull, false, false)
	pLang   = []prop{{name: "value", column: true, cs: csNull}, {name: "language", ref: true, internal: true}}
	pText   = []prop{{name: "value", column: true, cs: csFalse}, {name: "format", column: true, cs: csNull}, {name: "processed"}}
	pTextS  = []prop{{name: "value", column: true, cs: csFalse}, {name: "format", column: true, cs: csNull}, {name: "processed"}, {name: "summary", column: true, cs: csFalse}, {name: "summary_processed", internal: true}}
	pPath   = []prop{{name: "alias"}, {name: "pid"}, {name: "langcode"}}
	pPass   = []prop{{name: "value", column: true, cs: csTrue, nocase: true}, {name: "existing", internal: true}, {name: "pre_hashed", internal: true}}
	pUUID   = pv(csFalse, true, false)
	pImage  = []prop{{name: "target_id", target: true, column: true, num: true}, {name: "alt", column: true, cs: csFalse}, {name: "title", column: true, cs: csFalse}, {name: "width", column: true, num: true}, {name: "height", column: true, num: true}, {name: "entity", ref: true, internal: true}}
	pRefInt = []prop{{name: "target_id", target: true, column: true, num: true}, {name: "entity", ref: true, internal: true}}
	pRefStr = []prop{{name: "target_id", target: true, column: true}, {name: "entity", ref: true, internal: true}}
)

func base(name, pub string, props []prop) *field {
	return &field{name: name, pub: pub, props: props, main: props[0].name, enabled: true}
}

func ref(name, pub, target string, props []prop, multi bool) *field {
	return &field{name: name, pub: pub, props: props, main: "target_id", target: target, multi: multi, dedicated: multi, enabled: true}
}

func configured(f *field) *field { f.dedicated = true; return f }

func deny(f *field, perUser bool) *field { f.access, f.perUser = "deny", perUser; return f }

func newType(id, label string, config bool, fields ...*field) *entityType {
	t := &entityType{id: id, label: label, config: config, fields: fields, byName: map[string]*field{}, baseCols: map[string]bool{}}
	for _, f := range fields {
		t.byName[f.name] = f
		if f.dedicated || f.noQuery || f.name == "path" {
			continue
		}
		cols := f.columns()
		for _, p := range f.props {
			if p.column {
				t.baseCols[f.colName(p.name, cols)] = true
			}
		}
	}
	return t
}

var types = map[string]*entityType{
	"node": newType("node", "Content", false,
		base("nid", "drupal_internal__nid", pInt), base("uuid", "id", pUUID), base("vid", "drupal_internal__vid", pInt),
		base("langcode", "", pLang), ref("type", "node_type", "node_type", pRefStr, false),
		base("revision_timestamp", "", pInt), ref("revision_uid", "", "user", pRefInt, false), base("revision_log", "", pStr),
		base("status", "", pInt), ref("uid", "", "user", pRefInt, false), base("title", "", pNocase),
		base("created", "", pInt), base("changed", "", pInt), base("promote", "", pInt), base("sticky", "", pInt),
		base("default_langcode", "", pInt), base("revision_translation_affected", "", pInt), base("path", "", pPath),
		configured(base("body", "", pTextS)), configured(ref("field_image", "", "file", pImage, false)),
		ref("field_tags", "", "taxonomy_term", pRefInt, true)),
	"taxonomy_term": newType("taxonomy_term", "Taxonomy term", false,
		base("tid", "drupal_internal__tid", pInt), base("uuid", "id", pUUID), base("revision_id", "drupal_internal__revision_id", pInt),
		base("langcode", "", pLang), ref("vid", "", "taxonomy_vocabulary", pRefStr, false), base("revision_created", "", pInt),
		ref("revision_user", "", "user", pRefInt, false), base("revision_log_message", "", pStr), base("status", "", pInt),
		base("name", "", pNocase), base("description", "", pText), base("weight", "", pInt),
		ref("parent", "", "taxonomy_term", pRefInt, true), base("changed", "", pInt), base("default_langcode", "", pInt),
		base("revision_translation_affected", "", pInt), base("path", "", pPath)),
	"user": newType("user", "User", false,
		&field{name: "display_name", props: pStr, main: "value", noQuery: true, enabled: true},
		base("uid", "drupal_internal__uid", pInt), base("uuid", "id", pUUID), base("langcode", "", pLang),
		deny(base("preferred_langcode", "", pLang), true), deny(base("preferred_admin_langcode", "", pLang), true),
		base("name", "", pNocase), deny(base("pass", "", pPass), false), deny(base("mail", "", pMail), true),
		deny(base("timezone", "", pStr), true), deny(base("status", "", pInt), false), base("created", "", pInt),
		base("changed", "", pInt), deny(base("access", "", pInt), false), deny(base("login", "", pInt), false),
		deny(base("init", "", pMail), false), deny(ref("roles", "", "user_role", pRefStr, true), false),
		base("default_langcode", "", pInt), configured(ref("user_picture", "", "file", pImage, false))),
	"file": newType("file", "File", false,
		base("fid", "drupal_internal__fid", pInt), base("uuid", "id", pUUID), base("langcode", "", pLang),
		ref("uid", "", "user", pRefInt, false), base("filename", "", pStr), base("uri", "", []prop{{name: "value", column: true, cs: csTrue}, {name: "url"}}),
		base("filemime", "", pStr), base("filesize", "", pInt), base("status", "", pInt), base("created", "", pInt), base("changed", "", pInt)),
	"user_role":           newType("user_role", "Role", true),
	"node_type":           newType("node_type", "Content type", true),
	"taxonomy_vocabulary": newType("taxonomy_vocabulary", "Taxonomy vocabulary", true),
}

// resourceType is a JSON:API resource type: an entity type and bundle, and the fields it carries.
type resourceType struct {
	name   string // node--article
	entity string
	bundle string
	path   string // /jsonapi/node/article
	omit   map[string]bool
	// detail is the 403 detail of an entity the user may not view.
	detail string
}

func (r *resourceType) et() *entityType { return types[r.entity] }

// field is the resource type's field by public name, if enabled.
func (r *resourceType) field(public string) *field {
	for _, f := range r.et().fields {
		if f.publicName() == public && f.enabled && !r.omit[f.name] {
			return f
		}
	}
	return nil
}

func (r *resourceType) fieldByName(name string) *field {
	if f := r.et().field(name); f != nil && !r.omit[name] {
		return f
	}
	return nil
}

const notAllowed = "The current user is not allowed to GET the selected resource."

var resourceTypes = []*resourceType{
	{name: "node--article", entity: "node", bundle: "article", detail: notAllowed},
	{name: "node--page", entity: "node", bundle: "page", detail: notAllowed, omit: map[string]bool{"field_image": true, "field_tags": true}},
	{name: "taxonomy_term--tags", entity: "taxonomy_term", bundle: "tags", detail: notAllowed + " The 'access content' permission is required and the taxonomy term must be published."},
	{name: "user--user", entity: "user", detail: notAllowed},
	{name: "file--file", entity: "file", detail: notAllowed},
	{name: "user_role--user_role", entity: "user_role", detail: notAllowed + " The 'administer permissions' permission is required."},
	{name: "node_type--node_type", entity: "node_type", detail: notAllowed},
	{name: "taxonomy_vocabulary--taxonomy_vocabulary", entity: "taxonomy_vocabulary", detail: notAllowed},
}

func init() {
	for _, r := range resourceTypes {
		b := r.bundle
		if b == "" {
			b = r.entity
		}
		r.path = "/jsonapi/" + r.entity + "/" + b
	}
}

// relatable is the resource types a reference field of r may point to.
func relatable(f *field, bundles func(entity string) []*resourceType) []*resourceType {
	return bundles(f.target)
}

func typesOf(entity string) []*resourceType {
	var out []*resourceType
	for _, r := range resourceTypes {
		if r.entity == entity {
			out = append(out, r)
		}
	}
	return out
}

// relationshipNames lists r's relationship fields by public name, in field order.
func (r *resourceType) relationshipNames() []string {
	var out []string
	for _, f := range r.et().fields {
		if f.isRef() && f.enabled && !r.omit[f.name] {
			out = append(out, f.publicName())
		}
	}
	return out
}
