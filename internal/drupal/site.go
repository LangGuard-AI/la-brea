package drupal

import (
	"sort"
	"strings"
)

// Site is the CMS's content as the lab had it (the plug-in's site.yaml). Pass is a session's own:
// the core fills it with the bcrypt hash of the password it issued that session.
type Site struct {
	NodeTypes    map[string]string `yaml:"node_types" json:"node_types"`
	Vocabularies map[string]string `yaml:"vocabularies" json:"vocabularies"`
	Roles        []Role            `yaml:"roles" json:"roles"`
	Users        []User            `yaml:"users" json:"users"`
	Terms        []Term            `yaml:"terms" json:"terms"`
	Nodes        []Node            `yaml:"nodes" json:"nodes"`
	Name         string            `yaml:"name" json:"-"`
}

type Role struct {
	ID   string `yaml:"id" json:"id"`
	UUID string `yaml:"uuid" json:"uuid"`
}

type User struct {
	UID      int      `yaml:"uid" json:"uid"`
	UUID     string   `yaml:"uuid" json:"uuid"`
	Name     string   `yaml:"name" json:"name"`
	Mail     *string  `yaml:"mail" json:"mail"`
	Init     *string  `yaml:"init" json:"init"`
	Status   int      `yaml:"status" json:"status"`
	Roles    []string `yaml:"roles" json:"roles"`
	Created  int64    `yaml:"created" json:"created"`
	Changed  int64    `yaml:"changed" json:"changed"`
	Access   int64    `yaml:"access" json:"access"`
	Login    int64    `yaml:"login" json:"login"`
	Timezone *string  `yaml:"timezone" json:"timezone"`
	LabPass  *string  `yaml:"lab_pass" json:"-"`
	Pass     *string  `yaml:"-" json:"pass"`
}

type Term struct {
	TID             int    `yaml:"tid" json:"tid"`
	RevisionID      int    `yaml:"revision_id" json:"revision_id"`
	UUID            string `yaml:"uuid" json:"uuid"`
	Vid             string `yaml:"vid" json:"vid"`
	Name            string `yaml:"name" json:"name"`
	Status          int    `yaml:"status" json:"status"`
	Weight          int    `yaml:"weight" json:"weight"`
	Changed         int64  `yaml:"changed" json:"changed"`
	RevisionCreated int64  `yaml:"revision_created" json:"revision_created"`
}

type Node struct {
	NID               int    `yaml:"nid" json:"nid"`
	VID               int    `yaml:"vid" json:"vid"`
	UUID              string `yaml:"uuid" json:"uuid"`
	Type              string `yaml:"type" json:"type"`
	Title             string `yaml:"title" json:"title"`
	Status            int    `yaml:"status" json:"status"`
	UID               int    `yaml:"uid" json:"uid"`
	RevisionUID       int    `yaml:"revision_uid" json:"revision_uid"`
	RevisionTimestamp int64  `yaml:"revision_timestamp" json:"revision_timestamp"`
	Created           int64  `yaml:"created" json:"created"`
	Changed           int64  `yaml:"changed" json:"changed"`
	Promote           int    `yaml:"promote" json:"promote"`
	Sticky            int    `yaml:"sticky" json:"sticky"`
	Tags              []int  `yaml:"tags" json:"tags"`
	Body              Body   `yaml:"body" json:"body"`
}

type Body struct {
	Value     *string `yaml:"value" json:"value"`
	Summary   *string `yaml:"summary" json:"summary"`
	Format    *string `yaml:"format" json:"format"`
	Processed string  `yaml:"processed" json:"-"`
}

// Replace substitutes old with new in every text the site holds (a recorded host name in a draft).
func (s *Site) Replace(old, new string) {
	r := func(p *string) {
		if p != nil {
			*p = strings.ReplaceAll(*p, old, new)
		}
	}
	for i := range s.Nodes {
		n := &s.Nodes[i]
		n.Title = strings.ReplaceAll(n.Title, old, new)
		r(n.Body.Value)
		r(n.Body.Summary)
		n.Body.Processed = strings.ReplaceAll(n.Body.Processed, old, new)
	}
}

// row is one item of a field: column -> value (string, int64 or nil).
type row map[string]any

// ent is an entity as the entity query sees it: its fields' rows.
type ent struct {
	typ    string
	bundle string
	id     int64
	uuid   string
	vals   map[string][]row
	access int // see visible
	owner  int
	status int
}

func one(col string, v any) []row { return []row{{col: v}} }

func strp(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// entities builds the query's view of the content.
type store struct {
	site  *Site
	nodes []*ent
	terms []*ent
	users []*ent
	byID  map[string]map[int64]*ent // entity type -> id -> entity
}

func newStore(s *Site) *store {
	st := &store{site: s, byID: map[string]map[int64]*ent{"node": {}, "taxonomy_term": {}, "user": {}, "file": {}}}
	add := func(e *ent) *ent {
		st.byID[e.typ][e.id] = e
		return e
	}
	for _, n := range s.Nodes {
		tags := []row{}
		for _, t := range n.Tags {
			tags = append(tags, row{"target_id": int64(t)})
		}
		e := &ent{typ: "node", bundle: n.Type, id: int64(n.NID), uuid: n.UUID, owner: n.UID, status: n.Status, vals: map[string][]row{
			"nid": one("value", int64(n.NID)), "uuid": one("value", n.UUID), "vid": one("value", int64(n.VID)),
			"langcode": one("value", "en"), "type": one("target_id", n.Type), "revision_timestamp": one("value", n.RevisionTimestamp),
			"revision_uid": one("target_id", int64(n.RevisionUID)), "revision_log": one("value", nil), "status": one("value", int64(n.Status)),
			"uid": one("target_id", int64(n.UID)), "title": one("value", n.Title), "created": one("value", n.Created),
			"changed": one("value", n.Changed), "promote": one("value", int64(n.Promote)), "sticky": one("value", int64(n.Sticky)),
			"default_langcode": one("value", int64(1)), "revision_translation_affected": one("value", int64(1)),
			"body":       {{"value": strp(n.Body.Value), "summary": strp(n.Body.Summary), "format": strp(n.Body.Format)}},
			"field_tags": tags,
		}}
		if n.Body.Value == nil {
			e.vals["body"] = nil
		}
		st.nodes = append(st.nodes, add(e))
	}
	for _, t := range s.Terms {
		e := &ent{typ: "taxonomy_term", bundle: t.Vid, id: int64(t.TID), uuid: t.UUID, status: t.Status, vals: map[string][]row{
			"tid": one("value", int64(t.TID)), "uuid": one("value", t.UUID), "revision_id": one("value", int64(t.RevisionID)),
			"langcode": one("value", "en"), "vid": one("target_id", t.Vid), "revision_created": one("value", t.RevisionCreated),
			"revision_user": one("target_id", nil), "revision_log_message": one("value", nil), "status": one("value", int64(t.Status)),
			"name": one("value", t.Name), "description": {{"value": nil, "format": nil}}, "weight": one("value", int64(t.Weight)),
			"parent": one("target_id", int64(0)), "changed": one("value", t.Changed), "default_langcode": one("value", int64(1)),
			"revision_translation_affected": one("value", int64(1)),
		}}
		st.terms = append(st.terms, add(e))
	}
	for _, u := range s.Users {
		roles := []row{}
		for _, r := range u.Roles {
			roles = append(roles, row{"target_id": r})
		}
		lang := any("en")
		if u.UID == 0 {
			lang = nil
		}
		e := &ent{typ: "user", bundle: "user", id: int64(u.UID), uuid: u.UUID, owner: u.UID, status: u.Status, vals: map[string][]row{
			"uid": one("value", int64(u.UID)), "uuid": one("value", u.UUID), "langcode": one("value", "en"),
			"preferred_langcode": one("value", lang), "preferred_admin_langcode": one("value", nil), "name": one("value", u.Name),
			"pass": one("value", strp(u.Pass)), "mail": one("value", strp(u.Mail)), "timezone": one("value", strp(u.Timezone)),
			"status": one("value", int64(u.Status)), "created": one("value", u.Created), "changed": one("value", u.Changed),
			"access": one("value", u.Access), "login": one("value", u.Login), "init": one("value", strp(u.Init)),
			"roles": roles, "default_langcode": one("value", int64(1)),
		}}
		st.users = append(st.users, add(e))
	}
	return st
}

// all is the entities of resource type r, in the order the database returns them unsorted: by id,
// users by their uuid (the users table's NOCASE uuid index).
func (st *store) all(r *resourceType) []*ent {
	var src []*ent
	switch r.entity {
	case "node":
		src = st.nodes
	case "taxonomy_term":
		src = st.terms
	case "user":
		src = append([]*ent(nil), st.users...)
		sortStable(src, func(a, b *ent) bool { return foldCmp(a.uuid, b.uuid) < 0 })
	case "node_type", "taxonomy_vocabulary", "user_role":
		// config entities, by machine name
		ids := map[string]string{}
		switch r.entity {
		case "node_type":
			ids = st.site.NodeTypes
		case "taxonomy_vocabulary":
			ids = st.site.Vocabularies
		default:
			for _, ro := range st.site.Roles {
				ids[ro.ID] = ro.UUID
			}
		}
		names := make([]string, 0, len(ids))
		for k := range ids {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			src = append(src, &ent{typ: r.entity, bundle: r.entity, uuid: ids[k], vals: map[string][]row{}})
		}
	}
	var out []*ent
	for _, e := range src {
		if r.bundle == "" || e.bundle == r.bundle {
			out = append(out, e)
		}
	}
	return out
}

func (st *store) byUUID(r *resourceType, id string) *ent {
	for _, e := range st.all(r) {
		if e.uuid == id {
			return e
		}
	}
	return nil
}
