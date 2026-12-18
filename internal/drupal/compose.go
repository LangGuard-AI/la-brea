package drupal

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// member is one member of a raw JSON object: its key and its value's bytes as recorded.
type member struct {
	key string
	raw string
}

// splitObject splits a JSON object into its members, keeping each value's bytes. It reads only
// recorded documents (plug-in data); a malformed one is an error.
func splitObject(s string) ([]member, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return nil, errors.New("not an object")
	}
	var out []member
	i := 1
	skipWS := func() {
		for i < len(s) && strings.IndexByte(" \t\r\n", s[i]) >= 0 {
			i++
		}
	}
	for {
		skipWS()
		if i < len(s) && s[i] == '}' {
			return out, nil
		}
		ks := i
		if err := skipValue(s, &i); err != nil || s[ks] != '"' {
			return nil, errors.New("bad key")
		}
		var key string
		if err := json.Unmarshal([]byte(s[ks:i]), &key); err != nil {
			return nil, err
		}
		skipWS()
		if i >= len(s) || s[i] != ':' {
			return nil, errors.New("no colon")
		}
		i++
		skipWS()
		vs := i
		if err := skipValue(s, &i); err != nil {
			return nil, err
		}
		out = append(out, member{key, s[vs:i]})
		skipWS()
		if i < len(s) && s[i] == ',' {
			i++
		}
	}
}

// skipValue moves *i past one JSON value.
func skipValue(s string, i *int) error {
	if *i >= len(s) {
		return errors.New("no value")
	}
	switch s[*i] {
	case '"':
		for *i++; *i < len(s); *i++ {
			switch s[*i] {
			case '\\':
				*i++
			case '"':
				*i++
				return nil
			}
		}
		return errors.New("unterminated string")
	case '{', '[':
		depth := 0
		for *i < len(s) {
			switch s[*i] {
			case '"':
				if err := skipValue(s, i); err != nil {
					return err
				}
				continue
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					*i++
					return nil
				}
			}
			*i++
		}
		return errors.New("unterminated")
	}
	for *i < len(s) && strings.IndexByte(",}] \t\r\n", s[*i]) < 0 {
		*i++
	}
	return nil
}

func joinObject(ms []member) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(jstr(m.key))
		b.WriteByte(':')
		b.WriteString(m.raw)
	}
	b.WriteByte('}')
	return b.String()
}

func get(ms []member, k string) string {
	for _, m := range ms {
		if m.key == k {
			return m.raw
		}
	}
	return ""
}

// Objects is the resource objects the lab served, as recorded: by who saw them (a uid, 0 for
// anonymous; "label" for a user shown by label only).
type Objects struct {
	m     map[string]string
	Entry string // the entry point document
}

func objKey(viewer string, t, id string) string { return viewer + "\x00" + t + "\x00" + id }

// AddDocument keeps the resource objects of a recorded JSON:API document as viewer saw them.
// A fuller object of the same resource (not a sparse fieldset) wins.
func (o *Objects) AddDocument(viewer int, body string) error {
	if o.m == nil {
		o.m = map[string]string{}
	}
	doc, err := splitObject(body)
	if err != nil {
		return err
	}
	for _, k := range []string{"data", "included"} {
		raw := strings.TrimSpace(get(doc, k))
		if raw == "" || raw == "null" || raw == "[]" {
			continue
		}
		var items []string
		if raw[0] == '[' {
			var arr []json.RawMessage
			if err := json.Unmarshal([]byte(raw), &arr); err != nil {
				return err
			}
			// json.RawMessage keeps the bytes as written
			for _, a := range arr {
				items = append(items, string(a))
			}
		} else {
			items = []string{raw}
		}
		for _, it := range items {
			ms, err := splitObject(it)
			if err != nil {
				return err
			}
			var t, id string
			json.Unmarshal([]byte(get(ms, "type")), &t)
			json.Unmarshal([]byte(get(ms, "id")), &id)
			if get(ms, "attributes") == "" && get(ms, "relationships") == "" {
				continue // an identifier, not an object
			}
			who := itoa(viewer)
			if attrs, _ := splitObject(get(ms, "attributes")); t == "user--user" && len(attrs) == 1 && attrs[0].key == "display_name" {
				who = "label"
			}
			key := objKey(who, t, id)
			if old, ok := o.m[key]; !ok || len(it) > len(old) {
				o.m[key] = it
			}
		}
	}
	return nil
}

// object is ref's recorded object as viewer sees it, or as anonymous saw it.
func (o *Objects) object(viewer int, r Ref) (string, bool) {
	if r.Label {
		s, ok := o.m[objKey("label", r.Type, r.ID)]
		return s, ok
	}
	if s, ok := o.m[objKey(itoa(viewer), r.Type, r.ID)]; ok {
		return s, true
	}
	s, ok := o.m[objKey("0", r.Type, r.ID)]
	return s, ok
}

// sparse applies a fieldset: only the named attributes and relationships, empty members dropped.
func sparse(obj string, fields []string) string {
	ms, err := splitObject(obj)
	if err != nil {
		return obj
	}
	var out []member
	for _, m := range ms {
		if m.key != "attributes" && m.key != "relationships" {
			out = append(out, m)
			continue
		}
		inner, err := splitObject(m.raw)
		if err != nil {
			continue
		}
		var keep []member
		for _, x := range inner {
			for _, f := range fields {
				if x.key == f {
					keep = append(keep, x)
				}
			}
		}
		if len(keep) > 0 {
			out = append(out, member{m.key, joinObject(keep)})
		}
	}
	return joinObject(out)
}

const jsonapiMember = `{"version":"1.1","meta":{"links":{"self":{"href":"https:\/\/jsonapi.org\/format\/1.1\/"}}}}`

var statusTitle = map[int]string{400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 500: "Internal Server Error"}
var statusInfo = map[int]string{400: "10.4.1", 403: "10.4.4", 404: "10.4.5", 405: "10.4.6", 500: "10.5.1"}

// ItemKey names an omitted resource's link, as Drupal does: random per response.
var ItemKey = func() string {
	b := make([]byte, 5)
	rand.Read(b)
	return "item--" + base64.RawURLEncoding.EncodeToString(b)
}

// Compose writes the document res describes from the recorded objects. base is the site's
// scheme and host as the request named it; recorded is the base the objects were recorded under.
// content, if not nil, edits each resource object (the session's own text in a recorded one).
// It returns the status.
func (o *Objects) Compose(res Result, viewer int, base, recorded string, content func(string) string) (int, string) {
	fix := func(s string) string {
		return strings.ReplaceAll(s, strings.ReplaceAll(recorded, "/", `\/`), strings.ReplaceAll(base, "/", `\/`))
	}
	self := href(base + res.Self)
	if res.Err != nil {
		e := res.Err
		detail := strings.ReplaceAll(e.Detail, "{base}", base)
		errObj := []string{"title", jstr(statusTitle[e.Status]), "status", jstr(itoa(e.Status)), "detail", jstr(detail),
			"links", obj("via", self, "info", href("https://www.w3.org/Protocols/rfc2616/rfc2616-sec10.html#sec"+statusInfo[e.Status]))}
		if e.Src {
			errObj = append(errObj, "source", obj("pointer", jstr("/data")))
		}
		return e.Status, obj("jsonapi", jsonapiMember, "errors", arr([]string{obj(errObj...)}))
	}
	objFor := func(r Ref) (string, bool) {
		s, ok := o.object(viewer, r)
		if !ok {
			return "", false
		}
		if f, ok := res.Fields[r.Type]; ok {
			s = sparse(s, f)
		}
		if content != nil {
			s = content(s)
		}
		return fix(s), true
	}
	var data string
	var datas []string
	for _, r := range res.Data {
		if s, ok := objFor(r); ok {
			datas = append(datas, s)
		}
	}
	switch {
	case res.Doc == "entry":
		if res.Me == "" {
			return 200, fix(o.Entry)
		}
		ms, err := splitObject(o.Entry)
		if err != nil {
			return 200, fix(o.Entry)
		}
		var out []member
		for _, m := range ms {
			out = append(out, m)
			if m.key == "data" {
				out = append(out, member{"meta", obj("links", obj("me", obj("meta", obj("id", jstr(res.Me)), "href", jstr(base+"/jsonapi/user/user/"+res.Me))))})
			}
		}
		return 200, fix(joinObject(out))
	case res.Doc == "relationship":
		parent, _ := o.object(viewer, res.Data[0])
		ms, _ := splitObject(parent)
		rels, _ := splitObject(get(ms, "relationships"))
		rel, _ := splitObject(get(rels, res.Field))
		links, _ := splitObject(get(rel, "links"))
		d := get(rel, "data")
		if d == "" {
			d = "null"
		}
		return 200, fix(obj("jsonapi", jsonapiMember, "data", d, "links", obj("related", get(links, "related"), "self", self)))
	case res.Single:
		data = "null"
		if len(datas) > 0 {
			data = datas[0]
		}
	default:
		data = arr(datas)
	}
	kv := []string{"jsonapi", jsonapiMember, "data", data}
	if len(res.Included) > 0 {
		var inc []string
		for _, r := range res.Included {
			if s, ok := objFor(r); ok {
				inc = append(inc, s)
			}
		}
		kv = append(kv, "included", arr(inc))
	}
	if len(res.Omitted) > 0 {
		links := []string{"help", href("https://www.drupal.org/docs/8/modules/json-api/filtering#filters-access-control")}
		for _, r := range res.Omitted {
			t := typeByName(r.Type)
			p := "/jsonapi/" + strings.ReplaceAll(r.Type, "--", "/")
			if t != nil {
				p = t.path
			}
			links = append(links, ItemKey(), obj("href", jstr(base+p+"/"+r.ID), "meta", obj("rel", jstr("item"), "detail", jstr(r.Detail))))
		}
		kv = append(kv, "meta", obj("omitted", obj("detail", jstr("Some resources have been omitted because of insufficient authorization."), "links", obj(links...))))
	}
	path, _, _ := strings.Cut(res.Self, "?")
	var links []string
	for _, l := range res.Links {
		links = append(links, l[0], href(base+path+"?"+l[1]))
	}
	links = append(links, "self", self)
	kv = append(kv, "links", obj(links...))
	return 200, obj(kv...)
}
