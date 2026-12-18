# export.py <db> <recordings dir>: the lab site's content as the plug-in's site.yaml (stdout)
import sqlite3, sys, re, json, glob
db, recs = sys.argv[1:3]
c = sqlite3.connect(db)
def rec(name):
    f = glob.glob(f"{recs}/*-{name}.http")[0]
    return json.loads(open(f, "rb").read().split(b"### RESPONSE\r\n", 1)[1].split(b"\r\n\r\n", 1)[1])
def cfg_uuid(name):
    d = c.execute("select data from config where name=?", (name,)).fetchone()[0]
    d = d if isinstance(d, bytes) else d.encode()
    return re.search(rb'"uuid";s:36:"([0-9a-f-]{36})"', d).group(1).decode()
q = lambda v: json.dumps(v, ensure_ascii=False)
processed = {}
for r in ("editor-jsonapi-articles", "pages-collection"):
    for x in rec(r)["data"]:
        a = x["attributes"]
        processed[a["drupal_internal__nid"]] = a["body"]["processed"]
out = ["# The newsroom CMS as the lab ran it (scripts: recordings/README.md): its content, so the",
       "# emulation answers JSON:API from what the recordings show. lab_pass is the lab's own hash; a",
       "# session gets the bcrypt of its own issued password instead.",
       f"name: {q('Brindlewood Pay Newsroom')}",
       f"node_types: {{article: {cfg_uuid('node.type.article')}, page: {cfg_uuid('node.type.page')}}}",
       f"vocabularies: {{tags: {cfg_uuid('taxonomy.vocabulary.tags')}}}",
       "roles:"]
for r in ("anonymous", "authenticated", "content_editor", "administrator"):
    out.append(f"  - {{id: {r}, uuid: {cfg_uuid('user.role.' + r)}}}")
out.append("users:")
roles = {}
for uid, role in c.execute("select entity_id, roles_target_id from user__roles order by entity_id, delta"):
    roles.setdefault(uid, []).append(role)
for row in c.execute("select u.uid, u.uuid, f.name, f.mail, f.init, f.status, f.created, f.changed, f.access, f.login, f.timezone, f.pass from users u join users_field_data f on f.uid = u.uid order by u.uid"):
    uid, uuid, name, mail, init, status, created, changed, access, login, tz, pw = row
    out.append(f"  - {{uid: {uid}, uuid: {uuid}, name: {q(name)}, mail: {q(mail)}, init: {q(init)}, status: {status}, roles: {q(roles.get(uid, []))}, created: {created}, changed: {changed}, access: {access}, login: {q(login)}, timezone: {q(tz)}, lab_pass: {q(pw)}}}")
out.append("terms:")
for row in c.execute("select d.tid, f.revision_id, d.uuid, f.name, f.status, f.weight, f.changed, r.revision_created from taxonomy_term_data d join taxonomy_term_field_data f on f.tid = d.tid join taxonomy_term_revision r on r.revision_id = f.revision_id order by d.tid"):
    tid, rid, uuid, name, status, weight, changed, rc = row
    out.append(f"  - {{tid: {tid}, revision_id: {rid}, uuid: {uuid}, vid: tags, name: {q(name)}, status: {status}, weight: {weight}, changed: {changed}, revision_created: {rc}}}")
out.append("nodes:")
tags = {}
for nid, tid in c.execute("select entity_id, field_tags_target_id from node__field_tags order by entity_id, delta"):
    tags.setdefault(nid, []).append(tid)
for row in c.execute("select n.nid, f.vid, n.uuid, f.type, f.title, f.status, f.uid, r.revision_uid, r.revision_timestamp, f.created, f.changed, f.promote, f.sticky, b.body_value, b.body_summary, b.body_format from node n join node_field_data f on f.nid = n.nid join node_revision r on r.vid = f.vid left join node__body b on b.entity_id = n.nid order by n.nid"):
    nid, vid, uuid, typ, title, status, uid, ruid, rts, created, changed, promote, sticky, bv, bs, bf = row
    out.append(f"  - nid: {nid}\n    vid: {vid}\n    uuid: {uuid}\n    type: {typ}\n    title: {q(title)}\n    status: {status}\n    uid: {uid}\n    revision_uid: {ruid}\n    revision_timestamp: {rts}\n    created: {created}\n    changed: {changed}\n    promote: {promote}\n    sticky: {sticky}\n    tags: {q(tags.get(nid, []))}\n    body: {{value: {q(bv)}, summary: {q(bs)}, format: {q(bf)}, processed: {q(processed[nid])}}}")
print("\n".join(out))
