# gen3.py: more editor recordings (list3.tsv): k.haddad's pages, and both editors' JSON:API views
A = "Accept: application/vnd.api+json"
D, P, U, K = "e80c187b-9a5c-46b9-ab92-5b7eb62fa737", "6296f23a-d83c-4133-a8bf-2fd4494c5cf7", "b5240c09-afb1-46bd-9aaa-70325a3a4c08", "e6941183-8758-4ccb-a5e5-eee77e791601"
ART = "/jsonapi/node/article"
LOGIN = "name={u}&pass={p}&form_build_id={{FBID}}&form_id=user_login_form&op=Log+in"
FORM = "Content-Type: application/x-www-form-urlencoded"
C = "Cookie: {COOKIE}"
rows = [("login-get", "GET", "/user/login", "")]
rows.append(("t-login-ok", "POST", "/user/login", FORM, LOGIN.format(u="t.adeyemi", p="Lab-Only-Pass-2")))
for name, path in [("t-pages", "/jsonapi/node/page"), ("t-tags", "/jsonapi/taxonomy_term/tags"),
                   ("t-articles-include", ART + "?include=field_tags,uid"), ("t-self", "/jsonapi/user/user/" + U),
                   ("t-filter-draft", ART + "?filter%5Bstatus%5D=0"), ("t-roles", "/jsonapi/user_role/user_role"),
                   ("t-draft-uid", ART + "/" + D + "/uid"), ("t-node-types", "/jsonapi/node_type/node_type"),
                   ("t-entry", "/jsonapi")]:
    rows.append((name, "GET", path, A + "|" + C))
rows.append(("t-logout", "GET", "/user/logout", C))
rows.append(("login-get2", "GET", "/user/login", ""))
rows.append(("k-login-ok", "POST", "/user/login", FORM, LOGIN.format(u="k.haddad", p="Lab-Only-Pass-3")))
for name, path in [("k-user-page", "/user/3"), ("k-front", "/"), ("k-user-login", "/user/login"), ("k-admin-content", "/admin/content"),
                   ("k-node-add", "/node/add"), ("k-draft", "/node/1"), ("k-node-2", "/node/2"), ("k-node-3", "/node/3"),
                   ("k-node-4", "/node/4"), ("k-node-5", "/node/5"), ("k-node-6", "/node/6"), ("k-node-3-edit", "/node/3/edit"),
                   ("k-user-edit", "/user/3/edit"), ("k-other-user", "/user/2"), ("k-admin", "/admin"),
                   ("k-updates", "/admin/reports/updates"), ("k-updates-install", "/admin/reports/updates/install"),
                   ("k-modules", "/admin/modules"), ("k-people", "/admin/people"), ("k-files", "/admin/content/files"),
                   ("k-missing", "/admin/nosuch"), ("k-term-1", "/taxonomy/term/1")]:
    rows.append((name, "GET", path, C))
for name, path in [("k-articles", ART), ("k-users", "/jsonapi/user/user"), ("k-draft-json", ART + "/" + D),
                   ("k-pages", "/jsonapi/node/page"), ("k-self", "/jsonapi/user/user/" + K), ("k-tags", "/jsonapi/taxonomy_term/tags")]:
    rows.append((name, "GET", path, A + "|" + C))
rows.append(("k-logout", "GET", "/user/logout", C))
# t.adeyemi's own pages again, for the node pages the first set lacks
rows.append(("login-get3", "GET", "/user/login", ""))
rows.append(("t2-login-ok", "POST", "/user/login", FORM, LOGIN.format(u="t.adeyemi", p="Lab-Only-Pass-2")))
for name, path in [("t-node-3", "/node/3"), ("t-node-4", "/node/4"), ("t-node-5", "/node/5"), ("t-node-6", "/node/6"),
                   ("t-node-2-edit", "/node/2/edit"), ("t-term-1", "/taxonomy/term/1"), ("t-user-3", "/user/3"), ("t-user-1", "/user/1")]:
    rows.append((name, "GET", path, C))
rows.append(("t2-logout", "GET", "/user/logout", C))
for r in rows:
    print("\t".join(r))
