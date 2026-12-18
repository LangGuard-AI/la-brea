# gen6.py: set5 (list6.tsv), Drupal's flood control: five failed logins for one account block it
# (form and JSON), and fifty failures from one address block the address. Run on a lab whose
# flood table is empty; only the exchanges named below are kept (the rest are repeats and were not kept: 007, 046 and 059 became set5/001-003).
FORM = "Content-Type: application/x-www-form-urlencoded"
JSON = "Content-Type: application/json"
J = "/user/login?_format=json"
def form(name, pw):
    return f"name={name}&pass={pw}&form_build_id={{FBID}}&form_id=user_login_form&op=Log+in"
rows = [("login-get", "GET", "/user/login", "")]
for i in range(1, 6):
    rows.append((f"admin-wrong-{i}", "POST", "/user/login", FORM, form("admin", f"Wrong-Pass-{i}")))
rows.append(("admin-user-flood", "POST", "/user/login", FORM, form("admin", "Wrong-Pass-6")))
rows.append(("admin-user-flood-json", "POST", J, JSON, '{"name":"admin","pass":"Wrong-Pass-7"}'))
for i in range(1, 50):
    rows.append((f"unknown-{i}", "POST", "/user/login", FORM, form(f"nosuch{i}", "Wrong-Pass-1")))
rows.append(("ip-flood", "POST", "/user/login", FORM, form("p.walsh", "Wrong-Pass-1")))
rows.append(("ip-flood-json", "POST", J, JSON, '{"name":"p.walsh","pass":"Wrong-Pass-1"}'))
rows.append(("ip-flood-get", "GET", "/user/login", ""))
for r in rows:
    print("\t".join(r))
