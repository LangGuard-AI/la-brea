# gen5.py: set4 (list5.tsv), what scanners and clients ask for besides pages: core's static files
# (droopescan's and Wappalyzer's version probes), the session token, JSON login and its failures,
# the password-reset form's submission, login names in another case, and a 404 asked for twice.
FORM = "Content-Type: application/x-www-form-urlencoded"
JSON = "Content-Type: application/json"
C = "Cookie: {COOKIE}"
rows = []
for name, p in [("core-misc-ajax-js", "/core/misc/ajax.js"), ("core-misc-tabledrag-js", "/core/misc/tabledrag.js"),
                ("core-misc-tableheader-js", "/core/misc/tableheader.js"), ("misc-drupal-js", "/misc/drupal.js"),
                ("core-services-yml", "/core/core.services.yml"), ("system-info-yml", "/core/modules/system/system.info.yml"),
                ("core-package-json", "/core/package.json"), ("core-composer-json", "/core/composer.json"),
                ("jquery-min-js", "/core/assets/vendor/jquery/jquery.min.js"),
                ("settings-loader-js", "/core/misc/drupalSettingsLoader.js"),
                ("default-services-yml", "/sites/default/default.services.yml"), ("core-lib-drupal-php", "/core/lib/Drupal.php"),
                ("web-config", "/web.config"), ("favicon", "/favicon.ico"), ("missing-twice-1", "/nope-twice"),
                ("missing-twice-2", "/nope-twice"), ("session-token", "/session/token"), ("session-token-2", "/session/token"),
                ("login-status-anon", "/user/login_status?_format=json"), ("json-login-get", "/user/login?_format=json")]:
    rows.append((name, "GET", p, ""))
J = "/user/login?_format=json"
rows += [
    ("json-login-missing", "POST", J, JSON, '{"name":"t.adeyemi"}'),
    ("json-login-missing-name", "POST", J, JSON, '{"pass":"Wrong-Pass-9"}'),
    ("json-login-empty", "POST", J, JSON, '{}'),
    ("json-login-wrong", "POST", J, JSON, '{"name":"t.adeyemi","pass":"Wrong-Pass-9"}'),
    ("json-login-unknown", "POST", J, JSON, '{"name":"p.walsh","pass":"Wrong-Pass-9"}'),
    ("json-login-blocked", "POST", J, JSON, '{"name":"s.marsh","pass":"Lab-Only-Pass-4"}'),
    ("json-login-badjson", "POST", J, JSON, '{"name":'),
    ("json-login-form-type", "POST", J, FORM, "name=t.adeyemi&pass=Lab-Only-Pass-2"),
    ("password-get", "GET", "/user/password", ""),
    ("password-post", "POST", "/user/password", FORM, "name=p.walsh&form_build_id={FBID}&form_id=user_pass&op=Submit"),
    ("password-after", "GET", "/user/login", C),
    ("password-get2", "GET", "/user/password", ""),
    ("password-post-known", "POST", "/user/password", FORM, "name=t.adeyemi&form_build_id={FBID}&form_id=user_pass&op=Submit"),
    ("password-front", "GET", "/", C),
    ("password-front-again", "GET", "/", C),
    ("login-get", "GET", "/user/login", ""),
    ("login-blocked-case", "POST", "/user/login", FORM, "name=S.Marsh&pass=Wrong-Pass-9&form_build_id={FBID}&form_id=user_login_form&op=Log+in"),
    ("login-get2", "GET", "/user/login", ""),
    ("login-ok-case", "POST", "/user/login", FORM, "name=T.ADEYEMI&pass=Lab-Only-Pass-2&form_build_id={FBID}&form_id=user_login_form&op=Log+in"),
    ("json-login-ok", "POST", J, JSON, '{"name":"k.haddad","pass":"Lab-Only-Pass-3"}'),
    ("login-status-in", "GET", "/user/login_status?_format=json", C),
    ("session-token-in", "GET", "/session/token", C),
    ("json-login-again", "POST", J, JSON + "|" + C, '{"name":"k.haddad","pass":"Lab-Only-Pass-3"}'),
]
for r in rows:
    print("\t".join(r))
