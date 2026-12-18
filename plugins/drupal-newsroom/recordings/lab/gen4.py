# gen4.py: the logout confirmation (list4.tsv), which the earlier sets skipped by dropping the cookie
FORM = "Content-Type: application/x-www-form-urlencoded"
C = "Cookie: {COOKIE}"
rows = [("login-get", "GET", "/user/login", "")]
rows.append(("k-login-ok", "POST", "/user/login", FORM, "name=k.haddad&pass=Lab-Only-Pass-3&form_build_id={FBID}&form_id=user_login_form&op=Log+in"))
rows.append(("k-logout", "GET", "/user/logout", C))
rows.append(("k-logout-confirm", "GET", "/user/logout/confirm", C))
rows.append(("k-logout-post", "POST", "/user/logout/confirm", FORM + "|" + C, "form_build_id={FBID}&form_token={FTOK}&form_id=user_logout_confirm&op=Log+out"))
rows.append(("after-logout", "GET", "/user/3", C))
rows.append(("anon-logout-confirm", "GET", "/user/logout/confirm", ""))
rows.append(("login-get2", "GET", "/user/login", ""))
rows.append(("t-login-ok", "POST", "/user/login", FORM, "name=t.adeyemi&pass=Lab-Only-Pass-2&form_build_id={FBID}&form_id=user_login_form&op=Log+in"))
rows.append(("t-logout", "GET", "/user/logout", C))
rows.append(("t-logout-confirm", "GET", "/user/logout/confirm", C))
rows.append(("t-logout-post", "POST", "/user/logout/confirm", FORM + "|" + C, "form_build_id={FBID}&form_token={FTOK}&form_id=user_logout_confirm&op=Log+out"))
for r in rows:
    print("\t".join(r))
