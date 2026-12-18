# drupal-newsroom recordings

Each `.http` file is one exchange with the lab: `### REQUEST`, the request bytes as sent, then
`### RESPONSE`, the reply bytes as nginx sent them (a chunked body still chunked). Recorded by
`lab/rec2.py` over a raw socket, one connection per request (`Connection: close`).

## Lab

- Drupal 11.4.14 (`composer create-project drupal/recommended-project:11.4.14`, drush 13.8),
  standard profile, core recipes article_tags, page_content_type, content_editor_role, JSON:API on,
  SQLite database at `sites/default/files/.ht.sqlite`. Content from `lab/seed2.php` (lab passwords
  only); `lab/export.py` wrote `../site.yaml` from the same database.
- nginx 1.18.0-6ubuntu14.25 from the jammy archive (`nginx-core`, `nginx-common`, `libpcre3`), with
  `lab/nginx.conf` and the site `lab/newsroom.conf` (the nginx.com wiki's Drupal recipe).
- PHP 8.3.6 FPM from apt (`php8.3-fpm`), its stock `php-fpm.conf` pool, `expose_php` off, so no
  `X-Powered-By`. The emulated host says the same (`/etc/php/8.3/fpm/conf.d/90-newsroom.ini`).
- Bound to 127.0.0.1:8089 under the name `newsroom.brindlewoodpay.example`.

## Sets

- `set1/` (`lab/gen.py`): fingerprinting (front page, CHANGELOGs, install.php, robots, dotfiles,
  settings.php, update.php), every JSON:API probe the public PoCs and nuclei templates send, filter
  and sort spellings with each 400/403/500 Drupal gives, pagination, includes, sparse fieldsets, the
  login form's failures, and t.adeyemi's pages and JSON:API views once logged in.
- `set2/` (`lab/gen3.py`): t.adeyemi's JSON:API views, k.haddad's pages and views, t.adeyemi's
  pages again (node pages, other users, edit forms).
- `set3/` (`lab/gen4.py`): the logout confirmation for both editors.
- `set4/` (`lab/gen5.py`): core's static files and nginx's answers for them, a 404 twice (page cache
  and the dynamic cache's sub-request), `/session/token` and `/user/login_status` anonymous and
  logged in, the JSON login's answers (missing fields, wrong, unknown, blocked, bad JSON, a form
  body, the success and a second login), the password reset form and its message, and login names
  in another case (Drupal matches them case-insensitively). The lab's php-fpm pool sets
  `sendmail_path=/bin/true` so the reset mails nothing.
- `set5/` (`lab/gen6.py`): flood control: the sixth failed form login for one account, and the
  form and JSON answers once an address has failed fifty times.

Who was logged in for each exchange follows from the recordings (`drupal.Viewers`): the uid of the
last login's redirect while the request carries the session cookie.

## How the plug-in uses them

- JSON:API: `internal/drupal`'s replay test runs every recorded exchange through the engine and the
  composer and compares status, body (omitted items' random keys aside) and Drupal's headers. The
  core serves the resource objects recorded here; which objects, in what order, with which
  meta.omitted, links and errors is the engine's answer.
- Pages: served as recorded for the logged-in user (or anonymous), with the request's host, new
  form build IDs and the session's own CSRF tokens. The login form's answers (wrong password,
  unknown user, blocked user, empty form, the redirect) are `set1/146`-`151` and `set2/014`.
- `../recordings/nginx-404.html` is nginx's own 404 page from `set1/030`.

Not recorded: the CSS/JS aggregates and images the pages link to (a browser that loads them gets
Drupal's 404), and pages an editor has not been recorded on (they get the editor's 404). Drupal's
own 404s are not served per path: every unknown path gets `set1/015`'s through the session's caches.
