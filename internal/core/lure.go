package core

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"labrea/internal/nodeapi"
)

// A lure kit is a leaked config (a dotenv file) that the operator's own web application serves on
// paths only scanners ask for. It names this deployment's back office, and its SSH host when one is
// served, with credentials derived from $LABREA_LURE_KEY, so La Brea accepts them with no state
// shared with the application (Tracker.lure).

// LureName is what -lure and -lures accept. Names are not secret.
var LureName = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// LureKeyMin is the shortest $LABREA_LURE_KEY accepted.
const LureKeyMin = 16

// lureRand is a generator seeded from the key: the same lure always leaks the same values.
func lureRand(key []byte, parts ...string) *rand.Rand {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("labrea-lure"))
	for _, p := range parts {
		m.Write([]byte{0})
		m.Write([]byte(p))
	}
	return rand.New(rand.NewChaCha8([32]byte(m.Sum(nil))))
}

// LurePassword is lure's password for realm/user: an integration account's generated password, as
// a tool or a password manager makes one. No % or ^ and no leading / (see randPassword).
func LurePassword(key []byte, lure, realm, user string) string {
	r := lureRand(key, lure, realm, user)
	from := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	size := func(opts ...int) int { return opts[r.IntN(len(opts))] }
	switch r.IntN(4) {
	case 0: // pwgen -s
		return from(alnum, size(16, 20, 24))
	case 1: // a password manager's, never starting with a symbol
		n := size(16, 20, 24, 32)
		return from(alnum, 1) + from(alnum+alnum+"!#*@-_+=?", n-1)
	case 2: // openssl rand -base64
		b := make([]byte, size(18, 24, 32))
		for {
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			if b[0]>>2 != 63 { // a leading / reads as a switch
				return base64.StdEncoding.EncodeToString(b)
			}
		}
	}
	return from("0123456789abcdef", size(32, 40, 48)) // openssl rand -hex
}

// LureKit is what one lure leaks.
type LureKit struct {
	Name, Host string
	LoginURL   string // the back office's login page at Host
	Realm      string // the back-office account's credential realm
	User, Pass string
	// SSH, when this deployment serves it: a login as SSHUser on the host the listener poses as.
	SSHUser, SSHPass, SSHPort string
	// A node service, when this deployment serves one (-plugin-listen): its public base URL, its
	// name and routes, and the API key its client sends (never required; logged as lure_used).
	APIURL, APIName, APIKey, APICVE string
	APIRoutes                       []NodeRoute
	Env                             string // the leaked file
}

// lureAPIUser is the account name of a node service's leaked API key (realm: the service's name).
const lureAPIUser = "api-key"

// Lure builds lure name's kit for this deployment: its back office is at host (the DNS name the
// operator points at La Brea) and, when sshHost is set (-ssh-listen), its SSH listener on sshPort
// poses as sshHost. services are the public base URLs of the plug-in services served on their own
// addresses (-plugin-listen); a node service among them is advertised too. The back-office account
// is the one a plug-in's login module names (lure_user).
func (p *Persona) Lure(key []byte, name, host, sshHost, sshPort string, services map[string]string) (*LureKit, error) {
	k := &LureKit{Name: name, Host: host, SSHPort: sshPort}
	for _, pl := range p.plugins {
		for _, m := range pl.Modules {
			if r := m.Respond; r.Kind == "login" && r.LureUser != "" && r.Login != "" {
				t := p.world.Table(r.Table)
				if t == nil || t.Credential == nil || !slices.ContainsFunc(t.Rows, func(row []string) bool { return row[t.Col(t.Credential.UserColumn)] == r.LureUser }) {
					return nil, fmt.Errorf("%s: lure_user %q is not an account in %s", m.Name, r.LureUser, r.Table)
				}
				k.LoginURL, k.Realm, k.User = "https://"+host+r.Login, t.Credential.Realm, r.LureUser
			}
		}
	}
	if k.User == "" {
		return nil, fmt.Errorf("no plug-in's login module names a lure_user")
	}
	k.Pass = LurePassword(key, name, k.Realm, k.User)
	if sshHost != "" {
		u, err := p.sshLogin(sshHost)
		if err != nil {
			return nil, err
		}
		k.SSHUser = u
		// the SSH listener's realm and user (sshConn)
		k.SSHPass = LurePassword(key, name, "ssh", k.SSHUser+"@"+strings.ToLower(sshHost))
	}
	for _, pl := range p.plugins {
		for _, sv := range pl.Services {
			if m := sv.module("node"); m != nil && services[sv.Name] != "" && k.APIURL == "" {
				k.APIURL, k.APIName, k.APICVE, k.APIRoutes = services[sv.Name], sv.Name, m.CVE, m.Respond.Node.Routes
				k.APIKey = LurePassword(key, name, sv.Name, lureAPIUser)
			}
		}
	}
	k.Env = p.lureEnv(key, k)
	return k, nil
}

// lureSecrets are the passwords the listed lure kits leak (Lure): the back office's, the SSH
// listener's and each node service's API key, derived for the root world's realms. They are
// derived again only when the listed kits or the SSH host change. Call it on the root server.
func (s *Server) lureSecrets() []string {
	s.T.mu.Lock()
	key, lures := s.T.LureKey, s.T.Lures
	s.T.mu.Unlock()
	in := string(key) + "\x00" + s.SSHHost + "\x00" + strings.Join(lures, "\x00")
	s.lureMu.Lock()
	defer s.lureMu.Unlock()
	if s.lureIn == in {
		return s.lureSet
	}
	s.lureIn, s.lureSet = in, nil
	if len(key) == 0 {
		return nil
	}
	var accts [][2]string // realm, user
	for _, pl := range s.P.plugins {
		for _, m := range pl.Modules {
			if r := m.Respond; r.Kind == "login" && r.LureUser != "" && r.Login != "" {
				if t := s.P.world.Table(r.Table); t != nil && t.Credential != nil {
					accts = append(accts, [2]string{t.Credential.Realm, r.LureUser})
				}
			}
		}
		for _, sv := range pl.Services {
			if sv.module("node") != nil {
				accts = append(accts, [2]string{sv.Name, lureAPIUser})
			}
		}
	}
	if s.SSHHost != "" {
		if u, err := s.P.sshLogin(s.SSHHost); err == nil {
			accts = append(accts, [2]string{"ssh", u + "@" + strings.ToLower(s.SSHHost)})
		}
	}
	for _, name := range lures {
		for _, ac := range accts {
			s.lureSet = append(s.lureSet, LurePassword(key, name, ac[0], ac[1]))
		}
	}
	return s.lureSet
}

// sshLogin is the account a leak gives for SSH to host, the host the SSH listener poses as: its
// first person's account, as a settlement drop is usually set up.
func (p *Persona) sshLogin(host string) (string, error) {
	h := p.world.MazeLinux(host)
	if b := p.world.Host(host); b != nil {
		h = b
	}
	if h == nil {
		return "", fmt.Errorf("no Linux host %q in the world", host)
	}
	for _, u := range h.Users {
		if u.UID >= 1000 && strings.HasSuffix(u.Shell, "sh") {
			return u.Name, nil
		}
	}
	return "", fmt.Errorf("%s has no login account to leak", host)
}

// lureEnv is the leaked file: an ordinary application's settings, all useless (localhost services,
// random keys for nothing, the framework's own placeholder addresses), then the payments
// integration. Its framework and names vary by lure.
func (p *Persona) lureEnv(key []byte, k *LureKit) string {
	r := lureRand(key, k.Name, "env")
	pick := func(opts ...string) string { return opts[r.IntN(len(opts))] }
	from := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	b64 := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	app := pick("shop", "store", "checkout", "orders", "billing", "portal", "booking", "invoicing", "subscriptions", "merchant", "storefront", "payments")
	dbUser := pick(app, app+"_app", "app", "web", app+"_rw")
	dbPass := from(alnum, 16+4*r.IntN(3)) // pwgen -s: nothing to escape in a URL
	pg := r.IntN(3) > 0
	var b strings.Builder
	line := func(kv ...string) { envLines(&b, kv...) }
	dbURL := "mysql://" + dbUser + ":" + dbPass + "@localhost:3306/" + app
	if pg {
		dbURL = "postgres://" + dbUser + ":" + dbPass + "@localhost:5432/" + app
	}
	switch r.IntN(3) {
	case 0: // Laravel
		conn, port := "mysql", "3306"
		if pg {
			conn, port = "pgsql", "5432"
		}
		line("APP_NAME", strings.ToUpper(app[:1])+app[1:], "APP_ENV", "production", "APP_KEY", "base64:"+b64(32), "APP_DEBUG", "false", "APP_URL", "http://localhost")
		b.WriteString("\n")
		line("LOG_CHANNEL", "stack", "LOG_LEVEL", pick("error", "warning", "debug"))
		b.WriteString("\n")
		line("DB_CONNECTION", conn, "DB_HOST", "127.0.0.1", "DB_PORT", port, "DB_DATABASE", app, "DB_USERNAME", dbUser, "DB_PASSWORD", dbPass)
		b.WriteString("\n")
		line("BROADCAST_DRIVER", "log", "CACHE_DRIVER", pick("file", "redis"), "QUEUE_CONNECTION", pick("sync", "database", "redis"), "SESSION_DRIVER", pick("file", "database"), "SESSION_LIFETIME", "120")
		b.WriteString("\n")
		line("REDIS_HOST", "127.0.0.1", "REDIS_PASSWORD", "null", "REDIS_PORT", "6379")
		b.WriteString("\n")
		line("MAIL_MAILER", "smtp", "MAIL_HOST", pick("localhost", "127.0.0.1", "mailpit"), "MAIL_PORT", pick("25", "1025"), "MAIL_USERNAME", "null", "MAIL_PASSWORD", "null", "MAIL_ENCRYPTION", "null", "MAIL_FROM_ADDRESS", "hello@example.com", "MAIL_FROM_NAME", "${APP_NAME}")
	case 1: // Node
		line("NODE_ENV", "production", "PORT", pick("3000", "8080", "5000"), "LOG_LEVEL", pick("info", "warn"))
		b.WriteString("\n")
		line("DATABASE_URL", dbURL, "REDIS_URL", "redis://127.0.0.1:6379")
		line("SESSION_SECRET", from("0123456789abcdef", 64), "JWT_SECRET", b64(32+16*r.IntN(2)), "JWT_EXPIRES_IN", pick("1h", "12h", "7d"))
		b.WriteString("\n")
		line("SMTP_HOST", "localhost", "SMTP_PORT", "25", "MAIL_FROM", "no-reply@example.com")
	default: // Django
		line("DJANGO_SETTINGS_MODULE", app+".settings."+pick("production", "prod"), "DJANGO_SECRET_KEY", from("abcdefghijklmnopqrstuvwxyz0123456789!@#*(-_=+)", 50),
			"DJANGO_DEBUG", "False", "DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")
		b.WriteString("\n")
		line("DATABASE_URL", dbURL, "CELERY_BROKER_URL", "redis://localhost:6379/0")
		b.WriteString("\n")
		line("EMAIL_HOST", "localhost", "EMAIL_PORT", "25", "DEFAULT_FROM_EMAIL", "webmaster@localhost")
	}
	p.envLeak(&b, r, k)
	return b.String()
}

// envLeak writes what a leaked file gives away: the back-office login, the SSH login when k has
// one, and a node service's API key. r goes on from the file's own settings.
func (p *Persona) envLeak(b *strings.Builder, r *rand.Rand, k *LureKit) {
	pick := func(opts ...string) string { return opts[r.IntN(len(opts))] }
	line := func(kv ...string) { envLines(b, kv...) }
	// The integration's settings are named after the provider, as its docs suggest.
	pfx, _, _ := strings.Cut(p.world.Domain, ".")
	pfx = strings.ToUpper(strings.NewReplacer("-", "_").Replace(pfx))
	b.WriteString("\n" + pick("# settlement reports (service account, do not rotate without finance)", "# payments back office - reporting integration", "# back office API user for nightly reconciliation") + "\n")
	u := pick("_USER", "_USERNAME")
	line(pfx+pick("_BACKOFFICE_URL", "_PORTAL_URL", "_ADMIN_URL"), k.LoginURL, pfx+"_BACKOFFICE"+u, k.User, pfx+"_BACKOFFICE_PASSWORD", k.Pass)
	if k.SSHUser != "" {
		// shortcut: SSH only, since sshd refuses the sftp subsystem; name it SFTP once sshd serves a read-only sftp over the host view
		line(pfx+"_SSH_HOST", k.Host, pfx+"_SSH_PORT", k.SSHPort, pfx+"_SSH"+u, k.SSHUser, pfx+"_SSH_PASSWORD", k.SSHPass)
	}
	if k.APIURL != "" { // last, so a kit made before keeps its other values
		svc := pfx + "_" + strings.ToUpper(strings.NewReplacer("-", "_").Replace(k.APIName))
		b.WriteString("\n" + pick("# "+k.APIName+" API (internal)", "# "+k.APIName+" service - node, VPN only", "# "+k.APIName+" API key for the nightly jobs") + "\n")
		line(svc+"_API_URL", k.APIURL, svc+"_API_KEY", k.APIKey)
	}
}

// envLines writes dotenv settings: names and values in turn.
func envLines(b *strings.Builder, kv ...string) {
	for i := 0; i < len(kv); i += 2 {
		fmt.Fprintf(b, "%s=%s\n", kv[i], envQuote(kv[i+1]))
	}
}

// lureClient is a node service's browser client for the operator's site: it names the endpoints,
// the server's Node version and the key, and calls nothing when the page loads.
func lureClient(k *LureKit) string {
	var calls, info []string
	for _, rt := range k.APIRoutes {
		switch {
		case rt.App == "validate":
			calls = append(calls, fmt.Sprintf("    // %s %s: the rule as JSON; {\"valid\":true,\"rule\":...} or {\"valid\":false,\"error\":...,\"line\":...}\n    validate: function (rule) { return post(%q, rule); }", cmp.Or(rt.Method, "POST"), rt.Path, rt.Path))
		case rt.App == "run":
			calls = append(calls, fmt.Sprintf("    // %s %s: runs customLogic on the server, with cmd as its argument\n    process: function (customLogic, cmd) { return post(%q, { customLogic: customLogic, cmd: cmd }); }", cmp.Or(rt.Method, "POST"), rt.Path, rt.Path))
		case rt.Method == "GET" && rt.Path != "/":
			info = append(info, "GET "+rt.Path)
		}
	}
	status := ""
	if len(info) > 0 {
		status = " Status: " + strings.Join(info, ", ") + "."
	}
	return fmt.Sprintf(`/* %[1]s API client. Server: %[2]s (Node.js %[3]s).%[4]s */
(function (root) {
  "use strict";
  var BASE = %[2]q;
  var API_KEY = %[5]q;

  function post(path, body) {
    return fetch(BASE + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Api-Key": API_KEY },
      body: JSON.stringify(body)
    }).then(function (res) { return res.json(); });
  }

  root.%[6]sApi = {
%[7]s
  };
})(window);
`, k.APIName, k.APIURL, nodeapi.NodeVersion, status, k.APIKey, jsIdent(k.APIName), strings.Join(calls, ",\n"))
}

// jsIdent is a service name as a JavaScript identifier: rules-api becomes rulesApi.
func jsIdent(n string) string {
	parts := strings.Split(n, "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// envQuote double-quotes a value dotenv would otherwise cut at a # or a space.
func envQuote(v string) string {
	if strings.Trim(v, alnum+".,_-:/@+=") == "" {
		return v
	}
	return `"` + v + `"`
}

// lurePaths are the leak's addresses: where scanners look for a dotenv file. One regex serves them all.
const lurePathRe = `^/\.env(\.bak|\.backup|\.local|\.old|\.prod|\.production|\.save)?$`

var lurePaths = []string{"/.env", "/.env.bak", "/.env.backup", "/.env.local", "/.env.old", "/.env.prod", "/.env.production", "/.env.save"}

// WriteLureKit writes k's kit into dir: the leak, robots.txt lines, snippets that serve the leak
// from the operator's web server or app, and the steps.
func WriteLureKit(dir string, k *LureKit) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	n := k.Name
	quoted := `"` + strings.Join(lurePaths, `", "`) + `"`
	files := map[string]string{
		"env":        k.Env,
		"robots.txt": "# Add to your site's robots.txt (into an existing \"User-agent: *\" group if you have one).\n# Robots rules match by prefix: the /.env line covers every trap path.\nUser-agent: *\nDisallow: /.env\n",
		"nginx.conf": fmt.Sprintf(`# Inside your server { } block, above any rule that denies dot files.
# Copy the kit's env file to /etc/nginx/lure-%[1]s/env.
location ~ %[2]s {
    root /etc/nginx/lure-%[1]s;
    try_files /env =404;
    types { }
    default_type text/plain;
    add_header X-Robots-Tag "noindex" always;
}
`, n, lurePathRe),
		"apache.htaccess": fmt.Sprintf(`# In the document root's .htaccess (needs mod_rewrite and mod_headers, AllowOverride FileInfo).
# Put these lines above your other RewriteRules: a framework's front controller (Laravel's,
# WordPress's) would take /.env first.
# Copy the kit's env file to lure-%[1]s/env under the document root.
RewriteEngine On
# the folder itself is not served
RewriteCond %%{ENV:REDIRECT_STATUS} ^$
RewriteRule ^lure-%[1]s(/|$) - [R=404,L]
RewriteRule ^%[2]s lure-%[1]s/env [E=LURE:1,L]
Header always set X-Robots-Tag "noindex" env=REDIRECT_LURE
<If "-n %%{ENV:REDIRECT_LURE}">
    ForceType "text/plain; charset=utf-8"
</If>
`, n, strings.TrimPrefix(lurePathRe, "^/")),
		"Caddyfile": fmt.Sprintf(`# Inside your site block. Copy the kit's env file to /etc/caddy/lure-%[1]s/env.
# A top-level try_files or rewrite runs before handle: move it into a handle { } that follows this one.
@lure_%[3]s path_regexp %[2]s
handle @lure_%[3]s {
	root * /etc/caddy/lure-%[1]s
	rewrite * /env
	header {
		Content-Type "text/plain; charset=utf-8"
		X-Robots-Tag noindex
		defer
	}
	file_server
}
`, n, lurePathRe, strings.ReplaceAll(n, "-", "_")),
		"express.js": fmt.Sprintf(`// Express: register before express.static and any catch-all route.
// Copy the kit's env file to lure-%[1]s/env next to this file.
const lureEnv = require("fs").readFileSync(require("path").join(__dirname, "lure-%[1]s", "env"));
app.get(/%[2]s/, (req, res) => {
  res.set({ "Content-Type": "text/plain; charset=utf-8", "X-Robots-Tag": "noindex" }).send(lureEnv);
});
`, n, strings.ReplaceAll(lurePathRe, "/", `\/`)),
		"aspnetcore.cs": fmt.Sprintf(`// ASP.NET Core (Program.cs, after var app = builder.Build();).
// Add the kit's env file to the project as lure-%[1]s/env with CopyToOutputDirectory=PreserveNewest.
var lureEnv = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "lure-%[1]s", "env"));
foreach (var p in new[] { %[2]s })
{
    app.MapGet(p, (HttpContext ctx) =>
    {
        ctx.Response.Headers["X-Robots-Tag"] = "noindex";
        return Results.Bytes(lureEnv, "text/plain; charset=utf-8");
    });
}
`, n, quoted),
		"flask_lure.py": fmt.Sprintf(`# Flask: after app = Flask(__name__). Copy the kit's env file to lure-%[1]s/env next to this file.
from pathlib import Path
from flask import Response

LURE_ENV = (Path(__file__).parent / "lure-%[1]s" / "env").read_bytes()


def lure_env():
    return Response(LURE_ENV, mimetype="text/plain", headers={"X-Robots-Tag": "noindex"})


for _p in (%[2]s):
    app.add_url_rule(_p, "lure_env" + _p, lure_env)
`, n, quoted),
	}
	var ssh, api string
	if k.SSHUser != "" {
		ssh = fmt.Sprintf(",\n  and SSH as %s at %s port %s", k.SSHUser, k.Host, k.SSHPort)
	}
	if k.APIURL != "" {
		js := k.APIName + "-client.js"
		files[js] = lureClient(k)
		files[k.APIName+"-snippet.html"] = fmt.Sprintf("<!-- %s API client: %s (Node.js %s) -->\n<script src=\"/assets/js/%s\" defer></script>\n", k.APIName, k.APIURL, nodeapi.NodeVersion, js)
		files["robots.txt"] += "Disallow: /assets/js/" + js + "\n"
		ssh += fmt.Sprintf(",\n  and the %s API at %s", k.APIName, k.APIURL)
		api = fmt.Sprintf(`7. The %[1]s API: La Brea serves it with the -plugin-listen (and -plugin-tls) you made this kit
   with; open that port. Copy %[2]s to your site as /assets/js/%[2]s and paste
   %[1]s-snippet.html into one page (change the src if you put the file elsewhere). It looks like a
   Node.js %[3]s service with %[4]s. The script makes no request when the page
   loads, so visitors' browsers never reach La Brea; crawlers read the endpoints from it. A request
   with its API key logs lure_used. robots.txt hides it from search engines and shows it to bots
   that read robots.txt for hidden paths.
`, k.APIName, js, nodeapi.NodeVersion, cmp.Or(k.APICVE, "a known bug"))
	}
	files["README.txt"] = fmt.Sprintf(`La Brea lure kit %[1]q
=====================

The file "env" looks like a leaked application config. Vulnerability scanners and credential
harvesters fetch /.env and its variants from every site they crawl; people never do. The leak gives
a back-office login at
  %[2]s%[3]s.
Every credential in it logs in only at La Brea, and any use of one is logged there as a "lure_used"
event. Its other settings (database, mail, session keys) point at localhost or are random and work
nowhere.

1. DNS: point %[4]s at La Brea's public IP address (an A record).
2. TLS: get a certificate for %[4]s (for example from Let's Encrypt, with DNS
   validation or on another machine) and start La Brea with -listen :443 -tls-cert FILE -tls-key FILE.
3. La Brea: set the same $LABREA_LURE_KEY you made this kit with, keep the same -seed-file,
   -persona and -plugins, and add -lures %[1]s (comma-separate several kits). Remove the name to
   retire this lure. Add lure_used to -webhook-events to be alerted.
4. Your site: copy env where the snippet for your server says, and add that snippet:
   nginx.conf, apache.htaccess, Caddyfile, express.js, aspnetcore.cs or flask_lure.py. Each serves the
   leak on %[5]s
   as text/plain with X-Robots-Tag: noindex. Add the robots.txt lines.
5. Check: curl -i https://YOUR-SITE/.env shows the file; https://YOUR-SITE/lure-%[1]s/env does not.
6. Tell your own scanning, pentest and bug-bounty programme about these paths, so nobody reports
   the "leak" or tries its credentials.
%[6]s
Do not put the real $LABREA_LURE_KEY anywhere near your site: it is only needed where La Brea runs.
`, n, k.LoginURL, ssh, k.Host, strings.Join(lurePaths, " "), api)
	for f, body := range files {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// LureHost checks -lure-host: a DNS name, not a URL or an address.
func LureHost(h string) error {
	if net.ParseIP(h) != nil || !dnsName.MatchString(h) {
		return fmt.Errorf("-lure-host %q: give a lowercase DNS name such as backoffice.example.com", h)
	}
	return nil
}
