package core

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

// A kit's leaked file is one web framework's .env (lureStyles), written as one app's own file:
// which optional groups it has, their order, comment headers, quoting and blank lines vary by lure.
// The back-office, SSH and API part (kitLeak, kitAPI) varies in its names, comments and place in
// the file. The logins in it do not come from this file's random source: they come from
// LurePassword and the persona, so a kit made again with the same key and name logs in the same.

// envVar is one setting. A value that starts with rawValue is written as it is: the framework's own
// template quotes it so ("${APP_NAME}", a regex in single quotes).
type envVar struct{ k, v string }

const rawValue = "\x00"

// envGroup is a block of settings, with its comment lines before (note) and after (tail) it.
type envGroup struct {
	note, tail []string
	vars       []envVar
	gap        bool // a blank line before it
}

// envDoc is a leaked .env file: its framework's name and its groups.
type envDoc struct {
	style  string
	quote  byte // 0: in double quotes only where a value needs them; '"' or '\'': every value
	groups []envGroup
}

func (d *envDoc) String() string {
	var b strings.Builder
	for i, g := range d.groups {
		if i > 0 && g.gap {
			b.WriteString("\n")
		}
		for _, l := range g.note {
			b.WriteString(l + "\n")
		}
		for _, v := range g.vars {
			b.WriteString(v.k + "=" + d.value(v.v) + "\n")
		}
		for _, l := range g.tail {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// value is v as this file writes it. An empty value stays bare, as templates leave it.
func (d *envDoc) value(v string) string {
	switch {
	case strings.HasPrefix(v, rawValue):
		return v[len(rawValue):]
	case v == "":
		return ""
	case d.quote == '\'' && !strings.Contains(v, "'"):
		return "'" + v + "'"
	case d.quote != 0 || strings.Trim(v, alnum+".,_-:/@+=%") != "":
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	}
	return v
}

// lureGen is a kit file's random source and the app the file is for.
type lureGen struct {
	r                                   *rand.Rand
	app, dbUser, dbPass, dbName, dbHost string
	pg                                  bool                // PostgreSQL, else MySQL
	notes                               bool                // the file has comment headers
	head                                func(string) string // a header in the file's own form
}

func (g *lureGen) pick(opts ...string) string { return opts[g.r.IntN(len(opts))] }

// pct is true n times in 100.
func (g *lureGen) pct(n int) bool { return g.r.IntN(100) < n }

func (g *lureGen) from(alpha string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[g.r.IntN(len(alpha))]
	}
	return string(b)
}

func (g *lureGen) hex(n int) string { return g.from("0123456789abcdef", n) }

func (g *lureGen) b64(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.r.Uint32())
	}
	return base64.StdEncoding.EncodeToString(b)
}

// kv is names and values in turn; maybe is kv n times in 100; when is kv if ok.
func (g *lureGen) kv(kv ...string) []string { return kv }

func (g *lureGen) maybe(n int, kv ...string) []string {
	if g.pct(n) {
		return kv
	}
	return nil
}

func (g *lureGen) when(ok bool, kv ...string) []string {
	if ok {
		return kv
	}
	return nil
}

// group is a block of settings under a header picked from note's |-separated words, when the file
// has headers ("" for none).
func (g *lureGen) group(note string, kvs ...[]string) envGroup {
	var e envGroup
	if note != "" && g.notes && g.pct(85) {
		e.note = []string{g.head(g.pick(strings.Split(note, "|")...))}
	}
	for _, kv := range kvs {
		for i := 0; i+1 < len(kv); i += 2 {
			e.vars = append(e.vars, envVar{kv[i], kv[i+1]})
		}
	}
	return e
}

// headers sets whether the file has comment headers (n times in 100) and their form.
func (g *lureGen) headers(n int) {
	g.notes = g.pct(n)
	form := g.pick("# %s", "# %s", "## %s", "# --- %s ---", "# %s settings", "#### %s")
	cs := g.r.IntN(3)
	g.head = func(w string) string {
		switch cs {
		case 1:
			w = strings.ToLower(w)
		case 2:
			w = strings.ToUpper(w)
		}
		return fmt.Sprintf(form, w)
	}
}

func (g *lureGen) title() string { return strings.ToUpper(g.app[:1]) + g.app[1:] }

func (g *lureGen) dbPort() string {
	if g.pg {
		return "5432"
	}
	return "3306"
}

// dbURL is the app database's URL: scheme, the login, host and port, then the database name and query.
func (g *lureGen) dbURL(scheme, name, query string) string {
	return scheme + "://" + g.dbUser + ":" + g.dbPass + "@" + g.dbHost + ":" + g.dbPort() + "/" + name + query
}

// redisURL is a local Redis URL, with a database number n times in 100.
func (g *lureGen) redisURL(n int) string {
	u := "redis://" + g.pick("localhost", "127.0.0.1") + ":6379"
	if g.pct(n) {
		u += "/" + g.pick("0", "0", "1", "2")
	}
	return u
}

// lureStyle is one web framework's .env. build gives its groups, the framework's own first. quote
// weighs the quoting of values (none, double, single). notes is how many files in 100 have
// comment headers. tidy files have a blank line between all groups.
type lureStyle struct {
	name  string
	quote [3]int
	notes int
	tidy  bool
	build func(g *lureGen) []envGroup
}

var lureStyles = []lureStyle{
	{"laravel", [3]int{75, 20, 5}, 20, false, lureLaravel},
	{"express", [3]int{60, 30, 10}, 60, false, lureExpress},
	{"django", [3]int{70, 20, 10}, 50, false, lureDjango},
	{"rails", [3]int{75, 20, 5}, 35, false, lureRails},
	{"symfony", [3]int{85, 15, 0}, 0, true, lureSymfony},
	{"flask", [3]int{65, 25, 10}, 50, false, lureFlask},
	{"fastapi", [3]int{70, 25, 5}, 60, false, lureFastAPI},
	{"nextjs", [3]int{55, 40, 5}, 50, false, lureNext},
	{"bedrock", [3]int{5, 25, 70}, 30, true, lureBedrock},
	{"go", [3]int{65, 30, 5}, 50, false, lureGo},
}

// lureLaravel is a Laravel 10 or 11 app's .env, from the framework's .env.example.
func lureLaravel(g *lureGen) []envGroup {
	v11 := g.pct(55)
	conn := "mysql"
	if g.pg {
		conn = "pgsql"
	}
	gs := []envGroup{g.group("App|Application", g.kv("APP_NAME", g.pick(g.title(), g.title(), "Laravel"), "APP_ENV", "production", "APP_KEY", "base64:"+g.b64(32), "APP_DEBUG", "false"),
		g.when(v11, "APP_TIMEZONE", "UTC"), g.kv("APP_URL", g.pick("http://localhost", "https://localhost")))}
	if v11 {
		if g.pct(60) {
			gs = append(gs, g.group("Locale", g.kv("APP_LOCALE", "en", "APP_FALLBACK_LOCALE", "en", "APP_FAKER_LOCALE", g.pick("en_US", "en_GB"))))
		}
		if g.pct(50) {
			m := g.group("Maintenance", g.kv("APP_MAINTENANCE_DRIVER", g.pick("file", "database")))
			m.tail = []string{"# APP_MAINTENANCE_STORE=database"}
			gs = append(gs, m)
		}
		if g.pct(35) {
			gs = append(gs, g.group("", g.kv("BCRYPT_ROUNDS", "12")))
		}
	}
	gs = append(gs, g.group("Logging|Log", g.kv("LOG_CHANNEL", "stack"), g.when(v11, "LOG_STACK", "single"), g.maybe(60, "LOG_DEPRECATIONS_CHANNEL", "null"),
		g.kv("LOG_LEVEL", g.pick("error", "warning", "info", "debug"))),
		g.group("Database|DB", g.kv("DB_CONNECTION", conn, "DB_HOST", g.dbHost, "DB_PORT", g.dbPort(), "DB_DATABASE", g.dbName, "DB_USERNAME", g.dbUser, "DB_PASSWORD", g.dbPass)))
	if v11 {
		gs = append(gs, g.group("Session", g.kv("SESSION_DRIVER", g.pick("database", "file", "redis"), "SESSION_LIFETIME", "120", "SESSION_ENCRYPT", "false", "SESSION_PATH", "/", "SESSION_DOMAIN", "null")),
			g.group("Queue|Drivers", g.kv("BROADCAST_CONNECTION", "log", "FILESYSTEM_DISK", "local", "QUEUE_CONNECTION", g.pick("database", "redis", "sync"))),
			g.group("Cache", g.kv("CACHE_STORE", g.pick("database", "redis", "file")), g.maybe(50, "CACHE_PREFIX", "")))
	} else {
		gs = append(gs, g.group("Drivers|Cache and queue", g.kv("BROADCAST_DRIVER", "log", "CACHE_DRIVER", g.pick("file", "redis"), "FILESYSTEM_DISK", "local",
			"QUEUE_CONNECTION", g.pick("sync", "database", "redis"), "SESSION_DRIVER", g.pick("file", "database", "redis"), "SESSION_LIFETIME", "120")))
	}
	if g.pct(40) {
		gs = append(gs, g.group("", g.kv("MEMCACHED_HOST", "127.0.0.1")))
	}
	gs = append(gs, g.group("Redis", g.when(v11, "REDIS_CLIENT", "phpredis"), g.kv("REDIS_HOST", "127.0.0.1", "REDIS_PASSWORD", "null", "REDIS_PORT", "6379")),
		g.group("Mail", g.kv("MAIL_MAILER", g.pick("smtp", "smtp", "log")), g.when(v11, "MAIL_SCHEME", "null"), g.kv("MAIL_HOST", g.pick("127.0.0.1", "localhost", "mailpit"),
			"MAIL_PORT", g.pick("2525", "1025", "25", "587"), "MAIL_USERNAME", "null", "MAIL_PASSWORD", "null"), g.when(!v11, "MAIL_ENCRYPTION", "null"),
			g.kv("MAIL_FROM_ADDRESS", g.pick("hello@example.com", "noreply@example.com"), "MAIL_FROM_NAME", rawValue+`"${APP_NAME}"`)))
	if g.pct(45) {
		gs = append(gs, g.group("AWS|S3", g.kv("AWS_ACCESS_KEY_ID", "", "AWS_SECRET_ACCESS_KEY", "", "AWS_DEFAULT_REGION", "us-east-1", "AWS_BUCKET", "", "AWS_USE_PATH_STYLE_ENDPOINT", "false")))
	}
	pusher := !v11 && g.pct(40)
	if pusher {
		gs = append(gs, g.group("Pusher", g.kv("PUSHER_APP_ID", "", "PUSHER_APP_KEY", "", "PUSHER_APP_SECRET", "", "PUSHER_HOST", "", "PUSHER_PORT", "443", "PUSHER_SCHEME", "https", "PUSHER_APP_CLUSTER", "mt1")))
	}
	if g.pct(60) {
		gs = append(gs, g.group("Vite|Front end", g.kv("VITE_APP_NAME", rawValue+`"${APP_NAME}"`), g.when(pusher, "VITE_PUSHER_APP_KEY", rawValue+`"${PUSHER_APP_KEY}"`,
			"VITE_PUSHER_HOST", rawValue+`"${PUSHER_HOST}"`, "VITE_PUSHER_PORT", rawValue+`"${PUSHER_PORT}"`, "VITE_PUSHER_SCHEME", rawValue+`"${PUSHER_SCHEME}"`,
			"VITE_PUSHER_APP_CLUSTER", rawValue+`"${PUSHER_APP_CLUSTER}"`)))
	}
	return gs
}

// lureExpress is a Node.js (Express) app's .env, read with dotenv.
func lureExpress(g *lureGen) []envGroup {
	gs := []envGroup{g.group("Server|App", g.kv("NODE_ENV", "production", "PORT", g.pick("3000", "8080", "5000", "4000")), g.maybe(30, "HOST", "0.0.0.0"),
		g.maybe(60, "LOG_LEVEL", g.pick("info", "warn", "error")), g.maybe(20, "TRUST_PROXY", g.pick("1", "true")))}
	scheme := "mysql"
	if g.pg {
		scheme = g.pick("postgres", "postgresql")
	}
	switch db := g.r.IntN(3); {
	case db == 0:
		gs = append(gs, g.group("Database|DB", g.kv("DATABASE_URL", g.dbURL(scheme, g.dbName, ""))))
	case db == 2 && g.pg: // node-postgres reads these itself
		gs = append(gs, g.group("Postgres|Database", g.kv("PGHOST", g.dbHost, "PGPORT", "5432", "PGDATABASE", g.dbName, "PGUSER", g.dbUser, "PGPASSWORD", g.dbPass)))
	default:
		gs = append(gs, g.group("Database|DB", g.kv("DB_HOST", g.dbHost, "DB_PORT", g.dbPort(), "DB_NAME", g.dbName, "DB_USER", g.dbUser, g.pick("DB_PASSWORD", "DB_PASS"), g.dbPass)))
	}
	if g.pct(70) {
		if g.pct(60) {
			gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_URL", g.redisURL(30))))
		} else {
			gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_HOST", g.pick("127.0.0.1", "localhost"), "REDIS_PORT", "6379")))
		}
	}
	jwt := g.pct(75)
	gs = append(gs, g.group("Auth|Security|Secrets", g.maybe(70, "SESSION_SECRET", g.hex(64)), g.maybe(20, "COOKIE_SECRET", g.hex(32)),
		g.when(jwt, "JWT_SECRET", g.b64(32+16*g.r.IntN(2))), g.when(jwt && g.pct(80), "JWT_EXPIRES_IN", g.pick("1h", "12h", "7d", "15m"))))
	if g.pct(40) {
		gs = append(gs, g.group("CORS", g.kv("CORS_ORIGIN", g.pick("http://localhost:3000", "http://localhost:5173"))))
	}
	if g.pct(60) {
		gs = append(gs, g.group("Mail|SMTP|Email", g.kv("SMTP_HOST", g.pick("localhost", "127.0.0.1"), "SMTP_PORT", g.pick("25", "587", "1025")),
			g.maybe(40, "SMTP_USER", "", "SMTP_PASS", ""), g.kv(g.pick("MAIL_FROM", "SMTP_FROM", "EMAIL_FROM"), g.pick("no-reply@example.com", "noreply@example.com"))))
	}
	if g.pct(25) {
		gs = append(gs, g.group("Sentry|Monitoring", g.kv("SENTRY_DSN", "")))
	}
	return gs
}

// djangoKey is the alphabet of Django's get_random_secret_key less what needs escaping in a .env.
const djangoKey = "abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*(-_=+)"

// lureDjango is a Django app's .env, with django-environ's names or cookiecutter-django's.
func lureDjango(g *lureGen) []envGroup {
	cc := g.pct(45) // cookiecutter-django, which supports PostgreSQL only
	if cc {
		g.pg = true
	}
	p := ""
	if cc || g.pct(30) {
		p = "DJANGO_"
	}
	mod := g.app + ".settings." + g.pick("production", "prod")
	if cc {
		mod = "config.settings.production"
	}
	gs := []envGroup{g.group("Django|General", g.maybe(70, "DJANGO_SETTINGS_MODULE", mod), g.kv(p+"SECRET_KEY", g.from(djangoKey, 50),
		p+"DEBUG", g.pick("False", "false", "0"), p+"ALLOWED_HOSTS", g.pick("localhost,127.0.0.1", "127.0.0.1,localhost", "localhost")),
		g.when(cc, "DJANGO_ADMIN_URL", g.from("abcdefghijklmnopqrstuvwxyz0123456789", 24)+"/"), g.when(cc && g.pct(70), "DJANGO_SECURE_SSL_REDIRECT", "False"))}
	if cc && g.pct(60) {
		gs = append(gs, g.group("PostgreSQL|Database", g.kv("POSTGRES_HOST", g.dbHost, "POSTGRES_PORT", "5432", "POSTGRES_DB", g.dbName, "POSTGRES_USER", g.dbUser, "POSTGRES_PASSWORD", g.dbPass),
			g.maybe(50, "CONN_MAX_AGE", "60")))
	} else {
		scheme := "mysql"
		if g.pg {
			scheme = g.pick("postgres", "postgresql", "psql")
		}
		gs = append(gs, g.group("Database|DB", g.kv("DATABASE_URL", g.dbURL(scheme, g.dbName, "")), g.when(cc && g.pct(50), "CONN_MAX_AGE", "60")))
	}
	if g.pct(60) {
		gs = append(gs, g.group("Redis|Celery|Cache", g.kv("REDIS_URL", g.redisURL(80)), g.maybe(50, "CELERY_BROKER_URL", g.redisURL(80)), g.maybe(25, "CELERY_RESULT_BACKEND", g.redisURL(80))))
	}
	switch {
	case cc:
		gs = append(gs, g.group("Email|Mail", g.kv("DJANGO_SERVER_EMAIL", ""), g.maybe(60, "MAILGUN_API_KEY", "", "MAILGUN_DOMAIN", "")))
	case g.pct(35):
		gs = append(gs, g.group("Email", g.kv("EMAIL_URL", "smtp://localhost:"+g.pick("25", "1025", "587")), g.maybe(60, "DEFAULT_FROM_EMAIL", g.pick("webmaster@localhost", "noreply@example.com"))))
	default:
		gs = append(gs, g.group("Email|Mail", g.kv("EMAIL_HOST", g.pick("localhost", "127.0.0.1"), "EMAIL_PORT", g.pick("25", "587", "1025")), g.maybe(40, "EMAIL_HOST_USER", "", "EMAIL_HOST_PASSWORD", ""),
			g.maybe(60, "EMAIL_USE_TLS", g.pick("False", "True")), g.kv("DEFAULT_FROM_EMAIL", g.pick("webmaster@localhost", "noreply@example.com")), g.maybe(30, "SERVER_EMAIL", "root@localhost")))
	}
	if g.pct(30) {
		gs = append(gs, g.group("Sentry", g.kv("SENTRY_DSN", "")))
	}
	if g.pct(35) {
		gs = append(gs, g.group("Gunicorn|Server|Logging", g.maybe(70, "WEB_CONCURRENCY", g.pick("2", "4")), g.maybe(60, "DJANGO_LOG_LEVEL", g.pick("INFO", "WARNING"))))
	}
	return gs
}

// lureRails is a Ruby on Rails app's .env, read with dotenv-rails.
func lureRails(g *lureGen) []envGroup {
	gs := []envGroup{g.group("Rails|App", g.kv("RAILS_ENV", "production"), g.maybe(40, "RACK_ENV", "production"))}
	keys := g.r.IntN(3) // SECRET_KEY_BASE, RAILS_MASTER_KEY or both
	gs = append(gs, g.group("Secrets|Credentials", g.when(keys != 1, "SECRET_KEY_BASE", g.hex(128)), g.when(keys != 0, "RAILS_MASTER_KEY", g.hex(32))))
	scheme := "mysql2"
	if g.pg {
		scheme = g.pick("postgres", "postgresql")
	}
	gs = append(gs, g.group("Database|DB", g.kv("DATABASE_URL", g.dbURL(scheme, g.pick(g.app+"_production", g.dbName), ""))))
	if g.pct(70) {
		gs = append(gs, g.group("Puma", g.kv("RAILS_MAX_THREADS", g.pick("5", "5", "3")), g.maybe(20, "RAILS_MIN_THREADS", "5"), g.maybe(70, "WEB_CONCURRENCY", g.pick("2", "4")),
			g.maybe(50, "PORT", "3000")))
	}
	if g.pct(70) {
		gs = append(gs, g.group("Logging|Logs", g.maybe(70, "RAILS_LOG_TO_STDOUT", g.pick("true", "enabled", "1")), g.maybe(50, "RAILS_SERVE_STATIC_FILES", g.pick("true", "enabled")),
			g.kv("RAILS_LOG_LEVEL", g.pick("info", "warn"))))
	}
	if g.pct(60) {
		gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_URL", g.redisURL(80))))
	}
	if g.pct(25) {
		gs = append(gs, g.group("Jobs|Solid Queue", g.kv("SOLID_QUEUE_IN_PUMA", "true", "JOB_CONCURRENCY", g.pick("1", "2"))))
	}
	if g.pct(20) {
		gs = append(gs, g.group("", g.kv("MALLOC_ARENA_MAX", "2")))
	}
	return gs
}

// symfonyHead is the comment that Symfony's framework-bundle recipe puts at the top of .env.
var symfonyHead = []string{
	"# In all environments, the following files are loaded if they exist,",
	"# the latter taking precedence over the former:",
	"#",
	"#  * .env                contains default values for the environment variables needed by the app",
	"#  * .env.local          uncommitted file with local overrides",
	"#  * .env.$APP_ENV       committed environment-specific defaults",
	"#  * .env.$APP_ENV.local uncommitted environment-specific overrides",
	"#",
	"# Real environment variables win over .env files.",
	"#",
	"# DO NOT DEFINE PRODUCTION SECRETS IN THIS FILE NOR IN ANY OTHER COMMITTED FILES.",
	"# https://symfony.com/doc/current/configuration/secrets.html",
	"#",
	`# Run "composer dump-env prod" to compile .env files for production use (requires symfony/flex >=1.2).`,
	"# https://symfony.com/doc/current/best_practices.html#use-environment-variables-for-infrastructure-configuration",
	"",
}

// lureSymfony is a Symfony app's .env, each package's settings in its recipe's markers.
func lureSymfony(g *lureGen) []envGroup {
	marks := g.pct(85)
	pkg := func(name string, e envGroup) envGroup {
		if marks {
			e.note = append([]string{"###> " + name + " ###"}, e.note...)
			e.tail = append(e.tail, "###< "+name+" ###")
		}
		return e
	}
	fw := pkg("symfony/framework-bundle", g.group("", g.kv("APP_ENV", "prod", "APP_SECRET", g.hex(32))))
	if g.pct(40) {
		fw.note = append(slices.Clone(symfonyHead), fw.note...)
	}
	dsn := g.dbURL("postgresql", g.dbName, "?serverVersion="+g.pick("16", "15", "14")+"&charset=utf8")
	if !g.pg {
		dsn = g.dbURL("mysql", g.dbName, "?serverVersion="+g.pick("8.0.32", "8.0", "10.11.2-MariaDB")+"&charset=utf8mb4")
	}
	doc := g.group("", g.kv("DATABASE_URL", dsn))
	if g.pct(50) {
		doc.note = []string{"# Format described at https://www.doctrine-project.org/projects/doctrine-dbal/en/latest/reference/configuration.html#connecting-using-a-url",
			"# IMPORTANT: You MUST configure your server version, either here or in config/packages/doctrine.yaml", "#",
			`# DATABASE_URL="sqlite:///%kernel.project_dir%/var/data.db"`}
	}
	gs := []envGroup{fw, pkg("doctrine/doctrine-bundle", doc)}
	if g.pct(60) {
		m := g.group("", g.kv("MESSENGER_TRANSPORT_DSN", g.pick("doctrine://default?auto_setup=0", "doctrine://default?auto_setup=0", "redis://localhost:6379/messages")))
		if g.pct(50) {
			m.note = []string{"# Choose one of the transports below", "# MESSENGER_TRANSPORT_DSN=amqp://guest:guest@localhost:5672/%2f/messages", "# MESSENGER_TRANSPORT_DSN=redis://localhost:6379/messages"}
		}
		gs = append(gs, pkg("symfony/messenger", m))
	}
	if g.pct(70) {
		gs = append(gs, pkg("symfony/mailer", g.group("", g.kv("MAILER_DSN", g.pick("null://null", "smtp://localhost:25", "smtp://localhost:1025")))))
	}
	if g.pct(40) {
		gs = append(gs, pkg("nelmio/cors-bundle", g.group("", g.kv("CORS_ALLOW_ORIGIN", rawValue+`'^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$'`))))
	}
	if g.pct(35) {
		gs = append(gs, pkg("lexik/jwt-authentication-bundle", g.group("", g.kv("JWT_SECRET_KEY", "%kernel.project_dir%/config/jwt/private.pem",
			"JWT_PUBLIC_KEY", "%kernel.project_dir%/config/jwt/public.pem", "JWT_PASSPHRASE", g.hex(32)))))
	}
	if g.pct(25) {
		gs = append(gs, pkg("symfony/lock", g.group("", g.kv("LOCK_DSN", "flock"))))
	}
	if g.pct(25) {
		gs = append(gs, pkg("snc/redis-bundle", g.group("", g.kv("REDIS_URL", g.pick("redis://localhost", "redis://127.0.0.1:6379")))))
	}
	return gs
}

// lureFlask is a Flask app's .env, read with python-dotenv.
func lureFlask(g *lureGen) []envGroup {
	debug := g.kv("FLASK_DEBUG", g.pick("0", "False"))
	if g.pct(30) {
		debug = g.kv("FLASK_ENV", "production") // before Flask 2.3
	}
	gs := []envGroup{g.group("Flask|App", g.kv("FLASK_APP", g.pick("app.py", "wsgi.py", "run.py", g.app)), debug, g.kv("SECRET_KEY", g.hex(32*(1+g.r.IntN(2)))),
		g.maybe(25, "FLASK_RUN_PORT", "5000"))}
	scheme := g.pick("mysql+pymysql", "mysql")
	if g.pg {
		scheme = g.pick("postgresql", "postgresql+psycopg2")
	}
	gs = append(gs, g.group("Database|SQLAlchemy", g.kv(g.pick("DATABASE_URL", "SQLALCHEMY_DATABASE_URI"), g.dbURL(scheme, g.dbName, "")), g.maybe(25, "SQLALCHEMY_TRACK_MODIFICATIONS", "False")))
	if g.pct(55) {
		gs = append(gs, g.group("Mail|Flask-Mail", g.kv("MAIL_SERVER", g.pick("localhost", "127.0.0.1"), "MAIL_PORT", g.pick("25", "587")), g.maybe(70, "MAIL_USE_TLS", g.pick("False", "True")),
			g.maybe(40, "MAIL_USERNAME", "", "MAIL_PASSWORD", ""), g.kv("MAIL_DEFAULT_SENDER", g.pick("noreply@example.com", "no-reply@example.com"))))
	}
	if g.pct(45) {
		gs = append(gs, g.group("Redis|Celery", g.kv("REDIS_URL", g.redisURL(60)), g.maybe(60, "CELERY_BROKER_URL", g.redisURL(90))))
	}
	if g.pct(25) {
		gs = append(gs, g.group("Gunicorn", g.kv("GUNICORN_CMD_ARGS", "--workers="+g.pick("2", "3", "4")+" --bind=127.0.0.1:8000")))
	}
	if g.pct(20) {
		gs = append(gs, g.group("Sentry", g.kv("SENTRY_DSN", "")))
	}
	return gs
}

// lureFastAPI is a FastAPI app's .env with the names of the full-stack FastAPI template's settings.
func lureFastAPI(g *lureGen) []envGroup {
	g.pg = true
	gs := []envGroup{g.group("Backend|App", g.maybe(50, "DOMAIN", "localhost"), g.maybe(40, "FRONTEND_HOST", "http://localhost:5173"),
		g.kv("ENVIRONMENT", "production", "PROJECT_NAME", g.pick(g.title()+" API", g.app+"-api", g.title())),
		g.maybe(50, "BACKEND_CORS_ORIGINS", "http://localhost,http://localhost:5173"))}
	gs = append(gs, g.group("Security|Auth", g.kv("SECRET_KEY", g.b64url(32)), g.maybe(50, "ACCESS_TOKEN_EXPIRE_MINUTES", g.pick("60", "30", "11520"))))
	gs = append(gs, g.group("Postgres|Database", g.kv("POSTGRES_SERVER", g.dbHost, "POSTGRES_PORT", "5432", "POSTGRES_DB", g.dbName, "POSTGRES_USER", g.pick(g.dbUser, "postgres"), "POSTGRES_PASSWORD", g.dbPass)))
	if g.pct(50) {
		gs = append(gs, g.group("Emails|SMTP", g.kv("SMTP_HOST", "", "SMTP_USER", "", "SMTP_PASSWORD", "", "EMAILS_FROM_EMAIL", g.pick("info@example.com", "noreply@example.com"),
			"SMTP_TLS", "True", "SMTP_SSL", "False", "SMTP_PORT", "587")))
	}
	if g.pct(40) {
		gs = append(gs, g.group("Sentry", g.kv("SENTRY_DSN", "")))
	}
	if g.pct(30) {
		gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_URL", g.redisURL(60))))
	}
	return gs
}

// b64url is n random bytes in URL-safe base64 without padding, as Python's secrets.token_urlsafe gives.
func (g *lureGen) b64url(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.r.Uint32())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// prismaHead is the comment that prisma init writes above DATABASE_URL.
var prismaHead = []string{
	"# Environment variables declared in this file are automatically made available to Prisma.",
	"# See the documentation for more detail: https://pris.ly/d/prisma-schema#accessing-environment-variables-from-the-schema",
	"",
	"# Prisma supports the native connection string format for PostgreSQL, MySQL, SQLite, SQL Server, MongoDB and CockroachDB.",
	"# See the documentation for all the connection string options: https://pris.ly/d/connection-strings",
	"",
}

// lureNext is a Next.js app's .env with Prisma and NextAuth (Auth.js).
func lureNext(g *lureGen) []envGroup {
	url := g.dbURL("mysql", g.dbName, "")
	if g.pg {
		url = g.dbURL("postgresql", g.dbName, "?schema=public")
	}
	db := g.group("Database|Prisma", g.kv("DATABASE_URL", url), g.maybe(20, "DIRECT_URL", url))
	if g.pct(55) {
		db.note = slices.Clone(prismaHead)
	}
	gs := []envGroup{db}
	if g.pct(80) {
		if g.pct(45) { // Auth.js v5
			gs = append(gs, g.group("Auth|Auth.js", g.kv("AUTH_SECRET", g.b64(32)), g.maybe(50, "AUTH_TRUST_HOST", "true"), g.maybe(30, "AUTH_URL", "http://localhost:3000")))
		} else {
			gs = append(gs, g.group("NextAuth|Auth", g.kv("NEXTAUTH_URL", "http://localhost:3000", "NEXTAUTH_SECRET", g.b64(32))))
		}
	}
	if g.pct(60) {
		gs = append(gs, g.group("Public|App", g.kv(g.pick("NEXT_PUBLIC_APP_URL", "NEXT_PUBLIC_SITE_URL"), "http://localhost:3000"), g.maybe(30, "NEXT_TELEMETRY_DISABLED", "1")))
	}
	if g.pct(35) {
		gs = append(gs, g.group("Email|Mail", g.kv("EMAIL_SERVER_HOST", "localhost", "EMAIL_SERVER_PORT", g.pick("587", "25"), "EMAIL_SERVER_USER", "", "EMAIL_SERVER_PASSWORD", "",
			"EMAIL_FROM", g.pick("noreply@example.com", "no-reply@example.com"))))
	}
	if g.pct(25) {
		gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_URL", g.redisURL(30))))
	}
	return gs
}

// bedrockSalt is the alphabet of WordPress salts less quotes, $, backslash and space.
const bedrockSalt = alnum + "!#%()*+,-./:;<=>?@[]^_{|}~"

// lureBedrock is a WordPress (Roots Bedrock) site's .env, from Bedrock's .env.example.
func lureBedrock(g *lureGen) []envGroup {
	g.pg = false
	gs := []envGroup{g.group("Database|DB", g.kv("DB_NAME", g.dbName, "DB_USER", g.dbUser, "DB_PASSWORD", g.dbPass), g.maybe(50, "DB_HOST", g.dbHost),
		g.maybe(35, "DB_PREFIX", g.pick("wp_", "wp_"+g.from("abcdefghijklmnopqrstuvwxyz0123456789", 4)+"_")))}
	if g.pct(35) { // the template's note, left in
		gs = append(gs, envGroup{note: []string{"# Optionally, you can use a data source name (DSN)",
			"# When using a DSN, you can remove the DB_NAME, DB_USER, DB_PASSWORD, and DB_HOST variables",
			"# DATABASE_URL='mysql://database_user:database_password@database_host:database_port/database_name'"}})
	}
	wp := g.group("WordPress|Site", g.kv("WP_ENV", "production", "WP_HOME", g.pick("http://localhost", "http://example.com", "https://example.com"), "WP_SITEURL", rawValue+`"${WP_HOME}/wp"`),
		g.maybe(25, "DISABLE_WP_CRON", "true"))
	gs = append(gs, wp)
	if g.pct(25) {
		gs = append(gs, envGroup{note: []string{"# Specify optional debug.log path", "# WP_DEBUG_LOG='/path/to/debug.log'"}})
	}
	salts := envGroup{}
	if g.pct(70) {
		salts.note = []string{"# Generate your keys here: https://roots.io/salts.html"}
	}
	for _, k := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
		salts.vars = append(salts.vars, envVar{k, g.from(bedrockSalt, 64)})
	}
	return append(gs, salts)
}

// lureGo is a Go service's .env (Gin, pgx or go-sql-driver, go-redis, OpenTelemetry).
func lureGo(g *lureGen) []envGroup {
	addr := g.pick("PORT", "HTTP_ADDR", "LISTEN_ADDR")
	port := g.pick("8080", "8080", "8000", "3000")
	val := map[string]string{"PORT": port, "HTTP_ADDR": ":" + port, "LISTEN_ADDR": "0.0.0.0:" + port}[addr]
	gs := []envGroup{g.group("Service|Server|App", g.kv("APP_ENV", g.pick("production", "prod")), g.maybe(50, "GIN_MODE", "release"), g.kv(addr, val),
		g.kv("LOG_LEVEL", g.pick("info", "warn", "debug")), g.maybe(50, "LOG_FORMAT", g.pick("json", "text")))}
	db := g.kv("DATABASE_URL", g.dbURL(g.pick("postgres", "postgresql"), g.dbName, "?sslmode=disable"))
	if !g.pg { // go-sql-driver/mysql's DSN
		db = g.kv(g.pick("DB_DSN", "MYSQL_DSN", "DATABASE_DSN"), g.dbUser+":"+g.dbPass+"@tcp("+g.dbHost+":3306)/"+g.dbName+"?parseTime=true")
	}
	gs = append(gs, g.group("Database|DB", db, g.maybe(35, "DB_MAX_OPEN_CONNS", "25", "DB_MAX_IDLE_CONNS", g.pick("5", "10"))))
	if g.pct(60) {
		gs = append(gs, g.group("Redis|Cache", g.kv("REDIS_ADDR", g.pick("localhost:6379", "127.0.0.1:6379")), g.maybe(40, "REDIS_PASSWORD", ""), g.maybe(40, "REDIS_DB", "0")))
	}
	if g.pct(60) {
		gs = append(gs, g.group("Auth|JWT", g.kv("JWT_SECRET", g.b64(32)), g.maybe(40, "TOKEN_TTL", g.pick("24h", "1h", "15m"))))
	}
	if g.pct(35) {
		gs = append(gs, g.group("OpenTelemetry|Tracing", g.kv("OTEL_SERVICE_NAME", g.pick(g.app+"-api", g.app), "OTEL_EXPORTER_OTLP_ENDPOINT", g.pick("http://localhost:4317", "http://localhost:4318"))))
	}
	if g.pct(25) {
		gs = append(gs, g.group("Runtime|Go runtime", g.kv("GOMEMLIMIT", g.pick("512MiB", "1GiB"), "GOMAXPROCS", g.pick("2", "4"))))
	}
	return gs
}

// lureDoc is lure k's leaked file: one framework's settings, all useless (local services, random
// keys for nothing, the framework's own placeholder addresses), with the back-office part at a
// place among them.
func (p *Persona) lureDoc(key []byte, k *LureKit) *envDoc {
	g := &lureGen{r: lureRand(key, k.Name, "env")}
	r := g.r
	g.app = g.pick("shop", "store", "checkout", "orders", "billing", "portal", "booking", "invoicing", "subscriptions", "merchant", "storefront", "payments")
	g.dbUser = g.pick(g.app, g.app+"_app", "app", "web", g.app+"_rw", g.app+"_user")
	g.dbPass = g.from(alnum, 16+4*r.IntN(3)) // pwgen -s: nothing to escape in a URL
	g.dbName = g.pick(g.app, g.app, g.app+"_prod", g.app+"_production", "app")
	g.dbHost = g.pick("127.0.0.1", "localhost")
	g.pg = r.IntN(3) > 0
	st := lureStyles[r.IntN(len(lureStyles))]
	d := &envDoc{style: st.name, quote: [3]byte{0, '"', '\''}[weighted(r, st.quote[:])]}
	g.headers(st.notes)
	gs := st.build(g)
	for range r.IntN(3) { // hand edits: two neighbouring groups after the framework's own change places
		if len(gs) > 2 {
			if i := 1 + r.IntN(len(gs)-2); !envRefers(gs[i+1], gs[i]) { // a value that names a setting stays after it
				gs[i], gs[i+1] = gs[i+1], gs[i]
			}
		}
	}
	blank := r.IntN(10) // 0: no blank lines, 1-2: most groups apart, else all
	gap := func() bool { return st.tidy || blank >= 3 || blank > 0 && r.IntN(4) > 0 }
	for i := range gs {
		gs[i].gap = gap()
	}
	leak, pfx := p.kitLeak(g, k)
	for i := range leak {
		leak[i].gap = gap()
	}
	at := len(gs) // last 2 times in 5, else after any group
	if r.IntN(5) >= 2 {
		at = 1 + r.IntN(len(gs))
	}
	gs = slices.Insert(gs, at, leak...)
	if k.APIURL != "" { // last, so a kit made before keeps its other values
		api := p.kitAPI(g, k, pfx)
		api.gap = gap()
		end := at + len(leak) // right after the back office, last, or between any two other groups
		where := len(gs)
		switch n := r.IntN(10); {
		case n < 4:
			where = end
		case n >= 7:
			if where = 1 + r.IntN(len(gs)); where > at && where < end {
				where = end
			}
		}
		gs = slices.Insert(gs, where, api)
	}
	d.groups = gs
	return d
}

// envRefers tells if a value in g names a setting of h as ${NAME}: phpdotenv and the other
// loaders expand only settings already read.
func envRefers(g, h envGroup) bool {
	for _, v := range g.vars {
		for _, w := range h.vars {
			if strings.Contains(v.v, "${"+w.k+"}") {
				return true
			}
		}
	}
	return false
}

// weighted is an index of w drawn by its weights.
func weighted(r *rand.Rand, w []int) int {
	n := 0
	for _, x := range w {
		n += x
	}
	v := r.IntN(n)
	for i, x := range w {
		if v < x {
			return i
		}
		v -= x
	}
	return len(w) - 1
}

// envName joins the non-empty parts of a setting's name with _.
func envName(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "_")
}

// envWord is s as a part of a setting's name.
func envWord(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(s))
}

// leakNames are the company's names an integration's settings start with: its domain's first
// label (twice: the most common), its brand and its initials.
func (p *Persona) leakNames() (prefixes []string, brand string) {
	label, _, _ := strings.Cut(p.world.Domain, ".")
	prefixes = []string{envWord(label), envWord(label)}
	var ini string
	switch {
	case p.gen != nil:
		brand, ini = p.gen.Brand, p.gen.Initials
	case p.Identity != nil:
		brand, ini = p.Identity.Brand, p.Identity.Initials
	}
	if brand != "" && !strings.EqualFold(brand, label) {
		prefixes = append(prefixes, envWord(brand))
	}
	if ini != "" {
		prefixes = append(prefixes, envWord(ini))
	}
	if brand == "" {
		brand = label
	}
	return prefixes, brand
}

// kitLeak is the back-office login and, when k has one, the SSH login, as an app's settings for an
// integration: named after the company (its domain, brand or initials), a role and the field
// words, in one of a few orders, with or without a comment. pfx is the company part it took.
func (p *Persona) kitLeak(g *lureGen, k *LureKit) (gs []envGroup, pfx string) {
	prefixes, brand := p.leakNames()
	pfx = g.pick(prefixes...)
	role := g.pick("BACKOFFICE", "BACKOFFICE", "BACK_OFFICE", "PORTAL", "ADMIN", "MERCHANT", "REPORTS", "REPORTING", "DASHBOARD", "PARTNER", "CONSOLE", "FINANCE")
	switch n := g.r.IntN(100); {
	case n < 15:
		role = "" // ACME_URL, ACME_USERNAME
	case n < 30:
		pfx = "" // BACKOFFICE_URL
	}
	base := envName(pfx, role)
	user := g.pick("USER", "USERNAME", "USERNAME", "LOGIN")
	pass := g.pick("PASSWORD", "PASSWORD", "PASSWORD", "PASS", "PWD", "SECRET")
	bo := []envVar{{envName(base, g.pick("URL", "URL", "URL", "BASE_URL", "BASE_URL", "ENDPOINT", "HOST")), k.LoginURL}, {envName(base, user), k.User}, {envName(base, pass), k.Pass}}
	if g.pct(35) { // the URL after the login
		bo = append(bo[1:], bo[0])
	}
	e := envGroup{vars: bo}
	if g.pct(70) {
		e.note = []string{g.pick("# settlement reports (service account, do not rotate without finance)", "# payments back office - reporting integration",
			"# back office API user for nightly reconciliation", "# "+brand+" back office (reporting user)", "# reconciliation job",
			"# finance reports export - service account", "# nightly report pull from the merchant portal", "# portal service account (ops)",
			"# reporting integration - ask finance before changing", "# "+strings.ToLower(brand)+" portal", "# back office",
			"# service account for the settlement sync", "## "+brand, "# "+brand+" - reports user")}
	}
	if k.SSHUser == "" {
		return []envGroup{e}, pfx
	}
	// SSH, not SFTP: see the shortcut in envLeak.
	sp := g.pick(base, pfx, pfx, "")
	if g.pct(30) {
		user = g.pick("USER", "USERNAME", "LOGIN")
	}
	if g.pct(30) || pass == "SECRET" {
		pass = g.pick("PASSWORD", "PASS", "PWD")
	}
	host := []envVar{{envName(sp, "SSH", g.pick("HOST", "HOST", "HOSTNAME", "SERVER")), k.Host}}
	login := []envVar{{envName(sp, "SSH", user), k.SSHUser}, {envName(sp, "SSH", pass), k.SSHPass}}
	var port []envVar
	if k.SSHPort != "22" || g.pct(75) {
		port = []envVar{{envName(sp, "SSH_PORT"), k.SSHPort}}
	}
	var ssh []envVar
	switch g.r.IntN(5) {
	case 0: // the login first
		ssh = slices.Concat(login, host, port)
	case 1: // the port last
		ssh = slices.Concat(host, login, port)
	default:
		ssh = slices.Concat(host, port, login)
	}
	if g.pct(50) {
		e.vars = append(e.vars, ssh...)
		return []envGroup{e}, pfx
	}
	s := envGroup{vars: ssh}
	if g.pct(50) {
		s.note = []string{g.pick("# ssh", "# SSH (reports host)", "# shell access for the export job", "# settlement drop host", "# server access (ops)", "# jump host")}
	}
	return []envGroup{e, s}, pfx
}

// kitAPI is a node service's URL and its API key, named after the service, with the company part
// pfx or without it.
func (p *Persona) kitAPI(g *lureGen, k *LureKit, pfx string) envGroup {
	svc := strings.TrimSuffix(envWord(k.APIName), "_API")
	base := g.pick(envName(pfx, svc, "API"), envName(svc, "API"), envName(pfx, svc), envName(svc, "SERVICE"), envName(pfx, svc, "API"))
	key := g.pick("KEY", "KEY", "TOKEN")
	if !strings.HasSuffix(base, "_API") {
		key = "API_" + key
	}
	vars := []envVar{{envName(base, g.pick("URL", "URL", "BASE_URL", "ENDPOINT")), k.APIURL}, {envName(base, key), k.APIKey}}
	if g.pct(20) {
		vars[0], vars[1] = vars[1], vars[0]
	}
	e := envGroup{vars: vars}
	if g.pct(75) {
		e.note = []string{g.pick("# "+k.APIName+" API (internal)", "# "+k.APIName+" service - node, VPN only", "# "+k.APIName+" API key for the nightly jobs",
			"# "+k.APIName+" service", "# internal "+k.APIName+" API (do not expose)")}
	}
	return e
}
