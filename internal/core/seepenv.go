package core

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"maps"
	"math/rand/v2"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The seep listener's content beyond the core miss (docs/node-lure-design.md, sections 7 and 8):
// the credential sink every site has, and the bait files of a bait site.

// seepUserFields and seepPassFields are the field names, in lower case, that make a seep POST a
// logon: one of each, at the top of a JSON object, one object down, or in a form. The health check
// gives the app the same lists. The first user field in the list that a body has is the user that
// cred_tried logs: email comes before login, because many forms name the submit button "login";
// log (WordPress) and name (Drupal) come last.
var (
	seepUserFields = []string{"username", "user", "user_name", "userid", "user_id", "email", "e-mail", "mail", "login", "login_id", "loginid",
		"account", "uid", "usr", "identifier", "log", "name"}
	seepPassFields = []string{"password", "passwd", "pass", "pwd", "pw", "passphrase", "user_password", "userpassword"}
)

// seepSinkMax is the most a sink reads of a POST body; a longer one is the core miss.
const seepSinkMax = 64 << 10

// seepSinkPlugin is the core's record for the sink: it shows a refused logon (stage 1).
var seepSinkPlugin = &Plugin{Name: "core", StageMap: map[string]int{"seep.sink.fail": 1}, Attack: map[string][]string{"seep.sink.fail": {"T1110.001"}}}

// seepSink is the built-in json-login module that answers every sink: its trigger with the
// outcome fail is seep.sink.fail.
var seepSink = &Module{Name: "seep-sink", Trigger: "seep.sink", Match: Match{Listener: "seep", Methods: []string{"POST"}},
	Respond: Respond{Kind: "json-login"}, plugin: seepSinkPlugin}

// coreMiss is the reply of an own-address listener to a request no module serves: a plain 404
// whose body handle reads for telemetry.
func coreMiss() *Response {
	return &Response{Status: 404, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, Body: []byte("404 page not found\n"), unmatched: true}
}

// seepSinkReply is the sink's 401 body.
var seepSinkReply = []byte(`{"error":"Invalid username or password"}` + "\n")

// seepSink answers a seep POST that no module matched and whose body (JSON or a form, at most
// seepSinkMax) has a user field and a password field: it logs cred_tried with the password in
// clear and replies 401. For any other request it puts the body back for the core miss to log and
// returns nil.
func (s *Server) seepSink(a *Adversary, r *http.Request) *Response {
	if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 || r.ContentLength > seepSinkMax ||
		strings.Contains(strings.ToLower(r.Header.Get("Expect")), "100-continue") {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, seepSinkMax+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
	if err != nil || len(b) > seepSinkMax {
		return nil
	}
	user, pass, ok := seepCreds(r.Header.Get("Content-Type"), b)
	if !ok {
		return nil
	}
	s.Tel.Log("cred_tried", credEvent(s.T.Root(a).ID, "seep", user, pass, false))
	return &Response{Status: http.StatusUnauthorized, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body: seepSinkReply, trigger: seepSink.trigger("fail"), mod: seepSink}
}

// seepCreds finds a logon's user and password in a POST body of content type ctype: a JSON object,
// or a form. ok is false when the body does not parse or lacks either field. The package's dry-run
// check (credentialShaped in clients/node/seep/src/body.js) uses the same rules; both read
// testdata/seep-creds-vectors.json.
func seepCreds(ctype string, b []byte) (user, pass string, ok bool) {
	mt, _, _ := mime.ParseMediaType(ctype)
	obj := len(bytes.TrimSpace(b)) > 0 && bytes.TrimSpace(b)[0] == '{'
	fields := map[string]string{} // lower-case name -> the first value under it
	switch {
	case mt == "application/json" || strings.HasSuffix(mt, "+json") || obj && (mt == "" || mt == "text/plain"):
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		var top map[string]any
		if !obj || d.Decode(&top) != nil {
			return "", "", false
		}
		var nested []map[string]any
		for _, k := range slices.Sorted(maps.Keys(top)) {
			if o, isObj := top[k].(map[string]any); isObj {
				nested = append(nested, o)
			} else {
				seepField(fields, k, top[k])
			}
		}
		for _, o := range nested {
			for _, k := range slices.Sorted(maps.Keys(o)) {
				seepField(fields, k, o[k])
			}
		}
	case mt == "application/x-www-form-urlencoded" || mt == "":
		q := seepForm(string(b))
		for _, k := range slices.Sorted(maps.Keys(q)) {
			name := k
			if i := strings.LastIndexByte(strings.TrimSuffix(k, "]"), '['); i >= 0 && strings.HasSuffix(k, "]") { // user[email] is email
				name = strings.TrimSuffix(k, "]")[i+1:]
			}
			seepField(fields, name, q[k])
		}
	default:
		return "", "", false
	}
	first := func(names []string) (string, bool) {
		for _, n := range names {
			if v, ok := fields[n]; ok {
				return v, true
			}
		}
		return "", false
	}
	user, uok := first(seepUserFields)
	pass, pok := first(seepPassFields)
	return user, pass, uok && pok
}

// seepForm reads a urlencoded body as body parsers (qs) do, and not as strictly as url.ParseQuery:
// pairs split on "&" only (a raw ";" stays in the value), "+" is a space, and a part with a bad "%"
// escape is not decoded. Each name keeps its first value.
func seepForm(s string) map[string]string {
	unesc := func(x string) string {
		if u, err := url.QueryUnescape(x); err == nil {
			return u
		}
		return strings.ReplaceAll(x, "+", " ")
	}
	q := map[string]string{}
	for _, pair := range strings.Split(s, "&") {
		k, v, _ := strings.Cut(pair, "=")
		if k = unesc(k); k == "" {
			continue
		}
		if _, in := q[k]; !in {
			q[k] = unesc(v)
		}
	}
	return q
}

// seepField records field k with value v, a string or a number, unless a field of that name is in.
func seepField(fields map[string]string, k string, v any) {
	k = strings.ToLower(k)
	if _, in := fields[k]; in {
		return
	}
	switch x := v.(type) {
	case string:
		fields[k] = x
	case json.Number:
		fields[k] = x.String()
	}
}

// seepEnvPaths are the dotenv names a bait site may serve: the seep-bait plug-in has a module for each.
var seepEnvPaths = []string{"/.env", "/.env.bak", "/.env.backup", "/.env.local", "/.env.old", "/.env.prod", "/.env.production", "/.env.save"}

// seepConfigPaths are the config JSON names a bait site may serve, beside one of seepEnvPaths.
var seepConfigPaths = []string{"/config.json", "/config/default.json", "/config/production.json"}

// seepBaitPath says whether path is one a seep-env module may serve.
func seepBaitPath(path string) bool {
	return slices.Contains(seepEnvPaths, path) || slices.Contains(seepConfigPaths, path)
}

// seepPicks is a site's bait subset, fixed per site by the seed: one of seepEnvPaths, and one of
// seepConfigPaths or "".
func (s *Server) seepPicks(site *seepSite) (env, config string) {
	k := s.salt().Key("seep bait " + site.name)
	env = seepEnvPaths[int(k[0])%len(seepEnvPaths)]
	if i := int(k[1]) % (len(seepConfigPaths) + 1); i < len(seepConfigPaths) {
		config = seepConfigPaths[i]
	}
	return env, config
}

// seepModAnchor is the latest a bait file's Last-Modified can be (less 10 days).
var seepModAnchor = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

// seepModTime is when a site's bait files last changed: fixed per site by the seed, 10 to 160
// days before seepModAnchor, so a restart keeps it.
func (s *Server) seepModTime(site *seepSite) time.Time {
	k := s.salt().Key("seep bait " + site.name)
	back := time.Duration(binary.BigEndian.Uint32(k[2:6])%(150*24*3600))*time.Second + 10*24*time.Hour
	return seepModAnchor.Add(-back)
}

// seepCType is the content type of bait file path.
func seepCType(path string) string {
	if strings.HasSuffix(path, ".json") {
		return "application/json"
	}
	return "application/octet-stream"
}

// seepAcct is the back-office account bait files give away.
type seepAcct struct{ realm, user, login string }

// seepAccount is the account pl's sealed canary puts in bait: a row, other than lure_user, of the
// table a serving back-office login module checks. nil when there is none.
func (s *Server) seepAccount(pl *Plugin) *seepAcct {
	for _, lp := range s.enabled {
		for _, m := range lp.Modules {
			r := &m.Respond
			if r.Kind != "login" || r.Login == "" || m.Match.Listener != "" {
				continue
			}
			t := s.P.world.Table(r.Table)
			if t == nil || t.Credential == nil {
				continue
			}
			ui := t.Col(t.Credential.UserColumn)
			for _, c := range pl.Canaries {
				if c.Sealed && c.Realm == t.Credential.Realm && c.User != r.LureUser &&
					slices.ContainsFunc(t.Rows, func(row []string) bool { return ui >= 0 && ui < len(row) && row[ui] == c.User }) {
					return &seepAcct{c.Realm, c.User, r.Login}
				}
			}
		}
	}
	return nil
}

// siteServes says whether module m serves site: a seep-env module on a bait site, at one of the
// site's bait paths, with an account to give away. It drives both the responder and the manifest.
func (s *Server) siteServes(site *seepSite, m *Module) bool {
	if site == nil || site.profile != "bait" || m.Respond.Kind != "seep-env" || m.Match.Listener != "seep" || s.seepAccount(m.plugin) == nil {
		return false
	}
	env, config := s.seepPicks(site)
	return m.Match.Path == env || m.Match.Path == config
}

// seepManifest is one bait file in the health check: the app relays only these (method, path)
// pairs to be served.
type seepManifest struct {
	Path         string   `json:"path"`
	Methods      []string `json:"methods"`
	LastModified string   `json:"last_modified"`
	ContentType  string   `json:"content_type"`
}

// seepManifest lists the bait files the serving modules give site, by path; empty, not nil, when
// there are none.
func (s *Server) seepManifest(site *seepSite) []seepManifest {
	out := []seepManifest{}
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if !s.siteServes(site, m) || slices.ContainsFunc(out, func(x seepManifest) bool { return x.Path == m.Match.Path }) {
				continue
			}
			var methods []string
			for _, x := range m.Match.Methods {
				methods = append(methods, strings.ToUpper(x))
			}
			out = append(out, seepManifest{m.Match.Path, methods, s.seepModTime(site).Format(http.TimeFormat), seepCType(m.Match.Path)})
		}
	}
	slices.SortFunc(out, func(x, y seepManifest) int { return strings.Compare(x.Path, y.Path) })
	return out
}

// seepBaitCheck logs each bait site that gets no bait: no serving plug-in has a seep-env module
// with an account for it. Such a site serves as a quiet one. When bait sites serve bait and no web
// TLS listener serves the site (-tls-listen, or -tls-cert), or its certificate does not name the
// bait's host, it logs one warning: the bait's back-office URL is http://.
func (s *Server) seepBaitCheck(g *SeepSites) {
	if g == nil {
		return
	}
	var plain []string
	for _, x := range g.list {
		if x.profile != "bait" {
			continue
		}
		if len(s.seepManifest(x)) == 0 {
			log.Printf("seep site %s@%d: profile bait, but no serving plug-in gives it bait files (-enable-plugins seep-bait); it serves as quiet", x.name, x.gen)
		} else {
			plain = append(plain, x.name+"@"+strconv.Itoa(x.gen))
		}
	}
	if _, base, _ := s.seepURLs(); len(plain) > 0 && strings.HasPrefix(base, "http://") {
		log.Printf("warning: seep bait sites %s: the bait's back-office URL is %s: no web TLS listener, or its certificate does not name that host (-tls-listen, deploy/aws.md HTTPS site on 443); the sites serve bait all the same",
			strings.Join(plain, ", "), base)
	}
}

// seepEnv answers a bait path: the site's leaked settings file, the same for one adversary
// whatever it sends, with its own issued secrets. A path the site does not serve, or a request
// that is not a bait site's, gets the core miss.
func (s *Server) seepEnv(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	sq := seepOf(r)
	if sq == nil || !s.siteServes(sq.site, m) {
		return coreMiss()
	}
	resp := out(200, "", s.seepBait(a, sq.site, m), seepCType(m.Match.Path))
	resp.Header.Set("Last-Modified", s.seepModTime(sq.site).Format(http.TimeFormat))
	return resp
}

// seepBaitKit is what a's bait files from site give away: the back-office login at the app
// portal's address, with a's issued password for the canary's account, and the API key of a
// public node service.
func (s *Server) seepBaitKit(a *Adversary, acct *seepAcct) *LureKit {
	host, base, services := s.seepURLs()
	k := &LureKit{Host: host, LoginPath: acct.login, LoginURL: base + acct.login, Realm: acct.realm, User: acct.user,
		Pass: s.T.Issue(a, acct.realm, acct.user)}
	for _, pl := range s.enabled {
		for _, sv := range pl.Services {
			if sv.module("node") != nil && services[sv.Name] != "" && k.APIURL == "" {
				k.APIURL, k.APIName = services[sv.Name], sv.Name
				k.APIKey = s.T.Issue(a, sv.Name, lureAPIUser) // node.go checks it with CheckIssued
			}
		}
	}
	return k
}

// seepURLs are the bait's back-office host (seepHost), the site's base URL there (https on a web TLS
// listener: Server.PublicURLs, set in cmd/labrea; http without one) and the plug-in services' URLs.
func (s *Server) seepURLs() (host, base string, services map[string]string) {
	host = s.seepHost()
	if s.PublicURLs == nil {
		return host, "http://" + host, nil
	}
	base, services = s.PublicURLs(host)
	return host, base, services
}

// seepHost is the app portal's name: the first public name of the web host other than the apex,
// www and api, in the company's domain; www when there is none.
func (s *Server) seepHost() string {
	w := s.P.world
	name := "www"
	for _, pn := range w.DNSConf.Public {
		if !pn.Internal && strings.EqualFold(pn.Host, w.Web.Host) && pn.Name != "@" && pn.Name != "www" && pn.Name != "api" {
			name = pn.Name
			break
		}
	}
	return strings.ToLower(name + "." + w.Domain)
}

// seepFill is a bait site's own settings, the same in each of its files: a small Node.js app.
type seepFill struct {
	app, dbUser, dbPass, port, logLevel, session, jwt, jwtExp string
	pg                                                        bool
}

// seepFiller is site's settings and the random source its files go on with, from the seed.
func (s *Server) seepFiller(site *seepSite) (seepFill, *rand.Rand) {
	k := s.salt().Key("seep env " + site.name)
	r := lureRand(k[:], "seep", "env")
	pick := func(opts ...string) string { return opts[r.IntN(len(opts))] }
	from := func(alpha string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	jwt := make([]byte, 32+16*r.IntN(2))
	for i := range jwt {
		jwt[i] = byte(r.Uint32())
	}
	app := pick("shop", "store", "checkout", "orders", "billing", "portal", "booking", "invoicing", "subscriptions", "merchant", "storefront", "payments")
	f := seepFill{app: app, dbUser: pick(app, app+"_app", "app", "web", app+"_rw"), dbPass: from(alnum, 16+4*r.IntN(3)),
		port: pick("3000", "8080", "5000"), logLevel: pick("info", "warn"), session: from("0123456789abcdef", 64),
		jwt: base64.StdEncoding.EncodeToString(jwt), jwtExp: pick("1h", "12h", "7d"), pg: r.IntN(3) > 0}
	return f, r
}

// seepBait is a's bait file for module m's path on site: a dotenv file, or a config JSON.
func (s *Server) seepBait(a *Adversary, site *seepSite, m *Module) []byte {
	k := s.seepBaitKit(a, s.seepAccount(m.plugin))
	f, r := s.seepFiller(site)
	db, dbPort := "mysql", "3306"
	if f.pg {
		db, dbPort = "postgres", "5432"
	}
	if seepCType(m.Match.Path) != "application/json" {
		var b strings.Builder
		envLines(&b, "NODE_ENV", "production", "PORT", f.port, "LOG_LEVEL", f.logLevel)
		b.WriteString("\n")
		envLines(&b, "DATABASE_URL", db+"://"+f.dbUser+":"+f.dbPass+"@localhost:"+dbPort+"/"+f.app, "REDIS_URL", "redis://127.0.0.1:6379")
		envLines(&b, "SESSION_SECRET", f.session, "JWT_SECRET", f.jwt, "JWT_EXPIRES_IN", f.jwtExp)
		s.P.envLeak(&b, r, k)
		return []byte(b.String())
	}
	client := "mysql2"
	if f.pg {
		client = "pg"
	}
	port, _ := strconv.Atoi(f.port)
	dbp, _ := strconv.Atoi(dbPort)
	pfx, _, _ := strings.Cut(strings.ToLower(s.P.world.Domain), ".")
	cfg := jsonObj{
		{"app", jsonObj{{"name", f.app}, {"env", "production"}, {"port", port}, {"logLevel", f.logLevel}}},
		{"database", jsonObj{{"client", client}, {"host", "localhost"}, {"port", dbp}, {"user", f.dbUser}, {"password", f.dbPass}, {"database", f.app}}},
		{"redis", jsonObj{{"url", "redis://127.0.0.1:6379"}}},
		{"session", jsonObj{{"secret", f.session}}},
		{"jwt", jsonObj{{"secret", f.jwt}, {"expiresIn", f.jwtExp}}},
		{pfx, jsonObj{{"backofficeUrl", k.LoginURL}, {"username", k.User}, {"password", k.Pass}}},
	}
	if k.APIURL != "" {
		cfg = append(cfg, jsonKV{seepCamel(k.APIName) + "Api", jsonObj{{"url", k.APIURL}, {"apiKey", k.APIKey}}})
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return append(b, '\n')
}

// seepCamel writes a service name (lowercase letters, digits and -) in camel case: rules-api is
// rulesApi.
func seepCamel(name string) string {
	parts := strings.Split(name, "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// jsonObj is a JSON object whose keys keep their order.
type jsonObj []jsonKV

type jsonKV struct {
	k string
	v any
}

func (o jsonObj) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, kv := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(kv.k)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(kv.v)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
