package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"labrea/internal/world"
)

func (s *Server) respond(m *Module, a *Adversary, r *http.Request) *Response {
	rs := &m.Respond
	out := func(status int, outcome string, body []byte, ctype string) *Response {
		if strings.HasPrefix(ctype, "text/html") { // ASP.NET's HtmlEncode spells these as below; html/template doesn't
			body = bytes.ReplaceAll(bytes.ReplaceAll(body, []byte("&#34;"), []byte("&quot;")), []byte("&#43;"), []byte("+"))
		}
		return &Response{Status: status, Header: http.Header{"Content-Type": {ctype}}, Body: body, trigger: m.trigger(outcome), mod: m}
	}
	ctype := func(def string) string {
		if rs.ContentType != "" {
			return rs.ContentType
		}
		return def
	}
	switch rs.Kind {
	case "static":
		resp := out(max(rs.Status, 200), "", rs.body, ctype("text/html"))
		resp.unmatched = len(m.Match.Methods) == 0 && notGet(r) // a page for any method handles no body
		resp.api = len(m.Match.Methods) > 0 && notGet(r)        // an API call it answers as recorded
		return resp
	case "dump":
		return out(200, "", s.dump(a, rs.Tables), ctype("application/octet-stream"))
	case "env":
		return s.envFile(m, a, r, out)
	case "seep-env":
		return s.seepEnv(m, a, r, out)
	case "redirect":
		return redirect(m, r, out)
	case "login":
		return s.login(m, a, r, out)
	case "page":
		return s.page(m, a, r, out)
	case "sql":
		return s.sql(m, a, r, out)
	case "upload":
		return s.upload(m, a, r, out)
	case "webshell":
		return s.webshell(m, a, r, out)
	case "vbinject":
		return s.vbinject(m, a, r, out)
	case "k8s":
		return s.kube(m, a, r, out)
	case "winrm":
		return s.winrm(m, a, r)
	case "drupal":
		return s.drupal(m, a, r)
	case "vcenter":
		return s.vcenter(m, a, r)
	}
	panic("unreachable: kind validated at load")
}

func (s *Server) issuer(a *Adversary) func(realm, user string) string {
	return func(realm, user string) string { return s.T.Issue(a, realm, user) }
}

// dump writes the tables as pg_dump plain format. Credential columns carry this session's issued secrets,
// so values match what the SQL injection and login surfaces return. The backup is the night's, from
// before the session: its own writes are not in it (an id it inserted twice would break the restore).
func (s *Server) dump(a *Adversary, tables []string) []byte {
	return []byte(s.P.world.Dump(tables, s.issuer(a)))
}

type outFn func(status int, outcome string, body []byte, ctype string) *Response

// login accepts a secret this tarpit issued, one the adversary set through its own overlay, or an
// uncommon guess for an account the table holds (Guess). Every failure is the same page at the same size.
func (s *Server) login(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	render := func(outcome string, failed bool) *Response {
		var b bytes.Buffer
		rs.tmpl.Execute(&b, map[string]any{"Failed": failed, "Action": r.URL.Path, "UserField": rs.UserField, "PassField": rs.PassField})
		return out(200, outcome, b.Bytes(), "text/html; charset=utf-8")
	}
	if r.Method != http.MethodPost {
		return render("view", false)
	}
	r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
	if r.ParseForm() != nil {
		return render("fail", true)
	}
	user, pass := r.PostForm.Get(rs.UserField), r.PostForm.Get(rs.PassField)
	t := s.P.world.Table(rs.Table)
	ok, guessed := s.checkLogin(a, t, user, pass)
	ev := credEvent(s.T.Root(a).ID, t.Credential.Realm, user, pass, ok)
	outcome := "success"
	if guessed {
		ev["guessed"], outcome = true, "guessed"
	}
	s.Tel.Log("cred_tried", ev)
	if !ok {
		return render("fail", true)
	}
	tok := randToken(24)
	s.T.BindAuth(a, tok, user)
	resp := out(302, outcome, []byte(fmt.Sprintf("<html><head><title>Object moved</title></head><body>\r\n<h2>Object moved to <a href=\"%s\">here</a>.</h2>\r\n</body></html>\r\n", rs.Success)), "text/html; charset=utf-8")
	resp.Header.Set("Location", rs.Success)
	resp.Header.Add("Set-Cookie", rs.AuthCookie+"="+tok+aspCookie)
	return resp
}

// checkLogin checks a back-office logon. guessed says an uncommon guess logged on (Guess).
func (s *Server) checkLogin(a *Adversary, t *world.Table, user, pass string) (ok, guessed bool) {
	c := t.Credential
	if pass == "" {
		return false, false
	}
	ov := s.ov(s.T.Root(a))
	rows, keys := t.View(ov, nil)
	ui, si := t.Col(c.UserColumn), t.Col(c.SecretColumn)
	for i, row := range rows {
		if row[ui] != user {
			continue
		}
		// A secret or user name the session set (stacked UPDATE) or a row it inserted is checked as
		// stored: no guess, so a session cannot pin a password for every name it renames a row to.
		_, edited := ov.Get(t.Name, keys[i], c.SecretColumn)
		_, renamed := ov.Get(t.Name, keys[i], c.UserColumn)
		if edited || renamed || strings.HasPrefix(keys[i], "+") {
			return row[si] == pass, false
		}
		return s.passwordLogon(a, c.Realm, user, user, pass, true, func() bool { return s.T.CheckIssued(a, c.Realm, user, pass) })
	}
	return false, false
}

var pct = regexp.MustCompile(`%[0-9A-F]{2}`)

func (s *Server) page(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	var user string
	if c, err := r.Cookie(rs.AuthCookie); err == nil {
		user, _ = s.T.AuthUser(c.Value)
	}
	if user == "" {
		// Forms authentication redirect, with ASP.NET's lowercase percent-escapes.
		loc := rs.Login + "?ReturnUrl=" + pct.ReplaceAllStringFunc(url.QueryEscape(r.URL.Path), strings.ToLower)
		resp := out(302, "denied", []byte(fmt.Sprintf("<html><head><title>Object moved</title></head><body>\r\n<h2>Object moved to <a href=\"%s\">here</a>.</h2>\r\n</body></html>\r\n", loc)), "text/html; charset=utf-8")
		resp.Header.Set("Location", loc)
		return resp
	}
	name := strings.TrimSuffix(path.Base(r.URL.Path), path.Ext(r.URL.Path))
	var spec PageSpec
	var nav []string
	found := false
	for n, ps := range rs.Pages {
		nav = append(nav, n)
		if strings.EqualFold(n, name) {
			spec, name, found = ps, n, true
		}
	}
	if !found {
		return out(404, "", s.P.notFound, "text/html")
	}
	slices.Sort(nav)
	var rows [][]string
	if spec.Table != "" {
		t := s.P.world.Table(spec.Table)
		view, _ := t.View(s.ov(s.T.Root(a)), s.issuer(a))
		for _, full := range view {
			row := make([]string, len(spec.Columns))
			for i, c := range spec.Columns {
				row[i] = strings.ReplaceAll(full[t.Col(c)], world.Null, "")
			}
			rows = append(rows, row)
		}
	}
	var b bytes.Buffer
	rs.tmpl.Execute(&b, map[string]any{"User": user, "Page": name, "Title": spec.Title, "Columns": spec.Columns, "Rows": rows, "Nav": nav})
	return out(200, "", b.Bytes(), "text/html; charset=utf-8")
}

// sql runs the app's query with the attacker's parameter in the sandboxed SQL engine,
// against this session's snapshot of the fake database, and keeps any writes in the overlay.
func (s *Server) sql(m *Module, a *Adversary, r *http.Request, out outFn) *Response {
	rs := &m.Respond
	render := func(outcome string, data map[string]any) *Response {
		var b bytes.Buffer
		rs.tmpl.Execute(&b, data)
		return out(200, outcome, b.Bytes(), "text/html; charset=utf-8")
	}
	input, present := queryParam(r.URL.RawQuery, rs.Param)
	if !present && r.Method == http.MethodPost { // the page reads Request[param]: its search box posts back in the page's form
		body, _ := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64<<10))
		input, present = queryParam(string(body), rs.Param)
		r.PostForm, _ = url.ParseQuery(string(body)) // the form, for the request event (postedState)
	}
	if !present {
		return render("view", map[string]any{})
	}
	a = s.T.Root(a)
	run := func() sqlengine.Result {
		var res sqlengine.Result
		if s.Pool == nil {
			return sqlengine.Result{Code: "57014", Error: "canceling statement due to statement timeout"}
		}
		if err := s.Pool.Call("sql", sqlengine.Request{Template: rs.Query, Input: input, DB: s.snapshot(a)}, &res); err != nil {
			// An engine crash or timeout looks like a slow database, not like a tarpit.
			s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "sql", "err": err.Error()})
			return sqlengine.Result{Injected: true, Code: "57014", Error: "canceling statement due to statement timeout"}
		}
		return res
	}
	res := run()
	if len(res.Fetch) > 0 && s.fetch(r.Context(), a, s.P.world.DB.Host, s.hostView(a, s.P.world.DB.Host).Addr, res.Fetch) {
		res = run()
	}
	// Commands the shell does not cover: ask the model, cache its answers in the session, and run
	// the request again so they appear in place. Only the second run's effects are kept.
	if len(res.Uncovered) > 0 && s.fallback(r.Context(), a, s.P.world.DB.Host, res.Uncovered, s.linuxModel(a, s.P.world.DB.Host)) {
		res = run()
	}
	s.applySQLHTTP(r, a, &res)
	outcome := "view"
	if res.Injected {
		outcome = "inject"
		if res.Error == "" && slices.Contains(res.Kinds, "copy_from_program") {
			outcome = "program"
		}
		s.Tel.Log("sql", map[string]any{"adversary": a.ID, "kinds": res.Kinds, "code": res.Code, "programs": res.Programs,
			"connects": res.Connects, "files_read": res.FilesRead, "files_written": slices.Sorted(maps.Keys(res.Files)),
			"uncovered": logUnits(res.Uncovered), "updates": len(res.Updates), "sleep": res.Sleep, replyKey: sqlReply(count(len(res.Rows), "row"), &res)})
	}
	data := map[string]any{"Searched": true, "Input": input, "Columns": res.Columns, "Rows": res.Rows}
	if res.Error != "" {
		data["Error"] = "Npgsql.PostgresException (0x80004005): " + res.Code + ": " + res.Error
		if res.Position > 0 {
			data["Error"] = fmt.Sprintf("%s\n\nPOSITION: %d", data["Error"], res.Position)
		}
	}
	resp := render(outcome, data)
	if res.Error != "" && rs.errTmpl != nil {
		var b bytes.Buffer
		rs.errTmpl.Execute(&b, map[string]any{"Message": res.Code + ": " + res.Error})
		resp = out(500, outcome, b.Bytes(), "text/html; charset=utf-8")
	}
	resp.sleep = shell.SleepHold(res.Sleep)
	return resp
}

// fallback asks the model for uncovered units within the session's budget, at most fallbackCalls a
// request, and caches the answers it accepts. A unit that got a reply is asked once a session,
// whether its answer was kept or not: a poller that repeats a call costs nothing more. A call that
// got no reply (a timeout, a dropped connection, an HTTP error, a refusal, a reply cut at its token
// limit, or a reply with no text, as reasoning only) may be asked once more by a later request,
// within the budget; after a second such
// call the unit is not asked again. It reports whether any answer was added. With no model
// configured it does nothing. The pages one fetch serves (fetch) share one count of fallbackCalls,
// so a request makes at most twice fallbackCalls: its own and its fetched pages'. Windows answers
// and asked marks are the account's (m.account): the prompt names the account and its rights, so
// another account's run asks again. The client hanging up does not end a call: its answer is kept
// for the session's next request. A deadline the caller set (an SSH command's) still ends it.
//
// Accepted answers are shared (answercache.go): a unit another session got an answer for, with the
// same records in its prompt, gets that answer with no call, no budget and none of fallbackCalls
// when the session's own checks accept it, and a unit another session is asking waits for that call.
// One deadline (requestDeadline) ends every wait and call of the request: past it, only answers
// already kept come. A Linux session's answers are kept under the host's own name (m.host), where
// its shell reads them. An answer that shows the clock (showsClock) is never shared, and the session
// asks for it again once it is older than clockMax (Server.answers).
func (s *Server) fallback(ctx context.Context, a *Adversary, host string, units []string, m hostModel) bool {
	llm := s.llm() // one client for the whole request, whatever the admin page changes meanwhile
	if llm == nil {
		return false
	}
	calls, _ := ctx.Value(callsKey{}).(*atomic.Int32)
	if calls == nil {
		calls = new(atomic.Int32)
	}
	okey := host // where the session's shell reads the host's answers and files
	if m.account == "" && m.host != "" {
		okey = m.host
	}
	akey := answerKey(okey, m.account)
	ov, key := s.ov(a), askedKey(akey)
	shared, view := s.SharedAnswers(), s.shareView(a, host, m)
	dl := requestDeadline(ctx) // set once: a request with many units still waits fallbackCalls calls' time at most
	added, spent := false, false
	var sk string        // the shared key of the unit asked now
	var fl *answerFlight // the flight its call leads: other sessions asking the unit wait for it
	land := func() { shared.land(sk, fl); fl = nil }
	defer land() // a check that panics still ends the flight, so no one waits for it
	for _, unit := range units {
		// The prompt is made once: its text keys the shared answer, and the same text goes to the model.
		system, user, ok := m.prompt(unit)
		if !ok {
			continue
		}
		// A unit that reads the clock is not shared: its answer shows the asker's time.
		share := view.unitOK(s.T, a, unit) && !clockUnit.MatchString(unit)
		sk = ""
		var refused *answerRec // a kept answer this session's checks refuse
		if share {
			sk = shared.keyOf(unit, system, m.stableText(user))
			if r, ok := shared.get(sk); ok {
				if shared.fit(m, unit, r) {
					added = s.useShared(a, ov, okey, akey, unit, r) || added
					continue
				}
				refused = r
			}
		}
		if spent || calls.Load() >= fallbackCalls || !time.Now().Before(dl) {
			continue
		}
		// The unit is marked asked before the call, in one step, so a request running at the same time
		// (the attacker sends several at once) does not ask it too. The marks kept are at most the
		// session's model calls (ModelCalls), each within shell.MaxUnit.
		if !ov.MarkAnswer(key, unit) {
			continue
		}
		if share {
			r, f, late := shared.await(sk, dl)
			if r != nil && (r == refused || !shared.fit(m, unit, r)) {
				// One removed as stale: wait for the call that replaces it, or lead it, so the sessions
				// that waited with this one do not each call the model. One kept for the others (only
				// this session's checks refuse it): ask the model alone, with no flight.
				old := r
				r, f = nil, nil
				if !shared.has(old) {
					if r, f, late = shared.await(sk, dl); r != nil && !shared.fit(m, unit, r) {
						r = nil // refused again: the call leads no flight
					}
				}
			}
			if r != nil {
				added = s.useShared(a, ov, okey, akey, unit, r) || added
				continue
			}
			if late { // the request's deadline came first: a later request gets the answer
				ov.DropAnswer(key, unit)
				continue
			}
			fl = f
		}
		if !s.T.ModelCall(a) {
			ov.DropAnswer(key, unit)
			land()
			spent = true // a budget is spent: no later unit gets a call either, but a shared answer still comes
			continue
		}
		calls.Add(1)
		cctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), callDeadline(dl))
		reply, tokens, err := llm.Complete(cctx, system, user, m.replyTokens(unit))
		cancel()
		s.T.ModelTokens(a, tokens)
		ev := map[string]any{"adversary": a.ID, "unit": logUnit(unit), "tokens": tokens}
		if k := unitKind(unit); k != "" {
			ev["kind"] = k
		}
		ans, good := shell.Answer{}, false
		if err != nil {
			ev["err"] = err.Error()
			// The first call with no reply leaves a mark under failedKey and frees the unit for a later
			// request; the second keeps it asked. The marks are at most the session's model calls.
			if ov.MarkAnswer(failedKey(akey), unit) {
				ov.DropAnswer(key, unit)
			}
		} else if ans, good = m.parse(unit, reply); good {
			now := time.Now()
			clock := showsClock(unit, answerText(ans.Stdout, ans.Writes), now)
			if share && !clock && view.answerOK(s.T, a, unit, ans) {
				r := &answerRec{FP: shared.fp, Key: sk, Made: now.Unix(), Stdout: ans.Stdout, Exit: ans.Exit, Created: rawCreated(reply),
					Writes: ans.Writes, Files: ans.Files}
				if len(r.Writes) > 0 { // a Windows answer's files are its Writes
					r.Files = nil
				}
				if kept := shared.put(m, unit, r); kept != r { // another session's answer came first: print the same
					ans = kept.answer()
					ans.Files = stamped(ans.Files, now)
				}
			}
			if len(ans.Files) > 0 {
				// A Windows answer keeps its files (Writes), and the run that uses it writes them, so a
				// file appears when its unit runs and is back after a del. A Linux answer's empty files
				// land now.
				if len(ans.Writes) == 0 {
					ov.PutFiles(okey, ans.Files)
					view.addFiles(ov, okey) // the request's later units are checked against them too
				}
				ev["created"] = len(ans.Files)
				var files []string // the files it wrote, not the folders whose time changed
				for p, c := range ans.Files {
					if !c.Dir && !c.Gone {
						files = append(files, p)
					}
				}
				if len(files) > 0 {
					slices.Sort(files)
					ev["files"] = files
				}
			}
			ans.Files = nil
			ov.PutAnswer(akey, unit, ans)
			if clock {
				ov.PutAnswer(clockKey(akey), unit, shell.Answer{Stdout: strconv.FormatInt(now.Unix(), 10)})
			}
			added = true
		}
		land()
		ev["accepted"] = good
		s.Tel.Log("model", ev)
	}
	return added
}

// fallbackCalls is the model calls one request makes at most.
const fallbackCalls = 3

// askedKey is where a session's overlay keeps the units it asked the model about on host, answered
// or not: a key no host has.
func askedKey(host string) string { return "\x00asked\x00" + host }

// failedKey is where it keeps the units whose model call got no reply once.
func failedKey(host string) string { return "\x00failed\x00" + host }

// clockKey is where it keeps when it got each answer that shows the clock, in Unix seconds.
func clockKey(host string) string { return "\x00clock\x00" + host }

// unitKind is "program" or "assembly" for a Windows program or assembly unit, else "".
func unitKind(unit string) string {
	for _, k := range []string{"program", "assembly"} {
		if strings.HasPrefix(unit, "\x00"+k+": ") {
			return k
		}
	}
	return ""
}

// logUnit is a unit as telemetry shows it: a program or assembly unit without its NUL mark
// ("program: {...}"), as JSON stores such as PostgreSQL jsonb refuse \u0000.
func logUnit(unit string) string {
	if unitKind(unit) != "" {
		return unit[1:]
	}
	u, _ := shell.UnitShell(unit)
	return u
}

// logUnits is logUnit of each unit.
func logUnits(units []string) []string {
	if len(units) == 0 {
		return units
	}
	out := make([]string, len(units))
	for i, u := range units {
		out[i] = logUnit(u)
	}
	return out
}

// answerKey is where a session's overlay keeps the model answers for host run as account: the host
// itself when account is "" (Linux, whose shell reads them there for every user), else a key no
// host has.
func answerKey(host, account string) string {
	if account == "" {
		return host
	}
	return host + "\x00" + strings.ToLower(account)
}

// winAnswers are the cached answers a Windows run on host as account sees: the host's own (the
// pages its fetches got) and the account's model answers.
func (s *Server) winAnswers(a *Adversary, host, account string) map[string]shell.Answer {
	out := s.ov(a).Answers(host) // a copy
	maps.Copy(out, s.answers(a, answerKey(host, account)))
	return out
}

// answers are the session's cached answers under key, but for those that show the clock and are
// older than clockMax: a real host's clock has moved on since. Those are removed with their asked
// marks, so their units go to the model again.
func (s *Server) answers(a *Adversary, key string) map[string]shell.Answer {
	ov := s.ov(a)
	out := ov.Answers(key)
	for unit, at := range ov.Answers(clockKey(key)) {
		if made, err := strconv.ParseInt(at.Stdout, 10, 64); err == nil && time.Since(time.Unix(made, 0)) <= clockMax {
			continue
		}
		delete(out, unit)
		for _, k := range []string{key, askedKey(key), clockKey(key)} {
			ov.DropAnswer(k, unit)
		}
	}
	return out
}

type fetchKey struct{}

// callsKey holds the model calls (*atomic.Int32) the pages of one fetch made, so they share
// fallbackCalls.
type callsKey struct{}

// deadlineKey holds the deadline (time.Time) the pages of one fetch share, so their waits for the
// model end together (requestDeadline).
type deadlineKey struct{}

// fetch serves requests a shell made to the tarpit's own site, as the same adversary, and caches
// each page as that host's answer so the shell prints it when the command runs again.
// A request made while serving a fetch is not served, so a page cannot fetch itself forever.
func (s *Server) fetch(ctx context.Context, a *Adversary, host, addr string, units []string) bool {
	if ctx.Value(fetchKey{}) != nil {
		return false
	}
	ctx = context.WithValue(context.WithValue(ctx, fetchKey{}, true), listenerKey{}, "") // the web site, not the listener the shell came in on
	ctx = context.WithValue(ctx, callsKey{}, new(atomic.Int32))
	ctx = context.WithValue(ctx, deadlineKey{}, requestDeadline(ctx))
	added := false
	for _, unit := range units[:min(len(units), 3)] {
		f := strings.SplitN(strings.TrimPrefix(unit, "fetch "), " ", 3)
		if len(f) < 2 {
			continue
		}
		u, err := url.Parse(f[1])
		if err != nil || u.Host == "" {
			continue
		}
		body := ""
		if len(f) == 3 {
			body = f[2]
		}
		if m := s.nodeAt(host, u); m != nil {
			if sv := s.service(m.Match.Listener); sv != nil {
				s.Tel.Reached(s.T.Root(a).ID, s.P.world.ID, sv.Host, host)
			}
			added = s.nodeFetch(a, host, addr, unit, m, f[0], u.RequestURI(), body) || added
			continue
		}
		req, err := http.NewRequestWithContext(ctx, f[0], f[1], strings.NewReader(body))
		if err != nil {
			continue
		}
		req.RequestURI = u.RequestURI()
		req.RemoteAddr = addr + ":49812"
		req.Header.Set("User-Agent", "curl/7.81.0")
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		var resp *Response
		if sv := s.webService(host, u.Hostname()); sv != nil && u.Scheme == "http" && (u.Port() == "" || u.Port() == "80") {
			s.Tel.Reached(s.T.Root(a).ID, s.P.world.ID, sv.Host, host)
			resp = s.route(a, req.WithContext(context.WithValue(req.Context(), listenerKey{}, sv.Name))) // a plug-in's site, as its tunnel reaches it
		} else if c, release := s.farSite(host, u.Hostname()); c != nil { // a gateway's far side: its own site
			c.enter(a, "fetch")
			s.Tel.Reached(s.T.Root(a).ID, c.P.world.ID, c.desc.Web, host)
			resp = c.route(a, req)
			release()
		} else if site := s.siteHost(a, host, u.Hostname()); site != "" {
			s.Tel.Reached(s.T.Root(a).ID, s.P.world.ID, site, host)
			resp = s.mazeWeb(a, site, req)
		} else { // the world's own web site
			s.Tel.Reached(s.T.Root(a).ID, s.P.world.ID, s.P.world.Web.Host, host)
			resp = s.route(a, req)
		}
		a = s.T.Root(a)
		s.T.Reveal(a, resp.Body)
		page := resp.Body[:min(len(resp.Body), 256<<10)]
		s.ov(a).PutAnswer(host, unit, shell.Answer{Stdout: resp.Header.Get("Content-Type") + "\n" + string(page), Exit: resp.Status})
		s.Tel.Log("internal_fetch", map[string]any{"adversary": a.ID, "from": host, "method": f[0], "url": truncate(f[1], 4096), "status": resp.Status, "trigger": resp.trigger,
			replyKey: httpReply(resp.Status, resp.Header, replyHead(resp.Body), len(resp.Body))})
		added = true
	}
	return added
}

// hostModel builds prompts for one host and checks the model's answers against it.
type hostModel struct {
	prompt func(unit string) (system, user string, ok bool)
	parse  func(unit, reply string) (shell.Answer, bool)
	tokens func(unit string) int // the reply's output tokens at most; nil for 600
	// account is the Windows account the units run as; its answers are its own. "" on Linux.
	account string
	// The host's own name ("" for the caller's) and the working directory the prompt names: the
	// second guard of the shared answers checks paths against them (shareView).
	host, cwd string
	// stable is the prompt's user message as the shared answers key it, without the text that
	// changes from call to call; nil keys all of it.
	stable func(user string) string
	// peer is the client's address in the connection the prompt lists (Windows), or "": an answer
	// that holds it stays in its session.
	peer string
}

// replyTokens is the most output tokens the reply for unit may take.
func (m hostModel) replyTokens(unit string) int {
	if m.tokens == nil {
		return 600
	}
	return m.tokens(unit)
}

// stableText is user as the shared answers key it (stable).
func (m hostModel) stableText(user string) string {
	if m.stable == nil {
		return user
	}
	return m.stable(user)
}

// accepts reports whether the host's own checks keep r, a shared answer for unit: parse takes it as
// the reply the model gave, with the paths it said were created and the files it wrote, so the
// receiver's identity, uptime, path and file checks run on what the asker's ran on.
func (m hostModel) accepts(unit string, r *answerRec) bool {
	type file struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	reply := struct {
		Stdout  string   `json:"stdout"`
		Exit    int      `json:"exit"`
		Created []string `json:"created,omitempty"`
		Files   []file   `json:"files,omitempty"`
	}{Stdout: r.Stdout, Exit: r.Exit, Created: r.Created}
	for _, p := range slices.Sorted(maps.Keys(r.Writes)) {
		reply.Files = append(reply.Files, file{p, r.Writes[p]})
	}
	b, _ := json.Marshal(reply) // plain data: it cannot fail
	_, ok := m.parse(unit, string(b))
	return ok
}

// rawCreated is a model reply's created list as the checks read it (shell.CheckAnswer: the text from
// the first { to the last }), before the store takes what it can of it.
func rawCreated(reply string) []string {
	i, j := strings.IndexByte(reply, '{'), strings.LastIndexByte(reply, '}')
	if i < 0 || j < i {
		return nil
	}
	var r struct {
		Created []string `json:"created"`
	}
	json.Unmarshal([]byte(reply[i:j+1]), &r)
	return r.Created
}

func (s *Server) linuxModel(a *Adversary, host string) hostModel {
	return linuxModelOf(s.hostView(a, host))
}

// linuxModelOf is the model for h as the run sees it. Its prompt names the user and the working
// directory, so a shared answer made for root is not shown to postgres, nor one made in /tmp to a
// shell in /root.
func linuxModelOf(h *shell.Host) hostModel {
	m := hostModel{
		prompt: func(u string) (string, string, bool) { return shell.Prompt(h, u) },
		parse:  func(u, reply string) (shell.Answer, bool) { return shell.ParseAnswer(h, u, reply) },
		stable: linuxStable,
	}
	if h != nil {
		m.host, m.cwd = h.Hostname, h.Cwd
	}
	return m
}

// uptimePrefix starts the line of a Linux prompt that gives the clock, the uptime and the load.
const uptimePrefix = "Now, as uptime prints it:"

// linuxStable is a Linux prompt without its clock line, which changes every second. The boot time
// and boot_id stay: an answer whose uptime is too old by now fails its receiver's checks. The last
// such line is the prompt's own, as all that follows it is JSON-quoted.
func linuxStable(user string) string {
	i := strings.LastIndex("\n"+user, "\n"+uptimePrefix)
	if i < 0 {
		return user
	}
	end := strings.IndexByte(user[i:], '\n')
	if end < 0 {
		return user[:i]
	}
	return user[:i] + user[i+end+1:]
}

// hostView is a world host with this adversary's changes and cached answers on it. Files and
// environment may name credentials as ${issued:realm:user}. A host that can reach the world's
// cluster gets the cluster and its container hosts as this adversary sees them.
func (s *Server) hostView(a *Adversary, name string) *shell.Host {
	h := s.baseView(a, name)
	if cl := s.clusterView(a); cl != nil && !s.isPodHost(name) {
		h.Cluster, h.Pods = cl, s.podHosts(a)
	}
	if t := s.tenantView(a, name); t != nil {
		h.Tenant, h.VMs = t, s.vmHosts(a)
	}
	h.SSHHosts = s.sshHosts(a, h.Hostname)
	h.Pinned = s.T.pinsAt(a, "ssh", name) // sudo -S takes the password a logon pinned, as the terminal's sudo does
	h.Sites = s.sites(a, h.Hostname)
	maps.Copy(h.Sites, s.serviceSites(h.Hostname))
	if d := s.gate(h.Hostname); d != nil && s.worlds.peek(d.ID) != nil { // the far side's site, served by its world
		h.Sites[strings.ToLower(d.Web)] = d.WebAddr
	}
	return h
}

// sshHosts are the generated Linux hosts ssh logs on to from host: where it leads, and the hosts
// the adversary has reached and where they lead, each with its account's issued password.
func (s *Server) sshHosts(a *Adversary, host string) map[string]*shell.Host {
	w, root := s.P.world, s.T.Root(a).ID
	names := w.MazeNext(root, host)
	for _, r := range s.ov(a).Reached() {
		names = append(names, r)
		names = append(names, w.MazeNext(root, r)...)
	}
	out := map[string]*shell.Host{}
	for _, n := range names {
		user, secret, ok := w.MazeLogin(n)
		k := strings.ToLower(n)
		if _, dup := out[k]; !ok || dup || strings.EqualFold(n, host) {
			continue
		}
		if v := s.baseView(a, k); v != nil {
			v.SSHLogin = map[string]string{user: s.issueIn(a, secret)} // v.PG comes with the view
			v.Pinned = s.T.pinsAt(a, "ssh", k)
			out[k] = v
		}
	}
	if d := s.gate(host); d != nil {
		for k, v := range s.farHosts(a, d) {
			if out[k] != nil || w.Host(k) != nil || w.WinHost(k) != nil { // a name both companies use: by its FQDN only
				k += "." + strings.ToLower(d.AD)
			}
			out[k] = v
		}
	}
	return out
}

// linuxResults keeps what a Linux run on host from did over ssh: writes on the hosts it logged on
// to, and which they are. A host of another world comes as <world id>|<host>, and that world's
// server keeps it. from "" records no path hop: the caller's own event (a logon, an ssh hop) placed it.
func (s *Server) linuxResults(a *Adversary, from string, remote map[string]map[string]shell.Change, reached []string) {
	for key, ch := range remote {
		if t, host, release := s.worldOf(key); t != nil {
			t.keepRemote(a, host, ch)
			release()
		}
	}
	for _, key := range reached {
		if t, r, release := s.worldOf(key); t != nil {
			if t.top != nil { // the crossing first, so the path has the world before a host in it
				t.enter(a, "ssh")
			}
			if from != "" { // before reach's maze event, which would place it with no from
				s.Tel.Reached(s.T.Root(a).ID, t.P.world.ID, r, from)
			}
			t.reach(a, r)
			release()
		}
	}
}

func (s *Server) keepRemote(a *Adversary, host string, ch map[string]shell.Change) {
	if s.P.world.MazeLinux(host) != nil || s.isPodHost(host) || s.top != nil && s.P.world.Host(host) != nil {
		s.ov(a).PutFiles(strings.ToLower(host), ch)
		s.payloads(a, host, "linux", ch, nil)
	}
}

func (s *Server) reach(a *Adversary, r string) {
	if s.top != nil {
		s.enter(a, "ssh")
	}
	if s.P.world.MazeLinux(r) != nil && s.ov(a).Reach(strings.ToLower(r)) {
		s.Tel.Log("maze", map[string]any{"adversary": s.T.Root(a).ID, "host": strings.ToLower(r), "reached": len(s.ov(a).Reached())})
	}
}

func (s *Server) baseView(a *Adversary, name string) *shell.Host {
	w := s.P.world
	h := w.MazeLinux(name) // a generated server, already a copy
	if base := w.Host(name); base != nil {
		h = base.Clone()
	}
	if h == nil {
		return nil
	}
	name = h.Hostname
	h.Tries = s.triesAt(strings.ToLower(name))
	if w.AD != nil {
		h.DNS = w.DNS()
	}
	root := s.T.Root(a).ID
	if !s.isPodHost(name) { // containers lead nowhere: their way on is the cluster
		crumbs, meta := w.MazeLinuxCrumbs(root, h)
		maps.Copy(h.Files, crumbs)
		maps.Copy(h.Meta, meta)
		h.Peers = maps.Clone(h.Peers)
		maps.Copy(h.Peers, w.MazePeers(root, name))
		for _, n := range w.MazeNext(root, name) { // its crumbs name a gateway: the far side loads before anyone crosses
			if d := s.gate(n); d != nil {
				s.worlds.prefetch(d)
			}
		}
	}
	if d := s.gate(name); d != nil {
		s.gateView(a, h, d)
	}
	h.Ports = w.PeerPorts(h.Peers) // nc, curl and /dev/tcp to a peer answer from its chosen set
	for p, d := range h.Files {
		h.Files[p] = s.issueIn(a, d)
	}
	if len(h.Env) > 0 {
		env := make(map[string]string, len(h.Env))
		for k, v := range h.Env {
			env[k] = s.issueIn(a, v)
		}
		h.Env = env
	}
	if len(h.SSHLogin) > 0 {
		logins := make(map[string]string, len(h.SSHLogin))
		for u, v := range h.SSHLogin {
			logins[u] = s.issueIn(a, v)
		}
		h.SSHLogin = logins
	}
	if name == s.P.world.DB.Host {
		s.addBackups(a, h)
	}
	h.Apply(s.ov(a).Files(name))
	h.Egress, h.Quota, h.Answers, h.Tools = s.P.Egress, s.ov(a).QuotaLeft(), s.answers(a, name), s.tools()
	if name == s.P.world.DB.Host {
		h.User, h.Cwd = s.P.world.DB.OSUser, s.P.world.DB.DataDir
		h.PG = s.personaPG(a)
	} else if h.PG = s.P.world.MazeDB(name); h.PG != nil {
		h.PG.Password = s.issueIn(a, h.PG.Password)
		for _, t := range h.PG.Tables { // credential tables' secrets, per session
			for _, row := range t.Rows {
				for i, c := range row {
					if c != nil && strings.Contains(*c, "${issued:") {
						v := s.issueIn(a, *c)
						row[i] = &v
					}
				}
			}
		}
		for _, sc := range s.ov(a).HostScratch(strings.ToLower(name)) { // tables the session made or changed there
			h.PG.Keep([]shell.PGTable{{Name: sc.Name, Columns: sc.Columns, Types: sc.Types, Rows: sc.Rows, PKey: sc.PKey, PKeyName: sc.PKeyName}})
		}
	}
	return h
}

// backupSets are the nightly dumps made for recent sessions, by session and last night's date: each
// command builds a view, and the dumps change once a day.
// shortcut: emptied whole when full; keep the recent ones if that costs time.
var backupSets = struct {
	sync.Mutex
	m map[string]*shell.Host
}{m: map[string]*shell.Host{}}

// addBackups puts the files the database host's backup cron has left on h: the tables as the persona
// has them, without what the session changed since.
func (s *Server) addBackups(a *Adversary, h *shell.Host) {
	now := time.Now().UTC()
	pg := s.personaPGOn(a, new(world.Overlay))
	key := s.wkey(h.Hostname) + "|" + s.T.Root(a).ID + "|" + pg.Password + now.Format("|2006-01-02 15:04")
	backupSets.Lock()
	set := backupSets.m[key]
	backupSets.Unlock()
	if set == nil {
		set = h.Clone()
		set.Bulk = nil
		if err := set.AddPGBackups(pg, now); err != nil {
			return
		}
		backupSets.Lock()
		if len(backupSets.m) >= 32 {
			clear(backupSets.m)
		}
		backupSets.m[key] = set
		backupSets.Unlock()
	}
	for p, b := range set.Bulk {
		h.AddBulk(p, b, set.Meta[p], time.Unix(set.Mtimes[p], 0))
	}
}

// personaPG is the persona database as psql on its own host reaches it (local socket or localhost).
func (s *Server) personaPG(a *Adversary) *shell.PGServer { return s.personaPGOn(a, s.ov(a)) }

func (s *Server) personaPGOn(a *Adversary, ov *world.Overlay) *shell.PGServer {
	w := s.P.world
	pg := &shell.PGServer{Banner: w.DB.Banner, Version: w.DBVersion, User: w.DB.User, Password: s.T.Peek(a, "postgres", w.DB.User),
		Database: w.DBName, OSUser: w.DB.OSUser, DataDir: w.DB.DataDir}
	for _, t := range w.Tables {
		rows, _ := t.View(ov, func(realm, user string) string { return s.T.Peek(a, realm, user) })
		pt := shell.PGTable{Name: t.Name, Columns: t.Columns, Types: t.Types}
		for _, row := range rows {
			cells := make([]*string, len(row))
			for i := range row {
				if row[i] != world.Null {
					cells[i] = &row[i]
				}
			}
			pt.Rows = append(pt.Rows, cells)
		}
		pg.Tables = append(pg.Tables, pt)
	}
	for _, sc := range ov.ScratchTables() {
		pg.Tables = append(pg.Tables, shell.PGTable{Name: sc.Name, Columns: sc.Columns, Types: sc.Types, Rows: sc.Rows, PKey: sc.PKey, PKeyName: sc.PKeyName})
	}
	return pg
}

// snapshot is the fake database as this adversary sees it.
// Credential cells hold peeked secrets, issued once a response shows them (ServeHTTP).
func (s *Server) snapshot(a *Adversary) sqlengine.DB {
	w := s.P.world
	h := s.hostView(a, w.DB.Host)
	db := sqlengine.DB{Banner: w.DB.Banner, Version: w.DBVersion, User: w.DB.User, Database: w.DBName, Addr: h.Addr,
		ClientAddr: w.WebAddr, DataDir: w.DB.DataDir, Extensions: slices.Clone(w.DB.Extensions), Host: h, Quota: s.ov(a).QuotaLeft(),
		Password: s.T.Peek(a, "postgres", w.DB.User)}
	if ext, ok := s.ov(a).Get("pg_extension", "", "names"); ok && ext != "" {
		db.Extensions = append(db.Extensions, strings.Split(ext, ",")...)
	}
	for _, t := range w.Tables {
		rows, keys := t.View(s.ov(a), func(realm, user string) string { return s.T.Peek(a, realm, user) })
		rel := &sqlengine.Rel{Name: t.Name, Columns: t.Columns, Types: t.Types, Keys: keys}
		for _, row := range rows {
			cells := make([]*string, len(row))
			for i := range row {
				if row[i] != world.Null {
					cells[i] = &row[i]
				}
			}
			rel.Rows = append(rel.Rows, cells)
		}
		db.Rels = append(db.Rels, rel)
	}
	for _, sc := range s.ov(a).ScratchTables() {
		db.Rels = append(db.Rels, &sqlengine.Rel{Name: sc.Name, Columns: sc.Columns, Types: sc.Types, Rows: sc.Rows, Scratch: true, PKey: sc.PKey, PKeyName: sc.PKeyName})
	}
	return db
}

// queryParam reads a query-string value the way ASP.NET does: only & separates pairs (Go's
// URL.Query drops any pair containing ';', which would hide stacked queries), + is a space, and
// a malformed %-escape is kept as typed.
func queryParam(raw, name string) (string, bool) {
	unesc := func(s string) string {
		if u, err := url.QueryUnescape(s); err == nil {
			return u
		}
		return strings.ReplaceAll(s, "+", " ")
	}
	for _, part := range strings.Split(raw, "&") {
		k, v, _ := strings.Cut(part, "=")
		if strings.EqualFold(unesc(k), name) {
			return unesc(v), true
		}
	}
	return "", false
}

// applySQL keeps what a query on the persona database did: rows, scratch tables, extensions and
// files in the overlay, and the cloud calls and ssh hops its programs made.
func (s *Server) applySQL(a *Adversary, res *sqlengine.Result) {
	ov := s.ov(a)
	for _, u := range res.Updates {
		v := world.Null
		if u.Val != nil {
			v = *u.Val
		}
		ov.Set(u.Table, u.Key, u.Col, v)
	}
	for _, in := range res.Inserts {
		row := make([]string, len(in.Row))
		for i, c := range in.Row {
			row[i] = world.Null
			if c != nil {
				row[i] = *c
			}
		}
		ov.AddRow(in.Table, row)
	}
	for _, d := range res.Deletes {
		ov.Set(d.Table, d.Key, "", "")
	}
	for _, sc := range res.Scratch {
		ov.PutScratch(&world.Scratch{Name: sc.Name, Columns: sc.Columns, Types: sc.Types, Rows: sc.Rows, PKey: sc.PKey, PKeyName: sc.PKeyName})
	}
	for _, d := range res.Dropped {
		ov.DropScratch("", d)
	}
	if len(res.Created) > 0 { // extensions the session created, kept as one overlay cell
		old, _ := ov.Get("pg_extension", "", "names")
		ov.Set("pg_extension", "", "names", strings.TrimPrefix(old+","+strings.Join(res.Created, ","), ","))
	}
	ov.PutFiles(s.P.world.DB.Host, res.Files)
	s.payloads(a, s.P.world.DB.Host, "linux", res.Files, res.Runs)
	s.cloudResults(a, res.Cloud, res.Azure)
	s.linuxResults(a, s.P.world.DB.Host, res.Remote, res.Reached)
}
