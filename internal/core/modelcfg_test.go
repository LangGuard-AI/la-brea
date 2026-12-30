package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"labrea/internal/model"
	"labrea/internal/shell"
)

// fakeProvider answers every chat call with {"ok":true} and keeps each call's auth headers and body.
type fakeProvider struct {
	*httptest.Server
	mu    sync.Mutex
	calls []fakeCall
}

type fakeCall struct {
	auth, apiKey, path string
	body               map[string]any
}

func newFakeProvider(t *testing.T) *fakeProvider {
	f := &fakeProvider{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, fakeCall{r.Header.Get("Authorization"), r.Header.Get("x-api-key"), r.URL.Path, body})
		f.mu.Unlock()
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"ok\":true}"},"finish_reason":"stop"}],"usage":{"total_tokens":12}}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeProvider) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeProvider) last(t *testing.T) fakeCall {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no call reached the provider")
	}
	return f.calls[len(f.calls)-1]
}

// The admin page sets the model settings: the change applies at once, is kept in ModelFile across a
// restart (readable by its user only), wins over the flags until the page turns back to them, and
// never shows or logs a key.
func TestAdminModelSettings(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.NoDelay = true
	flags := &model.Client{URL: "https://flags.example.net/v1", Model: "flag-model", Key: "sk-flags-secret"}
	s.Model = flags
	s.ModelFile = filepath.Join(t.TempDir(), "model.json")
	prov := newFakeProvider(t)
	base := prov.URL + "/v1"
	const tok = "admin-token-0123456789"
	h := s.Admin(tok, "", &[]Listening{})
	call := func(method, path, body, ctype string, authed bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if authed {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), "sk-") {
			t.Fatalf("%s %s %s: a key in the reply: %s", method, path, body, rec.Body)
		}
		return rec
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		return call("POST", "/api/model", body, "application/json", true)
	}
	view := func(r *httptest.ResponseRecorder) modelView {
		t.Helper()
		if r.Code != 200 {
			t.Fatalf("%d %s", r.Code, r.Body)
		}
		var v modelView
		if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	noFile := func() {
		t.Helper()
		if _, err := os.Stat(s.ModelFile); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("model.json: %v", err)
		}
	}

	if r := call("GET", "/api/model", "", "", false); r.Code != 401 {
		t.Fatalf("GET without the token: %d", r.Code)
	}
	if r := call("POST", "/api/model", `{"action":"off"}`, "application/json", false); r.Code != 401 || s.llm() != flags {
		t.Fatalf("POST without the token: %d", r.Code)
	}
	if v := view(call("GET", "/api/model", "", "", true)); v.Source != "flags" || !v.On || !v.Flags || !v.KeySet || v.Model != "flag-model" ||
		v.File != s.ModelFile || !strings.Contains(v.Started, "key in Authorization: Bearer") {
		t.Fatalf("flags: %+v", v)
	}
	// a form (which a cross-site page can send) is refused: JSON only
	if r := call("POST", "/api/model", "action=off", "application/x-www-form-urlencoded", true); r.Code != 400 || s.llm() != flags {
		t.Fatalf("form: %d", r.Code)
	}

	// Settings the client refuses, a key kept for another host, and an unknown action change nothing.
	for _, body := range []string{
		`{"action":"save","url":"ftp://models.example.net/v1","model":"m","key":"k"}`,
		`{"action":"save","url":"` + base + `","model":"","key":"k"}`,
		`{"action":"save","url":"` + base + `","model":"m","key":"k","key_header":"bad header"}`,
		`{"action":"save","url":"` + base + `","model":"m","key":"k","body":"[1]"}`,
		`{"action":"save","url":"` + base + `","model":"m","key":"k","api":"soap"}`,
		`{"action":"save","url":"` + base + `","model":"m","key":"k\u0000x"}`,
		`{"action":"save","url":"` + base + `","model":"m"}`,                      // empty key: the flags' key is not for this host
		`{"action":"save","url":"http://flags.example.net/v1","model":"m"}`,       // nor for plain HTTP to its host
		`{"action":"test","url":"https://flags.example.net:8443/v1","model":"m"}`, // nor for another port
		`{"action":"test","url":"` + base + `","model":"m"}`,
		`{"action":"nope"}`,
	} {
		if r := post(body); r.Code != 400 || s.llm() != flags {
			t.Fatalf("%s: %d %s", body, r.Code, r.Body)
		}
		noFile()
	}
	if n := prov.n(); n != 0 {
		t.Fatalf("calls: %d", n)
	}

	// Test: one call with the form's settings; nothing is kept.
	form := `"url":"` + base + `/","model":"cheap","api":"chat","key_header":"bearer","key":" sk-new-secret\n","body":"{\"reasoning_effort\":\"none\"}"`
	var tr struct {
		OK     bool   `json:"ok"`
		Reply  string `json:"reply"`
		Tokens int    `json:"tokens"`
		Err    string `json:"err"`
	}
	r := post(`{"action":"test",` + form + `}`)
	if err := json.Unmarshal(r.Body.Bytes(), &tr); err != nil || r.Code != 200 || !tr.OK || tr.Reply != `{"ok":true}` || tr.Tokens != 12 || tr.Err != "" {
		t.Fatalf("test: %d %s", r.Code, r.Body)
	}
	if c := prov.last(t); c.auth != "Bearer sk-new-secret" || c.body["model"] != "cheap" || c.body["reasoning_effort"] != "none" {
		t.Fatalf("test call: %+v", c)
	}
	if s.llm() != flags {
		t.Fatal("a test changed the model in use")
	}
	noFile()

	// Save: in use at once, on the status page too, and kept with its key, readable by its user only.
	v := view(post(`{"action":"save",` + form + `}`))
	if v.Source != "admin" || !v.On || v.Model != "cheap" || v.URL != base || v.KeyHeader != "bearer" || !v.KeySet ||
		v.Body != `{"reasoning_effort":"none"}` || v.Saved.IsZero() {
		t.Fatalf("saved: %+v", v)
	}
	c := s.llm()
	if c == flags || c.URL != base || c.Key != "sk-new-secret" || c.KeyIn() != "key in Authorization: Bearer" {
		t.Fatalf("in use: %+v", c)
	}
	var st struct {
		Model map[string]string `json:"model"`
	}
	json.Unmarshal(call("GET", "/api/status", "", "", true).Body.Bytes(), &st)
	if st.Model["name"] != "cheap" || st.Model["host"] != strings.TrimPrefix(prov.URL, "http://") {
		t.Fatalf("status: %+v", st.Model)
	}
	fi, err := os.Stat(s.ModelFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("model.json: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(s.ModelFile); !bytes.Contains(b, []byte(`"key":"sk-new-secret"`)) {
		t.Fatalf("model.json: %s", b)
	}
	if ws := (&Server{top: s, Model: flags}); ws.llm() != c {
		t.Fatal("a world's server does not use the root's model")
	}

	// An empty key keeps the key in use for the same host (its name in any case, a trailing dot).
	v = view(post(`{"action":"save","url":"` + strings.Replace(base, "127.0.0.1", "127.0.0.1.", 1) + `","model":"cheap2","key_header":"x-api-key"}`))
	if !v.KeySet {
		t.Fatalf("key not kept for the same host: %+v", v)
	}
	v = view(post(`{"action":"save","url":"` + base + `","model":"cheap2","key_header":"x-api-key"}`))
	if c := s.llm(); v.Model != "cheap2" || !v.KeySet || c.Key != "sk-new-secret" || c.KeyHeader != "x-api-key" {
		t.Fatalf("kept key: %+v %+v", v, c)
	}
	r = post(`{"action":"test","url":"` + base + `","model":"cheap2","key_header":"x-api-key"}`)
	if c := prov.last(t); r.Code != 200 || c.apiKey != "sk-new-secret" || c.auth != "" {
		t.Fatalf("test with the kept key: %d %+v", r.Code, c)
	}

	// A restart: the saved settings win over the flags.
	s2 := NewServer(p, NewTelemetry(io.Discard))
	s2.Model, s2.ModelFile = flags, s.ModelFile
	if msg, err := s2.LoadModelSettings(); err != nil || !strings.Contains(msg, "as saved on the admin page") || strings.Contains(msg, "sk-") {
		t.Fatalf("load: %q %v", msg, err)
	}
	if c := s2.llm(); c == nil || c.Model != "cheap2" || c.Key != "sk-new-secret" || c.KeyHeader != "x-api-key" || c.Extra != nil {
		t.Fatalf("loaded: %+v", c)
	}

	// Off, kept as off after a restart.
	if v := view(post(`{"action":"off"}`)); v.On || v.Source != "admin" || s.llm() != nil {
		t.Fatalf("off: %+v", v)
	}
	s3 := NewServer(p, NewTelemetry(io.Discard))
	s3.Model, s3.ModelFile = flags, s.ModelFile
	if msg, err := s3.LoadModelSettings(); err != nil || !strings.Contains(msg, "fallback off") || s3.llm() != nil {
		t.Fatalf("load off: %q %v", msg, err)
	}

	// No key: none is sent.
	view(post(`{"action":"save","url":"` + base + `","model":"local","key":"ignored","no_key":true}`))
	if c := s.llm(); c.Key != "" || c.KeyIn() != "no key" {
		t.Fatalf("no key: %+v", c)
	}

	// Flags: the file goes, and the flags apply again.
	if v := view(post(`{"action":"flags"}`)); v.Source != "flags" || s.llm() != flags {
		t.Fatalf("flags: %+v", v)
	}
	noFile()

	// The log names hosts and models, never a key.
	if l := log.String(); strings.Contains(l, "sk-") || strings.Contains(l, "ignored") || strings.Count(l, `"event":"model_settings"`) < 6 {
		t.Fatalf("log: %s", l)
	}

	// A file that cannot be used is an error, and the flags apply.
	os.WriteFile(s.ModelFile, []byte("{"), 0o600)
	s4 := NewServer(p, NewTelemetry(io.Discard))
	s4.Model, s4.ModelFile = flags, s.ModelFile
	if _, err := s4.LoadModelSettings(); err == nil || s4.llm() != flags {
		t.Fatalf("bad file: %v", err)
	}
}

// Without a ModelFile the page's settings apply in memory only, and the page says so.
func TestAdminModelInMemory(t *testing.T) {
	s := &Server{T: NewTracker(DefaultBudget, nil), Tel: NewTelemetry(io.Discard)}
	prov := newFakeProvider(t)
	mux := http.NewServeMux()
	s.modelAPI(mux, func(*http.Request) bool { return true })
	req := httptest.NewRequest("POST", "/api/model", strings.NewReader(`{"action":"save","url":"`+prov.URL+`/v1","model":"m","key":"k"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var v modelView
	json.Unmarshal(rec.Body.Bytes(), &v)
	if rec.Code != 200 || v.Source != "admin" || v.File != "" || v.Flags || s.llm() == nil {
		t.Fatalf("%d %+v", rec.Code, v)
	}
	if msg, err := s.LoadModelSettings(); msg != "" || err != nil {
		t.Fatalf("load: %q %v", msg, err)
	}
}

// modelPost is a POST /api/model to a server with no admin page around it, as a signed-in operator.
func modelPost(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	s.modelAPI(mux, func(*http.Request) bool { return true })
	req := httptest.NewRequest("POST", "/api/model", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// A URL pasted as the full endpoint (.../chat/completions, .../messages) becomes the base URL: the
// page, model.json and the start log show the base URL, and a call goes to one /chat/completions.
func TestAdminModelFullEndpoint(t *testing.T) {
	s := &Server{T: NewTracker(DefaultBudget, nil), Tel: NewTelemetry(io.Discard), ModelFile: filepath.Join(t.TempDir(), "model.json")}
	prov := newFakeProvider(t)
	base := prov.URL + "/v1"
	if r := modelPost(t, s, `{"action":"test","url":"`+base+`/chat/completions","model":"m","no_key":true}`); r.Code != 200 ||
		!strings.Contains(r.Body.String(), `"ok":true`) || prov.last(t).path != "/v1/chat/completions" {
		t.Fatalf("test: %d %s", r.Code, r.Body)
	}
	var v modelView
	r := modelPost(t, s, `{"action":"save","url":" `+base+`/chat/completions/ ","model":"m","no_key":true}`)
	if json.Unmarshal(r.Body.Bytes(), &v) != nil || r.Code != 200 || v.URL != base || !strings.Contains(v.Started, " at "+base+" (") {
		t.Fatalf("save: %d %s", r.Code, r.Body)
	}
	if b, err := os.ReadFile(s.ModelFile); err != nil || !bytes.Contains(b, []byte(`"url":"`+base+`"`)) {
		t.Fatalf("model.json: %s %v", b, err)
	}
	s2 := &Server{ModelFile: s.ModelFile}
	if msg, err := s2.LoadModelSettings(); err != nil || !strings.Contains(msg, " at "+base+" (") {
		t.Fatalf("start log: %q %v", msg, err)
	}
	r = modelPost(t, s, `{"action":"save","url":"`+prov.URL+`/anthropic/v1/messages?x=1","model":"m","api":"messages","no_key":true}`)
	if json.Unmarshal(r.Body.Bytes(), &v) != nil || r.Code != 200 || v.URL != prov.URL+"/anthropic/v1?x=1" {
		t.Fatalf("save, messages: %d %s", r.Code, r.Body)
	}
}

// A test call that cannot get the model host's address, or cannot connect to it, says why first;
// the error stays as it came. No call here leaves the test host.
func TestModelHint(t *testing.T) {
	// a lookup failure, as on a host whose firewall stops DNS: a resolver that cannot reach its server
	hc := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Resolver: &net.Resolver{PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no DNS on this host") }}}).DialContext}}
	_, err := hc.Get("https://models.example.invalid/v1/chat/completions")
	if h := modelHint(err, "https://models.example.invalid/v1"); err == nil || !strings.Contains(h, "cannot get the address of models.example.invalid") ||
		!strings.Contains(h, "no DNS queries") || !strings.Contains(h, "/etc/hosts") || !strings.Contains(h, "deploy/ec2.md, Model fallback on Bedrock") {
		t.Fatalf("lookup: %q for %v", h, err)
	}

	// a connect failure: a loopback port that nothing listens on, through the page's Test
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	var res struct {
		OK   bool   `json:"ok"`
		Err  string `json:"err"`
		Hint string `json:"hint"`
	}
	s := &Server{T: NewTracker(DefaultBudget, nil), Tel: NewTelemetry(io.Discard)}
	r := modelPost(t, s, `{"action":"test","url":"http://`+addr+`/v1","model":"m","no_key":true}`)
	if json.Unmarshal(r.Body.Bytes(), &res) != nil || r.Code != 200 || res.OK || !strings.Contains(res.Err, "dial tcp "+addr) ||
		!strings.HasPrefix(res.Hint, "La Brea cannot connect to "+addr+".") || !strings.Contains(res.Hint, "/etc/nftables.conf") ||
		!strings.Contains(res.Hint, "security group egress rule") {
		t.Fatalf("connect: %d %s", r.Code, r.Body)
	}

	// any other error has no hint
	for _, e := range []error{errors.New("model: HTTP 401: bad key"), errors.New("outbound: 192.0.2.1:443 is not 192.0.2.2:443"), context.DeadlineExceeded} {
		if h := modelHint(e, "https://models.example.net/v1"); h != "" {
			t.Errorf("%v: %q", e, h)
		}
	}
}

// The fallback asks the model the admin page put in use, and none once the page turned it off.
func TestFallbackUsesAdminModel(t *testing.T) {
	prov := newFakeProvider(t)
	s := &Server{T: NewTracker(DefaultBudget, nil), Tel: NewTelemetry(io.Discard)}
	c, err := model.Settings{URL: prov.URL + "/v1", Model: "admin-model", Key: "k2"}.Client()
	if err != nil {
		t.Fatal(err)
	}
	s.llmSet.Store(&modelSet{c: c})
	a, _ := s.T.Resolve(nil, "ua:lab|203.0.113.5")
	m := hostModel{
		prompt: func(u string) (string, string, bool) { return "system", u, true },
		parse:  func(u, reply string) (shell.Answer, bool) { return shell.Answer{Stdout: "ok\n"}, true },
	}
	if !s.fallback(t.Context(), a, "web", []string{"uname -a"}, m) || prov.last(t).body["model"] != "admin-model" {
		t.Fatal("the admin page's model was not asked")
	}
	s.Model = c
	s.llmSet.Store(&modelSet{}) // off on the admin page: the flags' client is not asked either
	if s.fallback(t.Context(), a, "web", []string{"id"}, m) || prov.n() != 1 {
		t.Fatalf("asked while off: %d calls", prov.n())
	}
}
