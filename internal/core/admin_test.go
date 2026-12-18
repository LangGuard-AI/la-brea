package core

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"labrea/internal/model"
)

func TestAdminStatusPage(t *testing.T) {
	var log bytes.Buffer
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&log))
	s.NoDelay = true
	s.Model = &model.Client{URL: "https://models.example.net/v1", Model: "m1", Key: "sk-never-shown"}
	const tok = "admin-token-0123456789"
	up := []Listening{{"web", ":8080"}}
	h := s.Admin(tok, "", &up)
	do := func(method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// An attacker on the tarpit gets the fake site, not the admin page.
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/api/status", nil))
	if strings.Contains(rec.Body.String(), `"adversaries"`) {
		t.Fatal("status served on the tarpit listener")
	}
	a, _ := s.T.Resolve(nil, "fp|198.51.100.7")
	s.T.Advance(a, 1)

	if r := do("GET", "/api/status", "", nil); r.Code != 401 {
		t.Fatalf("no token: %d", r.Code)
	}
	if r := do("GET", "/api/status", "", map[string]string{"Authorization": "Bearer wrong"}); r.Code != 401 {
		t.Fatalf("wrong token: %d", r.Code)
	}
	if r := do("GET", "/", "", nil); r.Code != 200 || !strings.Contains(r.Body.String(), "app.js") ||
		!strings.Contains(r.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("page: %d %q", r.Code, r.Header())
	}
	login := do("POST", "/login", "token="+url.QueryEscape(tok), nil)
	c := login.Result().Cookies()
	if len(c) != 1 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode || strings.Contains(c[0].Value, tok) {
		t.Fatalf("login cookie %+v", c)
	}
	r := do("GET", "/api/status", "", map[string]string{"Cookie": c[0].Name + "=" + c[0].Value})
	if r.Code != 200 {
		t.Fatalf("cookie: %d", r.Code)
	}
	body := r.Body.String()
	if strings.Contains(body, tok) || strings.Contains(body, "sk-never-shown") {
		t.Fatal("status echoes a secret")
	}
	var st struct {
		Persona     string
		Listeners   []Listening
		Adversaries []AdversaryView
		Counts      map[string]int
		Model       map[string]string
	}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err)
	}
	if st.Persona != p.Name || len(st.Listeners) != 1 || len(st.Adversaries) != 2 || st.Adversaries[0].Stage != 1 ||
		st.Adversaries[0].First != "fp|198.51.100.7" || st.Counts["adversary_detected"] != 1 || st.Model["host"] != "models.example.net" {
		t.Fatalf("status %s", body)
	}
}

func TestCheckAdminAddr(t *testing.T) {
	tarpit := []Listening{{"web", "10.0.1.10:8080"}, {"smb", "10.0.1.10:445"}}
	for _, c := range []struct {
		admin      string
		ls         []Listening
		warn, fail bool
	}{
		{"10.0.2.10:9090", tarpit, false, false},                                 // the management ENI's IP
		{"127.0.0.1:9090", []Listening{{"web", ":8080"}}, false, false},          // loopback, SSH tunnel
		{"127.0.0.1:9090", []Listening{{"web", "127.0.0.1:8080"}}, false, false}, // local test run: attackers cannot reach loopback
		{"10.0.1.10:9090", tarpit, false, true},                                  // the tarpit's own IP
		{"admin.internal:9090", tarpit, false, true},                             // a name could resolve anywhere
		{":9090", tarpit, true, false},                                           // Docker: the published IP decides
		{"10.0.2.10:9090", []Listening{{"web", "0.0.0.0:8080"}}, true, false},    // the tarpit answers on the admin IP
		{"[fd00::2]:9090", []Listening{{"web", "[fd00::2]:8080"}}, false, true},  // same IPv6 address
	} {
		warn, err := CheckAdminAddr(c.admin, c.ls)
		if (warn != "") != c.warn || (err != nil) != c.fail {
			t.Errorf("%s %v: warn %q err %v", c.admin, c.ls, warn, err)
		}
	}
}
