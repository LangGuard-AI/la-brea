package core

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	s.T.IOC, _ = LoadIOCs("", p)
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
	s.T.Resolve(nil, "fp2|198.51.100.7")
	b, _ := s.T.Resolve(nil, "fp|203.0.113.9")
	s.T.merge(a, b) // linked: one adversary, two addresses
	s.Tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "hmp-db01", "cmd": "cat /etc/shadow"})
	s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": "hmp-db01", "cmdline": "/usr/bin/cat /etc/shadow"})
	s.Tel.With("world", "w1").Log("request", map[string]any{"adversary": a.ID, "listener": ""})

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
	if st.Persona != p.Name || len(st.Listeners) != 1 || len(st.Adversaries) != 3 || st.Counts["adversary_detected"] != 1 || st.Model["host"] != "models.example.net" {
		t.Fatalf("status %s", body)
	}
	byFirst := func(st []AdversaryView, first string) AdversaryView {
		for _, x := range st {
			if x.First == first {
				return x
			}
		}
		t.Fatalf("no adversary %s", first)
		return AdversaryView{}
	}
	x := byFirst(st.Adversaries, "fp|198.51.100.7")
	if x.Stage != 1 || fmt.Sprint(x.IPs) != "[198.51.100.7 203.0.113.9]" || x.NIPs != 2 || x.Whitelisted || x.Last == nil ||
		x.Last.Cmd != "cat /etc/shadow" || x.Last.CmdVia != "ssh_cmd" || x.Last.CmdOn != "hmp-db01" || x.Last.Where != "web site" || x.Last.World != "w1" {
		t.Fatalf("adversary %+v %+v", x, x.Last)
	}
	if csp := do("GET", "/", "", nil).Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' https://cloudflare-dns.com https://rdap.org") {
		t.Fatalf("CSP %s", csp)
	}

	// The whitelist: JSON from a signed-in page only.
	cookie := map[string]string{"Cookie": c[0].Name + "=" + c[0].Value}
	wl := func(body string, hdr map[string]string) int {
		req := httptest.NewRequest("POST", "/api/whitelist", strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	js := map[string]string{"Cookie": cookie["Cookie"], "Content-Type": "application/json"}
	for _, c := range []struct {
		body string
		hdr  map[string]string
		want int
	}{
		{`{"entry":"203.0.113.9","on":true}`, map[string]string{"Content-Type": "application/json"}, 401},
		{`entry=203.0.113.9&on=true`, map[string]string{"Cookie": cookie["Cookie"], "Content-Type": "application/x-www-form-urlencoded"}, 400},
		{`{"entry":"0.0.0.0/0","on":true}`, js, 400},
		{`{"entry":"203.0.113.9","on":true}`, js, 200},
	} {
		if got := wl(c.body, c.hdr); got != c.want {
			t.Errorf("POST %s: %d, want %d", c.body, got, c.want)
		}
	}
	var st2 struct {
		Adversaries []AdversaryView
		Whitelist   []string
	}
	json.Unmarshal(do("GET", "/api/status", "", cookie).Body.Bytes(), &st2)
	if !byFirst(st2.Adversaries, "fp|198.51.100.7").Whitelisted || byFirst(st2.Adversaries, "fp2|198.51.100.7").Whitelisted ||
		fmt.Sprint(st2.Whitelist) != "[203.0.113.9/32]" || !strings.Contains(log.String(), `"event":"whitelist"`) {
		t.Fatalf("after whitelisting: %+v", st2)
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

func TestScannerOf(t *testing.T) {
	for ips, want := range map[string]string{
		"162.142.125.10":            "Censys",
		"198.51.100.7 167.94.138.5": "Censys", // any of its addresses
		"2602:80d:1003::17":         "Censys",
		"85.217.149.33":             "Modat",
		"205.210.31.4":              "Palo Alto Cortex Xpanse",
		"87.236.176.9":              "Driftnet",
		"198.51.100.7":              "",
		"not-an-ip":                 "",
	} {
		if got := scannerOf(strings.Fields(ips)); got != want {
			t.Errorf("%s: %q, want %q", ips, got, want)
		}
	}
	if len(scannerNets) < 100 {
		t.Fatalf("%d ranges read", len(scannerNets))
	}
}
