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
	"time"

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
	if s.OTX, err = s.T.IOC.NewOTX("https://otx.example.net", "otx-key-never-shown", "", s.Tel); err != nil {
		t.Fatal(err)
	}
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
	s.Tel.Log("request", map[string]any{"adversary": b.ID, "listener": "k8s-api", "method": "GET", "uri": "/version"})
	s.T.merge(a, b) // linked: one adversary, two addresses
	s.Tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "hmp-db01", "cmd": "cat /etc/shadow"})
	s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": "hmp-db01", "cmdline": "/usr/bin/cat /etc/shadow"})
	maze := s.P.world.MazeNext(a.ID, "BWP-WEB01")[0]
	s.Tel.Reached(a.ID, "", maze, "BWP-WEB01")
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
	if strings.Contains(body, tok) || strings.Contains(body, "sk-never-shown") || strings.Contains(body, "otx-key-never-shown") || !strings.Contains(body, `"otx":{"on":true`) {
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
	if st.Persona != p.Name || len(st.Listeners) != 1 || len(st.Adversaries) != 3 || st.Counts["adversary_detected"] != 1 || st.Model["host"] != "models.example.net" ||
		st.Model["name"] != "m1" || st.Model["api"] != "chat" {
		t.Fatalf("status %s", body)
	}
	// the page shows the model's API beside its host and name
	if js := do("GET", "/app.js", "", nil).Body.String(); !strings.Contains(js, `s.model.name + ", " + s.model.api + " API)"`) {
		t.Fatal("app.js does not show the model's API")
	}
	s.Model.API = model.Messages
	if r := do("GET", "/api/status", "", map[string]string{"Cookie": c[0].Name + "=" + c[0].Value}); !strings.Contains(r.Body.String(), `"api":"messages"`) {
		t.Fatalf("status %s", r.Body.String())
	}
	s.Model.API = ""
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
	page := do("GET", "/", "", nil)
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' https://cloudflare-dns.com https://rdap.org") ||
		!strings.Contains(csp, " https://ipinfo.io https://api.ipinfo.io;") ||
		strings.Contains(csp, "greynoise") || strings.Contains(csp, "abuseipdb") { // they turn browsers away: their tabs only link
		t.Fatalf("CSP %s", csp)
	}
	for _, tab := range []string{"whois", "ipinfo", "shodan", "isc", "otx", "vt", "greynoise", "abuseipdb"} {
		if !strings.Contains(page.Body.String(), `data-tab="`+tab+`"`) {
			t.Fatalf("no %s tab", tab)
		}
	}

	// Where it is now, what it did last, what it cost it; the path only on request.
	if x.At == nil || *x.At != (Place{Node: "svc:web", Zone: "edge"}) { // a world's site La Brea has not described: the root's
		t.Fatalf("at %+v", x.At)
	}
	var evs []string
	for _, r := range x.Last.Recent {
		evs = append(evs, strings.TrimSpace(r.Event+" "+r.What))
	}
	if strings.Join(evs, "|") != "request GET /version|ssh_cmd cat /etc/shadow|request" {
		t.Fatalf("recent %q", evs)
	}
	for _, k := range []string{`"slowed_ms":`, `"held_ms":`, `"holds":`} {
		if !strings.Contains(body, k) {
			t.Fatalf("no %s in %s", k, body)
		}
	}
	if strings.Contains(body, `"hops"`) || strings.Contains(body, `"creds"`) || strings.Contains(body, `"asn"`) {
		t.Fatal("a path or credentials without ?adv, or networks without -asn-db")
	}
	// the credentials it tried: each once with its count, the password in clear (an IOC)
	s.Tel.Log("cred_tried", credEvent(a.ID, "ssh", "root", "Winter2026!", false))
	s.Tel.Log("cred_tried", credEvent(a.ID, "ssh", "root", "Winter2026!", false))
	s.Tel.Log("cred_tried", credEvent(a.ID, "drupal", "admin", "", true))
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	var sp struct {
		Path struct {
			ID      string
			Dropped int
			Hops    []pathHop
		}
		Creds []Cred
	}
	if err := json.Unmarshal(do("GET", "/api/status?adv="+a.ID, "", bearer).Body.Bytes(), &sp); err != nil {
		t.Fatal(err)
	}
	role, tier, _ := s.P.world.MazePlace(maze)
	var got []string
	for i, h := range sp.Path.Hops {
		got = append(got, fmt.Sprintf("%s/%s/%s %s/%s/%s/%d", h.World, h.Node, h.From, h.At.Node, h.At.Zone, h.At.Role, h.At.Tier))
		if i > 0 && h.First.Before(sp.Path.Hops[i-1].First) {
			t.Fatalf("hop %d out of order", i)
		}
	}
	want := []string{"/k8s-api/ svc:k8s-api/edge//0", "/hmp-db01/ hmp-db01/net//0", "/bwp-web01/ bwp-web01/net//0",
		fmt.Sprintf("/%s/bwp-web01 %[1]s/maze/%s/%d", strings.ToLower(maze), role, tier), "w1/web site/ svc:web/edge//0"}
	if sp.Path.ID != a.ID || sp.Path.Dropped != 0 || tier < 1 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("path %s:\n%s\nwant\n%s", sp.Path.ID, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c := sp.Creds; len(c) != 2 || c[0].Realm != "drupal" || !c[0].OK || c[0].Password != "" || c[1].User != "root" || c[1].Password != "Winter2026!" || c[1].N != 2 || c[1].OK {
		t.Fatalf("creds %+v", c)
	}
	// the replies of its last actions: only with ?adv=, as the list goes out on every poll
	s.Tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "host": "hmp-db01", "cmd": "id", replyKey: "uid=0(root) gid=0(root)"})
	if body := do("GET", "/api/status", "", bearer).Body.String(); strings.Contains(body, "uid=0") {
		t.Fatalf("a reply without ?adv: %.300s", body)
	}
	var sr struct{ Recent []Action }
	json.Unmarshal(do("GET", "/api/status?adv="+a.ID, "", bearer).Body.Bytes(), &sr)
	if r := sr.Recent; len(r) == 0 || r[len(r)-1].What != "id" || r[len(r)-1].Reply != "uid=0(root) gid=0(root)" {
		t.Fatalf("recent %+v", r)
	}
	// with -asn-db, each listed address's network
	s.T.IOC.ASN, _ = parseASN(strings.NewReader("198.51.100.0\t198.51.100.255\t64496\tZZ\tEXAMPLE-NET\n"))
	var sa struct {
		ASN map[string]struct {
			AS            uint32
			Name, Country string
		}
	}
	json.Unmarshal(do("GET", "/api/status", "", bearer).Body.Bytes(), &sa)
	if fmt.Sprint(sa.ASN) != "map[198.51.100.7:{64496 EXAMPLE-NET ZZ}]" {
		t.Fatalf("asn %v", sa.ASN)
	}
	s.T.IOC.ASN = nil
	s.Tel.Log("request", map[string]any{"adversary": "swept", "method": "GET", "uri": "/"}) // its path outlives its row
	for _, id := range []string{"nobody", "swept"} {
		var top map[string]json.RawMessage
		json.Unmarshal(do("GET", "/api/status?adv="+id, "", bearer).Body.Bytes(), &top)
		if _, ok := top["path"]; ok || top["adversaries"] == nil {
			t.Fatalf("a path for %s, an adversary the table does not list", id)
		}
	}

	// The map's places.
	if r := do("GET", "/api/world", "", nil); r.Code != 401 {
		t.Fatalf("map without a token: %d", r.Code)
	}
	r = do("GET", "/api/world", "", bearer)
	var m mapData
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil || r.Code != 200 || !strings.Contains(r.Body.String(), `"worlds":[]`) {
		t.Fatalf("map %d %v: %.300s", r.Code, err, r.Body.String())
	}
	nodes := map[string]mapNode{}
	for _, n := range m.Nodes {
		nodes[n.ID] = n
	}
	web := s.P.world.WinHost(s.P.world.Web.Host)
	if n := nodes["svc:web"]; n.Zone != "edge" || n.Addr != ":8080" || n.Label != "web" || !n.Exposed {
		t.Fatalf("svc:web %+v", n)
	}
	if n := nodes["svc:smb"]; n.Zone != "edge" || n.Exposed || !strings.Contains(r.Body.String(), `"exposed":false`) {
		t.Fatalf("svc:smb %+v", n)
	}
	if n := nodes[strings.ToLower(web.Hostname)]; n.Zone != "net" || n.Addr != web.Addr || n.OS != "windows" || n.Group != net24(web.Addr) || n.Group == "" {
		t.Fatalf("web host %+v", n)
	}
	tiers, roles := map[int]bool{}, map[string]bool{}
	for _, r := range m.Roles {
		if roles[r.Role] || r.Tier < 1 || r.Tier > 4 {
			t.Fatalf("role %+v twice or out of tiers 1-4", r)
		}
		roles[r.Role], tiers[r.Tier] = true, true
	}
	if !tiers[1] || !tiers[2] || !tiers[3] || !tiers[4] || len(m.Worlds) != 0 || m.Domain == "" {
		t.Fatalf("roles %v, worlds %v, domain %q", m.Roles, m.Worlds, m.Domain)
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

// The map's services: those a tarpit listener serves are open to the internet; the company's others,
// the serving plug-ins' and the core's, are listed as reached only from inside, each under the ID
// place gives the events that reach it there.
func TestWorldMapExposed(t *testing.T) {
	s := loadWith(t, "drupal-newsroom", "vcenter-vmdir")
	var tel bytes.Buffer
	s.Tel = NewTelemetry(&tel)
	cms := s.service("cms").VHosts[0]
	ls := []Listening{{"web", "10.0.1.10:80"}, {"rdp", "10.0.1.10:3389"}, {"ssh as bwp-db01", "10.0.1.10:22"},
		{"vcenter", "10.0.1.10:443"}, {"vite", "10.0.1.10:5173"}}
	edge := func(ls []Listening) (map[string]mapNode, []string) {
		nodes, order := map[string]mapNode{}, []string{}
		for _, n := range s.worldMap(ls).Nodes {
			if n.Zone == "edge" {
				nodes[n.ID] = n
				order = append(order, n.ID)
			}
		}
		return nodes, order
	}
	nodes, order := edge(ls)
	// cms is open on the web listener's address, by its vhost
	open := map[string]bool{"svc:web": true, "svc:rdp": true, "svc:ssh": true, "svc:vcenter": true, "svc:vite": true, "svc:cms": true,
		"svc:postgres": false, "svc:smb": false, "svc:kerberos": false, "svc:ldap": false, "svc:gc": false, "svc:dns": false,
		"svc:winrm": false, "svc:k8s-api": false, "svc:kubelet": false, "svc:rules": false, "svc:vmdir": false,
		"svc:vmdir-ldaps": false, "svc:vcenter-vami": false}
	for id, want := range open {
		if n, ok := nodes[id]; !ok || n.Exposed != want || n.Group != "services" {
			t.Errorf("%s: %+v, want exposed %v", id, n, want)
		}
	}
	if len(nodes) != len(open) {
		t.Errorf("edge nodes %v", order)
	}
	if n := nodes["svc:cms"]; n.Addr != "10.0.1.10:80" {
		t.Errorf("svc:cms %+v, want the web listener's address", n)
	}
	// given their listener, they are open; the global catalog's events are ldap's, so ldap is open too
	with := append(ls[:len(ls):len(ls)], Listening{"gc", "10.0.1.10:3268"}, Listening{"dns", "10.0.1.10:53"},
		Listening{"k8s-api", "10.0.1.10:6443"}, Listening{"kubelet", "10.0.1.10:10250"})
	all, _ := edge(with)
	for _, id := range []string{"svc:gc", "svc:dns", "svc:k8s-api", "svc:kubelet", "svc:ldap"} {
		if n := all[id]; !n.Exposed {
			t.Errorf("%s with its listener: %+v", id, n)
		}
	}
	if n := all["svc:ldap"]; n.Addr != "10.0.1.10:3268" {
		t.Errorf("svc:ldap %+v, want the gc listener's address", n)
	}
	if len(all) != len(open) {
		t.Errorf("edge nodes with the listeners: %d, want %d", len(all), len(open))
	}
	for i := 1; i < len(order); i++ { // the open ones first
		if nodes[order[i]].Exposed && !nodes[order[i-1]].Exposed {
			t.Errorf("open %s after one reached only from inside: %v", order[i], order)
		}
	}

	// events as the listeners, tunnels and shells log them land on those nodes
	a, _ := s.T.Resolve(nil, "fp|198.51.100.7")
	for _, ev := range []struct {
		event string
		f     map[string]any
	}{
		{"listener", map[string]any{"service": "smb", "ip": "10.20.3.7", "event": "logon", "user": "x", "result": "ok"}},
		{"listener", map[string]any{"service": "kerberos", "ip": "10.20.3.7", "result": "ok"}},
		{"listener", map[string]any{"service": "ldap", "ip": "10.20.3.7", "event": "connect"}},
		{"listener", map[string]any{"service": "rdp", "ip": "10.20.3.7", "event": "connect"}},
		{"listener", map[string]any{"service": "winrm", "ip": "10.20.3.7", "event": "request"}},
		{"listener", map[string]any{"service": "ssh", "host": "bwp-db01", "user": "x", "result": "ok"}},
		{"listener", map[string]any{"service": "postgres", "host": s.P.world.DB.Host, "user": "x", "result": "ok"}},
		{"request", map[string]any{"listener": "k8s-api", "method": "GET", "uri": "/version"}},
		{"request", map[string]any{"listener": "kubelet", "method": "GET", "uri": "/pods"}},
		{"request", map[string]any{"listener": "vcenter-vami", "method": "GET", "uri": "/"}},
		{"request", map[string]any{"listener": "vcenter", "method": "GET", "uri": "/ui/"}},
		{"vmdir", map[string]any{"service": "vmdir", "ip": "10.20.3.7", "trigger": "bind"}},
		{"request", map[string]any{"vhost": strings.ToUpper(cms) + ":80", "listener": "", "method": "GET", "uri": "/"}},
		{"request", map[string]any{"listener": "", "method": "GET", "uri": "/"}},
	} {
		ev.f["adversary"] = a.ID
		s.Tel.Log(ev.event, ev.f)
	}
	hops, _, _ := s.Tel.Path(a.ID)
	got := map[string]bool{}
	for _, h := range hops {
		if p := s.place(h.World, h.Kind, h.Node); p.Zone == "edge" {
			if _, ok := nodes[p.Node]; !ok {
				t.Errorf("hop %+v is at %s, which the map does not list", h, p.Node)
			}
			got[p.Node] = true
		}
	}
	for _, id := range []string{"svc:smb", "svc:kerberos", "svc:ldap", "svc:rdp", "svc:winrm", "svc:ssh", "svc:postgres", "svc:k8s-api",
		"svc:kubelet", "svc:vcenter-vami", "svc:vcenter", "svc:vmdir", "svc:cms", "svc:web"} {
		if !got[id] {
			t.Errorf("no event placed at %s: %v", id, got)
		}
	}

	// no listener at all: every service is reached only from inside
	nodes, _ = edge(nil)
	for id, n := range nodes {
		if _, ok := open[id]; n.Exposed || !ok {
			t.Errorf("%s with no listener: %+v", id, n)
		}
	}
	if len(nodes) != len(open) {
		t.Errorf("edge nodes with no listener: %d, want %d", len(nodes), len(open))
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
		"5.226.140.0":               "InfraWatch",
		"5.226.140.127":             "InfraWatch",
		"5.226.140.128":             "", // past its /25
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

func TestAdminClustersAndOperator(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.NoDelay = true
	s.T.IOC, _ = LoadIOCs("", p)
	s.T.SetOperatorNets(netsOf(t, "192.0.2.0/24"))
	const tok = "admin-token-0123456789"
	up := []Listening{{"web", ":8080"}}
	h := s.Admin(tok, "", &up)
	get := func(path string) string {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	type status struct {
		Adversaries    []AdversaryView
		Counts         map[string]int
		OperatorCounts map[string]int     `json:"operator_counts"`
		OperatorNets   []string           `json:"operator_nets"`
		TrackerStore   *TrackerStoreStats `json:"tracker_store"`
	}
	var st status
	if err := json.Unmarshal([]byte(get("/api/status")), &st); err != nil || st.TrackerStore != nil {
		t.Fatalf("without a store: %v %+v", err, st.TrackerStore)
	}
	s.Store = NewTrackerStore(trackPath(t), s.T)
	a, _ := s.T.Resolve(nil, "ua:one|198.51.100.7")
	b, _ := s.T.Resolve(nil, "ua:two|198.51.100.7")
	o, _ := s.T.Resolve(nil, "ua:check|192.0.2.10")
	s.T.Advance(o, 1)
	if err := s.Store.Save(); err != nil {
		t.Fatal(err)
	}
	st = status{}
	if err := json.Unmarshal([]byte(get("/api/status")), &st); err != nil {
		t.Fatal(err)
	}
	view := map[string]AdversaryView{}
	for _, v := range st.Adversaries {
		view[v.ID] = v
	}
	va, vb, vo := view[a.ID], view[b.ID], view[o.ID]
	if va.ClusterID == "" || va.ClusterID != vb.ClusterID || va.ClusterSize != 2 || fmt.Sprint(va.ClusterRules) != "[ip]" || va.Operator {
		t.Fatalf("cluster %+v %+v", va, vb)
	}
	if !vo.Operator || vo.ClusterID != o.ID {
		t.Fatalf("operator %+v", vo)
	}
	if st.OperatorCounts["adversary_new"] != 1 || st.OperatorCounts["adversary_detected"] != 1 || st.Counts["adversary_detected"] != 0 || st.Counts["adversary_new"] != 2 {
		t.Fatalf("counts %v, operator %v", st.Counts, st.OperatorCounts)
	}
	if fmt.Sprint(st.OperatorNets) != "[192.0.2.0/24]" || st.TrackerStore == nil || st.TrackerStore.Adversaries != 3 {
		t.Fatalf("nets %v, store %+v", st.OperatorNets, st.TrackerStore)
	}
	page := get("/")
	for _, id := range []string{`id="f-cluster"`, `id="f-op"`, `id="t-clusters"`, `id="store"`} {
		if !strings.Contains(page, id) {
			t.Errorf("page lacks %s", id)
		}
	}
}

func TestAdminCountsSince(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.NoDelay = true
	since := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s.Tel.ImportCounts(&cntRec{Since: since, Counts: map[string]int{"ssh_cmd": 7}}) // as a load from tracker.jsonl does
	const tok = "admin-token-0123456789"
	up := []Listening{{"web", ":8080"}}
	h := s.Admin(tok, "", &up)
	get := func(path string) string {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	body := get("/api/status")
	var st struct {
		Counts      map[string]int
		CountsSince time.Time `json:"counts_since"`
		Window      int       `json:"adversary_window_s"`
	}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"counts_since":"2026-12-01T08:00:00Z"`) || !st.CountsSince.Equal(since) || st.Counts["ssh_cmd"] != 7 || st.Window != 6*3600 {
		t.Fatalf("counts %v since %v window %d", st.Counts, st.CountsSince, st.Window)
	}
	page := get("/")
	for _, id := range []string{`id="t-events-since"`, `id="counts-since"`, `id="adv-window"`, `class="win small muted"`} {
		if !strings.Contains(page, id) {
			t.Errorf("page lacks %s", id)
		}
	}
}
