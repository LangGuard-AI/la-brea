package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/vite"
)

// -sensor takes printable names of at most 64 bytes; the name is on every event (Telemetry.Tags)
// and in the feed's identity name, and the identity's ID stays the one without a name.
func TestSensorName(t *testing.T) {
	for _, v := range []string{"", "eu-west-1a", "sensor 2 (lab)", "capteur-é", strings.Repeat("x", SensorMax)} {
		if err := CheckSensor(v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range []string{strings.Repeat("x", SensorMax+1), "a\nb", "a\x00b", "\xff", " a", "a ", "a\u200bb"} {
		var f SensorFlag
		if err := f.Set(v); err == nil || f != "" {
			t.Errorf("%q taken", v)
		}
	}

	var buf bytes.Buffer
	tel := NewTelemetry(&buf)
	tel.Tags = map[string]any{"persona": "brindlewood", "sensor": "eu-west-1a"}
	tel.Log("request", map[string]any{"ip": "198.51.100.7"})
	var ev map[string]any
	json.Unmarshal(buf.Bytes(), &ev)
	if ev["sensor"] != "eu-west-1a" {
		t.Errorf("event %v", ev)
	}

	identity := func(sensor string) map[string]any {
		c, err := LoadIOCs("", nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Sensor = sensor
		for _, o := range checkBundle(t, must(c.Bundle())) {
			if o["type"] == "identity" {
				return o
			}
		}
		t.Fatal("no identity")
		return nil
	}
	plain, named := identity(""), identity("eu-west-1a")
	if plain["name"] != "La Brea sensor" || named["name"] != "La Brea sensor eu-west-1a" || named["id"] != plain["id"] {
		t.Errorf("identities %v and %v", plain, named)
	}
}

// A module's cve is one or more CVE ids; the shipped plug-ins' parse, and a bad one is refused.
func TestCVEIDs(t *testing.T) {
	if got, err := cveIDs(" cve-2026-1234, CVE-2026-123456 CVE-2026-1234"); err != nil || !slices.Equal(got, []string{"CVE-2026-1234", "CVE-2026-123456"}) {
		t.Errorf("%v %v", got, err)
	}
	if got, err := cveIDs(""); err != nil || got != nil {
		t.Errorf("none: %v %v", got, err)
	}
	for _, bad := range []string{"CVE-26-1234", "CVE-2026-123", "2026-1234", "CVE-2026-1234;x"} {
		if _, err := cveIDs(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	s := loadWith(t, "vcenter-vmdir")
	pl := s.service("vcenter").plugin
	for _, m := range pl.Modules {
		if (m.Name == "vmdir" || m.Name == "client") != slices.Equal(m.cves, []string{"CVE-2026-123903"}) {
			t.Errorf("module %s: %v", m.Name, m.cves)
		}
	}
}

// The events of a request that exploits a plug-in's product carry the module's CVE ids in cve
// (when its trigger shows T1190), and the feed's store records them; a request that only reaches
// the product carries none.
func TestCVEOnExploitEvents(t *testing.T) {
	s, log := intelServer(t)
	m := s.service("rules").module("node")
	a, _ := s.T.Resolve(nil, "ua:python|198.51.100.9")
	s.nodeRequest(a, "198.51.100.9", m, &vite.HTTPRequest{Method: "GET", Target: "/info", Proto: "HTTP/1.1"})
	s.nodeRequest(a, "198.51.100.9", m, &vite.HTTPRequest{Method: "POST", Target: "/api/process", Proto: "HTTP/1.1",
		Header: [][2]string{{"Content-Type", "application/json"}},
		Body:   []byte(`{"customLogic": "console.log('[MARKER_STAGE_0] Starting exploit chain');\nlet CMD = 'id; echo RCE_OK';", "cmd": "id"}`)})
	evs := eventsOf(log, "node")
	if len(evs) != 2 || evs[0]["cve"] != nil || !slices.Equal(anyStrings(evs[1]["cve"]), []string{"CVE-2026-143945"}) ||
		!slices.Contains(anyStrings(evs[1]["attack"]), "T1190") {
		t.Fatalf("node events %v", evs)
	}
	s.T.IOC.mu.Lock()
	got := slices.Collect(maps.Keys(s.T.IOC.adv[s.T.Root(a).ID].CVE))
	s.T.IOC.mu.Unlock()
	if !slices.Equal(got, []string{"CVE-2026-143945"}) {
		t.Errorf("store %v", got)
	}

	// An HTTP request: the NemesIIS check, and a page of the site.
	pl, err := loadPlugin("../../plugins/iis-nemesiis", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.P.plugins, s.enabled = append(s.P.plugins, pl), append(s.enabled, pl)
	q := func(v string) string { return "\u201c" + v + "\u201d" }
	segs := strings.Split("/(S(ab12cd34ef56gh78))/x\u201c\u2028Response.AddHeader("+q("X-Marker")+","+q("nemesiis")+")\u2028'"+strings.Repeat("/...", 8)+
		"/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2/default.aspx", "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	for _, target := range []string{strings.Join(segs, "/") + "?", "/"} {
		req := httptest.NewRequest("GET", target, nil)
		req.Header.Set("User-Agent", "example-poc/1.0")
		req.RemoteAddr = "198.51.100.10:41000"
		s.handle(httptest.NewRecorder(), req)
	}
	reqs := eventsOf(log, "request")
	if len(reqs) != 2 || reqs[0]["trigger"] != "nemesiis.inject" || !slices.Equal(anyStrings(reqs[0]["cve"]), []string{"CVE-2026-142748"}) || reqs[1]["cve"] != nil {
		t.Errorf("request events %v", reqs)
	}
}

func anyStrings(v any) (out []string) {
	l, _ := v.([]any)
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// A request event carries the client's port and the listener's address and port; the first event
// of a connection (request, connect, SSH login) and the adversary carry the address's AS from the
// -asn-db table. None of them without a row for the address.
func TestConnAndASFields(t *testing.T) {
	s, log := intelServer(t)
	asn, err := parseASN(strings.NewReader("198.51.100.0\t198.51.100.255\t64500\tZZ\tEXAMPLE-NET\n" +
		"2001:db8::\t2001:db8::ffff\t64501\t\tEXAMPLE-NET-6\n"))
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC.ASN = asn
	get := func(remote string, local net.Addr) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.RemoteAddr = remote
		if local != nil {
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, local))
		}
		s.handle(httptest.NewRecorder(), req)
	}
	get("198.51.100.7:40123", &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.10"), Port: 80})
	get("[2001:db8::7]:40124", &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 8080})
	get("203.0.113.9:50000", &net.TCPAddr{}) // a request forwarded through SSH: no listener address of its own
	reqs := eventsOf(log, "request")
	if len(reqs) != 3 {
		t.Fatalf("%d request events", len(reqs))
	}
	want := []map[string]any{
		{"src_port": 40123.0, "dst_ip": "192.0.2.10", "dst_port": 80.0, "asn": 64500.0, "as_name": "EXAMPLE-NET", "country": "ZZ"},
		{"src_port": 40124.0, "dst_ip": "2001:db8::10", "dst_port": 8080.0, "asn": 64501.0, "as_name": "EXAMPLE-NET-6", "country": nil},
		{"src_port": 50000.0, "dst_ip": nil, "dst_port": nil, "asn": nil, "as_name": nil, "country": nil},
	}
	for i, w := range want {
		for k, v := range w {
			if reqs[i][k] != v {
				t.Errorf("request %d: %s = %v, want %v", i, k, reqs[i][k], v)
			}
		}
		if reqs[i]["src_ip"] != nil || reqs[i]["ip"] == nil {
			t.Errorf("request %d: the address twice, or not at all: %v", i, reqs[i])
		}
	}
	news := eventsOf(log, "adversary_new")
	if len(news) != 3 || news[0]["asn"] != 64500.0 || news[1]["as_name"] != "EXAMPLE-NET-6" || news[2]["asn"] != nil {
		t.Errorf("adversary_new %v", news)
	}
	for _, v := range s.T.Snapshot() {
		w := map[string]AdversaryView{"198.51.100.7": {ASN: 64500, ASName: "EXAMPLE-NET", Country: "ZZ"}, "2001:db8::7": {ASN: 64501, ASName: "EXAMPLE-NET-6"}}[v.IPs[0]]
		if v.ASN != w.ASN || v.ASName != w.ASName || v.Country != w.Country {
			t.Errorf("adversary %s: AS %d %q %q", v.IPs[0], v.ASN, v.ASName, v.Country)
		}
	}

	// an SMB connection, then a logon on it: the AS once, on the connect
	a, _ := s.T.Resolve(nil, "smb|198.51.100.8")
	s.logon(a, "smb", "198.51.100.8", map[string]any{"event": "connect"}, nil)
	s.logon(a, "smb", "198.51.100.8", map[string]any{"event": "tree_connect", "share": "IPC$"}, nil)
	// an SSH connection that ends before a logon
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.11")
	s.sshFailed(b, "198.51.100.11", sshPeekState{}, false, 0, false, nil, time.Now())
	var got []string
	for _, ev := range eventsOf(log, "listener") {
		step, _ := ev["phase"].(string)
		if step == "" {
			step, _ = ev["result"].(string)
		}
		got = append(got, ev["service"].(string)+"/"+step+"/"+fmtAny(ev["asn"]))
	}
	if !slices.Equal(got, []string{"smb/connect/64500", "smb/tree_connect/<nil>", "ssh/failed/64500"}) {
		t.Errorf("listener events %v", got)
	}

	// with no table, no AS anywhere
	s.T.IOC.ASN = nil
	get("198.51.100.20:40125", nil)
	if ev := eventsOf(log, "request")[3]; ev["asn"] != nil || ev["as_name"] != nil || ev["dst_ip"] != nil || ev["src_port"] != 40125.0 {
		t.Errorf("no table: %v", ev)
	}
}

func fmtAny(v any) string {
	if v == nil {
		return "<nil>"
	}
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

// A CVE an adversary exploited: a vulnerability (the CVE id as its name and external reference),
// which each of the adversary's indicators is related-to, all in its grouping. The ids live in the
// store, one from before has none, and the operator records none. The relationships go out revoked
// with the indicators; the vulnerability stays.
func TestFeedCVE(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	tr.SetOperatorNets([]netip.Prefix{netip.MustParsePrefix("11.9.9.0/24")})
	a, _ := tr.Resolve(nil, "fp|11.5.5.5")
	c.See("ip", "11.5.5.5", "rules", a.ID, "11.5.5.5", "", "")
	c.See("ua", "sqlmap/1.7", "rules", a.ID, "11.5.5.5", "", "")
	tr.Advance(a, 2)
	clock = clock.Add(time.Minute)
	shown := clock
	tr.Attack(a, []string{"T1190"})
	tr.CVE(a, []string{"CVE-2026-143945"})
	c.mu.Lock()
	ver := c.ver
	c.mu.Unlock()
	clock = clock.Add(time.Minute)
	tr.CVE(a, []string{"CVE-2026-143945"}) // again: nothing changes
	c.mu.Lock()
	if c.ver != ver || !c.adv[a.ID].CVE["CVE-2026-143945"].Equal(shown) {
		t.Errorf("again: version %d (was %d), %v", c.ver, ver, c.adv[a.ID].CVE)
	}
	c.mu.Unlock()
	op, _ := tr.Resolve(nil, "fp|11.9.9.9")
	tr.CVE(op, []string{"CVE-2026-140097"})

	of := func(objs []map[string]any) map[string][]map[string]any {
		m := map[string][]map[string]any{}
		for _, o := range objs {
			m[o["type"].(string)] = append(m[o["type"].(string)], o)
		}
		return m
	}
	clock = clock.Add(time.Hour)
	objs := checkBundle(t, must(c.Bundle()))
	m := of(objs)
	if len(m["vulnerability"]) != 1 || len(m["indicator"]) != 2 || len(m["relationship"]) != 2*2 || len(m["grouping"]) != 1 {
		t.Fatalf("%d vulnerabilities, %d indicators, %d relationships, %d groupings", len(m["vulnerability"]), len(m["indicator"]), len(m["relationship"]), len(m["grouping"]))
	}
	v := m["vulnerability"][0]
	refs := v["external_references"].([]any)
	ref := refs[0].(map[string]any)
	if v["name"] != "CVE-2026-143945" || len(refs) != 1 || ref["source_name"] != "cve" || ref["external_id"] != "CVE-2026-143945" ||
		v["created"] != stixTime(shown) || v["id"] != "vulnerability--"+fmtUUID(uuid5(c.ns(), "vulnerability\x00CVE-2026-143945")) {
		t.Errorf("vulnerability %v", v)
	}
	kind := map[string]string{}
	for _, o := range objs {
		kind[o["id"].(string)] = o["type"].(string)
	}
	group := m["grouping"][0]["object_refs"].([]any)
	related := 0
	for _, r := range m["relationship"] {
		want := map[string]string{"attack-pattern": "indicates", "vulnerability": "related-to"}[kind[r["target_ref"].(string)]]
		if r["relationship_type"] != want || kind[r["source_ref"].(string)] != "indicator" {
			t.Errorf("relationship %v", r)
		}
		if want == "related-to" {
			related++
			if r["created"] != stixTime(shown) {
				t.Errorf("relationship created %v", r["created"])
			}
		}
		if !slices.Contains(group, r["id"]) || !slices.Contains(group, r["target_ref"]) {
			t.Errorf("the grouping lacks %s or %s", r["id"], r["target_ref"])
		}
	}
	if related != 2 || strings.Contains(string(must(c.Bundle())), "CVE-2026-140097") {
		t.Errorf("%d related-to; the operator's CVE in the feed: %v", related, strings.Contains(string(must(c.Bundle())), "CVE-2026-140097"))
	}

	// the store keeps them and a reload makes the same IDs; one from before has none, and loads
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c2, err := LoadIOCs(path, nil)
	if err != nil || !maps.EqualFunc(c2.adv[a.ID].CVE, map[string]time.Time{"CVE-2026-143945": shown}, time.Time.Equal) {
		t.Fatalf("reloaded: %v %+v", err, c2.adv[a.ID])
	}
	again := of(checkBundle(t, must(c2.Bundle())))
	if !slices.Equal(ids2(again["relationship"]), ids2(m["relationship"])) || !slices.Equal(ids2(again["vulnerability"]), ids2(m["vulnerability"])) {
		t.Error("a reloaded store made other IDs")
	}
	old := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(old, []byte(`{"created":"2026-01-02T03:04:05Z","observables":[],"adversaries":{"x":{"stage":2,"why":["login"],"attack":{"T1190":"2026-01-02T03:04:05Z"},"last":"2026-01-02T03:04:05Z"}}}`), 0o600)
	if c3, err := LoadIOCs(old, nil); err != nil || c3.adv["x"] == nil || c3.adv["x"].CVE != nil {
		t.Fatalf("a store from before: %v", err)
	}

	// a merge moves them; one adversary keeps cveMax
	var many []string
	for i := range cveMax + 4 {
		many = append(many, fmt.Sprintf("CVE-2026-%05d", 10000+i))
	}
	c.cve("y", many)
	c.cve("z", []string{"CVE-2026-55555"})
	c.merge("z", "w")
	if len(c.adv["y"].CVE) != cveMax || c.adv["w"] == nil || c.adv["w"].CVE["CVE-2026-55555"].IsZero() {
		t.Errorf("%d kept; merged %v", len(c.adv["y"].CVE), c.adv["w"])
	}

	// the operator ignores the address: the related-to relationships go out revoked, the vulnerability stays
	c.SetIgnore("11.5.0.0/16")
	c.See("ip", "11.99.0.3", "http", "visitor", "11.99.0.3", "", "") // traffic goes on
	m = of(checkBundle(t, must(c.Bundle())))
	n := 0
	for _, r := range m["relationship"] {
		if r["revoked"] == true && r["relationship_type"] == "related-to" && r["source_ref"] != nil && r["target_ref"] != nil {
			n++
		}
	}
	if n != 2 || len(m["vulnerability"]) != 1 || m["vulnerability"][0]["revoked"] != nil {
		t.Errorf("%d related-to revoked; vulnerabilities %v", n, m["vulnerability"])
	}
}
