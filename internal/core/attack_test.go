package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What the feed records is logged: an "ioc" event per observable and adversary and an "attack"
// event per technique and adversary, each once; the trigger's own event carries its techniques.
func TestTelemetryAttackEvents(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	s := NewServer(p, NewTelemetry(&buf))
	s.Pool, s.NoDelay = pool, true
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	c.SetIgnore("11.77.0.0/16")
	s.T.IOC = c
	vite := func(path, ip string) {
		t.Helper()
		req, _ := http.NewRequest("GET", path, nil)
		req.RemoteAddr = ip + ":40000"
		req.Header.Set("User-Agent", "python-requests/2.31.0")
		if _, _, err := s.serviceStep(s.service("vite"), req); err != nil {
			t.Fatal(err)
		}
	}
	vite("/", "11.40.0.9")
	vite("/@fs/etc/passwd?raw", "11.40.0.9")
	vite("/@fs/etc/passwd?raw", "11.40.0.9")
	vite("/", "11.77.0.9") // an ignored client
	var backup string
	for _, pl := range s.enabled {
		if pl.Name == "exposed-backups" {
			backup = pl.Modules[0].Match.Path
		}
	}
	req := httptest.NewRequest("GET", backup, nil)
	req.RemoteAddr = "11.40.0.10:40000"
	req.Header.Set("User-Agent", "python-requests/2.31.0")
	s.ServeHTTP(httptest.NewRecorder(), req)
	// a world inside the maze logs it with its world, as its other events
	w := s.T.For("w-test", nil, s.Tel.With("world", "w-test"))
	x, _ := w.Resolve(nil, "fp|11.40.0.11")
	w.See("ip", "11.40.0.11", "vite", w.Root(x).ID, "11.40.0.11", "", "")

	var evs []map[string]any
	for sc := bufio.NewScanner(&buf); sc.Scan(); {
		var ev map[string]any
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			evs = append(evs, ev)
		}
	}
	find := func(event string, keep func(map[string]any) bool) (out []map[string]any) {
		for _, ev := range evs {
			if ev["event"] == event && keep(ev) {
				out = append(out, ev)
			}
		}
		return out
	}
	ioc := func(kind, v string) []map[string]any {
		return find("ioc", func(ev map[string]any) bool { return ev["kind"] == kind && ev["value"] == v })
	}
	// feed is what the feed reports when the event is logged (P3-17): the first request, a page view,
	// is not reported; the exploit that follows makes the address an indicator
	if l := ioc("ip", "11.40.0.9"); len(l) != 1 || l[0]["service"] != "vite" || l[0]["feed"] != false {
		t.Errorf("ioc ip %v", l)
	}
	if !strings.Contains(string(must(c.Bundle())), "[ipv4-addr:value = '11.40.0.9']") {
		t.Error("the exploiting address is not in the feed")
	}
	if l := ioc("ua", "python-requests/2.31.0"); len(l) != 3 { // its three adversaries: 11.40.0.9's, 11.77.0.9's and 11.40.0.10's
		t.Errorf("ioc ua %v", l)
	}
	if l := ioc("ip", "11.77.0.9"); len(l) != 1 || l[0]["feed"] != false {
		t.Errorf("ignored ip %v", l)
	}
	if l := ioc("ip", "11.40.0.11"); len(l) != 1 || l[0]["world"] != "w-test" {
		t.Errorf("world tag %v", l)
	}
	if l := ioc("ip", "11.40.0.9"); len(l) == 1 && l[0]["world"] != nil {
		t.Errorf("a root event has a world: %v", l)
	}
	// a client library's user agent is context, never an indicator (P3-17), whoever sends it
	if l := find("ioc", func(ev map[string]any) bool { return ev["kind"] == "ua" && ev["feed"] == true }); len(l) != 0 {
		t.Errorf("the ignored client's ua is reported: %v", l)
	}
	att := find("attack", func(map[string]any) bool { return true })
	want := map[string]string{"T1190": "vite.exploit", "T1552.001": "backup.download"}
	if len(att) != 2 {
		t.Fatalf("attack events %v", att)
	}
	for _, ev := range att {
		id, _ := ev["technique"].(string)
		x := techniques[id]
		tac, _ := json.Marshal(x.Tactics)
		got, _ := json.Marshal(ev["tactics"])
		if want[id] != ev["trigger"] || ev["name"] != x.Name || string(got) != string(tac) || ev["adversary"] == nil || ev["plugin"] == nil || ev["service"] == nil {
			t.Errorf("attack %v", ev)
		}
	}
	if l := find("vite", func(ev map[string]any) bool { return ev["trigger"] == "vite.exploit" }); len(l) != 2 || !slices.Equal(l[1]["attack"].([]any), []any{"T1190"}) {
		t.Errorf("vite.exploit events %v", l)
	}
	if l := find("vite", func(ev map[string]any) bool { return ev["trigger"] == "vite.probe" && ev["attack"] != nil }); len(l) != 0 {
		t.Errorf("a probe carries techniques: %v", l)
	}
	if l := find("request", func(ev map[string]any) bool { return ev["trigger"] == "backup.download" }); len(l) != 1 || !slices.Equal(l[0]["attack"].([]any), []any{"T1552.001"}) {
		t.Errorf("request events %v", l)
	}
	// they are no place the adversary went, and no action of its own
	for _, ev := range att {
		a := s.Tel.Activity(ev["adversary"].(string))
		if a == nil {
			t.Fatalf("no activity for %v", ev["adversary"])
		}
		for _, x := range a.Recent {
			if x.Event == "ioc" || x.Event == "attack" {
				t.Errorf("action %v", x)
			}
		}
	}
}

// Each shipped plug-in, gated ones too, names techniques the table knows; a plug-in that names a
// malformed or unknown one, or a trigger it lacks, is refused.
func TestPluginAttackIDs(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir("../../plugins")
	n := 0
	attack := map[string][]string{} // trigger -> techniques, all plug-ins
	for _, e := range ents {
		dir := filepath.Join("../../plugins", e.Name())
		if _, err := os.Stat(filepath.Join(dir, "plugin.yaml")); err != nil {
			continue
		}
		pl, err := readPlugin(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		for trig, ids := range pl.Attack {
			if len(ids) == 0 {
				t.Errorf("%s: %s maps to nothing; leave it out", pl.Name, trig)
			}
			attack[trig] = ids
			n++
		}
	}
	if n < 13 {
		t.Fatalf("%d triggers mapped", n)
	}
	// a request fires its highest trigger only, so a higher one lists what the lower ones show
	for trig, want := range map[string]string{"vite.command": "T1190", "vite.lateral": "T1059.004", "node.discover": "T1190",
		"nemesiis.command": "T1190", "webshell.discover": "T1505.003", "ad.dump": "T1003", "ad.vault": "T1555.004", "ad.roast": "T1558.003",
		"ad.kerberoast": "T1558.003", "ad.asrep": "T1558.004", "ad.golden": "T1558.001", "ad.ntds": "T1003.003", "ad.dcsync": "T1003.006",
		"ad.hives": "T1003.002", "ad.cert": "T1649", "vmdir.create": "T1136.002", "vmdir.command": "T1098", "vmdir.secrets": "T1552",
		"vite.discover": "T1046", "node.lateral": "T1078"} {
		if !slices.Contains(attack[trig], want) {
			t.Errorf("%s: %v lacks %s", trig, attack[trig], want)
		}
	}
	// and none that only some of a trigger's actions show
	for trig, not := range map[string][]string{"ad.deep": {"T1003", "T1558"}, "vmdir.create": {"T1098", "T1552"}, "vmdir.secrets": {"T1098"},
		"vite.discover": {"T1105"}, "node.discover": {"T1105"}, "vite.lateral": {"T1021.004"}, "node.lateral": {"T1021.004"},
		"webshell.discover": {"T1082", "T1016"}, "nemesiis.discover": {"T1082", "T1016"}} {
		for _, id := range not {
			if slices.Contains(attack[trig], id) {
				t.Errorf("%s: %v has %s", trig, attack[trig], id)
			}
		}
	}
	for attack, want := range map[string]string{
		"{t: [T1190, T1059.004]}": "",
		"{t: [T190]}":             `"T190" is not an ATT&CK technique ID`,
		"{t: [T1190.1]}":          `"T1190.1" is not an ATT&CK technique ID`,
		"{t: [t1190]}":            `"t1190" is not an ATT&CK technique ID`,
		"{t: [' T1190']}":         `" T1190" is not an ATT&CK technique ID`,
		"{t: [T9999]}":            "unknown ATT&CK technique T9999",
		"{t: [T1059.999]}":        "unknown ATT&CK technique T1059.999",
		"{u: [T1190]}":            "attack names trigger u, which has no entry in stage_map",
	} {
		dir := filepath.Join(t.TempDir(), "x")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "plugin.yaml"), []byte("name: x\ncategory: attack-type\nstage_map: {t: 1}\nattack: "+attack+"\nmodules: []\n"), 0o644)
		_, err := readPlugin(dir, p)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", attack, err)
		}
	}
	if attackURL("T1059.004") != "https://attack.mitre.org/techniques/T1059/004/" || attackURL("T1190") != "https://attack.mitre.org/techniques/T1190/" {
		t.Error(attackURL("T1059.004"))
	}
	// ATT&CK v19's tactics (Defense Evasion is now Stealth and Defense Impairment)
	tactics := strings.Fields(`reconnaissance resource-development initial-access execution persistence privilege-escalation
		stealth credential-access discovery lateral-movement collection command-and-control exfiltration impact`)
	for id, x := range techniques {
		if !techniqueRE.MatchString(id) || x.Name == "" || len(x.Tactics) == 0 {
			t.Errorf("%s: %+v", id, x)
		}
		for _, tac := range x.Tactics {
			if !slices.Contains(tactics, tac) {
				t.Errorf("%s: tactic %q", id, tac)
			}
		}
	}
}
