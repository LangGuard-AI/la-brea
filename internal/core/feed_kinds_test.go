package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// stixPattern is one comparison on a STIX 2.1 SCO: a type the specification defines (or the
// cryptocurrency-wallet type OpenCTI gives wallets), and a property the specification defines for
// it or a custom one (x_..., STIX 2.1 section 11.1).
var stixPattern = regexp.MustCompile(`^\[(artifact:hashes\.'SHA-256'|file:hashes\.'SHA-256'|software:(name|x_[a-z0-9_]{3,})|cryptocurrency-wallet:value) = '([^'\\]|\\['\\])*'\]$`)

// The new IOC kinds reach the feed with valid patterns: payload_sha256 as an artifact hash, hassh,
// ja4 and rdp_cookie as custom properties of software, a wallet as before. A common value of each,
// one that names the world or the sensor, and one only the operator sent, are not reported; the ioc
// event's feed flag says what the feed does.
func TestFeedNewKinds(t *testing.T) {
	s, log := netServer(t)
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	c.SetSelf([]string{"11.80.0.1"})
	s.T.SetOperatorNets(netsOf(t, "11.81.0.0/16"))
	a, _ := s.T.Resolve(nil, "fp|11.80.1.2")
	id := s.T.Root(a).ID
	s.T.See("ip", "11.80.1.2", "http", id, "11.80.1.2", "login", "") // a hostile adversary

	run := make([]byte, 0, 480)
	for h := sha256.Sum256([]byte("payload")); len(run) < cap(run); h = sha256.Sum256(h[:]) {
		run = append(run, h[:]...)
	}
	target := "/api/x?d=" + base64.StdEncoding.EncodeToString(run) // 640 characters of base64
	s.payloadSignal(a, "11.80.1.2", target, nil)
	s.payloadSignal(a, "11.80.1.2", "/api/x?d=short", []byte("a=1")) // no encoded run: no payload_sha256
	sum := sha256.Sum256([]byte(target + "\n"))
	payload := hex.EncodeToString(sum[:])

	const rare, ja4 = "3d4e1a4c4b5c6d7e8f9a0b1c2d3e4f50", "t12d1312h2_8daaf6152771_02713d6af862"
	generic := "16443846184eafde36765c9bab2f4397"
	s.T.See("hassh", rare, "ssh", id, "11.80.1.2", "login", "")
	s.T.See("hassh", generic, "ssh", id, "11.80.1.2", "login", "") // a library's default: stored by an old store, never reported
	s.rdpSignal(a, "11.80.1.2", "hello", 11, ja4)
	s.rdpSignal(a, "11.80.1.3", "Administr", 11, "t13d1516h2_8daaf6152771_aaaaaaaaaaaa") // a common cookie: neither it nor its JA4 is recorded
	s.rdpSignal(a, "11.80.1.4", "svc_settl", 11, "t13d1616h2_8daaf6152771_cccccccccccc") // a world account, cut: as a common cookie
	w := s.P.world
	worldCookie := strings.ToLower(w.WinHosts[0].Hostname)
	s.T.See("rdp_cookie", worldCookie, "rdp", id, "11.80.1.2", "", "")     // names a world host
	s.T.See("rdp_cookie", "svc_settl", "rdp", id, "11.80.1.2", "", "")     // a world account, cut as mstsc cuts it
	s.T.See("rdp_cookie", "x11.80.0.1", "rdp", id, "11.80.1.2", "", "")    // holds the sensor's address: never recorded
	s.T.See("rdp_cookie", "administrator", "rdp", id, "11.80.1.2", "", "") // common
	op, _ := s.T.Resolve(nil, "fp|11.81.0.9")
	s.rdpSignal(op, "11.81.0.9", "opscan", 11, "t13d0909h2_8daaf6152771_bbbbbbbbbbbb") // the operator's: nothing recorded
	const wallet = "4BrL51JCc9NGQ71kWhnYoDRffsDZy7m1HUU7MRU4nUMXAHNFBEJhkTZV9HdaL4gfuNBxLPc3BeMkLGaPbF5vWtANQn3GhJx"
	s.T.See("wallet", wallet, "payload", id, "", "payload", payload)

	if c.n["rdp_cookie"] != 4 || c.n["ja4"] != 1 || c.n["payload_sha256"] != 1 {
		t.Fatalf("stored: %d rdp_cookie, %d ja4, %d payload_sha256", c.n["rdp_cookie"], c.n["ja4"], c.n["payload_sha256"])
	}
	objs := checkBundle(t, must(c.Bundle()))
	inds := map[string]map[string]any{}
	for _, o := range objs {
		if o["type"] == "indicator" {
			p := o["pattern"].(string)
			inds[p] = o
			if !strings.HasPrefix(p, "[ipv4-addr:value = ") && !stixPattern.MatchString(p) {
				t.Errorf("pattern %s", p)
			}
		}
	}
	want := map[string]string{
		"[artifact:hashes.'SHA-256' = '" + payload + "']":  "malicious-activity",
		"[software:x_labrea_hassh = '" + rare + "']":       "anomalous-activity",
		"[software:x_labrea_ja4 = '" + ja4 + "']":          "anomalous-activity",
		"[software:x_labrea_rdp_cookie = 'hello']":         "anomalous-activity",
		"[cryptocurrency-wallet:value = '" + wallet + "']": "",
	}
	for p, typ := range want {
		o := inds[p]
		if o == nil {
			t.Errorf("no indicator %s", p)
			continue
		}
		if typ != "" && !slices.Contains(o["indicator_types"].([]any), any(typ)) {
			t.Errorf("%s: %v", p, o["indicator_types"])
		}
	}
	if len(inds) != len(want)+1 { // and the address
		t.Errorf("%d indicators: %v", len(inds), slices.Collect(maps.Keys(inds)))
	}
	feed := map[string]any{}
	for _, e := range netEvents(log, "ioc", "") {
		if k, _ := e["kind"].(string); k != "ip" {
			feed[k+" "+e["value"].(string)] = e["feed"]
		}
	}
	for k, v := range map[string]bool{"payload_sha256 " + payload: true, "hassh " + rare: true, "ja4 " + ja4: true, "rdp_cookie hello": true,
		"hassh " + generic: false, "rdp_cookie " + worldCookie: false, "rdp_cookie svc_settl": false, "rdp_cookie administrator": false} {
		if feed[k] != v {
			t.Errorf("ioc %s: feed %v, want %v", k, feed[k], v)
		}
	}
	for _, k := range []string{"rdp_cookie x11.80.0.1", "rdp_cookie Administr", "rdp_cookie opscan"} {
		if _, ok := feed[k]; ok {
			t.Errorf("%s recorded", k)
		}
	}
}
