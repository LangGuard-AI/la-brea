package core

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"labrea/internal/proto"
)

var testCanaryKey = []byte("0123456789abcdef-canary")

// sealedSecret is the shape of a sealed canary's secret.
var sealedSecret = regexp.MustCompile(`^[A-HJ-NP-Za-km-z2-9!#%+=_-]{20}$`)

// A canary's secret is issued as any other, and cred_issued names the canary; other accounts' do not.
func TestCanaryIssueTagged(t *testing.T) {
	var log bytes.Buffer
	tr := NewTracker(DefaultBudget, NewTelemetry(&log))
	tr.Canary("openai", "merchant-dashboard", "llm-openai", nil)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	key := tr.Issue(a, "openai", "merchant-dashboard")
	tr.Issue(a, "ssh", "root@db")
	if !tr.IsCanary("openai", "merchant-dashboard") || tr.IsCanary("ssh", "root@db") {
		t.Fatal("IsCanary")
	}
	var tagged, plain int
	for _, ev := range eventsNamed(&log, "cred_issued") {
		switch {
		case ev["realm"] == "openai" && ev["canary"] == "llm-openai" && ev["secret"] == key:
			tagged++
		case ev["realm"] == "ssh" && ev["canary"] == nil:
			plain++
		}
	}
	if tagged != 1 || plain != 1 {
		t.Fatalf("cred_issued:\n%s", log.String())
	}
	// a world inside the maze plants none
	v := tr.For("maze1", nil, NewTelemetry(&log))
	if v.IsCanary("openai", "merchant-dashboard") {
		t.Fatal("a maze world has the root world's canary")
	}
	v.Issue(a, "openai", "merchant-dashboard")
	if strings.Count(log.String(), `"canary":"llm-openai"`) != 1 {
		t.Fatalf("a maze world's key is tagged as a canary:\n%s", log.String())
	}
}

// Any use of a canary logs lure_used, once per secret: used_by names another session that used it,
// and the two are linked. The password is in clear (secret).
func TestCanaryUseLogsLureUsed(t *testing.T) {
	var log bytes.Buffer
	tr := NewTracker(DefaultBudget, NewTelemetry(&log))
	tr.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	a, _ := tr.Resolve(nil, "ua:smbclient|203.0.113.5")
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	pw := tr.Peek(a, "vcenter", "svc-vcbackup@vsphere.local")
	if !sealedSecret.MatchString(pw) || !canaryValid(testCanaryKey, "vcenter-backup", pw) {
		t.Fatalf("sealed secret %q", pw)
	}
	if tr.CheckIssued(b, "vcenter", "svc-vcbackup@vsphere.local", "Winter2026!") {
		t.Fatal("a wrong password logged on")
	}
	if !tr.CheckIssued(b, "vcenter", "svc-vcbackup@vsphere.local", pw) || !tr.CheckIssued(b, "vcenter", "svc-vcbackup@vsphere.local", pw) ||
		!tr.CheckIssued(a, "vcenter", "svc-vcbackup@vsphere.local", pw) {
		t.Fatal("the canary's secret was refused")
	}
	if tr.Root(a) != tr.Root(b) {
		t.Fatal("the session that used the canary is not linked to the one that read it")
	}
	used := eventsNamed(&log, "lure_used")
	if len(used) != 1 {
		t.Fatalf("%d lure_used events, want one:\n%s", len(used), log.String())
	}
	ev := used[0]
	if ev["adversary"] != a.ID || ev["used_by"] != b.ID || ev["lure"] != "vcenter-backup" || ev["canary"] != true || ev["secret"] != pw ||
		ev["realm"] != "vcenter" || ev["user"] != "svc-vcbackup@vsphere.local" || ev["orphan"] != nil {
		t.Fatalf("lure_used %v", ev)
	}
	// the owner's own use: lure_used without used_by
	c, _ := tr.Resolve(nil, "ua:curl|192.0.2.9")
	key := tr.Issue(c, "vcenter", "svc-vcbackup@vsphere.local")
	if !tr.CheckIssued(c, "vcenter", "svc-vcbackup@vsphere.local", key) {
		t.Fatal("the owner's canary refused")
	}
	used = eventsNamed(&log, "lure_used")
	if len(used) != 2 || used[1]["adversary"] != c.ID || used[1]["used_by"] != nil {
		t.Fatalf("lure_used %v", used)
	}
	if lures := tr.Snapshot(); slices.ContainsFunc(lures, func(x AdversaryView) bool { return len(x.Lures) > 0 }) {
		t.Fatal("a canary use shows as a lure kit's")
	}
}

// A sealed canary's secret from before a restart still logs on and logs lure_used with orphan: true;
// a later use of it links to that session. A secret sealed under another key does not.
func TestCanaryOrphanAfterRestart(t *testing.T) {
	var log bytes.Buffer
	before := NewTracker(DefaultBudget, nil)
	before.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	a, _ := before.Resolve(nil, "ua:smbclient|203.0.113.5")
	pw := before.Issue(a, "vcenter", "svc-vcbackup@vsphere.local")

	tr := NewTracker(DefaultBudget, NewTelemetry(&log))
	tr.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	if tr.CheckIssued(b, "vcenter", "other@vsphere.local", pw) {
		t.Fatal("the secret logged on to another account")
	}
	if !tr.CheckIssued(b, "vcenter", "svc-vcbackup@vsphere.local", pw) || !tr.CheckIssued(b, "vcenter", "svc-vcbackup@vsphere.local", pw) {
		t.Fatal("the sealed secret was refused after the restart")
	}
	used := eventsNamed(&log, "lure_used")
	if len(used) != 1 || used[0]["orphan"] != true || used[0]["adversary"] != b.ID || used[0]["secret"] != pw || used[0]["canary"] != true {
		t.Fatalf("lure_used %v", used)
	}
	if tr.Issue(b, "vcenter", "svc-vcbackup@vsphere.local") != pw {
		t.Fatal("the account's password disagrees with the one that logged on")
	}
	c, _ := tr.Resolve(nil, "ua:go|192.0.2.4")
	if !tr.CheckIssued(c, "vcenter", "svc-vcbackup@vsphere.local", pw) || tr.Root(c) != tr.Root(b) {
		t.Fatal("a later use is not linked to the session that used it first")
	}
	// another deployment's seed
	other := NewTracker(DefaultBudget, NewTelemetry(&log))
	other.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", []byte("another-key-0123456789"))
	d, _ := other.Resolve(nil, "ua:go|192.0.2.5")
	if other.CheckIssued(d, "vcenter", "svc-vcbackup@vsphere.local", pw) {
		t.Fatal("a secret sealed under another key logged on")
	}
	// an unsealed canary's secret is lost with the restart, as any issued secret
	plain := NewTracker(DefaultBudget, NewTelemetry(&log))
	plain.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", nil)
	e, _ := plain.Resolve(nil, "ua:go|192.0.2.6")
	if plain.CheckIssued(e, "vcenter", "svc-vcbackup@vsphere.local", pw) {
		t.Fatal("an unsealed canary took a secret no session holds")
	}
	if n := len(eventsNamed(&log, "lure_used")); n != 1 {
		t.Fatalf("%d lure_used events", n)
	}
}

// A sealed secret with one symbol changed, or minted under another key, is refused and logs nothing.
func TestCanaryTamperedRefused(t *testing.T) {
	var log bytes.Buffer
	tr := NewTracker(DefaultBudget, NewTelemetry(&log))
	tr.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	a, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	good := canarySecret(testCanaryKey, "vcenter-backup")
	if !canaryValid(testCanaryKey, "vcenter-backup", good) || canaryValid(testCanaryKey, "other", good) {
		t.Fatal("canaryValid")
	}
	for i := range good {
		b := []byte(good)
		b[i] = canaryAlpha[(strings.IndexByte(canaryAlpha, b[i])+1)%len(canaryAlpha)]
		if tr.CheckIssued(a, "vcenter", "svc-vcbackup@vsphere.local", string(b)) {
			t.Fatalf("symbol %d changed: accepted", i)
		}
	}
	for _, bad := range []string{canarySecret([]byte("another-key-0123456789"), "vcenter-backup"), good[:19], good + "A", "", strings.Repeat("\x00", 20)} {
		if tr.CheckIssued(a, "vcenter", "svc-vcbackup@vsphere.local", bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
	if n := len(eventsNamed(&log, "lure_used")); n != 0 {
		t.Fatalf("%d lure_used events", n)
	}
}

// canaryPersona loads the shipped persona with test plug-ins (name -> plugin.yaml) added.
func canaryPersona(t *testing.T, plugins map[string]string) error {
	t.Helper()
	var names []string
	for n := range plugins {
		names = append(names, n)
	}
	slices.Sort(names)
	persona, dir := personaWith(t, names...)
	for n, y := range plugins {
		os.MkdirAll(filepath.Join(dir, n), 0o755)
		os.WriteFile(filepath.Join(dir, n, "403.html"), []byte("x"), 0o644)
		os.WriteFile(filepath.Join(dir, n, "plugin.yaml"), []byte("name: "+n+"\ncategory: attack-type\nstage_map: {t: 0}\n"+
			"modules:\n  - {name: m, match: {path: /"+n+"}, respond: {kind: static, body_file: 403.html}, trigger: t}\n"+y), 0o644)
	}
	_, err := LoadPersona(persona, dir)
	return err
}

// Canary names, realms and users are checked at load, across every plug-in, and the error names the file.
func TestPluginCanaryConfig(t *testing.T) {
	if err := canaryPersona(t, map[string]string{"canary-a": "canaries:\n  - {name: ok-1, realm: openai, user: svc}\n"}); err != nil {
		t.Fatal(err)
	}
	many := "canaries:\n"
	for i := range canaryMax + 1 {
		many += "  - {name: c" + string(rune('a'+i)) + ", realm: openai, user: u" + string(rune('a'+i)) + "}\n"
	}
	for name, c := range map[string]map[string]string{
		"crown":          {"canary-a": "canaries:\n  - {name: crown-x, realm: openai, user: svc}\n"},
		"upper name":     {"canary-a": "canaries:\n  - {name: Key, realm: openai, user: svc}\n"},
		"empty realm":    {"canary-a": "canaries:\n  - {name: k, realm: '', user: svc}\n"},
		"upper user":     {"canary-a": "canaries:\n  - {name: k, realm: vcenter, user: Svc@vsphere.local}\n"},
		"duplicate":      {"canary-a": "canaries:\n  - {name: k, realm: openai, user: a}\n", "canary-b": "canaries:\n  - {name: k, realm: openai, user: b}\n"},
		"same account":   {"canary-a": "canaries:\n  - {name: k1, realm: openai, user: a}\n  - {name: k2, realm: openai, user: a}\n"},
		"too many":       {"canary-a": many},
		"unknown fields": {"canary-a": "canaries:\n  - {name: k, realm: openai, user: a, key: x}\n"},
	} {
		err := canaryPersona(t, c)
		if err == nil || !strings.Contains(err.Error(), "plugin.yaml") || !strings.Contains(err.Error(), "canary-") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// canaryServer is the shipped persona with the plug-ins named enabled, its canaries planted.
func canaryServer(t *testing.T, names ...string) (*Server, *intelLog) {
	t.Helper()
	persona, plugins := "../../personas/brindlewood/persona.yaml", "../../plugins"
	if len(names) > 0 {
		persona, plugins = personaWith(t, names...)
	}
	p, err := LoadPersona(persona, plugins)
	if err != nil {
		t.Fatal(err)
	}
	log := &intelLog{}
	s := NewServer(p, NewTelemetry(log))
	s.Pool, s.NoDelay = pool, true
	s.RegisterCanaries()
	return s, log
}

// vcAPI is a request to the vCenter's API from addr.
func vcAPI(s *Server, from, method, path, user, pass, tok string) (int, string) {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = from
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	if tok != "" {
		req.Header.Set("vmware-api-session-id", tok)
	}
	rec := httptest.NewRecorder()
	s.Listener("vcenter").ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b)
}

// The backup script's SSO account logs on to the API with the password one session read, from
// another session too: vcenter_logon and lure_used log it in clear, and it holds the Administrator role.
func TestVCenterCanaryLogon(t *testing.T) {
	s, log := canaryServer(t, "vcenter-vmdir")
	var ad bool
	for _, u := range s.P.world.AD.Users {
		ad = ad || u.Name == "svc-vcbackup" && slices.Contains(u.Groups, "svc-backup")
	}
	if !ad {
		t.Fatal("no AD account for the backup task")
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.61")
	const upn = "svc-vcbackup@vsphere.local"
	pw := s.T.Peek(a, "vcenter", upn)
	k := s.salt().Key("canary vcenter-backup")
	if !sealedSecret.MatchString(pw) || !canaryValid(k[:], "vcenter-backup", pw) {
		t.Fatalf("canary password %q", pw)
	}
	from := "198.51.100.30:40000"
	code, body := vcAPI(s, from, "POST", "/api/session", upn, pw, "")
	if code != 201 {
		t.Fatalf("logon %d %s", code, body)
	}
	code, body = vcAPI(s, from, "GET", "/api/vcenter/vm", "", "", strings.Trim(body, "\"\n"))
	if code != 200 || !strings.Contains(body, "BWP-DC01") {
		t.Fatalf("inventory %d %s", code, body)
	}
	var logon bool
	for _, ev := range eventsNamed(log, "vcenter_logon") {
		logon = logon || ev["user"] == upn && ev["ok"] == true && ev["password"] == pw && ev["guessed"] == nil
	}
	used := eventsNamed(log, "lure_used")
	if !logon || len(used) != 1 || used[0]["adversary"] != a.ID || used[0]["used_by"] == nil || used[0]["used_by"] == a.ID ||
		used[0]["lure"] != "vcenter-backup" || used[0]["canary"] != true || used[0]["secret"] != pw {
		t.Fatalf("vcenter_logon %v, lure_used %v", logon, used)
	}
	var issued bool
	for _, ev := range eventsNamed(log, "cred_issued") {
		issued = issued || ev["canary"] == "vcenter-backup" && ev["via"] == "use" && ev["secret"] == pw
	}
	if !issued {
		t.Fatal("no cred_issued for the canary's use")
	}
}

// The canary takes no guess, though the built-in Administrator still does.
func TestVCenterCanaryNoGuess(t *testing.T) {
	s, log := canaryServer(t, "vcenter-vmdir")
	from := "203.0.113.44:40000"
	if code, _ := vcAPI(s, from, "POST", "/api/session", "svc-vcbackup@vsphere.local", "Kestrel-Lantern-58", ""); code != 401 {
		t.Fatal("a guess logged on as the canary", code)
	}
	if code, _ := vcAPI(s, from, "POST", "/api/session", "administrator@vsphere.local", "Kestrel-Lantern-58", ""); code != 201 {
		t.Fatal("the uncommon guess did not log on as Administrator", code)
	}
	if n := len(eventsNamed(log, "lure_used")); n != 0 {
		t.Fatalf("%d lure_used events for a guess", n)
	}
}

// A simple bind on vmdir with the canary's password is a use too.
func TestVCenterCanaryVmdirBind(t *testing.T) {
	s, log := canaryServer(t, "vcenter-vmdir")
	a, _ := s.T.Resolve(nil, "fp|192.0.2.62")
	pw := s.T.Peek(a, "vcenter", "svc-vcbackup@vsphere.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vmdir-ldaps", ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dn := "cn=svc-vcbackup,cn=Users,dc=vsphere,dc=local"
	if r := ldapRoundTrip(t, c, proto.LDAPBindSimple(1, dn, "Kestrel-Lantern-58"), 0x61); bytes.Contains(r[0], []byte{0x61, 0x07, 0x0a, 0x01, 0x00}) {
		t.Fatalf("a guess bound as the canary: %x", r[0])
	}
	if r := ldapRoundTrip(t, c, proto.LDAPBindSimple(2, dn, pw), 0x61); !bytes.Contains(r[0], []byte{0x0a, 0x01, 0x00}) {
		t.Fatalf("bind with the canary's password: %x", r[0])
	}
	used := eventsNamed(log, "lure_used")
	if len(used) != 1 || used[0]["adversary"] != a.ID || used[0]["secret"] != pw || used[0]["used_by"] == nil {
		t.Fatalf("lure_used %v", used)
	}
}

// A file read over SMB issues the secrets it shows, as the other read paths do: the backup script
// logs cred_issued for the canary, with no via (shown, not used).
func TestSMBReadRevealsCanary(t *testing.T) {
	s, log := canaryServer(t, "vcenter-vmdir")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.84")
	admin := s.T.Issue(web, "ad", "svc_settle")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	k := smbDial(t, ln.Addr().String(), "svc_settle", admin)
	if st := k.connectTo("BWP-FS01", "it$"); st != 0 {
		t.Fatalf("it$: %#x", st)
	}
	st, f := k.open(`vmware\Backup-BWPvCenter.ps1`, 0x120089, 1, 0x40)
	if st != 0 {
		t.Fatalf("open: %#x", st)
	}
	st, r := k.rt(proto.SMBRead, proto.SMB2Read(f, 65536, 0))
	if st != 0 || bytes.Contains(r, []byte("${issued")) {
		t.Fatalf("read: %#x %q", st, r)
	}
	var secret string
	for _, ev := range eventsNamed(log, "cred_issued") {
		if ev["canary"] == "vcenter-backup" {
			if ev["via"] != nil || ev["realm"] != "vcenter" || ev["user"] != "svc-vcbackup@vsphere.local" || secret != "" {
				t.Fatalf("cred_issued %v", ev)
			}
			secret, _ = ev["secret"].(string)
		}
	}
	if secret == "" || !bytes.Contains(r, []byte("$pass  = '"+secret+"'")) {
		t.Fatalf("no cred_issued for the script's password, or another password in it:\n%s", log.String())
	}
}

// canaryWinRM logs on to WinRM on the web host as user and returns each command's stdout.
func canaryWinRM(t *testing.T, s *Server, user, pw string, cmds ...string) []string {
	t.Helper()
	ts := httptest.NewUnstartedServer(s.Listener("winrm"))
	ts.Config.ConnState = s.ConnState
	ts.Start()
	t.Cleanup(ts.Close)
	c := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}}
	post := func(auth string, body []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/wsman", bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Negotiate "+auth)
		}
		if body != nil {
			req.Header.Set("Content-Type", proto.SealedType)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	r := post(base64.StdEncoding.EncodeToString(proto.ClientNegotiate()), nil)
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	_, ch, _ := strings.Cut(r.Header.Get("Www-Authenticate"), " ")
	raw, _ := base64.StdEncoding.DecodeString(ch)
	auth, key := proto.ClientAuthenticateKey(raw, user, "BWPAY", proto.NTHash(pw))
	r = post(base64.StdEncoding.EncodeToString(auth), nil)
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("logon: %d", r.StatusCode)
	}
	seal := proto.NewNTLMClientSeal(key, 0xe2088215)
	call := func(action, shell, body string) string {
		msg := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>` + action +
			`</a:Action><a:MessageID>uuid:1</a:MessageID><w:ResourceURI>` + proto.WSShellCmd + `</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">` + shell + `</w:Selector></w:SelectorSet></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
		sig, data := seal.Seal([]byte(msg))
		r := post("", proto.SealBody(sig, data, len(msg)))
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		rs, rd, ok := proto.OpenSealed(b)
		if !ok {
			t.Fatalf("%s: unsealed reply %d %q", action, r.StatusCode, b)
		}
		plain, ok := seal.Unseal(rs, rd)
		if !ok || r.StatusCode != 200 {
			t.Fatalf("%s: %d signature ok %v: %s", action, r.StatusCode, ok, plain)
		}
		return string(plain)
	}
	shell := regexp.MustCompile(`Name="ShellId">([^<]+)<`).FindStringSubmatch(call(proto.WSCreate, "", "<rsp:Shell/>"))
	if shell == nil {
		t.Fatal("no shell id")
	}
	var outs []string
	for _, cmd := range cmds {
		id := regexp.MustCompile(`<rsp:CommandId>([^<]+)<`).FindStringSubmatch(call(proto.WSCommand, shell[1], "<rsp:CommandLine><rsp:Command>"+cmd+"</rsp:Command></rsp:CommandLine>"))
		var out []byte
		for _, m := range regexp.MustCompile(`Name="stdout" CommandId="[^"]+">([^<]+)<`).FindAllStringSubmatch(call(proto.WSReceive, shell[1], `<rsp:Receive><rsp:DesiredStream CommandId="`+id[1]+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`), -1) {
			b, _ := base64.StdEncoding.DecodeString(m[1])
			out = append(out, b...)
		}
		outs = append(outs, string(out))
	}
	call(proto.WSDelete, shell[1], "")
	return outs
}

// A file shown over WinRM issues the secrets in it: the reply is sealed and base64, so only the
// command's output shows them.
func TestWinRMRevealsSecret(t *testing.T) {
	s, log := canaryServer(t)
	web, _ := s.T.Resolve(nil, "fp|192.0.2.85")
	out := canaryWinRM(t, s, "svc_settle", s.T.Issue(web, "ad", "svc_settle"), `type C:\inetpub\bwpay\web.config`)
	var secret string
	for _, ev := range eventsNamed(log, "cred_issued") {
		if ev["realm"] == "postgres" && ev["user"] == "postgres" && ev["via"] == nil {
			secret, _ = ev["secret"].(string)
		}
	}
	if secret == "" || !strings.Contains(out[0], secret) {
		t.Fatalf("no cred_issued for the database password shown:\n%s\n%s", out[0], log.String())
	}
}
