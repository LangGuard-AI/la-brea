package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"mime/multipart"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// refKey is ASP.NET 4.5's derived key, written out here byte by byte from the .NET reference
// source (SP800_108, Purpose): counter 1, the label, 0x00, the context, the key length in bits,
// under HMACSHA512 keyed with the master key. One HMACSHA512 block covers both keys (64 and 32 bytes).
func refKey(master []byte, label, ctx string) []byte {
	in := append([]byte{0, 0, 0, 1}, label...)
	in = append(append(in, 0), ctx...)
	in = binary.BigEndian.AppendUint32(in, uint32(len(master)*8))
	m := hmac.New(sha512.New, master)
	m.Write(in)
	return m.Sum(nil)[:len(master)]
}

// The page's specific purposes as BinaryWriter writes them (a length byte, then the text): the root
// Default.aspx and the back office's.
const (
	rootCtx  = "\x1aTemplateSourceDirectory: /\x12Type: DEFAULT_ASPX"
	adminCtx = "\x1fTemplateSourceDirectory: /ADMIN\x18Type: ADMIN_DEFAULT_ASPX"
)

// TestUploadedStateAsIs: a file the session uploaded is served back as it was written, a state
// field in it too: only the site's own pages have their state protected.
func TestUploadedStateAsIs(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	const doc = `<form><input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="QUJD" /></form>`
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("document", "page.html")
	fw.Write([]byte(doc))
	mw.Close()
	req := httptest.NewRequest("POST", "/kyc/Upload.aspx", &form)
	req.RemoteAddr = "192.0.2.17:40000"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	u := regexp.MustCompile(regexp.QuoteMeta(s.P.world.Web.UploadURL) + `/CUS-\d{6}/page\.html`).FindString(rec.Body.String())
	if u == "" {
		t.Fatalf("upload: %d, no link", rec.Code)
	}
	if rec := iisGet(s, "GET", u, "192.0.2.17"); rec.Code != 200 || rec.Body.String() != doc {
		t.Fatalf("%s: %d %q", u, rec.Code, rec.Body.String())
	}
}

func TestPageType(t *testing.T) {
	for _, tc := range []struct{ path, dir, typ string }{
		{"/", "/", "Default_aspx"},
		{"/Default.aspx", "/", "Default_aspx"},
		{"/admin/", "/admin", "admin_Default_aspx"},
		{"/ADMIN/DEFAULT.ASPX", "/ADMIN", "ADMIN_DEFAULT_ASPX"},
		{"/kyc/Upload.aspx", "/kyc", "kyc_Upload_aspx"},
		{"/2fa/log-in.aspx", "/2fa", "_2fa_log_in_aspx"},
	} {
		if dir, typ := pageType(tc.path); dir != tc.dir || typ != tc.typ {
			t.Errorf("%s: %q %q, want %q %q", tc.path, dir, typ, tc.dir, tc.typ)
		}
	}
	if got := string(pageContext("/")); got != rootCtx {
		t.Errorf("root context %q", got)
	}
	if got := string(pageContext("/admin/Default.aspx")); got != adminCtx {
		t.Errorf("admin context %q", got)
	}
	key := bytes.Repeat([]byte{0x5a}, 64)
	if got := sp800108(key, viewStatePurpose, []byte(rootCtx)); !bytes.Equal(got, refKey(key, viewStatePurpose, rootCtx)) {
		t.Error("the validation key's derivation differs from the reference")
	}
	if got := sp800108(key[:32], eventValidationPurpose, []byte(adminCtx)); !bytes.Equal(got, refKey(key[:32], eventValidationPurpose, adminCtx)) {
		t.Error("the decryption key's derivation differs from the reference")
	}
}

// The site's page state is what ASP.NET 4.5 writes under the machine key each session's web.config
// shows (httpRuntime targetFramework 4.8 forces it): IV, AES-CBC under the derived decryption key,
// HMACSHA256 under the derived validation key, for the field's purpose and the page. The keys stay
// pending while only pages show their work. Posted state logs its length and whether its MAC is good;
// one changed byte, or another page's state, is not.
// The derivation follows the .NET reference source; no vector from a real server checks it.
func TestViewStateMachineKey(t *testing.T) {
	s, buf := trackServer(t)
	send := func(method, target, from string, form url.Values) (string, *Adversary) {
		t.Helper()
		req := httptest.NewRequest(method, target, nil)
		if form != nil {
			req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.RemoteAddr = from + ":40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
		rec := httptest.NewRecorder()
		a := s.handle(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s %s: %d", method, target, rec.Code)
		}
		return rec.Body.String(), a
	}
	machineKey := func(a *Adversary) (val, enc []byte) {
		t.Helper()
		h := s.winHostView(a, s.P.world.Web.Host)
		e, ok := h.Lookup(s.P.Identity.WebRoot + `\web.config`)
		cfg := h.Files[e.Path]
		if !ok || !regexp.MustCompile(`<httpRuntime targetFramework="4\.[5-9]`).MatchString(cfg) || !strings.Contains(cfg, `validation="HMACSHA256" decryption="AES"`) {
			t.Fatal("web.config does not set ASP.NET 4.5 cryptography with HMACSHA256 and AES")
		}
		m := regexp.MustCompile(`<machineKey validationKey="([0-9A-F]{128})" decryptionKey="([0-9A-F]{64})"`).FindStringSubmatch(cfg)
		if m == nil {
			t.Fatal("web.config has no machine key")
		}
		val, _ = hex.DecodeString(m[1])
		enc, _ = hex.DecodeString(m[2])
		return val, enc
	}
	field := func(page, name string) string {
		t.Helper()
		m := regexp.MustCompile(`id="` + name + `" value="([^"]*)"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no %s", name)
		}
		return m[1]
	}
	// open checks the MAC as ASP.NET does and decrypts, from web.config's keys
	open := func(v string, val, enc []byte, label, ctx string) []byte {
		t.Helper()
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) < 64 || (len(b)-48)%16 != 0 {
			t.Fatalf("%s: not IV, AES blocks and an HMACSHA256: %q", label, v)
		}
		n := len(b) - 32
		m := hmac.New(sha256.New, refKey(val, label, ctx))
		m.Write(b[:n])
		if !hmac.Equal(m.Sum(nil), b[n:]) {
			t.Errorf("%s: the MAC is not web.config's", label)
		}
		blk, _ := aes.NewCipher(refKey(enc, label, ctx))
		clear := make([]byte, n-16)
		cipher.NewCBCDecrypter(blk, b[:16]).CryptBlocks(clear, b[16:n])
		pad := int(clear[len(clear)-1])
		if pad < 1 || pad > 16 || !bytes.Equal(clear[len(clear)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
			t.Fatalf("%s: bad padding", label)
		}
		return clear[:len(clear)-pad]
	}

	home, a := send("GET", "/", "203.0.113.41", nil)
	login, a2 := send("GET", "/admin/", "203.0.113.41", nil)
	if a2.ID != a.ID {
		t.Fatal("two sessions")
	}
	s.T.mu.Lock()
	for _, k := range append(slices.Collect(maps.Keys(s.T.byUser)), slices.Collect(maps.Keys(root(a).pending))...) {
		if strings.HasPrefix(k, "machinekey") {
			t.Errorf("a page view minted a machine key: %q", k)
		}
	}
	s.T.mu.Unlock()
	val, enc := machineKey(a)
	homeVS := field(home, "__VIEWSTATE")
	if st := open(homeVS, val, enc, viewStatePurpose, rootCtx); !bytes.HasPrefix(st, []byte{0xff, 0x01, 0x0f, 0x0f, 0x05}) || !bytes.HasSuffix(st, []byte("dd")) {
		t.Errorf("home page state %q", st)
	}
	loginVS := field(login, "__VIEWSTATE")
	open(loginVS, val, enc, viewStatePurpose, adminCtx)
	if st := open(field(login, "__EVENTVALIDATION"), val, enc, eventValidationPurpose, adminCtx); !bytes.HasPrefix(st, []byte{0xff, 0x01, 0x1d, 0x00, 4}) || len(st) != 5+4*16 {
		t.Errorf("login event validation %q", st)
	}
	if again, _ := send("GET", "/", "203.0.113.41", nil); again != home {
		t.Error("the home page changed within the session")
	}
	// another session has its own keys, and its pages follow them
	other, b := send("GET", "/", "198.51.100.23", nil)
	val2, enc2 := machineKey(b)
	if bytes.Equal(val2, val) || field(other, "__VIEWSTATE") == homeVS {
		t.Fatal("two sessions share a machine key")
	}
	open(field(other, "__VIEWSTATE"), val2, enc2, viewStatePurpose, rootCtx)
	for _, ev := range buf.events("cred_issued") {
		if ev["realm"] == "machinekey" {
			t.Errorf("a page view issued the machine key: %v", ev)
		}
	}

	last := func() string {
		evs := buf.events("request")
		return fmt.Sprint(evs[len(evs)-1]["viewstate"])
	}
	flip := func(v string, i int) string { // one bit of byte i (from the end when negative)
		b, _ := base64.StdEncoding.DecodeString(v)
		b[(i+len(b))%len(b)] ^= 1
		return base64.StdEncoding.EncodeToString(b)
	}
	for _, tc := range []struct {
		name, target, state, want string
	}{
		{"a page's own state", "/", homeVS, fmt.Sprintf("map[len:%d mac_valid:true]", len(homeVS))},
		{"one byte of the ciphertext changed", "/", flip(homeVS, 20), fmt.Sprintf("map[len:%d mac_valid:false]", len(homeVS))},
		{"one byte of the MAC changed", "/Default.aspx", flip(homeVS, -3), fmt.Sprintf("map[len:%d mac_valid:false]", len(homeVS))},
		{"the login page's state to its form", "/admin/Default.aspx", loginVS, fmt.Sprintf("map[len:%d mac_valid:true]", len(loginVS))},
		{"another page's state", "/admin/Default.aspx", homeVS, fmt.Sprintf("map[len:%d mac_valid:false]", len(homeVS))},
		{"not base64", "/", "AAAA$", "map[len:5 mac_valid:false]"},
	} {
		send("POST", tc.target, "203.0.113.41", url.Values{"__VIEWSTATE": {tc.state}, "__VIEWSTATEGENERATOR": {"CA0B0334"}})
		if got := last(); got != tc.want {
			t.Errorf("%s: viewstate %s, want %s", tc.name, got, tc.want)
		}
	}
	// a GET postback reads the query; a value past the 8 KiB read has no verdict; no state, no field
	send("GET", "/?__VIEWSTATE="+url.QueryEscape(homeVS), "203.0.113.41", nil)
	if got, want := last(), fmt.Sprintf("map[len:%d mac_valid:true]", len(homeVS)); got != want {
		t.Errorf("GET postback: viewstate %s, want %s", got, want)
	}
	send("POST", "/", "203.0.113.41", url.Values{"__VIEWSTATE": {strings.Repeat("A", unmatchedRead)}})
	if got := last(); !strings.Contains(got, "cut:true") || strings.Contains(got, "mac_valid") {
		t.Errorf("a cut value: viewstate %s", got)
	}
	send("POST", "/", "203.0.113.41", url.Values{"q": {"1"}})
	if got := last(); got != "<nil>" {
		t.Errorf("no state posted: viewstate %s", got)
	}
}

// A logon with a secret another session was issued merges the posting session into that one in
// the request that posts the login page back (CheckIssued). The page was signed under the posting
// session's own key: its state is checked under that key, not the other session's. One changed
// byte still fails, and a page the merged session gets after the logon checks under its key now.
func TestViewStateMergingLogon(t *testing.T) {
	s, buf := trackServer(t)
	var lm *Module
	for _, pl := range s.enabled {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "login" && m.Respond.Login != "" && m.Match.Listener == "" {
				lm = m
			}
		}
	}
	if lm == nil {
		t.Fatal("no back-office login module")
	}
	rs := &lm.Respond
	tbl := s.P.world.Table(rs.Table)
	user := tbl.Rows[0][tbl.Col(tbl.Credential.UserColumn)]
	send := func(method, from string, form url.Values) (*httptest.ResponseRecorder, *Adversary) {
		t.Helper()
		req := httptest.NewRequest(method, rs.Login, nil)
		if form != nil {
			req = httptest.NewRequest(method, rs.Login, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.RemoteAddr = from + ":40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; scanner)")
		rec := httptest.NewRecorder()
		return rec, s.handle(rec, req)
	}
	state := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		m := regexp.MustCompile(`id="__VIEWSTATE" value="([^"]*)"`).FindStringSubmatch(rec.Body.String())
		if rec.Code != 200 || m == nil {
			t.Fatalf("login page: %d, no __VIEWSTATE", rec.Code)
		}
		return m[1]
	}
	last := func() string {
		evs := buf.events("request")
		return fmt.Sprint(evs[len(evs)-1]["viewstate"])
	}

	_, owner := send("GET", "198.51.100.23", nil)
	pw := s.T.Issue(owner, tbl.Credential.Realm, user)
	for _, tc := range []struct {
		name, from string
		tamper     bool
	}{
		{"the page's own state", "203.0.113.41", false},
		{"one byte of the MAC changed", "203.0.113.42", true},
	} {
		page, d := send("GET", tc.from, nil)
		vs := state(page)
		if s.machineKey(owner).valid(viewStatePurpose, pageContext(rs.Login), vs) {
			t.Fatalf("%s: the owner's key checks the page: the sessions share a key", tc.name)
		}
		posted, want := vs, fmt.Sprintf("map[len:%d mac_valid:true]", len(vs))
		if tc.tamper {
			b, _ := base64.StdEncoding.DecodeString(vs)
			b[len(b)-3] ^= 1
			posted, want = base64.StdEncoding.EncodeToString(b), fmt.Sprintf("map[len:%d mac_valid:false]", len(vs))
		}
		rec, got := send("POST", tc.from, url.Values{"__VIEWSTATE": {posted}, rs.UserField: {user}, rs.PassField: {pw}})
		if rec.Code != 302 || got == d || got != s.T.Root(owner) {
			t.Fatalf("%s: logon %d: the request did not merge the session into the secret's owner", tc.name, rec.Code)
		}
		if v := last(); v != want {
			t.Errorf("%s: viewstate %s, want %s", tc.name, v, want)
		}
	}
	page, _ := send("GET", "203.0.113.41", nil)
	vs := state(page)
	send("POST", "203.0.113.41", url.Values{"__VIEWSTATE": {vs}})
	if got, want := last(), fmt.Sprintf("map[len:%d mac_valid:true]", len(vs)); got != want {
		t.Errorf("a page after the logon: viewstate %s, want %s", got, want)
	}
}
