package core

import (
	"encoding/base64"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// countingBody is a request body of left bytes that counts what the server read of it.
type countingBody struct{ left, read int64 }

func (b *countingBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	n := min(int64(len(p)), b.left)
	for i := range p[:n] {
		p[i] = 'A'
	}
	b.left -= n
	b.read += n
	return int(n), nil
}

// TestVCenterSSOFormCap: the SSO logon form takes a URL-encoded body of at most 64 KiB, parsed in
// memory. A larger body is a refused logon and is not read to its end; a multipart body is refused
// too; neither leaves a temporary file. The same logon in a small form logs on.
func TestVCenterSSOFormCap(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool, s.NoDelay = pool, true
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	cred := "CastleAuthorization=" + url.QueryEscape("Basic "+base64.StdEncoding.EncodeToString([]byte("administrator@vsphere.local:Kestrel-Lantern-58")))
	post := func(ct string, body io.Reader) int {
		req := httptest.NewRequest("POST", "/websso/SAML2/SSO/vsphere.local", body)
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		s.Listener("vcenter").ServeHTTP(rec, req)
		return rec.Code
	}
	big := &countingBody{left: 8 << 20}
	if code := post("application/x-www-form-urlencoded", io.MultiReader(strings.NewReader(cred+"&pad="), big)); code != 401 {
		t.Fatalf("an oversized form: %d", code)
	}
	if big.read > 2*vcFormMax {
		t.Fatalf("an oversized form was read for %d bytes", big.read)
	}
	mp := "--b\r\nContent-Disposition: form-data; name=\"CastleAuthorization\"\r\n\r\nBasic " +
		base64.StdEncoding.EncodeToString([]byte("administrator@vsphere.local:Kestrel-Lantern-58")) + "\r\n--b--\r\n"
	if code := post("multipart/form-data; boundary=b", strings.NewReader(mp)); code != 401 {
		t.Fatalf("a multipart form: %d", code)
	}
	if code := post("application/x-www-form-urlencoded", strings.NewReader(cred)); code != 302 {
		t.Fatalf("a small form: %d", code)
	}
	// a POST that names no account is the login page again, as a probe: no logon is logged
	m := s.service("vcenter").module("vcenter")
	for _, body := range []string{"", "CastleAuthorization=", "x=1"} {
		req := httptest.NewRequest("POST", "/websso/SAML2/SSO/vsphere.local", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		a, _ := s.T.Resolve(nil, "ua:x|192.0.2.71")
		if res := s.vcenter(m, a, req); res.Status != 401 || res.trigger != m.trigger("probe") {
			t.Errorf("%q: %d %q", body, res.Status, res.trigger)
		}
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("temporary files: %v", left)
	}
}
