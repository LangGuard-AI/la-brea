package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var seepTestRoot = []byte("seep-test-root-key-0123456789abcdef")

const (
	seepTestTS    = 1798200000
	seepTestRID   = "AAECAwQFBgcICQoLDA0ODw"
	seepTestSites = "acme-www@3 quiet 198.51.100.7 acme.example.com\n" +
		"acme-www@4 quiet 198.51.100.7,2001:db8:7::7 acme.example.com\n" +
		"shop@1 quiet 198.51.100.8 shop.example.com\n"
)

var seepTestNow = time.Unix(seepTestTS, 0)

// seepTestAuth is the Seep-Auth header the app sends for f (site, gen, ts, rid, ip, bs, raw), method
// and target, signed with root's K_site.
func seepTestAuth(root []byte, f []string, method, target string) string {
	gen, _ := strconv.Atoi(f[1])
	h := "v1"
	for i, k := range []string{"site", "gen", "ts", "rid", "ip", "bs", "raw"} {
		h += ";" + k + "=" + f[i]
	}
	return h + ";sig=" + base64.RawURLEncoding.EncodeToString(seepMAC(seepSiteKey(root, f[0], gen), seepCanonical(f, method, target)))
}

// seepTestReq is a request for target from acme-www@3's app at seepTestNow, its Seep-Auth fields
// changed by edit (when not nil) before signing.
func seepTestReq(method, target string, edit func(f []string)) *http.Request {
	f := []string{"acme-www", "3", strconv.Itoa(seepTestTS), seepTestRID, "203.0.113.9", "none", "-"}
	if edit != nil {
		edit(f)
	}
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Seep-Auth", seepTestAuth(seepTestRoot, f, method, target))
	return r
}

func TestSeepPeerBinding(t *testing.T) {
	docReportable(t)
	g := must(parseSeepSites(seepTestSites, seepTestRoot, nil))
	for ip, want := range map[string]string{"198.51.100.7": "acme-www", "2001:db8:7::7": "acme-www", "::ffff:198.51.100.8": "shop", "192.0.2.5": ""} {
		if got := g.peerSite(netip.MustParseAddr(ip)); got != want {
			t.Errorf("peerSite(%s) = %q, want %q", ip, got, want)
		}
	}
	gen4 := func(f []string) { f[1] = "4" }
	for _, c := range []struct {
		peer string
		edit func([]string)
		want string
	}{
		{"198.51.100.7", nil, ""},
		{"198.51.100.8", nil, "peer"}, // site acme-www's key from shop's peer
		{"192.0.2.5", nil, "peer"},
		{"2001:db8:7::7", gen4, ""},
		{"2001:db8:7::7", nil, "peer"}, // gen 3 does not list that address
	} {
		a, why := g.verify(seepTestReq("GET", "/.env", c.edit), netip.MustParseAddr(c.peer), seepTestNow)
		if why != c.want {
			t.Errorf("from %s: reason %q, want %q", c.peer, why, c.want)
		}
		if why == "" && (a.site.name != "acme-www" || a.ip != netip.MustParseAddr("203.0.113.9") || a.rid != seepTestRID || a.raw != "") {
			t.Errorf("from %s: %+v", c.peer, a)
		}
	}
}

func TestSeepRejects(t *testing.T) {
	docReportable(t)
	g := must(parseSeepSites(seepTestSites, seepTestRoot, nil))
	peer := netip.MustParseAddr("198.51.100.7")
	set := func(i int, v string) func([]string) { return func(f []string) { f[i] = v } }
	ts := func(d int) func([]string) { return set(2, strconv.Itoa(seepTestTS+d)) }
	for _, c := range []struct {
		name, target string
		edit         func([]string)
		want         string
	}{
		{"valid", "/.env", nil, ""},
		{"skew 30 s", "/.env", ts(-30), ""},
		{"skew 31 s", "/.env", ts(31), "skew"},
		{"skew -31 s", "/.env", ts(-31), "skew"},
		{"unknown gen", "/.env", set(1, "9"), "auth"},
		{"gen with a leading zero", "/.env", set(1, "03"), "auth"},
		{"unknown site", "/.env", set(0, "nope"), "auth"},
		{"mapped ip", "/.env", set(4, "::ffff:203.0.113.9"), "ip"},
		{"ip of another site", "/.env", set(4, "198.51.100.8"), "ip"},
		{"ip of its own site", "/.env", set(4, "198.51.100.7"), "ip"},
		{"private ip", "/.env", set(4, "10.0.0.9"), "ip"},
		{"ip not canonical", "/.env", set(4, "2001:DB8::9"), "ip"},
		{"ip with a zone", "/.env", set(4, "2001:db8::9%eth0"), "ip"},
		{"ipv6", "/.env", set(4, "2001:db8::9"), ""},
		{"no ip", "/.env", set(4, "-"), "ip"},
		{"health", seepHealthPath, func(f []string) { f[4] = "-" }, ""},
		{"health with an ip", seepHealthPath, nil, "auth"},
		{"unknown bs", "/.env", set(5, "gzip"), "auth"},
		{"raw", "/.env", set(6, base64.RawURLEncoding.EncodeToString([]byte("/%2eenv"))), ""},
		{"raw not base64url", "/.env", set(6, "a+b"), "auth"},
		{"raw not ASCII", "/.env", set(6, base64.RawURLEncoding.EncodeToString([]byte("/\xc3\xa9"))), "auth"},
		{"short rid", "/.env", set(3, "AAEC"), "auth"},
	} {
		if _, why := g.verify(seepTestReq("GET", c.target, c.edit), peer, seepTestNow); why != c.want {
			t.Errorf("%s: reason %q, want %q", c.name, why, c.want)
		}
	}

	r := seepTestReq("GET", "/.env", nil)
	h := r.Header.Get("Seep-Auth")
	r.Header.Set("Seep-Auth", h[:strings.LastIndex(h, "=")+1]+base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if _, why := g.verify(r, peer, seepTestNow); why != "sig" {
		t.Errorf("bad sig: reason %q", why)
	}
	r = seepTestReq("POST", "/.env", nil)
	r.Method = "GET" // signed for another method
	if _, why := g.verify(r, peer, seepTestNow); why != "sig" {
		t.Errorf("other method: reason %q", why)
	}
	r = seepTestReq("GET", "/x", nil)
	r.RequestURI = "/\xc3\xa9"
	if _, why := g.verify(r, peer, seepTestNow); why != "auth" {
		t.Errorf("non-ASCII target: reason %q", why)
	}
	r = seepTestReq("GET", "/.env", nil)
	r.Header.Add("Seep-Auth", h)
	if _, why := g.verify(r, peer, seepTestNow); why != "auth" {
		t.Errorf("two headers: reason %q", why)
	}
	r.Header.Del("Seep-Auth")
	if _, why := g.verify(r, peer, seepTestNow); why != "auth" {
		t.Errorf("no header: reason %q", why)
	}
	r = seepTestReq("GET", "/.env", nil)
	r.Header.Set("Seep-Auth", strings.Replace(h, ";rid=", ";nonce=", 1))
	if _, why := g.verify(r, peer, seepTestNow); why != "auth" {
		t.Errorf("unknown field: reason %q", why)
	}
}

func TestSeepSitesRefused(t *testing.T) {
	ops := netsOf(t, "192.0.2.0/28")
	for _, text := range []string{
		"acme-www@3 quiet 198.51.100.7 acme.example.com\nacme-www@4 quiet 198.51.100.7 acme.example.com", // generations share
		"# sites\n\nacme-www@3 quiet 198.51.100.0/29,2001:db8::/48 acme.example.com,www.example.com dedicated\r\n",
		"acme-www@3 quiet 198.51.100.7/32,2001:db8::7 acme.example.com",
		"",
	} {
		if _, err := parseSeepSites(text, seepTestRoot, ops); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	for _, text := range []string{
		"acme-www@3 quiet 198.51.100.7 acme.example.com\nshop@1 quiet 198.51.100.7 shop.example.com",
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com dedicated\nshop@1 quiet 198.51.100.7 shop.example.com",
		"acme-www@3 quiet 192.0.2.1 acme.example.com",                                              // an operator address
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com",                                        // a prefix with no dedicated
		"acme-www@3 quiet 2001:db8::/64 acme.example.com",                                          // the same in IPv6
		"acme-www@3 bait 198.51.100.7 acme.example.com",                                            // not served in this phase
		"acme-www@3 quiet 198.51.100.7 acme.example.com shared",                                    // only dedicated may follow
		"acme-www@3 quiet 198.51.100.7",                                                            // no domain
		"acme-www@3 quiet 198.51.100.7 acme_www.example.com",                                       // not a domain
		"acme-www@3 quiet 198.51.100.7 198.51.100.9",                                               // an address for a domain
		"acme-www@3 quiet www.example.com acme.example.com",                                        // a domain for an address
		"acme_www@3 quiet 198.51.100.7 acme.example.com",                                           // not a LureName
		"acme-www@03 quiet 198.51.100.7 acme.example.com",                                          // not canonical
		"acme-www quiet 198.51.100.7 acme.example.com",                                             // no generation
		"acme-www@3 quiet 198.51.100.7 a.example.com\nacme-www@3 quiet 198.51.100.7 a.example.com", // twice
	} {
		if _, err := parseSeepSites(text, seepTestRoot, ops); err == nil {
			t.Errorf("%q: accepted", text)
		}
	}
}

func TestSeepFP(t *testing.T) {
	for _, c := range []struct{ ip, fp, prefix string }{
		{"203.0.113.9", "seep|acme-www/203.0.113.9", "seep|acme-www/203.0.113.0/24"},
		{"2001:db8:1:2:3:4:5:6", "seep|acme-www/2001:db8:1:2::", "seep|acme-www/2001:db8:1::/48"},
	} {
		a := netip.MustParseAddr(c.ip)
		if got := seepFP("acme-www", a); got != c.fp {
			t.Errorf("seepFP(%s) = %q, want %q", c.ip, got, c.fp)
		}
		if got := seepPrefixFP("acme-www", a); got != c.prefix {
			t.Errorf("seepPrefixFP(%s) = %q, want %q", c.ip, got, c.prefix)
		}
	}
}

// seepVectors is testdata/seep-v1-vectors.json, which the Node package's tests read too. A Python
// script, not this code, computed it.
type seepVectors struct {
	RootHex string `json:"root_hex"`
	Keys    []struct {
		Site string `json:"site"`
		Gen  int    `json:"gen"`
		Key  string `json:"key"`
	} `json:"keys"`
	Requests []struct {
		Site      string `json:"site"`
		Gen       int    `json:"gen"`
		TS        int    `json:"ts"`
		RID       string `json:"rid"`
		IP        string `json:"ip"`
		BS        string `json:"bs"`
		Raw       string `json:"raw"`
		Method    string `json:"method"`
		Target    string `json:"target"`
		Canonical string `json:"canonical"`
		Sig       string `json:"sig"`
		Header    string `json:"header"`
	} `json:"requests"`
	Pin struct {
		Cert string `json:"cert"`
		Pin  string `json:"pin"`
	} `json:"pin"`
}

func TestSeepVectors(t *testing.T) {
	docReportable(t)
	var v seepVectors
	if err := json.Unmarshal(must(os.ReadFile("testdata/seep-v1-vectors.json")), &v); err != nil {
		t.Fatal(err)
	}
	root := must(hex.DecodeString(v.RootHex))
	seen := map[string]bool{}
	for _, k := range v.Keys {
		ks := seepSiteKey(root, k.Site, k.Gen)
		if base64.RawURLEncoding.EncodeToString(ks) != k.Key {
			t.Errorf("K_site of %s@%d differs from the vector", k.Site, k.Gen)
		}
		seen[string(ks)] = true
		// the lure label over the same parts gives another key, and no lure password is it
		m := hmac.New(sha256.New, root)
		m.Write([]byte("labrea-lure\x00" + k.Site + "\x00" + strconv.Itoa(k.Gen)))
		if hmac.Equal(m.Sum(nil), ks) {
			t.Errorf("%s@%d: K_site is the lure derivation", k.Site, k.Gen)
		}
		for _, u := range []string{"", "admin", "svc_backup"} {
			if pw := LurePassword(root, k.Site, strconv.Itoa(k.Gen), u); pw == k.Key || pw == hex.EncodeToString(ks) {
				t.Errorf("%s@%d: K_site is a lure password", k.Site, k.Gen)
			}
		}
	}
	if len(seen) != len(v.Keys) {
		t.Errorf("K_site repeats across sites or generations")
	}

	g := must(parseSeepSites(seepTestSites, root, nil))
	for _, q := range v.Requests {
		f := []string{q.Site, strconv.Itoa(q.Gen), strconv.Itoa(q.TS), q.RID, q.IP, q.BS, q.Raw}
		if got := seepCanonical(f, q.Method, q.Target); got != q.Canonical {
			t.Errorf("%s %s: canonical %q, want %q", q.Method, q.Target, got, q.Canonical)
		}
		if got := seepTestAuth(root, f, q.Method, q.Target); got != q.Header {
			t.Errorf("%s %s: header differs from the vector", q.Method, q.Target)
		}
		r := httptest.NewRequest(q.Method, q.Target, nil)
		r.Header.Set("Seep-Auth", q.Header)
		if _, why := g.verify(r, netip.MustParseAddr("198.51.100.7"), time.Unix(int64(q.TS), 0)); why != "" {
			t.Errorf("%s %s: reason %q", q.Method, q.Target, why)
		}
	}

	b, _ := pem.Decode([]byte(v.Pin.Cert))
	if c := must(x509.ParseCertificate(b.Bytes)); seepPin(c) != v.Pin.Pin {
		t.Errorf("pin %s, want %s", seepPin(c), v.Pin.Pin)
	}
}

func TestSeepKit(t *testing.T) {
	dir := t.TempDir()
	type siteFile struct {
		Site     string `json:"site"`
		Gen      int    `json:"gen"`
		Key      string `json:"key"`
		Endpoint struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"endpoint"`
		CA  string `json:"ca"`
		Pin string `json:"pin"`
	}
	kit := func(id, endpoint string) (siteFile, *x509.Certificate) {
		t.Helper()
		path, err := SeepKit(seepTestRoot, id, endpoint, dir)
		if err != nil {
			t.Fatal(err)
		}
		var s siteFile
		if err := json.Unmarshal(must(os.ReadFile(path)), &s); err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode([]byte(s.CA))
		return s, must(x509.ParseCertificate(b.Bytes))
	}
	s, leaf := kit("acme-www@4", "203.0.113.10:9443")
	if s.Site != "acme-www" || s.Gen != 4 || s.Endpoint.Host != "203.0.113.10" || s.Endpoint.Port != 9443 ||
		s.Key != base64.RawURLEncoding.EncodeToString(seepSiteKey(seepTestRoot, "acme-www", 4)) {
		t.Errorf("site file: %s@%d endpoint %+v, or its key is not K_site", s.Site, s.Gen, s.Endpoint)
	}
	pub, _ := leaf.PublicKey.(*ecdsa.PublicKey)
	if pub == nil || pub.Curve != elliptic.P256() || !leaf.BasicConstraintsValid || leaf.IsCA ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "203.0.113.10" || len(leaf.DNSNames) > 0 ||
		leaf.Subject.CommonName != "acme-www@4" || leaf.NotAfter.Before(leaf.NotBefore.AddDate(10, 0, 0)) {
		t.Errorf("leaf profile: %+v", leaf)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Errorf("not self-signed: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("not its own trust anchor: %v", err)
	}
	h := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if s.Pin != base64.StdEncoding.EncodeToString(h[:]) {
		t.Errorf("pin %s is not the SPKI hash", s.Pin)
	}
	crt, key, site := seepFiles(dir, "acme-www@4")
	for _, f := range []string{crt, key, site} {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}

	if again, _ := kit("acme-www@4", "203.0.113.10:9443"); again.Pin != s.Pin {
		t.Error("a second run made a new certificate")
	}
	if _, err := SeepKit(seepTestRoot, "acme-www@4", "203.0.113.11:9443", dir); err == nil {
		t.Error("a second run for another endpoint kept the certificate")
	}
	if next, nl := kit("acme-www@5", "203.0.113.10:9443"); next.Pin == s.Pin || nl.Subject.CommonName == leaf.Subject.CommonName || next.Key == s.Key {
		t.Error("the next generation shares the pin, CN or key")
	}
	for _, c := range [][2]string{{"acme-www", "203.0.113.10:9443"}, {"acme-www@4", "203.0.113.10"}, {"acme-www@4", "www.example.com:9443"}} {
		if _, err := SeepKit(seepTestRoot, c[0], c[1], dir); err == nil {
			t.Errorf("%s %s: accepted", c[0], c[1])
		}
	}
}
