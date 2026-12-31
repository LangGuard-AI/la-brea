package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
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
		"acme-www@3 quiet 192.0.2.0/24 acme.example.com dedicated",                                 // a prefix that holds one
		"acme-www@3 quiet 198.51.100.0/29 acme.example.com",                                        // a prefix with no dedicated
		"acme-www@3 quiet 2001:db8::/64 acme.example.com",                                          // the same in IPv6
		"acme-www@3 bait 198.51.100.7 acme.example.com",                                            // bait with no -domain-tld
		"acme-www@3 loud 198.51.100.7 acme.example.com",                                            // no such profile
		"acme-www@3 quiet 198.51.100.7 acme.example.com shared",                                    // only dedicated and a state may follow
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

// seepServer is the shipped persona's server with no delay, a feed store, sites in use and one
// module on the seep listener: GET /probe.txt, a static 200 at stage 1. prepare refuses a static
// module on the seep listener (only seep-env loads there), so the test probe is built without it.
func seepServer(t *testing.T, sites string) (*Server, *evBuf) {
	t.Helper()
	docReportable(t)
	s, buf := trackServer(t)
	s.T.IOC = must(LoadIOCs("", s.P))
	s.SetSeepSites(must(parseSeepSites(sites, seepTestRoot, nil)))
	pl := &Plugin{Name: "probe-test", StageMap: map[string]int{"probe.hit": 1}}
	m := &Module{Name: "probe", Match: Match{Listener: "seep", Methods: []string{"GET"}, Path: "/probe.txt"},
		Respond: Respond{Kind: "static", ContentType: "text/plain", body: []byte("probe\n")}, Trigger: "probe.hit", plugin: pl}
	pl.Modules = []*Module{m}
	s.enabled = append(s.enabled, pl)
	return s, buf
}

// seepNow is a request for target from acme-www@3's app, signed now, that attests ip.
func seepNow(method, target, ip string) *http.Request {
	return seepTestReq(method, target, func(f []string) { f[2], f[4] = strconv.FormatInt(time.Now().Unix(), 10), ip })
}

// seepServe serves r from acme-www@3's app (peer 198.51.100.7) on s's seep handler.
func seepServe(s *Server, r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = "198.51.100.7:40000"
	w := httptest.NewRecorder()
	s.Seep().ServeHTTP(w, r)
	return w
}

// seepLast is the last event named name, nil if none.
func seepLast(buf *evBuf, name string) map[string]any {
	evs := buf.events(name)
	if len(evs) == 0 {
		return nil
	}
	return evs[len(evs)-1]
}

// seepAdv is the ID of the adversary fpIP resolves to, "" if none.
func seepAdv(tr *Tracker, fpIP string) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if a := tr.keys["f:"+fpIP]; a != nil {
		return root(a).ID
	}
	return ""
}

// A seep request resolves to its site's key for the client it attests: neither the peer nor that
// client's own address gets a per-address entry or a cluster signal, and its events say seep. A
// reject makes no adversary and no request event.
func TestSeepRequest(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	r := seepNow("GET", "/x", "203.0.113.9")
	r.Header.Set("User-Agent", "probe/1.0")
	if w := seepServe(s, r); w.Code != 404 {
		t.Fatalf("core miss: %d", w.Code)
	}
	if seepAdv(s.T, "seep|acme-www/203.0.113.9") == "" {
		t.Fatal("no adversary f:seep|acme-www/203.0.113.9")
	}
	s.T.mu.Lock()
	_, peer := s.T.perIP["198.51.100.7"]
	_, client := s.T.perIP["203.0.113.9"]
	sigs := len(s.T.sigs)
	s.T.mu.Unlock()
	if peer || client || sigs > 0 {
		t.Errorf("perIP holds the peer (%v) or the client (%v), or %d cluster signals", peer, client, sigs)
	}
	ev := seepLast(buf, "request")
	if ev["ip"] != "203.0.113.9" || ev["fp"] != "ua:probe/1.0" || ev["listener"] != "seep" || ev["seep"] != "acme-www" ||
		ev["rid"] != seepTestRID || ev["attested"] != true || ev["raw_uri"] != nil {
		t.Errorf("request event: %v", ev)
	}
	if ev := seepLast(buf, "adversary_new"); ev["fp_ip"] != "seep|acme-www/203.0.113.9" || ev["seep"] != "acme-www" || ev["attested"] != true {
		t.Errorf("adversary_new: %v", ev)
	}
	seepServe(s, seepTestReq("GET", "/.env", func(f []string) {
		f[2], f[6] = strconv.FormatInt(time.Now().Unix(), 10), base64.RawURLEncoding.EncodeToString([]byte("/%2eenv"))
	}))
	if ev := seepLast(buf, "request"); ev["raw_uri"] != "/%2eenv" || ev["uri"] != "/.env" {
		t.Errorf("raw target: %v", ev)
	}

	advs, reqs := len(buf.events("adversary_new")), len(buf.events("request"))
	bad := seepNow("GET", "/x", "203.0.113.10")
	bad.Header.Set("Seep-Auth", strings.Replace(bad.Header.Get("Seep-Auth"), "ip=203.0.113.10", "ip=203.0.113.11", 1))
	if w := seepServe(s, bad); w.Code != 401 {
		t.Errorf("bad sig: %d", w.Code)
	}
	if len(buf.events("adversary_new")) != advs || len(buf.events("request")) != reqs {
		t.Error("a reject made an adversary or a request event")
	}
	if ev := seepLast(buf, "seep_reject"); ev["peer"] != "198.51.100.7" || ev["site"] != "acme-www" || ev["reason"] != "sig" {
		t.Errorf("seep_reject: %v", ev)
	}
}

// A seep adversary's AS is its attested address's (an IPv6 one's by its /64), on adversary_new, its
// request events and its status page row. Its request events have no src_port (the app's peer port
// is not the client's) and no dst_ip or dst_port (the private listener is not where the client sent
// it).
func TestSeepEventFields(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	s.T.IOC.ASN = must(parseASN(strings.NewReader("203.0.113.0\t203.0.113.255\t64500\tZZ\tEXAMPLE-NET\n" +
		"2001:db8:5::\t2001:db8:5:ffff:ffff:ffff:ffff:ffff\t64501\t\tEXAMPLE-NET-6\n")))
	lis := &net.TCPAddr{IP: net.ParseIP("10.0.1.10"), Port: 9443}
	for _, c := range []struct {
		ip, key string
		as      float64
		name    string
	}{
		{"203.0.113.9", "seep|acme-www/203.0.113.9", 64500, "EXAMPLE-NET"},
		{"2001:db8:5::9", "seep|acme-www/2001:db8:5::", 64501, "EXAMPLE-NET-6"},
	} {
		r := seepNow("GET", "/x", c.ip)
		seepServe(s, r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(lis))))
		if ev := seepLast(buf, "adversary_new"); ev["fp_ip"] != c.key || ev["asn"] != c.as || ev["as_name"] != c.name {
			t.Errorf("%s: adversary_new %v", c.ip, ev)
		}
		ev := seepLast(buf, "request")
		if ev["ip"] != c.ip || ev["asn"] != c.as || ev["as_name"] != c.name {
			t.Errorf("%s: request %v", c.ip, ev)
		}
		for _, k := range []string{"src_port", "dst_ip", "dst_port", "hdr_fp", "hdr_order"} {
			if ev[k] != nil {
				t.Errorf("%s: request has %s: %v", c.ip, k, ev)
			}
		}
		id := seepAdv(s.T, c.key)
		for _, v := range s.T.Snapshot() {
			if v.ID == id && (v.ASN != uint32(c.as) || v.ASName != c.name) {
				t.Errorf("%s: status page row AS %d %q", c.ip, v.ASN, v.ASName)
			}
		}
	}
	if got := asAddr("seep|acme-www/203.0.113.0/24", "acme-www/203.0.113.0/24"); got != "203.0.113.0" {
		t.Errorf("asAddr of a shared prefix key: %q", got)
	}
	if got := asAddr("ua:x|192.0.2.5", "192.0.2.5"); got != "192.0.2.5" {
		t.Errorf("asAddr of a direct key: %q", got)
	}
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7", "2001:db8::7": "2001:db8::7",
		"acme-www/203.0.113.9": "203.0.113.9", "acme-www/2001:db8:5::": "2001:db8:5::", "acme-www/203.0.113.0/24": "203.0.113.0",
		"acme-www/2001:db8:1::/48": "2001:db8:1::", "203.0.113.0/24": "203.0.113.0"} {
		if got := listedAddr(in); got != want {
			t.Errorf("listedAddr(%q) = %q, want %q", in, got, want)
		}
	}

	// The status page's asn map has the AS of a seep adversary's entry (SITE/ADDR), so its Network
	// row and the Networks view show it; the page shows the adversary's own asn, as_name and country
	// in no raw rows.
	const tok = "admin-token-0123456789"
	get := func(path string) []byte {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Admin(tok, "", &[]Listening{}).ServeHTTP(rec, req)
		return rec.Body.Bytes()
	}
	var st struct {
		ASN map[string]struct {
			AS      uint32 `json:"as"`
			Name    string `json:"name"`
			Country string `json:"country"`
		} `json:"asn"`
	}
	if err := json.Unmarshal(get("/api/status"), &st); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]uint32{"acme-www/203.0.113.9": 64500, "acme-www/2001:db8:5::": 64501} {
		if st.ASN[k].AS != want {
			t.Errorf("/api/status asn[%q] = %+v, want AS%d", k, st.ASN[k], want)
		}
	}
	if x := st.ASN["acme-www/203.0.113.9"]; x.Name != "EXAMPLE-NET" || x.Country != "ZZ" {
		t.Errorf("/api/status asn of the IPv4 seep entry: %+v", x)
	}
	if js := string(get("/app.js")); !strings.Contains(js, `"asn", "as_name", "country"]`) {
		t.Error("the status page lists an adversary's asn, as_name and country as raw facts")
	}
}

// Modules never see the app's other headers: no Seep-Auth, cookie, forwarded address or trace
// header. Another adversary's cookie does not resolve the request to it.
func TestSeepHeaders(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	d, _ := s.T.Resolve(nil, "ua:x|192.0.2.5")
	s.T.BindToken(d, "tok0123456789")
	r := seepNow("GET", "/probe.txt", "203.0.113.9")
	for k, v := range map[string]string{"Cookie": "ASP.NET_SessionId=tok0123456789", "X-Forwarded-For": "192.0.2.5",
		"Traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01", "Baggage": "k=v",
		"User-Agent": "probe/1.0", "Accept": "*/*", "Accept-Language": "en"} {
		r.Header.Set(k, v)
	}
	seepServe(s, r)
	for k := range r.Header { // the header handle got: the seep handler left it so
		if !seepHeaders[k] {
			t.Errorf("handle saw %s", k)
		}
	}
	if r.Header.Get("User-Agent") != "probe/1.0" || r.Header.Get("Accept") != "*/*" || r.Header.Get("Accept-Language") != "en" {
		t.Errorf("allowed headers lost: %v", r.Header)
	}
	if ev := seepLast(buf, "request"); ev["adversary"] == d.ID || ev["status"] != float64(200) {
		t.Errorf("request event: %v", ev)
	}
}

// The core miss is a 404 with no marker; a module's reply carries the marker. Neither has the web
// persona's headers or a session cookie.
func TestSeepReplies(t *testing.T) {
	s, _ := seepServer(t, seepTestSites)
	miss := seepServe(s, seepNow("GET", "/x", "203.0.113.9"))
	hit := seepServe(s, seepNow("GET", "/probe.txt", "203.0.113.9"))
	if miss.Code != 404 || miss.Header().Get("Seep-Result") != "" {
		t.Errorf("core miss: %d %v", miss.Code, miss.Header())
	}
	if hit.Code != 200 || hit.Header().Get("Seep-Result") != "hit" || hit.Body.String() != "probe\n" {
		t.Errorf("module: %d %v %q", hit.Code, hit.Header(), hit.Body)
	}
	if len(s.P.Server.Headers) == 0 {
		t.Fatal("the persona has no headers to leave out")
	}
	for _, w := range []*httptest.ResponseRecorder{miss, hit} {
		for k := range s.P.Server.Headers {
			if k != "Content-Type" && w.Header().Get(k) != "" {
				t.Errorf("persona header %s: %v", k, w.Header())
			}
		}
		if w.Header().Get("Set-Cookie") != "" {
			t.Errorf("a cookie: %v", w.Header())
		}
	}
}

// Every reply on the seep listener waits at least the floor: the core miss's, a health check's and
// a reject's.
func TestSeepFloor(t *testing.T) {
	docReportable(t)
	s, _ := trackServer(t)
	s.NoDelay = false
	floor := 60 * time.Millisecond
	if err := s.Lim.SetFloor(floor); err != nil {
		t.Fatal(err)
	}
	s.SetSeepSites(must(parseSeepSites("acme-www@3 quiet 127.0.0.1 acme.example.com", seepTestRoot, nil)))
	ln := netListen(t)
	srv := &http.Server{Handler: BodyDeadline(s.Seep())}
	go srv.Serve(s.Floor(ln))
	t.Cleanup(func() { srv.Close() })
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for _, c := range []struct {
		target, ip, auth string
		want             int
	}{
		{"/x", "203.0.113.9", "", 404},
		{seepHealthPath, "-", "", 200},
		{"/x", "203.0.113.9", "v1;site=acme-www", 401},
	} {
		auth := seepNow("GET", c.target, c.ip).Header.Get("Seep-Auth")
		if c.auth != "" {
			auth = c.auth
		}
		r := must(http.NewRequest("GET", "http://"+ln.Addr().String()+c.target, nil))
		r.Header.Set("Seep-Auth", auth)
		start := time.Now()
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if took := time.Since(start); resp.StatusCode != c.want || took < floor {
			t.Errorf("%s: %d after %v, want %d no sooner than %v", c.target, resp.StatusCode, took, c.want, floor)
		}
	}
}

// A hostile seep client's address is an indicator at a direct client's confidence, with
// x_labrea_lure seep. The peer, the site, its domains, the rid and the word seep (that value aside)
// never reach the feed, the client's own direct connections are other adversaries, and the
// indicator goes out revoked once the site is removed.
func TestSeepFeed(t *testing.T) {
	s, _ := seepServer(t, seepTestSites)
	c := s.T.IOC
	const dom = "www.acme.example-co.net" // not example.com: reserved names are never reported, site or not
	g := must(parseSeepSites("acme-www@3 quiet 198.51.100.7 acme.example-co.net\nshop@1 quiet 198.51.100.8 shop.example-co.net", seepTestRoot, nil))
	if !c.reportableHost(dom) {
		t.Fatalf("%s is not reported even without the site", dom)
	}
	s.SetSeepSites(g)
	for range 2 { // a second reload adds no copies
		if err := c.SetIgnore(g.Ignore()); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.Ignore) != 2 || len(c.IgnoreDN) != 2 {
		t.Fatalf("ignore lists after two reloads: %v %v", c.Ignore, c.IgnoreDN)
	}
	for _, target := range []string{"/probe.txt", "/x?next=https://" + dom + "/x&cb=https://c2.bad-domain.net/y"} {
		seepServe(s, seepNow("GET", target, "203.0.113.9"))
	}
	sa := seepAdv(s.T, "seep|acme-www/203.0.113.9")
	for i, fp := range []string{"", "t13d1516h2_8daaf6152771_02713d6af862"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "203.0.113.9:" + strconv.Itoa(5555+i)
		r.Header.Set("User-Agent", "direct/"+strconv.Itoa(i))
		if fp != "" {
			s.fps.Store(r.RemoteAddr, fp)
		}
		if d := s.handle(httptest.NewRecorder(), r); d.ID == sa {
			t.Errorf("a direct connection (TLS %q) resolved to the seep adversary", fp)
		}
	}

	objs := feedObjects(t, c)
	b := string(must(c.Bundle()))
	const lure = `"x_labrea_lure":["seep"]`
	if n := strings.Count(b, lure); n != 1 {
		t.Errorf("%d objects say x_labrea_lure seep, want the client's address indicator alone", n)
	}
	for _, bad := range []string{"seep", "acme", seepTestRID, "198.51.100.7"} {
		if strings.Contains(strings.ReplaceAll(b, lure, ""), bad) {
			t.Errorf("the feed holds %q", bad)
		}
	}
	want, _ := c.reportable(&Observable{Kind: "ip", Value: "203.0.113.9", Services: []string{"http"}}, 1, nil, true)
	var ind map[string]any
	for _, o := range objs {
		if o["type"] == "indicator" && o["pattern"] == "[ipv4-addr:value = '203.0.113.9']" {
			ind = o
		}
	}
	if ind == nil || ind["confidence"] != float64(want.conf) || !slices.Equal(lureOf(ind), []string{"seep"}) {
		t.Fatalf("indicator %v, want confidence %d and x_labrea_lure seep", ind, want.conf)
	}
	if indicatorFor(objs, "c2.bad-domain.net") == "" {
		t.Error("the query's other domain is not reported: the check above proves nothing")
	}

	s.SetSeepSites(must(parseSeepSites("shop@1 quiet 198.51.100.8 shop.example-co.net", seepTestRoot, nil)))
	objs = feedObjects(t, c)
	revoked := false
	for _, o := range objs {
		revoked = revoked || o["id"] == ind["id"] && o["revoked"] == true
	}
	if !revoked || indicatorFor(objs, "203.0.113.9") != "" || indicatorFor(objs, "c2.bad-domain.net") != "" {
		t.Errorf("after the site's removal: indicator revoked %v, live 203.0.113.9 %q, live domain %q", revoked,
			indicatorFor(objs, "203.0.113.9"), indicatorFor(objs, "c2.bad-domain.net"))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range c.obs {
		if slices.Contains(o.Advs, sa) || strings.Contains(o.Value, "bad-domain") {
			t.Errorf("the store keeps %s %s", o.Kind, o.Value)
		}
	}
	if c.adv[sa] != nil {
		t.Error("the store keeps the removed site's adversary")
	}
}

// seepRevoke is a request body that runs f on its first read.
type seepRevoke struct {
	io.Reader
	f func()
}

func (r *seepRevoke) Read(b []byte) (int, error) {
	if r.f != nil {
		r.f()
		r.f = nil
	}
	return r.Reader.Read(b)
}

// A request in flight when its site is removed leaves nothing of that site in the store.
func TestSeepRevokeInFlight(t *testing.T) {
	s, _ := seepServer(t, seepTestSites)
	body := "cb=https://c2.bad-domain.net/y"
	r := seepNow("POST", "/x", "203.0.113.9")
	r.Body = io.NopCloser(&seepRevoke{strings.NewReader(body), func() { // the reload lands while the body arrives
		s.SetSeepSites(must(parseSeepSites("shop@1 quiet 198.51.100.8 shop.example.com", seepTestRoot, nil)))
	}})
	r.ContentLength = int64(len(body))
	seepServe(s, r)
	sa := seepAdv(s.T, "seep|acme-www/203.0.113.9")
	c := s.T.IOC
	c.mu.Lock()
	defer c.mu.Unlock()
	if sa == "" || c.adv[sa] != nil {
		t.Errorf("adversary %q: the store keeps it", sa)
	}
	for _, o := range c.obs {
		if slices.Contains(o.Advs, sa) || strings.Contains(o.Value, "bad-domain") {
			t.Errorf("the store keeps %s %s", o.Kind, o.Value)
		}
	}
}

// The 65th request in flight waits and runs when a slot frees; one whose client leaves while it
// waits is never served; a killed one gives its slot back.
func TestSeepInFlight(t *testing.T) {
	s, _ := seepServer(t, seepTestSites)
	st := s.seepState("acme-www")
	for range seepInFlight {
		st.slots <- struct{}{}
	}
	done := make(chan int)
	go func() { done <- seepServe(s, seepNow("GET", "/x", "203.0.113.9")).Code }()
	select {
	case <-done:
		t.Fatal("the 65th request ran with 64 in flight")
	case <-time.After(50 * time.Millisecond):
	}
	<-st.slots
	if code := <-done; code != 404 {
		t.Fatalf("the 65th request: %d", code)
	}
	st.slots <- struct{}{} // 64 in flight again
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	seepServe(s, seepNow("GET", "/x", "203.0.113.10").WithContext(ctx))
	if seepAdv(s.T, "seep|acme-www/203.0.113.10") != "" {
		t.Error("a request whose client left while it waited was served")
	}
	for len(st.slots) > 0 {
		<-st.slots
	}
	func() {
		defer func() { recover() }()
		r := seepNow("GET", "/x", "203.0.113.11")
		r.RemoteAddr = "198.51.100.7:40000"
		s.Seep().ServeHTTP(seepAbort{httptest.NewRecorder()}, r)
		t.Error("the write did not abort")
	}()
	if n := len(st.slots); n != 0 {
		t.Errorf("%d slots still taken after a killed request", n)
	}
}

// seepAbort is a reply writer whose write aborts the handler, as a killed hold does.
type seepAbort struct{ *httptest.ResponseRecorder }

func (seepAbort) WriteHeader(int) { panic(http.ErrAbortHandler) }

// A site's 17th new address in one /24 an hour joins that network's adversary, and its 257th new
// adversary gets cap. Known clients keep working, in a later hour too.
func TestSeepBudget(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	get := func(ip, path string) int { return seepServe(s, seepNow("GET", path, ip)).Code }
	for i := 1; i <= 18; i++ {
		get(fmt.Sprintf("203.0.113.%d", i), "/x")
	}
	for i := 1; i <= 16; i++ {
		if seepAdv(s.T, fmt.Sprintf("seep|acme-www/203.0.113.%d", i)) == "" {
			t.Fatalf("203.0.113.%d has no adversary of its own", i)
		}
	}
	pfx := seepAdv(s.T, "seep|acme-www/203.0.113.0/24")
	if pfx == "" || seepAdv(s.T, "seep|acme-www/203.0.113.17") != "" || seepAdv(s.T, "seep|acme-www/203.0.113.18") != "" {
		t.Fatal("the 17th and 18th addresses do not share the /24's adversary")
	}
	if ev := seepLast(buf, "request"); ev["adversary"] != pfx || ev["ip"] != "203.0.113.18" {
		t.Errorf("the 18th address's request: %v", ev)
	}
	for i := 1; i <= seepNew-17; i++ {
		get(fmt.Sprintf("2001:db8:%x::1", i), "/x")
	}
	if n := len(buf.events("adversary_new")); n != seepNew {
		t.Fatalf("%d adversaries, want %d", n, seepNew)
	}
	if code := get("2001:db8:f00::1", "/probe.txt"); code != 404 || len(buf.events("adversary_new")) != seepNew {
		t.Errorf("the 257th new adversary: %d", code)
	}
	if ev := seepLast(buf, "seep_reject"); ev["reason"] != "cap" || ev["site"] != "acme-www" {
		t.Errorf("seep_reject: %v", ev)
	}
	if get("203.0.113.1", "/probe.txt") != 200 || get("203.0.113.19", "/probe.txt") != 200 {
		t.Error("a known client was refused once the budget was spent")
	}
	st := s.seepState("acme-www")
	st.mu.Lock()
	st.hour, st.n, st.nets = time.Now(), seepNew, map[string]int{} // a new hour, its budget spent
	st.mu.Unlock()
	if get("203.0.113.18", "/probe.txt") != 200 || seepLast(buf, "request")["adversary"] != pfx {
		t.Error("in a new hour, an address that shared its /24's adversary lost it")
	}
}

// At advCap, a seep adversary goes before a direct one of the same stage, however long either was
// idle.
func TestSeepEviction(t *testing.T) {
	old := advCap
	advCap = 100
	t.Cleanup(func() { advCap = old })
	tr, _, clk := trackTracker(t)
	var direct, seep []*Adversary
	for i := range 50 {
		a, _ := tr.Resolve(nil, fmt.Sprintf("ua:x|192.0.2.%d", i))
		tr.Advance(a, 1)
		direct = append(direct, a)
		clk.add(time.Second)
	}
	for i := range 50 {
		a, _ := tr.Resolve(nil, seepFP("acme-www", netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i))))
		tr.Advance(a, 1)
		seep = append(seep, a)
		clk.add(time.Second)
	}
	tr.Resolve(nil, "ua:x|192.0.2.200")
	if advByID(tr, seep[0].ID) != nil || advByID(tr, direct[0].ID) == nil {
		t.Error("a direct adversary went before a seep one of its stage")
	}
}

// An attested address in the operator's networks makes an operator adversary, after a restart too;
// a restored seep adversary's events still say seep.
func TestSeepOperator(t *testing.T) {
	tr, _, clk := trackTracker(t)
	ops := netsOf(t, "192.0.2.0/24")
	tr.SetOperatorNets(ops)
	op, _ := tr.Resolve(nil, seepFP("acme-www", netip.MustParseAddr("192.0.2.5")))
	other, _ := tr.Resolve(nil, seepFP("acme-www", netip.MustParseAddr("203.0.113.9")))
	if !op.operator || other.operator {
		t.Fatalf("operator flags %v %v", op.operator, other.operator)
	}
	tr2, buf2, _ := trackReload(t, tr, trackPath(t), clk, ops...)
	a, b := advByID(tr2, op.ID), advByID(tr2, other.ID)
	if a == nil || b == nil || !a.operator || b.operator {
		t.Fatalf("restored: %v %v", a, b)
	}
	tr2.Advance(b, 1)
	if ev := seepLast(buf2, "stage"); ev["seep"] != "acme-www" || ev["attested"] != true {
		t.Errorf("stage event: %v", ev)
	}

	// An IPv6 key holds the /64: only an operator net of /64 or wider makes it the operator's, in the
	// budget check as in Resolve.
	s, _ := seepServer(t, seepTestSites)
	s.T.SetOperatorNets(netsOf(t, "2001:db8:1:2::5/128", "2001:db8:5::/112", "2001:db8:6::/48"))
	st := s.seepState("acme-www")
	for ip, want := range map[string]bool{"2001:db8:1:2::5": false, "2001:db8:5::1:1": false, "2001:db8:6::1": true} {
		st.mu.Lock()
		n := st.n
		st.mu.Unlock()
		seepServe(s, seepNow("GET", "/x", ip))
		a := advByID(s.T, seepAdv(s.T, seepFP("acme-www", netip.MustParseAddr(ip))))
		st.mu.Lock()
		spent := st.n > n
		st.mu.Unlock()
		if op := a != nil && a.operator; a == nil || op != want || spent == want {
			t.Errorf("%s: adversary %v, operator %v, budget spent %v; want operator %v", ip, a != nil, op, spent, want)
		}
	}
}

// A health check gets the listener's settings and an empty manifest (the quiet profile serves no
// bait), and calls no responder. Config refuses a seep module without exact methods and path, and
// keeps its path's case.
func TestSeepHealth(t *testing.T) {
	s, buf := seepServer(t, seepTestSites)
	r := seepNow("GET", seepHealthPath, "-")
	r.Header.Set("User-Agent", "notfound-node/0.1.0")
	w := seepServe(s, r)
	var h map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil || w.Code != 200 {
		t.Fatalf("%d %q: %v", w.Code, w.Body, err)
	}
	m, _ := h["manifest"].([]any)
	if h["protocol"] != "v1" || h["state"] != "on" || h["floor_ms"] != float64(s.Lim.Floor().Milliseconds()) || h["jitter"] != s.Lim.Jitter ||
		m == nil || len(m) > 0 || h["user_fields"] == nil || h["pass_fields"] == nil {
		t.Errorf("health: %v", h)
	}
	if ts, _ := h["time"].(float64); time.Since(time.Unix(int64(ts), 0)).Abs() > time.Minute {
		t.Errorf("time %v", h["time"])
	}
	if at, pkg := s.SeepHealth("acme-www"); pkg != "notfound-node/0.1.0" || time.Since(at) > time.Minute {
		t.Errorf("health record %v %q", at, pkg)
	}
	if len(buf.events("request")) > 0 || len(buf.events("adversary_new")) > 0 {
		t.Error("a health check made a request event or an adversary")
	}

	pl := &Plugin{Name: "probe-test", StageMap: map[string]int{"probe.hit": 1}}
	for _, c := range []struct {
		m    Match
		path string // after prepare; "" for a refusal
	}{
		{Match{Listener: "seep", Methods: []string{"GET"}, Path: "/Probe.TXT"}, ""}, // only seep-env answers on the seep listener
		{Match{Methods: []string{"GET"}, Path: "/Probe.TXT"}, "/probe.txt"},         // the web's: lower case
		{Match{Listener: "seep", Path: "/x"}, ""},
		{Match{Listener: "seep", Methods: []string{"GET"}, PathRegex: "^/x"}, ""},
	} {
		m := &Module{Name: "m", Match: c.m, Respond: Respond{Kind: "static", body: []byte("x")}, Trigger: "probe.hit", plugin: pl}
		if err := m.prepare(s.P); (err == nil) != (c.path != "") || err == nil && m.Match.Path != c.path {
			t.Errorf("%+v: %v, path %q", c.m, err, m.Match.Path)
		}
	}
}

// seepCount counts the bytes read from a connection.
type seepCount struct {
	net.Conn
	n int
}

func (c *seepCount) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n += n
	return n, err
}

// A peer outside every site gets no TLS byte and the close after the floor, and makes no adversary
// and no request event, only a seep_reject. The gate passes 16 connections per peer and 64 per site.
func TestSeepGate(t *testing.T) {
	s, buf := seepServer(t, seepTestSites) // no site holds 127.0.0.1
	s.NoDelay = false
	floor := 60 * time.Millisecond
	if err := s.Lim.SetFloor(floor); err != nil {
		t.Fatal(err)
	}
	ln := netListen(t)
	go s.ServeSeep(ln)
	c := &seepCount{Conn: must(net.Dial("tcp", ln.Addr().String()))}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	err := tls.Client(c, &tls.Config{InsecureSkipVerify: true}).Handshake()
	if took := time.Since(start); err == nil || c.n > 0 || took < floor {
		t.Errorf("handshake %v with %d bytes back after %v; want an error, no byte, no sooner than %v", err, c.n, took, floor)
	}
	rej := buf.events("seep_reject")
	if len(rej) != 1 || rej[0]["peer"] != "127.0.0.1" || rej[0]["site"] != "" || rej[0]["reason"] != "peer" {
		t.Errorf("seep_reject: %v", rej)
	}
	if len(buf.events("adversary_new")) > 0 || len(buf.events("request")) > 0 {
		t.Error("a gate reject made an adversary or a request event")
	}

	g := &seepGate{s: s, sites: map[string]int{}, peers: map[string]int{}}
	for range seepPeerConns {
		if why := g.take("acme-www", "198.51.100.7"); why != "" {
			t.Fatalf("refused under the caps: %s", why)
		}
	}
	if g.take("acme-www", "198.51.100.7") != "conns" {
		t.Error("a peer's 17th connection passed")
	}
	for i := seepPeerConns; i < seepSiteConns; i++ {
		g.take("acme-www", fmt.Sprintf("198.51.100.%d", i))
	}
	if g.take("acme-www", "198.51.100.200") != "conns" || g.take("shop", "198.51.100.8") != "" {
		t.Error("the site cap: a site's 65th connection passed, or another site's first was refused")
	}
	a, _ := net.Pipe()
	sc := &seepConn{Conn: a, gate: g, site: "acme-www", peer: "198.51.100.7"}
	sc.Close()
	sc.Close()
	if g.sites["acme-www"] != seepSiteConns-1 || g.peers["198.51.100.7"] != seepPeerConns-1 {
		t.Errorf("after one close (twice): site %d, peer %d", g.sites["acme-www"], g.peers["198.51.100.7"])
	}
}

// A reload (SIGHUP) puts a site added to the file in use and refuses one removed, with no restart,
// and a request in flight when its site goes still finishes. The listener presents a site's oldest
// generation's certificate, the one an app part way through a rotation trusts.
func TestSeepReload(t *testing.T) {
	docReportable(t)
	s, buf := trackServer(t)
	s.T.IOC = must(LoadIOCs("", s.P))
	s.NoDelay = false
	if err := s.Lim.SetFloor(200 * time.Millisecond); err != nil { // the window in which the reload lands
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, id := range []string{"acme-www@3", "acme-www@4", "shop@1"} {
		must(SeepKit(seepTestRoot, id, "127.0.0.1:9443", dir))
	}
	file := filepath.Join(dir, "seep-sites")
	load := func(text string) (*SeepSites, error) {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadSeep(file, dir, seepTestRoot, nil)
	}
	s.SetSeepSites(must(load("acme-www@4 quiet 127.0.0.1 acme.example.com\nacme-www@3 quiet 127.0.0.1 acme.example.com\n")))
	ln := netListen(t)
	go s.ServeSeep(ln)
	get := func(from, site, gen string) (int, string, error) {
		f := []string{site, gen, strconv.FormatInt(time.Now().Unix(), 10), seepTestRID, "203.0.113.9", "none", "-"}
		r, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/x", nil)
		r.Header.Set("Seep-Auth", seepTestAuth(seepTestRoot, f, "GET", "/x"))
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext:     (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // the app pins the certificate; the test reads its name
		resp, err := client.Do(r)
		if err != nil {
			return 0, "", err
		}
		resp.Body.Close()
		return resp.StatusCode, resp.TLS.PeerCertificates[0].Subject.CommonName, nil
	}
	if code, cn, err := get("127.0.0.1", "acme-www", "4"); err != nil || code != 404 || cn != "acme-www@3" {
		t.Fatalf("before the reload: %d, certificate %q, %v", code, cn, err)
	}

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	reqs := len(buf.events("request"))
	go func() {
		code, _, err := get("127.0.0.1", "acme-www", "3")
		done <- result{code, err}
	}()
	netWait(t, "the request in flight", func() bool { return len(buf.events("request")) > reqs }) // logged before the reply's hold
	s.SetSeepSites(must(load("shop@1 quiet 127.0.0.2 shop.example.com\n")))
	select {
	case r := <-done:
		t.Fatalf("the request finished before the reload: %d %v", r.code, r.err)
	default:
	}
	if r := <-done; r.err != nil || r.code != 404 {
		t.Errorf("the request in flight across the reload: %d %v", r.code, r.err)
	}
	if _, _, err := get("127.0.0.1", "acme-www", "4"); err == nil {
		t.Error("the removed site was served")
	}
	if code, cn, err := get("127.0.0.2", "shop", "1"); err != nil || code != 404 || cn != "shop@1" || seepAdv(s.T, "seep|shop/203.0.113.9") == "" {
		t.Errorf("the added site: %d, certificate %q, %v", code, cn, err)
	}
	if _, err := load("shop@1 quiet 127.0.0.2 shop.example.com\nnew@1 quiet 127.0.0.3 new.example.com\n"); err == nil || !strings.Contains(err.Error(), "new@1") {
		t.Errorf("a site with no kit: %v", err)
	}
}
