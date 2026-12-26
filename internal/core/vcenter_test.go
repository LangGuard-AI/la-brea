package core

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"labrea/internal/proto"
)

// The vCenter plug-in ships gated; its tests have to pass when an operator enables it.
func TestVCenterPluginWhenEnabled(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	if r := s.SelfTest(); len(r) > 0 {
		t.Fatal(r)
	}
	w := s.P.world
	if w.Host("bwp-vc01") == nil {
		t.Fatal("no bwp-vc01")
	}
	fs := w.WinHost("BWP-FS01")
	for _, f := range []string{`E:\IT\vmware\Connect-BWPvCenter.ps1`, `E:\IT\runbooks\vcenter-patching.txt`, `E:\IT\vmware\esxi-hosts.csv`} {
		if !strings.Contains(fs.Files[f], "bwp-vc01") && !strings.Contains(fs.Files[f], "bwp-esx01") {
			t.Fatalf("no crumb %s", f)
		}
	}
	if w.DNSConf.Records["bwp-esx02"] != "10.20.1.42" {
		t.Fatal("no ESXi records", w.DNSConf.Records)
	}
	var sso, admin bool
	for _, u := range w.AD.Users {
		sso = sso || u.Name == "svc_vcsso"
		admin = admin || u.Name == "adm.n.okafor" && slices.Contains(u.Groups, "vCenter Admins")
	}
	if !sso || !admin {
		t.Fatal("the plug-in's AD account or group is missing")
	}
}

// vcDial is an LDAP connection to the plug-in's vmdir as an adversary at ip.
func vcDial(t *testing.T, s *Server, ip string) (net.Conn, *Adversary) {
	t.Helper()
	sv := s.service("vmdir")
	a, _ := s.T.Resolve(nil, "vcenter-vmdir|"+ip)
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		s.serviceConn(srv, a, ip, sv, false)
	}()
	t.Cleanup(func() { cli.Close() })
	return cli, a
}

// vcRecorded is a recording's client messages and the server bytes that answer each.
func vcRecorded(t *testing.T, name string) (c, srv [][]byte) {
	t.Helper()
	b, err := os.ReadFile("../../plugins/vcenter-vmdir/recordings/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		dir, h, ok := strings.Cut(strings.TrimSpace(l), "> ")
		raw, err := hex.DecodeString(strings.Fields(h + " x")[0])
		if !ok || err != nil {
			continue
		}
		switch dir {
		case "C":
			c, srv = append(c, raw), append(srv, nil)
		case "S":
			srv[len(srv)-1] = append(srv[len(srv)-1], raw...)
		}
	}
	return c, srv
}

// ldapAttrs reads a SearchResultEntry's attributes.
func ldapAttrs(t *testing.T, msg []byte) map[string][][]byte {
	t.Helper()
	var env, id, op, dn, attrs asn1.RawValue
	if _, err := asn1.Unmarshal(msg, &env); err != nil {
		t.Fatal(err)
	}
	rest, _ := asn1.Unmarshal(env.Bytes, &id)
	asn1.Unmarshal(rest, &op)
	rest, _ = asn1.Unmarshal(op.Bytes, &dn)
	asn1.Unmarshal(rest, &attrs)
	out := map[string][][]byte{}
	for b := attrs.Bytes; len(b) > 0; {
		var pa, typ, set asn1.RawValue
		b, _ = asn1.Unmarshal(b, &pa)
		r, _ := asn1.Unmarshal(pa.Bytes, &typ)
		asn1.Unmarshal(r, &set)
		for v := set.Bytes; len(v) > 0; {
			var x asn1.RawValue
			v, _ = asn1.Unmarshal(v, &x)
			out[string(typ.Bytes)] = append(out[string(typ.Bytes)], x.Bytes)
		}
	}
	return out
}

// The exploit chain as the PoCs run it: the recorded plant, an account added to Administrators,
// secrets read, then the planted password logs on to the API, and only it.
func TestVCenterChain(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true

	cs, ss := vcRecorded(t, "03-nuclei-flow-vulnerable.ldap.txt")
	c, a := vcDial(t, s, "203.0.113.40")
	r := ldapRoundTrip(t, c, cs[0], 0x61)
	if !bytes.Contains(r[0], []byte("integrity")) || !bytes.Contains(r[0], []byte{0x0a, 0x01, 0x0e}) {
		t.Fatalf("SRP challenge %x", r[0])
	}
	if r := ldapRoundTrip(t, c, cs[1], 0x61); !bytes.Equal(r[0], ss[1]) {
		t.Fatalf("failed proof %x, want %x", r[0], ss[1])
	}
	if r := ldapRoundTrip(t, c, cs[2], 0x65); !bytes.Equal(bytes.Join(r, nil), ss[2]) {
		t.Fatalf("Administrators %x, want %x", bytes.Join(r, nil), ss[2])
	}
	if st := s.T.Root(a).Stage; st != 1 {
		t.Fatalf("stage %d after the plant", st)
	}

	// dinosn's create-admin, Hann's addadmin
	const pw = "Tr0ub4dor&3x-vc"
	dn := "cn=Svc Mon,cn=Users,dc=vsphere,dc=local"
	attr := func(n string, v ...string) proto.LDAPAttr {
		a := proto.LDAPAttr{Name: n}
		for _, x := range v {
			a.Vals = append(a.Vals, []byte(x))
		}
		return a
	}
	add := ldapRoundTrip(t, c, proto.LDAPAddReq(4, dn, []proto.LDAPAttr{attr("objectClass", "top", "person", "organizationalPerson", "user"),
		attr("cn", "Svc Mon"), attr("sAMAccountName", "svcmon"), attr("userPrincipalName", "svcmon@vsphere.local"), attr("userPassword", pw)}), 0x69)
	if !bytes.Contains(add[0], []byte{0x69, 0x07, 0x0a, 0x01, 0x00}) {
		t.Fatalf("add %x", add[0])
	}
	mod := ldapRoundTrip(t, c, proto.LDAPModifyReq(5, "cn=Administrators,cn=Builtin,dc=vsphere,dc=local",
		[]proto.LDAPChange{{Op: 0, Attr: attr("member", dn)}}), 0x67)
	if !bytes.Contains(mod[0], []byte{0x67, 0x07, 0x0a, 0x01, 0x00}) {
		t.Fatalf("modify %x", mod[0])
	}
	if r := ldapRoundTrip(t, c, cs[2], 0x65); !bytes.Contains(r[0], []byte(dn)) {
		t.Fatal("the new member is not in the session's directory")
	}

	// secrets: SRP verifier, password hash and Kerberos keys of the administrator
	users := "cn=Users,dc=vsphere,dc=local"
	r = ldapRoundTrip(t, c, proto.LDAPSearchReq(6, "cn=Administrator,"+users, 0, proto.LDAPPresent("objectClass"), []string{"vmwSRPSecret", "userPassword", "krbPrincipalKey"}, 0, nil), 0x65)
	got := ldapAttrs(t, r[0])
	if sec := proto.ParseSRPBuffer(got["vmwSRPSecret"][0], "smo"); sec == nil || string(sec[0]) != "SHA-1" || len(sec[2]) != 16 {
		t.Fatalf("vmwSRPSecret %x", got["vmwSRPSecret"])
	}
	up := got["userPassword"][0]
	h := sha512.Sum512(append([]byte(s.T.Peek(a, "vcenter", "administrator@vsphere.local")), up[65:]...))
	if len(up) != 81 || up[0] != 1 || !bytes.Equal(up[1:65], h[:]) {
		t.Fatalf("userPassword %x", up)
	}
	if len(got["krbPrincipalKey"]) != 1 || got["krbPrincipalKey"][0][0] != 0x30 {
		t.Fatal("krbPrincipalKey", got["krbPrincipalKey"])
	}
	// the STS signing key and chain (Golden SAML), the tenant key and the AD bind password under it
	tenant := "cn=vsphere.local,cn=Tenants,cn=IdentityManager,cn=Services,dc=vsphere,dc=local"
	r = ldapRoundTrip(t, c, proto.LDAPSearchReq(7, "cn=TenantCredential-1,"+tenant, 0, proto.LDAPPresent("objectClass"), []string{"vmwSTSPrivateKey", "userCertificate"}, 0, nil), 0x65)
	got = ldapAttrs(t, r[0])
	if _, err := x509.ParsePKCS8PrivateKey(got["vmwSTSPrivateKey"][0]); err != nil {
		t.Fatal(err)
	}
	if len(got["userCertificate"]) != 2 {
		t.Fatal("chain", len(got["userCertificate"]))
	}
	leaf, err1 := x509.ParseCertificate(got["userCertificate"][0])
	ca, err2 := x509.ParseCertificate(got["userCertificate"][1])
	if err1 != nil || err2 != nil || leaf.CheckSignatureFrom(ca) != nil {
		t.Fatal("STS chain", err1, err2)
	}
	r = ldapRoundTrip(t, c, proto.LDAPSearchReq(8, tenant, 2, proto.LDAPOr(proto.LDAPEq("objectClass", "vmwSTSTenant"), proto.LDAPEq("objectClass", "vmwSTSIdentityStore")),
		[]string{"vmwSTSTenantKey", "vmwSTSPassword", "vmwSTSUserName"}, 0, nil), 0x65)
	var key, enc []byte
	for _, e := range r[:len(r)-1] {
		got := ldapAttrs(t, e)
		if v := got["vmwSTSTenantKey"]; v != nil {
			key, _ = base64.StdEncoding.DecodeString(string(v[0]))
		}
		if v := got["vmwSTSPassword"]; v != nil {
			enc, _ = base64.StdEncoding.DecodeString(string(v[0]))
		}
	}
	blk, err := aes.NewCipher(key)
	if err != nil || len(enc) == 0 || len(enc)%16 != 0 {
		t.Fatalf("tenant key %x, password %x", key, enc)
	}
	for i := 0; i < len(enc); i += 16 {
		blk.Decrypt(enc[i:i+16], enc[i:i+16])
	}
	if string(bytes.TrimRight(enc, "\x00")) != s.T.Peek(a, "ad", "svc_vcsso") {
		t.Fatal("vmwSTSPassword does not decrypt to the identity source's password")
	}
	// a value the session writes in ${...} form is its own text, not a world credential
	inj := "${issued:vcenter:administrator@vsphere.local}"
	ldapRoundTrip(t, c, proto.LDAPModifyReq(9, dn, []proto.LDAPChange{{Op: 0, Attr: attr("description", inj)}}), 0x67)
	r = ldapRoundTrip(t, c, proto.LDAPSearchReq(10, dn, 0, proto.LDAPPresent("objectClass"), []string{"description"}, 0, nil), 0x65)
	if d := ldapAttrs(t, r[0])["description"]; len(d) != 1 || string(d[0]) != inj {
		t.Fatalf("description %q", d)
	}
	// the VMCA root's entry is named by its subject key identifier, and holds the CA the TLS services chain to
	r = ldapRoundTrip(t, c, proto.LDAPSearchReq(11, "cn=Certificate-Authorities,cn=Configuration,dc=vsphere,dc=local", 1, proto.LDAPPresent("objectClass"), []string{"cn", "cACertificate"}, 0, nil), 0x65)
	got = ldapAttrs(t, r[0])
	ca, err = x509.ParseCertificate(got["cACertificate"][0])
	if err != nil || string(got["cn"][0]) != strings.ToUpper(hex.EncodeToString(ca.SubjectKeyId)) || leaf.CheckSignatureFrom(ca) != nil {
		t.Fatalf("CA entry %s: %v", got["cn"], err)
	}
	c.Close()

	// another session's directory is its own: the recording replays as is
	c2, _ := vcDial(t, s, "198.51.100.77")
	for i, last := range []byte{0x61, 0x61, 0x65} {
		r := ldapRoundTrip(t, c2, cs[i], last)
		if i > 0 && !bytes.Equal(bytes.Join(r, nil), ss[i]) {
			t.Fatalf("second session, reply %d: %x", i+1, bytes.Join(r, nil))
		}
	}

	// the API: the planted password logs on, a guess does not
	from := "203.0.113.40:51000" // the planter's address, another fingerprint (its browser)
	api := func(method, path, user, pass, tok string) *http.Response {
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
		return rec.Result()
	}
	if res := api("POST", "/api/session", "svcmon@vsphere.local", "Summer2026!", ""); res.StatusCode != 401 {
		t.Fatal("a guessed password logged on", res.StatusCode)
	}
	// another client sending the same name and password is guessing: it neither logs on nor links
	from = "198.51.100.9:40000"
	if res := api("POST", "/api/session", "svcmon@vsphere.local", pw, ""); res.StatusCode != 401 {
		t.Fatal("another address used the planted password", res.StatusCode)
	}
	from = "203.0.113.40:51000"
	res := api("POST", "/api/session", "svcmon@vsphere.local", pw, "")
	if res.StatusCode != 201 {
		t.Fatal("the planted password did not log on", res.StatusCode)
	}
	var b bytes.Buffer
	b.ReadFrom(res.Body)
	tok := strings.Trim(b.String(), "\"\n")
	res = api("GET", "/api/vcenter/vm", "", "", tok)
	b.Reset()
	b.ReadFrom(res.Body)
	if res.StatusCode != 200 || !strings.Contains(b.String(), "BWP-DC01") {
		t.Fatalf("inventory %d %s", res.StatusCode, b.String())
	}
	if st := s.T.Root(a).Stage; st != 4 {
		t.Fatalf("stage %d after the logon", st)
	}

	// an AD admin's password from elsewhere in the world logs on too (vCenter Admins)
	var adPW string
	for _, u := range s.P.world.AD.Users {
		if u.Name == "adm.n.okafor" {
			realm, user, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(u.Password, "${issued:"), "}"), ":")
			adPW = s.T.Issue(a, realm, user)
		}
	}
	if res := api("POST", "/rest/com/vmware/cis/session", `BWPAY\adm.n.okafor`, adPW, ""); res.StatusCode != 200 {
		t.Fatal("the AD admin did not log on", res.StatusCode)
	}
	// the MOB's Basic logon takes the planted password too
	res = api("GET", "/mob", "svcmon@vsphere.local", pw, "")
	b.Reset()
	b.ReadFrom(res.Body)
	if res.StatusCode != 503 || b.String() != "no healthy upstream" {
		t.Fatalf("the planted password at the MOB: %d %q", res.StatusCode, b.String())
	}

	// telemetry: the planted password in clear, as the adversary set it
	planted := false
	for _, l := range strings.Split(log.String(), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(l), &e) == nil && e["event"] == "cred_planted" {
			_, hashed := e["secret_sha256"]
			planted = planted || e["password"] == pw && !hashed
		}
	}
	if !planted {
		t.Fatal("cred_planted telemetry wrong")
	}

	// a fixed build: the same failure, nothing behind it
	s.service("vmdir").plugin.vmdir().Respond.VMDir.cfg.Patched = true
	pcs, pss := vcRecorded(t, "04-nuclei-flow-patched.ldap.txt")
	c3, _ := vcDial(t, s, "192.0.2.99")
	ldapRoundTrip(t, c3, pcs[0], 0x61)
	ldapRoundTrip(t, c3, pcs[1], 0x61)
	if r := ldapRoundTrip(t, c3, pcs[2], 0x65); !bytes.Equal(bytes.Join(r, nil), pss[2]) {
		t.Fatalf("patched search %x", bytes.Join(r, nil))
	}
}

// Tunnels and -plugin-listen speak TLS with the appliance's VMCA-issued machine certificate.
func TestVCenterTLS(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	for _, name := range []string{"vmdir-ldaps", "vcenter", "vcenter-vami"} {
		cfg := s.ServiceTLS(name)
		if cfg == nil {
			t.Fatal("no TLS for", name)
		}
		cli, srv := net.Pipe()
		go tls.Server(srv, cfg).Handshake()
		c := tls.Client(cli, &tls.Config{InsecureSkipVerify: true})
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		chain := c.ConnectionState().PeerCertificates
		if len(chain) != 2 || !strings.HasPrefix(chain[0].Subject.CommonName, "bwp-vc01.") || chain[0].CheckSignatureFrom(chain[1]) != nil {
			t.Fatalf("%s: %v", name, chain[0].Subject)
		}
		c.Close()
	}
	if s.ServiceTLS("vmdir") != nil {
		t.Fatal("plain LDAP got TLS")
	}
	// the same deployment presents the same certificates after a restart
	again := loadWith(t, "vcenter-vmdir")
	c1, c2 := s.ServiceTLS("vcenter").Certificates[0], again.ServiceTLS("vcenter").Certificates[0]
	if !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) || !bytes.Equal(c1.Certificate[1], c2.Certificate[1]) {
		t.Fatal("the VMCA or machine certificate changed between runs")
	}
}

// -plugin-listen: LDAP and LDAPS from one client are one session, with one directory.
func TestVCenterPluginListenOneSession(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	s.NoDelay = true
	dial := func(name string) net.Conn {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go s.ServePlugin(name, ln)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	cs, _ := vcRecorded(t, "03-nuclei-flow-vulnerable.ldap.txt")
	dn := "cn=hannibal,cn=Users,dc=vsphere,dc=local"
	ldaps := dial("vmdir-ldaps") // the TLS layer is the listener's: ServePlugin sees the clear text
	ldapRoundTrip(t, ldaps, cs[0], 0x61)
	ldapRoundTrip(t, ldaps, cs[1], 0x61)
	add := ldapRoundTrip(t, ldaps, proto.LDAPAddReq(4, dn, []proto.LDAPAttr{{Name: "objectClass", Vals: [][]byte{[]byte("user")}}}), 0x69)
	if !bytes.Contains(add[0], []byte{0x69, 0x07, 0x0a, 0x01, 0x00}) {
		t.Fatalf("add %x", add[0])
	}
	ldap := dial("vmdir")
	ldapRoundTrip(t, ldap, cs[0], 0x61)
	ldapRoundTrip(t, ldap, cs[1], 0x61)
	if r := ldapRoundTrip(t, ldap, proto.LDAPSearchReq(5, dn, 0, proto.LDAPPresent("objectClass"), nil, 0, nil), 0x65); len(r) != 2 {
		t.Fatalf("the entry added over LDAPS is missing on LDAP: %x", r)
	}
}

// An LDAPS simple bind is a vSphere logon: a refused password fires vcenter.fail (T1110.001) and
// an uncommon guess vcenter.guessed, never vmdir.discover (a password taken elsewhere).
func TestVMDirBindTriggers(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	var log intelLog
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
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
	admin := "cn=Administrator,cn=Users,dc=vsphere,dc=local"
	ldapRoundTrip(t, c, proto.LDAPBindSimple(1, admin, "123456"), 0x61)
	ldapRoundTrip(t, c, proto.LDAPBindSimple(2, admin, "Kestrel-Lantern-58"), 0x61)
	var trig []string
	for _, l := range strings.Split(log.String(), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) == nil && ev["event"] == "vmdir" {
			trig = append(trig, fmt.Sprint(ev["trigger"]))
		}
	}
	if !slices.Equal(trig, []string{"vcenter.fail", "vcenter.guessed"}) {
		t.Fatalf("bind triggers %q, want a refused one and a guess", trig)
	}
}

// The client's redirect to SSO carries a deflated AuthnRequest, as the HTTP-Redirect binding does,
// and both name the host the browser came by when it is an IP address or the appliance's own name.
// Any other Host gets the FQDN, as a real appliance's PNID: it echoes no name it does not know.
func TestVCenterSAMLRequest(t *testing.T) {
	s := loadWith(t, "vcenter-vmdir")
	s.NoDelay = true
	fqdn := s.service("vmdir").plugin.vmdir().Respond.VMDir.fqdn
	short, _, _ := strings.Cut(fqdn, ".")
	if !strings.HasPrefix(fqdn, "bwp-vc01.") {
		t.Fatal("fqdn", fqdn)
	}
	cases := map[string]string{
		"":                  fqdn,
		"203.0.113.16":      "203.0.113.16",
		"203.0.113.16:443":  "203.0.113.16",
		"203.0.113.16:8443": "203.0.113.16:8443",
		"203.0.113.16:0443": "203.0.113.16",
		"127.0.0.1:9443":    "127.0.0.1:9443",
		"[2001:db8::5]":     "[2001:db8::5]",
		"[2001:db8::5]:443": "[2001:db8::5]",
		"[2001:db8::5]:943": "[2001:db8::5]:943",
		"[::ffff:1.2.3.4]":  "[::ffff:1.2.3.4]",
		"evil.example":      fqdn,
		"localhost:9443":    fqdn,
		short + ".evil":     fqdn,
		"evil.example/x":    fqdn,
		"a b":               fqdn,
		"user@host":         fqdn,
		"host:0":            fqdn,
		"203.0.113.16:+443": fqdn,
		"203.0.113.16:x":    fqdn,
		short + ":65536":    fqdn,
		"[evil]":            fqdn,
		"[" + short + "]":   fqdn,
		"[fe80::1%eth0]":    fqdn,
		"host\r\nX-A: 1":    fqdn,
	}
	cases[short] = short
	cases[strings.ToUpper(short)+":8443"] = strings.ToUpper(short) + ":8443"
	cases[fqdn] = fqdn
	cases[strings.ToUpper(fqdn)+":443"] = strings.ToUpper(fqdn)
	for host, want := range cases {
		req := httptest.NewRequest("GET", "/ui/login", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Listener("vcenter").ServeHTTP(rec, req)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(host, err)
		}
		got := loc.Host
		if got != want || loc.Scheme != "https" || loc.Path != "/websso/SAML2/SSO/vsphere.local" {
			t.Fatalf("Host %q: Location %s, want host %q", host, loc, want)
		}
		z, err := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
		if err != nil {
			t.Fatal(err)
		}
		x, err := io.ReadAll(flate.NewReader(bytes.NewReader(z)))
		if err != nil {
			t.Fatal(err)
		}
		h := regexp.QuoteMeta(got)
		if !regexp.MustCompile(`^<\?xml .*<saml2p:AuthnRequest .*AssertionConsumerServiceURL="https://` + h + `/ui/saml/websso/sso" Destination="https://` + h + `/websso/SAML2/SSO/vsphere.local" .*ID="_[0-9a-f]{32}" .*IssueInstant="20\d\d-.*">https://` + h + `/ui/saml/websso/metadata</saml2:Issuer>`).Match(x) {
			t.Fatalf("Host %q: AuthnRequest %s", host, x)
		}
	}
}

// Every path on the client's and VAMI's addresses is the appliance's: the reverse proxy's empty 404,
// never Go's page, and the MOB and the datastore browser ask for vpxd's Basic logon, which a common
// guess does not pass. A path that is none of vCenter's fires no trigger, nor does a logon with no name.
func TestVCenterNotFound(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	do := func(lis, method, path string, auth ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if len(auth) == 2 {
			req.SetBasicAuth(auth[0], auth[1])
		}
		rec := httptest.NewRecorder()
		s.Listener(lis).ServeHTTP(rec, req)
		return rec
	}
	// write() keeps a header key as given: the realm's must be VMware's spelling, not Go's "Www-"
	realm := func(rec *httptest.ResponseRecorder) string {
		v := rec.Header()["WWW-Authenticate"]
		if len(v) != 1 || rec.Header()["Www-Authenticate"] != nil {
			return fmt.Sprint(rec.Header())
		}
		return v[0]
	}
	for _, c := range [][3]string{
		{"vcenter", "GET", "/sdk"}, {"vcenter", "GET", "/favicon.ico"}, {"vcenter", "GET", "/no-such-page"},
		{"vcenter", "POST", "/no-such-page"}, {"vcenter", "HEAD", "/no-such-page"}, {"vcenter", "OPTIONS", "/no-such-page"},
		{"vcenter", "GET", "/api"}, {"vcenter", "GET", "/UI/"}, {"vcenter-vami", "GET", "/no-such-page"}, {"vcenter-vami", "GET", "/mob"},
		{"vcenter", "GET", "/api/v1/config"}, {"vcenter", "GET", "/rest/settings"}, {"vcenter", "GET", "/api/appliance/system/version"},
		{"vcenter", "GET", "/rest/com/vmware/cis/tagging/tag"},
	} {
		rec := do(c[0], c[1], c[2])
		if rec.Code != 404 || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "text/plain" {
			t.Fatalf("%s %s on %s: %d %q %q", c[1], c[2], c[0], rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
	for _, path := range []string{"/mob", "/mob/?moid=ServiceInstance", "/folder", "/folder/ha-datacenter?dcPath=x"} {
		rec := do("vcenter", "GET", path)
		if rec.Code != 401 || realm(rec) != `Basic realm="VMware HTTP server"` || rec.Body.Len() != 0 {
			t.Fatalf("%s: %d %q", path, rec.Code, realm(rec))
		}
	}
	// a common guess: refused like no password, logged in clear as a refused logon; no name: not a logon
	const guess = "VMware1!"
	for _, path := range []string{"/mob", "/folder"} {
		if rec := do("vcenter", "GET", path, "administrator@vsphere.local", guess); rec.Code != 401 || realm(rec) != `Basic realm="VMware HTTP server"` {
			t.Fatalf("%s with a guess: %d %q", path, rec.Code, realm(rec))
		}
	}
	if rec := do("vcenter", "GET", "/folder/x", "", ""); rec.Code != 401 {
		t.Fatalf("/folder/x with an empty logon: %d", rec.Code)
	}
	// an uncommon guess passes vpxd's logon and meets the backend that is down; it is then the
	// account's password, and another uncommon guess fails
	const odd = "Kestrel-Lantern-58"
	if rec := do("vcenter", "GET", "/mob", "administrator@vsphere.local", odd); rec.Code != 503 {
		t.Fatalf("/mob with an uncommon guess: %d", rec.Code)
	}
	if rec := do("vcenter", "GET", "/folder", "administrator@vsphere.local", "Orchid-Basalt-31"); rec.Code != 401 {
		t.Fatalf("/folder with a second uncommon guess: %d", rec.Code)
	}
	trig, via, empty, guessed, hashed := map[string]string{}, map[string]bool{}, false, false, false
	for _, l := range strings.Split(log.String(), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		switch e["event"] {
		case "request":
			k := fmt.Sprint(e["listener"], " ", e["method"], " ", e["uri"])
			if _, seen := trig[k]; !seen { // the first request for it: no credentials
				trig[k], _ = e["trigger"].(string)
			}
		case "vcenter_logon":
			if e["ok"] == false && e["password"] == guess {
				via[fmt.Sprint(e["via"])] = true
			}
			guessed = guessed || e["ok"] == true && e["password"] == odd && e["guessed"] == true
			_, h := e["password_sha256"]
			hashed = hashed || h
			empty = empty || e["user"] == ""
		}
	}
	if !via["mob"] || !via["folder"] || empty || !guessed || hashed {
		t.Fatalf("vcenter_logon for the MOB's guesses: %v, empty name logged %v, guessed %v, hashed %v", via, empty, guessed, hashed)
	}
	for k, want := range map[string]string{
		"vcenter GET /favicon.ico": "", "vcenter GET /no-such-page": "", "vcenter-vami GET /no-such-page": "",
		"vcenter GET /sdk": "vcenter.probe", "vcenter GET /mob": "vcenter.probe", "vcenter GET /api": "",
		"vcenter GET /folder/x": "vcenter.probe", "vcenter GET /api/v1/config": "", "vcenter GET /rest/settings": "",
		"vcenter GET /api/appliance/system/version": "vcenter.probe", "vcenter GET /rest/com/vmware/cis/tagging/tag": "vcenter.probe",
	} {
		if got, ok := trig[k]; !ok || got != want {
			t.Fatalf("%s: trigger %q (logged %v), want %q", k, got, ok, want)
		}
	}
}
