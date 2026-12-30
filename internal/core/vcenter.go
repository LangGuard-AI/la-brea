package core

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/proto"
	"labrea/internal/salt"
	"labrea/internal/vmdir"
)

// vCenter Server (the vcenter-vmdir plug-in): its directory, vmdir, over LDAP and LDAPS with
// CVE-2026-123903, and the vSphere Client's and REST API's logons over HTTPS. A password a session
// sets in the directory (an account it added, a reset) works for that session's logons; the
// built-in accounts' passwords are minted per session, as every credential in the world is.

// VMDirSpec is a vmdir respond's directory: what the plug-in ships of it. Its services say where it runs.
type VMDirSpec struct {
	Directory string `yaml:"directory"` // LDIF: the root DSE, then the domain's entries
	// Recording is a recorded exchange whose first server message is the SRP plug-in's step-1
	// reply: the group, generator and options every challenge is built from.
	Recording string `yaml:"recording"`
	Patched   bool   `yaml:"patched"` // a fixed build (8.0 U3m): failed binds leave nothing behind
	// The VMCA root's, the machine SSL certificate's and the STS signing certificate's subjects.
	CASubject   string `yaml:"ca_subject"`
	CertSubject string `yaml:"cert_subject"`
	STSSubject  string `yaml:"sts_subject"`
	// AdminGroups are AD groups holding vCenter's Administrator role (a global permission).
	AdminGroups []string  `yaml:"admin_groups"`
	Inventory   Inventory `yaml:"inventory"`

	dir    *vmdir.Dir
	cfg    *vmdir.Config
	domain string // the SSO domain, from the naming context
	host   string // the world host that runs it
	fqdn   string
	states sync.Map // adversary root ID -> *vcState

	mu      sync.Mutex
	planted map[string][]planter // UPN -> the sessions that set its password, most recent last

	caOnce sync.Once
	ca     *x509.Certificate
	caKey  *rsa.PrivateKey
	caErr  error
	tlsC   tls.Certificate

	zipOnce sync.Once // certsZip
	zip     []byte
	zipErr  error
}

// planter is a session that set an account's password, and the address it did so from.
type planter struct{ id, ip string }

// Inventory is what vCenter manages: the world's hosts that are its VMs, on ESXi hosts the plug-in names.
type Inventory struct {
	Datacenter string   `yaml:"datacenter"`
	Cluster    string   `yaml:"cluster"`
	Hosts      []string `yaml:"hosts"` // ESXi hosts' FQDNs, which the plug-in's dns_records resolve
	VMs        []InvVM  `yaml:"vms"`
}

// InvVM is one VM: a world host.
type InvVM struct {
	Host string `yaml:"host"`
	CPU  int    `yaml:"cpu"`
	Mem  int    `yaml:"mem_mib"`
}

// VCenterWeb is a vcenter respond: client is the vSphere Client and API on 443, vami the appliance
// management interface on 5480 (root only: no SSO account logs on there).
type VCenterWeb struct {
	Mode       string `yaml:"mode"`
	LoginPage  string `yaml:"login_page"`  // the SSO logon page (websso)
	ClientPage string `yaml:"client_page"` // the client after a logon
	// SAMLRequest is the client's AuthnRequest to SSO, sent deflated in the redirect (HTTP-Redirect
	// binding): ${id}, ${instant}, ${fqdn} and ${domain} are filled in.
	SAMLRequest string `yaml:"saml_request"`
	login       []byte
	client      []byte
	saml        []byte
}

// vcState is one session's vCenter: its directory and its secrets.
type vcState struct {
	sess *vmdir.Session
	mu   sync.Mutex
	sts  *rsa.PrivateKey
	leaf []byte
	krb  map[string][]byte
	tkey []byte // the tenant's key, which encrypts the identity source's bind password
}

// vmdir is the plug-in's vmdir module, nil if none.
func (pl *Plugin) vmdir() *Module {
	for _, m := range pl.Modules {
		if m.Respond.Kind == "vmdir" {
			return m
		}
	}
	return nil
}

func (v *VMDirSpec) prepare(p *Persona, pl *Plugin, sv *Service) error {
	v.host, v.fqdn = sv.Host, strings.ToLower(sv.Host)
	if p.world.AD != nil {
		v.fqdn += "." + strings.ToLower(p.world.AD.DNS)
	}
	for _, s := range []string{v.CASubject, v.CertSubject, v.STSSubject} {
		if _, err := subject(s); err != nil {
			return err
		}
	}
	ca, _, err := v.vmca()
	if err != nil {
		return err
	}
	b, err := p.read(filepath.Join(pl.dir, v.Directory))
	if err != nil {
		return err
	}
	// the VMCA root's entry is named by its subject key identifier, as dir-cli names it (DirCliGenerateCACNForLdap)
	b = bytes.ReplaceAll(b, []byte("${vmca-id}"), []byte(strings.ToUpper(hex.EncodeToString(ca.SubjectKeyId))))
	if v.dir, err = vmdir.ParseLDIF(b); err != nil {
		return fmt.Errorf("%s: %w", v.Directory, err)
	}
	rec, err := os.ReadFile(filepath.Join(pl.dir, v.Recording))
	if err != nil {
		return err
	}
	start, err := recordedStart(rec)
	if err != nil {
		return fmt.Errorf("%s: %w", v.Recording, err)
	}
	g, err := vmdir.ReadStart(start)
	if err != nil {
		return fmt.Errorf("%s: %w", v.Recording, err)
	}
	v.cfg = &vmdir.Config{Group: g, Patched: v.Patched}
	var labels []string
	for _, rdn := range strings.Split(v.dir.Base, ",") {
		labels = append(labels, strings.TrimPrefix(rdn, "dc="))
	}
	v.domain = strings.Join(labels, ".")
	for _, vm := range v.Inventory.VMs {
		if p.world.Host(vm.Host) == nil && p.world.WinHost(vm.Host) == nil {
			return fmt.Errorf("inventory vm %s is not a world host", vm.Host)
		}
	}
	v.planted = map[string][]planter{}
	return nil
}

func (w *VCenterWeb) prepare(p *Persona, pl *Plugin) error {
	if w.Mode != "client" && w.Mode != "vami" {
		return fmt.Errorf("vcenter mode is client or vami")
	}
	var err error
	if w.Mode == "client" {
		if w.login, err = p.read(filepath.Join(pl.dir, w.LoginPage)); err == nil {
			w.client, err = p.read(filepath.Join(pl.dir, w.ClientPage))
		}
		if err == nil {
			w.saml, err = p.read(filepath.Join(pl.dir, w.SAMLRequest))
		}
	}
	return err
}

// recordedStart is the SASL credentials of the first server message in a recording ("S> hex" lines).
func recordedStart(rec []byte) ([]byte, error) {
	for _, l := range strings.Split(string(rec), "\n") {
		h, ok := strings.CutPrefix(strings.TrimSpace(l), "S> ")
		if !ok {
			continue
		}
		b, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil {
			return nil, err
		}
		if i := bytes.IndexByte(b, 0x87); i >= 0 && i+4 < len(b) && b[i+1] == 0x82 { // serverSaslCreds [7], two length bytes
			n := int(b[i+2])<<8 | int(b[i+3])
			if i+4+n <= len(b) {
				return b[i+4 : i+4+n], nil
			}
		}
		break
	}
	return nil, fmt.Errorf("its first server message carries no SASL credentials")
}

// state is a's vCenter, made on first contact.
// shortcut: states live as long as the process, as vite's do; drop them with the tracker's adversaries if memory shows.
func (v *VMDirSpec) state(a *Adversary) *vcState {
	if x, ok := v.states.Load(a.ID); ok {
		return x.(*vcState)
	}
	x, _ := v.states.LoadOrStore(a.ID, &vcState{sess: vmdir.NewSession(), krb: map[string][]byte{}})
	return x.(*vcState)
}

// vmdirConn serves one LDAP connection to vmdir. ip is where it came from.
func (s *Server) vmdirConn(c net.Conn, a *Adversary, ip string, sv *Service, m *Module) {
	v := m.Respond.VMDir
	ldaps := sv.TLS
	conn := &vmdir.Conn{D: v.dir, Cfg: v.cfg, LDAPS: ldaps}
	for i := 0; i < ldapMessages; i++ {
		c.SetDeadline(time.Now().Add(rawIdle))
		hdr := make([]byte, 2, 6)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		if k := int(hdr[1] & 0x7f); hdr[1]&0x80 != 0 && k <= 4 {
			hdr = hdr[:2+k]
			if _, err := io.ReadFull(c, hdr[2:]); err != nil {
				return
			}
		}
		n := proto.LDAPFrame(hdr)
		if n <= 0 {
			return // vmdir drops a connection whose BER it cannot read
		}
		msg := make([]byte, n)
		copy(msg, hdr)
		if _, err := io.ReadFull(c, msg[len(hdr):]); err != nil {
			return
		}
		p, ok := s.parse("ldap", msg)
		if !ok || p.LDAP == nil {
			return
		}
		a = s.T.Root(a)
		st := v.state(a)
		st.sess.Lock()
		sec := &vcSecrets{s: s, a: a, v: v, st: st, ip: ip}
		conn.S, conn.Sec = st.sess, sec
		res := conn.Handle(p.LDAP)
		st.sess.Unlock()
		for _, cr := range res.Set {
			v.plant(a, ip, cr.UPN)
			s.T.Plant(a, "vcenter:"+a.ID, cr.UPN, cr.Password)
		}
		trigger := "vmdir." + res.Class
		if b := p.LDAP.Bind; b != nil && b.Auth == "simple" && b.Password != "" && conn.LDAPS {
			switch { // a checked password: the vSphere logons' triggers, as their logons are
			case sec.guessed: // an uncommon guess, not a password taken elsewhere (vmdir.discover)
				trigger = "vcenter.guessed"
			case res.Ev["result"] != "ok":
				trigger = "vcenter.fail"
			}
		}
		var tech []string
		if _, planted := conn.Who(); planted && res.Class != "probe" && res.Class != "exploit" {
			_, tech = s.trigger(a, m.plugin, "vmdir.exploit", sv.Name) // a write or a dump on the bug's token: the exploit's techniques too
		}
		stage, more := s.trigger(a, m.plugin, trigger, sv.Name)
		tech = slices.Concat(tech, more)
		ev := map[string]any{"adversary": a.ID, "ip": ip, "service": sv.Name, "trigger": trigger}
		for k, x := range res.Ev {
			ev[k] = x
		}
		if b := p.LDAP.Bind; b != nil && b.Auth == "simple" && b.Password != "" { // in clear, as other logons
			ev["password"] = clean(b.Password, credMax)
		}
		if sec.guessed {
			ev["guessed"] = true
		}
		if len(tech) > 0 {
			ev["attack"] = tech
		}
		cveField(ev, s.cveShown(a, m, tech))
		if len(res.Set) > 0 {
			ev["password_set"] = true
		}
		s.Tel.Log("vmdir", ev)
		s.T.Reveal(a, res.Out)
		if !s.hold(a, m.plugin.Delay, stage, 0, 0) {
			return
		}
		if len(res.Out) > 0 {
			if _, err := c.Write(res.Out); err != nil {
				return
			}
		}
		if res.Close {
			return
		}
	}
}

// plant records that a, at ip, set upn's password.
func (v *VMDirSpec) plant(a *Adversary, ip, upn string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	ps := slices.DeleteFunc(v.planted[upn], func(x planter) bool { return x.id == a.ID && x.ip == ip })
	if len(ps) >= 64 { // shortcut: the oldest of many sessions planting one name is forgotten; key by more than the name if that bites
		ps = ps[1:]
	}
	v.planted[upn] = append(ps, planter{a.ID, ip})
}

// planters are the sessions whose password for upn a logon by a from ip may use: a's own, then
// those planted from ip (one attacker on two fingerprints: its LDAP client and its browser on
// -plugin-listen). Another address's planted password is a guess here, as PoC defaults are.
func (v *VMDirSpec) planters(a *Adversary, ip, upn string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	ids := []string{}
	for _, p := range slices.Backward(v.planted[upn]) {
		if p.id == a.ID {
			ids = append([]string{a.ID}, ids...)
		} else if ip != "" && p.ip == ip && !slices.Contains(ids, p.id) {
			ids = append(ids, p.id)
		}
	}
	return slices.Compact(ids)
}

// vcSecrets are a session's secrets as the directory shows them.
type vcSecrets struct {
	s  *Server
	a  *Adversary
	v  *VMDirSpec
	st *vcState
	ip string
	// guessed says a simple bind passed on an uncommon guess (Guess)
	guessed bool
}

func (x *vcSecrets) Password(upn string) string {
	upn = strings.ToLower(upn)
	if pw, ok := x.st.sess.Passwords[upn]; ok {
		return pw
	}
	return x.s.T.Peek(x.a, "vcenter", upn)
}

func (x *vcSecrets) Salt(upn string) []byte {
	k := salt.Key("vmdir-srp-salt\x00" + strings.ToLower(upn))
	return k[:16]
}

func (x *vcSecrets) Check(upn, pw string) bool {
	_, ok, guessed := x.s.vcSSOLogon(x.a, x.v, x.ip, strings.ToLower(upn), pw)
	x.guessed = x.guessed || guessed
	return ok
}

func (x *vcSecrets) Value(kind string, e *vmdir.Entry) [][]byte {
	if r, ok := strings.CutPrefix(kind, "issued:"); ok { // a world credential kept in the directory
		realm, user, _ := strings.Cut(r, ":")
		return [][]byte{[]byte(x.s.T.Peek(x.a, realm, user))}
	}
	if inner, ok := strings.CutPrefix(kind, "aes:"); ok && !strings.HasPrefix(inner, "aes:") {
		// vmwSTSPassword: base64(AES-128-ECB(tenant key, zero-padded password)), as the STS stores it
		var out [][]byte
		for _, pt := range x.Value(inner, e) {
			blk, _ := aes.NewCipher(x.tenantKey())
			buf := make([]byte, (len(pt)/16+1)*16)
			copy(buf, pt)
			for i := 0; i < len(buf); i += 16 {
				blk.Encrypt(buf[i:i+16], buf[i:i+16])
			}
			out = append(out, []byte(base64.StdEncoding.EncodeToString(buf)))
		}
		return out
	}
	switch kind {
	case "tenant-key":
		return [][]byte{[]byte(base64.StdEncoding.EncodeToString(x.tenantKey()))}
	case "pwhash": // userPassword: 0x01, SHA-512(password | salt), salt (16)
		upn := e.First("userPrincipalName")
		if upn == "" {
			return nil
		}
		k := salt.Key("vmdir-pw-salt\x00" + root(x.a).ID + "\x00" + strings.ToLower(upn))
		ps := k[:16]
		h := sha512.Sum512(append([]byte(x.Password(upn)), ps...))
		return [][]byte{append(append([]byte{1}, h[:]...), ps...)}
	case "srp":
		return [][]byte{x.v.cfg.SRPSecret(x, e.First("userPrincipalName"))}
	case "vmca":
		if ca, _, err := x.v.vmca(); err == nil {
			return [][]byte{ca.Raw}
		}
	case "sts-key", "sts-chain":
		key, leaf, err := x.v.sts(x.st)
		if err != nil {
			return nil
		}
		if kind == "sts-chain" {
			ca, _, _ := x.v.vmca()
			return [][]byte{leaf, ca.Raw}
		}
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		return [][]byte{der}
	case "krb":
		x.st.mu.Lock()
		defer x.st.mu.Unlock()
		dn := vmdir.Norm(e.DN)
		if x.st.krb[dn] == nil {
			x.st.krb[dn] = krbKeySet()
		}
		return [][]byte{x.st.krb[dn]}
	}
	return nil
}

func (x *vcSecrets) tenantKey() []byte {
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	if x.st.tkey == nil {
		x.st.tkey = make([]byte, 16)
		rand.Read(x.st.tkey)
	}
	return x.st.tkey
}

// krbKeySet is a principal's keys in the KrbKeySet layout vmdir stores (AES256, AES128, RC4),
// random per session: no key here opens anything.
// shortcut: the layout follows the Heimdal/MIT LDAP schema, not a capture of vmdir's; replace it with one.
func krbKeySet() []byte {
	type encKey struct {
		Type  int    `asn1:"explicit,tag:0"`
		Value []byte `asn1:"explicit,tag:1"`
	}
	type key struct {
		Key encKey `asn1:"explicit,tag:1"`
	}
	type keySet struct {
		Major int   `asn1:"explicit,tag:0"`
		Minor int   `asn1:"explicit,tag:1"`
		Kvno  int   `asn1:"explicit,tag:2"`
		Mkvno int   `asn1:"explicit,tag:3"`
		Keys  []key `asn1:"explicit,tag:4"`
	}
	ks := keySet{Major: 1, Minor: 1, Kvno: 1, Mkvno: 1}
	for _, k := range []struct{ t, n int }{{18, 32}, {17, 16}, {23, 16}} {
		b := make([]byte, k.n)
		rand.Read(b)
		ks.Keys = append(ks.Keys, key{encKey{k.t, b}})
	}
	der, _ := asn1.Marshal(ks)
	return der
}

// vmca is the appliance's certificate authority and machine certificate: from the deployment seed,
// so every run of a deployment (and every file naming them) has the same ones, as an install keeps its own.
func (v *VMDirSpec) vmca() (*x509.Certificate, *rsa.PrivateKey, error) {
	v.caOnce.Do(func() {
		v.caKey, v.caErr = seededKey("vmca\x00" + v.fqdn)
		if v.caErr != nil {
			return
		}
		name, _ := subject(v.CASubject)
		k := salt.Key("vmca-start\x00" + v.fqdn)
		// installed in the year from March 2023 (an 8.0 install since upgraded to U3)
		start := time.Date(2023, 3, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(binary.BigEndian.Uint32(k[:])%(365*24)) * time.Hour)
		tmpl := &x509.Certificate{SerialNumber: seededSerial("vmca\x00" + v.fqdn), Subject: name, NotBefore: start, NotAfter: start.AddDate(10, 0, 0),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
		var der []byte
		if der, v.caErr = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &v.caKey.PublicKey, v.caKey); v.caErr == nil {
			v.ca, v.caErr = x509.ParseCertificate(der)
		}
		if v.caErr != nil {
			return
		}
		// the machine certificate is valid two years and renewed when it runs out: the current one
		renew := start.AddDate(0, 0, 1)
		for renew.AddDate(2, 0, 0).Before(time.Now()) {
			renew = renew.AddDate(2, 0, 0)
		}
		var leaf []byte
		key, err := seededKey("machine\x00" + v.fqdn)
		if err == nil {
			leaf, err = v.issue(subjectOr(v.CertSubject), key, renew, 2, []string{v.fqdn, v.host}, seededSerial("machine\x00"+v.fqdn+renew.String()))
		}
		v.tlsC, v.caErr = tls.Certificate{Certificate: [][]byte{leaf, v.ca.Raw}, PrivateKey: key}, err
	})
	return v.ca, v.caKey, v.caErr
}

// seededKey is a 2048-bit RSA key drawn from the deployment seed for purpose.
func seededKey(purpose string) (*rsa.PrivateKey, error) {
	k := salt.Key("rsa\x00" + purpose)
	blk, _ := aes.NewCipher(k[:])
	r := cipher.StreamReader{S: cipher.NewCTR(blk, make([]byte, 16)), R: zeros{}}
	e := big.NewInt(65537)
	prime := func() *big.Int {
		b := make([]byte, 128)
		for {
			io.ReadFull(r, b)
			b[0], b[127] = b[0]|0xc0, b[127]|1
			if p := new(big.Int).SetBytes(b); new(big.Int).Mod(p, e).Int64() != 1 && p.ProbablyPrime(20) {
				return p
			}
		}
	}
	p, q := prime(), prime()
	one := big.NewInt(1)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}, D: new(big.Int).ModInverse(e, phi), Primes: []*big.Int{p, q}}
	if key.D == nil || p.Cmp(q) == 0 {
		return nil, fmt.Errorf("vmca: bad seeded key")
	}
	key.Precompute()
	return key, key.Validate()
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func seededSerial(purpose string) *big.Int {
	k := salt.Key("serial\x00" + purpose)
	return new(big.Int).SetBytes(k[:8])
}

// issue signs a certificate for key with the VMCA, valid for years from start.
func (v *VMDirSpec) issue(name pkix.Name, key *rsa.PrivateKey, start time.Time, years int, dns []string, sn *big.Int) ([]byte, error) {
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: name, NotBefore: start, NotAfter: start.AddDate(years, 0, 0), DNSNames: dns,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	return x509.CreateCertificate(rand.Reader, tmpl, v.ca, &key.PublicKey, v.caKey)
}

// sts is the session's STS signing key and certificate: the tenant's credential a dump reads.
func (v *VMDirSpec) sts(st *vcState) (*rsa.PrivateKey, []byte, error) {
	if _, _, err := v.vmca(); err != nil {
		return nil, nil, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sts == nil {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		leaf, err := v.issue(subjectOr(v.STSSubject), key, v.ca.NotBefore.Add(time.Hour), 10, nil, serial())
		if err != nil {
			return nil, nil, err
		}
		st.sts, st.leaf = key, leaf
	}
	return st.sts, st.leaf, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	return n
}

// subject reads "CN=a, OU=b, DC=c" (plug-in data) into a name, in the order written.
func subject(s string) (pkix.Name, error) {
	oids := map[string]asn1.ObjectIdentifier{"CN": {2, 5, 4, 3}, "C": {2, 5, 4, 6}, "L": {2, 5, 4, 7}, "ST": {2, 5, 4, 8}, "O": {2, 5, 4, 10},
		"OU": {2, 5, 4, 11}, "DC": {0, 9, 2342, 19200300, 100, 1, 25}, "EMAILADDRESS": {1, 2, 840, 113549, 1, 9, 1}}
	var n pkix.Name
	for _, part := range strings.Split(s, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		oid, known := oids[strings.ToUpper(strings.TrimSpace(k))]
		if !ok || !known {
			return n, fmt.Errorf("certificate subject %q: want K=V, K one of CN C L ST O OU DC", s)
		}
		n.ExtraNames = append(n.ExtraNames, pkix.AttributeTypeAndValue{Type: oid, Value: strings.TrimSpace(val)})
	}
	return n, nil
}

func subjectOr(s string) pkix.Name { n, _ := subject(s); return n }

// serviceTLS is the TLS a service's host presents: the vCenter's VMCA-issued machine certificate,
// or one made for any other host.
func (s *Server) serviceTLS(sv *Service) *tls.Config {
	if m := sv.plugin.vmdir(); m != nil {
		if _, _, err := m.Respond.VMDir.vmca(); err == nil {
			return &tls.Config{Certificates: []tls.Certificate{m.Respond.VMDir.tlsC}}
		}
	}
	if s.P.world.AD == nil {
		return nil
	}
	cert, err := s.P.rdpCert(sv.Host)
	if err != nil {
		return nil
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

// ServiceTLS is the TLS configuration for a -plugin-listen service that speaks TLS and has no
// -plugin-tls certificate; nil if it does not speak TLS.
func (s *Server) ServiceTLS(name string) *tls.Config {
	sv := s.service(name)
	if sv == nil || !sv.TLS {
		return nil
	}
	cfg := s.serviceTLS(sv)
	if cfg == nil {
		return nil
	}
	fp := s.TLSConfig() // the client's fingerprint, as the web listener keeps it
	cfg.GetConfigForClient = fp.GetConfigForClient
	return cfg
}

// ---- HTTPS: the vSphere Client's logon, the REST API (/rest, /api), VAMI ----

// vcSSOLogon checks an SSO account's password: the session's minted one for a built-in account,
// one a's session (or a session at ip) set, or an uncommon guess for a built-in person account (one
// with a userPassword, as Administrator) no session set a password on (Guess; guessed says so).
// krbtgt, K/M, the waiter, the machine and solution users and a canary take no guess. upn is lower case.
func (s *Server) vcSSOLogon(a *Adversary, v *VMDirSpec, ip, upn, pw string) (planter string, ok, guessed bool) {
	if pw == "" {
		return "", false, false
	}
	ids := v.planters(s.T.Root(a), ip, upn)
	for _, id := range ids {
		if s.T.CheckIssued(a, "vcenter:"+id, upn, pw) {
			return id, true, false
		}
	}
	e := v.dir.ByUPN(vmdir.NewSession(), upn)
	if e == nil {
		return "", false, false
	}
	name, _, _ := strings.Cut(upn, "@")
	person := e.Get("userPassword") != nil
	// a canary takes no guess: a guessed logon on it would read as a use of a password no one had
	guess := len(ids) == 0 && person && !s.T.IsCanary("vcenter", upn)
	ok, guessed = s.passwordLogon(a, "vcenter", upn, name, pw, guess, func() bool { return s.T.CheckIssued(a, "vcenter", upn, pw) })
	return "", ok, guessed
}

// vcLogon checks a vSphere logon: an SSO account (name@vsphere.local, VSPHERE.LOCAL\name, or a bare
// name) or an AD account in an admin group. who is the session's user record ("" on failure);
// guessed says an uncommon guess passed (SSO accounts only: a domain account takes La Brea's own).
func (s *Server) vcLogon(a *Adversary, v *VMDirSpec, ip, user, pw string) (who string, guessed bool) {
	name, dom := user, v.domain
	if d, n, ok := strings.Cut(user, `\`); ok {
		name, dom = n, d
	} else if n, d, ok := strings.Cut(user, "@"); ok {
		name, dom = n, d
	}
	dom = strings.ToLower(dom)
	if dom == v.domain {
		upn := strings.ToLower(name + "@" + v.domain)
		if id, ok, guessed := s.vcSSOLogon(a, v, ip, upn, pw); ok {
			return upn + "\x00" + id, guessed
		}
		return "", false
	}
	d := s.P.world.AD
	if d == nil || !s.ADEnabled() || dom != strings.ToLower(d.NetBIOS) && dom != strings.ToLower(d.DNS) {
		return "", false
	}
	u := d.User(name)
	if u == nil || !slices.ContainsFunc(v.AdminGroups, func(g string) bool { return d.InGroup(u, g) }) {
		return "", false
	}
	if r := s.check(a, name, func(p string) bool { return p == pw }); r.ok {
		return d.NetBIOS + `\` + u.Name + "\x00ad", false
	}
	return "", false
}

// vcAdmin reports whether a logged-on user holds the Administrator role: an AD admin group's member,
// or an SSO account in Administrators as the session that set its password has it.
func (s *Server) vcAdmin(v *VMDirSpec, who string) bool {
	upn, id, _ := strings.Cut(who, "\x00")
	if id == "ad" {
		return true
	}
	st := v.state(&Adversary{ID: id})
	if id == "" {
		st = &vcState{sess: vmdir.NewSession()}
	}
	st.sess.Lock()
	defer st.sess.Unlock()
	e := v.dir.ByUPN(st.sess, upn)
	return e != nil && v.dir.InGroup(st.sess, "cn=Administrators,cn=Builtin,"+v.dir.Base, e.DN)
}

func vcJSON(status int, v any) (int, http.Header, []byte) {
	b, _ := json.Marshal(v)
	return status, http.Header{"Content-Type": {"application/json"}}, b
}

var vcAuthRequired = []map[string]any{{"args": []string{}, "default_message": "Authentication required.", "id": "com.vmware.vapi.endpoint.method.authentication.required"}}

func (s *Server) vcenter(m *Module, a *Adversary, r *http.Request) *Response {
	w := m.Respond.VCenter
	v := m.plugin.vmdir().Respond.VMDir
	p := r.URL.Path
	outcome := "probe"
	resp := func(status int, h http.Header, body []byte) *Response {
		return &Response{Status: status, Header: h, Body: body, trigger: m.trigger(outcome), mod: m}
	}
	// the API's session: its header, or the client's cookie
	tok := r.Header.Get("vmware-api-session-id")
	if c, err := r.Cookie("VSPHERE-UI-JSESSIONID"); err == nil && tok == "" {
		tok = c.Value
	}
	who, _ := s.T.AuthUser(tok)
	// verify logs a logon and returns who it logged on, "" for a refused one
	verify := func(via, user, pw string) string {
		ok, guessed := "", false
		if w.Mode == "client" { // VAMI takes root's password only, which no session is shown
			ok, guessed = s.vcLogon(a, v, clientIP(r), user, pw)
		}
		ev := map[string]any{"adversary": s.T.Root(a).ID, "via": via, "user": clean(user, credMax), "ok": ok != ""}
		if pw != "" {
			ev["password"] = clean(pw, credMax)
		}
		if guessed {
			ev["guessed"] = true
		}
		s.Tel.Log("vcenter_logon", ev)
		switch {
		case ok == "":
			outcome = "fail"
		case guessed:
			outcome = "guessed"
		default:
			outcome = "login"
		}
		return ok
	}
	// logon is a logon that opens a session: its token, "" for a refused one
	logon := func(via, user, pw string) string {
		ok := verify(via, user, pw)
		if ok == "" {
			return ""
		}
		t := randHex(16)
		s.T.BindAuth(a, t, ok)
		return t
	}
	unauth := func() *Response {
		if strings.HasPrefix(p, "/rest/") {
			return resp(vcJSON(401, map[string]any{"type": "com.vmware.vapi.std.errors.unauthenticated", "value": map[string]any{
				"challenge": `SIGN sts="https://` + v.fqdn + `/sts/STSService/` + v.domain + `"`, "messages": vcAuthRequired}}))
		}
		return resp(vcJSON(401, map[string]any{"error_type": "UNAUTHENTICATED", "messages": vcAuthRequired}))
	}
	// notFound is the proxy's empty 404, as it answers a path no service behind it has; a path that
	// is none of vCenter's is a scanner's guess and fires no trigger. Its body is read for telemetry.
	notFound := func() *Response {
		res := resp(404, http.Header{"Content-Type": {"text/plain"}}, nil)
		res.unmatched = true
		if !vcPath(p) {
			res.trigger = ""
		}
		return res
	}
	session := p == "/rest/com/vmware/cis/session" || p == "/api/session"
	switch {
	case w.Mode != "client" && !session: // VAMI's own API is not emulated: its pages are the plug-in's static modules
		return notFound()
	case session:
		switch r.Method {
		case http.MethodPost:
			user, pw, ok := r.BasicAuth()
			if !ok || user == "" { // no name is no logon: nothing to guess
				return unauth()
			}
			via := "rest"
			if p == "/api/session" {
				via = "api"
			}
			t := logon(via, user, pw)
			if t == "" {
				return unauth()
			}
			if p == "/api/session" {
				return resp(vcJSON(201, t))
			}
			return resp(vcJSON(200, map[string]string{"value": t}))
		case http.MethodDelete:
			if who == "" {
				return unauth()
			}
			return resp(204, http.Header{}, nil)
		}
		return resp(vcJSON(405, map[string]any{"error_type": "OPERATION_NOT_FOUND", "messages": []any{}}))
	case strings.HasPrefix(p, "/rest/vcenter/") || strings.HasPrefix(p, "/api/vcenter/"):
		if who == "" {
			return unauth()
		}
		outcome = "discover"
		list := s.vcList(v, strings.TrimPrefix(strings.TrimPrefix(p, "/rest/vcenter/"), "/api/vcenter/"), s.vcAdmin(v, who))
		if list == nil {
			return resp(vcJSON(404, map[string]any{"error_type": "NOT_FOUND", "messages": []any{}}))
		}
		if strings.HasPrefix(p, "/rest/") {
			return resp(vcJSON(200, map[string]any{"value": list}))
		}
		return resp(vcJSON(200, list))
	case w.Mode == "client" && p == "/certs/download.zip" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		b, err := v.certsZip()
		if err != nil {
			return notFound()
		}
		outcome = "page"
		return resp(200, http.Header{"Content-Type": {"application/zip"}}, b)
	case w.Mode == "client" && (vcUnder(p, "/mob") || vcUnder(p, "/folder")):
		// the managed object browser and the datastore browser: vpxd's own Basic logon before any
		// page. The logons that open the API open it; what is behind it is not emulated.
		// A logon that works meets envoy's reply for a backend that is down. The header is spelled as
		// VMware's servers spell it: write() keeps the key as given, and Go's "Www-" is a Go tell.
		if user, pw, ok := r.BasicAuth(); ok && user != "" && verify(strings.SplitN(p, "/", 3)[1], user, pw) != "" {
			return resp(503, http.Header{"Content-Type": {"text/plain"}}, []byte("no healthy upstream"))
		}
		return resp(401, http.Header{"Content-Type": {"text/plain"}, "WWW-Authenticate": {`Basic realm="VMware HTTP server"`}}, nil)
	case p == "/ui" || p == "/ui/":
		if who == "" {
			return resp(302, http.Header{"Location": {"/ui/login"}}, nil)
		}
		outcome = "discover"
		return resp(200, http.Header{"Content-Type": {"text/html;charset=utf-8"}}, w.client)
	case p == "/ui/login":
		host := vcHost(r, v.fqdn)
		x := strings.NewReplacer("${id}", "_"+randHex(16), "${instant}", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "${fqdn}", host, "${domain}", v.domain).Replace(string(w.saml))
		var z bytes.Buffer
		fw, _ := flate.NewWriter(&z, flate.DefaultCompression)
		fw.Write([]byte(x))
		fw.Close()
		req := base64.StdEncoding.EncodeToString(z.Bytes())
		return resp(302, http.Header{"Location": {"https://" + host + "/websso/SAML2/SSO/" + v.domain + "?SAMLRequest=" + url.QueryEscape(req)}}, nil)
	case strings.EqualFold(p, "/websso/SAML2/SSO/"+v.domain):
		if r.Method != http.MethodPost {
			return resp(200, http.Header{"Content-Type": {"text/html;charset=utf-8"}}, w.login)
		}
		var user, pw string
		if f, ok := vcForm(r); ok { // any other body is refused
			user, pw = castle(f.Get("CastleAuthorization"))
		}
		if user == "" { // a POST that names no account is a probe, not a logon
			return resp(401, http.Header{"Content-Type": {"text/html;charset=utf-8"}}, w.login)
		}
		if t := logon("ui", user, pw); t != "" {
			return resp(302, http.Header{"Location": {"/ui/"}, "Set-Cookie": {"VSPHERE-UI-JSESSIONID=" + t + "; Path=/ui; Secure; HttpOnly"}}, nil)
		}
		return resp(401, http.Header{"Content-Type": {"text/html;charset=utf-8"}}, w.login)
	}
	return notFound()
}

// vcHost is the host the vSphere Client's redirect to SSO and its AuthnRequest name: the client's
// Host header when it is an IP address, so a browser that came by address goes on by address, or
// the appliance's own name, with its port unless 443. Any other name gets the FQDN, as a real
// appliance sends every browser to its PNID: it does not echo a Host it does not know.
func vcHost(r *http.Request, fqdn string) string {
	h, port := r.Host, ""
	if hh, pp, err := net.SplitHostPort(h); err == nil {
		h, port = hh, pp
	} else if len(h) > 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || strings.Trim(port, "0123456789") != "" || n < 1 || n > 65535 {
			return fqdn
		}
		port = ""
		if n != 443 {
			port = ":" + strconv.Itoa(n)
		}
	}
	bracket := strings.HasPrefix(r.Host, "[")
	short, _, _ := strings.Cut(fqdn, ".")
	switch ip := net.ParseIP(h); {
	case ip != nil && (bracket || ip.To4() == nil): // as the client wrote it: ParseIP let only hex, ':' and '.' through
		return "[" + h + "]" + port
	case ip != nil:
		return h + port
	case !bracket && (strings.EqualFold(h, fqdn) || strings.EqualFold(h, short)):
		return h + port
	}
	return fqdn
}

// vcPath reports whether p is under one of the appliance's own front ends or API roots, so a request
// for it probes vCenter; any other path is a scanner's guess. Other /api and /rest paths are any web
// API's (/api/v1/config), not vCenter's.
func vcPath(p string) bool {
	for _, d := range []string{"/ui", "/websso", "/sdk", "/mob", "/folder", "/api/session", "/api/vcenter", "/api/appliance",
		"/api/cis", "/api/content", "/rest/com/vmware", "/rest/vcenter"} {
		if vcUnder(p, d) {
			return true
		}
	}
	return false
}

// vcUnder reports whether p is dir or a path below it.
func vcUnder(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// vcForm is the SSO logon form's fields: a URL-encoded body of at most vcFormMax bytes, parsed in
// memory. ok is false for a body of another type or a longer one, which is not read to its end.
func vcForm(r *http.Request) (f url.Values, ok bool) {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/x-www-form-urlencoded" {
		return nil, false
	}
	r.Body = http.MaxBytesReader(nil, r.Body, vcFormMax)
	if r.ParseForm() != nil {
		return nil, false
	}
	return r.PostForm, true
}

// vcFormMax caps the SSO logon form's body.
const vcFormMax = 64 << 10

// castle reads the SSO logon form's CastleAuthorization ("Basic base64(user:password)").
func castle(v string) (user, pw string) {
	b64, ok := strings.CutPrefix(strings.TrimSpace(v), "Basic ")
	if !ok {
		return "", ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", ""
	}
	user, pw, _ = strings.Cut(string(raw), ":")
	return user, pw
}

// vcList is an inventory list of the REST API; nil for a path it does not have. A user without the
// Administrator role sees nothing.
func (s *Server) vcList(v *VMDirSpec, what string, admin bool) []map[string]any {
	inv := v.Inventory
	out := []map[string]any{}
	switch strings.TrimSuffix(what, "/") {
	case "vm":
		for i, vm := range inv.VMs {
			out = append(out, map[string]any{"memory_size_MiB": vm.Mem, "vm": fmt.Sprintf("vm-%d", 1013+i), "name": vm.Host, "power_state": "POWERED_ON", "cpu_count": vm.CPU})
		}
	case "host":
		for i, h := range inv.Hosts {
			out = append(out, map[string]any{"host": fmt.Sprintf("host-%d", 1004+3*i), "name": h, "connection_state": "CONNECTED", "power_state": "POWERED_ON"})
		}
	case "datacenter":
		out = append(out, map[string]any{"name": inv.Datacenter, "datacenter": "datacenter-3"})
	case "cluster":
		out = append(out, map[string]any{"drs_enabled": true, "cluster": "domain-c8", "name": inv.Cluster, "ha_enabled": true})
	default:
		return nil
	}
	if !admin {
		return []map[string]any{}
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
