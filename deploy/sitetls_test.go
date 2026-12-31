//go:build linux

package deploy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of the site's HTTPS on tcp 443 (design D4): cert.sh, install.sh's LABREA_SITE_TLS, and the
// labrea flags they use.

const fakeLego = `#!/bin/sh
printf '%s\n' "$@" >"$LEGO_ARGS"
path=
while [ $# -gt 0 ]; do
	case $1 in --path) path=$2; shift ;; esac
	shift
done
mkdir -p "$path/certificates"
printf -- '-----BEGIN CERTIFICATE-----\nTEST-ONLY-CERT\n-----END CERTIFICATE-----\n' >"$path/certificates/_.example.com.crt"
printf -- '-----BEGIN PRIVATE KEY-----\nTEST-ONLY-KEY-7f3a\n-----END PRIVATE KEY-----' >"$path/certificates/_.example.com.key"
echo "fake lego: done"
`

const fakeEC2 = `#!/bin/sh
printf '%s\n' "$@" >"$EC2_ARGS"
cat >"$EC2_STDIN"
echo "fake ec2: done"
`

// cert.sh passes lego the wildcard and the apex with DNS-01, accepts the CA's terms only with
// LABREA_CERT_ACCEPT_TOS=1, renews at 30 days, refuses to run on a La Brea host and refuses a bad
// domain. push sends the pair through ec2.sh ssh on stdin, never to stdout; the script it sends
// installs the files with their modes and leaves no temporary file.
func TestCertScript(t *testing.T) {
	dir := t.TempDir()
	pkg, bin, certs := filepath.Join(dir, "deploy"), filepath.Join(dir, "bin"), filepath.Join(dir, "certs")
	for _, d := range []string{pkg, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile("cert.sh")
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range map[string]string{filepath.Join(pkg, "cert.sh"): string(script), filepath.Join(pkg, "ec2.sh"): fakeEC2, filepath.Join(bin, "lego"): fakeLego} {
		if err := os.WriteFile(path, []byte(b), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	legoArgs, ec2Args, ec2In := filepath.Join(dir, "lego.args"), filepath.Join(dir, "ec2.args"), filepath.Join(dir, "ec2.stdin")
	hostConf := filepath.Join(dir, "labrea.conf")
	env := func(extra ...string) []string {
		return append(os.Environ(), append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "HOME=" + dir, "LABREA_HOST_CONF=" + hostConf,
			"LABREA_CERT_EMAIL=ops@example.com", "LABREA_CERT_DIR=" + certs, "LABREA_CERT_DNS=", "LABREA_CERT_ACCEPT_TOS=",
			"LEGO_ARGS=" + legoArgs, "EC2_ARGS=" + ec2Args, "EC2_STDIN=" + ec2In}, extra...)...)
	}
	run := func(env []string, args ...string) (string, string, error) {
		os.Remove(legoArgs)
		os.Remove(ec2Args)
		cmd := exec.Command("sh", append([]string{filepath.Join(pkg, "cert.sh")}, args...)...)
		cmd.Env = env
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if strings.Contains(stdout.String()+stderr.String(), "TEST-ONLY-KEY") {
			t.Errorf("%v: the key reached the output: %s%s", args, stdout.String(), stderr.String())
		}
		return stdout.String(), stderr.String(), err
	}
	lines := func(path string) []string {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	ran := func(path string) bool { _, err := os.Stat(path); return err == nil }
	legoBase := []string{"--dns", "route53", "--domains", "*.example.com", "--domains", "example.com", "--email", "ops@example.com", "--path", certs}

	if _, stderr, err := run(env(), "issue", "example.com"); err == nil || !strings.Contains(stderr, "subscriber agreement") ||
		!strings.Contains(stderr, "LABREA_CERT_ACCEPT_TOS=1") || ran(legoArgs) {
		t.Errorf("issue without LABREA_CERT_ACCEPT_TOS: %v %q, lego ran %v", err, stderr, ran(legoArgs))
	}
	if _, stderr, err := run(env("LABREA_CERT_ACCEPT_TOS=1", "LABREA_CERT_EMAIL="), "issue", "example.com"); err == nil || !strings.Contains(stderr, "LABREA_CERT_EMAIL") || ran(legoArgs) {
		t.Errorf("issue without LABREA_CERT_EMAIL: %v %q", err, stderr)
	}
	if stdout, stderr, err := run(env("LABREA_CERT_ACCEPT_TOS=1"), "issue", "example.com"); err != nil || !strings.Contains(stdout, "fake lego: done") {
		t.Fatalf("issue: %v %s%s", err, stdout, stderr)
	}
	if got, want := lines(legoArgs), append(slices.Clone(legoBase), "--accept-tos", "run"); !slices.Equal(got, want) {
		t.Errorf("issue: lego %q\nwant %q", got, want)
	}
	if _, _, err := run(env("LABREA_CERT_ACCEPT_TOS=1", "LABREA_CERT_DNS=cloudflare"), "issue", "example.com"); err != nil || lines(legoArgs)[1] != "cloudflare" {
		t.Errorf("issue with LABREA_CERT_DNS: %v %q", err, lines(legoArgs))
	}
	if _, stderr, err := run(env("LABREA_CERT_ACCEPT_TOS=1"), "renew", "example.com"); err != nil {
		t.Errorf("renew: %v %s", err, stderr)
	}
	if got, want := lines(legoArgs), append(slices.Clone(legoBase), "renew", "--days", "30"); !slices.Equal(got, want) {
		t.Errorf("renew: lego %q\nwant %q", got, want)
	}
	for _, d := range []string{"", "Example.com", "*.example.com", "example", ".example.com", "example.com.", "a..example.com", "-a.example.com",
		"a-.example.com", "example.com;id", "example.com x"} {
		if _, _, err := run(env("LABREA_CERT_ACCEPT_TOS=1"), "issue", d); err == nil || ran(legoArgs) {
			t.Errorf("domain %q taken", d)
		}
	}
	if _, _, err := run(env(), "revoke", "example.com"); err == nil {
		t.Error("an unknown command taken")
	}

	// push: the pair goes on ec2.sh's stdin, in a script for the host's root shell
	stdout, stderr, err := run(env(), "push", "example.com")
	if err != nil || !strings.Contains(stdout, "fake ec2: done") {
		t.Fatalf("push: %v %s%s", err, stdout, stderr)
	}
	if got, want := lines(ec2Args), []string{"ssh", "-T", "-o", "ClearAllForwardings=yes", "-o", "RemoteCommand=sudo sh -s"}; !slices.Equal(got, want) {
		t.Errorf("push: ec2.sh %q\nwant %q", got, want)
	}
	sent, err := os.ReadFile(ec2In)
	if err != nil || !strings.Contains(string(sent), "TEST-ONLY-KEY-7f3a") {
		t.Fatalf("push sent no key: %v", err)
	}
	// run the script it sent, in a temporary folder in place of /etc/labrea/tls, with no owner change
	tlsDir := filepath.Join(dir, "tls")
	local := string(sent)
	for from, to := range map[string]string{"d=/etc/labrea/tls\n": "d=" + tlsDir + "\n", "getent group labrea": "true", "chown root:labrea": "true"} {
		if strings.Count(local, from) != 1 {
			t.Fatalf("the script sent has %d of %q:\n%s", strings.Count(local, from), from, strings.ReplaceAll(local, "TEST-ONLY-KEY-7f3a", "<key>"))
		}
		local = strings.Replace(local, from, to, 1)
	}
	if strings.Contains(local, "/etc/labrea") {
		t.Fatal("the local copy of the script still names /etc/labrea")
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(local)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "TEST-ONLY-KEY") {
		t.Fatalf("the script sent: %v %s", err, out)
	}
	for name, want := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"site.crt": {"-----BEGIN CERTIFICATE-----\nTEST-ONLY-CERT\n-----END CERTIFICATE-----\n", 0o644},
		"site.key": {"-----BEGIN PRIVATE KEY-----\nTEST-ONLY-KEY-7f3a\n-----END PRIVATE KEY-----\n", 0o640},
	} {
		b, err := os.ReadFile(filepath.Join(tlsDir, name))
		fi, _ := os.Stat(filepath.Join(tlsDir, name))
		if err != nil || string(b) != want.body || fi.Mode().Perm() != want.mode {
			t.Errorf("%s: %v, %d bytes, mode %v", name, err, len(b), fi.Mode())
		}
	}
	if ents, _ := os.ReadDir(tlsDir); len(ents) != 2 {
		t.Errorf("%s holds %d entries: a temporary file is left", tlsDir, len(ents))
	}

	if _, stderr, err := run(env("LABREA_CERT_DIR="+filepath.Join(dir, "none")), "push", "example.com"); err == nil || !strings.Contains(stderr, "cert.sh issue example.com") || ran(ec2Args) {
		t.Errorf("push with no certificate: %v %q", err, stderr)
	}
	// on a La Brea host: every command stops before lego or ec2.sh
	writeFile(t, hostConf, []byte(`LABREA_FLAGS=""`+"\n"))
	for _, c := range []string{"issue", "renew", "push"} {
		if _, stderr, err := run(env("LABREA_CERT_ACCEPT_TOS=1"), c, "example.com"); err == nil || !strings.Contains(stderr, "La Brea host") || ran(legoArgs) || ran(ec2Args) {
			t.Errorf("%s on a La Brea host: %v %q", c, err, stderr)
		}
	}
}

// The shell functions LABREA_SITE_TLS uses, and install.sh's block itself: it sets the three TLS
// flags, takes vcenter=<tarpit address>:443 out of -plugin-listen, and a second run changes nothing.
func TestSiteTLSConf(t *testing.T) {
	f := filepath.Join(t.TempDir(), "labrea.conf")
	for flags, want := range map[string]string{
		"-listen=192.0.2.10:80 -tls-listen=192.0.2.10:443":                    "192.0.2.10:443",
		"-tls-listen 192.0.2.10:8443 -listen=192.0.2.10:80":                   "192.0.2.10:8443",
		"--tls-listen=:443 -x=1 -tls-listen=192.0.2.10:443":                   "192.0.2.10:443",
		"-listen=192.0.2.10:80 -xtls-listen=192.0.2.10:443":                   "",
		"-listen=192.0.2.10:80":                                               "",
		"-plugin-listen=rules=192.0.2.10:3000 -tls-listen=[2001:db8::10]:443": "[2001:db8::10]:443",
	} {
		writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+flags+`"`+"\n"))
		out, err := pubSh(`flag_get "$1" tls-listen; if public_site_tls "$1"; then echo on; else echo off; fi`, f)
		exp := "off\n"
		if strings.HasSuffix(want, ":443") {
			exp = "on\n"
		}
		if want != "" {
			exp = want + "\n" + exp
		}
		if err != nil || out != exp {
			t.Errorf("%s: %v %q, want %q", flags, err, out, exp)
		}
	}
	for in, want := range map[string]string{
		`-listen=192.0.2.10:80 -plugin-listen=rules=192.0.2.10:3000,vcenter=192.0.2.10:443,vite=192.0.2.10:5173 -floor=1s`: `-listen=192.0.2.10:80 -floor=1s -plugin-listen=rules=192.0.2.10:3000,vite=192.0.2.10:5173`,
		`-listen=192.0.2.10:80 -plugin-listen vcenter=:443 -floor=1s`:                                                      `-listen=192.0.2.10:80 -floor=1s`,
		`-plugin-listen=vcenter=192.0.2.10:443 -listen=192.0.2.10:80`:                                                      `-listen=192.0.2.10:80`,
		`-listen=192.0.2.10:80 -plugin-listen=vcenter=198.51.100.1:443`:                                                    ``, // another address: unchanged
		`-listen=192.0.2.10:80 -plugin-listen=vcenter=192.0.2.10:4430`:                                                     ``,
		`-listen=192.0.2.10:80`: ``,
	} {
		writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+in+`"`+"\n"))
		_, err := pubSh(`public_vcenter_off "$1" 192.0.2.10`, f)
		got, _ := pubSh(`public_flags "$1"`, f)
		if want == "" {
			if err == nil || got != in+"\n" {
				t.Errorf("%s: %v, %q: want no change", in, err, got)
			}
		} else if err != nil || got != want+"\n" {
			t.Errorf("%s: %v\n got %q\nwant %q", in, err, got, want)
		}
	}

	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "site_tls() {\n")
	j := strings.Index(s[max(i, 0):], "\n}\n")
	if i < 0 || j < 0 {
		t.Fatal("install.sh has no site_tls function")
	}
	block := s[i : i+j+3]
	writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+oldFlags+`"`+"\n"))
	code := "pub=192.0.2.10 site_crt=/etc/labrea/tls/site.crt site_key=/etc/labrea/tls/site.key\n" + block + `site_tls "$1"` + "\n"
	out, err := pubSh(code, f)
	tlsFlags := " -tls-listen=192.0.2.10:443 -tls-cert=/etc/labrea/tls/site.crt -tls-key=/etc/labrea/tls/site.key"
	want := strings.Replace(oldFlags, " -plugin-listen=rules=192.0.2.10:3000,vite=192.0.2.10:5173,vcenter=192.0.2.10:443", "", 1) +
		tlsFlags + " -plugin-listen=rules=192.0.2.10:3000,vite=192.0.2.10:5173"
	if got, _ := pubSh(`public_flags "$1"`, f); err != nil || got != want+"\n" || strings.Count(out, "\n") != 4 || !strings.Contains(out, "removed vcenter=192.0.2.10:443") {
		t.Fatalf("first run: %v %q\n got %q\nwant %q", err, out, got, want)
	}
	before, _ := os.ReadFile(f)
	if out, err := pubSh(code, f); err != nil || out != "" {
		t.Errorf("second run: %v %q", err, out)
	}
	if after, _ := os.ReadFile(f); string(after) != string(before) {
		t.Errorf("second run changed the file:\n%s\n%s", before, after)
	}
}

// install.sh checks, before it changes the host, that the host is installed, that the labrea user
// can read the pair, and that labrea.conf with the new flags passes labrea -public-ports (on a
// copy). It passes -public-site-tls to the plan, ports and identity commands, and sets the TLS flags
// before it writes the drop file. ec2.sh's security group opens tcp 443 already; compose.yaml shows
// the flags and the volume.
func TestSiteTLSWiring(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	in, ec, co, pub := read("install.sh"), read("ec2.sh"), read("../compose.yaml"), read("public.sh")
	for _, c := range []struct {
		name, s string
		wants   []string
	}{
		{"install.sh", in, []string{`site_crt=/etc/labrea/tls/site.crt site_key=/etc/labrea/tls/site.key`,
			`[ -f "$conf" ] || die "LABREA_SITE_TLS=1 is for an installed host: run install.sh without it first, then deploy/cert.sh push <domain>`,
			`die "LABREA_SITE_TLS=1 needs $site_crt and $site_key: run deploy/cert.sh push <domain>`,
			`runuser -u labrea -- test -r "$site_key" ||`,
			`if [ "${LABREA_SITE_TLS:-}" = 1 ] || { [ -f "$conf" ] && public_site_tls "$conf"; }; then`, `psite=-public-site-tls`,
			`site_tls "$site_new" >/dev/null`, `./bin/labrea $(public_flags "$site_new") -public-ports -public-addr="$pub" $pssh $psite 2>&1 >/dev/null`,
			`site_flag "$1" tls-listen "$pub:443"`, `site_flag "$1" tls-cert "$site_crt"`, `site_flag "$1" tls-key "$site_key"`, `public_vcenter_off "$1" "$pub"`,
			"\n\tsite_tls \"$conf\"\n",
			`$f -public-plan -public-addr="$pub" -public-dns="$dns" $pssh $psite`,
			`$(public_flags "$conf") -public-plan -public-addr="$pub" -public-dns="$dns" $pssh $psite`,
			`public_write "$conf" "$pub" "$pssh $psite"`, `$LABREA_FLAGS $pssh $psite -identity`}},
		{"public.sh", pub, []string{`-public-ports -public-addr="$2" $3`}},
		{"ec2.sh", ec, []string{`tcp:443 tcp:3000`}},
		{"compose.yaml", co, []string{`# - -tls-listen=:443`, `# - -tls-cert=/etc/labrea/tls/site.crt`, `# - -tls-key=/etc/labrea/tls/site.key`,
			`./tls:/etc/labrea/tls:ro`, `:443:443"`}},
	} {
		for _, w := range c.wants {
			if !strings.Contains(c.s, w) {
				t.Errorf("%s has no %s", c.name, w)
			}
		}
	}
	before := func(a, b string) {
		t.Helper()
		if i, j := strings.Index(in, a), strings.Index(in, b); i < 0 || j < 0 || i > j {
			t.Errorf("install.sh: %q is not before %q", a, b)
		}
	}
	before(`die "LABREA_SITE_TLS=1 is for an installed host`, "useradd")
	before(`die "LABREA_SITE_TLS=1 needs`, "useradd")
	before(`psite=-public-site-tls`, `site_tls "$site_new"`)
	before(`site_tls "$site_new"`, "useradd")
	before(`psite=-public-site-tls`, `-public-plan -public-addr=`)
	before(`public_conf "$conf" "$plan"`, "\n\tsite_tls \"$conf\"\n")
	before("\n\tsite_tls \"$conf\"\n", `public_write "$conf"`)
}

// writeCert writes a self-signed certificate for names and its key to dir/site.crt and site.key.
func writeCert(t *testing.T, dir string, names ...string) (crt, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	crt, key = filepath.Join(dir, "site.crt"), filepath.Join(dir, "site.key")
	writeFile(t, crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return crt, key
}

// freePort is a TCP port on 127.0.0.1 that nothing listens on now.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

// labrea with -tls-listen: -public-ports keeps 443 open, -public-site-tls needs a -tls-listen there,
// -tls-listen needs the pair's flags, and a -plugin-listen service on its address and port fails.
// With -public-site-tls the plan never gives vCenter 443. A start serves plain HTTP on -listen and
// HTTPS with the certificate on -tls-listen.
func TestSiteTLSBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "labrea")
	if b, err := exec.Command(gobin, "build", "-o", bin, "../cmd/labrea").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	persona, _ := filepath.Abs("../personas/brindlewood/persona.yaml")
	plugins, _ := filepath.Abs("../plugins")
	base := []string{"-persona", persona, "-plugins", plugins, "-enable-plugins=all"}
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append(slices.Clone(base), args...)...)
		cmd.Dir = dir
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	ports := []string{"-public-ports", "-public-addr=192.0.2.10", "-listen=192.0.2.10:80", "-rdp-listen=192.0.2.10:3389"}
	crt, key := writeCert(t, t.TempDir(), "*.example.com", "example.com")
	otherCrt, otherKey := writeCert(t, t.TempDir(), "*.example.net", "example.net")
	tlsFlags := []string{"-tls-listen=192.0.2.10:443", "-tls-cert=" + crt, "-tls-key=" + key}
	with := func(a []string, more ...string) []string { return append(slices.Clone(a), more...) }
	for _, c := range []struct {
		args []string
		want string // a line of the output, or of the error
		ok   bool
	}{
		{with(ports, with(tlsFlags, "-public-site-tls")...), "\ndrop-tcp=53 3000 5173 8080\n", true},
		{with(ports, tlsFlags...), "tcp=80 443 3389\n", true},
		{ports, "\ndrop-tcp=53 443 3000 5173 8080\n", true},
		{with(ports, "-public-site-tls"), "-public-site-tls: no -tls-listen serves 192.0.2.10:443", false},
		{with(ports, "-tls-listen=192.0.2.10:443"), "-tls-listen needs -tls-cert and -tls-key", false},
		{with(ports, with(tlsFlags, "-plugin-listen=vcenter=192.0.2.10:443")...), "-tls-listen 192.0.2.10:443 and -plugin-listen vcenter=192.0.2.10:443 take the same port", false},
		{with(ports, with(tlsFlags, "-plugin-listen=vcenter=0.0.0.0:443")...), "-tls-listen 192.0.2.10:443 and -plugin-listen vcenter=0.0.0.0:443 take the same port", false},
		// the pair loads before the firewall and the restart: a missing key, or a key that does not match
		{with(ports, "-tls-listen=192.0.2.10:443", "-tls-cert="+crt, "-tls-key=/nonexistent/site.key"), "-tls-key /nonexistent/site.key: stat /nonexistent/site.key: no such file or directory", false},
		{with(ports, "-tls-listen=192.0.2.10:443", "-tls-cert="+crt, "-tls-key="+otherKey), "private key does not match public key", false},
	} {
		out, err := run(c.args...)
		if (err == nil) != c.ok || !strings.Contains(out, c.want) {
			t.Errorf("%v: %v %q, want %q", c.args, err, out, c.want)
		}
	}

	// a seed whose plan gives vCenter 443: with -public-site-tls it does not, and -identity agrees
	found := false
	for i := 0; i < 40 && !found; i++ {
		seed := filepath.Join(dir, fmt.Sprintf("seed%d", i))
		writeFile(t, seed, []byte(fmt.Sprintf("site tls deploy test seed %06d", i)))
		os.Chmod(seed, 0o600)
		plan := []string{"-seed-file=" + seed, "-public-plan", "-public-addr=192.0.2.10", "-public-dns=203.0.113.10"}
		out, err := run(plan...)
		if err != nil {
			t.Fatalf("%v: %v %s", plan, err, out)
		}
		if !strings.Contains(out, "vcenter=192.0.2.10:443") {
			continue
		}
		found = true
		out, err = run(with(plan, "-public-site-tls")...)
		flags, _, _ := strings.Cut(strings.TrimPrefix(out, "flags="), "\n")
		if err != nil || strings.Contains(out, "vcenter") || strings.Contains(out, ":443") || !strings.HasPrefix(out, "flags=-listen=192.0.2.10:80 ") {
			t.Errorf("seed %d with -public-site-tls: %v %s", i, err, out)
		}
		id, err := run(append(with(strings.Fields(flags), tlsFlags...), "-seed-file="+seed, "-public-site-tls", "-identity")...)
		if err != nil || strings.Contains(id, "another set") || strings.Contains(id, "\n  vcenter ") {
			t.Errorf("seed %d: -identity with the plan's flags and -tls-listen: %v\n%s", i, err, id)
		}
	}
	if !found {
		t.Error("no seed of 40 gives vCenter 443: the plan checks prove nothing")
	}

	// a lure kit's back-office URL: https for a host that the certificate names; http, the plain
	// site, for a host that it does not name (La Brea serves one certificate)
	seed := filepath.Join(dir, "lure-seed")
	writeFile(t, seed, []byte("site tls deploy test lure seed"))
	os.Chmod(seed, 0o600)
	lureEnv := func(crt, key, host string) string {
		t.Helper()
		out := filepath.Join(dir, "lure-"+filepath.Base(filepath.Dir(crt))+"-"+host)
		cmd := exec.Command(bin, append(slices.Clone(base), "-seed-file="+seed, "-listen=192.0.2.10:80", "-tls-listen=192.0.2.10:443",
			"-tls-cert="+crt, "-tls-key="+key, "-lure", "shop", "-lure-host", host, "-lure-out", out)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "LABREA_LURE_KEY=test-only-lure-key-0123456789")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("-lure-host %s: %v %s", host, err, b)
		}
		b, err := os.ReadFile(filepath.Join(out, "env"))
		if err != nil {
			t.Fatal(err)
		}
		var urls []string // the back office's URL lines only: the kit's passwords stay out of the test log
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "://backoffice.example.com/") {
				urls = append(urls, l)
			}
		}
		return strings.Join(urls, "\n")
	}
	if u := lureEnv(crt, key, "backoffice.example.com"); !strings.Contains(u, "https://backoffice.example.com/") {
		t.Errorf("a lure host that the certificate names: no https URL in %q", u)
	}
	if u := lureEnv(otherCrt, otherKey, "backoffice.example.com"); !strings.Contains(u, "http://backoffice.example.com/") || strings.Contains(u, "https://") {
		t.Errorf("a lure host that the certificate does not name: no http URL in %q", u)
	}

	// a start: plain HTTP on -listen, HTTPS on -tls-listen with the certificate
	pPlain, pTLS := freePort(t), freePort(t)
	if out, err := run("-listen=127.0.0.1:0", "-tls-listen=127.0.0.1:"+pTLS, "-tls-cert="+crt, "-tls-key="+key,
		"-plugin-listen=vcenter=127.0.0.1:"+pTLS, "-telemetry", os.DevNull); err == nil || !strings.Contains(out, "take the same port") {
		t.Errorf("a start with -tls-listen and vcenter on one port: %v %s", err, out)
	}
	cmd := exec.Command(bin, "-persona", persona, "-plugins", plugins, "-listen=127.0.0.1:"+pPlain, "-tls-listen=127.0.0.1:"+pTLS,
		"-tls-cert="+crt, "-tls-key="+key, "-telemetry", os.DevNull)
	cmd.Dir = t.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its sandbox workers end with it
	errp, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
	}()
	lines := make(chan string, 4096)
	go func() {
		sc := bufio.NewScanner(errp)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for _, want := range []string{"web TLS certificate " + crt + ": *.example.com, example.com, until ", "web https listening on 127.0.0.1:" + pTLS,
		"public services: "} {
		end := time.After(2 * time.Minute)
	wait:
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("labrea ended before %q", want)
				}
				if strings.Contains(l, want) {
					if want == "public services: " && (!strings.Contains(l, "site tcp/"+pPlain) || !strings.Contains(l, "site-tls tcp/"+pTLS)) {
						t.Errorf("%s: want site tcp/%s and site-tls tcp/%s", l, pPlain, pTLS)
					}
					break wait
				}
			case <-end:
				t.Fatalf("no %q in 2 minutes", want)
			}
		}
	}
	go func() { // the rest of the log, so labrea never blocks on a full pipe
		for range lines {
		}
	}()
	get := func(c net.Conn) string {
		t.Helper()
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
		l, _ := bufio.NewReader(c).ReadString('\n')
		return l
	}
	c, err := net.Dial("tcp", "127.0.0.1:"+pPlain)
	if err != nil {
		t.Fatal(err)
	}
	if l := get(c); !strings.HasPrefix(l, "HTTP/1.1 ") {
		t.Errorf("-listen: %q", l)
	}
	tc, err := tls.Dial("tcp", "127.0.0.1:"+pTLS, &tls.Config{InsecureSkipVerify: true, ServerName: "www.example.com", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if names := tc.ConnectionState().PeerCertificates[0].DNSNames; !slices.Equal(names, []string{"*.example.com", "example.com"}) {
		t.Errorf("-tls-listen certificate %v", names)
	}
	if l := get(tc); !strings.HasPrefix(l, "HTTP/1.1 ") {
		t.Errorf("-tls-listen: %q", l)
	}
}
