//go:build linux

// Package deploy holds the tests of the deploy scripts (install.sh, flags.sh, ec2.sh, package.sh)
// and of the labrea flags they write.
package deploy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// flag_set (flags.sh) gives LABREA_FLAGS -floor=VALUE at its end, in place of any -floor it has, in
// each form, and keeps the other flags and lines as they are.
func TestFlagSetFloor(t *testing.T) {
	const base = "-listen=192.0.2.10:80 -dns-zone=floor -admin-listen=198.51.100.10:9090"
	const head = "# La Brea's flags; -floor=9s in a comment stays\n"
	want := `LABREA_FLAGS="` + base + ` -floor=1s"`
	mid := func(f string) string { // f between -listen and -dns-zone
		return `LABREA_FLAGS="-listen=192.0.2.10:80 ` + f + ` -dns-zone=floor -admin-listen=198.51.100.10:9090"`
	}
	for _, c := range []struct{ in, out string }{
		{`LABREA_FLAGS="` + base + `"`, want},
		{`LABREA_FLAGS="-floor=750ms ` + base + `"`, want},
		{mid("-floor=2s"), want},
		{mid("-floor 2s"), want},
		{`LABREA_FLAGS="` + base + ` --floor=3s"`, want},
		{mid("--floor 4s"), want},
		{`LABREA_FLAGS="-floor=2s ` + base + ` -floor 3s "`, want},
		{`LABREA_FLAGS=""`, `LABREA_FLAGS="-floor=1s"`},
	} {
		in, out := c.in, c.out
		f := filepath.Join(t.TempDir(), "labrea.conf")
		if err := os.WriteFile(f, []byte(head+in+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if b, err := exec.Command("sh", "-c", `. ./flags.sh && flag_set "$1" floor "$2"`, "sh", f, "1s").CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", in, err, b)
		}
		if b, _ := os.ReadFile(f); string(b) != head+out+"\n" {
			t.Errorf("%s:\n got %q\nwant %q", in, b, head+out+"\n")
		}
	}
}

// install.sh writes LABREA_FLOOR at a first install and sets it in labrea.conf at an upgrade, after
// labrea's own flag parser took it; the package holds flags.sh, and ec2.sh passes LABREA_FLOOR on.
func TestFloorWiring(t *testing.T) {
	for _, c := range []struct {
		file  string
		wants []string
	}{
		{"install.sh", []string{`. ./flags.sh`, `./bin/labrea -floor="$LABREA_FLOOR" -h`, `f="$f -floor=$LABREA_FLOOR"`,
			`elif [ -n "${LABREA_FLOOR:-}" ]; then`, `flag_set "$conf" floor "$LABREA_FLOOR"`}},
		{"package.sh", []string{`cp install.sh flags.sh `}},
		{"ec2.sh", []string{`go run ./cmd/labrea -floor="$LABREA_FLOOR" -h`, `env="$env LABREA_FLOOR=$LABREA_FLOOR"`}},
	} {
		file, wants := c.file, c.wants
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s has no %s", file, w)
			}
		}
	}
	// the check comes before the first change (the useradd), the upgrade's flag_set after it
	b, _ := os.ReadFile("install.sh")
	s := string(b)
	if c, u := strings.Index(s, `-floor="$LABREA_FLOOR" -h`), strings.Index(s, "useradd"); c < 0 || c > u {
		t.Error("install.sh checks LABREA_FLOOR after it changes the host")
	}
}

// install.sh checks LABREA_SENSOR before it changes the host (letters, digits, ., _ and -, then
// labrea's own flag parser) and sets -sensor in labrea.conf at a first install and an upgrade;
// ec2.sh checks it the same way and passes it on.
func TestSensorWiring(t *testing.T) {
	for file, wants := range map[string][]string{
		"install.sh": {`*[!A-Za-z0-9._-]*) die "LABREA_SENSOR=`, `./bin/labrea -sensor="$LABREA_SENSOR" -h`, `flag_set "$conf" sensor "$LABREA_SENSOR"`},
		"ec2.sh":     {`*[!A-Za-z0-9._-]*) die "LABREA_SENSOR=`, `go run ./cmd/labrea -sensor="$LABREA_SENSOR" -h`, `env="$env LABREA_SENSOR=$LABREA_SENSOR"`},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s has no %s", file, w)
			}
		}
	}
	b, _ := os.ReadFile("install.sh")
	s := string(b)
	if c, u := strings.Index(s, `-sensor="$LABREA_SENSOR" -h`), strings.Index(s, "useradd"); c < 0 || c > u {
		t.Error("install.sh checks LABREA_SENSOR after it changes the host")
	}
	// flag_set gives a labrea.conf the name in place of the one there, the other flags kept
	f := filepath.Join(t.TempDir(), "labrea.conf")
	os.WriteFile(f, []byte(`LABREA_FLAGS="-listen=192.0.2.10:80 -sensor=old-name -floor=1s"`+"\n"), 0o644)
	if b, err := exec.Command("sh", "-c", `. ./flags.sh && flag_set "$1" sensor "$2"`, "sh", f, "eu-west.1_a").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if b, _ := os.ReadFile(f); string(b) != `LABREA_FLAGS="-listen=192.0.2.10:80 -floor=1s -sensor=eu-west.1_a"`+"\n" {
		t.Errorf("labrea.conf %q", b)
	}
}

var floorLine = regexp.MustCompile(`floor \S+ \(to \S+ with jitter\)`)

// labrea takes -floor and -sensor as install.sh and ec2.sh check them (-h exits 0 for a good value,
// 2 with the reason for a bad one), and logs the floor in use at start.
func TestFloorFlagBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	bin := filepath.Join(t.TempDir(), "labrea")
	if b, err := exec.Command(gobin, "build", "-o", bin, "../cmd/labrea").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	run := func(name, v string) (int, string) {
		cmd := exec.Command(bin, "-"+name+"="+v, "-h")
		b, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), strings.SplitN(string(b), "\n", 2)[0]
		}
		return 0, ""
	}
	check := func(v string) (int, string) { return run("floor", v) }
	for _, v := range []string{"750ms", "1s", "10s"} {
		if code, line := check(v); code != 0 {
			t.Errorf("-floor=%s: exit %d: %s", v, code, line)
		}
	}
	for v, msg := range map[string]string{"0": "at most 10s", "-1s": "at most 10s", "11s": "at most 10s", "abc": "750ms or 1s"} {
		if code, line := check(v); code != 2 || !strings.Contains(line, "-floor") || !strings.Contains(line, msg) {
			t.Errorf("-floor=%s: exit %d, %q; want 2 and an error naming %q", v, code, line, msg)
		}
	}
	for _, v := range []string{"eu-west-1a", "sensor.example_01", strings.Repeat("a", 64)} {
		if code, line := run("sensor", v); code != 0 {
			t.Errorf("-sensor=%s: exit %d: %s", v, code, line)
		}
	}
	for v, msg := range map[string]string{strings.Repeat("a", 65): "at most 64 bytes", "a\tb": "not a printable", " a": "space"} {
		if code, line := run("sensor", v); code != 2 || !strings.Contains(line, "-sensor") || !strings.Contains(line, msg) {
			t.Errorf("-sensor=%q: exit %d, %q; want 2 and an error naming %q", v, code, line, msg)
		}
	}

	persona, _ := filepath.Abs("../personas/brindlewood/persona.yaml")
	plugins, _ := filepath.Abs("../plugins")
	for args, want := range map[string]string{"": "floor 750ms (to 937.5ms with jitter)", "-floor=1s": "floor 1s (to 1.25s with jitter)"} {
		a := []string{"-persona", persona, "-plugins", plugins, "-listen", "127.0.0.1:0", "-telemetry", os.DevNull}
		if args != "" {
			a = append(a, args)
		}
		cmd := exec.Command(bin, a...)
		cmd.Dir = t.TempDir()                                 // nothing it writes lands in the tree
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its sandbox workers end with it
		errp, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line := make(chan string, 1) // the floor line, or "" when stderr ends without one
		go func() {
			sc := bufio.NewScanner(errp)
			for sc.Scan() {
				if floorLine.MatchString(sc.Text()) {
					line <- sc.Text()
					return
				}
			}
			line <- ""
		}()
		select {
		case l := <-line:
			if !strings.HasSuffix(l, " "+want) {
				t.Errorf("%q: start log line %q, want %q", args, l, want)
			}
		case <-time.After(2 * time.Minute):
			t.Errorf("%q: no floor line in 2 minutes", args)
		}
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
	}
}

// asnFixture is a small IP-to-ASN table of documentation ranges and AS numbers (RFC 5737, 3849 and
// 5398), in iptoasn.com's format: 3 ranges. Tests never use the real table.
const asnFixture = "192.0.2.0\t192.0.2.255\t64496\tZZ\tEXAMPLE-NET-A\n" +
	"198.51.100.0\t198.51.100.255\t64497\tZZ\tEXAMPLE-NET-B\n" +
	"2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64498\tZZ\tEXAMPLE-NET-C\n"

func gzipped(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

// asnSh runs code with flags.sh and asn.sh sourced, args as $1, $2...
func asnSh(code string, args ...string) (string, error) {
	b, err := exec.Command("sh", append([]string{"-c", ". ./flags.sh && . ./asn.sh && " + code, "sh"}, args...)...).CombinedOutput()
	return string(b), err
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// flag_set takes a path (a / in VALUE), and flag_has finds a flag in each form flag_set replaces,
// never in a comment or in another flag's name.
func TestFlagSetPathAndHas(t *testing.T) {
	f := filepath.Join(t.TempDir(), "labrea.conf")
	const head = "# -asn-db=/srv/x.tsv in a comment\n"
	writeFile(t, f, []byte(head+`LABREA_FLAGS="-listen=192.0.2.10:80 -floor=1s"`+"\n"))
	if out, err := asnSh(`flag_set "$1" asn-db /var/lib/labrea/ip2asn.tsv.gz`, f); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := head + `LABREA_FLAGS="-listen=192.0.2.10:80 -floor=1s -asn-db=/var/lib/labrea/ip2asn.tsv.gz"` + "\n"
	if b, _ := os.ReadFile(f); string(b) != want {
		t.Errorf("got %q\nwant %q", b, want)
	}
	for flags, has := range map[string]bool{
		`-listen=192.0.2.10:80`:                               false,
		`-asn-db=/srv/a.tsv -listen=192.0.2.10:80`:            true,
		`-listen=192.0.2.10:80 -asn-db /srv/a.tsv`:            true,
		`-listen=192.0.2.10:80 --asn-db=/srv/a.tsv`:           true,
		`-listen=192.0.2.10:80 --asn-db /srv/a.tsv -floor=1s`: true,
		`-asn-dbx=1 -xasn-db=1`:                               false,
		``:                                                    false,
	} {
		writeFile(t, f, []byte(head+`LABREA_FLAGS="`+flags+`"`+"\n"))
		if _, err := asnSh(`flag_has "$1" asn-db`, f); (err == nil) != has {
			t.Errorf("%q: flag_has %v, want %v", flags, err == nil, has)
		}
	}
}

// asn_check takes only a whole gzip file. asn_pack puts the table in a package with its time.
// asn_install installs it when it is missing, or newer and different, and keeps the one there
// otherwise. asn_conf adds -asn-db only when labrea.conf has none.
func TestASNScripts(t *testing.T) {
	dir := t.TempDir()
	gz := gzipped(asnFixture)
	good, plain, cut, empty := filepath.Join(dir, "ip2asn-combined.tsv.gz"), filepath.Join(dir, "ip2asn-combined.tsv"),
		filepath.Join(dir, "cut.tsv.gz"), filepath.Join(dir, "empty.tsv.gz")
	writeFile(t, good, gz)
	writeFile(t, plain, []byte(asnFixture))
	writeFile(t, cut, gz[:len(gz)/2])
	writeFile(t, empty, nil)
	if out, err := asnSh(`asn_check "$1"`, good); err != nil {
		t.Fatalf("a good table: %v: %s", err, out)
	}
	for _, bad := range []string{plain, cut, empty, filepath.Join(dir, "missing.tsv.gz")} {
		if out, err := asnSh(`asn_check "$1"`, bad); err == nil || !strings.Contains(out, bad) {
			t.Errorf("%s: %v %q", filepath.Base(bad), err, out)
		}
	}

	t0 := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	if err := os.Chtimes(good, t0, t0); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(dir, "pkg")
	if out, err := asnSh(`asn_pack "$1" "$2"`, good, pkg); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	packed := filepath.Join(pkg, "asn", "ip2asn.tsv.gz")
	same := func(path string, b []byte, at time.Time, mode os.FileMode) {
		t.Helper()
		got, err := os.ReadFile(path)
		fi, _ := os.Stat(path)
		if err != nil || !bytes.Equal(got, b) || !fi.ModTime().Equal(at) || mode != 0 && fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v, same bytes %v, time %v (want %v), mode %v", path, err, bytes.Equal(got, b), fi.ModTime(), at, fi.Mode())
		}
	}
	same(packed, gz, t0, 0)

	dst := filepath.Join(dir, "lib", "ip2asn.tsv.gz")
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	install := func(src, want string) {
		t.Helper()
		if out, err := asnSh(`asn_install "$1" "$2"`, src, dst); err != nil || !strings.Contains(out, want) {
			t.Fatalf("asn_install %s: %v %q, want %q", filepath.Base(src), err, out, want)
		}
	}
	install(packed, ": installed") // none there
	same(dst, gz, t0, 0o644)
	install(packed, ": unchanged")
	newer, older := filepath.Join(dir, "newer.tsv.gz"), filepath.Join(dir, "older.tsv.gz")
	gz2 := gzipped(asnFixture + "203.0.113.0\t203.0.113.255\t64499\tZZ\tEXAMPLE-NET-D\n")
	writeFile(t, newer, gz2)
	writeFile(t, older, gzipped(strings.Replace(asnFixture, "64496", "64511", 1)))
	t1 := t0.Add(30 * 24 * time.Hour)
	os.Chtimes(newer, t1, t1)
	os.Chtimes(older, t0, t0)
	install(newer, ": installed") // a newer download replaces it
	same(dst, gz2, t1, 0o644)
	install(older, ": kept") // an older one does not
	same(dst, gz2, t1, 0o644)
	if _, err := os.Stat(dst + ".new"); !os.IsNotExist(err) {
		t.Errorf("%s.new left: %v", dst, err)
	}

	conf := filepath.Join(dir, "labrea.conf")
	for in, want := range map[string]string{
		`-listen=192.0.2.10:80`:                          `-listen=192.0.2.10:80 -asn-db=/var/lib/labrea/ip2asn.tsv.gz`,
		`-asn-db=/srv/own.tsv -listen=192.0.2.10:80`:     `-asn-db=/srv/own.tsv -listen=192.0.2.10:80`,
		`-listen=192.0.2.10:80 --asn-db /srv/own.tsv.gz`: `-listen=192.0.2.10:80 --asn-db /srv/own.tsv.gz`,
	} {
		writeFile(t, conf, []byte(`LABREA_FLAGS="`+in+`"`+"\n"))
		if out, err := asnSh(`asn_conf "$1" "$asn_dst"`, conf); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if b, _ := os.ReadFile(conf); string(b) != `LABREA_FLAGS="`+want+`"`+"\n" {
			t.Errorf("%s: got %q", in, b)
		}
	}
}

// install.sh checks the package's table before it changes anything, and installs it and sets
// -asn-db after it makes /var/lib/labrea and before it reads labrea.conf. package.sh ships asn.sh,
// and the table only with ASN_DB. ec2.sh makes ASN_DB an absolute path before its cd and checks it.
func TestASNWiring(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	in, pk, ec := read("install.sh"), read("package.sh"), read("ec2.sh")
	for _, c := range []struct {
		name, s string
		wants   []string
	}{
		{"install.sh", in, []string{`. ./asn.sh`, `asn_check "$asn_pkg" && asn_verify ./bin/labrea "$asn_pkg" ||`,
			`asn_install "$asn_pkg" "$asn_dst"`, `asn_conf "$conf" "$asn_dst"`}},
		{"package.sh", pk, []string{`. deploy/asn.sh`, `[ -z "$asn" ] || asn_check "$asn" || exit 1`,
			`cp install.sh flags.sh asn.sh `, `[ -z "$asn" ] || asn_pack "$asn" "$d/$n"`}},
		{"ec2.sh", ec, []string{`export ASN_DB="$PWD/$ASN_DB"`, `asn_check "$ASN_DB" || exit 1`}},
	} {
		for _, w := range c.wants {
			if !strings.Contains(c.s, w) {
				t.Errorf("%s has no %s", c.name, w)
			}
		}
	}
	before := func(name, s, a, b string) {
		t.Helper()
		if i, j := strings.Index(s, a), strings.Index(s, b); i < 0 || j < 0 || i > j {
			t.Errorf("%s: %q is not before %q", name, a, b)
		}
	}
	before("install.sh", in, "asn_verify ./bin/labrea", "useradd")
	before("install.sh", in, "install -d -o labrea -g labrea -m 0700 /var/lib/labrea", "asn_install ")
	before("install.sh", in, `asn_conf "$conf"`, `. "$conf"`)
	before("package.sh", pk, "case ${ASN_DB:-}", `cd "$(dirname "$0")/.."`)
	before("ec2.sh", ec, "case ${ASN_DB:-}", `cd "$(dirname "$0")/.."`)
}

// labrea -identity reads -asn-db, so install.sh's asn_verify checks a table with labrea's own
// parser before it changes anything: it logs "ASN table <path>: <n> ranges" for a good table and
// fails on one it cannot read. Run in a package folder, it writes nothing there.
func TestASNVerifyBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	deploy, _ := os.Getwd()
	pkg := t.TempDir()
	bin := filepath.Join(pkg, "bin", "labrea")
	if err := os.Mkdir(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command(gobin, "build", "-o", bin, "../cmd/labrea").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	for _, d := range []string{"../personas", "../plugins"} {
		if b, err := exec.Command("cp", "-R", d, pkg).CombinedOutput(); err != nil {
			t.Fatalf("cp %s: %v: %s", d, err, b)
		}
	}
	if err := os.Mkdir(filepath.Join(pkg, "asn"), 0o755); err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(pkg, "asn", "ip2asn.tsv.gz")
	verify := func() (string, error) {
		cmd := exec.Command("sh", "-c", `. "$1"/asn.sh && asn_verify ./bin/labrea "$asn_pkg"`, "sh", deploy)
		cmd.Dir = pkg
		b, err := cmd.CombinedOutput()
		return string(b), err
	}

	writeFile(t, table, gzipped(asnFixture))
	if out, err := verify(); err != nil {
		t.Fatalf("a good table: %v: %s", err, out)
	}
	cmd := exec.Command(bin, "-asn-db=asn/ip2asn.tsv.gz", "-identity")
	cmd.Dir = pkg
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil || !regexp.MustCompile(`(?m) ASN table asn/ip2asn\.tsv\.gz: 3 ranges$`).Match(stderr.Bytes()) {
		t.Errorf("-identity with a good table: %v: %s", err, stderr.Bytes())
	}

	writeFile(t, table, gzipped("192.0.2.0\t192.0.2.255\t64496\n"))
	if out, err := verify(); err == nil || !strings.Contains(out, "asn/ip2asn.tsv.gz: line 1") {
		t.Errorf("a table labrea cannot read: %v %q", err, out)
	}
	ents, _ := os.ReadDir(pkg)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != "asn bin personas plugins" {
		t.Errorf("the package folder holds %s after -identity", got)
	}
}

// With LABREA_SEEP=1, install.sh checks the tarpit address before it changes the host, then adds the
// seep listener's flags, a sites file and LABREA_SEEP_KEY, the key only when La Brea has made no
// seep.key (the variable would win and change every site key). ec2.sh opens tcp 9443 to each
// LABREA_SEEP_ADDRS address only and passes LABREA_SEEP=1 on; compose.yaml names the key and the port.
func TestSeepWiring(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	in, ec, co := read("install.sh"), read("ec2.sh"), read("../compose.yaml")
	for _, c := range []struct {
		name, s string
		wants   []string
	}{
		{"install.sh", in, []string{`if ! flag_has "$conf" seep-listen; then`, `flag_set "$conf" seep-listen "$pub:9443"`,
			`sf=/var/lib/labrea/seep-sites`, `flag_set "$conf" seep-sites "$sf"`, `seep_sites_move "$conf" /etc/labrea/seep-sites "$sf"`,
			`[ ! -f "$sf" ] || { chown labrea:labrea "$sf" && chmod 600 "$sf"; }`, `[ -f /var/lib/labrea/seep.key ] || grep -q '^LABREA_SEEP_KEY=' /etc/labrea/secrets.env ||`,
			`LABREA_SEEP_KEY=%s\n`, `>>/etc/labrea/secrets.env`}},
		{"ec2.sh", ec, []string{`for sa in $(echo "${LABREA_SEEP_ADDRS:-}" | tr ',' ' '); do`,
			`\"FromPort\":9443,\"ToPort\":9443,\"IpRanges\":[{\"CidrIp\":\"$sa/32\"}]`, `env="$env LABREA_SEEP=1"`}},
		{"compose.yaml", co, []string{`# - -seep-listen=:9443`, `LABREA_SEEP_KEY: ${LABREA_SEEP_KEY:-}`, `:9443:9443"`}},
	} {
		for _, w := range c.wants {
			if !strings.Contains(c.s, w) {
				t.Errorf("%s has no %s", c.name, w)
			}
		}
	}
	if c, u := strings.Index(in, `LABREA_SEEP=1: $conf has no -listen`), strings.Index(in, "useradd"); c < 0 || c > u {
		t.Error("install.sh checks LABREA_SEEP after it changes the host")
	}
	if strings.Contains(ec, "tcp:9443") || strings.Count(ec, `\"FromPort\":9443`) != 1 {
		t.Error("ec2.sh opens 9443 more widely than to the seep sites")
	}
	// the sites file moves out of /etc (after useradd and the state folder), then goes to the labrea user
	u, m, c := strings.Index(in, "install -d -o labrea -g labrea -m 0700 /var/lib/labrea"), strings.Index(in, `seep_sites_move "$conf"`), strings.Index(in, `chown labrea:labrea "$sf"`)
	if u < 0 || m < u || c < m || strings.Contains(in, `>/etc/labrea/seep-sites`) {
		t.Error("install.sh does not move the sites file as it should")
	}
}

// seep_sites_move (flags.sh) moves an older install's /etc/labrea/seep-sites beside the seed, its
// content kept, and changes -seep-sites; run again, or on a conf that names another file, it changes
// nothing.
func TestSeepSitesMove(t *testing.T) {
	dir := t.TempDir()
	conf, old, nw := filepath.Join(dir, "labrea.conf"), filepath.Join(dir, "etc-seep-sites"), filepath.Join(dir, "lib-seep-sites")
	move := func() string {
		t.Helper()
		b, err := exec.Command("sh", "-c", `. ./flags.sh && seep_sites_move "$1" "$2" "$3"`, "sh", conf, old, nw).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		return string(b)
	}
	const head = "# -seep-sites=OLD in a comment\n"
	text := "# seep sites\nshop@1 quiet 198.51.100.8 shop.example.com\n"
	for _, form := range []string{"-seep-sites=" + old, "-seep-sites " + old, "--seep-sites=" + old} {
		writeFile(t, conf, []byte(head+`LABREA_FLAGS="-listen=192.0.2.10:80 `+form+` -seep-listen=192.0.2.10:9443"`+"\n"))
		writeFile(t, old, []byte(text))
		os.Remove(nw)
		if out := move(); !strings.Contains(out, "moved from "+old) {
			t.Errorf("%s: %s", form, out)
		}
		b, _ := os.ReadFile(conf)
		got, _ := os.ReadFile(nw)
		if _, err := os.Stat(old); err == nil || string(got) != text || strings.Contains(string(b), old) ||
			string(b) != head+`LABREA_FLAGS="-listen=192.0.2.10:80 -seep-listen=192.0.2.10:9443 -seep-sites=`+nw+`"`+"\n" {
			t.Errorf("%s: conf %q, file %q", form, b, got)
		}
		if out := move(); out != "" { // again: nothing to move
			t.Errorf("%s again: %s", form, out)
		}
		if b2, _ := os.ReadFile(conf); string(b2) != string(b) {
			t.Errorf("%s again: conf %q", form, b2)
		}
	}
	// the flag names OLD but the file is gone: the flag still moves, so the service starts with the new path
	writeFile(t, conf, []byte(`LABREA_FLAGS="-seep-sites=`+old+`"`+"\n"))
	move()
	if b, _ := os.ReadFile(conf); string(b) != `LABREA_FLAGS="-seep-sites=`+nw+`"`+"\n" {
		t.Errorf("no old file: %q", b)
	}
	// another file, or a longer path that starts with OLD: not touched
	for _, flags := range []string{"-seep-sites=" + filepath.Join(dir, "mine"), "-seep-sites=" + old + ".bak", "-listen=192.0.2.10:80"} {
		c := `LABREA_FLAGS="` + flags + `"` + "\n"
		writeFile(t, conf, []byte(c))
		writeFile(t, old, []byte(text))
		if out := move(); out != "" {
			t.Errorf("%s: %s", flags, out)
		}
		if b, _ := os.ReadFile(conf); string(b) != c {
			t.Errorf("%s: conf %q", flags, b)
		}
		if _, err := os.Stat(old); err != nil {
			t.Errorf("%s: moved the file", flags)
		}
	}
}

// labrea -seep-kit writes a site's kit beside -seed-file and prints no key. No offline mode makes
// seep.key or the sites file. With -seep-listen, each
// SIGHUP reloads -seep-sites with no restart, and a file that fails the checks keeps the sites in use.
func TestSeepBinary(t *testing.T) {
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
	const key = "seep-binary-test-root-key-0123456789"
	base := []string{"-persona", persona, "-plugins", plugins, "-seed-file", filepath.Join(dir, "deploy_seed"), "-telemetry", os.DevNull}
	run := func(env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, append(base, args...)...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	if out, err := run(nil, "-seep-kit", "acme-www@1", "-seep-endpoint", "192.0.2.10:9443"); err == nil || !strings.Contains(out, "$LABREA_SEEP_KEY") {
		t.Errorf("-seep-kit with no key: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "seep.key")); err == nil {
		t.Error("-seep-kit made seep.key") // run as root, it would leave a key the service cannot read
	}
	// another offline mode with -seep-listen: no sites file, so no sites, and it makes neither file
	if out, err := run(nil, "-seep-listen", "127.0.0.1:9443", "-feed-export", filepath.Join(dir, "feed.json")); err != nil || !strings.Contains(out, "wrote the feed") {
		t.Errorf("-feed-export with -seep-listen: %v %s", err, out)
	}
	for _, f := range []string{"seep.key", "seep-sites"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("-feed-export made %s", f)
		}
	}
	for _, id := range []string{"acme-www@1", "shop@1"} {
		out, err := run([]string{"LABREA_SEEP_KEY=" + key}, "-seep-kit", id, "-seep-endpoint", "192.0.2.10:9443")
		if err != nil || strings.Contains(out, key) || !strings.Contains(out, "wrote seep site "+id) {
			t.Fatalf("-seep-kit %s: %v: %s", id, err, out)
		}
		for _, ext := range []string{".crt", ".key", ".json"} {
			if fi, err := os.Stat(filepath.Join(dir, "seep-"+id+ext)); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("seep-%s%s: %v %v", id, ext, err, fi)
			}
		}
	}

	sites := filepath.Join(dir, "seep-sites")
	writeFile(t, sites, []byte("acme-www@1 quiet 198.51.100.7 acme.example.com\n"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.Command(bin, append(base, "-listen", "127.0.0.1:0", "-seep-listen", addr, "-seep-sites", sites)...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "LABREA_SEEP_KEY="+key)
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
	wait := func(want string) {
		t.Helper()
		end := time.After(2 * time.Minute)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("labrea ended before %q", want)
				}
				if strings.Contains(l, key) {
					t.Fatalf("the log holds the key: %s", l)
				}
				if strings.Contains(l, want) {
					return
				}
			case <-end:
				t.Fatalf("no %q in 2 minutes", want)
			}
		}
	}
	wait("seep listening on " + addr + " for sites acme-www@1")
	for _, c := range []struct{ file, want string }{
		{"acme-www@1 quiet 198.51.100.7 acme.example.com\nshop@1 quiet 198.51.100.8 shop.example.com\n", "seep sites reloaded: acme-www@1, shop@1"},
		{"shop@1 quiet 198.51.100.8 shop.example.com\nnew@1 quiet 198.51.100.9 new.example.com\n", "new@1"}, // no kit
		{"shop@1 quiet 198.51.100.8 shop.example.com\nother@1 quiet 198.51.100.8 other.example.com\n", "overlap"},
		{"shop@1 quiet 198.51.100.8 shop.example.com\n", "seep sites reloaded: shop@1"},
	} {
		writeFile(t, sites, []byte(c.file))
		cmd.Process.Signal(syscall.SIGHUP)
		wait(c.want)
	}
}

// install.sh checks LABREA_OTX_KEY before it changes the host, then puts it in secrets.env in place
// of any there, with printf only: the key is in no command line, and install.sh never prints it.
// compose.yaml names it.
func TestOTXKeyWiring(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	in, co := read("install.sh"), read("../compose.yaml")
	for _, w := range []string{`*[!A-Za-z0-9._-]*) die "LABREA_OTX_KEY: letters`, `printf 'LABREA_OTX_KEY=%s\n' "$LABREA_OTX_KEY" >>/etc/labrea/secrets.env.new`} {
		if !strings.Contains(in, w) {
			t.Errorf("install.sh has no %s", w)
		}
	}
	if !strings.Contains(co, `LABREA_OTX_KEY: ${LABREA_OTX_KEY:-}`) {
		t.Error("compose.yaml does not name LABREA_OTX_KEY")
	}
	if c, u := strings.Index(in, `die "LABREA_OTX_KEY: letters`), strings.Index(in, "useradd"); c < 0 || c > u {
		t.Error("install.sh checks LABREA_OTX_KEY after it changes the host")
	}
	// install.sh's own block, on a copy of secrets.env
	start := strings.Index(in, `if [ -n "${LABREA_OTX_KEY:-}" ]; then # the 0-Day check's key`)
	if start < 0 {
		t.Fatal("install.sh does not write LABREA_OTX_KEY")
	}
	end := strings.Index(in[start:], "\nfi\n")
	f := filepath.Join(t.TempDir(), "secrets.env")
	block := strings.ReplaceAll(in[start:start+end+4], "/etc/labrea/secrets.env", f)
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, c := range [][2]string{
		{"LABREA_ADMIN_TOKEN=x\nLABREA_OTX_KEY=old\nLABREA_LURE_KEY=y\n", "LABREA_ADMIN_TOKEN=x\nLABREA_LURE_KEY=y\nLABREA_OTX_KEY=" + key + "\n"},
		{"LABREA_OTX_KEY=old\n", "LABREA_OTX_KEY=" + key + "\n"}, // grep finds no other line
		{"LABREA_ADMIN_TOKEN=x\n", "LABREA_ADMIN_TOKEN=x\nLABREA_OTX_KEY=" + key + "\n"},
	} {
		os.WriteFile(f, []byte(c[0]), 0o600)
		cmd := exec.Command("sh", "-eu", "-c", block)
		cmd.Env = append(os.Environ(), "LABREA_OTX_KEY="+key)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), key) {
			t.Fatalf("%v: %s", err, out)
		}
		if b, _ := os.ReadFile(f); string(b) != c[1] {
			t.Errorf("secrets.env %q, want %q", b, c[1])
		}
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("secrets.env: %v %v", fi, err)
		}
	}
}
