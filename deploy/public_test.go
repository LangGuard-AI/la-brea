//go:build linux

package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// pubSh runs code with flags.sh and public.sh sourced, args as $1, $2...
func pubSh(code string, args ...string) (string, error) {
	b, err := exec.Command("sh", append([]string{"-c", "set -eu; . ./flags.sh && . ./public.sh && " + code, "sh"}, args...)...).CombinedOutput()
	return string(b), err
}

// a labrea.conf as install.sh wrote it before the public plan, with an ASN table added
const confHead = "# La Brea's flags; -listen=198.51.100.99:80 in a comment stays\n"
const oldFlags = "-listen=192.0.2.10:80 -rdp-listen=192.0.2.10:3389 -enable-plugins=all" +
	" -plugin-listen=rules=192.0.2.10:3000,vite=192.0.2.10:5173,vcenter=192.0.2.10:443 -ssh-listen=192.0.2.10:22" +
	" -dns-listen=192.0.2.10:53 -dns-dc-addr=203.0.113.10 -dns-zone=ad -floor=1s -admin-listen=198.51.100.10:9090" +
	" -seed-file=/var/lib/labrea/deploy_seed -ssh-key=/var/lib/labrea/ssh_host_seed -telemetry-spool=/var/lib/labrea/spool" +
	" -crash-dir=/var/lib/labrea/crashes -asn-db=/var/lib/labrea/ip2asn.tsv.gz"
const keptFlags = "-enable-plugins=all -dns-zone=ad -floor=1s -admin-listen=198.51.100.10:9090" +
	" -seed-file=/var/lib/labrea/deploy_seed -ssh-key=/var/lib/labrea/ssh_host_seed -telemetry-spool=/var/lib/labrea/spool" +
	" -crash-dir=/var/lib/labrea/crashes -asn-db=/var/lib/labrea/ip2asn.tsv.gz"

// A re-plan (public_conf) replaces the listener flags, in each form, with the plan's at the start,
// and keeps every other flag in its order, the comments, and the other listeners an operator wrote.
// public_pub and public_dns read the tarpit address and the DC's public address.
func TestPublicConf(t *testing.T) {
	const plan = "-listen=192.0.2.10:80 -plugin-listen=rules=192.0.2.10:8080,vite=192.0.2.10:3000 -dns-listen=192.0.2.10:53 -dns-dc-addr=203.0.113.10"
	f := filepath.Join(t.TempDir(), "labrea.conf")
	for in, want := range map[string]string{
		oldFlags: plan + " " + keptFlags,
		"--listen 192.0.2.10:80 -floor=1s --rdp-listen=192.0.2.10:3389 -plugin-listen rules=192.0.2.10:3000 -plugin-tls=rules=/c.pem:/k.pem" +
			" -smb-listen=192.0.2.10:445 -k8s-api-listen=192.0.2.10:6443 --dns-dc-addr 203.0.113.10 -ssh-listen=192.0.2.10:22 -admin-listen=198.51.100.10:9090": plan + " -floor=1s -plugin-tls=rules=/c.pem:/k.pem -smb-listen=192.0.2.10:445 -k8s-api-listen=192.0.2.10:6443 -admin-listen=198.51.100.10:9090",
		"-enable-plugins=all -admin-listen=198.51.100.10:9090": plan + " -enable-plugins=all -admin-listen=198.51.100.10:9090",
		"": plan,
	} {
		writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+in+`"`+"\n"))
		for range 2 { // a second re-plan with the same plan changes nothing
			if out, err := pubSh(`public_conf "$1" "$2"`, f, plan); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if b, _ := os.ReadFile(f); string(b) != confHead+`LABREA_FLAGS="`+want+`"`+"\n" {
				t.Errorf("%s:\n got %q\nwant %q", in, b, `LABREA_FLAGS="`+want+`"`)
			}
		}
	}
	writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+oldFlags+`"`+"\n"))
	if out, err := pubSh(`echo "$(public_pub "$1") $(public_dns "$1")"; public_flags "$1"`, f); err != nil || out != "192.0.2.10 203.0.113.10\n"+oldFlags+"\n" {
		t.Errorf("public_pub, public_dns, public_flags: %v %q", err, out)
	}
	writeFile(t, f, []byte(`LABREA_FLAGS="-listen=:80 --dns-dc-addr 203.0.113.11"`+"\n"))
	if out, _ := pubSh(`echo "[$(public_pub "$1")] $(public_dns "$1")"`, f); out != "[] 203.0.113.11\n" {
		t.Errorf("every address: %q", out)
	}
}

// The sensor's public address: public_ipline reads labrea -public-plan's public-ip= line;
// public_ip_keep adds -public-ip when labrea.conf has none and keeps one there; a re-plan whose plan
// has no DNS (no -dns-dc-addr) keeps it.
func TestPublicIPKeep(t *testing.T) {
	for out, want := range map[string]string{
		"flags=-listen=192.0.2.10:80\nservices=site tcp/80\npublic-ip=203.0.113.10\n": "203.0.113.10",
		"flags=-listen=192.0.2.10:80\nservices=site tcp/80\n":                         "",
		"public-ip=203.0.113.10;reboot\n":                                             "",
		"public-ip=2001:db8::10\n":                                                    "2001:db8::10",
	} {
		if got, err := pubSh(`public_ipline "$1"`, out); err != nil || got != want {
			t.Errorf("public_ipline %q: %v %q, want %q", out, err, got, want)
		}
	}
	f := filepath.Join(t.TempDir(), "labrea.conf")
	const plan = "-listen=192.0.2.10:80 -rdp-listen=192.0.2.10:3389" // no DNS
	writeFile(t, f, []byte(confHead+`LABREA_FLAGS="`+oldFlags+`"`+"\n"))
	out, err := pubSh(`public_ip_keep "$1" "$(public_dns "$1")" && public_conf "$1" "$2" && public_ip_keep "$1" 203.0.113.99 && public_flags "$1"`, f, plan)
	if want := plan + " " + keptFlags + " -public-ip=203.0.113.10\n"; err != nil || out != want {
		t.Errorf("upgrade, then a re-plan without DNS: %v\n got %q\nwant %q", err, out, want)
	}
	for _, v := range []string{"", "203.0.113.10;reboot", "$(id)"} {
		writeFile(t, f, []byte(`LABREA_FLAGS="-listen=192.0.2.10:80"`+"\n"))
		if out, err := pubSh(`public_ip_keep "$1" "$2" && public_flags "$1"`, f, v); err != nil || out != "-listen=192.0.2.10:80\n" {
			t.Errorf("public_ip_keep %q: %v %q", v, err, out)
		}
	}
}

// public_plan takes the flags= line of labrea -public-plan, and nothing a listener flag cannot hold.
func TestPublicPlanLine(t *testing.T) {
	for out, want := range map[string]string{
		"flags=-listen=192.0.2.10:80 -rdp-listen=192.0.2.10:3389\nservices=site tcp/80, rdp tcp/3389\n": "-listen=192.0.2.10:80 -rdp-listen=192.0.2.10:3389\n",
		"flags=-listen=[2001:db8::10]:80\n":                    "-listen=[2001:db8::10]:80\n",
		"services=site tcp/80\n":                               "",
		"flags=\n":                                             "",
		"flags=-listen=192.0.2.10:80 -x=$(id)\n":               "",
		"flags=-listen=192.0.2.10:80;reboot\n":                 "",
		"flags=-listen=192.0.2.10:80 -seed-file=/etc/passwd\n": "",
	} {
		got, err := pubSh(`public_plan "$1"`, out)
		if (err == nil) != (want != "") || err == nil && got != want {
			t.Errorf("%q: %v %q, want %q", out, err, got, want)
		}
	}
}

// public_nft drops exactly the ports given, on the tarpit address only, in an input chain that
// accepts everything else. Without Windows-posed ports it has no output hook; with them, an output
// chain only sets the TTL of their replies and accepts everything, so the egress rules stay as they
// are. Each text loads twice in a row (it deletes its own table first), and nft -c checks it where
// nft can run.
func TestPublicNft(t *testing.T) {
	const head = "# Written by install.sh from labrea -public-ports on each run: the public pool's ports this\n" +
		"# deployment does not serve, dropped on the tarpit address 192.0.2.10 only.\n" +
		"table inet labrea_public\ndelete table inet labrea_public\ntable inet labrea_public {\n  chain input {\n" +
		"    type filter hook input priority 0; policy accept;\n"
	out, err := pubSh(`public_nft 192.0.2.10 "22 443 5173" 53`)
	want := head + "    ip daddr 192.0.2.10 tcp dport { 22, 443, 5173 } drop\n    ip daddr 192.0.2.10 udp dport { 53 } drop\n  }\n}\n"
	if err != nil || out != want {
		t.Errorf("%v:\n%s", err, out)
	}
	nftCheck(t, out)
	out, _ = pubSh(`public_nft 2001:db8::10 "8080" ""`)
	if !strings.Contains(out, "    ip6 daddr 2001:db8::10 tcp dport { 8080 } drop\n  }") || strings.Contains(out, "udp") {
		t.Errorf("IPv6, no UDP:\n%s", out)
	}
	nftCheck(t, out)
	out, _ = pubSh(`public_nft 192.0.2.10 "" ""`)
	if strings.Contains(out, " drop\n") || strings.Contains(out, "output") {
		t.Errorf("nothing to drop:\n%s", out)
	}
	nftCheck(t, out)

	// a plan that serves the site (80), RDP (3389) and the DC's DNS (53), which pose as Windows
	// hosts, and SSH (22) and the rules API (8080), which pose as Linux hosts: TTL 128 on the first
	// three only, tcp and udp; the Linux ports keep 64
	out, err = pubSh(`public_nft 192.0.2.10 "443 3000 5173" "" "53 80 3389" 53`)
	want = head + "    ip daddr 192.0.2.10 tcp dport { 443, 3000, 5173 } drop\n  }\n  chain output {\n" +
		"    # the replies from the ports whose listener poses as a Windows host: Windows' TTL, not Linux's 64\n" +
		"    type filter hook output priority mangle; policy accept;\n" +
		"    ip saddr 192.0.2.10 tcp sport { 53, 80, 3389 } ip ttl set 128\n" +
		"    ip saddr 192.0.2.10 udp sport { 53 } ip ttl set 128\n  }\n}\n"
	if err != nil || out != want {
		t.Errorf("Windows and Linux ports: %v\n got %s\nwant %s", err, out, want)
	}
	if strings.Contains(out, " drop;") || strings.Contains(out, "reject") || strings.Count(out, " drop\n") != 1 {
		t.Errorf("the output chain drops:\n%s", out)
	}
	nftCheck(t, out)
	out, _ = pubSh(`public_nft 2001:db8::10 "8080" "" "80 3389" ""`)
	if !strings.Contains(out, "    ip6 saddr 2001:db8::10 tcp sport { 80, 3389 } ip6 hoplimit set 128\n  }\n}\n") ||
		strings.Contains(out, "udp") || strings.Contains(out, "ip ttl") {
		t.Errorf("IPv6, Windows tcp only:\n%s", out)
	}
	nftCheck(t, out)
	out, _ = pubSh(`public_nft 192.0.2.10 "" "" "" 88`)
	if !strings.Contains(out, "    ip saddr 192.0.2.10 udp sport { 88 } ip ttl set 128\n  }\n}\n") || strings.Contains(out, "tcp") {
		t.Errorf("Windows udp only:\n%s", out)
	}
	nftCheck(t, out)
}

// nftCheck validates text with nft -c -f where nft can run: nft needs CAP_NET_ADMIN even to check,
// so a user other than root runs it in a user and network namespace of its own (unshare -rn). It
// checks nothing, and says so, where there is no nft or nft cannot check even a minimal table.
func nftCheck(t *testing.T, text string) {
	t.Helper()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Log("no nft command: the nft text is not checked")
		return
	}
	check := func(text string) (string, error) {
		f := filepath.Join(t.TempDir(), "public.nft")
		writeFile(t, f, []byte(text))
		cmd := exec.Command(nft, "-c", "-f", f)
		if os.Geteuid() != 0 {
			un, err := exec.LookPath("unshare")
			if err != nil {
				return "", err
			}
			cmd = exec.Command(un, "-rn", nft, "-c", "-f", f)
		}
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	if out, err := check("table inet labrea_check {\n}\n"); err != nil {
		t.Logf("nft cannot check here (%v %s): the nft text is not checked", err, out)
		return
	}
	if out, err := check(text + text); err != nil { // the file twice: a start after a start
		t.Errorf("nft -c -f: %v %s\n%s", err, out, text)
	}
}

// install.sh sources public.sh, plans before it writes labrea.conf (as the service's user, once
// /var/lib/labrea exists), re-plans only with LABREA_PUBLIC_REPLAN=1, writes the nft file before it
// loads the firewall, and adds the include to a La Brea firewall from before the plan. The firewall
// includes the file; package.sh ships public.sh; ec2.sh opens the whole pool, tcp 8080 too.
func TestPublicWiring(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	in, nft, pk, ec := read("install.sh"), read("nftables.conf"), read("package.sh"), read("ec2.sh")
	pub, start, unit := read("public.sh"), read("public-start.sh"), read("labrea.service")
	for _, c := range []struct {
		name, s string
		wants   []string
	}{
		{"install.sh", in, []string{`. ./public.sh`, `[ "${LABREA_PUBLIC_REPLAN:-}" = 1 ]`, `public_conf "$conf" "$plan"`,
			`-public-plan -public-addr="$pub" -public-dns="$dns" $pssh $psite`, `LABREA_FLAGS="$plan $f"`,
			`public_write "$conf" "$pub" "$pssh $psite"`, `$LABREA_FLAGS $pssh $psite -identity`,
			`{ echo; sed -n '/^# The public pool/,$p' nftables.conf; } >>"$fw"`,
			`pip=$(public_ipline "$out")`, `[ -z "$pip" ] || f="$f -public-ip=$pip"`, `public_ip_keep "$conf" "$pip"`,
			`pip=${LABREA_DNS_ADDR:-$(public_dns "$conf")}`, ` public.sh public-start.sh /opt/labrea/`}},
		{"public.sh", pub, []string{`-public-ports -public-addr="$2" $3`, `public_file=/etc/labrea/nftables.d/public.nft`,
			`"$(public_port_list "$ports" windows-tcp)" "$(public_port_list "$ports" windows-udp)" >"$public_file.new"`}},
		{"public-start.sh", start, []string{`. ./public.sh`, `public_write "$conf" "$(public_pub "$conf")" "$pssh"`, `nft -f "$public_file"`}},
		{"labrea.service", unit, []string{"\nExecStartPre=+/bin/sh /opt/labrea/public-start.sh\nExecStart="}},
		{"nftables.conf", nft, []string{"\n# The public pool", `include "/etc/labrea/nftables.d/*.nft"`}},
		{"package.sh", pk, []string{`cp install.sh flags.sh asn.sh public.sh public-start.sh `}},
		{"ec2.sh", ec, []string{`tcp:443 tcp:3000 tcp:5173 tcp:8080; do`}},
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
	before("install -d -o labrea -g labrea -m 0700 /var/lib/labrea", "-public-plan -public-addr=")
	before("-public-plan -public-addr=", `cat >"$conf" <<EOF`)
	before(`public_conf "$conf" "$plan"`, `public_write "$conf"`)
	before(`public_write "$conf"`, `nft -f "$fw"`)
	before(`flag_set "$conf" floor`, `public_conf "$conf" "$plan"`)
	before(`pip=${LABREA_DNS_ADDR:-$(public_dns "$conf")}`, `public_conf "$conf" "$plan"`)
	before(`public_conf "$conf" "$plan"`, `public_ip_keep "$conf" "$pip"`)
	// the firewall's tail is what install.sh appends: an unedited older La Brea file then equals it
	if i := strings.Index(nft, "\n# The public pool"); i < 0 || !strings.HasSuffix(nft[:i+1], "}\n\n") {
		t.Error("nftables.conf: the include block does not follow the table after one blank line")
	}
	if strings.Count(nft, "policy drop") != 1 || !strings.Contains(nft, "type filter hook output priority 0; policy drop;") {
		t.Error("nftables.conf: the egress rules changed")
	}
}

// labrea -public-plan makes the seed when it is missing and gives the same plan for the same seed;
// install.sh's functions write it into a labrea.conf; -public-ports and public_nft then drop exactly
// the pool ports the plan leaves unused, and give Windows' TTL to the replies from the planned ports
// that pose as Windows hosts only. With rules on 8080 and Vite on 3000, -dns-records and the
// lure kit name those ports, and -identity tells listener flags that are not the plan.
func TestPublicBinary(t *testing.T) {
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
	run := func(env []string, args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command(bin, append(slices.Clone(base), args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, stderr.String())
		}
		return string(out), stderr.String()
	}

	fresh := filepath.Join(dir, "fresh_seed")
	out1, _ := run(nil, "-seed-file="+fresh, "-public-plan", "-public-addr=192.0.2.10", "-public-ssh", "-public-dns=203.0.113.10")
	if fi, err := os.Stat(fresh); err != nil || fi.Size() != 32 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("seed file: %v %v", err, fi)
	}
	if out2, _ := run(nil, "-seed-file="+fresh, "-public-plan", "-public-addr=192.0.2.10", "-public-ssh", "-public-dns=203.0.113.10"); out2 != out1 {
		t.Errorf("the same seed, two plans:\n%s\n%s", out1, out2)
	}

	seed := filepath.Join(dir, "deploy_seed")
	writeFile(t, seed, []byte("public plan deploy test seed 0001"))
	os.Chmod(seed, 0o600)
	out, _ := run(nil, "-seed-file="+seed, "-public-plan", "-public-addr=192.0.2.10", "-public-ssh", "-public-dns=203.0.113.10")
	plan, err := pubSh(`public_plan "$1"`, out)
	plan = strings.TrimSpace(plan)
	if err != nil || !strings.HasPrefix(plan, "-listen=192.0.2.10:80 ") || !strings.Contains(out, "\nservices=site tcp/80, ") {
		t.Fatalf("plan %v %q from:\n%s", err, plan, out)
	}
	if !strings.HasSuffix(out, "\npublic-ip=203.0.113.10\n") { // with DNS in the plan or not
		t.Errorf("no public-ip line:\n%s", out)
	}
	t.Logf("plan: %s", plan)
	if o, stderr := run(nil, "-seed-file="+seed, "-public-plan", "-public-addr=192.0.2.10", "-public-dns=10.0.1.10"); strings.Contains(o, "-dns-listen") ||
		strings.Contains(o, "-ssh-listen") || strings.Contains(o, "public-ip=") || !strings.Contains(stderr, "DNS listener off: 10.0.1.10") {
		t.Errorf("without SSH, with a private DNS address:\n%s%s", o, stderr)
	}
	// a -plugin-tls service the listener flags do not serve: -public-ports and -identity fail, so
	// install.sh stops before the firewall and the restart
	for _, mode := range [][]string{{"-public-ports", "-public-addr=192.0.2.10"}, {"-identity"}} {
		args := append(slices.Clone(base), "-seed-file="+seed, "-listen=192.0.2.10:80", "-plugin-tls=rules=/c.pem:/k.pem")
		if b, err := exec.Command(bin, append(args, mode...)...).CombinedOutput(); err == nil || !strings.Contains(string(b), "-plugin-tls: rules is not in -plugin-listen") {
			t.Errorf("%v with a stale -plugin-tls: %v %s", mode, err, b)
		}
	}

	conf := filepath.Join(dir, "labrea.conf")
	writeFile(t, conf, []byte(confHead+`LABREA_FLAGS="`+strings.ReplaceAll(oldFlags, "/var/lib/labrea/deploy_seed", seed)+`"`+"\n"))
	if o, err := pubSh(`public_conf "$1" "$2"`, conf, plan); err != nil {
		t.Fatalf("%v: %s", err, o)
	}
	flagsOut, err := pubSh(`public_flags "$1"`, conf)
	if err != nil || !strings.HasPrefix(flagsOut, plan+" -enable-plugins=all ") {
		t.Fatalf("conf flags %v %q", err, flagsOut)
	}
	flags := strings.Fields(flagsOut)
	flags = slices.DeleteFunc(flags, func(f string) bool { return strings.HasPrefix(f, "-asn-db=") }) // no table here
	// install.sh runs -public-ports as root too (LABREA_SITE_TLS=1): it makes no telemetry file
	events := filepath.Join(dir, "events.jsonl")
	ports, _ := run(nil, append(flags, "-public-ports", "-public-addr=192.0.2.10", "-public-ssh", "-telemetry="+events)...)
	if _, err := os.Stat(events); err == nil {
		t.Errorf("-public-ports made the telemetry file %s", events)
	}
	nft, err := pubSh(`public_nft 192.0.2.10 "$(public_port_list "$1" drop-tcp)" "$(public_port_list "$1" drop-udp)"`+
		` "$(public_port_list "$1" windows-tcp)" "$(public_port_list "$1" windows-udp)"`, ports)
	if err != nil {
		t.Fatal(err)
	}
	nftCheck(t, nft)
	// what the plan serves on 192.0.2.10, from its flags
	served := map[int]bool{}
	for _, m := range regexp.MustCompile(`192\.0\.2\.10:(\d+)`).FindAllStringSubmatch(plan, -1) {
		p, _ := strconv.Atoi(m[1])
		served[p] = true
	}
	var wantTCP []string
	for _, p := range []int{22, 53, 80, 443, 3000, 3389, 5173, 8080} {
		if !served[p] {
			wantTCP = append(wantTCP, strconv.Itoa(p))
		}
	}
	tcpRule := "    ip daddr 192.0.2.10 tcp dport { " + strings.Join(wantTCP, ", ") + " } drop\n"
	if len(wantTCP) == 0 {
		tcpRule = ""
	}
	udpRule := "    ip daddr 192.0.2.10 udp dport { 53 } drop\n"
	if served[53] {
		udpRule = ""
	}
	// the site, RDP and the DC's DNS pose as Windows hosts: Windows' TTL on their replies; SSH,
	// vCenter, the rules API and Vite pose as Linux hosts and keep 64
	var wantWin []string
	for _, p := range []int{53, 80, 3389} {
		if served[p] {
			wantWin = append(wantWin, strconv.Itoa(p))
		}
	}
	winRule := "    ip saddr 192.0.2.10 tcp sport { " + strings.Join(wantWin, ", ") + " } ip ttl set 128\n"
	winUDP, wantWinUDP := "", ""
	if served[53] {
		winUDP, wantWinUDP = "    ip saddr 192.0.2.10 udp sport { 53 } ip ttl set 128\n", "53"
	}
	if !strings.Contains(nft, "policy accept;\n"+tcpRule+udpRule+"  }\n  chain output {\n") ||
		!strings.Contains(nft, "priority mangle; policy accept;\n"+winRule+winUDP+"  }\n}\n") ||
		strings.Count(nft, "daddr") != strings.Count(nft, "daddr 192.0.2.10") || strings.Count(nft, "saddr") != strings.Count(nft, "saddr 192.0.2.10") {
		t.Errorf("nft for plan %s, ports\n%s:\n%s", plan, ports, nft)
	}
	if w, _ := pubSh(`echo "$(public_port_list "$1" windows-tcp)/$(public_port_list "$1" windows-udp)"`, ports); w != strings.Join(wantWin, " ")+"/"+wantWinUDP+"\n" {
		t.Errorf("-public-ports' Windows ports %q for plan %s:\n%s", w, plan, ports)
	}
	if served[80] != true || !strings.Contains(ports, "tcp=") {
		t.Errorf("-public-ports: %s", ports)
	}

	// -identity: the plan, and a note when the listener flags are another set
	id, _ := run(nil, append(flags, "-public-ssh", "-identity")...)
	if !strings.Contains(id, "\npublic    ") || !strings.Contains(id, "\n  site     tcp/80 (") || strings.Contains(id, "another set") {
		t.Errorf("-identity with the plan's flags:\n%s", id)
	}
	oldConf := strings.Fields(strings.ReplaceAll(strings.Replace(oldFlags, " -asn-db=/var/lib/labrea/ip2asn.tsv.gz", "", 1), "/var/lib/labrea/deploy_seed", seed))
	if id, _ := run(nil, append(oldConf, "-identity")...); !strings.Contains(id, "the listener flags serve another set") {
		t.Errorf("-identity with the fixed set of before:\n%s", id)
	}

	// rules on 8080 and Vite on 3000: the records and the lure kit name them
	e2e := []string{"-seed-file=" + seed, "-listen=192.0.2.10:80", "-plugin-listen=rules=192.0.2.10:8080,vite=192.0.2.10:3000"}
	z, _ := run(nil, append(e2e, "-dns-records", "-public-ip", "198.51.100.7")...)
	if !strings.Contains(z, "La Brea serves at 198.51.100.7: site tcp/80, vite tcp/3000, rules tcp/8080.") ||
		regexp.MustCompile(`(?m)^\S+ +\d+ +IN  NS `).MatchString(z) {
		t.Errorf("-dns-records:\n%s", z)
	}
	if z, _ := run(nil, append(e2e, "-dns-listen=192.0.2.10:53", "-dns-records", "-public-ip", "198.51.100.7")...); !regexp.MustCompile(`(?m)^\S+ +\d+ +IN  NS `).MatchString(z) {
		t.Errorf("-dns-records with DNS: no delegation:\n%s", z)
	}
	kit := filepath.Join(dir, "kit")
	run([]string{"LABREA_LURE_KEY=0123456789abcdef-lure-key-for-tests"}, append(e2e, "-lure", "shop", "-lure-host", "backoffice.example.net", "-lure-out", kit)...)
	env, _ := os.ReadFile(filepath.Join(kit, "env"))
	if !regexp.MustCompile(`(?m)^[A-Z_]*RULES[A-Z_]*=["']?http://backoffice\.example\.net:8080["']?$`).Match(env) {
		t.Errorf("lure .env:\n%s", env)
	}
}
