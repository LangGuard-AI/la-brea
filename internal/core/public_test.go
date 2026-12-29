package core

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
	"labrea/internal/shell"
)

// publicAllowed is each pool service's ports, as P3-34 lists them.
var publicAllowed = map[string][]int{
	"site": {80}, "rdp": {3389}, "vcenter": {443}, "dns": {53}, "ssh": {22}, "rules": {3000, 8080}, "vite": {5173, 3000},
}

func planKey(i int) [32]byte { return sha256.Sum256([]byte(fmt.Sprintf("public plan test %d", i))) }

func offering(not ...string) func(string) bool {
	return func(n string) bool { return !slices.Contains(not, n) }
}

// 50 seeds: the site always on :80, only pool ports, each service on its own ports only, no shared
// port, at least 2 others on, every optional service on in some seeds and off in others, both ports
// of rules and of Vite, the same plan for the same seed, and DNS and SSH only when on offer.
func TestPublicPlanSeeds(t *testing.T) {
	onIn, offIn := map[string]int{}, map[string]int{}
	ports := map[string]bool{}
	for i := 0; i < 50; i++ {
		k := planKey(i)
		plan := PlanPublic(k, offering())
		if again := PlanPublic(k, offering()); !slices.Equal(plan, again) {
			t.Fatalf("seed %d: %v, then %v", i, plan, again)
		}
		if len(plan) == 0 || plan[0] != (PublicSvc{Name: "site", Port: 80}) {
			t.Fatalf("seed %d: %v: no site on tcp 80 first", i, plan)
		}
		used := map[int]string{}
		on := map[string]bool{}
		for _, v := range plan {
			if !slices.Contains(publicAllowed[v.Name], v.Port) {
				t.Errorf("seed %d: %s on port %d", i, v.Name, v.Port)
			}
			if o, dup := used[v.Port]; dup {
				t.Errorf("seed %d: %s and %s share port %d", i, o, v.Name, v.Port)
			}
			if v.UDP != (v.Name == "dns") {
				t.Errorf("seed %d: %v: UDP only for DNS", i, v)
			}
			used[v.Port], on[v.Name] = v.Name, true
			ports[fmt.Sprintf("%s/%d", v.Name, v.Port)] = true
		}
		if len(plan)-1 < 2 {
			t.Errorf("seed %d: %v: fewer than 2 services besides the site", i, plan)
		}
		for name := range publicAllowed {
			if on[name] {
				onIn[name]++
			} else {
				offIn[name]++
			}
		}
		for _, not := range [][]string{{"ssh"}, {"dns"}, {"ssh", "dns"}} {
			p := PlanPublic(k, offering(not...))
			for _, v := range p {
				if slices.Contains(not, v.Name) {
					t.Errorf("seed %d: %s on without being on offer: %v", i, v.Name, p)
				}
			}
			if len(p)-1 < 2 {
				t.Errorf("seed %d without %v: %v: fewer than 2 besides the site", i, not, p)
			}
		}
		// a service on offer that the plan leaves out changes nothing when it is not on offer
		for name := range publicAllowed {
			if name != "site" && !on[name] {
				if p := PlanPublic(k, offering(name)); !slices.Equal(p, plan) {
					t.Errorf("seed %d: %v with %s on offer, %v without", i, plan, name, p)
				}
			}
		}
	}
	for name := range publicAllowed {
		if name != "site" && (onIn[name] == 0 || offIn[name] == 0) {
			t.Errorf("%s: on in %d seeds, off in %d", name, onIn[name], offIn[name])
		}
	}
	if offIn["site"] != 0 {
		t.Errorf("the site is off in %d seeds", offIn["site"])
	}
	for _, p := range []string{"rules/3000", "rules/8080", "vite/5173", "vite/3000"} {
		if !ports[p] {
			t.Errorf("no seed has %s", p)
		}
	}
	t.Logf("on in 50 seeds: %v", onIn)
}

// With 2 or fewer services on offer besides the site, every one is on.
func TestPublicPlanFewOffered(t *testing.T) {
	for i := 0; i < 20; i++ {
		only := func(names ...string) func(string) bool {
			return func(n string) bool { return n == "site" || slices.Contains(names, n) }
		}
		for _, names := range [][]string{{"rdp", "vite"}, {"rules"}, {}} {
			p := PlanPublic(planKey(i), only(names...))
			if len(p) != 1+len(names) {
				t.Errorf("seed %d, on offer %v: %v", i, names, p)
			}
		}
	}
}

// The plan in each world a seed makes: every pool service is on offer (its host stays in the world,
// P3-33), and each planned service names a host of the world.
func TestPublicPlanHostsInWorld(t *testing.T) {
	defer salt.Set(nil)
	for i := 0; i < 4; i++ {
		salt.Set([]byte(fmt.Sprintf("public-world-%d", i)))
		p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
		if err != nil {
			t.Fatal(err)
		}
		for name := range publicAllowed {
			if h, _ := p.publicHost(name); h == "" {
				t.Errorf("seed %d: %s is not on offer", i, name)
			}
		}
		plan := p.PublicPlan(salt.Key(PublicPlanKey), true, true, false)
		if !slices.Equal(plan, PlanPublic(salt.Key(PublicPlanKey), offering())) {
			t.Errorf("seed %d: the persona's plan %v is not the pool's", i, plan)
		}
		lines := p.PublicPlanLines(plan)
		for j, v := range plan {
			h, port := p.publicHost(v.Name)
			if p.world.Host(h) == nil && p.world.WinHost(h) == nil {
				t.Errorf("seed %d: %s's host %s is not in the world", i, v.Name, h)
			}
			if fwd := fmt.Sprintf("forwarded to %s:%d", h, port); (port != v.Port) != strings.Contains(lines[j], fwd) {
				t.Errorf("seed %d: %q", i, lines[j])
			}
		}
		if h, port := p.publicHost("rules"); !strings.HasSuffix(h, "-rules01") || port != 3000 { // the seed's initials, then -rules01
			t.Errorf("rules on %s:%d, want <initials>-rules01:3000 inside", h, port)
		}
	}
}

// With the site's HTTPS on 443 (-public-site-tls), no seed's plan gives vCenter 443 or any other
// port, and none serves 443 at all; vCenter stays a host of the world. A seed whose plan left vCenter
// out has the same plan with site TLS. Each plan still has at least 2 services besides the site.
func TestPublicPlanSiteTLS(t *testing.T) {
	defer salt.Set(nil)
	salt.Set([]byte("public-site-tls"))
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	vcOn := 0
	for i := 0; i < 50; i++ {
		k := planKey(i)
		plan, tlsPlan := p.PublicPlan(k, true, true, false), p.PublicPlan(k, true, true, true)
		hadVC := slices.ContainsFunc(plan, func(v PublicSvc) bool { return v.Name == "vcenter" })
		if hadVC {
			vcOn++
		} else if !slices.Equal(plan, tlsPlan) {
			t.Errorf("seed %d: no vCenter, yet another plan with site TLS: %v, %v", i, plan, tlsPlan)
		}
		for _, v := range tlsPlan {
			if v.Name == "vcenter" || v.Port == 443 {
				t.Errorf("seed %d: %v in the plan with site TLS: %v", i, v, tlsPlan)
			}
		}
		if len(tlsPlan)-1 < 2 {
			t.Errorf("seed %d: %v: fewer than 2 services besides the site", i, tlsPlan)
		}
	}
	if vcOn == 0 {
		t.Error("vCenter is on in no seed's plan without site TLS: the test proves nothing")
	}
	if h, _ := p.publicHost("vcenter"); h == "" || p.world.Host(h) == nil && p.world.WinHost(h) == nil {
		t.Errorf("vCenter's host %q is not in the world", h)
	}
}

// -tls-listen counts as served: PublicPorts keeps tcp 443 open on its address, Served names it
// site-tls, and the plan's comparison does not count it. On another address, 443 is dropped.
func TestPublicPortsSiteTLS(t *testing.T) {
	plan := []PublicSvc{{Name: "site", Port: 80}, {Name: "rdp", Port: 3389}, {Name: "rules", Port: 3000}}
	lf := PublicListen(plan, "192.0.2.10", "")
	lf.TLSWeb = "192.0.2.10:443"
	served := lf.Served("192.0.2.10")
	if !slices.Contains(served, PublicSvc{Name: SiteTLS, Port: 443}) || PublicDiffers(plan, served) {
		t.Errorf("served %v, plan %v", served, plan)
	}
	tcp, _, dt, _ := PublicPorts(lf, "192.0.2.10", false)
	if PortList(tcp) != "80 443 3000 3389" || PortList(dt) != "53 5173 8080" {
		t.Errorf("tcp %v, drop %v", tcp, dt)
	}
	if got := strings.Join(lf.Args(), " "); strings.Contains(got, "tls") {
		t.Errorf("the plan's flags name the TLS listener: %s", got)
	}
	lf.TLSWeb = ":443" // every address
	if _, _, dt, _ := PublicPorts(lf, "192.0.2.10", false); slices.Contains(dt, 443) {
		t.Errorf("-tls-listen on every address, drop %v", dt)
	}
	lf.TLSWeb = "198.51.100.1:443"
	if _, _, dt, _ := PublicPorts(lf, "192.0.2.10", false); !slices.Contains(dt, 443) {
		t.Errorf("-tls-listen on another address, drop %v", dt)
	}
}

// Two listeners on one address and port fail the start with one error that names both flags; a
// listener on every address takes its port on each one; port 0 takes none.
func TestListenConflict(t *testing.T) {
	plan := PublicListen([]PublicSvc{{Name: "site", Port: 80}, {Name: "vcenter", Port: 443}, {Name: "dns", Port: 53, UDP: true}}, "192.0.2.10", "203.0.113.10")
	if err := plan.Conflict(); err != nil {
		t.Errorf("the plan: %v", err)
	}
	for _, c := range []struct {
		lf   ListenFlags
		want string // "" for no conflict
	}{
		{ListenFlags{Web: "192.0.2.10:80", TLSWeb: "192.0.2.10:443", Plugins: map[string]string{"vcenter": "192.0.2.10:443"}},
			"-tls-listen 192.0.2.10:443 and -plugin-listen vcenter=192.0.2.10:443 take the same port"},
		{ListenFlags{Web: ":8080", TLSWeb: ":443", Plugins: map[string]string{"vcenter": "192.0.2.10:443"}}, "-tls-listen :443 and -plugin-listen vcenter"},
		{ListenFlags{TLSWeb: "[::]:443", Plugins: map[string]string{"vcenter": "192.0.2.10:443"}}, "-tls-listen [::]:443"},
		{ListenFlags{Web: "192.0.2.10:80", Others: map[string]string{"winrm": "[::ffff:192.0.2.10]:80"}}, "-listen 192.0.2.10:80 and -winrm-listen"},
		{ListenFlags{Web: "192.0.2.10:443", TLSWeb: "192.0.2.10:443"}, "-listen 192.0.2.10:443 and -tls-listen 192.0.2.10:443"},
		{ListenFlags{Web: "192.0.2.10:80", TLSWeb: "192.0.2.10:443", Plugins: map[string]string{"vcenter": "198.51.100.1:443"}}, ""},
		{ListenFlags{Web: "127.0.0.1:0", TLSWeb: "127.0.0.1:0"}, ""},
		{ListenFlags{Web: "192.0.2.10:80", TLSWeb: "[2001:db8::10]:80"}, ""},
	} {
		err := c.lf.Conflict()
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.lf, err, c.want)
		}
	}
}

// One wildcard certificate (*.<domain> and <domain>) covers every name the site serves: the bait's
// back-office host and each published name are one label under the company's domain, in each world.
func TestPublicNamesOneLabel(t *testing.T) {
	defer salt.Set(nil)
	for i := 0; i < 4; i++ {
		salt.Set([]byte(fmt.Sprintf("site-names-%d", i)))
		s := load(t)
		dom := strings.ToLower(s.P.world.Domain)
		n := 0
		for _, pn := range s.P.world.DNSConf.Public {
			if !pn.Internal && pn.Name != "@" {
				n++
				if strings.Contains(pn.Name, ".") {
					t.Errorf("seed %d: %s.%s is more than one label under the domain", i, pn.Name, dom)
				}
			}
		}
		if label, ok := strings.CutSuffix(s.seepHost(), "."+dom); !ok || label == "" || strings.Contains(label, ".") {
			t.Errorf("seed %d: the back-office host %s is not one label under %s", i, s.seepHost(), dom)
		}
		if n < 3 {
			t.Errorf("seed %d: %d published names", i, n)
		}
	}
}

// A persona without the services' plug-ins offers none of them.
func TestPublicPlanOffers(t *testing.T) {
	persona, plugins := personaWith(t)
	b, _ := os.ReadFile(persona)
	if s := strings.Replace(string(b), " vcenter-vmdir,", "", 1); s == string(b) {
		t.Fatal("the shipped persona no longer lists vcenter-vmdir")
	} else {
		os.WriteFile(persona, []byte(s), 0o644)
	}
	p, err := LoadPersona(persona, plugins)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := p.publicHost("vcenter"); h != "" {
		t.Errorf("vcenter on offer on %s without its plug-in", h)
	}
	for _, v := range p.PublicPlan(planKey(1), false, false, false) {
		if v.Name == "vcenter" || v.Name == "ssh" || v.Name == "dns" {
			t.Errorf("%v in the plan", v)
		}
	}
}

// The plan as flags, what they serve on the tarpit address, and the pool ports they leave unused.
func TestPublicListenAndPorts(t *testing.T) {
	plan := []PublicSvc{{Name: "site", Port: 80}, {Name: "rdp", Port: 3389}, {Name: "dns", Port: 53, UDP: true},
		{Name: "rules", Port: 8080}, {Name: "vite", Port: 3000}}
	lf := PublicListen(plan, "192.0.2.10", "203.0.113.10")
	want := "-listen=192.0.2.10:80 -rdp-listen=192.0.2.10:3389 -plugin-listen=rules=192.0.2.10:8080,vite=192.0.2.10:3000 -dns-listen=192.0.2.10:53 -dns-dc-addr=203.0.113.10"
	if got := strings.Join(lf.Args(), " "); got != want {
		t.Errorf("flags\n got %s\nwant %s", got, want)
	}
	if served := lf.Served("192.0.2.10"); PublicDiffers(plan, served) {
		t.Errorf("served %v, plan %v", served, plan)
	}
	tcp, udp, dt, du := PublicPorts(lf, "192.0.2.10", false)
	if PortList(tcp) != "53 80 3000 3389 8080" || PortList(udp) != "53" || PortList(dt) != "443 5173" || len(du) != 0 {
		t.Errorf("tcp %v udp %v drop %v %v", tcp, udp, dt, du)
	}
	if _, _, dt, _ := PublicPorts(lf, "192.0.2.10", true); PortList(dt) != "22 443 5173" {
		t.Errorf("with SSH on offer, drop %v", dt)
	}
	// other addresses, every address, and the other listeners
	lf = ListenFlags{Web: ":80", RDP: "198.51.100.1:3389", Plugins: map[string]string{"vcenter": "192.0.2.10:443"},
		Others: map[string]string{"smb": "192.0.2.10:445", "kerberos": "192.0.2.10:88"}}
	tcp, udp, dt, du = PublicPorts(lf, "192.0.2.10", false)
	if PortList(tcp) != "80 88 443 445" || PortList(udp) != "88" || PortList(dt) != "53 3000 3389 5173 8080" || PortList(du) != "53" {
		t.Errorf("tcp %v udp %v drop %v %v", tcp, udp, dt, du)
	}
	if _, _, dt, _ := PublicPorts(ListenFlags{Web: "192.0.2.10:80", SSH: "192.0.2.10:22"}, "192.0.2.10", false); slices.Contains(dt, 22) {
		t.Errorf("SSH served, drop %v", dt)
	}
	for addr, ok := range map[string]bool{"203.0.113.10": true, "2001:db8::1": true, "10.0.1.10": false, "172.16.0.1": false,
		"192.168.1.1": false, "100.64.0.1": false, "127.0.0.1": false, "fd00::1": false, "": false, "dc.example.com": false} {
		if PublicDNSOK(addr) != ok {
			t.Errorf("PublicDNSOK(%q) = %v", addr, !ok)
		}
	}
}

// The served ports whose listener poses as a Windows host of the world (install.sh gives their
// replies TTL 128): the site over HTTP and HTTPS and RDP, DNS, SMB, Kerberos (tcp and udp), LDAP, the
// global catalog, WinRM and a plug-in service on a Windows host; not SSH, the plug-ins on Linux hosts
// (vCenter, its VAMI, the rules API, Vite), the Kubernetes API or kubelet, and nothing on another
// address.
func TestPublicWindows(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	// a plug-in service on the web server, as a mail front would be
	p.plugins = append(p.plugins, &Plugin{Name: "test-owa", Services: []*Service{{Name: "owa", Host: p.world.Web.Host, Ports: []int{443}}}})
	lf := ListenFlags{Web: "192.0.2.10:80", TLSWeb: "192.0.2.10:4443", RDP: "192.0.2.10:3389", SSH: "192.0.2.10:22", DNS: "192.0.2.10:53",
		Plugins: map[string]string{"vcenter": "192.0.2.10:443", "vcenter-vami": "192.0.2.10:5480", "rules": "192.0.2.10:8080",
			"vite": "192.0.2.10:3000", "owa": "192.0.2.10:8443"},
		Others: map[string]string{"smb": "192.0.2.10:445", "kerberos": "192.0.2.10:88", "ldap": "192.0.2.10:389", "gc": "192.0.2.10:3268",
			"winrm": "192.0.2.10:5985", "k8s-api": "192.0.2.10:6443", "kubelet": "192.0.2.10:10250"}}
	tcp, udp := p.PublicWindows(lf, "192.0.2.10")
	if PortList(tcp) != "53 80 88 389 445 3268 3389 4443 5985 8443" || PortList(udp) != "53 88" {
		t.Errorf("Windows: tcp %v, udp %v", tcp, udp)
	}
	if tcp, udp := p.PublicWindows(lf, "198.51.100.1"); len(tcp)+len(udp) != 0 {
		t.Errorf("another address: tcp %v, udp %v", tcp, udp)
	}
	// the plan's flags: the site, RDP and DNS only
	plan := []PublicSvc{{Name: "site", Port: 80}, {Name: "rdp", Port: 3389}, {Name: "vcenter", Port: 443}, {Name: "dns", Port: 53, UDP: true},
		{Name: "ssh", Port: 22}, {Name: "rules", Port: 8080}, {Name: "vite", Port: 3000}}
	if tcp, udp := p.PublicWindows(PublicListen(plan, "2001:db8::10", "203.0.113.10"), "2001:db8::10"); PortList(tcp) != "53 80 3389" || PortList(udp) != "53" {
		t.Errorf("the plan: Windows tcp %v, udp %v", tcp, udp)
	}
}

// End to end, rules on 8080 and Vite on 3000: the lure kit's .env, the Vite client code and the
// records to publish name the planned ports; inside, the services keep their own ports.
func TestPublicPortsNamed(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	listen := map[string]string{"rules": "192.0.2.10:8080", "vite": "192.0.2.10:3000"}

	urls, err := LureURLs(listen, nil, "backoffice.example.net")
	if err != nil {
		t.Fatal(err)
	}
	k, err := s.P.Lure(testLureKey, "shop", "backoffice.example.net", "", "", urls)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteLureKit(dir, k); err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "env"))
	if !strings.Contains(string(env), `_RULES_API_URL="http://backoffice.example.net:8080"`) &&
		!strings.Contains(string(env), "_RULES_API_URL=http://backoffice.example.net:8080\n") {
		t.Errorf("lure .env:\n%s", env)
	}

	if err := s.P.SetPublicPorts(listen); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServePlugin("vite", ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	c.Write([]byte("GET /@vite/client HTTP/1.1\r\nHost: 192.0.2.10:3000\r\nAccept: */*\r\nConnection: close\r\n\r\n"))
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	code := string(b)
	if res.StatusCode != 200 || !strings.Contains(code, "const hmrPort = 3000;") || strings.Contains(code, viteHMRPort) ||
		!strings.Contains(code, `const serverHost = "localhost:5173/";`) || res.ContentLength != int64(len(b)) {
		t.Errorf("Vite client: %s, %d bytes (Content-Length %d)\n%.300s", res.Status, len(b), res.ContentLength, code)
	}
	if h := s.P.world.Host("bwp-fe-dev01"); h == nil || !slices.ContainsFunc(h.Listen, func(l shell.Sock) bool { return strings.HasSuffix(l.Local, ":5173") }) {
		t.Error("bwp-fe-dev01 does not listen on 5173 inside")
	}
	if h := s.P.world.Host("bwp-rules01"); h == nil || !slices.ContainsFunc(h.Listen, func(l shell.Sock) bool { return strings.HasSuffix(l.Local, ":3000") }) {
		t.Error("bwp-rules01 does not listen on 3000 inside")
	}

	lf := ListenFlags{Web: "192.0.2.10:80", Plugins: listen}
	z := s.P.PublicZoneFor("198.51.100.7", lf.Served("192.0.2.10"))
	ns, mx := regexp.MustCompile(`(?m)^\S+ +\d+ +IN  NS `), regexp.MustCompile(`(?m)^\S+ +\d+ +IN  MX `)
	if !strings.Contains(z, "site tcp/80, vite tcp/3000, rules tcp/8080") || ns.MatchString(z) ||
		!strings.Contains(z, "the AD zone is not delegated") || !mx.MatchString(z) {
		t.Errorf("records without DNS:\n%s", z)
	}
	lf.DNS = "192.0.2.10:53"
	if z := s.P.PublicZoneFor("198.51.100.7", lf.Served("192.0.2.10")); !ns.MatchString(z) || !strings.Contains(z, "dns tcp+udp/53") {
		t.Errorf("records with DNS:\n%s", z)
	}
}

// The Vite client keeps hmrPort null when the public port is the dev server's own.
func TestViteClientPortOwn(t *testing.T) {
	s := load(t)
	if err := s.P.SetPublicPorts(map[string]string{"vite": "192.0.2.10:5173", "rules": "192.0.2.10:3000"}); err != nil {
		t.Fatal(err)
	}
	for _, pl := range s.P.plugins {
		for _, sv := range pl.Services {
			if m := sv.module("vite"); m != nil {
				if !strings.Contains(string(m.Respond.Vite.site["/@vite/client"].Body), viteHMRPort) {
					t.Error("hmrPort changed on the dev server's own port")
				}
			}
		}
	}
	if err := s.P.SetPublicPorts(map[string]string{"vite": "no-port"}); err == nil {
		t.Error("an address without a port taken")
	}
}
