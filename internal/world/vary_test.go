package world

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/dnsz"
	"labrea/internal/k8s"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"

	"gopkg.in/yaml.v3"
)

const varyPersona = "../../personas/brindlewood/world.yaml"

func loadSeed(t *testing.T, seed string) *World {
	t.Helper()
	salt.Set([]byte(seed))
	if seed == "" {
		salt.Set(nil)
	}
	w, err := Load(varyPersona)
	if err != nil {
		t.Fatalf("seed %q: %v", seed, err)
	}
	return w
}

// hostSet is a world's hosts with what each runs and listens on, for comparing two loads.
func hostSet(w *World) string {
	var b strings.Builder
	for _, h := range w.WinHosts {
		y, _ := yaml.Marshal(struct {
			P []winshell.Proc
			L []winshell.Sock
			S []winshell.Service
		}{h.Procs, h.Listen, h.Services})
		fmt.Fprintf(&b, "%s\n%s", h.Hostname, y)
	}
	for _, h := range w.Hosts {
		y, _ := yaml.Marshal(struct {
			P []shell.Proc
			L []shell.Sock
			U []shell.User
		}{h.Procs, h.Listen, h.Users})
		fmt.Fprintf(&b, "%s\n%s", h.Hostname, y)
	}
	if w.Cluster != nil {
		for _, p := range w.Cluster.Pods {
			fmt.Fprintf(&b, "pod %s %s\n", p.Name, p.IP)
		}
	}
	return b.String()
}

// Without a seed the markers are taken out and the world is the file as written: the same as
// the file with no markers at all, every optional host and service in it.
func TestVaryNoSeed(t *testing.T) {
	defer salt.Set(nil)
	salt.Set(nil)
	c, err := LoadChoices("../../personas/brindlewood", RootOpts())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(varyPersona)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Expand(varyPersona, raw)
	if err != nil {
		t.Fatal(err)
	}
	plain := regexp.MustCompile(`, optional: \d+(, owns: \[[^\]]*\])?|(?m)^ +optional: \d+\n`).ReplaceAll(b, nil)
	if bytes.Equal(plain, b) || bytes.Contains(plain, []byte("owns:")) {
		t.Fatal("the persona has no optional markers to take out")
	}
	marked, err := Parse(varyPersona, b)
	if err != nil {
		t.Fatal(err)
	}
	bare, err := Parse(varyPersona, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hostSet(marked), hostSet(bare); got != want {
		t.Errorf("the markers changed a world without a seed")
	}
	if marked.Host("bwp-mon01") == nil || marked.Chosen != nil || len(marked.marks) == 0 {
		t.Errorf("optional host missing, or a report without a seed: %v", marked.Chosen)
	}
	for i, k := range marked.maze.kinds {
		if !bytes.Equal(k.overlay, bare.maze.kinds[i].overlay) || !bytes.Equal(k.raw, bare.maze.kinds[i].raw) {
			t.Errorf("maze kind %s: the markers changed its host", k.prefix)
		}
	}
	for _, k := range marked.maze.kinds {
		if k.role != "sql" {
			continue
		}
		h := marked.MazeHost(marked.mazeNamed(k.prefix, 2))
		if h == nil || !slices.ContainsFunc(h.Procs, func(p winshell.Proc) bool { return p.Name == "sqlwriter.exe" }) || len(h.Services) != 3 {
			t.Errorf("a SQL copy without a seed lost an optional service: %+v", h)
		}
	}
}

// Bad markers fail the load.
func TestVaryBadMarkers(t *testing.T) {
	for _, bad := range []string{"optional: 0", "optional: 100", "optional: often"} {
		_, _, err := takeMarks([]byte("hosts:\n  - hostname: a\n    " + bad + "\n"))
		if err == nil {
			t.Errorf("%s: loaded", bad)
		}
	}
	if _, _, err := takeMarks([]byte("hosts:\n  - hostname: a\n    procs:\n      - {pid: 1, owns: [/x]}\n")); err == nil {
		t.Error("owns without optional: loaded")
	}
	b, m, err := takeMarks([]byte("hosts:\n  - hostname: A\n    optional: 40\n    procs:\n      - {pid: 1, cmd: x, optional: 20, owns: [/etc/x]}\n"))
	if err != nil || m["a"] == nil || m["a"].chance != 40 || m["a"].procs[0].chance != 20 || m["a"].procs[0].owns[0] != "/etc/x" || bytes.Contains(b, []byte("optional")) {
		t.Errorf("%v %+v\n%s", err, m["a"], b)
	}
}

// The same seed gives the same world twice; two seeds give two different ones.
func TestVarySeeds(t *testing.T) {
	defer salt.Set(nil)
	a1, a2, b := loadSeed(t, "vary-seed-one-0123456789"), loadSeed(t, "vary-seed-one-0123456789"), loadSeed(t, "vary-seed-two-0123456789")
	if hostSet(a1) != hostSet(a2) || !slices.Equal(a1.Chosen, a2.Chosen) {
		t.Errorf("one seed, two worlds:\n%v\n%v", a1.Chosen, a2.Chosen)
	}
	if hostSet(a1) == hostSet(b) || slices.Equal(a1.Chosen, b.Chosen) {
		t.Errorf("two seeds, one world:\n%v", a1.Chosen)
	}
	if len(a1.Chosen) == 0 {
		t.Error("no report for labrea -identity")
	}
}

func aRecord(v *dnsz.View, name string) bool {
	for _, z := range v.Zones {
		for _, rr := range z.RRs {
			if rr.Type == dnsz.A && strings.HasPrefix(strings.ToLower(rr.Name), strings.ToLower(name)+".") {
				return true
			}
		}
	}
	return false
}

// Every view of a host agrees on what the seed chose: ps, ss, systemctl on Linux; tasklist,
// netstat, sc and net start on Windows; /etc/hosts, peers and DNS for the hosts; and no kept text
// names a host or a service the seed left out.
func TestVaryConsistent(t *testing.T) {
	defer salt.Set(nil)
	sawDrop, sawExtra := false, false
	for i := range 12 {
		w := loadSeed(t, fmt.Sprintf("vary-consistent-%02d-0123456789", i))
		dns := w.DNS()
		for _, n := range w.dropped {
			sawDrop = true
			if w.Host(n) != nil || w.WinHost(n) != nil || aRecord(dns, n) {
				t.Errorf("seed %d: %s left out but still a host or in DNS", i, n)
			}
		}
		for _, h := range w.WinHosts {
			if !aRecord(dns, h.Hostname) {
				t.Errorf("seed %d: %s not in DNS", i, h.Hostname)
			}
			pids := map[int]bool{}
			for _, p := range h.Procs {
				pids[p.PID] = true
			}
			for _, l := range h.Listen {
				if !pids[l.PID] {
					t.Errorf("seed %d: %s listens on %s for no process (%d)", i, h.Hostname, l.Local, l.PID)
				}
			}
			ps, net, sc := winshell.Run(h.Clone(), "tasklist", nil).Stdout, winshell.Run(h.Clone(), "netstat -ano", nil).Stdout, winshell.Run(h.Clone(), "net start", nil).Stdout
			for _, v := range h.Services {
				if !pids[v.PID] || !strings.Contains(sc, "   "+v.Display+"\r\n") {
					t.Errorf("seed %d: %s: service %s has no process or is not started", i, h.Hostname, v.Name)
				}
			}
			for _, l := range h.Listen {
				if !strings.Contains(net, l.Local) {
					t.Errorf("seed %d: %s: netstat lacks %s", i, h.Hostname, l.Local)
				}
			}
			v := w.varied[strings.ToLower(h.Hostname)]
			for _, e := range v.extras {
				sawExtra = true
				x := winPool[slices.IndexFunc(winPool, func(p winExtra) bool { return strings.HasPrefix(e, p.name) })]
				if !strings.Contains(ps, x.images[0]) || !slices.ContainsFunc(h.Services, func(s winshell.Service) bool { return s.Name == x.svc[0] }) {
					t.Errorf("seed %d: %s: extra %s not in tasklist or services", i, h.Hostname, e)
				}
			}
			for _, n := range w.dropped {
				if _, ok := h.Peers[n]; ok {
					t.Errorf("seed %d: %s still has %s as a peer", i, h.Hostname, n)
				}
			}
			checkText(t, i, h.Hostname, h.Files, w.dropped, v.gone)
		}
		for _, h := range w.Hosts {
			if w.varied[strings.ToLower(h.Hostname)] == nil {
				continue // a container or a plug-in's host: not varied
			}
			pids := map[int]bool{}
			for _, p := range h.Procs {
				pids[p.PID] = true
			}
			for _, l := range h.Listen {
				if !pids[l.PID] {
					t.Errorf("seed %d: %s listens on %s for no process (%d)", i, h.Hostname, l.Local, l.PID)
				}
			}
			ps, ss := shell.Run(h.Clone(), "ps auxww", "").Stdout, shell.Run(h.Clone(), "ss -tulnp", "").Stdout
			units, hosts := shell.Run(h.Clone(), "systemctl list-units --type=service --no-pager", "").Stdout, shell.Run(h.Clone(), "cat /etc/hosts", "").Stdout
			for _, l := range h.Listen {
				if !strings.Contains(ss, l.Local[strings.LastIndexByte(l.Local, ':'):]) {
					t.Errorf("seed %d: %s: ss lacks %s", i, h.Hostname, l.Local)
				}
			}
			v := w.varied[strings.ToLower(h.Hostname)]
			for _, e := range v.extras {
				sawExtra = true
				x := linPool[slices.IndexFunc(linPool, func(p linExtra) bool { return strings.HasPrefix(e, p.name) })]
				for _, p := range x.procs {
					if !strings.Contains(ps, p.cmd) {
						t.Errorf("seed %d: %s: extra %s: ps lacks %q", i, h.Hostname, e, p.cmd)
					}
				}
				if unit := strings.Fields(e)[0] + ".service"; !strings.Contains(units, unit) {
					t.Errorf("seed %d: %s: systemctl lacks %s:\n%s", i, h.Hostname, unit, units)
				}
			}
			for _, g := range v.gone {
				if strings.Contains(ps, g) || strings.Contains(units, g+".service") {
					t.Errorf("seed %d: %s: %s left out but still runs", i, h.Hostname, g)
				}
			}
			for _, o := range w.dropped {
				if _, ok := h.Peers[o]; ok || named(strings.ToLower(hosts), o) {
					t.Errorf("seed %d: %s's peers or /etc/hosts name %s, left out", i, h.Hostname, o)
				}
			}
			for _, o := range w.Hosts {
				if w.varied[strings.ToLower(o.Hostname)] != nil && o != h && h.Peers[o.Hostname] != o.Addr {
					t.Errorf("seed %d: %s lacks peer %s", i, h.Hostname, o.Hostname)
				}
			}
			text := map[string]string{}
			for p, d := range h.Files {
				text[p] = d
			}
			for k, e := range h.Env {
				text["env "+k] = e
			}
			checkText(t, i, h.Hostname, text, w.dropped, v.gone)
		}
	}
	if !sawDrop || !sawExtra {
		t.Errorf("twelve seeds never left a host out (%v) or never added a service (%v)", sawDrop, sawExtra)
	}
}

// checkText fails if a kept host's text names a host or a service of its own the seed left out.
func checkText(t *testing.T, seed int, host string, files map[string]string, dropped, gone []string) {
	t.Helper()
	for p, d := range files {
		l := strings.ToLower(d)
		for _, n := range slices.Concat(dropped, gone) {
			if named(l, n) {
				t.Errorf("seed %d: %s: %s names %s, which the seed left out", seed, host, p, n)
			}
		}
	}
}

// Fifty seeds: the persona always loads, keeps every core host, and the counts of hosts and
// services vary; the maze's copies roll their own optional services and extras.
func TestVaryBrindlewood50(t *testing.T) {
	defer salt.Set(nil)
	base := loadSeed(t, "")
	pods := map[string]string{} // a pod's container host -> its app: the seed draws the name
	if c := base.Cluster; c != nil {
		for _, p := range c.Pods {
			if p.Host != "" {
				pods[p.Host] = p.Labels["app"]
			}
		}
	}
	var core []string
	for _, h := range base.Hosts {
		if m := base.marks[strings.ToLower(h.Hostname)]; (m == nil || m.chance == 0) && pods[h.Hostname] == "" {
			core = append(core, h.Hostname)
		}
	}
	for _, h := range base.WinHosts {
		if m := base.marks[strings.ToLower(h.Hostname)]; m == nil || m.chance == 0 {
			core = append(core, h.Hostname)
		}
	}
	hosts, services := map[int]bool{}, map[int]bool{}
	sqlWriter, sqlCopies, mazeExtras := 0, 0, 0
	for i := range 50 {
		w := loadSeed(t, fmt.Sprintf("vary-fifty-%02d-0123456789", i))
		for _, n := range core {
			if w.Host(n) == nil && w.WinHost(n) == nil { // world.Load expands choices but renames nothing
				t.Errorf("seed %d: core host %s missing", i, n)
			}
		}
		for _, app := range pods {
			if !slices.ContainsFunc(w.Cluster.Pods, func(p k8s.Pod) bool {
				return p.Labels["app"] == app && p.Host == p.Name && w.Host(p.Host) != nil
			}) {
				t.Errorf("seed %d: no %s pod with its container host", i, app)
			}
		}
		hosts[len(w.Hosts)+len(w.WinHosts)] = true
		n := len(w.pods)
		for _, v := range w.varied {
			n += len(v.services) + len(v.extras)
		}
		services[n] = true
		if i%10 == 0 {
			for _, k := range w.maze.kinds {
				if k.role != "sql" {
					continue
				}
				for c := 2; c < 8; c++ {
					h := w.MazeHost(w.mazeNamed(k.prefix, c))
					if h == nil {
						t.Fatalf("seed %d: no SQL copy %d", i, c)
					}
					sqlCopies++
					has := slices.ContainsFunc(h.Procs, func(p winshell.Proc) bool { return p.Name == "sqlwriter.exe" })
					if has {
						sqlWriter++
					}
					if has != slices.ContainsFunc(h.Services, func(s winshell.Service) bool { return s.Name == "SQLWriter" }) {
						t.Errorf("seed %d: %s: sqlwriter.exe and its service disagree", i, h.Hostname)
					}
					if slices.ContainsFunc(h.Services, func(s winshell.Service) bool {
						return slices.ContainsFunc(winPool, func(p winExtra) bool { return p.svc[0] == s.Name })
					}) {
						mazeExtras++
					}
				}
			}
		}
	}
	if len(hosts) < 2 || len(services) < 3 {
		t.Errorf("fifty seeds, %d host counts and %d service counts", len(hosts), len(services))
	}
	if sqlWriter == 0 || sqlWriter == sqlCopies || mazeExtras == 0 {
		t.Errorf("maze SQL copies: sqlwriter on %d of %d, %d with extras", sqlWriter, sqlCopies, mazeExtras)
	}
}

// varyFixture are hosts added to the persona for the keep-if-named test. Every optional host and
// service has a 1 per cent chance, so the seed alone almost never keeps one: what stays, stays
// because a kept text names it.
const varyFixture = `
hosts:
  - hostname: vary-core01
    addr: 10.20.3.51
    procs:
      - {pid: 900, ppid: 1, user: root, cmd: /usr/sbin/varyd-named, optional: 1}
      - {pid: 910, ppid: 1, user: root, cmd: /usr/sbin/varyd-owned -c /etc/varyd-owned.conf, optional: 1, owns: [/etc/varyd-owned.conf]}
      - {pid: 911, ppid: 910, user: root, cmd: "varyd-owned: worker"}
      - {pid: 920, ppid: 1, user: root, cmd: /usr/sbin/varyd-lone, optional: 1}
      - {pid: 930, ppid: 1, user: root, cmd: /usr/sbin/varyd-scraped, optional: 1}
      - {pid: 940, ppid: 1, user: root, cmd: /usr/sbin/varyd-byaddr, optional: 1}
    listen:
      - {proto: tcp, local: "0.0.0.0:9551", pid: 900, prog: varyd-named}
      - {proto: tcp, local: "0.0.0.0:9552", pid: 910, prog: varyd-owned}
      - {proto: tcp, local: "0.0.0.0:9553", pid: 920, prog: varyd-lone}
      - {proto: tcp, local: "0.0.0.0:9554", pid: 930, prog: varyd-scraped}
      - {proto: tcp, local: "0.0.0.0:9555", pid: 940, prog: varyd-byaddr}
    files:
      /etc/cron.d/varyd: "*/5 * * * * root /usr/sbin/varyd-named --check\n"
      /etc/varyd-owned.conf: "# varyd-owned\nlisten 9552\n"
      /etc/vary/notes.txt: "Copies go to vary-byname and to 10.20.3.53. Runbook: vary-chain-a. Old jobs: VARY-WNAMED.\n"
  - hostname: vary-core02
    addr: 10.20.3.52
    files:
      /etc/prometheus/targets.yml: "- targets: ['vary-core01:9554', '10.20.3.51:9555', 'vary-wcore01:9574']\n"
  - {hostname: vary-byaddr, addr: 10.20.3.53, optional: 1}
  - {hostname: vary-byname, addr: 10.20.3.54, optional: 1}
  - {hostname: vary-chain-a, addr: 10.20.3.55, optional: 1, files: {/root/runbook.txt: "Restore vary-chain-b first.\n"}}
  - {hostname: vary-chain-b, addr: 10.20.3.56, optional: 1}
  - {hostname: vary-crumb, addr: 10.20.3.57, optional: 1}
  - {hostname: vary-crumbed, addr: 10.20.3.58, optional: 1}
  - {hostname: vary-lone, addr: 10.20.3.59, optional: 1}
  - {hostname: vary-cycle-a, addr: 10.20.3.60, optional: 1, files: {/etc/peer: "vary-cycle-b\n"}}
  - {hostname: vary-cycle-b, addr: 10.20.3.61, optional: 1, files: {/etc/peer: "vary-cycle-a\n"}}
windows_hosts:
  - hostname: VARY-WCORE01
    addr: 10.20.1.51
    prefix: 24
    gateway: 10.20.1.1
    dns: [10.20.1.10]
    domain: BWPAY
    dns_domain: corp.brindlewoodpay.example
    os: windows-server-2019
    install_date: "2024-01-15"
    users: [{name: 'nt authority\system', sid: S-1-5-18}]
    local_users: [Administrator, Guest]
    admins: [Administrator]
    procs:
      - {pid: 7100, name: VaryNamed.exe, user: 'NT AUTHORITY\SYSTEM', session: 0, mem_k: 5120, optional: 1}
      - {pid: 7104, name: VaryOwned.exe, user: 'NT AUTHORITY\SYSTEM', session: 0, mem_k: 5120, optional: 1, owns: ['C:\ProgramData\VaryOwned\owned.ini']}
      - {pid: 7108, name: vagent.exe, user: 'NT AUTHORITY\SYSTEM', session: 0, mem_k: 5120, optional: 1}
      - {pid: 7112, name: vlone.exe, user: 'NT AUTHORITY\SYSTEM', session: 0, mem_k: 5120, optional: 1}
      - {pid: 7116, name: vscraped.exe, user: 'NT AUTHORITY\SYSTEM', session: 0, mem_k: 5120, optional: 1}
    listen:
      - {proto: TCP, local: "0.0.0.0:9571", pid: 7100}
      - {proto: TCP, local: "0.0.0.0:9572", pid: 7104}
      - {proto: TCP, local: "0.0.0.0:9573", pid: 7112}
      - {proto: TCP, local: "0.0.0.0:9574", pid: 7116}
    services:
      - {name: VaryNamed, display: Vary Named Service, pid: 7100}
      - {name: VaryOwned, display: Vary Owned Service, pid: 7104}
      - {name: VaryAgent, display: Vary Agent Service, pid: 7108}
    files:
      'C:\ProgramData\vary\restart.cmd': "sc stop VaryAgent\r\nC:\\Tools\\VaryNamed.exe /check\r\n"
      'C:\ProgramData\VaryOwned\owned.ini': "[VaryOwned.exe]\r\nport=9572\r\n"
  - {hostname: VARY-WNAMED, optional: 1, addr: 10.20.1.52, prefix: 24, gateway: 10.20.1.1, dns: [10.20.1.10], domain: BWPAY, dns_domain: corp.brindlewoodpay.example, os: windows-server-2019, install_date: "2024-01-15", users: [{name: 'nt authority\system', sid: S-1-5-18}]}
  - {hostname: VARY-WLONE, optional: 1, addr: 10.20.1.53, prefix: 24, gateway: 10.20.1.1, dns: [10.20.1.10], domain: BWPAY, dns_domain: corp.brindlewoodpay.example, os: windows-server-2019, install_date: "2024-01-15", users: [{name: 'nt authority\system', sid: S-1-5-18}]}
`

// The pool does not add back a service the seed left out of the host: across many keys, a host
// whose node exporter (or Zabbix agent) is gone never gets it from the pool, though a host without
// that report does.
func TestExtrasSkipGone(t *testing.T) {
	salt.Set([]byte("extras-gone-0123456789"))
	defer salt.Set(nil)
	gone := &World{varied: map[string]*hostVar{"bwp-x": {gone: []string{"prometheus-node-exporter", "zabbix_agentd.exe"}}}}
	plain := &World{varied: map[string]*hostVar{}}
	has := func(added []string, name string) bool {
		return slices.ContainsFunc(added, func(a string) bool { return strings.HasPrefix(a, name) })
	}
	var lin, win int
	for i := range 200 {
		key := fmt.Sprintf("k%03d", i)
		if has(gone.linExtras(&shell.Host{Hostname: "bwp-x"}, key, 0), "prometheus-node-exporter") {
			t.Fatalf("key %s: the pool added back the node exporter the seed left out", key)
		}
		if has(gone.winExtras(&winshell.Host{Hostname: "BWP-X"}, key, false, 0), "Zabbix Agent") {
			t.Fatalf("key %s: the pool added back the Zabbix agent the seed left out", key)
		}
		if has(plain.linExtras(&shell.Host{Hostname: "bwp-x"}, key, 0), "prometheus-node-exporter") {
			lin++
		}
		if has(plain.winExtras(&winshell.Host{Hostname: "BWP-X"}, key, false, 0), "Zabbix Agent") {
			win++
		}
	}
	if lin == 0 || win == 0 {
		t.Fatalf("the pool never added them without the report (%d, %d): the test shows nothing", lin, win)
	}
}

// Extra pods have no container host, so kubectl exec says no shell is found: each image must be
// one with no shell, the company's own distroless build ("@/"), not a public image that ships one.
func TestPodPoolNoShell(t *testing.T) {
	for _, p := range podPool {
		if !strings.HasPrefix(p.image, "@/") {
			t.Errorf("%s: image %s ships a shell", p.app, p.image)
		}
	}
}

// No Docker in the Linux pool: a real install has a docker group, /run/docker.sock and a docker0
// bridge, which an extra does not add.
func TestLinPoolNoDocker(t *testing.T) {
	for _, e := range linPool {
		for _, p := range e.procs {
			if g := linProg(p.cmd); g == "dockerd" || g == "containerd" {
				t.Errorf("%s: runs %s without its group, socket and bridge", e.name, g)
			}
		}
	}
}

// fixtureWorld is the persona with varyFixture's hosts, under seed ("" none), and a plug-in's
// crumbs: on vary-crumb, and on vary-core02 naming vary-crumbed.
func fixtureWorld(t *testing.T, seed string) *World { return fixtureWorldKeep(t, seed, nil) }

// A host another world's files name (Opts.Keep, as core/worlds.go's describe gives a world inside
// the maze its DC, web, file and database hosts) stays whatever its marker; others still vary.
func TestVaryOptsKeep(t *testing.T) {
	defer salt.Set(nil)
	keep := []string{"vary-lone", "VARY-WLONE"}
	lone := 0
	for i := range 8 {
		seed := fmt.Sprintf("vary-keep-%02d-0123456789", i)
		w := fixtureWorldKeep(t, seed, keep)
		if w.Host("vary-lone") == nil || w.WinHost("VARY-WLONE") == nil {
			t.Errorf("seed %d: a kept host left out", i)
		}
		if fixtureWorld(t, seed).Host("vary-lone") == nil {
			lone++
		}
	}
	if lone == 0 {
		t.Error("vary-lone never left out without Keep: the test shows nothing")
	}
}

func fixtureWorldKeep(t *testing.T, seed string, keep []string) *World {
	t.Helper()
	salt.Set([]byte(seed))
	if seed == "" {
		salt.Set(nil)
	}
	c, err := LoadChoices("../../personas/brindlewood", RootOpts())
	raw, _ := os.ReadFile(varyPersona)
	if err == nil {
		raw, err = c.Expand(varyPersona, raw)
	}
	var doc, add yaml.Node
	if err == nil {
		err = yaml.Unmarshal(raw, &doc)
	}
	if err == nil {
		err = yaml.Unmarshal([]byte(varyFixture), &add)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"hosts", "windows_hosts"} {
		seq := mapValue(doc.Content[0], key)
		seq.Content = append(seq.Content, mapValue(add.Content[0], key).Content...)
	}
	b, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	opts := RootOpts()
	opts.Keep = keep
	w, err := ParseWith(varyPersona, b, Plugged{Opts: opts, Crumbs: map[string]map[string]string{
		"vary-crumb":  {"/etc/vary/agent.conf": "server plugin.example.invalid\n"},
		"vary-core02": {"/etc/vary/relay.conf": "relay vary-crumbed\n"},
	}})
	if err != nil {
		t.Fatalf("seed %q: %v", seed, err)
	}
	return w
}

// Keep-if-named: an optional host stays when a kept text names it by name or address, when a
// plug-in leaves crumbs on it or in a kept file that names it, and through a chain of kept hosts;
// an optional service stays when the rest of its host names its program or Windows service, or
// another host names its host and port. What nothing else names is left out: hosts that only name
// each other, a service only its own files name (and those files with it).
func TestVaryKeepIfNamed(t *testing.T) {
	defer salt.Set(nil)
	always := []string{"vary-byname", "vary-byaddr", "vary-chain-a", "vary-chain-b", "vary-crumb", "vary-crumbed", "VARY-WNAMED"}
	all := append(slices.Clone(always), "vary-lone", "vary-cycle-a", "vary-cycle-b", "VARY-WLONE")
	has := func(w *World, n string) bool { return w.Host(n) != nil || w.WinHost(n) != nil }
	lin := func(h *shell.Host, cmd, port string) (proc, sock bool) {
		return slices.ContainsFunc(h.Procs, func(p shell.Proc) bool { return strings.Contains(p.Cmd, cmd) }),
			slices.ContainsFunc(h.Listen, func(l shell.Sock) bool { return strings.HasSuffix(l.Local, ":"+port) })
	}
	win := func(h *winshell.Host, image, port string) (proc, sock bool) {
		proc = slices.ContainsFunc(h.Procs, func(p winshell.Proc) bool { return p.Name == image })
		return proc, port == "" || slices.ContainsFunc(h.Listen, func(l winshell.Sock) bool { return strings.HasSuffix(l.Local, ":"+port) })
	}
	linKept := map[string]string{"varyd-named": "9551", "varyd-scraped": "9554", "varyd-byaddr": "9555"}
	linOpt := map[string]string{"varyd-owned": "9552", "varyd-lone": "9553"}
	winKept := map[string]string{"VaryNamed.exe": "9571", "vagent.exe": "", "vscraped.exe": "9574"}
	winOpt := map[string]string{"VaryOwned.exe": "9572", "vlone.exe": "9573"}

	w := fixtureWorld(t, "")
	for _, n := range all {
		if !has(w, n) {
			t.Errorf("no seed: %s left out", n)
		}
	}
	for _, m := range []map[string]string{linKept, linOpt} {
		for cmd, port := range m {
			if p, s := lin(w.Host("vary-core01"), cmd, port); !p || !s {
				t.Errorf("no seed: %s left out", cmd)
			}
		}
	}
	for _, m := range []map[string]string{winKept, winOpt} {
		for img, port := range m {
			if p, s := win(w.WinHost("VARY-WCORE01"), img, port); !p || !s {
				t.Errorf("no seed: %s left out", img)
			}
		}
	}

	const seeds = 8
	gone := map[string]int{}
	for i := range seeds {
		w := fixtureWorld(t, fmt.Sprintf("vary-keep-%02d-0123456789", i))
		for _, n := range all {
			if !has(w, n) {
				gone[n]++
			}
		}
		for _, n := range always {
			if !has(w, n) {
				t.Errorf("seed %d: %s left out, though a kept text names it", i, n)
			}
		}
		if has(w, "vary-cycle-a") != has(w, "vary-cycle-b") {
			t.Errorf("seed %d: one of two hosts that name each other left out, the other kept", i)
		}
		dns := w.DNS()
		for _, n := range w.dropped {
			if aRecord(dns, n) {
				t.Errorf("seed %d: %s left out but in DNS", i, n)
			}
			for _, h := range w.WinHosts {
				if _, ok := h.Peers[n]; ok {
					t.Errorf("seed %d: %s left out but a peer of %s", i, n, h.Hostname)
				}
			}
		}
		core, wcore := w.Host("vary-core01"), w.WinHost("VARY-WCORE01")
		for cmd, port := range linKept {
			if p, s := lin(core, cmd, port); !p || !s {
				t.Errorf("seed %d: %s left out, though a kept text names it", i, cmd)
			}
		}
		for img, port := range winKept {
			if p, s := win(wcore, img, port); !p || !s {
				t.Errorf("seed %d: %s left out, though a kept text names it", i, img)
			}
		}
		if !slices.ContainsFunc(wcore.Services, func(v winshell.Service) bool { return v.Name == "VaryAgent" }) {
			t.Errorf("seed %d: the service VaryAgent left out, though restart.cmd names it", i)
		}
		for cmd, port := range linOpt {
			p, s := lin(core, cmd, port)
			if p != s || !p != slices.Contains(w.varied["vary-core01"].gone, cmd) {
				t.Errorf("seed %d: %s: process %v, socket %v, report %v", i, cmd, p, s, w.varied["vary-core01"].gone)
			}
			if !p {
				gone[cmd]++
			}
		}
		owned := core.Files["/etc/varyd-owned.conf"] != ""
		if ps := shell.Run(core.Clone(), "ps auxww", "").Stdout; strings.Contains(ps, "varyd-owned") != owned {
			t.Errorf("seed %d: varyd-owned (or its worker) in ps %v, its config there %v", i, strings.Contains(ps, "varyd-owned"), owned)
		}
		for img, port := range winOpt {
			p, s := win(wcore, img, port)
			if p != s || !p != slices.Contains(w.varied["vary-wcore01"].gone, img) {
				t.Errorf("seed %d: %s: process %v, socket %v, report %v", i, img, p, s, w.varied["vary-wcore01"].gone)
			}
			if !p {
				gone[img]++
			}
		}
		p, _ := win(wcore, "VaryOwned.exe", "")
		svc := slices.ContainsFunc(wcore.Services, func(v winshell.Service) bool { return v.Name == "VaryOwned" })
		if file := wcore.Files[`C:\ProgramData\VaryOwned\owned.ini`] != ""; p != svc || p != file {
			t.Errorf("seed %d: VaryOwned.exe runs %v, its service %v, its file %v", i, p, svc, file)
		}
		checkText(t, i, core.Hostname, core.Files, w.dropped, w.varied["vary-core01"].gone)
		checkText(t, i, wcore.Hostname, wcore.Files, w.dropped, w.varied["vary-wcore01"].gone)
	}
	for _, n := range []string{"vary-lone", "vary-cycle-a", "VARY-WLONE", "varyd-owned", "varyd-lone", "VaryOwned.exe", "vlone.exe"} {
		if gone[n] == 0 {
			t.Errorf("%d seeds never left out %s, which no other text names", seeds, n)
		}
	}
}

// The cluster's extra pods vary with the seed. Each is a pod as the persona's are: a name and an
// address no other pod has, in a namespace and on a node the cluster has, in the pod list kubectl
// reads, with a Deployment of its own and no DaemonSet.
func TestVaryPods(t *testing.T) {
	defer salt.Set(nil)
	base := len(loadSeed(t, "").Cluster.Pods)
	counts, added := map[int]bool{}, 0
	for i := range 12 {
		w := loadSeed(t, fmt.Sprintf("vary-pods-%02d-0123456789", i))
		c := w.Cluster
		counts[len(c.Pods)] = true
		if len(c.Pods)-base != len(w.pods) {
			t.Errorf("seed %d: %d pods for %d added (%v)", i, len(c.Pods), len(w.pods), w.pods)
		}
		names, ips := map[string]bool{}, map[string]bool{}
		for _, p := range c.Pods {
			if names[p.Name] || ips[p.IP] {
				t.Errorf("seed %d: a second pod named %s or at %s", i, p.Name, p.IP)
			}
			names[p.Name], ips[p.IP] = true, true
		}
		get := func(path string, table bool) k8s.Response {
			return c.Handle(k8s.Request{Method: "GET", Path: path, Account: "k.haddad", Table: table})
		}
		list := string(get("/api/v1/pods", true).Body)
		for _, p := range c.Pods[base:] {
			added++
			if !slices.Contains(c.Namespaces, p.Namespace) || !slices.ContainsFunc(c.Nodes, func(n k8s.Node) bool { return n.Name == p.Node }) {
				t.Errorf("seed %d: pod %s in namespace %s on node %s", i, p.Name, p.Namespace, p.Node)
			}
			if !strings.Contains(list, `"`+p.Name+`"`) {
				t.Errorf("seed %d: kubectl get pods lacks %s", i, p.Name)
			}
			if r := get("/api/v1/namespaces/"+p.Namespace+"/pods/"+p.Name, false); r.Status != 200 || !strings.Contains(string(r.Body), p.IP) || !strings.Contains(string(r.Body), p.Node) {
				t.Errorf("seed %d: pod %s: %d\n%s", i, p.Name, r.Status, r.Body)
			}
			app := p.Labels["app"]
			if r := get("/apis/apps/v1/namespaces/"+p.Namespace+"/deployments/"+app, false); r.Status != 200 {
				t.Errorf("seed %d: pod %s has no Deployment %s: %d", i, p.Name, app, r.Status)
			}
			if r := get("/apis/apps/v1/namespaces/"+p.Namespace+"/daemonsets/"+app, false); r.Status == 200 {
				t.Errorf("seed %d: pod %s has a DaemonSet", i, p.Name)
			}
		}
	}
	if len(counts) < 2 || added == 0 {
		t.Errorf("twelve seeds: pod counts %v, %d added", counts, added)
	}
}

// varyMazeRole is a plug-in's Linux maze role with an optional service that owns a file and has a
// child process.
const varyMazeRole = `
role: varyopt
template: linux
tier: 1
names: [varyopt]
host:
  procs:
    - {pid: 1201, ppid: 1, user: root, cmd: /usr/sbin/varyd-core}
    - {pid: 1210, ppid: 1, user: root, cmd: /usr/sbin/varyd-opt -c /etc/varyd-opt.conf, optional: 50, owns: [/etc/varyd-opt.conf]}
    - {pid: 1211, ppid: 1210, user: root, cmd: "varyd-opt: worker"}
  listen:
    - {proto: tcp, local: "0.0.0.0:9561", pid: 1201, prog: varyd-core}
    - {proto: tcp, local: "0.0.0.0:9562", pid: 1210, prog: varyd-opt}
  files:
    /etc/varyd-opt.conf: "listen 9562\n"
`

// The maze's Linux copies draw extras of their own, on which ps, ss, systemctl and pid files agree,
// and roll their role's optional services: one left out takes its child, socket and file with it.
func TestVaryMazeLinux(t *testing.T) {
	defer salt.Set(nil)
	extras, with, without := 0, 0, 0
	for i := range 3 {
		salt.Set([]byte(fmt.Sprintf("vary-maze-linux-%02d-0123456789", i)))
		c, err := LoadChoices("../../personas/brindlewood", RootOpts())
		raw, _ := os.ReadFile(varyPersona)
		if err == nil {
			raw, err = c.Expand(varyPersona, raw)
		}
		var role MazeRole // a fresh one each load: a load takes the markers out of its role
		if err == nil {
			err = yaml.Unmarshal([]byte(varyMazeRole), &role)
		}
		if err != nil {
			t.Fatal(err)
		}
		role.From = "x/plugin.yaml"
		w, err := Parse(varyPersona, raw, role)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range w.maze.kinds {
			if k.lin == nil {
				continue
			}
			var tmpl shell.Host // the template as copies start from it, before the persona's own extras
			if err := yaml.Unmarshal(k.raw, &tmpl); err != nil {
				t.Fatal(err)
			}
			for n := 2; n < 6; n++ {
				name := w.mazeNamed(k.prefix, n)
				h := w.MazeLinux(name)
				if h == nil {
					t.Fatalf("seed %d: no copy %s", i, name)
				}
				h.User = "root" // ss shows root every socket's process
				ps, ss := shell.Run(h.Clone(), "ps auxww", "").Stdout, shell.Run(h.Clone(), "ss -tulnp", "").Stdout
				units := shell.Run(h.Clone(), "systemctl list-units --type=service --no-pager", "").Stdout
				pid := func(procs []shell.Proc, cmd string) (int, int) {
					for _, p := range procs {
						if p.Cmd == cmd {
							return p.PID, p.PPID
						}
					}
					return 0, 0
				}
				for _, e := range linPool {
					if p, _ := pid(h.Procs, e.procs[0].cmd); p == 0 {
						continue
					}
					if p, _ := pid(tmpl.Procs, e.procs[0].cmd); p != 0 {
						continue
					}
					extras++
					first, _ := pid(h.Procs, e.procs[0].cmd)
					for _, q := range e.procs {
						p, pp := pid(h.Procs, q.cmd)
						if p == 0 || !strings.Contains(ps, q.cmd) {
							t.Errorf("seed %d: %s: extra %s: ps lacks %q", i, name, e.name, q.cmd)
						}
						if q.parent >= 0 {
							if want, _ := pid(h.Procs, e.procs[q.parent].cmd); pp != want {
								t.Errorf("seed %d: %s: extra %s: %q has parent %d, not %d", i, name, e.name, q.cmd, pp, want)
							}
						}
					}
					for _, l := range e.listen {
						_, lo, _ := strings.Cut(l, " ")
						if !strings.Contains(ss, ":"+portOf(lo)+" ") || !strings.Contains(ss, "pid="+strconv.Itoa(first)+",") {
							t.Errorf("seed %d: %s: extra %s: ss lacks %s for pid %d:\n%s", i, name, e.name, lo, first, ss)
						}
					}
					if !strings.Contains(units, e.name+".service") {
						t.Errorf("seed %d: %s: systemctl lacks %s.service", i, name, e.name)
					}
					for f := range e.files {
						if strings.HasSuffix(f, ".pid") && h.Files[f] != strconv.Itoa(first)+"\n" {
							t.Errorf("seed %d: %s: %s says %q, the process is %d", i, name, f, h.Files[f], first)
						}
					}
				}
				if k.role != "varyopt" {
					continue
				}
				run, sock, conf := strings.Contains(ps, "varyd-opt"), strings.Contains(ss, ":9562 "), h.Files["/etc/varyd-opt.conf"] != ""
				if !strings.Contains(ps, "varyd-core") || !strings.Contains(ss, ":9561 ") {
					t.Errorf("seed %d: %s: the role's core service is missing", i, name)
				}
				switch {
				case run && sock && conf && strings.Contains(ps, "varyd-opt: worker"):
					with++
				case !run && !sock && !conf:
					without++
				default:
					t.Errorf("seed %d: %s: varyd-opt in ps %v, ss %v, its file %v", i, name, run, sock, conf)
				}
			}
		}
	}
	if extras == 0 || with == 0 || without == 0 {
		t.Errorf("Linux maze copies: %d extras; the optional service on %d, off %d", extras, with, without)
	}
}
