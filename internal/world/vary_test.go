package world

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"labrea/internal/dnsz"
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
				if unit := strings.Fields(e)[0] + ".service"; x.name != "docker" && !strings.Contains(units, unit) {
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
	var core []string
	for _, h := range base.Hosts {
		if m := base.marks[strings.ToLower(h.Hostname)]; m == nil || m.chance == 0 {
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
