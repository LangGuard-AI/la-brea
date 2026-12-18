package world

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"labrea/internal/dnsz"
)

// mazeNames are n generated host names, every kind's numbers in turn.
func mazeNames(w *World, n int) []string {
	var out []string
	for num := 2; num < 100 && len(out) < n; num++ {
		for _, k := range w.maze.kinds {
			if len(out) < n {
				out = append(out, mazeFmt(k.prefix, num))
			}
		}
	}
	return out
}

// No two generated hosts in the zone share an address, though many kinds share a template's /24.
func TestMazeAddrsUnique(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	w.DNSConf.Reverse = true
	names := mazeNames(w, 2000)
	if len(names) != 2000 {
		t.Fatalf("only %d names", len(names))
	}
	w.registerHosts(names)
	persona := map[string]bool{}
	for _, h := range w.WinHosts {
		persona[h.Addr] = true
	}
	for _, h := range w.Hosts {
		persona[h.Addr] = true
	}
	by := map[string]string{}
	v := w.DNS()
	for _, n := range names {
		a := w.mazeAddrOf(n)
		if o := by[a]; o != "" || a == "" || persona[a] {
			t.Fatalf("%s at %q, as %s is (or a persona host)", n, a, o)
		}
		by[a] = n
		fqdn := strings.ToLower(n) + "." + w.mazeDNS(n)
		if r := v.Lookup(fqdn, dnsz.A); len(r.Answer) != 1 || r.Answer[0].Data != a {
			t.Fatalf("%s: DNS gives %+v, the host is at %s", n, r.Answer, a)
		}
		if r := v.Lookup(dnsz.ReverseName(a), dnsz.PTR); len(r.Answer) != 1 || r.Answer[0].Data != fqdn {
			t.Fatalf("PTR of %s: %+v, want %s", a, r.Answer, fqdn)
		}
	}
	// a Windows host past its full /24, and a Linux one: the hosts are where DNS says, their gateway in their own subnet
	var win, lin string
	for _, n := range names {
		net24 := func(a string) string { return a[:strings.LastIndexByte(a, '.')] }
		if k, _, ok := w.mazeParse(n); ok && win == "" && net24(w.mazeAddrOf(n)) != net24(k.win.Addr) {
			win = n
		} else if !ok && lin == "" {
			lin = n
		}
	}
	h := w.MazeHost(win)
	if win == "" || h == nil || h.Addr != w.mazeAddrOf(win) || h.Gateway != strings.Join(strings.Split(h.Addr, ".")[:3], ".")+".1" {
		t.Fatalf("MazeHost(%q) disagrees: %+v", win, h)
	}
	if l := w.MazeLinux(lin); l == nil || l.Addr != w.mazeAddrOf(lin) {
		t.Fatalf("MazeLinux(%q) disagrees: %+v", lin, l)
	}
}

// A host's address survives a restart: the registry keeps it, though the hosts registered before
// it (and so the addresses taken) come back in another order.
func TestMazeAddrsSaved(t *testing.T) {
	defer func() { DNSHostsFile = "" }()
	DNSHostsFile = filepath.Join(t.TempDir(), "dns-hosts")
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	names := mazeNames(w, 600)
	for _, n := range names {
		w.registerHosts([]string{n})
	}
	want := map[string]string{}
	for _, n := range names {
		want[n] = w.mazeAddrOf(n)
	}
	w2, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for i := len(names) - 1; i >= 0; i-- { // asked in the other order: the saved address, not a fresh one
		if a := w2.mazeAddrOf(names[i]); a != want[names[i]] {
			t.Fatalf("%s: %s after a restart, was %s", names[i], a, want[names[i]])
		}
	}
	// a registry saved before it kept addresses: each host gets one, kept from then on
	if err := os.WriteFile(DNSHostsFile, []byte(strings.Join(names, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w3, _ := Load("../../personas/brindlewood/world.yaml")
	by := map[string]string{}
	for _, n := range names {
		a := w3.mazeAddrOf(n)
		if o := by[a]; o != "" {
			t.Fatalf("%s and %s at %s", n, o, a)
		}
		by[a] = n
	}
	if b, _ := os.ReadFile(DNSHostsFile); !strings.HasPrefix(string(b), strings.ToLower(names[0])+" "+w3.mazeAddrOf(names[0])+"\n") {
		t.Fatalf("not rewritten with addresses: %.80q", b)
	}
}

// What a held registry gave away goes, addresses and all: they are free for the next host.
func TestMazeAddrsHeld(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	names := mazeNames(w, 300)
	free := map[string]string{}
	for _, n := range names {
		free[n] = w.mazeAddrOf(n)
	}
	release := w.HoldRegistry()
	w.registerHosts(names[:250])
	if !w.Registered(names[0]) {
		t.Fatal("held hosts do not resolve")
	}
	release()
	w.dns.mu.Lock()
	left := len(w.dns.names) + len(w.dns.taken)
	w.dns.mu.Unlock()
	if left != 0 || w.Registered(names[0]) {
		t.Fatalf("the hold left %d entries behind", left)
	}
	for _, n := range names {
		if a := w.mazeAddrOf(n); a != free[n] {
			t.Fatalf("%s: %s after the hold, %s before", n, a, free[n])
		}
	}
}

// Sessions give hosts away at once: each still gets an address of its own (run with -race).
func TestMazeAddrsConcurrent(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	names := mazeNames(w, 400)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := g; i < len(names); i += 8 {
				w.registerHosts([]string{names[i]})
				w.mazeAddrOf(names[(i+1)%len(names)])
				w.DNS()
			}
		}()
	}
	wg.Wait()
	by := map[string]string{}
	for _, n := range names {
		if a := w.mazeAddrOf(n); by[a] != "" {
			t.Fatalf("%s and %s at %s", n, by[a], a)
		} else {
			by[a] = n
		}
	}
}

// A backup host's rsync log names its database host's address: that host keeps it, so the log never
// names an address PTR gives to another host.
func TestMazeAddrsBackupSrc(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ks := w.backupKinds()
	if len(ks) == 0 {
		t.Skip("no backup kinds")
	}
	bak := mazeFmt(ks[0].prefix, 2)
	src := w.mazeBackupSrc(ks[0], bak)
	if w.MazeLinux(bak) == nil || src == "" {
		t.Fatalf("%s: no host or no source", bak)
	}
	old := w.mazeAddrOf(src)
	var clash string
	for _, n := range mazeNames(w, 2000) {
		if !strings.EqualFold(n, src) && !strings.EqualFold(n, bak) && w.mazeAddrOf(n) == old {
			clash = n
			break
		}
	}
	if clash == "" {
		t.Skip("no name clashes with " + src)
	}
	w.registerHosts([]string{clash, src}) // another host takes the source's address before the source is given away
	now := w.mazeAddrOf(src)
	if now == old {
		t.Fatalf("%s kept %s, which %s took", src, old, clash)
	}
	log := w.MazeLinux(bak).Files["/var/log/rsyncd.log"]
	for _, m := range regexp.MustCompile(`connect from UNKNOWN \(([0-9.]+)\)`).FindAllStringSubmatch(log, -1) {
		if m[1] != now {
			t.Fatalf("the log names %s, %s is at %s", m[1], src, now)
		}
	}
	// given away, a backup host's source is reserved with it
	for i := 0; i < 2000; i++ {
		for _, n := range w.MazeNext(strconv.Itoa(i), bak) {
			if k, _, _ := w.mazeKindOf(n); slices.Contains(ks, k) {
				if s := w.mazeBackupSrc(k, n); !w.Registered(s) {
					t.Fatalf("%s given away, its source %s not registered", n, s)
				}
				return
			}
		}
	}
	t.Fatal("MazeNext gives no backup host")
}

// Lines of hosts this run does not know survive the rewrite that gives saved hosts their addresses.
func TestMazeAddrsForeignKept(t *testing.T) {
	defer func() { DNSHostsFile = "" }()
	DNSHostsFile = filepath.Join(t.TempDir(), "dns-hosts")
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	known := strings.ToLower(mazeNames(w, 1)[0])
	if err := os.WriteFile(DNSHostsFile, []byte("pluginhost07 10.20.2.77\n"+known+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !w.Registered(known) {
		t.Fatal(known + " not loaded")
	}
	b, _ := os.ReadFile(DNSHostsFile)
	if want := known + " " + w.mazeAddrOf(known) + "\npluginhost07 10.20.2.77\n"; string(b) != want {
		t.Fatalf("rewritten as %q, want %q", b, want)
	}
}

// The dns-hosts loader takes any bytes: hosts at addresses of their own, in their template's /16,
// clear of each subnet's ends, and the same again on the next load.
func FuzzDNSHostsLoad(f *testing.F) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		f.Fatal(err)
	}
	names := mazeNames(w, 3)
	f.Add([]byte(names[0] + " 10.20.2.77\n" + names[1] + "\n" + names[0] + " 10.20.2.78\npluginhost07 1.2.3.4\n"))
	f.Add([]byte(names[0] + " 10.20.2.0\n" + names[1] + " 10.20.2.255\n" + names[2] + " ::1\n"))
	f.Add([]byte(strings.Repeat("x", 70000) + "\n" + names[0] + "\n"))
	dir := f.TempDir()
	defer func() { DNSHostsFile = "" }()
	f.Fuzz(func(t *testing.T, data []byte) {
		DNSHostsFile = filepath.Join(dir, "dns-hosts")
		if err := os.WriteFile(DNSHostsFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
		load := func() map[string]string {
			w.dns.mu.Lock()
			defer w.dns.mu.Unlock()
			w.dns.loaded = false
			w.loadHosts()
			return maps.Clone(w.dns.names)
		}
		got := load()
		by := map[string]string{}
		for n, a := range got {
			_, p, _, _ := w.mazeSubnet(n)
			ip, err := netip.ParseAddr(a)
			size := uint32(1) << (32 - p.Bits())
			if err != nil || !ip.Is4() || !netip.PrefixFrom(p.Addr(), 16).Contains(ip) || v4u(ip)&(size-1) < 20 || v4u(ip)&(size-1) > size-11 {
				t.Fatalf("%s at %q", n, a)
			}
			if by[a] != "" {
				t.Fatalf("%s and %s at %s", n, by[a], a)
			}
			by[a] = n
		}
		if again := load(); !maps.Equal(got, again) {
			t.Fatalf("a second load moved hosts: %v, then %v", got, again)
		}
	})
}
