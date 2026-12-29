package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"labrea/internal/k8s"
	"labrea/internal/proto"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
	"labrea/internal/world"

	"golang.org/x/crypto/ssh"
)

// worldsOn is the shipped persona under seed with the worlds plug-in on.
func worldsOn(t testing.TB, seed string, tel *Telemetry) *Server {
	t.Helper()
	salt.Set([]byte(seed))
	t.Cleanup(func() { salt.Set(nil) })
	p, err := LoadPersona(personaWith(t, "worlds"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, tel)
	s.Pool, s.NoDelay = pool, true
	return s
}

// gateOf is the far side of s's gateway role.
func gateOf(t testing.TB, s *Server, role string) *worldDesc {
	t.Helper()
	for _, g := range s.P.world.Gateways() {
		if g.Role == role {
			d, err := s.worlds.desc(s.worlds.self(s), g)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
	}
	t.Fatalf("no gateway role %s", role)
	return nil
}

// findGate walks s's maze over generated Linux hosts from its database host to a gateway of story
// that an adversary meets: the adversary, the way there (the gateway last) and its far side.
func findGate(t *testing.T, s *Server, story string) (*Adversary, []string, *worldDesc) {
	t.Helper()
	w := s.P.world
	for i := 0; i < 250; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		if w.ID != "" { // each world's own adversaries
			ip = fmt.Sprintf("198.18.%d.%d", w.ID[0], i)
		}
		a, _ := s.T.Resolve(nil, "fp|"+ip)
		root := s.T.Root(a).ID
		from := map[string]string{}
		for queue, depth := []string{w.DB.Host}, 0; len(queue) > 0 && depth < 4; depth++ {
			var next []string
			for _, h := range queue {
				for _, n := range w.MazeNext(root, h) {
					if _, _, ok := w.MazeLogin(n); !ok || from[n] != "" {
						continue
					}
					from[n] = h
					if g := w.MazeGate(n); g != nil && g.Story == story {
						way := []string{n}
						for x := h; x != w.DB.Host; x = from[x] {
							way = append([]string{x}, way...)
						}
						return a, way, s.gate(n)
					}
					next = append(next, n)
				}
			}
			queue = next
		}
	}
	t.Fatalf("no %s gateway in world %q", story, w.ID)
	return nil, nil, nil
}

// loadNow queues world d's load and waits for it.
func loadNow(t testing.TB, s *Server, d *worldDesc) *Server {
	t.Helper()
	for i := 0; i < 600; i++ {
		if c, release, ok := s.worlds.acquire(d); ok {
			release()
			return c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("world %s did not load", d.ID)
	return nil
}

// on runs cmd on host as its maze login, fetching pages and keeping what it did as the core does.
func on(s *Server, a *Adversary, host, cmd string) string {
	view := func() *shell.Host {
		v := s.hostView(a, host)
		v.User, _, _ = s.P.world.MazeLogin(host)
		if u := v.Account(v.User); u != nil {
			v.Cwd = u.Home
		}
		return v
	}
	v := view()
	o := shell.Run(v, cmd, "")
	if len(o.Fetch) > 0 && s.fetch(context.Background(), a, host, v.Addr, o.Fetch) {
		o = shell.Run(view(), cmd, "")
	}
	s.linuxResults(a, host, o.Remote, o.Reached)
	return o.Stdout + o.Stderr
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// worldPrint is what makes a world the company it is: names, addresses, accounts, its maze.
func worldPrint(c *Server) string {
	w := c.P.world
	var b strings.Builder
	fmt.Fprintln(&b, w.ID, c.P.gen.Brand, c.P.gen.Domain, w.AD.DNS, w.AD.NetBIOS, w.AD.SID, w.DBName, w.Web.Host)
	for _, h := range w.Hosts {
		fmt.Fprintln(&b, h.Hostname, h.Addr, len(h.Files))
		for _, u := range h.Users {
			b.WriteString(u.Name + " ")
		}
	}
	for _, h := range w.WinHosts {
		fmt.Fprintln(&b, h.Hostname, h.Addr)
	}
	for _, u := range w.AD.Users {
		fmt.Fprintln(&b, u.Name, u.RID, u.Full)
	}
	if w.Tenant != nil {
		fmt.Fprintln(&b, w.Tenant.Domain)
	}
	for _, n := range w.MazeNext("print", w.DB.Host) {
		if h := w.MazeLinux(n); h != nil {
			fmt.Fprintln(&b, n, h.Addr)
		}
	}
	return b.String()
}

var dotExample = regexp.MustCompile(`(?i)\.example\b`)

// IDs are the deployment's own, fixed length, and differ by role and parent.
func TestWorldIDs(t *testing.T) {
	defer salt.Set(nil)
	salt.Set([]byte("ids-1"))
	a, a2, b := worldID("", "subsidiary-gw"), worldID("", "subsidiary-gw"), worldID("", "reseller-relay")
	c := worldID(a, "subsidiary-gw")
	salt.Set([]byte("ids-2"))
	if o := worldID("", "subsidiary-gw"); a != a2 || a == b || a == c || a == o || len(a) != 12 || len(c) != 12 {
		t.Fatalf("%s %s %s %s %s", a, a2, b, c, o)
	}
}

// A world inside the maze gives the feed its names as the root world does: its crumbs' host and
// account names once it is described, all of its hosts' and accounts' names once it loads. An RDP
// cookie that names one is the world's, never published.
func TestWorldOwnNames(t *testing.T) {
	dir := t.TempDir()
	world.DNSHostsFile = filepath.Join(dir, "hosts")
	defer func() { world.DNSHostsFile = "" }()
	s := worldsOn(t, "worlds-own", nil)
	s.T.IOC, _ = LoadIOCs("", s.P)
	c := s.T.IOC
	c.mu.Lock()
	rootUsers := slices.Clone(c.ownUsers)
	c.mu.Unlock()
	d := gateOf(t, s, "subsidiary-gw")
	for _, h := range []string{d.DC, d.Web, d.FS, d.DB} { // the far side keeps what the gateway names
		if h == "" || !slices.Contains(d.Opts.Keep, h) {
			t.Errorf("%q not kept in the far side: %v", h, d.Opts.Keep)
		}
	}
	names := func(v string) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.namesWorld(v)
	}
	for _, v := range []string{d.Login, strings.ToLower(d.DB), d.NetBIOS + `\` + d.Login} {
		if !names(v) {
			t.Errorf("described: %q does not name the world", v)
		}
	}
	cw, err := s.worlds.load(d)
	if err != nil {
		t.Fatal(err)
	}
	var child []string
	for _, u := range worldUsers(cw.P.world) {
		if !slices.Contains(rootUsers, u) {
			child = append(child, u)
		}
	}
	if len(child) == 0 {
		t.Fatal("the child world has no account of its own")
	}
	for _, u := range child {
		if !names(u) {
			t.Errorf("loaded: the child's account %q does not name the world", u)
		}
	}
	for _, h := range cw.P.world.Hosts {
		if !names(strings.ToLower(h.Hostname)) {
			t.Errorf("loaded: the child's host %q does not name the world", h.Hostname)
		}
	}
}

// A world loads the same company twice, the one its descriptor names before it loads, under the
// root's domain and with no name ending in .example; its generated hosts keep their addresses in a
// registry of its own, across eviction.
func TestWorldLoad(t *testing.T) {
	dir := t.TempDir()
	world.DNSHostsFile = filepath.Join(dir, "hosts")
	defer func() { world.DNSHostsFile = "" }()
	s := worldsOn(t, "worlds-load", nil)
	d := gateOf(t, s, "subsidiary-gw")
	c1, err := s.worlds.load(d)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := s.worlds.load(d)
	if err != nil {
		t.Fatal(err)
	}
	if p1, p2 := worldPrint(c1), worldPrint(c2); p1 != p2 {
		t.Fatalf("two loads differ:\n%s\n----\n%s", p1, p2)
	}
	w := c1.P.world
	inNets := func(addr string) bool {
		a, err := netip.ParseAddr(addr)
		return err == nil && slices.ContainsFunc(d.Nets, func(n string) bool { return netip.MustParsePrefix(n).Contains(a) })
	}
	if w.ID != d.ID || !strings.EqualFold(w.AD.DNS, d.AD) || w.AD.NetBIOS != d.NetBIOS || c1.P.gen.Domain != d.Domain || c1.P.gen.Brand != d.Brand ||
		w.WinHost(d.DC) == nil || w.WinHost(d.DC).Addr != d.DCAddr || w.WinHost(d.FS) == nil || w.WinHost(d.FS).Addr != d.FSAddr ||
		w.Host(d.DB) == nil || w.Host(d.DB).Addr != d.DBAddr || !strings.EqualFold(w.Web.Host, d.Web) || w.WinHost(d.Web).Addr != d.WebAddr ||
		w.Host(d.DB).SSHLogin[d.Login] == "" || !strings.HasSuffix(d.Domain, "."+s.P.gen.Domain) {
		t.Fatalf("descriptor %+v does not match the world loaded", d)
	}
	if w.Tenant == nil || w.Tenant.Domain != d.Tenant {
		t.Fatalf("tenant %q", d.Tenant)
	}
	for _, h := range w.Hosts {
		if !inNets(h.Addr) && !c1.isPodHost(h.Hostname) { // pods are on the cluster's own network
			t.Fatalf("%s at %s, outside %v", h.Hostname, h.Addr, d.Nets)
		}
		for p, f := range h.Files {
			if dotExample.MatchString(f) {
				t.Fatalf("%s:%s names .example: %s", h.Hostname, p, dotExample.FindString(f))
			}
		}
	}
	for _, h := range w.WinHosts {
		if !inNets(h.Addr) {
			t.Fatalf("%s at %s, outside %v", h.Hostname, h.Addr, d.Nets)
		}
	}
	if !slices.ContainsFunc(w.AD.Users, func(u winshell.DomainUser) bool {
		return u.Name == d.Account && strings.Contains(u.Full, s.P.gen.Brand)
	}) {
		t.Fatalf("%s is not in %s's directory", d.Account, d.AD)
	}
	if dotExample.MatchString(worldPrint(c1)) {
		t.Fatal("a name ends in .example")
	}
	// the registry: its own file, and the same addresses after eviction
	names := w.MazeNext("reg", w.DB.Host)
	addrs := map[string]string{}
	for _, n := range names {
		if h := w.MazeLinux(n); h != nil {
			addrs[n] = h.Addr
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "worlds", d.ID+".hosts")); err != nil || len(addrs) == 0 || !strings.Contains(string(b), strings.ToLower(names[0])+" ") {
		t.Fatalf("registry: %v %q", err, b)
	}
	if b, _ := os.ReadFile(world.DNSHostsFile); strings.Contains(string(b), strings.ToLower(names[0])+" ") {
		t.Fatal("the world's hosts are in the root's registry")
	}
	c3, err := s.worlds.load(d)
	if err != nil {
		t.Fatal(err)
	}
	for n, a := range addrs {
		if h := c3.P.world.MazeLinux(n); h == nil || h.Addr != a {
			t.Fatalf("%s moved after reload", n)
		}
	}
}

// The avoid lists hold down a chain of 100 worlds: no world shares a brand, initials or network with
// the root, its parent, its grandparent or an earlier sibling, and with -domain-tld every far side
// ends in it; without, in the root's own domain, and no reseller is drawn.
func TestWorldAvoidChain(t *testing.T) {
	world.PublicTLD = "co.uk"
	defer func() { world.PublicTLD = "" }()
	s := worldsOn(t, "worlds-chain", nil)
	gs := s.P.world.Gateways()
	if len(gs) != 2 {
		t.Fatalf("%d gateways with -domain-tld", len(gs))
	}
	clash := func(x, y *worldDesc) bool {
		return x.Brand == y.Brand || strings.EqualFold(x.Initials, y.Initials) || slices.ContainsFunc(x.Nets, func(n string) bool { return slices.Contains(y.Nets, n) })
	}
	root := s.worlds.self(s)
	seen := map[string]bool{}
	pd := root
	for depth := 1; depth <= 100; depth++ {
		var sibs []*worldDesc
		for _, g := range gs {
			d, err := s.worlds.desc(pd, g)
			if err != nil {
				t.Fatalf("depth %d: %v", depth, err)
			}
			if seen[d.ID] || d.Depth != depth || !strings.HasSuffix(d.Domain, ".co.uk") || world.Reserved(d.Domain) || dotExample.MatchString(d.Domain+" "+d.AD) {
				t.Fatalf("depth %d: %s %s", depth, d.ID, d.Domain)
			}
			seen[d.ID] = true
			if d.Brand == root.Brand || strings.EqualFold(d.Initials, root.Initials) || slices.ContainsFunc(d.own.Nets, func(n string) bool { return slices.Contains(root.own.Nets, n) }) {
				t.Fatalf("depth %d: %s is too like the root", depth, d.Brand)
			}
			for _, o := range append([]*worldDesc{pd, pd.parent}, sibs...) {
				if o != nil && o != root && clash(d, o) {
					t.Fatalf("depth %d: %s (%s %v) clashes with %s (%s %v)", depth, d.Brand, d.Initials, d.Nets, o.Brand, o.Initials, o.Nets)
				}
			}
			sibs = append(sibs, d)
		}
		pd = sibs[len(sibs)-1]
	}
	world.PublicTLD = ""
	s2 := worldsOn(t, "worlds-chain", nil)
	if gs := s2.P.world.Gateways(); len(gs) != 1 || gs[0].NeedsDomain {
		t.Fatal("a reseller without -domain-tld")
	}
	if d := gateOf(t, s2, "subsidiary-gw"); !strings.HasSuffix(d.Domain, "."+s2.P.gen.Domain) {
		t.Fatalf("%s is not under %s", d.Domain, s2.P.gen.Domain)
	}
}

// The loader keeps at most max worlds, evicting the least recently used unpinned one; with every
// slot pinned nothing loads; a prefetch never queues ahead of a demand load.
func TestWorldsLRU(t *testing.T) {
	w := newWorlds(&Server{})
	w.max = 2
	gate := make(chan struct{}, 16)
	w.loadFn = func(d *worldDesc) (*Server, error) {
		<-gate
		return &Server{desc: d}, nil
	}
	ds := map[string]*worldDesc{}
	for _, id := range []string{"a", "b", "c", "d"} {
		ds[id] = &worldDesc{ID: id}
	}
	wait := func(id string) {
		t.Helper()
		for i := 0; i < 400 && w.peek(id) == nil; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if w.peek(id) == nil {
			t.Fatalf("%s did not load", id)
		}
	}
	if _, _, ok := w.acquire(ds["a"]); ok {
		t.Fatal("a world not loaded acquired")
	}
	for i := 0; i < 400; i++ {
		w.mu.Lock()
		l := w.loading
		w.mu.Unlock()
		if l == "a" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	w.acquire(ds["b"])
	w.prefetch(ds["c"])
	if n := len(w.queue); n != 1 {
		t.Fatalf("queue %d: a prefetch queued beside a demand load", n)
	}
	gate <- struct{}{}
	gate <- struct{}{}
	wait("a")
	wait("b")
	if _, rel, ok := w.acquire(ds["a"]); ok { // a is the more recent
		rel()
	}
	w.acquire(ds["c"])
	gate <- struct{}{}
	wait("c")
	if w.peek("b") != nil || w.peek("a") == nil {
		t.Fatalf("evicted the wrong world: %v", w.Loaded())
	}
	_, ra, _ := w.acquire(ds["a"])
	_, rc, _ := w.acquire(ds["c"])
	w.acquire(ds["d"])
	time.Sleep(50 * time.Millisecond)
	if w.peek("d") != nil || len(w.Loaded()) != 2 {
		t.Fatalf("loaded past pinned slots: %v", w.Loaded())
	}
	ra()
	ra() // a release is once
	w.acquire(ds["d"])
	gate <- struct{}{}
	wait("d")
	if w.peek("a") != nil || w.peek("c") == nil || w.Loaded()["c"] != 1 {
		t.Fatalf("after unpinning a: %v", w.Loaded())
	}
	rc()
}

// A world's tracker view: a secret issued in one world fails in the other, a child's k8s token
// names its own cluster's pod, its events carry its world, and a lure kit's credential fails there.
func TestWorldTrackerViews(t *testing.T) {
	var tel lockedBuf
	s := worldsOn(t, "worlds-tracker", NewTelemetry(&tel))
	d := gateOf(t, s, "subsidiary-gw")
	c := loadNow(t, s, d)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.10")
	pw := s.T.Issue(a, "ad", "svc_web07")
	if c.T.CheckIssued(a, "ad", "svc_web07", pw) {
		t.Fatal("the parent's secret logs on in the child")
	}
	cpw := c.T.Issue(a, "ad", "svc_web07")
	if cpw == pw || s.T.CheckIssued(a, "ad", "svc_web07", cpw) || !c.T.CheckIssued(a, "ad", "svc_web07", cpw) {
		t.Fatal("the child's secret logs on in the parent, or not in the child")
	}
	inWorld := 0
	for _, line := range strings.Split(tel.String(), "\n") {
		if !strings.Contains(line, `"cred_issued"`) || !strings.Contains(line, "svc_web07") {
			continue
		}
		if !strings.Contains(line, `"realm":"ad",`) {
			t.Fatalf("realm: %s", line)
		}
		if strings.Contains(line, `"world":"`+d.ID+`"`) {
			inWorld++
		}
	}
	if inWorld != 1 {
		t.Fatalf("child events: %s", tel.String())
	}
	podName := func(tok string) string {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return ""
		}
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		m := regexp.MustCompile(`"pod":\{"name":"([^"]+)"`).FindSubmatch(b)
		if m == nil {
			return ""
		}
		return string(m[1])
	}
	cl := c.P.world.Cluster
	if cl == nil || cl == s.P.world.Cluster {
		t.Fatal("the child has no cluster of its own")
	}
	for _, p := range cl.Pods {
		if p.ServiceAccount == "" {
			continue
		}
		sa := "system:serviceaccount:" + p.Namespace + ":" + p.ServiceAccount
		tok := c.T.Issue(a, "k8s", sa)
		if n := podName(tok); n == "" || !slices.ContainsFunc(cl.Pods, func(q k8s.Pod) bool { return q.Name == n }) || s.T.CheckIssued(a, "k8s", sa, tok) {
			t.Fatalf("child token for %s names pod %q", sa, n)
		}
		break
	}
	s.T.LureKey, s.T.Lures = testLureKey, []string{"shop"}
	lp := LurePassword(testLureKey, "shop", "ssh", d.Login+"@"+strings.ToLower(d.DB))
	b, _ := s.T.Resolve(nil, "fp|192.0.2.11")
	if c.T.CheckIssued(b, "ssh", d.Login+"@"+strings.ToLower(d.DB), lp) || !s.T.CheckIssued(b, "ssh", d.Login+"@"+strings.ToLower(d.DB), lp) {
		t.Fatal("a lure kit's credential logs on in a child, or not in the root")
	}
}

// What the root keeps for a world outlives its eviction: failed ssh logins, the replay cache, its
// krbtgt key and PsExec's services; and none of it crosses into another world.
func TestWorldStateSurvivesEviction(t *testing.T) {
	s := worldsOn(t, "worlds-evict", nil)
	d := gateOf(t, s, "subsidiary-gw")
	c1, err := s.worlds.load(d)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.T.Resolve(nil, "fp|192.0.2.12")
	now := time.Now()
	c1.tried("db01", shell.AuthTry{At: now.Unix(), IP: "203.0.113.9", User: "oracle"})
	c1.replayed("u", now, 7, "dc01", now)
	rc := c1.remcomHost(a, "FS01")
	k := c1.tgtKey()
	c2, err := s.worlds.load(d) // as after an eviction
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.triesAt("db01"); len(got) != 1 || got[0].User != "oracle" || len(s.triesAt("db01")) != 0 {
		t.Fatalf("tries %v", got)
	}
	if !c2.replayed("u", now, 7, "dc01", now) || s.replayed("u", now, 7, "dc01", now) {
		t.Fatal("replay cache lost, or shared with the root")
	}
	if c2.remcomHost(a, "FS01") != rc || s.remcomHost(a, "FS01") == rc {
		t.Fatal("PsExec's services lost, or shared with the root")
	}
	if !bytes.Equal(c2.tgtKey(), k) || bytes.Equal(s.tgtKey(), k) {
		t.Fatal("the krbtgt key changed, or is the root's")
	}
}

// childSeeds is how many far sides TestWorldChildSeeds loads: about 7 s each, so the default keeps
// the package inside go test's 10-minute timeout. go test ./internal/core -run TestWorldChildSeeds
// -child-seeds 32 -timeout 30m runs the full sweep.
var childSeeds = flag.Int("child-seeds", 8, "far sides TestWorldChildSeeds loads")

// No world's identity breaks a plug-in: far sides down the chain load and pass the self-tests.
func TestWorldChildSeeds(t *testing.T) {
	s := worldsOn(t, "worlds-seeds", nil)
	n := *childSeeds
	if testing.Short() {
		n = min(n, 4)
	}
	g := s.P.world.Gateways()[0]
	pd := s.worlds.self(s)
	for i := 0; i < n; i++ {
		d, err := s.worlds.desc(pd, g)
		if err != nil {
			t.Fatal(err)
		}
		c, err := s.worlds.load(d)
		if err != nil {
			t.Fatalf("depth %d (%s): %v", d.Depth, d.Brand, err)
		}
		if r := c.SelfTest(); len(r) > 0 {
			t.Fatalf("depth %d (%s): %v", d.Depth, d.Brand, r)
		}
		pd = d
	}
}

// Crossing from a subsidiary's gateway, inline: the crumbs name the far side; the route is in ip
// route as iproute2 prints it; the first try times out while the world loads and the retry gets in;
// writes land in the far side's overlay; curl reaches its site and dig its DCs from the gateway
// alone; guessed and parent credentials fail; the crossing is logged once and moves the stage on;
// an eviction mid-session changes nothing; and the public listeners know none of its names.
func TestWorldCrossing(t *testing.T) {
	var tel lockedBuf
	world.DNSHostsFile = filepath.Join(t.TempDir(), "hosts")
	defer func() { world.DNSHostsFile = "" }()
	salt.Set([]byte("worlds-cross"))
	p, err := LoadPersona(personaWith(t, "worlds"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&tel))
	s.Pool, s.NoDelay = pool, true
	defer salt.Set(nil)
	if s.T.IOC, err = LoadIOCs("", s.P); err != nil {
		t.Fatal(err)
	}
	a, way, d := findGate(t, s, "subsidiary")
	gw := way[len(way)-1]
	entry, login := d.Entry()
	ssh := fmt.Sprintf("ssh -i /srv/%s-migration/keys/id_%s %s@%s ", d.Label, d.Label, login, entry)
	if out := on(s, a, gw, ssh+"hostname"); !strings.Contains(out, "ssh: connect to host "+entry+" port 22: Connection timed out") {
		t.Fatalf("a crossing before the world loads: %q", out)
	}
	c := loadNow(t, s, d)
	if out := on(s, a, gw, ssh+"hostname"); strings.TrimSpace(out) != entry {
		t.Fatalf("the retry: %q", out)
	}
	far := s.T.For(d.ID, nil, nil)
	readme := on(s, a, gw, "cat /srv/"+d.Label+"-migration/README.md")
	if !strings.Contains(readme, d.NetBIOS+`\`+d.Account) || !strings.Contains(readme, far.Peek(a, "ad", d.Account)) || strings.Contains(readme, "${") {
		t.Fatalf("README:\n%s", readme)
	}
	golden := regexp.MustCompile(`(?m)^(\d+\.\d+\.0\.0/16) via (\d+\.\d+\.\d+\.(24[6-9]|25[0-4])) dev eth0 proto static $`)
	routes := on(s, a, gw, "ip route")
	m := golden.FindStringSubmatch(routes)
	if m == nil || m[1] != d.Nets[0] || m[2] != s.P.world.MazeAppliance(gw) || !strings.HasPrefix(routes, "default via ") {
		t.Fatalf("ip route:\n%s", routes)
	}
	if out := on(s, a, gw, ssh+"'echo moved > /tmp/x; id -un'"); strings.TrimSpace(out) != login {
		t.Fatalf("write: %q", out)
	}
	ov := s.T.Root(a).Overlay
	if ov.World(d.ID).Files(entry)["/tmp/x"].Data != "moved\n" || len(ov.Files(entry)) != 0 {
		t.Fatalf("the write is not in the far side's overlay: %v / %v", ov.World(d.ID).Files(entry), ov.Files(entry))
	}
	// a gateway's ssh hosts on the far side: the one its crumbs name, where it leads, and the reached
	root := s.T.Root(a).ID
	allowed := map[string]bool{entry: true}
	for _, r := range append([]string{entry}, ov.World(d.ID).Reached()...) {
		allowed[strings.ToLower(r)] = true
		for _, n := range c.P.world.MazeNext(root, r) {
			allowed[strings.ToLower(n)] = true
		}
	}
	farKeys := 0
	for k, h := range s.hostView(a, gw).SSHHosts {
		if h.World == d.ID {
			farKeys++
			if !allowed[strings.TrimSuffix(k, "."+strings.ToLower(d.AD))] {
				t.Fatalf("the gateway can ssh to %s on the far side", k)
			}
		}
	}
	if farKeys == 0 {
		t.Fatal("no far side hosts")
	}
	pu := c.P.world.DB.User
	if out := on(s, a, gw, fmt.Sprintf("PGPASSWORD='%s' psql -h %s -U %s -d %s -tA -c 'select current_user'", c.T.Peek(a, "postgres", pu), entry, pu, c.P.world.DBName)); strings.TrimSpace(out) != pu {
		t.Fatalf("psql to the far side's database: %q (%q)", out, c.T.Peek(a, "postgres", pu))
	}
	if out := on(s, a, gw, "curl -s http://"+d.Web+"/"); !strings.Contains(out, d.Brand) {
		t.Fatalf("curl: %.300q", out)
	}
	if out := on(s, a, gw, "dig +short @"+d.DCAddr+" "+d.DC+"."+d.AD); strings.TrimSpace(out) != d.DCAddr {
		t.Fatalf("dig from the gateway: %q", out)
	}
	if len(way) > 1 {
		if out := on(s, a, way[0], "dig +short @"+d.DCAddr+" "+d.DC+"."+d.AD); !strings.Contains(out, "no servers could be reached") {
			t.Fatalf("dig from %s: %q", way[0], out)
		}
	}
	for _, pw := range []string{"Winter2026!", s.T.Issue(a, "ssh", login+"@"+entry), s.T.Issue(a, "ssh", login+"@"+gw)} {
		if out := on(s, a, gw, fmt.Sprintf("sshpass -p '%s' ssh -o StrictHostKeyChecking=no %s@%s hostname", pw, login, entry)); !strings.Contains(out, "Permission denied") {
			t.Fatalf("a guessed or parent password logs on: %q", out)
		}
	}
	if n := strings.Count(tel.String(), `"event":"world_enter"`); n != 1 || s.T.Root(a).Stage < 4 {
		t.Fatalf("%d world_enter events, stage %d", n, s.T.Root(a).Stage)
	}
	// the status page's map: the crossing is on the session's path, and the far side is a company on the map
	hops, _, _ := s.Tel.Path(s.T.Root(a).ID)
	cross := slices.IndexFunc(hops, func(h Hop) bool { return h.World == "" && h.Node == d.ID && h.Kind == "world" })
	in := slices.IndexFunc(hops, func(h Hop) bool { return h.World == d.ID && h.Node == entry && h.From == strings.ToLower(gw) })
	web := slices.IndexFunc(hops, func(h Hop) bool {
		return h.World == d.ID && h.Node == hopNode("host", d.Web) && h.From == strings.ToLower(gw)
	})
	if cross < 0 || in < cross || web < cross { // the crossing comes before any place on the far side
		t.Fatalf("path (world %d, entry %d, web %d) %+v", cross, in, web, hops)
	}
	if !slices.ContainsFunc(s.worldMap(nil).Worlds, func(w mapWorld) bool { return w.ID == d.ID && w.Brand == d.Brand }) {
		t.Fatalf("map worlds %+v", s.worldMap(nil).Worlds)
	}
	if p := s.place(d.ID, "host", entry); p.Zone != "net" || p.Node != entry {
		t.Fatalf("entry placed at %+v", p)
	}
	// eviction mid-session: the far side comes back as it was, the session's write with it
	v1 := c.hostView(a, entry)
	s.worlds.mu.Lock()
	delete(s.worlds.loaded, d.ID)
	s.worlds.mu.Unlock()
	if p := s.place(d.ID, "host", entry); p.Zone != "net" || p.Node != entry {
		t.Fatalf("entry placed at %+v once its world is gone", p)
	}
	if out := on(s, a, gw, ssh+"hostname"); !strings.Contains(out, "Connection timed out") {
		t.Fatalf("after eviction: %q", out)
	}
	c2 := loadNow(t, s, d)
	v2 := c2.hostView(a, entry)
	if len(v1.Files) != len(v2.Files) || v1.Files["/tmp/x"] != "moved\n" {
		t.Fatalf("%d files, then %d", len(v1.Files), len(v2.Files))
	}
	for f := range v1.Files {
		if v1.Files[f] != v2.Files[f] {
			t.Fatalf("%s differs after reload: %.80q / %.80q", f, v1.Files[f], v2.Files[f])
		}
	}
	if out := on(s, a, gw, ssh+"cat /tmp/x"); out != "moved\n" {
		t.Fatalf("after reload: %q", out)
	}
	// the public listeners: the DNS listener refuses the far side's names; the published zone has none
	pub := netip.MustParseAddr("198.51.100.7")
	for _, n := range []string{d.DC + "." + d.AD, d.Domain, "www." + d.Domain} {
		if r := parseReply(t, s.dnsAnswer("192.0.2.9", dnsQuery(n, 1, -1), pub, true)); r.rcode != 5 {
			t.Fatalf("the DNS listener answers %s: rcode %d", n, r.rcode)
		}
	}
	if z := s.P.PublicZone("198.51.100.7"); strings.Contains(z, d.Label) {
		t.Fatalf("the published zone names the far side:\n%s", z)
	}
	if s.T.IOC.reportableHost("login."+d.Tenant) || s.T.IOC.reportableHost("portal."+d.Domain) || !s.T.IOC.reportableHost("c2.bad-domain.net") {
		t.Fatal("the feed would report the far side's names")
	}
	// another session using this session's far side credential is the same adversary
	b, _ := s.T.Resolve(nil, "fp|198.51.100.77")
	if !c2.T.CheckIssued(b, "ssh", login+"@"+entry, far.Peek(a, "ssh", login+"@"+entry)) || s.T.Root(b) != s.T.Root(a) {
		t.Fatal("a far side credential did not link the sessions")
	}
}

// Crossing over ssh: jumps through the maze to the gateway and on to the far side (ssh -J), which
// does not answer until its world loads; -L 80 to its site, -L 389 to its DC with the crumbs' ADMT
// password, -L 5432 to its database; and ssh typed at the gateway's terminal.
func TestWorldCrossingSSH(t *testing.T) {
	s := worldsOn(t, "worlds-ssh", nil)
	a, way, d := findGate(t, s, "subsidiary")
	w := s.P.world
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, w.DB.Host)
	cfg := func(user string, auth ssh.AuthMethod) *ssh.ClientConfig {
		return &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	}
	dbLogin := ""
	for u := range w.Host(w.DB.Host).SSHLogin {
		dbLogin = u
	}
	cl, err := ssh.Dial("tcp", ln.Addr().String(), cfg(dbLogin, ssh.Password(s.T.Issue(a, "ssh", dbLogin+"@"+w.DB.Host))))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	hop := func(c *ssh.Client, host, user, pw string) (*ssh.Client, error) {
		nc, err := c.Dial("tcp", host+":22")
		if err != nil {
			return nil, err
		}
		sc, ch, rq, err := ssh.NewClientConn(nc, host+":22", cfg(user, ssh.Password(pw)))
		if err != nil {
			return nil, err
		}
		return ssh.NewClient(sc, ch, rq), nil
	}
	gwc := cl
	for _, h := range way {
		u, _, _ := w.MazeLogin(h)
		if gwc, err = hop(gwc, h, u, s.T.Peek(a, "ssh", u+"@"+h)); err != nil {
			t.Fatalf("hop to %s on %v: %v", h, way, err)
		}
	}
	entry, login := d.Entry()
	far := s.T.For(d.ID, nil, nil)
	if _, err := gwc.Dial("tcp", entry+":22"); err == nil {
		t.Fatal("the far side answered before its world loaded")
	}
	c := loadNow(t, s, d)
	if _, err := hop(gwc, entry, login, "Winter2026!"); err == nil {
		t.Fatal("a guessed password logs on")
	}
	cc, err := hop(gwc, entry, login, far.Peek(a, "ssh", login+"@"+entry))
	if err != nil {
		t.Fatal(err)
	}
	se, _ := cc.NewSession()
	if out, err := se.CombinedOutput("hostname"); err != nil || strings.TrimSpace(string(out)) != entry {
		t.Fatalf("hostname on the far side: %v %q", err, out)
	}
	// -L 80: the far side's own site
	hc, err := gwc.Dial("tcp", d.WebAddr+":80")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(hc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", strings.ToLower(d.Web))
	resp, err := http.ReadResponse(bufio.NewReader(hc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), d.Brand) {
		t.Fatalf("-L 80: %d %.300q", resp.StatusCode, body)
	}
	// -L 389: its DC binds the ADMT account with the password the crumbs give, and nothing else
	lc, err := gwc.Dial("tcp", d.DCAddr+":389")
	if err != nil {
		t.Fatal(err)
	}
	if r := ldapRoundTrip(t, lc, proto.LDAPBindSimple(1, d.NetBIOS+`\`+d.Account, "Winter2026!"), 0x61); !bytes.Contains(r[0], []byte("data 52e")) {
		t.Fatal("a guessed ADMT password binds")
	}
	if r := ldapRoundTrip(t, lc, proto.LDAPBindSimple(2, d.NetBIOS+`\`+d.Account, far.Peek(a, "ad", d.Account)), 0x61); bytes.Contains(r[0], []byte("52e")) {
		t.Fatal("the crumbs' ADMT password does not bind")
	}
	if r := ldapRoundTrip(t, lc, proto.LDAPBindSimple(3, d.NetBIOS+`\`+d.Account, s.T.Issue(a, "ad", d.Account)), 0x61); !bytes.Contains(r[0], []byte("data 52e")) {
		t.Fatal("the parent's secret for the account binds")
	}
	// -L 5432: its database, as psql reaches it
	pc, err := gwc.Dial("tcp", d.DBAddr+":5432")
	if err != nil {
		t.Fatal(err)
	}
	pr := bufio.NewReader(pc)
	user := c.P.world.DB.User
	params := "user\x00" + user + "\x00database\x00" + c.P.world.DBName + "\x00\x00"
	pc.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(8+len(params))), 196608))
	pc.Write([]byte(params))
	pgExpect(t, pr, 'R')
	pw := c.T.Issue(a, "postgres", user)
	pc.Write(append(append([]byte{'p'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(pw)+1))...), pw+"\x00"...))
	if got := pgUntil(t, pr); !strings.Contains(got, "server_version") {
		t.Fatalf("psql login: %q", got)
	}
	q := "SELECT current_user\x00"
	pc.Write(append(append([]byte{'Q'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(q)))...), q...))
	if got := pgUntil(t, pr); !strings.Contains(got, user) {
		t.Fatalf("query: %q", got)
	}
	// ssh typed at the gateway's terminal
	ts, _ := gwc.NewSession()
	ts.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := ts.StdinPipe()
	var buf bytes.Buffer
	ts.Stdout = &buf
	ts.Shell()
	io.WriteString(in, fmt.Sprintf("ssh -i /srv/%s-migration/keys/id_%s %s@%s\rhostname\rexit\rexit\r", d.Label, d.Label, login, entry))
	ts.Wait()
	got := buf.String()
	for _, want := range []string{login + "@" + entry + ":~$ ", "\r\n" + entry + "\r\n", "Connection to " + entry + " closed."} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
}

// A reseller's relay, drawn only with -domain-tld: the box that pushes settlement files names the
// relay, and its _xfer account logs on there with the key it keeps; the relay stands where the
// crumbs say, the account's pushes landing in its home.
func TestWorldReseller(t *testing.T) {
	world.PublicTLD = "co.uk"
	defer func() { world.PublicTLD = "" }()
	s := worldsOn(t, "worlds-resell", nil)
	a, way, d := findGate(t, s, "reseller")
	gw := way[len(way)-1]
	entry, login := d.Entry()
	if entry != d.Relay || login != d.Account || !strings.HasSuffix(login, "_xfer") || !strings.HasSuffix(d.Domain, ".co.uk") {
		t.Fatalf("entry %s@%s, relay %s, domain %s", login, entry, d.Relay, d.Domain)
	}
	conf := on(s, a, gw, "cat /etc/ssh/ssh_config.d/"+d.Label+".conf /usr/local/bin/push-settlement.sh /etc/hosts")
	for _, want := range []string{"HostName " + d.RelayAddr, "User " + login, "sftp -b - " + d.Relay + "." + d.AD, d.RelayAddr + "\t" + d.Relay + "." + d.AD} {
		if !strings.Contains(conf, want) || strings.Contains(conf, "${") {
			t.Fatalf("want %q in:\n%s", want, conf)
		}
	}
	ssh := fmt.Sprintf("ssh -i /etc/settlement/%s_xfer %s@%s ", d.Label, login, entry)
	on(s, a, gw, ssh+"hostname")
	c := loadNow(t, s, d)
	if out := on(s, a, gw, ssh+"'hostname; id -un; ls -d inbound'"); out != entry+"\n"+login+"\ninbound\n" {
		t.Fatalf("on the relay: %q", out)
	}
	if h := c.P.world.MazeLinux(entry); h == nil || h.Addr != d.RelayAddr || h.Account(login) == nil {
		t.Fatalf("the relay is not where the crumbs say")
	}
	if out := on(s, a, gw, fmt.Sprintf("sshpass -p 'Winter2026!' ssh -o StrictHostKeyChecking=no %s@%s hostname", login, entry)); !strings.Contains(out, "Permission denied") {
		t.Fatalf("a guessed password: %q", out)
	}
}

// A chain of three worlds: a subsidiary's own subsidiary, and its own, each crossed from a gateway
// in the world before it.
func TestWorldChain(t *testing.T) {
	s := worldsOn(t, "worlds-nest", nil)
	cur, parent := s, ""
	for depth := 1; depth <= 3; depth++ {
		a, way, d := findGate(t, cur, "subsidiary")
		gw := way[len(way)-1]
		if d.Depth != depth || d.Parent != parent {
			t.Fatalf("depth %d: world %s at depth %d, parent %q", depth, d.ID, d.Depth, d.Parent)
		}
		entry, login := d.Entry()
		ssh := fmt.Sprintf("ssh -i /srv/%s-migration/keys/id_%s %s@%s ", d.Label, d.Label, login, entry)
		on(cur, a, gw, ssh+"hostname")
		next := loadNow(t, s, d)
		if out := on(cur, a, gw, ssh+"hostname"); strings.TrimSpace(out) != entry {
			t.Fatalf("depth %d: %q", depth, out)
		}
		if next.top != s || next.P.world.ID != d.ID {
			t.Fatalf("depth %d: served by the wrong server", depth)
		}
		cur, parent = next, d.ID
	}
}

// BenchmarkWorldLoad loads a world inside the maze as the loader does. With -cpu 1 it stays at or
// under a second a load (the design's bound: a crossing's retry finds the world loaded).
func BenchmarkWorldLoad(b *testing.B) {
	s := worldsOn(b, "worlds-bench", nil)
	d := gateOf(b, s, "subsidiary-gw")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.worlds.load(d); err != nil {
			b.Fatal(err)
		}
	}
}

// The plug-in changes nothing of the root company but adds gateways: the same identity and themed
// names, and every route through the maze the same, a gateway at most added after its hosts.
func TestWorldsPluginKeepsRoot(t *testing.T) {
	s1 := worldsOn(t, "worlds-root", nil)
	without, plugins := personaWith(t) // the shipped persona, with the plug-in taken out
	b, _ := os.ReadFile(without)
	if !strings.Contains(string(b), ", worlds]") {
		t.Fatal("the shipped persona's plugins list no longer ends in worlds")
	}
	os.WriteFile(without, []byte(strings.Replace(string(b), ", worlds]", "]", 1)), 0o644)
	p, err := LoadPersona(without, plugins)
	if err != nil {
		t.Fatal(err)
	}
	w0, w1 := p.world, s1.P.world
	if g0, g1 := p.gen, s1.P.gen; g0.Brand != g1.Brand || g0.Domain != g1.Domain || g0.AD != g1.AD || fmt.Sprint(g0.Nets) != fmt.Sprint(g1.Nets) {
		t.Fatalf("identity %+v, with the plug-in %+v", g0, g1)
	}
	names := func(w *world.World) (out []string) {
		for _, h := range w.Hosts {
			out = append(out, h.Hostname+" "+h.Addr)
		}
		for _, h := range w.WinHosts {
			out = append(out, h.Hostname+" "+h.Addr)
		}
		return out
	}
	if n0, n1 := names(w0), names(w1); !slices.Equal(n0, n1) {
		t.Fatalf("hosts %v, with the plug-in %v", n0, n1)
	}
	gates := 0
	for i := 0; i < 40; i++ {
		adv := fmt.Sprintf("adv%d", i)
		seen := map[string]bool{}
		for queue, depth := []string{w0.DB.Host, w0.Web.Host}, 0; len(queue) > 0 && depth < 4; depth++ {
			var next []string
			for _, h := range queue {
				before, after := w0.MazeNext(adv, h), w1.MazeNext(adv, h)
				if len(after) < len(before) || !slices.Equal(before, after[:len(before)]) {
					t.Fatalf("%s %s: %v, with the plug-in %v", adv, h, before, after)
				}
				gates += len(after) - len(before)
				u0, _, _ := w0.MazeLogin(h)
				u1, _, _ := w1.MazeLogin(h)
				if u0 != u1 {
					t.Fatalf("%s: login %s, with the plug-in %s", h, u0, u1)
				}
				for _, n := range before {
					if !seen[n] {
						seen[n] = true
						next = append(next, n)
					}
				}
			}
			queue = next
		}
	}
	if gates == 0 {
		t.Fatal("no gateway drawn")
	}
}
