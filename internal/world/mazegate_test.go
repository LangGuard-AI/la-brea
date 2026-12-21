package world

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"labrea/internal/shell"

	"gopkg.in/yaml.v3"
)

// gateWorld is the shipped persona with the worlds plug-in's roles, its far sides' domains ending
// in tld ("" none); pub is the operator's -domain-tld while it parses.
func gateWorld(t *testing.T, tld, pub string) *World {
	t.Helper()
	const path = "../../personas/brindlewood/world.yaml"
	var pl struct{ Maze []MazeRole }
	b, err := os.ReadFile("../../plugins/worlds/plugin.yaml")
	if err == nil {
		err = yaml.Unmarshal(b, &pl)
	}
	if err != nil || len(pl.Maze) != 2 {
		t.Fatalf("worlds plug-in: %v, %d roles", err, len(pl.Maze))
	}
	o := RootOpts()
	o.ChildTLD = tld
	c, err := LoadChoices("../../personas/brindlewood", o)
	b, _ = os.ReadFile(path)
	if err == nil {
		b, err = c.Expand(path, b)
	}
	if err != nil {
		t.Fatal(err)
	}
	PublicTLD = pub
	defer func() { PublicTLD = "" }()
	w, err := ParseWith(path, b, Plugged{Roles: pl.Maze, Opts: o})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// TestMazeGateDraw: gateways join a route after its other next hosts, at the role's rate per
// adversary and host, never more than a tier up and never from a persona host; their appliance sits
// at offsets 246-254 of the subnet, clear of every host; a far side needs a domain, and a reseller
// the operator's own.
func TestMazeGateDraw(t *testing.T) {
	const path = "../../personas/brindlewood/world.yaml"
	w0, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if w := gateWorld(t, "", ""); len(w.Gateways()) != 0 {
		t.Fatal("gateways without a domain for their far sides")
	}
	if w := gateWorld(t, "example", ""); len(w.Gateways()) != 0 {
		t.Fatal("gateways under a reserved name")
	}
	if g := gateWorld(t, "brindlewoodpay.co.uk", "").Gateways(); len(g) != 1 || g[0].NeedsDomain {
		t.Fatalf("without -domain-tld: %d gateways", len(g))
	}
	w := gateWorld(t, "co.uk", "co.uk")
	gates := w.Gateways()
	if len(gates) != 2 || gates[0].Role != "reseller-relay" || gates[1].Role != "subsidiary-gw" {
		t.Fatalf("gateways %v", gates)
	}
	for _, h := range slices.Concat(hostNames(w), []string{w.DB.Host}) { // a persona host's next hosts are its neighbours'
		for _, a := range []string{"a1", "a2", "a3"} {
			if slices.ContainsFunc(w.MazeNext(a, h), func(n string) bool { return w.MazeGate(n) != nil }) {
				t.Fatalf("persona host %s leads to a gateway", h)
			}
		}
	}
	persona := map[string]bool{}
	for _, h := range w.Hosts {
		persona[h.Addr] = true
	}
	for _, h := range w.WinHosts {
		persona[h.Addr] = true
	}
	// generated hosts of every role, from a walk of the maze
	var hosts []string
	seen := map[string]bool{}
	for queue := []string{"BWP-WEB01", w.DB.Host}; len(queue) > 0 && len(hosts) < 600; queue = queue[1:] {
		for _, n := range w0.MazeNext("walk", queue[0]) {
			if !seen[n] {
				seen[n] = true
				hosts = append(hosts, n)
				queue = append(queue, n)
			}
		}
	}
	pairs, drawn := map[string]int{}, map[string]int{}
	for i := 0; i < 60; i++ {
		adv := fmt.Sprintf("adv%d", i)
		for _, h := range hosts {
			before, after := w0.MazeNext(adv, h), w.MazeNext(adv, h)
			if len(after) < len(before) || !slices.Equal(before, after[:len(before)]) {
				t.Fatalf("%s %s: %v is not a prefix of %v", adv, h, before, after)
			}
			k0, _, _ := w.mazeKindOf(h)
			for _, g := range gates {
				if slices.Contains(g.From, k0.role) && g.tier <= k0.tier+1 {
					pairs[g.Role]++
				}
			}
			for _, n := range after[len(before):] {
				g := w.MazeGate(n)
				if g == nil {
					t.Fatalf("%s leads to %s after its own next hosts, not a gateway", h, n)
				}
				if !slices.Contains(g.From, k0.role) || g.tier > k0.tier+1 {
					t.Fatalf("%s (%s, tier %d) leads to gateway %s (tier %d)", h, k0.role, k0.tier, n, g.tier)
				}
				drawn[g.Role]++
				via, err := netip.ParseAddr(w.MazeAppliance(n))
				if err != nil {
					t.Fatalf("%s: no appliance", n)
				}
				own := netip.MustParseAddr(w.mazeAddrOf(n))
				if b := via.As4(); b[3] < 246 || b[3] > 254 || !netip.PrefixFrom(own, 24).Masked().Contains(via) || via == own || persona[via.String()] {
					t.Fatalf("%s at %s: appliance %s", n, own, via)
				}
			}
		}
	}
	for _, g := range gates {
		if pairs[g.Role] < 5000 {
			t.Fatalf("%s: only %d pairs", g.Role, pairs[g.Role])
		}
		if r := float64(drawn[g.Role]) / float64(pairs[g.Role]) * 100; r < float64(g.Rate-3) || r > float64(g.Rate+3) {
			t.Fatalf("%s drawn in %.1f%% of %d pairs, want %d%%", g.Role, r, pairs[g.Role], g.Rate)
		}
	}
	for _, h := range hosts { // no generated host takes an appliance's address
		if b := netip.MustParseAddr(w.mazeAddrOf(h)).As4(); b[3] >= 246 {
			t.Fatalf("%s at %s", h, w.mazeAddrOf(h))
		}
	}
}

func hostNames(w *World) []string {
	var out []string
	for _, h := range w.WinHosts {
		out = append(out, h.Hostname)
	}
	for _, h := range w.Hosts {
		out = append(out, h.Hostname)
	}
	return out
}

// A session's overlay in a world inside the maze spends the session's quota, and a merge keeps it.
func TestOverlayWorld(t *testing.T) {
	o, other := &Overlay{}, &Overlay{}
	before := o.QuotaLeft()
	c := o.World("a1b2c3d4e5f6")
	c.PutFiles("db01", map[string]shell.Change{"/tmp/x": {Data: strings.Repeat("x", 4096)}})
	if o.World("a1b2c3d4e5f6") != c || o.QuotaLeft() > before-4096 || c.QuotaLeft() != o.QuotaLeft() || len(o.Files("db01")) != 0 {
		t.Fatalf("quota %d of %d, the world's %d", o.QuotaLeft(), before, c.QuotaLeft())
	}
	other.MergeFrom(o)
	if other.World("a1b2c3d4e5f6").Files("db01")["/tmp/x"].Data == "" {
		t.Fatal("a merge lost the world's changes")
	}
	o.Release()
	other.Release()
}
