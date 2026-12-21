package world

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Gateways into other companies: generated Linux hosts of a gateway role (a migration box with a
// route to an acquired subsidiary, a relay that pushes reports to a reseller) whose far side is a
// world of its own, loaded by the core when someone crosses.

// mazeGates are the gateway hosts a generated host of kind k0 leads to, after its other next hosts:
// for each gateway role that lists k0's role in from, one host of one of its kinds in rate of each
// hundred adversary and host pairs. Kinds more than one tier above k0 are never drawn.
func (w *World) mazeGates(adversary, host string, k0 *mazeKind) []string {
	var out []string
	for _, g := range w.Gateways() {
		if !slices.Contains(g.From, k0.role) || g.tier > k0.tier+1 {
			continue
		}
		x := w.mazeHash(adversary, host, "gw", g.Role)
		if x%100 >= uint64(g.Rate) {
			continue
		}
		kind := g.Kinds[(x>>8)%uint64(len(g.Kinds))]
		out = append(out, w.mazeNamed(kind, 2+int((x>>16)%38)))
	}
	return out
}

// Gateways are the world's gateway roles, in role order: each leads to one far side.
func (w *World) Gateways() []*Gateway {
	if w.maze == nil {
		return nil
	}
	var out []*Gateway
	for _, k := range w.maze.gates {
		if !slices.Contains(out, k.gate) {
			out = append(out, k.gate)
		}
	}
	slices.SortFunc(out, func(a, b *Gateway) int { return strings.Compare(a.Role, b.Role) })
	return out
}

// MazeGate is the gateway role of a generated host of a gateway kind, nil for any other host.
func (w *World) MazeGate(host string) *Gateway {
	if k, _, ok := w.mazeKindOf(host); ok {
		return k.gate
	}
	return nil
}

// MazeAppliance is the VPN appliance a gateway host's route to its far side goes via: the first
// address at offsets 246-254 of its subnet that no host of the world has or the registry gave away.
// "" for any other host.
func (w *World) MazeAppliance(host string) string {
	k, _, ok := w.mazeKindOf(host)
	if !ok || k.gate == nil {
		return ""
	}
	a, err := netip.ParseAddr(w.mazeAddrOf(host))
	if err != nil {
		return ""
	}
	p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", a, min(max(k.lin.host.Prefix, 16), 24)))
	if k.lin.host.Prefix == 0 || err != nil {
		p = netip.PrefixFrom(a, 24)
	}
	base := v4u(p.Masked().Addr())
	r := &w.dns
	r.mu.Lock()
	defer r.mu.Unlock()
	w.loadHosts()
	used := w.mazeUsed("")
	for off := uint32(246); off <= 254; off++ {
		if s := u4(base + off).String(); !used[s] && !r.taken[s] {
			return s
		}
	}
	return ""
}
