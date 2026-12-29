package core

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Operator traffic: requests from the operator's own addresses (-operator-nets). They are served
// as any other, and their events are logged with operator:true, but they never count, never reach
// the webhook, never go into the threat intelligence feed and never join a cluster.

// operatorNetsMax bounds the entries -operator-nets takes.
const operatorNetsMax = 256

// interfaceAddrs is net.InterfaceAddrs; a variable for the tests.
var interfaceAddrs = net.InterfaceAddrs

// OperatorNets parses -operator-nets. own adds the interface addresses (net.InterfaceAddrs, each as
// a /32 or /128, not its subnet), 127.0.0.0/8, ::1/128 and the addresses in extra (listen hosts,
// -public-ip, -dns-dc-addr) that parse as IPs. "" and "none" give nil.
func OperatorNets(spec string, extra []string) ([]netip.Prefix, error) {
	items := strings.Split(spec, ",")
	if len(items) > operatorNetsMax {
		return nil, fmt.Errorf("more than %d entries: use CIDRs", operatorNetsMax)
	}
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		if p = p.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	host := func(a netip.Addr) netip.Prefix {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen())
	}
	for _, it := range items {
		switch it = strings.ToLower(strings.TrimSpace(it)); it {
		case "", "none":
		case "own":
			addrs, _ := interfaceAddrs()
			for _, x := range addrs {
				if n, ok := x.(*net.IPNet); ok {
					if a, ok := netip.AddrFromSlice(n.IP); ok {
						add(host(a))
					}
				}
			}
			add(netip.MustParsePrefix("127.0.0.0/8"))
			add(netip.MustParsePrefix("::1/128"))
			for _, e := range extra {
				if a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(e), "[]")); err == nil && !a.IsUnspecified() {
					add(host(a))
				}
			}
		default:
			if p, err := netip.ParsePrefix(it); err == nil {
				if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
					return nil, fmt.Errorf("%s is too broad", p)
				}
				add(p)
			} else if a, err := netip.ParseAddr(it); err == nil {
				add(host(a))
			} else {
				return nil, fmt.Errorf("%q: give own, none, an IP address or a CIDR", it)
			}
		}
	}
	return out, nil
}

// SetOperatorNets sets the operator networks. Call it before serving; it is read without a lock.
func (t *Tracker) SetOperatorNets(p []netip.Prefix) {
	t.opNets = slices.Clone(p)
}

// OperatorNets lists the operator networks, for the status page.
func (t *Tracker) OperatorNets() []string {
	var out []string
	for _, p := range t.opNets {
		out = append(out, p.String())
	}
	return out
}

// isOpAddr reports whether ip is inside the operator networks. A seep key's address part
// (site/addr, seepFP) counts as its attested address; an IPv6 one stands for its whole /64, so only
// an operator net of /64 or wider holds it.
func (t *Tracker) isOpAddr(ip string) bool {
	if len(t.opNets) == 0 || ip == "" {
		return false
	}
	i := strings.IndexByte(ip, '/')
	a, err := netip.ParseAddr(ip[i+1:])
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(t.opNets, func(p netip.Prefix) bool { return p.Contains(a) && (i < 0 || a.Is4() || p.Bits() <= 64) })
}

// isOpID reports whether adversary id is the operator's. It takes only ann.mu.
func (t *Tracker) isOpID(id string) bool {
	if id == "" {
		return false
	}
	t.ann.mu.Lock()
	defer t.ann.mu.Unlock()
	return t.ann.ops[id]
}
