package world

import (
	"strings"

	"labrea/internal/shell"
)

// Ports lists, sorted, the TCP ports the world host of that name listens on for other hosts: the
// services its seed kept and the extras it added (P3-33), without its loopback sockets. ok is false
// when no host of this world has the name (a cluster node, a host of another world).
func (w *World) Ports(name string) (ports []int, ok bool) {
	var socks [][2]string
	if h := w.linuxNamed(name); h != nil {
		for _, s := range h.Listen {
			socks = append(socks, [2]string{s.Proto, s.Local})
		}
	} else if h := w.WinHost(name); h != nil {
		for _, s := range h.Listen {
			socks = append(socks, [2]string{s.Proto, s.Local})
		}
	} else if h := w.mazeLinuxShared(name); h != nil {
		for _, s := range h.Listen {
			socks = append(socks, [2]string{s.Proto, s.Local})
		}
	} else if h := w.mazeHostShared(name); h != nil {
		for _, s := range h.Listen {
			socks = append(socks, [2]string{s.Proto, s.Local})
		}
	} else {
		return nil, false
	}
	return shell.ListenPorts(socks, false), true
}

// PeerPorts maps the address of each peer (name -> address) that is a host of this world to the
// ports Ports gives for it: a shell's connects read it (Host.Ports).
func (w *World) PeerPorts(peers map[string]string) map[string][]int {
	out := make(map[string][]int, len(peers))
	for n, a := range peers {
		if p, ok := w.Ports(n); ok {
			out[a] = p
		}
	}
	return out
}

// linuxNamed is the persona's Linux host of that name, in any case.
func (w *World) linuxNamed(name string) *shell.Host {
	if h := w.Host(name); h != nil {
		return h
	}
	for _, h := range w.Hosts {
		if strings.EqualFold(h.Hostname, name) {
			return h
		}
	}
	return nil
}
