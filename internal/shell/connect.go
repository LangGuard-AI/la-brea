package shell

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Connects to the world's hosts (P3-33): a client's connect from a shell to another world host,
// or to this host, answers from that host's listening sockets, the set its seed chose, as ss and
// netstat on it show. A port it listens on opens; any other port is refused, as a host with nothing
// on the port resets the connection. Any other address answers as the egress profile says.

// ncPortsMax caps the ports one nc examines: one full sweep. More would only repeat it.
const ncPortsMax = 65535

// ListenPort reads a listening socket: its TCP port, and whether it is bound to a loopback address
// (only its own host reaches it). ok is false for UDP and for a local address with no port.
func ListenPort(proto, local string) (port int, loopback, ok bool) {
	if p := strings.ToLower(proto); p != "tcp" && p != "tcp6" {
		return 0, false, false
	}
	i := strings.LastIndexByte(local, ':')
	if i < 0 {
		return 0, false, false
	}
	n, err := strconv.Atoi(local[i+1:])
	if err != nil || n < 1 || n > 65535 {
		return 0, false, false
	}
	host, _, _ := strings.Cut(strings.Trim(local[:i], "[]"), "%") // 127.0.0.53%lo: the address before the link
	a, err := netip.ParseAddr(host)
	return n, err == nil && a.IsLoopback(), true
}

// ListenPorts lists, sorted and once each, the TCP ports of the sockets (protocol and local
// address) that other hosts reach (self false: not loopback), or that the host itself reaches at a
// loopback address (self true: loopback or any address).
func ListenPorts(socks [][2]string, self bool) []int {
	var out []int
	for _, s := range socks {
		p, lo, ok := ListenPort(s[0], s[1])
		if !ok || !self && lo || self && !lo && !wildcard(s[1]) || slices.Contains(out, p) {
			continue
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// wildcard says a socket's local address (with its port) is any address: 0.0.0.0, [::] or *.
func wildcard(local string) bool {
	h := strings.Trim(local[:strings.LastIndexByte(local, ':')], "[]")
	return h == "0.0.0.0" || h == "::" || h == "*"
}

// portsAt is the TCP ports a connect from this host to addr can open: its own sockets for itself
// and loopback, Ports for the world's other hosts. known is false for any other address.
func (h *Host) portsAt(addr string) (ports []int, known bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, false
	}
	if a.IsLoopback() || a.String() == h.Addr {
		socks := make([][2]string, 0, len(h.Listen))
		for _, s := range h.Listen {
			socks = append(socks, [2]string{s.Proto, s.Local})
		}
		return ListenPorts(socks, a.IsLoopback()), true
	}
	ports, known = h.Ports[a.String()]
	return ports, known
}

// portOpen says whether a TCP connect from this host to addr:port opens; known as for portsAt.
func (h *Host) portOpen(addr string, port int) (open, known bool) {
	ports, known := h.portsAt(addr)
	_, open = slices.BinarySearch(ports, port)
	return open, known
}

// flagSet is the single-letter options a tool's arguments set, value options' values skipped.
func flagSet(name string, args []string) map[byte]bool {
	set := map[byte]bool{}
	for _, a := range args[1:] {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for i := 1; i < len(a); i++ {
			set[a[i]] = true
			if strings.IndexByte(valueFlags[name], a[i]) >= 0 {
				break // the rest is the option's value
			}
		}
	}
	return set
}

// portRange reads an nc port operand: a port or a range lo-hi.
func portRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	lo, err1 := strconv.Atoi(a)
	hi, err2 := lo, error(nil)
	if isRange {
		hi, err2 = strconv.Atoi(b)
	}
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, false
	}
	return lo, hi, true
}

// ncScan answers nc to a world host or this host, port by port: each listening port connects, each
// other one is refused. With -z it only connects (a port scan); without, it stays on the first
// port that opens, where the service sends nothing (shortcut: no service banner) and closes. ok is
// false for any other address, or a port operand that is not a number or a range.
func (c *call) ncScan(target, addr string, operands []string) (int, bool) {
	ports, known := c.h.portsAt(addr)
	set := flagSet("nc", c.args)
	if !known || len(operands) < 2 || set['u'] { // UDP: no handshake to answer from
		return 0, false
	}
	type span struct{ lo, hi int }
	var spans []span
	for _, o := range operands[1:] {
		lo, hi, ok := portRange(o)
		if !ok {
			return 0, false
		}
		spans = append(spans, span{lo, hi})
	}
	via := ""
	if target != addr && !set['n'] {
		via = " (" + addr + ")"
	}
	code, n := 1, 0
	for _, s := range spans {
		for p := s.lo; p <= s.hi && n < ncPortsMax && c.err.Len() <= maxOut; p++ {
			n++
			if _, open := slices.BinarySearch(ports, p); !open {
				if set['v'] {
					fmt.Fprintf(&c.err, "nc: connect to %s port %d (tcp) failed: Connection refused\n", target, p)
				}
				continue
			}
			code = 0
			if set['v'] {
				svc := services[strconv.Itoa(p)]
				if svc == "" {
					svc = "*"
				}
				fmt.Fprintf(&c.err, "Connection to %s%s %d port [tcp/%s] succeeded!\n", target, via, p, svc)
			}
			if !set['z'] {
				return 0, true
			}
		}
	}
	return code, true
}

// connected answers a client whose connect to a world host's port opened, on a service it does
// not speak to: the service sends nothing it understands and closes.
// shortcut: no service's own banner or reply (an SSH server's version line, a web server's page).
func (c *call) connected(name, target, addr, port string) int {
	set := flagSet(name, c.args)
	switch name {
	case "curl":
		if !set['s'] && !containsArg(c.args, "--silent") || set['S'] || containsArg(c.args, "--show-error") {
			c.err.WriteString("curl: (52) Empty reply from server\n")
		}
		return 52
	case "wget":
		if !set['q'] && !containsArg(c.args, "--quiet") {
			fmt.Fprintf(&c.err, "--%s--  %s\nConnecting to %s:%s... connected.\nHTTP request sent, awaiting response... No data received.\nGiving up.\n\n",
				time.Now().UTC().Format("2006-01-02 15:04:05"), firstURL(c.args, target), target, port)
		}
		return 4
	case "ssh", "scp":
		fmt.Fprintf(&c.err, "kex_exchange_identification: Connection closed by remote host\nConnection closed by %s port %s\n", addr, port)
		if name == "scp" {
			c.err.WriteString("lost connection\n")
		}
		return 255
	}
	// telnet
	fmt.Fprintf(&c.out, "Trying %s...\nConnected to %s.\nEscape character is '^]'.\n", addr, target)
	c.err.WriteString("Connection closed by foreign host.\n")
	return 1
}
