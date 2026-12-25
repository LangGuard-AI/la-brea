package winshell

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"labrea/internal/shell"
)

// Connects to the world's hosts (P3-33), as the Linux shell's (shell/connect.go): a connect from a
// command here to another world host, or to this host, answers from that host's listening sockets,
// the set its seed chose, as netstat on it shows. A port it listens on opens; any other port is
// refused. Any other address answers as the egress profile says.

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
		return shell.ListenPorts(socks, a.IsLoopback()), true
	}
	ports, known = h.Ports[a.String()]
	return ports, known
}

// portOpen says whether a TCP connect from this host to host:port opens; host is a name, a full
// name or an address. known is false for an address that is not a world host or this one.
func (h *Host) portOpen(host string, port int) (open, known bool) {
	_, addr, _, ok := h.resolve(host)
	if !ok {
		return false, false
	}
	ports, known := h.portsAt(addr)
	_, open = slices.BinarySearch(ports, port)
	return open, known
}

// testNetConnection answers Test-NetConnection (tnc) with a TCP port to a world host or this one,
// from its listening sockets. Other forms (no port, -TraceRoute, a host outside the world) return
// false and go to the model, as before.
func (r *run) testNetConnection(c *call, words []string) bool {
	host, port, quiet := "", 0, false
	for i := 1; i < len(words); i++ {
		w, next := unquote(words[i]), ""
		if i+1 < len(words) {
			next = unquote(words[i+1])
		}
		switch l := strings.ToLower(w); {
		case (l == "-port" || l == "-remoteport") && next != "":
			p, err := strconv.Atoi(next)
			if err != nil || p < 1 || p > 65535 {
				return false
			}
			port, i = p, i+1
		case l == "-commontcpport" && next != "":
			if port = map[string]int{"http": 80, "rdp": 3389, "smb": 445, "winrm": 5985}[strings.ToLower(next)]; port == 0 {
				return false
			}
			i++
		case (l == "-computername" || l == "-cn") && next != "":
			host, i = next, i+1
		case l == "-informationlevel" && next != "":
			quiet, i = strings.EqualFold(next, "quiet"), i+1
		case strings.HasPrefix(l, "-"):
			return false
		case host == "":
			host = w
		case port == 0:
			p, err := strconv.Atoi(w)
			if err != nil || p < 1 || p > 65535 {
				return false
			}
			port = p
		default:
			return false
		}
	}
	if host == "" || port == 0 {
		return false
	}
	_, addr, _, ok := r.h.resolve(host)
	if !ok {
		return false
	}
	if a, err := netip.ParseAddr(addr); err != nil || a.IsLoopback() {
		return false // the loopback interface and its source address: the model words it
	}
	if _, known := r.h.portsAt(addr); !known {
		return false
	}
	open := r.egress(host, port) == "open"
	if !open {
		c.printf("WARNING: TCP connect to (%s : %d) failed\n", addr, port)
	}
	if quiet {
		c.printf("%s\n", map[bool]string{true: "True", false: "False"}[open])
		return true
	}
	rows := [][2]string{{"ComputerName", host}, {"RemoteAddress", addr}, {"RemotePort", strconv.Itoa(port)},
		{"InterfaceAlias", "Ethernet"}, {"SourceAddress", r.h.Addr}}
	if !open { // it pings to tell a host that is down from a closed port; world hosts answer ping
		rows = append(rows, [2]string{"PingSucceeded", "True"}, [2]string{"PingReplyDetails (RTT)", "1 ms"})
	}
	rows = append(rows, [2]string{"TcpTestSucceeded", map[bool]string{true: "True", false: "False"}[open]})
	width := 0
	for _, row := range rows {
		width = max(width, len(row[0]))
	}
	c.printf("\n")
	if !open {
		c.printf("\n")
	}
	for _, row := range rows {
		c.printf("%-*s : %s\n", width, row[0], row[1])
	}
	c.printf("\n")
	return true
}

// closedMsg is .NET's WebException message for a connect: open (the service closes without a
// reply), refused, a timeout or a name that does not resolve.
func closedMsg(mode, host string) string {
	switch mode {
	case "open":
		return "The underlying connection was closed: The connection was closed unexpectedly."
	case "dns":
		return fmt.Sprintf("The remote name could not be resolved: '%s'", host)
	}
	return "Unable to connect to the remote server"
}
