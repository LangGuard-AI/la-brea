package core

import (
	"net"
	"strconv"
	"strings"

	"labrea/internal/winshell"
)

// shellConn is the TCP connection a WinRM or SMB client at peer (address:port) made to port on
// host, for the shell's netstat. A client that connects straight to La Brea reaches the web host,
// so another host, or an empty peer, gives nil.
// shortcut: a shell reached through an SSH forward (peer "") shows no row; its far end is the
// pivot host, which the request does not carry.
func (s *Server) shellConn(host string, port int, peer string) *winshell.Conn {
	w := s.P.world
	h := w.WinHost(w.Web.Host)
	ip, rport, err := net.SplitHostPort(peer)
	if h == nil || err != nil || !strings.EqualFold(host, w.Web.Host) {
		return nil
	}
	return winshell.NewConn(h.Addr, strconv.Itoa(port), ip, rport)
}
