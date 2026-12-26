package core

import (
	"net/netip"

	"labrea/internal/dnsz"
)

// dnsAnswer answers one query and logs it at once, as the listeners do after the send but with no
// delay_ms; nil drops it. udp bounds the reply to 512 bytes (TC past it).
func (s *Server) dnsAnswer(ip string, msg []byte, dc netip.Addr, udp bool) []byte {
	d := s.dnsBuild(msg, dc, udp)
	if d == nil {
		return nil
	}
	out := dnsz.Encode(d.dq, d.r)
	transport := "tcp"
	if udp {
		transport = "udp"
	}
	s.dnsLog(ip, d, msg, out, transport, -1)
	return out
}
