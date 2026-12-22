package core

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"labrea/internal/dnsz"
)

// DNS on the DC's address: the world's zones (internal/world/dns.go) as a Windows Server DC serves
// an AD-integrated zone, authoritatively. Collectors (bloodhound-python) find the DC this way, and
// when the operator delegates the AD zone (labrea -dns-zone) to this listener, so do resolvers on the
// internet: every persona host and every generated host given away answers, and nothing else.

// ServeDNS answers on TCP and UDP. dcAddr is the address the DC's name resolves to: the one
// attackers reach this listener on; "" uses the listener's own address when it is a specific one.
func (s *Server) ServeDNS(ln net.Listener, pc net.PacketConn, dcAddr string) error {
	fixed, _ := netip.ParseAddr(dcAddr)
	local := func(a net.Addr) netip.Addr {
		if fixed.IsValid() {
			return fixed
		}
		if ap, err := netip.ParseAddrPort(a.String()); err == nil && !ap.Addr().IsUnspecified() {
			return ap.Addr().Unmap()
		}
		addr, _ := netip.ParseAddr(s.P.world.WinHost(s.P.world.AD.DCs[0]).Addr)
		return addr
	}
	if pc != nil {
		go func() {
			buf := make([]byte, 512)
			// Big public resolvers send many queries from few addresses; 20 a second each keeps them
			// served, while a spoofed source gets at most 20 replies of at most 512 bytes a second.
			lim := udpLimit{per: 20}
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				ip, _, _ := net.SplitHostPort(addr.String())
				if !lim.allow(ip, time.Now()) || !take() {
					continue
				}
				msg, t0 := append([]byte(nil), buf[:n]...), time.Now()
				go func() {
					defer give()
					defer func() { recover() }()
					if out := s.dnsAnswer(ip, msg, local(pc.LocalAddr()), true); out != nil && len(out) <= 512 {
						s.sendLater(pc, out, addr, ip, t0) // like any reply: resolvers that time out sooner ask again
					}
				}()
			}
		}()
	}
	return serve(ln, func(c net.Conn) {
		ip := remoteIP(c)
		for i := 0; i < rawMessages; i++ {
			c.SetDeadline(time.Now().Add(rawIdle))
			var hdr [2]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(c, msg); err != nil {
				return
			}
			out := s.dnsAnswer(ip, msg, local(c.LocalAddr()), false)
			if out == nil {
				return
			}
			if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
				return
			}
		}
	})
}

// dnsAnswer answers one query; nil drops it. udp bounds the reply to 512 bytes (TC past it).
func (s *Server) dnsAnswer(ip string, msg []byte, dc netip.Addr, udp bool) []byte {
	p, ok := s.parse("dns", msg)
	if !ok || p.DNS == nil || p.DNS.End > len(msg) || p.DNS.End < 12 {
		return nil
	}
	q, w := p.DNS, s.P.world
	a, _ := s.T.Resolve(nil, "dns|"+ip)
	s.Tel.Log("dns_query", map[string]any{"adversary": s.T.Root(a).ID, "ip": ip, "name": truncate(q.Name, 256), "type": q.Type})
	dq := &dnsz.Question{ID: q.ID, Flags: q.Flags, Raw: msg[12:q.End], Name: q.Name, EDNS: q.EDNS, DO: q.DO}
	for _, l := range q.Labels {
		if l >= 0 && l < q.End-12 {
			dq.Labels = append(dq.Labels, l)
		}
	}
	r := dnsz.Reply{EDNSSize: 4000, Max: 65535} // Windows advertises 4000 bytes
	if udp {
		r.Max = 512
	}
	switch {
	case q.EDNS && q.EDNSVer > 0:
		r.BadVers = true
	case q.Flags>>11&0xf != 0: // not a standard query (NOTIFY, UPDATE): not this server's to take
		r.Rcode = dnsz.NotImp
	case q.Class != 1 || q.Type == dnsz.AXFR || q.Type == dnsz.IXFR: // AD-integrated zones allow no transfers by default
		r.Rcode = dnsz.Refused
	case s.worlds.named(q.Name): // another company's: its DCs answer for it, inside its network only
		r.Rcode = dnsz.Refused
	default:
		v := w.DNSOutside(dc.String())
		if !dc.IsValid() {
			v = w.DNS()
		}
		ans := v.Lookup(q.Name, q.Type)
		if ans.Zone == "" || ans.Forwarded {
			r.Rcode = dnsz.Refused // recursion is for the company's own clients, not the internet's
			break
		}
		r.Rcode, r.AA, r.Answer, r.Authority, r.Additional = ans.Rcode, true, ans.Answer, ans.Authority, ans.Additional
		if udp && q.Type == dnsz.ANY && len(ans.Answer) > 0 {
			r.Max = 1 // ANY over UDP: TC, so an ANY flood reflects nothing larger than the query
		}
	}
	return dnsz.Encode(dq, r)
}
