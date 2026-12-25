package core

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"labrea/internal/dnsz"
	"labrea/internal/proto"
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
		dl := s.dnsLim
		if dl == nil {
			dl = newDNSLimit()
		}
		go func() {
			done := make(chan struct{})
			defer close(done)
			go s.dnsLimitLog(dl, done)
			buf := make([]byte, 512)
			// Big public resolvers send many queries from few addresses; 20 a second each keeps them
			// served, while a spoofed source gets at most 20 replies of at most 512 bytes a second.
			lim := udpLimit{per: 20}
			al := &acceptLog{tel: s.Tel, name: "dns/udp"}
			for {
				n, addr, err := readNext(pc, buf, al)
				if err != nil {
					return
				}
				ip, _, _ := net.SplitHostPort(addr.String())
				now := time.Now()
				// what cannot be a query spends no budget: not a source's, not the global one
				if !dnsQueryShape(buf[:n]) {
					dl.drop(ip, "parse")
					continue
				}
				// per source first, so one flooding address cannot spend the global budget; the global
				// limit before a slot and the sandbox, so a flood past it costs no goroutine, no parse
				// and no adversary
				if !lim.allow(ip, now) {
					dl.drop(ip, "source")
					continue
				}
				mode := dl.admit(ip, now)
				if mode == dnsDrop {
					continue
				}
				if !take() {
					dl.drop(ip, "slots")
					continue
				}
				msg, t0 := append([]byte(nil), buf[:n]...), now
				go func() {
					defer give()
					defer func() { recover() }()
					d := s.dnsBuild(msg, local(pc.LocalAddr()), true)
					if d == nil {
						dl.unparsed(ip, mode, time.Now()) // its token goes back, and the summary counts it
						return
					}
					out := dnsz.Encode(d.dq, d.r)
					if mode == dnsFull {
						mode = dl.size(ip, len(out), time.Now())
					}
					switch mode {
					case dnsDrop:
						return
					case dnsSlip:
						d.r.Max = 1 // header, question and OPT with TC=1: never bigger than the query
						out = dnsz.Encode(d.dq, d.r)
					}
					if len(out) > 512 {
						return
					}
					// like any reply, slips too: resolvers that time out sooner ask again. A reply sent in
					// full is logged once it has left, with the hold it got.
					send := net.PacketConn(pc)
					if mode == dnsFull {
						send = afterWrite{pc, func() { s.dnsLog(ip, d, msg, out, "udp", time.Since(t0)) }}
					}
					if !s.sendLater(send, out, addr, ip, t0) {
						dl.drop(ip, "queue")
						return
					}
					dl.done(ip, mode, len(out))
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
			t0 := time.Now()
			d := s.dnsBuild(msg, local(c.LocalAddr()), false)
			if d == nil {
				return
			}
			out := dnsz.Encode(d.dq, d.r)
			_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			s.dnsLog(ip, d, msg, out, "tcp", time.Since(t0)) // after the write, which the floor holds
			if err != nil {
				return
			}
		}
	})
}

// afterWrite is a UDP socket that runs then once a reply is written: sendLater writes after the
// reply's hold, so the event then logs comes after it too.
type afterWrite struct {
	net.PacketConn
	then func()
}

func (p afterWrite) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := p.PacketConn.WriteTo(b, addr)
	func() {
		defer func() { recover() }() // sendLater's timer goroutine recovers nothing
		p.then()
	}()
	return n, err
}

// dnsQueryShape is the header check the parser starts with: room for a question, a query (QR 0)
// and one question. A datagram that fails it is dropped before any limit is spent on it.
func dnsQueryShape(b []byte) bool {
	return len(b) >= 17 && b[2]&0x80 == 0 && binary.BigEndian.Uint16(b[4:]) == 1
}

// dnsAnswer answers one query and logs it; nil drops it. udp bounds the reply to 512 bytes (TC
// past it).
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

// dnsReq is one parsed query and the reply built for it.
type dnsReq struct {
	q  *proto.DNSQuery
	dq *dnsz.Question
	r  dnsz.Reply
}

// dnsBuild parses msg in the sandbox and builds its reply; nil drops it. It logs nothing and
// resolves no adversary.
func (s *Server) dnsBuild(msg []byte, dc netip.Addr, udp bool) *dnsReq {
	p, ok := s.parse("dns", msg)
	if !ok || p.DNS == nil || p.DNS.End > len(msg) || p.DNS.End < 12 {
		return nil
	}
	q, w := p.DNS, s.P.world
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
	return &dnsReq{q: q, dq: dq, r: r}
}

// dnsLog logs a reply that was sent: the query's fields as the sandbox read them, and the reply's
// from its own bytes. The sandbox's output is not trusted, so its lists are capped again. held is
// the time from the query to the reply's send (delay_ms), negative when not known. A refused UDP
// query makes and names no adversary: its source can be spoofed, and open-resolver scans are most
// of them.
func (s *Server) dnsLog(ip string, d *dnsReq, msg, out []byte, transport string, held time.Duration) {
	q := d.q
	f := map[string]any{"ip": ip, "name": truncate(q.Name, 256), "type": q.Type,
		"id": int(q.ID), "class": int(q.Class), "opcode": int(q.Flags >> 11 & 0xf), "rd": q.Flags&0x0100 != 0, "cd": q.Flags&0x0010 != 0,
		"ad": q.Flags&0x0020 != 0, "edns": q.EDNS, "transport": transport, "qsize": len(msg)}
	if transport != "udp" || d.r.BadVers || d.r.Rcode != dnsz.Refused {
		a, _ := s.T.Resolve(nil, "dns|"+ip)
		f["adversary"] = s.T.Root(a).ID
	}
	if held >= 0 {
		f["delay_ms"] = held.Milliseconds()
	}
	if q.EDNS {
		f["edns_ver"], f["udp_size"], f["do"] = int(q.EDNSVer), int(q.UDPSize), q.DO
	}
	if q.ECS != "" {
		f["ecs"] = truncate(q.ECS, 64)
	}
	if q.Cookie {
		f["cookie"] = true
	}
	if q.NSID {
		f["nsid"] = true
	}
	if len(q.Opts) > 0 {
		opts := make([]int, 0, min(len(q.Opts), dnsOptsLogged))
		for _, o := range q.Opts[:min(len(q.Opts), dnsOptsLogged)] {
			opts = append(opts, int(o))
		}
		f["edns_opts"] = opts
	}
	if len(out) >= 12 {
		rcode := int(out[3] & 0x0f)
		if d.r.BadVers {
			rcode = 16 // BADVERS: 0 in the header, 1 in the OPT record's extended rcode
		}
		f["rcode"], f["answers"], f["rsize"], f["tc"] = rcode, int(binary.BigEndian.Uint16(out[6:])), len(out), out[2]&0x02 != 0
	}
	s.Tel.Log("dns_query", f)
}

// dnsOptsLogged is how many EDNS option codes dns_query carries.
const dnsOptsLogged = 16
