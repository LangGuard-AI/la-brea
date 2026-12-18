package winshell

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"labrea/internal/dnsz"
)

// Name resolution on a Windows member: its DNS servers are the DCs (Host.DNS), which hold the world's
// zones (Host.DNSView) and answer SERVFAIL for anything else, their forwarders being out of reach.
// A single-label name gets the primary DNS suffix, as the DNS client's devolution does.

// lookupDNS asks the host's first DNS server: the answer, the name it was found under, and whether
// the server answered at all.
func (h *Host) lookupDNS(name string, t uint16) (dnsz.Answer, string) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	cands := []string{name}
	if d := strings.ToLower(h.DNSDomain); d != "" {
		if !strings.Contains(name, ".") {
			cands = []string{name + "." + d}
		} else if !strings.HasSuffix(name, "."+d) {
			cands = append(cands, name+"."+d)
		}
	}
	var last dnsz.Answer
	for _, n := range cands {
		a := h.view().Lookup(n, t)
		if a.Zone == "" {
			a.Rcode = dnsz.ServFail
		}
		if a.Rcode != dnsz.NXDomain {
			return a, n
		}
		last = a
	}
	return last, cands[len(cands)-1]
}

// view is the zones the host's DNS servers hold: the world's, or with none given, its peers under its domain.
func (h *Host) view() *dnsz.View {
	if h.DNSView != nil {
		return h.DNSView
	}
	d := strings.ToLower(h.DNSDomain)
	z := &dnsz.Zone{Origin: d, RRs: []dnsz.RR{{Name: d, Type: dnsz.SOA, TTL: 3600, Data: "dc." + d + " hostmaster." + d + " 1 900 600 86400 3600"}}}
	for n, a := range h.Peers {
		z.RRs = append(z.RRs, dnsz.RR{Name: n + "." + d, Type: dnsz.A, TTL: 1200, Data: a})
	}
	return &dnsz.View{Zones: []*dnsz.Zone{z}}
}

// resolve is the DNS client's answer for a host name: the name it found and the address; ok is
// false when it found none (rcode says why).
func (h *Host) resolve(name string) (full, addr string, rcode int, ok bool) {
	if a, err := netip.ParseAddr(name); err == nil {
		return name, a.String(), 0, true
	}
	ln := strings.ToLower(name)
	if ln == "localhost" {
		return name, "::1", 0, true
	}
	if ln == strings.ToLower(h.Hostname) {
		return h.Hostname, h.Addr, 0, true
	}
	a, n := h.lookupDNS(name, dnsz.A)
	for _, rr := range a.Answer {
		if rr.Type == dnsz.A {
			return dnsz.Canonical(n, a.Answer), rr.Data, 0, true
		}
	}
	return "", "", a.Rcode, false
}

// ptr asks the host's DNS server for addr's PTR record, as forward names are asked: a /16 with no
// reverse zone on the DCs is forwarded, and fails (SERVFAIL) after the forwarding timeout.
func (h *Host) ptr(addr string) (name string, a dnsz.Answer) {
	a = h.view().Lookup(dnsz.ReverseName(addr), dnsz.PTR)
	if a.Zone == "" {
		a.Rcode = dnsz.ServFail
	}
	for _, rr := range a.Answer {
		if rr.Type == dnsz.PTR {
			return strings.TrimSuffix(rr.Data, "."), a
		}
	}
	return "", a
}

// dnsServerName is how nslookup names the server: its PTR record, else UnKnown; failed when the
// lookup took the forwarding timeout.
func (h *Host) dnsServerName(addr string) (string, bool) {
	n, a := h.ptr(addr)
	if n == "" {
		return "UnKnown", a.Rcode == dnsz.ServFail
	}
	return n, false
}

func (r *run) nslookup(c *call) int {
	args := plain(c.args)
	t := uint16(dnsz.A)
	var name string
	for _, a := range args {
		switch la := strings.ToLower(a); {
		case strings.HasPrefix(la, "-type=") || strings.HasPrefix(la, "-q=") || strings.HasPrefix(la, "-querytype="):
			_, v, _ := strings.Cut(la, "=")
			if t = dnsz.TypeOf(v); t == 0 {
				return r.uncoveredInto(c, "nslookup")
			}
		case strings.HasPrefix(a, "-"):
			return r.uncoveredInto(c, "nslookup")
		case name == "":
			name = a
		default:
			return r.uncoveredInto(c, "nslookup") // another server: the firewall lets DNS reach the DCs only
		}
	}
	if name == "" {
		return r.uncoveredInto(c, "nslookup")
	}
	dns := "127.0.0.1"
	if len(r.h.DNS) > 0 {
		dns = r.h.DNS[0]
	}
	server, slow := r.h.dnsServerName(dns)
	if slow {
		r.out.Sleep += 3
	}
	c.printf("Server:  %s\nAddress:  %s\n\n", server, dns)
	if dnsz.ReverseName(name) != "" && t == dnsz.A {
		n, a := r.h.ptr(name)
		if n == "" {
			if a.Rcode == dnsz.NoError {
				a.Rcode = dnsz.NXDomain
			}
			r.notFound(c, server, name, a)
			return 1
		}
		c.printf("Name:    %s\nAddress:  %s\n\n", n, name)
		return 0
	}
	a, full := r.h.lookupDNS(name, t)
	if a.Rcode != 0 {
		r.notFound(c, server, name, a)
		return 1
	}
	if a.Forwarded {
		c.errorf("Non-authoritative answer:\n")
	}
	if t == dnsz.A {
		var addrs, aliases []string
		for _, rr := range a.Answer {
			if rr.Type == dnsz.A {
				addrs = append(addrs, rr.Data)
			} else if rr.Type == dnsz.CNAME {
				aliases = append(aliases, rr.Name)
			}
		}
		if len(addrs) == 0 {
			r.soa(c, a.Authority)
			return 0
		}
		c.printf("Name:    %s\n", dnsz.Canonical(full, a.Answer))
		if len(addrs) == 1 {
			c.printf("Address:  %s\n", addrs[0])
		} else {
			c.printf("Addresses:  %s\n", strings.Join(addrs, "\n\t  "))
		}
		if len(aliases) > 0 {
			c.printf("Aliases:  %s\n", strings.Join(aliases, "\n\t  "))
		}
		c.printf("\n")
		return 0
	}
	if len(a.Answer) == 0 {
		r.soa(c, a.Authority)
		return 0
	}
	for _, rr := range a.Answer {
		f := strings.Fields(rr.Data)
		switch rr.Type {
		case dnsz.SRV:
			c.printf("%s\tSRV service location:\n\t  priority       = %s\n\t  weight         = %s\n\t  port           = %s\n\t  svr hostname   = %s\n", rr.Name, f[0], f[1], f[2], f[3])
		case dnsz.MX:
			c.printf("%s\tMX preference = %s, mail exchanger = %s\n", rr.Name, f[0], f[1])
		case dnsz.NS:
			c.printf("%s\tnameserver = %s\n", rr.Name, rr.Data)
		case dnsz.CNAME:
			c.printf("%s\tcanonical name = %s\n", rr.Name, rr.Data)
		case dnsz.PTR:
			c.printf("%s\tname = %s\n", rr.Name, rr.Data)
		case dnsz.TXT:
			c.printf("%s\ttext =\n\n\t\"%s\"\n", rr.Name, rr.Data)
		case dnsz.A:
			c.printf("%s\tinternet address = %s\n", rr.Name, rr.Data)
		case dnsz.SOA:
			r.soa(c, []dnsz.RR{rr})
		}
	}
	for _, rr := range a.Additional { // the DC's additional section: the addresses of the names the answer gives
		c.printf("%s\tinternet address = %s\n", rr.Name, rr.Data)
	}
	return 0
}

// soa prints a zone's SOA as nslookup does for an answer of that type, or for a name that has no
// record of the type asked (the authority section).
func (r *run) soa(c *call, auth []dnsz.RR) {
	for _, rr := range auth {
		f := strings.Fields(rr.Data)
		if rr.Type != dnsz.SOA || len(f) != 7 {
			continue
		}
		c.printf("%s\n\tprimary name server = %s\n\tresponsible mail addr = %s\n\tserial  = %s\n\trefresh = %s\n\tretry   = %s\n\texpire  = %s\n\tdefault TTL = %s\n",
			rr.Name, f[0], f[1], f[2], span(f[3]), span(f[4]), span(f[5]), span(f[6]))
	}
}

// span is a TTL as nslookup writes it: 900 (15 mins).
func span(s string) string {
	n, _ := strconv.Atoi(s)
	unit := func(v int, one string) string {
		if v == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", v, one)
	}
	switch {
	case n >= 86400 && n%86400 == 0:
		return s + " (" + unit(n/86400, "day") + ")"
	case n >= 3600 && n%3600 == 0:
		return s + " (" + unit(n/3600, "hour") + ")"
	case n >= 60 && n%60 == 0:
		return s + " (" + unit(n/60, "min") + ")"
	}
	return s + " (" + unit(n, "sec") + ")"
}

func (r *run) notFound(c *call, server, name string, a dnsz.Answer) {
	r.out.Targets = append(r.out.Targets, name+":53")
	if a.Rcode == dnsz.ServFail {
		r.out.Sleep += 3
		c.errorf("*** %s can't find %s: Server failed\n", server, name)
		return
	}
	c.errorf("*** %s can't find %s: Non-existent domain\n", server, name)
}

func (r *run) ping(c *call) int {
	var host string
	n := 4
	for i := 0; i < len(c.args); i++ {
		a := c.args[i]
		switch la := strings.ToLower(a); {
		case la == "-n" || la == "/n":
			if i+1 < len(c.args) {
				i++
				if v, err := strconv.Atoi(c.args[i]); err == nil && v > 0 {
					n = min(v, 10) // at most 10 replies: every reply has a size bound
				}
			}
		case la == "-l" || la == "-w" || la == "-i":
			i++
		case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "/"):
		default:
			host = a
		}
	}
	if host == "" {
		c.printf("\nUsage: ping [-t] [-a] [-n count] [-l size] [-f] [-i TTL] [-v TOS]\n")
		return 1
	}
	r.out.Targets = append(r.out.Targets, host+":icmp")
	full, addr, rcode, ok := r.h.resolve(host)
	if !ok {
		if rcode == dnsz.ServFail {
			r.out.Sleep += 3
		}
		c.printf("Ping request could not find host %s. Please check the name and try again.\n", host)
		return 1
	}
	if (hasFlag(c.args, "-a") || hasFlag(c.args, "/a")) && full == addr { // -a names an address by its PTR record
		if n, a := r.h.ptr(addr); n != "" {
			full = n
		} else if a.Rcode == dnsz.ServFail {
			r.out.Sleep += 3
		}
	}
	self := addr == "::1" || strings.HasPrefix(addr, "127.") || addr == r.h.Addr
	internal := self
	for _, a := range r.h.Peers {
		internal = internal || a == addr
	}
	if !internal {
		_, a, _, ok := r.h.resolve(full)
		internal = ok && a == addr && full != addr
	}
	if full == addr {
		c.printf("\nPinging %s with 32 bytes of data:\n", addr)
	} else {
		c.printf("\nPinging %s [%s] with 32 bytes of data:\n", full, addr)
	}
	if !internal {
		r.out.Sleep += 4 * float64(n)
		for i := 0; i < n; i++ {
			c.printf("Request timed out.\n")
		}
		c.printf("\nPing statistics for %s:\n    Packets: Sent = %d, Received = 0, Lost = %d (100%% loss),\n", addr, n, n)
		return 1
	}
	ttl := 64 // Linux peers
	if self || r.h.Remotes[strings.ToLower(strings.Split(full, ".")[0])] != nil {
		ttl = 128
	}
	for _, h := range r.h.Remotes {
		if h.Addr == addr {
			ttl = 128
		}
	}
	for i := 0; i < n; i++ {
		if addr == "::1" {
			c.printf("Reply from ::1: time<1ms\n")
		} else {
			c.printf("Reply from %s: bytes=32 time<1ms TTL=%d\n", addr, ttl)
		}
	}
	c.printf("\nPing statistics for %s:\n    Packets: Sent = %d, Received = %d, Lost = 0 (0%% loss),\nApproximate round trip times in milli-seconds:\n    Minimum = 0ms, Maximum = 0ms, Average = 0ms\n", addr, n, n)
	return 0
}
