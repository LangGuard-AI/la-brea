package core

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
)

// dns_query carries the query's header and EDNS fields and the reply's.
func TestDNSQueryEvent(t *testing.T) {
	s := load(t)
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	pub := netip.MustParseAddr("198.51.100.7")
	dom := strings.ToLower(s.P.world.AD.DNS)
	name := "bwp-db01." + dom
	opts := []byte{0, 8, 0, 7, 0, 1, 24, 0, 0xc6, 0x33, 0x64} // ECS 198.51.100.0/24
	opts = append(opts, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8)  // COOKIE, a client cookie
	ask := func(q []byte, udp bool) (map[string]any, []byte) {
		t.Helper()
		out := s.dnsAnswer("192.0.2.9", q, pub, udp)
		ev := dnsTelEvents(t, tel.String(), "dns_query")
		if out == nil || len(ev) == 0 {
			t.Fatalf("no reply or no event for %x", q)
		}
		return ev[len(ev)-1], out
	}
	q := dnsQueryOpts(name, dnsz.A, opts)
	f, out := ask(q, true)
	want := map[string]any{"ip": "192.0.2.9", "name": name, "type": 1.0, "id": 48879.0, "class": 1.0, "opcode": 0.0, "rd": true, "cd": false,
		"ad": false, "edns": true, "edns_ver": 0.0, "udp_size": 1232.0, "do": true, "ecs": "198.51.100.0/24", "cookie": true,
		"transport": "udp", "qsize": float64(len(q)), "rcode": 0.0, "rsize": float64(len(out)), "tc": false}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s: %v, want %v", k, f[k], v)
		}
	}
	if id, _ := f["adversary"].(string); id == "" || f["answers"].(float64) < 1 || fmt.Sprint(f["edns_opts"]) != "[8 10]" || f["nsid"] != nil {
		t.Fatalf("%v", f)
	}
	if f, _ := ask(dnsQueryOpts(name, dnsz.A, []byte{0, 3, 0, 0}), true); f["nsid"] != true || fmt.Sprint(f["edns_opts"]) != "[3]" || f["ecs"] != nil || f["cookie"] != nil {
		t.Fatalf("NSID: %v", f)
	}
	if f, _ := ask(dnsQuery("example.org", dnsz.A, -1), true); f["rcode"] != 5.0 || f["answers"] != 0.0 {
		t.Fatalf("out of zone: %v", f)
	}
	if f, _ := ask(dnsQuery(name, dnsz.A, 1), true); f["rcode"] != 16.0 || f["edns_ver"] != 1.0 {
		t.Fatalf("EDNS version 1: %v", f)
	}
	if f, _ := ask(dnsQuery(dom, dnsz.ANY, -1), true); f["tc"] != true || f["answers"] != 0.0 {
		t.Fatalf("ANY over UDP: %v", f)
	}
	if f, _ := ask(q, false); f["transport"] != "tcp" || f["ecs"] != "198.51.100.0/24" {
		t.Fatalf("TCP: %v", f)
	}
	f, _ = ask(dnsQuery(name, dnsz.A, -1), true)
	for _, k := range []string{"edns_ver", "udp_size", "do", "ecs", "cookie", "nsid", "edns_opts"} {
		if _, ok := f[k]; ok {
			t.Errorf("no EDNS: %s is set", k)
		}
	}
	if f["edns"] != false {
		t.Fatalf("no EDNS: %v", f)
	}
	if f["delay_ms"] != nil {
		t.Fatalf("a reply not sent has delay_ms: %v", f)
	}
}

// A refused UDP query (out of zone, a transfer) makes and names no adversary: its source can be
// spoofed. Over TCP, and for a query the zone answers, the adversary stays.
func TestDNSRefusedNoAdversary(t *testing.T) {
	s := load(t)
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	pub := netip.MustParseAddr("198.51.100.7")
	last := func() map[string]any {
		ev := dnsTelEvents(t, tel.String(), "dns_query")
		return ev[len(ev)-1]
	}
	n := len(s.T.Snapshot())
	for _, q := range [][]byte{dnsQuery("example.org", dnsz.A, -1), dnsQuery(strings.ToLower(s.P.world.AD.DNS), dnsz.AXFR, -1)} {
		s.dnsAnswer("192.0.2.19", q, pub, true)
		if f := last(); f["rcode"] != 5.0 || f["adversary"] != nil {
			t.Fatalf("refused over UDP: %v", f)
		}
	}
	if m := len(s.T.Snapshot()); m != n {
		t.Fatalf("%d adversaries made by refused UDP queries", m-n)
	}
	s.dnsAnswer("192.0.2.19", dnsQuery("example.org", dnsz.A, -1), pub, false)
	if f := last(); f["rcode"] != 5.0 || f["adversary"] == nil {
		t.Fatalf("refused over TCP: %v", f)
	}
	s.dnsAnswer("192.0.2.20", dnsQuery("bwp-dc01."+strings.ToLower(s.P.world.AD.DNS), dnsz.A, -1), pub, true)
	if f := last(); f["rcode"] != 0.0 || f["adversary"] == nil {
		t.Fatalf("answered over UDP: %v", f)
	}
}

// dns_query is logged once the reply has left, after its hold, with the hold as delay_ms: over UDP
// (sendLater) and over TCP (the floor listener).
func TestDNSQueryDelay(t *testing.T) {
	s := load(t)
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeDNS(s.Floor(ln), pc, "192.0.2.53")
	q := dnsQuery("bwp-dc01."+strings.ToLower(s.P.world.AD.DNS), dnsz.A, -1)
	for _, tr := range []string{"udp", "tcp"} {
		addr := pc.LocalAddr().String()
		msg := q
		if tr == "tcp" {
			addr, msg = ln.Addr().String(), append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
		}
		c, err := net.Dial(tr, addr)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		c.Write(msg)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 512)); err != nil {
			t.Fatalf("%s: %v", tr, err)
		}
		took := time.Since(start)
		c.Close()
		var f map[string]any
		for end := time.Now().Add(2 * time.Second); f == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			for _, e := range dnsTelEvents(t, tel.String(), "dns_query") {
				if e["transport"] == tr {
					f = e
				}
			}
		}
		if d, _ := f["delay_ms"].(float64); d < float64(s.Lim.Floor().Milliseconds()) || time.Duration(d)*time.Millisecond > took+50*time.Millisecond {
			t.Fatalf("%s: delay_ms %v, reply in %v: %v", tr, f["delay_ms"], took, f)
		}
	}
}
