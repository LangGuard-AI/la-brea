package core

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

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
}
