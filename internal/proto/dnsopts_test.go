package proto

import (
	"encoding/binary"
	"fmt"
	"testing"
)

// dnsOptQuery is an A query for www.corp with an OPT record whose RDATA is rd.
func dnsOptQuery(rd []byte) []byte {
	q := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x03www\x04corp\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x00\x00")
	q = binary.BigEndian.AppendUint16(q, uint16(len(rd)))
	return append(q, rd...)
}

var (
	optNSID   = []byte{0, 3, 0, 0}
	optECS    = []byte{0, 8, 0, 7, 0, 1, 24, 0, 0xc6, 0x33, 0x64}
	optCookie = []byte{0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
)

func TestDNSQueryOptions(t *testing.T) {
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	q, ok := parseDNS(dnsOptQuery(cat(optNSID, optECS, optCookie)))
	if !ok || !q.EDNS || fmt.Sprint(q.Opts) != "[3 8 10]" || !q.NSID || !q.Cookie || q.ECS != "198.51.100.0/24" {
		t.Fatalf("%+v", q)
	}
	for _, c := range []struct {
		opt  []byte
		want string
	}{
		{[]byte{0, 8, 0, 11, 0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0}, "2001:db8::/56"},
		{[]byte{0, 8, 0, 6, 0, 1, 22, 0, 0xc6, 0x33}, "invalid"},               // the address one byte too short
		{[]byte{0, 8, 0, 7, 0, 1, 23, 0, 0xc6, 0x33, 0x65}, "198.51.100.0/23"}, // bits past the prefix are masked
		{[]byte{0, 8, 0, 9, 0, 1, 33, 0, 0xc6, 0x33, 0x64, 0, 0}, "invalid"},   // past 32 bits
		{[]byte{0, 8, 0, 8, 0, 1, 24, 0, 0xc6, 0x33, 0x64, 0}, "invalid"},      // the address one byte too long
		{[]byte{0, 8, 0, 7, 0, 3, 24, 0, 0xc6, 0x33, 0x64}, "invalid"},         // no such family
		{[]byte{0, 8, 0, 2, 0, 1}, "invalid"},                                  // cut
		{[]byte{0, 8, 0, 4, 0, 1, 0, 0}, "0.0.0.0/0"},                          // a client that hides its network
	} {
		if q, ok := parseDNS(dnsOptQuery(c.opt)); !ok || q.ECS != c.want {
			t.Errorf("ECS %x: %q, want %q", c.opt, q.ECS, c.want)
		}
	}
	// an option that runs past the RDATA ends the walk; the ones before it stay
	q, ok = parseDNS(dnsOptQuery(cat(optNSID, optCookie[:6])))
	if !ok || !q.EDNS || fmt.Sprint(q.Opts) != "[3]" || !q.NSID || q.Cookie {
		t.Fatalf("cut option: %+v", q)
	}
	var many []byte
	for i := 0; i < 20; i++ {
		many = append(many, 0, byte(20+i), 0, 0)
	}
	if q, ok := parseDNS(dnsOptQuery(many)); !ok || len(q.Opts) != dnsOptsMax || q.Opts[15] != 35 {
		t.Fatalf("20 options: %+v", q)
	}
	many = nil
	for i := 0; i < 100; i++ {
		many = append(many, 0, 1, 0, 0)
	}
	if q, ok := parseDNS(dnsOptQuery(append(many, optNSID...))); !ok || q.NSID {
		t.Fatalf("options past the %d read: %+v", dnsOptsScan, q)
	}
}

// The DNS parser keeps its caps on any input: the options kept, and the ECS text's length.
func FuzzDNSQuery(f *testing.F) {
	f.Add(dnsOptQuery(optECS))
	f.Add(dnsOptQuery(optNSID))
	f.Add(dnsOptQuery(append(append(append([]byte(nil), optNSID...), optECS...), optCookie...)))
	f.Fuzz(func(t *testing.T, msg []byte) {
		r := Parse(Request{Proto: "dns", Msg: msg})
		if q := r.DNS; q != nil && (len(q.Opts) > dnsOptsMax || len(q.ECS) > 43 || (!q.EDNS && (len(q.Opts) > 0 || q.ECS != "" || q.Cookie || q.NSID))) {
			t.Fatalf("%+v", q)
		}
	})
}
