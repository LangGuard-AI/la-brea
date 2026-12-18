package dnsz

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testView() *View {
	z := &Zone{Origin: "corp.test", RRs: []RR{
		{Name: "corp.test", Type: SOA, TTL: 3600, Data: "dc01.corp.test hostmaster.corp.test 7 900 600 86400 3600"},
		{Name: "corp.test", Type: NS, TTL: 3600, Data: "dc01.corp.test"},
		{Name: "corp.test", Type: A, TTL: 600, Data: "10.0.0.10"},
		{Name: "dc01.corp.test", Type: A, TTL: 1200, Data: "10.0.0.10"},
		{Name: "_ldap._tcp.corp.test", Type: SRV, TTL: 600, Data: "0 100 389 dc01.corp.test"},
		{Name: "gw.corp.test", Type: CNAME, TTL: 3600, Data: "dc01.corp.test"},
		{Name: "out.corp.test", Type: CNAME, TTL: 3600, Data: "www.elsewhere.test"},
	}}
	return &View{Zones: []*Zone{z}}
}

func TestLookup(t *testing.T) {
	v := testView()
	if a := v.Lookup("DC01.Corp.Test.", A); a.Rcode != 0 || len(a.Answer) != 1 || a.Answer[0].Data != "10.0.0.10" || a.Authority != nil {
		t.Fatalf("A: %+v", a)
	}
	if a := v.Lookup("dc01.corp.test", MX); a.Rcode != 0 || len(a.Answer) != 0 || len(a.Authority) != 1 || a.Authority[0].Type != SOA {
		t.Fatalf("NODATA needs the SOA: %+v", a)
	}
	if a := v.Lookup("_tcp.corp.test", SRV); a.Rcode != 0 || len(a.Answer) != 0 {
		t.Fatalf("an empty non-terminal is NODATA, not NXDOMAIN: %+v", a)
	}
	if a := v.Lookup("nope.corp.test", A); a.Rcode != NXDomain || len(a.Authority) != 1 {
		t.Fatalf("NXDOMAIN: %+v", a)
	}
	if a := v.Lookup("gw.corp.test", A); len(a.Answer) != 2 || a.Answer[0].Type != CNAME || a.Answer[1].Data != "10.0.0.10" {
		t.Fatalf("CNAME: %+v", a)
	}
	if a := v.Lookup("out.corp.test", A); len(a.Answer) != 1 || a.Authority != nil {
		t.Fatalf("CNAME out of the zones: %+v", a)
	}
	if a := v.Lookup("example.org", A); a.Zone != "" {
		t.Fatalf("outside: %+v", a)
	}
}

// question builds a query's question section and its label offsets.
func question(name string, t uint16) *Question {
	var raw []byte
	var offs []int
	for _, l := range strings.Split(name, ".") {
		offs = append(offs, len(raw))
		raw = append(append(raw, byte(len(l))), l...)
	}
	raw = append(raw, 0)
	raw = binary.BigEndian.AppendUint16(raw, t)
	raw = append(raw, 0, 1)
	return &Question{ID: 7, Flags: 0x0100, Raw: raw, Labels: offs, Name: strings.ToLower(name)}
}

func TestEncode(t *testing.T) {
	v := testView()
	q := question("Dc01.cORP.test", A)
	a := v.Lookup(q.Name, A)
	b := Encode(q, Reply{Rcode: a.Rcode, AA: true, Answer: a.Answer, Max: 512})
	if b[2] != 0x85 || b[3] != 0 || binary.BigEndian.Uint16(b[6:]) != 1 {
		t.Fatalf("header: %x", b[:12])
	}
	if !bytes.Contains(b, []byte("\x04Dc01\x04cORP")) || bytes.Count(b, []byte("Dc01")) != 1 {
		t.Fatalf("the question's case, once, the answer pointing at it: %q", b)
	}
	// a negative answer's SOA points into the question's name, so it keeps the question's case too
	q = question("nope.cORP.test", A)
	a = v.Lookup(q.Name, A)
	b = Encode(q, Reply{Rcode: a.Rcode, AA: true, Authority: a.Authority, Max: 512})
	if b[3]&0xf != 3 || binary.BigEndian.Uint16(b[8:]) != 1 || bytes.Count(b, []byte("cORP")) != 1 || bytes.Contains(b, []byte("corp")) {
		t.Fatalf("NXDOMAIN: %q", b)
	}
	// EDNS: an OPT record with the server's size; BADVERS for a version past 0
	q.EDNS = true
	b = Encode(q, Reply{Rcode: 3, EDNSSize: 4000, BadVers: true})
	if b[3]&0xf != 0 || binary.BigEndian.Uint16(b[10:]) != 1 || !bytes.HasSuffix(b, []byte{0, 0, 41, 0x0f, 0xa0, 1, 0, 0, 0, 0, 0}) {
		t.Fatalf("OPT: %x", b)
	}
	// past the bound: no records, TC set
	var big []RR
	for i := 0; i < 40; i++ {
		big = append(big, RR{Name: "dc01.corp.test", Type: A, TTL: 1, Data: "10.0.0.1"})
	}
	b = Encode(question("dc01.corp.test", A), Reply{Answer: big, Max: 512})
	if len(b) > 512 || b[2]&0x02 == 0 || binary.BigEndian.Uint16(b[6:]) != 0 {
		t.Fatalf("TC: %d %x", len(b), b[:12])
	}
	// SRV answers carry their targets' addresses; past the bound those go first, without TC
	a = v.Lookup("_ldap._tcp.corp.test", SRV)
	if len(a.Additional) != 1 || a.Additional[0].Data != "10.0.0.10" {
		t.Fatalf("additional: %+v", a)
	}
	b = Encode(question("_ldap._tcp.corp.test", SRV), Reply{Answer: a.Answer, Additional: big, Max: 512})
	if len(b) > 512 || b[2]&0x02 != 0 || binary.BigEndian.Uint16(b[6:]) != 1 || binary.BigEndian.Uint16(b[10:]) != 0 {
		t.Fatalf("additional dropped first: %d %x", len(b), b[:12])
	}
}

// The operator's records are a zone file BIND loads, when named-checkzone is installed.
func TestZoneFileLoads(t *testing.T) {
	nc, err := exec.LookPath("named-checkzone")
	if err != nil {
		t.Skip("named-checkzone (bind9-utils) not installed")
	}
	rrs := []RR{
		{Name: "co.test", Type: A, TTL: 3600, Data: "198.51.100.7"},
		{Name: "www.co.test", Type: A, TTL: 3600, Data: "198.51.100.7"},
		{Name: "co.test", Type: MX, TTL: 3600, Data: "10 mail.fill-in.invalid"},
		{Name: "co.test", Type: TXT, TTL: 3600, Data: "v=spf1 mx -all"},
		{Name: "corp.co.test", Type: NS, TTL: 3600, Data: "dc01.corp.co.test"},
		{Name: "dc01.corp.co.test", Type: A, TTL: 3600, Data: "198.51.100.7"},
	}
	f := filepath.Join(t.TempDir(), "zone")
	head := "$TTL 3600\n@ IN SOA ns1.provider.invalid. hostmaster.co.test. 1 7200 3600 1209600 3600\n@ IN NS ns1.provider.invalid.\n"
	os.WriteFile(f, []byte(head+ZoneFile("co.test", rrs, map[int]string{2: "fill in"})), 0o600)
	// -i local: check only names inside the zone, so the check never looks anything up
	if out, err := exec.Command(nc, "-i", "local", "co.test", f).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
