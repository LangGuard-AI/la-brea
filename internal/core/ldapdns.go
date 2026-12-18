package core

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"labrea/internal/dnsz"
)

// The DNS application partitions, as AD-integrated zones keep them: a dnsZone per zone under
// CN=MicrosoftDNS, and a dnsNode per owner name holding its records (MS-DNSP 2.3.2.2), from the same
// zones the DNS listener serves, so adidnsdump finds what dig does.
// shortcut: no RootDNSServers or ..TrustAnchors zones and no dnsProperty values; add them if a
// collector is seen reading them.

// dnsPartition is the entries under DomainDnsZones (the AD zone, its reverse zones, the company's
// own domain) and ForestDnsZones (_msdcs).
func dnsPartition(v *dnsz.View, base string, add func(dn string, kv ...any) *ldapEntry, cat func(string) string) {
	for _, p := range []string{"DomainDnsZones", "ForestDnsZones"} {
		add("DC="+p+","+base, "objectClass", []string{"top", "domainDNS"}, "dc", p, "name", p, "objectCategory", cat("Domain-DNS"))
		add("CN=MicrosoftDNS,DC="+p+","+base, "objectClass", []string{"top", "container"}, "cn", "MicrosoftDNS", "name", "MicrosoftDNS", "objectCategory", cat("Container"))
	}
	for _, z := range v.Zones {
		p := "DomainDnsZones"
		if strings.HasPrefix(z.Origin, "_msdcs.") {
			p = "ForestDnsZones"
		}
		zdn := "DC=" + z.Origin + ",CN=MicrosoftDNS,DC=" + p + "," + base
		add(zdn, "objectClass", []string{"top", "dnsZone"}, "dc", z.Origin, "name", z.Origin, "objectCategory", cat("Dns-Zone"))
		serial := uint32(0)
		if f := strings.Fields(z.RRs[0].Data); len(f) == 7 {
			n, _ := strconv.ParseUint(f[2], 10, 32)
			serial = uint32(n)
		}
		var order []string
		nodes := map[string][][]byte{}
		for _, rr := range z.RRs {
			rel := "@"
			if n := strings.ToLower(rr.Name); n != z.Origin {
				rel = strings.TrimSuffix(n, "."+z.Origin)
			}
			if nodes[rel] == nil {
				order = append(order, rel)
			}
			nodes[rel] = append(nodes[rel], dnsRecord(rr, serial))
		}
		for _, rel := range order {
			add("DC="+rel+","+zdn, "objectClass", []string{"top", "dnsNode"}, "dc", rel, "name", rel, "dnsRecord", nodes[rel],
				"dNSTombstoned", "FALSE", "objectCategory", cat("Dns-Node"))
		}
	}
}

// dnsRecord is one record as the dnsRecord attribute holds it. Records members register themselves
// (TTL 1200) carry an aging time stamp, hours since 1601; static ones carry 0.
func dnsRecord(rr dnsz.RR, serial uint32) []byte {
	f := strings.Fields(rr.Data)
	u16 := func(b []byte, s string) []byte {
		n, _ := strconv.ParseUint(s, 10, 16)
		return binary.BigEndian.AppendUint16(b, uint16(n))
	}
	var data []byte
	switch rr.Type {
	case dnsz.A:
		a, _ := netip.ParseAddr(rr.Data)
		ip := a.As4()
		data = ip[:]
	case dnsz.NS, dnsz.CNAME, dnsz.PTR:
		data = countName(rr.Data)
	case dnsz.MX:
		data = append(u16(nil, f[0]), countName(f[1])...)
	case dnsz.SRV:
		data = append(u16(u16(u16(nil, f[0]), f[1]), f[2]), countName(f[3])...)
	case dnsz.SOA:
		for _, x := range f[2:] {
			n, _ := strconv.ParseUint(x, 10, 32)
			data = binary.BigEndian.AppendUint32(data, uint32(n))
		}
		data = append(append(data, countName(f[0])...), countName(f[1])...)
	case dnsz.TXT:
		for s := rr.Data; ; s = s[255:] {
			if len(s) <= 255 {
				data = append(append(data, byte(len(s))), s...)
				break
			}
			data = append(append(data, 255), s[:255]...)
		}
	}
	stamp := uint32(0)
	if rr.TTL == 1200 {
		stamp = uint32((time.Now().Unix()+11644473600)/3600) - uint32(rr.Data[len(rr.Data)-1])%168 // refreshed within the week
	}
	b := binary.LittleEndian.AppendUint16(nil, uint16(len(data)))
	b = binary.LittleEndian.AppendUint16(b, rr.Type)
	b = append(b, 5, 0xf0, 0, 0) // version 5, RANK_ZONE, no flags
	b = binary.LittleEndian.AppendUint32(b, serial)
	b = binary.BigEndian.AppendUint32(b, rr.TTL)
	b = append(b, 0, 0, 0, 0)
	b = binary.LittleEndian.AppendUint32(b, stamp)
	return append(b, data...)
}

// countName is a DNS_COUNT_NAME: the raw name's length, its label count, then its labels.
func countName(name string) []byte {
	var raw []byte
	n := 0
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		raw = append(append(raw, byte(len(l))), l...)
		n++
	}
	raw = append(raw, 0)
	return append([]byte{byte(len(raw)), byte(n)}, raw...)
}
