package azure

import (
	"strconv"
	"strings"

	"labrea/internal/dnsz"
)

// The public DNS of the endpoints this package answers, as the world's DNS servers get it from
// their forwarders. Recorded on 2026-12-18 through dns.google's JSON API (resolve?name=N&type=A,
// then AAAA, with edns_client_subnet=51.140.0.0/24, an Azure UK South prefix), with each zone's SOA
// from a SOA query of its apex; TTLs are as that cache passed them on. A key vault and a storage
// account get the chains real ones in UK South have (kv-uksouth.vault.azure.net,
// uksouth/uks/storageuksouth.blob.core.windows.net). Nothing is looked up at run time.
// shortcut: only UK South is recorded; a tenant in another location gets its chains too. Record
// that region's when a persona needs one.

// azureDNS is the recording. "$ZONE origin" starts a zone: its SOA's owner, TTL and data follow;
// then "name TTL TYPE data". Origins are the names themselves, so a sibling name stays unknown
// (SERVFAIL), except vault.azure.net and blob.core.windows.net, where Azure answers NXDOMAIN for
// a vault or account that does not exist.
const azureDNS = `
$ZONE management.azure.com azure.com 3600 ns1-39.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
management.azure.com 1150 CNAME management.privatelink.azure.com
$ZONE management.privatelink.azure.com azure.com 3600 ns1-39.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
management.privatelink.azure.com 1662 CNAME arm-frontdoor-edge-geo.trafficmanager.net
$ZONE arm-frontdoor-edge-geo.trafficmanager.net trafficmanager.net 30 tm1.dns-tm.com hostmaster.trafficmanager.net 2003080800 900 300 2419200 30
arm-frontdoor-edge-geo.trafficmanager.net 60 CNAME edge-management-azure-com.arm-0001.arm-msedge.net
$ZONE edge-management-azure-com.arm-0001.arm-msedge.net arm-msedge.net 21600 ns1.arm-msedge.net msnhst.microsoft.com 2018031501 1800 900 2419200 60
edge-management-azure-com.arm-0001.arm-msedge.net 46 CNAME arm-0001.arm-msedge.net
$ZONE arm-0001.arm-msedge.net arm-msedge.net 21600 ns1.arm-msedge.net msnhst.microsoft.com 2018031501 1800 900 2419200 60
arm-0001.arm-msedge.net 46 A 4.150.240.10
arm-0001.arm-msedge.net 46 AAAA 2603:1030:a0b::10

$ZONE login.microsoftonline.com microsoftonline.com 3600 ns1-38.azure-dns.com msnhst.microsoft.com 2017971531 300 120 2419200 60
login.microsoftonline.com 7291 CNAME login.mso.msidentity.com
$ZONE login.mso.msidentity.com mso.msidentity.com 21600 a1-115.akam.net aadnetsre.microsoft.com 2022090919 3600 600 604800 300
login.mso.msidentity.com 39 CNAME ak.privatelink.msidentity.com
$ZONE ak.privatelink.msidentity.com privatelink.msidentity.com 3600 a1-115.akam.net aadnetsre.microsoft.com 2020030336 3600 600 604800 300
ak.privatelink.msidentity.com 264 CNAME www.tm.a.prd.aadg.akadns.net
$ZONE www.tm.a.prd.aadg.akadns.net akadns.net 180 internal.akadns.net hostmaster.akamai.com 1741200000 90000 90000 90000 180
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.3
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.66
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.65
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.131
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.16
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.2
www.tm.a.prd.aadg.akadns.net 300 A 40.126.27.66
www.tm.a.prd.aadg.akadns.net 300 A 20.190.155.67
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1037:1:118::2
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:110::3
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:108::4
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:110::2
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:118::3
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1037:1:110::
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:110::1
www.tm.a.prd.aadg.akadns.net 300 AAAA 2603:1036:3000:108::3

$ZONE graph.microsoft.com microsoft.com 3574 ns1-39.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
graph.microsoft.com 456 CNAME ags.privatelink.msidentity.com
$ZONE ags.privatelink.msidentity.com privatelink.msidentity.com 3600 a1-115.akam.net aadnetsre.microsoft.com 2020030336 3600 600 604800 300
ags.privatelink.msidentity.com 171 CNAME www.tm.prd.ags.trafficmanager.net
$ZONE www.tm.prd.ags.trafficmanager.net trafficmanager.net 30 tm1.dns-tm.com hostmaster.trafficmanager.net 2003080800 900 300 2419200 30
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.33
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.96
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.24
www.tm.prd.ags.trafficmanager.net 300 A 20.190.169.27
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.97
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.162
www.tm.prd.ags.trafficmanager.net 300 A 40.126.41.98
www.tm.prd.ags.trafficmanager.net 300 A 20.190.169.96
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1026:3000:e8::82
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1027:1:f0::83
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1026:3000:e8::80
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1026:3000:e8::81
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1027:1:f8::82
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1027:1:f8::81
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1027:1:f0::81
www.tm.prd.ags.trafficmanager.net 300 AAAA 2603:1027:1:f0::82

$ZONE vault.azure.net vault.azure.net 3600 ns1-01.azure-dns.com msnhst.microsoft.com 10001 900 300 604800 60
$ZONE data-prod-uks.vaultcore.azure.net vaultcore.azure.net 3600 ns1-04.azure-dns.com msnhst.microsoft.com 10001 900 300 604800 60
data-prod-uks.vaultcore.azure.net 45 CNAME data-prod-uks-region.vaultcore.azure.net
$ZONE data-prod-uks-region.vaultcore.azure.net vaultcore.azure.net 3600 ns1-04.azure-dns.com msnhst.microsoft.com 10001 900 300 604800 60
data-prod-uks-region.vaultcore.azure.net 45 CNAME uks.prd.r.kv.aadg.msidentity.com
$ZONE uks.prd.r.kv.aadg.msidentity.com aadg.msidentity.com 3600 ns1-32.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
uks.prd.r.kv.aadg.msidentity.com 62 CNAME uks.tm.prd.r.kv.aadg.trafficmanager.net
$ZONE uks.tm.prd.r.kv.aadg.trafficmanager.net trafficmanager.net 30 tm1.dns-tm.com hostmaster.trafficmanager.net 2003080800 900 300 2419200 30
uks.tm.prd.r.kv.aadg.trafficmanager.net 62 A 51.105.71.160
uks.tm.prd.r.kv.aadg.trafficmanager.net 62 A 51.140.146.56
uks.tm.prd.r.kv.aadg.trafficmanager.net 62 A 51.105.77.56

$ZONE blob.core.windows.net blob.core.windows.net 3600 ns1-64.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 60
$ZONE blob.ln1prdstr10a.store.core.windows.net store.core.windows.net 3600 ns1-05.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
blob.ln1prdstr10a.store.core.windows.net 60 A 20.150.40.100
$ZONE blob.lon24prdstr10a.store.core.windows.net store.core.windows.net 3600 ns1-05.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
blob.lon24prdstr10a.store.core.windows.net 38 A 20.60.166.164
$ZONE blob.lon24prdstr09a.store.core.windows.net store.core.windows.net 3600 ns1-05.azure-dns.com azuredns-hostmaster.microsoft.com 1 3600 300 2419200 300
blob.lon24prdstr09a.store.core.windows.net 60 A 20.60.17.196
`

// vaultTarget is where a UK South key vault's name points; storageStamps are UK South storage
// clusters, one of which each account is on.
const vaultTarget = "data-prod-uks.vaultcore.azure.net"

var storageStamps = []string{"ln1prdstr10a", "lon24prdstr10a", "lon24prdstr09a"}

// Zones are the public names of the endpoints this package answers for t, as forwarded zones of
// the world's DNS servers: Resource Manager, Entra ID, Graph, and t's vaults and storage accounts.
func (t *Tenant) Zones() []*dnsz.Zone {
	var out []*dnsz.Zone
	byName := map[string]*dnsz.Zone{}
	for _, l := range strings.Split(azureDNS, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case f[0] == "$ZONE" && len(f) == 11:
			z := &dnsz.Zone{Origin: f[1], Forwarded: true, RRs: []dnsz.RR{{Name: f[2], Type: dnsz.SOA, TTL: ttl(f[3]), Data: strings.Join(f[4:], " ")}}}
			out, byName[f[1]] = append(out, z), z
		case len(f) == 4 && len(out) > 0:
			out[len(out)-1].RRs = append(out[len(out)-1].RRs, dnsz.RR{Name: f[0], Type: dnsz.TypeOf(f[2]), TTL: ttl(f[1]), Data: f[3]})
		default:
			panic("azure DNS recording: " + l)
		}
	}
	for _, v := range t.Vaults {
		z := byName["vault.azure.net"]
		z.RRs = append(z.RRs, dnsz.RR{Name: strings.ToLower(v.Name) + ".vault.azure.net", Type: dnsz.CNAME, TTL: 60, Data: vaultTarget})
	}
	for _, s := range t.Storage {
		z, stamp := byName["blob.core.windows.net"], storageStamps[t.hash("stamp "+strings.ToLower(s.Name))%uint64(len(storageStamps))]
		z.RRs = append(z.RRs, dnsz.RR{Name: strings.ToLower(s.Name) + ".blob.core.windows.net", Type: dnsz.CNAME, TTL: 60, Data: "blob." + stamp + ".store.core.windows.net"})
	}
	return out
}

func ttl(s string) uint32 {
	n, _ := strconv.ParseUint(s, 10, 32)
	return uint32(n)
}
