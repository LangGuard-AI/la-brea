package azure

import (
	"strings"
	"testing"

	"labrea/internal/dnsz"
)

// Every name the package answers resolves through its recorded chain to addresses, a vault or
// account that does not exist is NXDOMAIN under Azure's zone, and names beside them stay unknown.
func TestZones(t *testing.T) {
	tn := &Tenant{Vaults: []Vault{{Name: "kv-Acme-prod"}}, Storage: []Storage{{Name: "stacmebackups"}, {Name: "stacmelogs"}}}
	v := &dnsz.View{Zones: tn.Zones()}
	for _, n := range []string{"management.azure.com", "login.microsoftonline.com", "graph.microsoft.com", "kv-acme-prod.vault.azure.net", "stacmebackups.blob.core.windows.net", "stacmelogs.blob.core.windows.net"} {
		if !Endpoint(n) {
			t.Fatalf("%s is no endpoint", n)
		}
		addrs, aliases, a := v.Addrs(n)
		if len(addrs) == 0 || len(aliases) == 0 || aliases[0] != n || !a.Forwarded || a.Rcode != 0 {
			t.Fatalf("%s: %v %v %+v", n, addrs, aliases, a)
		}
		if a6 := v.Lookup(n, dnsz.AAAA); a6.Rcode != 0 || a6.Answer[0].Name != n {
			t.Fatalf("%s AAAA: %+v", n, a6)
		}
	}
	if a, b := v.Lookup("stacmebackups.blob.core.windows.net", dnsz.A), v.Lookup("stacmebackups.blob.core.windows.net", dnsz.A); a.Answer[0].Data != b.Answer[0].Data {
		t.Fatal("the account's storage cluster moves")
	}
	for _, n := range []string{"kv-other.vault.azure.net", "stother.blob.core.windows.net"} {
		if a := v.Lookup(n, dnsz.A); a.Rcode != dnsz.NXDomain || len(a.Authority) != 1 || !strings.HasSuffix(n, "."+a.Authority[0].Name) {
			t.Fatalf("%s: %+v", n, a)
		}
	}
	for _, n := range []string{"portal.azure.com", "azure.com", "attacker-oob.net"} {
		if a := v.Lookup(n, dnsz.A); a.Zone != "" {
			t.Fatalf("%s is in %s", n, a.Zone)
		}
	}
}
