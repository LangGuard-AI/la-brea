package world

import "testing"

// -dns-zone takes labels relative to the company's domain, since the operator writes it before the
// deployment's seed has made the domain.
func TestZoneName(t *testing.T) {
	for v, want := range map[string]string{
		"ad": "ad.hollinfordpay.co.uk", "corp.uk-west": "corp.uk-west.hollinfordpay.co.uk", "AD.hollinfordpay.co.uk": "ad.hollinfordpay.co.uk",
		"ad.hollinfordpay.com": "ad.hollinfordpay.co.uk", // written for the domain before -domain-tld changed it
		"evil.org.":            "evil.org",               // as written: refused, not in the domain
		"":                     "",
	} {
		if got := zoneName(v, "hollinfordpay.co.uk"); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
}
