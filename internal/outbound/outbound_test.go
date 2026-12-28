package outbound

import "testing"

// Target tells apart what reaches another server or goes over another protocol, and nothing else.
func TestTarget(t *testing.T) {
	const base = "https://api.example.net:443"
	for _, u := range []string{"https://api.example.net/v1", "https://API.example.net./v2?x=1", "https://api.example.net:443/v1", "HTTPS://api.example.net"} {
		if got := Target(u); got != base {
			t.Errorf("%s: %q, want %q", u, got, base)
		}
	}
	for _, u := range []string{"http://api.example.net/v1", "https://api.example.net:8443/v1", "https://other.example.net/v1", "https://user@evil.example.net/v1"} {
		if got := Target(u); got == base || got == "" {
			t.Errorf("%s: %q", u, got)
		}
	}
	for _, u := range []string{"", "ftp://api.example.net/", "https:///v1", "api.example.net/v1", "://x"} {
		if got := Target(u); got != "" {
			t.Errorf("%q: %q, want none", u, got)
		}
	}
	if got := Target("http://[2001:db8::1]/v1"); got != "http://[2001:db8::1]:80" {
		t.Errorf("IPv6: %q", got)
	}
}
