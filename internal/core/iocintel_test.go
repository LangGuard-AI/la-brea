package core

import "testing"

// .NET names that read as hosts under .net and .io are well known: never reported.
func TestFeedBenignDotNet(t *testing.T) {
	c, _ := LoadIOCs("", nil)
	for _, h := range []string{"asp.net", "www.asp.net", "microsoft.net", "system.io", "system.net", "dot.net"} {
		if c.reportableHost(h) {
			t.Errorf("%s is reportable", h)
		}
	}
}
