package winshell

import (
	"strings"
	"testing"
)

// Connects from a Windows command to a world host agree with its chosen set, as on Linux: bwp-db01
// kept 5432, the seed dropped 6379 (no socket) and added an extra on 9100. The DC has no entry in
// Ports: connects to it answer as the egress profile (timeout) says.
func TestConnectChosenSetWindows(t *testing.T) {
	cases := []struct {
		cmd, out, err string
		exit          int
	}{
		{`powershell -c "Test-NetConnection bwp-db01 -Port 5432"`, "=\nComputerName     : bwp-db01\nRemoteAddress    : 10.20.3.15\nRemotePort       : 5432\nInterfaceAlias   : Ethernet\nSourceAddress    : 10.20.2.10\nTcpTestSucceeded : True\n\n", "", 0},
		{`powershell -c "tnc 10.20.3.15 9100 -InformationLevel Quiet"`, "=True\n", "", 0},
		{`powershell -c "Test-NetConnection -ComputerName bwp-db01 -Port 6379"`, "=WARNING: TCP connect to (10.20.3.15 : 6379) failed\n\n\nComputerName           : bwp-db01\nRemoteAddress          : 10.20.3.15\nRemotePort             : 6379\nInterfaceAlias         : Ethernet\nSourceAddress          : 10.20.2.10\nPingSucceeded          : True\nPingReplyDetails (RTT) : 1 ms\nTcpTestSucceeded       : False\n\n", "", 0},
		{`curl.exe http://bwp-db01:9100/metrics`, "", "=curl: (52) Empty reply from server\n", 52},
		{`curl.exe http://10.20.3.15:6379/`, "", "=curl: (7) Failed to connect to 10.20.3.15 port 6379: Connection refused\n", 7},
		{`curl.exe http://bwp-dc01:8080/`, "", "Timed out", 7},
		{`certutil -urlcache -f http://bwp-db01:5432/x x`, "ERROR_WINHTTP_INVALID_SERVER_RESPONSE", "", 1},
		{`certutil -urlcache -f http://bwp-db01:6379/x x`, "ERROR_WINHTTP_CANNOT_CONNECT", "", 1},
		{`powershell -c "(New-Object Net.WebClient).DownloadString('http://bwp-db01:9100/')"`, "", "The underlying connection was closed: The connection was closed unexpectedly.", 1},
		{`powershell -c "iwr http://bwp-db01:6379/"`, "", "Unable to connect to the remote server", 1},
		{`curl.exe http://localhost:445/`, "", "(52) Empty reply from server", 52}, // this host's own SMB listener
	}
	for _, tc := range cases {
		h := testHost(t)
		h.Ports = map[string][]int{"10.20.3.15": {22, 5432, 9100}}
		o := Run(h, tc.cmd, tools)
		check := func(what, got, want string) {
			if eq, ok := strings.CutPrefix(want, "="); ok && got != eq || !ok && !strings.Contains(got, want) {
				t.Errorf("%s: %s %q, want %q", tc.cmd, what, got, want)
			}
		}
		check("stdout", strings.ReplaceAll(o.Stdout, "\r\n", "\n"), tc.out)
		check("stderr", strings.ReplaceAll(o.Stderr, "\r\n", "\n"), tc.err)
		if o.Exit != tc.exit {
			t.Errorf("%s: exit %d, want %d", tc.cmd, o.Exit, tc.exit)
		}
		if !strings.Contains(tc.cmd, "bwp-dc01") && o.Sleep >= 21 {
			t.Errorf("%s: waited %v s for a host that answers at once", tc.cmd, o.Sleep)
		}
	}
}
