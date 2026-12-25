package shell

import (
	"strings"
	"testing"
)

// .NET type names and the parts of a Windows path are not hosts; a UNC host is.
func TestScanTextDotNetAndPaths(t *testing.T) {
	text := `using System.Net; using System.IO; Microsoft.NET ASP.NET ` +
		`C:\Windows\Microsoft.NET\Framework\csc.exe C:\Users\x\AppData\cache.example.net\y ` +
		`"C:\\ProgramData\\update.example.org" \\files.example.com\share "\\\\share.example.net\\x" ` +
		`curl http://c2.example.net/a; ping beacon.example.org`
	e := ScanText([]byte(text))
	if got := strings.Join(e.Hosts, ","); got != "beacon.example.org,c2.example.net,files.example.com,share.example.net" {
		t.Errorf("hosts %s", got)
	}
}
