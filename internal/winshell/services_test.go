package winshell

import (
	"strings"
	"testing"
)

// A host's own services are in sc, net start and Get-Service, with the process tasklist shows.
func TestHostServices(t *testing.T) {
	h := testHost(t)
	h.Procs = append(h.Procs, Proc{PID: 4412, Name: "windows_exporter.exe", User: `NT AUTHORITY\SYSTEM`, MemK: 30120})
	h.Services = []Service{{Name: "windows_exporter", Display: "windows_exporter", PID: 4412}}
	for _, c := range [][2]string{
		{`sc queryex windows_exporter`, "SERVICE_NAME: windows_exporter\r\nDISPLAY_NAME: windows_exporter\r\n"},
		{`sc query`, "SERVICE_NAME: windows_exporter\r\n"},
		{`net start`, "   windows_exporter\r\n"},
		{`powershell -c "Get-Service | ? Name -eq windows_exporter"`, "Running windows_exporter windows_exporter\r\n"},
		{`tasklist`, "windows_exporter.exe"},
	} {
		line, want := c[0], c[1]
		o := Run(h.Clone(), line, tools)
		if !strings.Contains(o.Stdout, want) || len(o.Uncovered) > 0 {
			t.Errorf("%s:\n got %q\nwant %q (uncovered %v)", line, o.Stdout, want, o.Uncovered)
		}
	}
	if o := Run(h.Clone(), `sc queryex windows_exporter`, tools); !strings.Contains(o.Stdout, "PID                : 4412\r\n") {
		t.Errorf("sc queryex: not the service's process:\n%s", o.Stdout)
	}
	if o := Run(testHost(t), `sc queryex windows_exporter`, tools); !strings.Contains(o.Stdout, "FAILED 1060") {
		t.Errorf("a host without it lists it:\n%s", o.Stdout)
	}
}
