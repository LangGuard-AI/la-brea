package core

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// The dropper's flow through NemesIIS: cmd appends to a file in C:\ProgramData, a later request
// appends again (the session owns the file it made) and a PowerShell -enc stager writes another
// with Out-File, and a third request reads both back.
func TestNemesIISProgramDataDrop(t *testing.T) {
	n := newNemTest(t)
	spawn := `Diagnostics.Process.Start(New Diagnostics.ProcessStartInfo("cmd",HttpContext.Current.Request.Headers("X-C"))With{.UseShellExecute=False}).WaitForExit()`
	u := utf16.Encode([]rune(`'PSRUN' | Out-File C:/ProgramData/wuauclt.ack`))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	n.send("GET", "dropper", nil, false, []string{spawn}, "X-C", `/c echo T1>> C:/ProgramData/wuauclt.tmp`)
	n.send("GET", "dropper", nil, false, []string{spawn}, "X-C", `/c echo T2>> C:/ProgramData/wuauclt.tmp & powershell -nop -enc `+base64.StdEncoding.EncodeToString(b))
	rec := n.send("GET", "dropper", nil, false, []string{"Dim r=HttpContext.Current.Response",
		`r.Write(System.IO.File.ReadAllText("C:\ProgramData\wuauclt.tmp") & "|" & System.IO.File.ReadAllText("C:\ProgramData\wuauclt.ack"))`, "r.End"})
	if rec.Code != 200 || rec.Body.String() != "T1\r\nT2 \r\n|PSRUN\r\n" { // echo keeps the blank before &
		t.Errorf("%d %q", rec.Code, rec.Body.String())
	}
}
