package winshell

import (
	"slices"
	"strings"
	"testing"
)

// A run that loads an assembly and runs a command with no class of its own keeps the command's
// outcome (no class), in either order, and still records the load; a load alone is a loader.
func TestVBLoaderWithCommand(t *testing.T) {
	asm := &InjectBody{Length: 4096, Read: 4096, Kind: "dotnet"}
	load := "Assembly.Load(Request.BinaryRead(Request.TotalBytes))"
	cmd := `Response.Write(CreateObject("WScript.Shell").Exec("cmd /c hostname").StdOut.ReadAll())`
	for name, code := range map[string][]string{"load first": {load, cmd}, "command first": {cmd, load}} {
		r := injectBody(t, asm, nil, code...)
		ran := slices.ContainsFunc(r.Events, func(e Event) bool { return e.Kind == "process" && strings.HasSuffix(e.Cmdline, "hostname") })
		if r.Error != "" || r.Class != "" || !ran || len(r.Loads) != 1 || !r.Loads[0].OK || len(r.Unparsed) > 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := injectBody(t, asm, nil, load); r.Class != "loader" || len(r.Loads) != 1 {
		t.Errorf("load alone: %+v", r)
	}
	// a command with a class of its own keeps it, in either order
	whoami := `CreateObject("WScript.Shell").Exec("cmd /c whoami")`
	for _, code := range [][]string{{load, whoami}, {whoami, load}} {
		if r := injectBody(t, asm, nil, code...); r.Class != "discover" || len(r.Loads) != 1 {
			t.Errorf("%v: %+v", code, r)
		}
	}
}
