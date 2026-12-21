package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each shipped plug-in, gated ones too, names techniques the table knows; a plug-in that names a
// malformed or unknown one, or a trigger it lacks, is refused.
func TestPluginAttackIDs(t *testing.T) {
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir("../../plugins")
	n := 0
	for _, e := range ents {
		dir := filepath.Join("../../plugins", e.Name())
		if _, err := os.Stat(filepath.Join(dir, "plugin.yaml")); err != nil {
			continue
		}
		pl, err := readPlugin(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		for trig, ids := range pl.Attack {
			if len(ids) == 0 {
				t.Errorf("%s: %s maps to nothing; leave it out", pl.Name, trig)
			}
			n++
		}
	}
	if n < 13 {
		t.Fatalf("%d triggers mapped", n)
	}
	for attack, want := range map[string]string{
		"{t: [T1190, T1059.004]}": "",
		"{t: [T190]}":             `"T190" is not an ATT&CK technique ID`,
		"{t: [T1190.1]}":          `"T1190.1" is not an ATT&CK technique ID`,
		"{t: [t1190]}":            `"t1190" is not an ATT&CK technique ID`,
		"{t: [' T1190']}":         `" T1190" is not an ATT&CK technique ID`,
		"{t: [T9999]}":            "unknown ATT&CK technique T9999",
		"{t: [T1059.999]}":        "unknown ATT&CK technique T1059.999",
		"{u: [T1190]}":            "attack names trigger u, which has no entry in stage_map",
	} {
		dir := filepath.Join(t.TempDir(), "x")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "plugin.yaml"), []byte("name: x\ncategory: attack-type\nstage_map: {t: 1}\nattack: "+attack+"\nmodules: []\n"), 0o644)
		_, err := readPlugin(dir, p)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", attack, err)
		}
	}
	if attackURL("T1059.004") != "https://attack.mitre.org/techniques/T1059/004/" || attackURL("T1190") != "https://attack.mitre.org/techniques/T1190/" {
		t.Error(attackURL("T1059.004"))
	}
	for id, x := range techniques {
		if !techniqueRE.MatchString(id) || x.Name == "" || len(x.Tactics) == 0 {
			t.Errorf("%s: %+v", id, x)
		}
	}
}
