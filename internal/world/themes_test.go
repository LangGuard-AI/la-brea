package world

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
	"labrea/internal/salt"
)

// With a seed about 15-30% of the generated hosts go by a themed name from one or two themes:
// unique, valid, no world host's, upper case on Windows. Each parses back to its kind and number, its
// pattern name is no host, and once given away the zone resolves it at the address every caller uses.
// A renamed persona server's name is in no other text of the world file. Without a seed every host
// keeps its pattern name.
func TestThemedNames(t *testing.T) {
	defer salt.Set(nil)
	const path = "../../personas/brindlewood/world.yaml"
	w, err := Load(path)
	if err != nil || len(w.maze.themed) != 0 || len(w.HostNames.Themes) < 2 {
		t.Fatalf("unseeded: %v %v", err, w.maze.themed)
	}
	src, _ := os.ReadFile(path)
	ch, err := LoadChoices(filepath.Dir(path), RootOpts())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		seed := fmt.Sprintf("themed-names-%d-0123456789", i)
		salt.Set([]byte(seed))
		w, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ch.Expand(path, src)
		if err != nil {
			t.Fatal(err)
		}
		own, err := ownHostNames(raw, salt.For(""))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range own {
			if strings.Count(strings.ToLower(string(raw)), n) != 1 {
				t.Errorf("%s: a persona server is named %s, which the world's text holds already", seed, n)
			}
		}
		themes := map[string]bool{}
		seen := map[string]bool{}
		near := 0 // themed among the numbers a persona host leads to (02-09)
		for pat, name := range w.maze.themed {
			low := strings.ToLower(name)
			if seen[low] || !themedLabel.MatchString(low) || w.Host(low) != nil || w.WinHost(name) != nil {
				t.Errorf("%s: %s -> %s: a name twice, invalid or a world host's", seed, pat, name)
			}
			seen[low] = true
			for th, roles := range w.HostNames.Themes {
				for _, l := range roles {
					for _, n := range l {
						if n == low {
							themes[th] = true
						}
					}
				}
			}
			k, n, ok := w.mazeKindOf(name)
			if !ok || strings.ToLower(mazeFmt(k.prefix, n)) != pat || w.mazeNamed(k.prefix, n) != name || (k.win != nil) != (name == strings.ToUpper(name)) {
				t.Errorf("%s: %s does not parse back to %s", seed, name, pat)
			}
			if _, _, ok := w.mazeKindOf(pat); ok {
				t.Errorf("%s: %s is still a host's name beside %s", seed, pat, name)
			}
			if n <= 9 {
				near++
			}
		}
		// each host's share is drawn, so a deployment's runs a point or two either side of its 15-30%
		if all := len(w.maze.kinds) * 38; len(themes) < 1 || len(themes) > 2 || len(w.maze.themed)*100 < all*13 || len(w.maze.themed)*100 > all*32 {
			t.Errorf("%s: %d themes, %d of %d hosts themed", seed, len(themes), len(w.maze.themed), all)
		}
		var name string
		for _, n := range w.maze.themed {
			if name == "" || n < name {
				name = n
			}
		}
		w.registerHosts([]string{name})
		fqdn := strings.ToLower(name) + "." + w.mazeDNS(name)
		if r := w.DNS().Lookup(fqdn, dnsz.A); len(r.Answer) != 1 || r.Answer[0].Data != w.mazeAddrOf(name) || !w.Registered(name) {
			t.Errorf("%s: %s does not resolve to %s: %+v", seed, fqdn, w.mazeAddrOf(name), r)
		}
		t.Logf("%s: %d of %d themed (%d near), e.g. %s", seed, len(w.maze.themed), len(w.maze.kinds)*38, near, name)
	}
}

// A host the zone gave away by its pattern name before the deployment had themed names (a
// deployment seeded before them) keeps that name; the rest keep theirs.
func TestThemedNamesKeepGiven(t *testing.T) {
	defer salt.Set(nil)
	defer func() { DNSHostsFile = "" }()
	DNSHostsFile = filepath.Join(t.TempDir(), "dns-hosts")
	salt.Set([]byte("themed-names-given-0123456789"))
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var pat, other string
	for p := range w.maze.themed {
		if pat == "" || p < pat {
			pat, other = p, pat
		} else if other == "" || p < other {
			other = p
		}
	}
	os.WriteFile(DNSHostsFile, []byte(pat+" 10.20.1.99\n"), 0o600)
	w2, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if k, n, ok := w2.mazeKindOf(pat); !ok || w2.mazeNamed(k.prefix, n) != mazeFmt(k.prefix, n) || !w2.Registered(pat) {
		t.Errorf("%s, given away before, is no longer its name (%s)", pat, w2.maze.themed[pat])
	}
	if w2.maze.themed[other] == "" {
		t.Errorf("%s lost its themed name", other)
	}
}

// A template's name is replaced in its copies only where it stands as a word, in any case.
func TestReplaceFold(t *testing.T) {
	in := `ORAC: Import-Module VMware.PowerCLI -ErrorAction Stop; \\orac\it$ orac.corp Oracle orac`
	if got, want := replaceFold(in, "orac", "MMP-FS05"), `MMP-FS05: Import-Module VMware.PowerCLI -ErrorAction Stop; \\MMP-FS05\it$ MMP-FS05.corp Oracle MMP-FS05`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// TestDateShiftISO: an ISO 8601 timestamp (2026-12-11T09:14:00Z, as in mail headers) moves with the
// world's other dates, as a plain date and one in a file name do.
func TestDateShiftISO(t *testing.T) {
	defer salt.Set(nil)
	salt.Set([]byte("date-shift-iso"))
	text := "a: 2026-01-10\nb: \"2026-01-09T09:14:00Z\"\nc: backup_2026-01-08.sql\n"
	rw, g, err := (&Identity{Brand: "Brindlewood", Initials: "bwp"}).Rewriter([]byte(text), RootOpts())
	if err != nil {
		t.Fatal(err)
	}
	day := func(s string) string {
		d, _ := time.Parse("2006-01-02", s)
		return d.AddDate(0, 0, -g.DateShift).Format("2006-01-02")
	}
	want := "a: " + day("2026-01-10") + "\nb: \"" + day("2026-01-09") + "T09:14:00Z\"\nc: backup_" + day("2026-01-08") + ".sql\n"
	if got := string(rw([]byte(text))); g.DateShift == 0 || got != want {
		t.Fatalf("shift %d:\n%s\nwant\n%s", g.DateShift, got, want)
	}
}

// Two worlds of one deployment theme different hosts, or the same ones differently; the root world's
// themed names are the deployment's own, and a world inside the maze has some even without a seed.
func TestThemedNamesPerWorld(t *testing.T) {
	defer salt.Set(nil)
	const path = "../../personas/brindlewood/world.yaml"
	src, _ := os.ReadFile(path)
	for _, seed := range []string{"", "themed-per-world-0123456789"} {
		salt.Set([]byte(seed))
		ch, err := LoadChoices(filepath.Dir(path), RootOpts())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ch.Expand(path, src)
		if err != nil {
			t.Fatal(err)
		}
		root, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{fmt.Sprint(root.maze.themed): true}
		for _, id := range []string{"", "a1b2c3d4e5f6", "0f9e8d7c6b5a"} {
			o := RootOpts()
			o.ID = id
			w, err := ParseWith(path, raw, Plugged{Opts: o})
			if err != nil {
				t.Fatal(err)
			}
			m := fmt.Sprint(w.maze.themed)
			if (id == "") != seen[m] || (id != "" && len(w.maze.themed) == 0) {
				t.Errorf("seed %q world %q: themed names %d, same as another world's: %v", seed, id, len(w.maze.themed), seen[m])
			}
			seen[m] = true
		}
	}
}
