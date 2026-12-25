package core

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"labrea/internal/salt"
	"labrea/internal/winshell"
)

// A Windows host the seed leaves out is not one of the domain's computers, in net group or in
// LDAP; every Windows host it keeps is.
func TestWorldSetADComputers(t *testing.T) {
	persona, plugins := personaWith(t, "worlds")
	wpath := filepath.Join(filepath.Dir(persona), "world.yaml")
	b, err := os.ReadFile(wpath)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte("\nhosts:\n"))
	if i < 0 {
		t.Fatal("no hosts list")
	}
	total := bytes.Count(b[:i], []byte("\n  - hostname: ")) + 1
	// an optional member server nothing names: a seed keeps it 1 time in 100
	opt := "  - {hostname: BWP-WSUS01, optional: 1, addr: 10.20.1.31, prefix: 24, gateway: 10.20.1.1, dns: [10.20.1.10], domain: BWPAY, dns_domain: corp.brindlewoodpay.example, os: windows-server-2019, install_date: \"2024-02-12\", users: [{name: 'nt authority\\system', sid: S-1-5-18}]}\n"
	if err := os.WriteFile(wpath, slices.Concat(b[:i+1], []byte(opt), b[i+1:]), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { salt.Set(nil) })
	dropped := 0
	for n := range 3 {
		salt.Set([]byte(fmt.Sprintf("worldset-ad-computers-%d", n)))
		p, err := LoadPersona(persona, plugins)
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		w := s.P.world
		if len(w.WinHosts) == total-1 {
			dropped++
		}
		var gone []string
		for _, l := range w.Chosen {
			if h, ok := strings.CutSuffix(l, ": left out (an optional host)"); ok {
				gone = append(gone, strings.ToUpper(h)+"$")
			}
		}
		if len(w.WinHosts) < total && len(gone) == 0 {
			t.Errorf("seed %d: a Windows host is gone, but labrea -identity does not say so: %v", n, w.Chosen)
		}
		a, _ := s.T.Resolve(nil, fmt.Sprintf("fp|198.51.100.%d", 61+n))
		v := s.winRunView(a, w.Web.Host)
		group := winshell.Run(v, `net group "Domain Computers" /domain`, s.tools()).Stdout + winshell.Run(v, `net group "Domain Controllers" /domain`, s.tools()).Stdout
		ldap := map[string]bool{}
		for _, e := range s.ldapDir(&ldapState{a: a}) {
			if at := e.get("sAMAccountName"); at != nil && len(at.Vals) > 0 && (strings.Contains(e.dn, ",CN=Computers,") || strings.Contains(e.dn, ",OU=Domain Controllers,")) {
				ldap[strings.ToUpper(string(at.Vals[0]))] = true
			}
		}
		for _, h := range w.WinHosts {
			if c := strings.ToUpper(h.Hostname) + "$"; !strings.Contains(group, c) || !ldap[c] {
				t.Errorf("seed %d: kept host %s: in net group %v, in LDAP %v", n, h.Hostname, strings.Contains(group, c), ldap[c])
			}
		}
		for _, c := range gone {
			if strings.Contains(group, c) || ldap[c] {
				t.Errorf("seed %d: %s left out, but one of the domain's computers:\n%s", n, c, group)
			}
		}
	}
	if dropped == 0 {
		t.Error("three seeds kept the optional Windows host that nothing names")
	}
}

// The seed's host and service set reaches labrea -identity under the deployment's own names, and
// each gateway world (here a far side and its own far side) rolls its own set from its own seed,
// the same on every load.
func TestWorldSetPerGateway(t *testing.T) {
	s := worldsOn(t, "worldset-per-gateway", nil)
	root := s.P.Generated().World
	if len(root) == 0 || !slices.Equal(root, s.P.world.Chosen) {
		t.Fatalf("labrea -identity has no world set: %v", root)
	}
	for _, l := range root {
		if strings.Contains(strings.ToLower(l), "bwp-") {
			t.Errorf("a line names the persona's own host: %s", l)
		}
	}
	g := s.P.world.Gateways()[0]
	pd := s.worlds.self(s)
	var sets [][]string
	for range 2 {
		d, err := s.worlds.desc(pd, g)
		if err != nil {
			t.Fatal(err)
		}
		c1, err := s.worlds.load(d)
		if err != nil {
			t.Fatal(err)
		}
		c2, err := s.worlds.load(d)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := c1.P.world.Chosen, c2.P.world.Chosen; len(a) == 0 || !slices.Equal(a, b) || !slices.Equal(a, c1.P.Generated().World) {
			t.Fatalf("world %s: two loads, two sets:\n%v\n%v", d.ID, a, b)
		}
		sets = append(sets, shape(c1.P.world.Chosen))
		pd = d
	}
	if slices.Equal(sets[0], sets[1]) || slices.Equal(sets[0], shape(root)) || slices.Equal(sets[1], shape(root)) {
		t.Errorf("two worlds have one set:\n%v\n%v\n%v", shape(root), sets[0], sets[1])
	}
}

// shape is a world set without its host names, which differ by brand anyway.
func shape(lines []string) []string {
	var out []string
	for _, l := range lines {
		_, rest, _ := strings.Cut(l, ":")
		out = append(out, rest)
	}
	return out
}
