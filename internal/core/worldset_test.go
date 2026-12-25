package core

import (
	"slices"
	"strings"
	"testing"
)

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
