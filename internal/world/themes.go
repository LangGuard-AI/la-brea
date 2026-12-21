package world

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"labrea/internal/salt"
)

// Themed host names: an admin who names some servers after something they like (the monitoring box
// eye-of-sauron, the backup server tardis) instead of the company's pattern. Each deployment takes one
// or two of the persona's themes, renames a few of its own servers (identity.go) and gives a share of
// the generated ones a themed name; without a seed every server keeps its pattern name.

// HostNames are the persona's themed server names (world.yaml host_names).
type HostNames struct {
	// Own are the persona's servers a deployment may rename, wherever a file names them.
	Own []string `yaml:"own"`
	// Themes are theme -> role (a maze role, or any) -> names: lower-case DNS labels of at most 15
	// characters, so a Windows host's (NetBIOS) name fits too.
	Themes map[string]map[string][]string `yaml:"themes"`
}

var themedLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$`)

// pools are this deployment's themed names by role, in the order they are given out: one or two
// themes, shuffled. nil without a seed.
func (hn HostNames) pools(s salt.S) (map[string][]string, error) {
	themes := slices.Sorted(maps.Keys(hn.Themes))
	for _, t := range themes {
		for _, l := range hn.Themes[t] {
			for _, n := range l {
				if !themedLabel.MatchString(n) {
					return nil, fmt.Errorf("host_names: theme %s: %q is not a lower-case DNS label of at most 15 characters", t, n)
				}
			}
		}
	}
	if !s.Active() || len(themes) == 0 {
		return nil, nil
	}
	r := rng(s, "host themes")
	r.Shuffle(len(themes), func(i, j int) { themes[i], themes[j] = themes[j], themes[i] })
	out := map[string][]string{}
	for _, t := range themes[:min(len(themes), 1+r.IntN(2))] { // one admin's habit
		for role, l := range hn.Themes[t] {
			out[role] = append(out[role], l...)
		}
	}
	for _, role := range slices.Sorted(maps.Keys(out)) {
		l := out[role]
		r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	}
	return out, nil
}

// ownHostNames are the persona's servers this deployment renames and the themed names they go by:
// up to half of host_names' own, none in some deployments. worldText is the world file.
func ownHostNames(worldText []byte, s salt.S) (map[string]string, error) {
	var f struct {
		HostNames HostNames `yaml:"host_names"`
	}
	if err := yaml.Unmarshal(worldText, &f); err != nil {
		return nil, err
	}
	p, err := f.HostNames.pools(s)
	if p == nil {
		return nil, err
	}
	own := slices.Clone(f.HostNames.Own)
	r := rng(s, "own host names")
	r.Shuffle(len(own), func(i, j int) { own[i], own[j] = own[j], own[i] })
	out := map[string]string{}
	low := strings.ToLower(string(worldText))
	for _, h := range own[:r.IntN(len(own)/2+1)] {
		// a name the world's text holds besides its own entry here (Enterprise Admins) would be
		// renamed along with the server in the maze's copies of it.
		// shortcut: only the world file (with the layouts it includes) is checked, not plug-in text:
		// copies replace the name only as a whole word, so check plug-ins too if one uses a name as a word.
		for len(p["any"]) > 0 && strings.Count(low, p["any"][0]) > 1 {
			p["any"] = p["any"][1:]
		}
		if len(p["any"]) > 0 {
			out[h], p["any"] = p["any"][0], p["any"][1:]
		}
	}
	return out, nil
}

// themeMaze gives a share of m's generated hosts (15-30% by deployment) a themed name: a name
// fitting the kind's role first, else any of the themes'. Names are unique, never a world host's or
// another host's pattern name, upper case on Windows. A host the zone gave away by its pattern name
// before (a deployment seeded before themed names) keeps it.
// shortcut: the lists bound how many hosts get one (about 200 names a theme: a one-theme deployment
// names about 15%), lower numbers first; add names if a persona's maze grows.
func (w *World) themeMaze(m *maze) error {
	p, err := w.HostNames.pools(w.salt())
	if p == nil {
		return err
	}
	given := map[string]bool{}
	if b, err := os.ReadFile(w.hostsFile); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				given[strings.ToLower(f[0])] = true
			}
		}
	}
	used := map[string]bool{}
	for _, h := range w.Hosts {
		used[strings.ToLower(h.Hostname)] = true
	}
	for _, h := range w.WinHosts {
		used[strings.ToLower(h.Hostname)] = true
	}
	if w.Cluster != nil {
		for _, n := range w.Cluster.Nodes {
			used[strings.ToLower(n.Name)] = true
		}
	}
	for n := range w.DNSConf.Records {
		used[strings.ToLower(n)] = true
	}
	take := func(role string) string {
		for len(p[role]) > 0 {
			n := p[role][0]
			p[role] = p[role][1:]
			x := mazeName.FindStringSubmatch(strings.ToUpper(n))
			if !used[n] && (x == nil || !slices.ContainsFunc(m.kinds, func(k *mazeKind) bool { return strings.EqualFold(k.prefix, x[1]) })) {
				used[n] = true
				return n
			}
		}
		return ""
	}
	k := w.salt().Key("themed share")
	share := uint64(15 + k[0]%16)
	m.themed, m.pattern = map[string]string{}, map[string]string{}
	for n := 2; n <= 39; n++ { // the numbers MazeNext gives out
		for _, kd := range m.kinds {
			pat := strings.ToLower(mazeFmt(kd.prefix, n))
			if w.mazeHash("themed", kd.prefix, strconv.Itoa(n))%100 >= share || given[pat] {
				continue
			}
			t := take(kd.role)
			if t == "" {
				t = take("any")
			}
			if t == "" {
				continue
			}
			if kd.win != nil {
				t = strings.ToUpper(t)
			}
			m.themed[pat], m.pattern[strings.ToLower(t)] = t, pat
		}
	}
	return nil
}
