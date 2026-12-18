package core

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"labrea/internal/dnsz"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// With a seed some of the persona's own servers and some of the maze's go by themed names. A
// renamed server leaves no trace of its pattern name in any file (the vCenter plug-in's crumbs and
// inventory follow it), the plug-ins still pass their tests, and every themed host has one name and
// address in the zone, a Linux host's resolver and own /etc/hosts, and the domain's computers.
func TestThemedHostNames(t *testing.T) {
	defer salt.Set(nil)
	pattern := regexp.MustCompile(`\d\d$`)
	renamed, themed := 0, map[bool]int{} // generated hosts met, by whether Windows
	for _, seed := range []string{"deployment-one-seed-0123456789", "dns-2", "themed-hosts-20", "themed-hosts-22", "dns-1"} {
		salt.Set([]byte(seed))
		s := loadWith(t, "vcenter-vmdir")
		w, g := s.P.world, s.P.Generated()
		if r := s.SelfTest(); len(r) > 0 {
			t.Fatalf("%s: %v", seed, r)
		}
		js, _ := json.Marshal(w)
		all := strings.ToLower(string(js))
		for _, pg := range s.P.pages {
			all += strings.ToLower(string(pg))
		}
		if len(g.Hosts) > 2 {
			t.Errorf("%s: %d of the persona's servers renamed: %v", seed, len(g.Hosts), g.Hosts)
		}
		var names []string
		for old, to := range g.Hosts {
			if i := strings.Index(all, strings.ToLower(old[strings.LastIndex(old, "-"):])); i >= 0 {
				t.Errorf("%s: %s is still named %s: ...%s...", seed, to, old, all[max(0, i-80):i+20])
			}
			names = append(names, to)
			renamed++
		}
		var win, lin string // a themed generated host of each kind, first hop from the persona's hosts
		for i := 0; i < 300 && (win == "" || lin == ""); i++ {
			for _, h := range []string{w.Web.Host, w.DB.Host} {
				for _, n := range w.MazeNext(fmt.Sprint("themed-", i), h) {
					if pattern.MatchString(n) || w.MazeDomain(n) != nil {
						continue
					}
					if w.MazeHost(n) != nil && win == "" {
						win = n
					} else if w.MazeLinux(n) != nil && lin == "" {
						lin = n
					}
				}
			}
		}
		for _, n := range []string{win, lin} {
			if n != "" {
				names, themed[n == win] = append(names, n), themed[n == win]+1
			}
		}
		a, _ := s.T.Resolve(nil, "fp|198.51.100.41")
		dom := strings.ToLower(w.AD.DNS)
		db := s.hostView(a, w.DB.Host)
		for _, n := range names {
			r := w.DNS().Lookup(strings.ToLower(n)+"."+dom, dnsz.A)
			if len(r.Answer) != 1 {
				t.Errorf("%s: %s is not in the zone", seed, n)
				continue
			}
			addr := r.Answer[0].Data
			if o := shell.Run(db, "getent hosts "+n, ""); !strings.HasPrefix(o.Stdout, addr+" ") {
				t.Errorf("%s: getent hosts %s: %q, the zone has %s", seed, n, o.Stdout, addr)
			}
			if v := s.baseView(a, n); v != nil {
				if o := shell.Run(v, "hostname; getent hosts "+n, "").Stdout; o != strings.ToLower(n)+"\n"+addr+"       "+strings.ToLower(n)+"\n" &&
					!strings.HasPrefix(o, strings.ToLower(n)+"\n"+addr+" ") {
					t.Errorf("%s: %s calls itself otherwise: %q", seed, n, o)
				}
			} else if w.WinHost(n) != nil || w.MazeHost(n) != nil {
				v := s.winRunView(a, n)
				ad := winshell.Run(v, `net group "Domain Computers" /domain`, s.tools()).Stdout + winshell.Run(v, `net group "Domain Controllers" /domain`, s.tools()).Stdout
				if v.Hostname != strings.ToUpper(n) || !strings.Contains(ad, v.Hostname+"$") {
					t.Errorf("%s: %s is %s, not in the domain's computers:\n%s", seed, n, v.Hostname, ad)
				}
			}
		}
		t.Logf("%s: %v", seed, names)
	}
	if renamed == 0 || themed[true] == 0 || themed[false] == 0 {
		t.Errorf("no themed names: %d persona servers, generated %v", renamed, themed)
	}
}
