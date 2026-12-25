package world

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// extraTCP is the TCP ports an extra service listens on, each with whether other hosts reach it
// (a loopback socket they do not).
func extraTCP(e string, win bool) map[int]bool {
	var listen []string
	if win {
		if i := slices.IndexFunc(winPool, func(p winExtra) bool { return strings.HasPrefix(e, p.name) }); i >= 0 {
			listen = winPool[i].listen
		}
	} else if i := slices.IndexFunc(linPool, func(p linExtra) bool { return strings.HasPrefix(e, p.name) }); i >= 0 {
		listen = linPool[i].listen
	}
	out := map[int]bool{}
	for _, l := range listen {
		proto, local, _ := strings.Cut(l, " ")
		if p, lo, ok := shell.ListenPort(proto, local); ok {
			out[p] = out[p] || !lo
		}
	}
	return out
}

// Connects from a shell follow the seed's chosen set (P3-33). From vary-core02 (Linux) and
// BWP-WEB01 (Windows), nc and Test-NetConnection to vary-core01 and VARY-WCORE01 find a kept
// service's port open, a port of a service the seed dropped refused, and an extra's port open (or
// refused when the extra listens on loopback only).
func TestPortsFollowChosenSet(t *testing.T) {
	defer salt.Set(nil)
	sawDrop, sawExtra := false, false
	for i := range 12 {
		w := fixtureWorld(t, fmt.Sprintf("vary-keep-%02d-0123456789", i))
		lin := w.Host("vary-core02").Clone()
		lin.User, lin.Cwd, lin.Egress, lin.Quota = "root", "/root", "timeout", 1<<20
		lin.Ports = w.PeerPorts(lin.Peers)
		win := w.WinHost("BWP-WEB01").Clone()
		win.User, win.Egress, win.Quota = win.Users[0].Name, "timeout", 1<<20
		win.Ports = w.PeerPorts(win.Peers)

		for _, target := range []struct {
			name           string
			kept, optional map[string]int // program or image -> port
			win            bool
		}{
			{"vary-core01", map[string]int{"varyd-named": 9551}, map[string]int{"varyd-lone": 9553, "varyd-owned": 9552}, false},
			{"vary-wcore01", map[string]int{"VaryNamed.exe": 9571}, map[string]int{"vlone.exe": 9573, "VaryOwned.exe": 9572}, true},
		} {
			v := w.varied[target.name]
			want := map[int]bool{}
			for _, p := range target.kept {
				want[p] = true
			}
			for prog, p := range target.optional {
				want[p] = !slices.Contains(v.gone, prog)
				sawDrop = sawDrop || !want[p]
			}
			for _, e := range v.extras {
				for p, reach := range extraTCP(e, target.win) {
					want[p], sawExtra = reach, true
				}
			}
			for p, open := range want {
				o := shell.Run(lin.Clone(), fmt.Sprintf("nc -zv %s %d", target.name, p), "")
				if got := o.Exit == 0; got != open {
					t.Errorf("seed %d: Linux: %s:%d open %v, want %v (gone %v, extras %v): %s", i, target.name, p, got, open, v.gone, v.extras, o.Stderr)
				}
				if !open && !strings.Contains(o.Stderr, "Connection refused") {
					t.Errorf("seed %d: Linux: %s:%d: %q, want a refusal", i, target.name, p, o.Stderr)
				}
				wo := winshell.Run(win.Clone(), fmt.Sprintf(`powershell -c "Test-NetConnection %s -Port %d -InformationLevel Quiet"`, target.name, p), nil)
				if got := strings.HasSuffix(wo.Stdout, "True\r\n"); got != open || !got && !strings.HasSuffix(wo.Stdout, "False\r\n") {
					t.Errorf("seed %d: Windows: %s:%d: %q, want open %v", i, target.name, p, wo.Stdout, open)
				}
			}
		}
	}
	if !sawDrop || !sawExtra {
		t.Errorf("twelve seeds never dropped a service (%v) or never added one (%v)", sawDrop, sawExtra)
	}
}

// Ports leaves out a host the world does not hold, and loopback sockets.
func TestPortsUnknownAndLoopback(t *testing.T) {
	defer salt.Set(nil)
	w := fixtureWorld(t, "")
	if p, ok := w.Ports("no-such-host"); ok || p != nil {
		t.Errorf("an unknown host has ports %v", p)
	}
	db := w.Host(w.DB.Host)
	p, ok := w.Ports(db.Hostname)
	if !ok || !slices.Contains(p, 5432) || !slices.Contains(p, 22) || slices.Contains(p, 53) { // 53: systemd-resolved on 127.0.0.53
		t.Errorf("%s: ports %v", db.Hostname, p)
	}
	peers := w.PeerPorts(map[string]string{db.Hostname: db.Addr, "no-such-host": "10.20.9.9"})
	if _, in := peers["10.20.9.9"]; in || !slices.Equal(peers[db.Addr], p) {
		t.Errorf("peer ports %v", peers)
	}
}
