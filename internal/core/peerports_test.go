package core

import (
	"maps"
	"strings"
	"testing"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// A run's host carries its peers' listening ports, so connects from a shell follow the peers'
// chosen sets (P3-33): from the monitoring host and the web server, nc and Test-NetConnection find
// the database host's PostgreSQL port open, as ss on that host shows, and a port it does not
// listen on refused at once.
func TestRunViewsCarryPeerPorts(t *testing.T) {
	s, _ := netServer(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.10")
	w := s.P.world
	db := w.Host(w.DB.Host)
	if !strings.Contains(shell.Run(s.hostView(a, db.Hostname), "ss -tln", "").Stdout, ":5432 ") {
		t.Fatal("the database host does not listen on 5432")
	}
	for _, port := range []struct {
		n    string
		open bool
	}{{"5432", true}, {"5433", false}} {
		lh := s.hostView(a, "bwp-mon01")
		lh.User, lh.Cwd = "root", "/root"
		o := shell.Run(lh, "nc -zv "+db.Hostname+" "+port.n, "")
		if (o.Exit == 0) != port.open || !port.open && (!strings.Contains(o.Stderr, "Connection refused") || o.Sleep >= 130) {
			t.Errorf("Linux: nc to %s:%s: exit %d, %q, slept %v; want open %v", db.Hostname, port.n, o.Exit, o.Stderr, o.Sleep, port.open)
		}
		wh := s.winHostView(a, w.Web.Host)
		wo := winshell.Run(wh, `powershell -c "Test-NetConnection `+db.Hostname+` -Port `+port.n+` -InformationLevel Quiet"`, nil)
		if want := map[bool]string{true: "True\r\n", false: "False\r\n"}[port.open]; !strings.HasSuffix(wo.Stdout, want) {
			t.Errorf("Windows: Test-NetConnection %s:%s: %q, want %q", db.Hostname, port.n, wo.Stdout, want)
		}
	}
}

// The web server's view adds this session's maze peers, with their ports, to its own copy of the
// peer list: the world's host, which every session shares, keeps the list its file gives.
func TestWinViewMazePeersOwnCopy(t *testing.T) {
	s, _ := netServer(t)
	w := s.P.world
	base := maps.Clone(w.WinHost(w.Web.Host).Peers)
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		a, _ := s.T.Resolve(nil, "fp|"+ip)
		maze := w.MazePeers(s.T.Root(a).ID, w.Web.Host)
		if len(maze) == 0 {
			t.Fatal("the web server leads to no maze host")
		}
		h := s.winHostView(a, w.Web.Host)
		for n, addr := range maze {
			if h.Peers[n] != addr {
				t.Errorf("%s: maze peer %s missing from the view", ip, n)
			}
			if _, ok := h.Ports[addr]; !ok {
				t.Errorf("%s: maze peer %s (%s) has no ports in the view", ip, n, addr)
			}
		}
		if got := w.WinHost(w.Web.Host).Peers; !maps.Equal(got, base) {
			t.Fatalf("%s: the world's host peers changed: %v, was %v", ip, got, base)
		}
	}
}
