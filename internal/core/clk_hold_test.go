package core

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/shell"
)

// clkServer is the brindlewood persona's server with the test pool.
func clkServer(t *testing.T) *Server {
	t.Helper()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, NewTelemetry(&lockedBuf{}))
	s.Pool = pool
	return s
}

// TestClkMaxHoldIsDmax: the shell's clock moves with sleeps as far as the core holds a reply.
func TestClkMaxHoldIsDmax(t *testing.T) {
	if DefaultLimits.DMax != shell.MaxHold {
		t.Errorf("Dmax %v, the shell's MaxHold %v", DefaultLimits.DMax, shell.MaxHold)
	}
}

// TestClkSSHClockNotAhead: after sleep 120 an ssh command's date and a new file's mtime are Dmax on,
// not 120 s: the reply comes no sooner than that, and no later than Dmax. The next connection's
// clock and pids are not behind them.
func TestClkSSHClockNotAhead(t *testing.T) {
	s := clkServer(t)
	s.Lim = Limits{DMin: 0.05, DMax: DefaultLimits.DMax, BaseMax: 0.1, GrowthMax: 0.1, WMax: 1}
	host := s.P.DBHost()
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.75")
	t0 := time.Now()
	res, ok := s.sshRun(a, host, "root", nil, "sleep 120; date +%s; touch /tmp/clk; stat -c %Y /tmp/clk; cut -d' ' -f1 /proc/self/stat")
	back := time.Now()
	f := strings.Fields(res.Stdout)
	if !ok || len(f) != 3 {
		t.Fatalf("%v %q %q", ok, res.Stdout, res.Stderr)
	}
	if back.Sub(t0) > time.Duration(DefaultLimits.DMax*float64(time.Second))+5*time.Second {
		t.Errorf("the reply came after %v, past Dmax", back.Sub(t0))
	}
	for _, v := range f[:2] {
		if n, _ := strconv.ParseInt(v, 10, 64); n > back.Unix() || n < t0.Add(shell.SleepHold(120)).Unix() {
			t.Errorf("clock %d after sleep 120: from %d, reply back at %d", n, t0.Add(shell.SleepHold(120)).Unix(), back.Unix())
		}
	}
	next, _ := s.sshRun(a, host, "root", nil, "date +%s; stat -c %Y /tmp/clk; cut -d' ' -f1 /proc/self/stat")
	g := strings.Fields(next.Stdout)
	if len(g) != 3 || atoiOr(g[1]) > atoiOr(g[0]) || atoiOr(g[2]) <= atoiOr(f[2]) {
		t.Errorf("next connection %q after %q", next.Stdout, res.Stdout)
	}
}

func atoiOr(s string) int { n, _ := strconv.Atoi(s); return n }

// TestClkPIDLedgerSleep: ssh's command records with its own pids the ones the host's clock gives out
// over the time its sleeps moved its clock (here six failed logins that come meanwhile), so a
// connection during the reply's hold gets pids above the ones the line showed after its sleep.
func TestClkPIDLedgerSleep(t *testing.T) {
	s := clkServer(t)
	s.NoDelay = true // the second connection comes during the first one's hold
	host := s.P.DBHost()
	for i := range 6 {
		s.tried(strings.ToLower(host), shell.AuthTry{At: time.Now().Add(12 * time.Second).Unix(), IP: "203.0.113.77", Port: 40000 + i, User: "admin"})
	}
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.76")
	t0 := time.Now().UnixMilli()
	first, _ := s.sshRun(a, host, "root", nil, "sleep 30; sleep 1 & echo $!")
	t1 := time.Now().UnixMilli()
	second, _ := s.sshRun(a, host, "root", nil, "sleep 1 & echo $!")
	var use *shell.PIDUse
	for _, u := range pidUses(pidKey(s.P.world.ID, host)) {
		if u.At >= t0 && u.At <= t1 && u.Logins == 0 {
			use = &u
		}
	}
	if use == nil {
		t.Fatal("no pids recorded")
	}
	end := time.UnixMilli(use.At)
	if want := first.PIDs + s.hostView(a, host).PIDsBetween(end, end.Add(shell.SleepHold(30))); use.N != want || want < first.PIDs+12 {
		t.Errorf("recorded %d pids, want %d (the line's %d)", use.N, want, first.PIDs)
	}
	p1, p2 := atoiOr(strings.TrimSpace(first.Stdout)), atoiOr(strings.TrimSpace(second.Stdout))
	if p1 == 0 || p2 <= p1 {
		t.Errorf("pid %d after the sleep, the next connection's %d", p1, p2)
	}
}
