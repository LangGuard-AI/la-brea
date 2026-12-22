package core

import (
	"fmt"
	"labrea/internal/shell"
	"strings"
	"testing"

	"labrea/internal/winshell"
)

// TestMazeDC reaches a generated domain controller from a crown-jewel SQL server: the DC runs its
// own child domain, the maze account that administers it is one of its Domain Admins, and DCSync
// there gives the child's krbtgt, not the forest root's.
func TestMazeDC(t *testing.T) {
	s := load(t)
	w := s.P.world
	a, _ := s.T.Resolve(nil, "fp|192.0.2.150")
	root := s.T.Root(a).ID
	sql, dc := "", ""
	for n := 2; n < 100 && dc == ""; n++ {
		sql = fmt.Sprintf("PAY-SQL-PRD%02d", n)
		for _, x := range w.MazeNext(root, sql) {
			if w.MazeDomain(x) != nil {
				dc = x
			}
		}
	}
	if dc == "" {
		t.Fatal("no SQL server leads to a DC")
	}
	a.Overlay.Reach(sql)
	d, u := w.MazeDomain(dc), w.MazeAdmin(dc)
	pw := s.T.Issue(a, "ad", u.Name)
	run := func(cmd string) string {
		h := s.winRunView(a, "BWP-WEB01")
		o := winshell.Run(h, cmd, s.tools())
		s.winResults(a, "BWP-WEB01", &o)
		return o.Stdout + o.Stderr
	}
	if h := s.winRunView(a, "BWP-WEB01"); h.Remotes[strings.ToLower(dc)] == nil {
		t.Fatalf("%s not reachable after %s: %v", dc, sql, a.Overlay.Reached())
	} else {
		t.Logf("%s dns %q domain %q; world %q %q", dc, h.Remotes[strings.ToLower(dc)].DNSDomain, h.Remotes[strings.ToLower(dc)].Domain, w.MazeHost(dc).DNSDomain, w.MazeDomain(dc).DNS)
	}
	winrs := `winrs -r:` + strings.ToLower(dc) + "." + d.DNS + ` -u:` + d.NetBIOS + `\` + u.Name + ` -p:` + pw + ` `
	for cmd, want := range map[string]string{
		`whoami`:                            strings.ToLower(d.NetBIOS + `\` + u.Name),
		`net group "Domain Admins" /domain`: u.Name,
		`systeminfo`:                        d.DNS,
	} {
		if out := run(winrs + cmd); !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Fatalf("%s: want %q in\n%s", cmd, want, out)
		}
	}
	// the forest root's maze accounts log on through the trust but are not the child's users
	if ru := w.MazeAdmin(sql).Name; strings.Contains(run(winrs+`net user /domain`), ru) || !strings.Contains(run(winrs+`net user /domain`), u.Name) {
		t.Fatalf("child lists %s:\n%s", ru, run(winrs+`net user /domain`))
	}
	if out := run(`winrs -r:` + strings.ToLower(dc) + ` -u:` + d.NetBIOS + `\` + u.Name + ` -p:guess whoami`); strings.Contains(out, u.Name) {
		t.Fatal("a guessed password logged on to the DC")
	}
	// DCSync on the child DC dumps the child's krbtgt, not the forest root's
	a.Overlay.PutFiles(dc, map[string]shell.Change{`C:\Windows\Temp\m.exe`: {Size: 1355264, Tool: "mimikatz"}})
	child := s.winHostView(a, dc).Dom.User("krbtgt").NTLM
	parent := w.AD.View(func(t string) string { return s.issueIn(a, t) }).User("krbtgt").NTLM
	out := run(winrs + `C:\Windows\Temp\m.exe "lsadump::dcsync /user:` + d.NetBIOS + `\krbtgt" exit`)
	if !strings.Contains(out, "Hash NTLM: "+child) || strings.Contains(out, parent) || !strings.Contains(out, d.DNS) {
		t.Fatalf("dcsync:\n%s", out)
	}
	if len(w.MazeNext(root, dc)) < 2 {
		t.Fatal("the maze ends at the DC")
	}
}
