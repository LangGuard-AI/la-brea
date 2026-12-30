package core

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// TestMaze walks generated member servers from the web host: each host's files give the next host's
// admin and password, winrs with them reaches it, and its own files lead on; where the next admin is
// only logged on, mimikatz and a pass-the-ticket get there. Each command is a separate request from
// the web host, as through a webshell.
func TestMaze(t *testing.T) {
	s := load(t)
	w := s.P.world
	var a *Adversary
	var root, cur string
	pth := false
	for try := 0; try < 20; try++ { // adversary IDs are random: some routes from the web host go on only by web tool or ssh
		a, _ = s.T.Resolve(nil, fmt.Sprintf("fp|192.0.2.%d", 61+try))
		root = s.T.Root(a).ID
		if cur = walkMaze(t, s, a, &pth); len(a.Overlay.Reached()) >= 3 {
			break
		}
	}
	if r := a.Overlay.Reached(); len(r) < 3 || !slices.Contains(r, cur) {
		t.Errorf("reached %v", r)
	}
	if !pth {
		t.Log("no logged-on admin on this route")
	}
	// the same name is the same host from any route, and other adversaries are led elsewhere: the web
	// host leads to one or two of 16 hosts, so one other gets the same ones about 1 time in 35
	if w.MazeHost(cur).Addr != w.MazeHost(strings.ToLower(cur)).Addr {
		t.Error("host address differs by spelling")
	}
	same := 0
	for i := range 8 {
		b, _ := s.T.Resolve(nil, fmt.Sprintf("fp|198.51.100.%d", 9+i))
		if slices.Equal(w.MazeNext(s.T.Root(b).ID, "BWP-WEB01"), w.MazeNext(root, "BWP-WEB01")) {
			same++
		}
	}
	if same == 8 {
		t.Error("eight other adversaries got the same maze")
	}
}

// walkMaze follows account clues and tickets from the web host for up to 8 hops and returns where it stopped.
func walkMaze(t *testing.T, s *Server, a *Adversary, pth *bool) string {
	w := s.P.world
	root := s.T.Root(a).ID
	run := func(cmd string) string {
		h := s.winRunView(a, "BWP-WEB01")
		o := winshell.Run(h, cmd, s.tools())
		a.Overlay.PutFiles("BWP-WEB01", h.Changes)
		s.winResults(a, "BWP-WEB01", &o)
		return o.Stdout + o.Stderr
	}
	a.Overlay.PutFiles("BWP-WEB01", map[string]shell.Change{`C:\Temp\r.exe`: {Size: 446976, Tool: "rubeus"}})
	via := "" // the winrs prefix that reaches the current host
	cur := "BWP-WEB01"
	for hop := 0; hop < 8; hop++ {
		next := w.MazeNext(root, cur)
		if len(next) == 0 {
			t.Fatalf("%s leads nowhere", cur)
		}
		files, logons := w.MazeCrumbs(root, s.winHostView(a, cur))
		ticketTo := ""
		if len(logons) > 0 { // the admin of a next host is logged on here: dump the hash, ask a ticket
			*pth = true
			a.Overlay.PutFiles(cur, map[string]shell.Change{`C:\Windows\Temp\m.exe`: {Size: 1355264, Tool: "mimikatz"}})
			dump := run(via + `C:\Windows\Temp\m.exe privilege::debug sekurlsa::logonpasswords exit`)
			m := regexp.MustCompile(`NTLM     : ([0-9a-f]{32})`).FindStringSubmatch(dump)
			if !strings.Contains(dump, logons[0]) || m == nil {
				t.Fatalf("hop %d: mimikatz on %s:\n%s", hop, cur, dump)
			}
			if out := run(`C:\Temp\r.exe asktgt /user:` + logons[0] + ` /rc4:` + m[1] + ` /ptt`); !strings.Contains(out, "Ticket successfully imported") {
				t.Fatalf("hop %d: asktgt: %s", hop, out)
			}
			for _, n := range next {
				if u := w.MazeAdmin(n); u != nil && u.Name == logons[0] {
					if out := run(`dir \\` + strings.ToLower(n) + `\c$\Windows`); !strings.Contains(out, "System32") {
						t.Fatalf("hop %d: the ticket did not reach %s:\n%s", hop, n, out)
					}
					ticketTo = n
				}
			}
		}
		var path, to string
		for _, n := range next {
			for p, d := range files {
				if u := w.MazeAdmin(n); to == "" && u != nil && strings.Contains(strings.ToLower(d), strings.ToLower(n)) && strings.Contains(d, u.Name) { // not a web tool's clue
					path, to = p, n
				}
			}
		}
		if to == "" { // only logged-on admins here: the ticket is the way on
			if ticketTo == "" { // every way on is a Linux host or a web tool: TestMazeLinux's and TestMazeWeb's routes
				t.Logf("hop %d: %s leads on only by ssh, a database or a web tool", hop, cur)
				break
			}
			cur, via = ticketTo, `winrs -r:`+strings.ToLower(ticketTo)+` `
			continue
		}
		u := w.MazeAdmin(to)
		pw := s.T.Peek(a, "ad", u.Name)
		if out := run(via + `type "` + path + `"`); !strings.Contains(out, pw) || !strings.Contains(out, u.Name) {
			t.Fatalf("hop %d: %s on %s:\n%s", hop, path, cur, out)
		}
		if out := run(`winrs -r:` + strings.ToLower(to) + ` -u:BWPAY\` + u.Name + ` -p:Winter2026! hostname`); strings.Contains(out, to) {
			t.Fatalf("hop %d: a guessed password reached %s", hop, to)
		}
		via = `winrs -r:` + strings.ToLower(to) + ` -u:BWPAY\` + u.Name + ` -p:` + pw + ` `
		if out := run(via + `hostname`); !strings.Contains(out, to) {
			t.Fatalf("hop %d: winrs to %s:\n%s", hop, to, out)
		}
		cur = to
	}
	return cur
}
