package shell

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestPvExecLastPs: bash -c runs the string's last command in place of itself (exec) when it is a
// program: ps has $$ and bash's parent, sshd: user@notty, and there is no bash row. A builtin last
// (exit), a pipeline, a group, a redirection, a function or time keeps bash -c, with ps under it.
func TestPvExecLastPs(t *testing.T) {
	h := rootHost(t)
	split := func(r ExecResult) (int, map[int][3]string) {
		self, rest, _ := strings.Cut(r.Stdout, "\n")
		return atoi(self), bshPs(rest)
	}
	for _, line := range []string{"echo $$; ps -ef", "echo $$\nps -ef", "true && echo $$; ps -ef", "echo $$; FOO=1 ps -ef", "echo $$; /bin/ps -ef",
		"echo $$; exec ps -ef", "echo $$; command ps -ef", "bash -c 'echo $$; ps -ef'"} {
		self, rows := split(bshCommand(h.Clone(), line))
		ps, ok := rows[self]
		if !ok || !strings.HasSuffix(ps[2], "ps -ef") {
			t.Errorf("%q: $$ %d is %v", line, self, ps)
			continue
		}
		if sd := rows[atoi(ps[0])]; sd[2] != "sshd: root@notty" {
			t.Errorf("%q: ps's parent %s is %v", line, ps[0], sd)
		}
		for pid, r := range rows {
			if strings.HasPrefix(r[2], "bash") || pid != self && strings.HasSuffix(r[2], "ps -ef") {
				t.Errorf("%q: row %d %v", line, pid, r)
			}
		}
	}
	for _, line := range []string{"echo $$; ps -ef; exit 0", "echo $$; ps -ef | cat", "echo $$; { ps -ef; }", "echo $$; ps -ef 2>/dev/null",
		"f() { ps -ef; }; echo $$; f", "echo $$; true && ps -ef", "echo $$; time ps -ef"} {
		self, rows := split(bshCommand(h.Clone(), line))
		if sh := rows[self]; sh[2] != "bash -c "+line {
			t.Errorf("%q: $$ %d is %v", line, self, sh)
		}
		under := false
		for _, r := range rows {
			under = under || r[2] == "ps -ef" && atoi(r[0]) == self
		}
		if !under {
			t.Errorf("%q: no ps under bash -c in %v", line, rows)
		}
	}
	r := bshCommand(h.Clone(), "echo $$; ps aux")
	self, rest, _ := strings.Cut(r.Stdout, "\n")
	if !regexp.MustCompile(`\nroot +`+self+` +0\.0 +[\d.]+ +\d+ +\d+ \? +Rs +\d\d:\d\d +0:00 ps aux\n`).MatchString(rest) || strings.Contains(rest, "bash -c") {
		t.Errorf("ps aux, run in place of bash:\n%s", rest)
	}
	r = bshCommand(h.Clone(), "echo $$; ps")
	self, rest, _ = strings.Cut(r.Stdout, "\n")
	if !regexp.MustCompile(`\n +`+self+` \?        00:00:00 ps\n`).MatchString(rest) || strings.Contains(rest, " bash\n") {
		t.Errorf("plain ps, run in place of bash:\n%s", rest)
	}
}

// TestPvExecLastPgrep: pgrep run in place of bash -c leaves itself out, so with no other bash
// running pgrep -fa bash finds nothing; under bash -c it finds bash -c.
func TestPvExecLastPgrep(t *testing.T) {
	h := rootHost(t)
	for _, line := range []string{"pgrep -fa bash", "pgrep -f pgrep", "echo x; pgrep -l bash"} {
		if r := bshCommand(h.Clone(), line); r.Stdout != "" && r.Stdout != "x\n" || r.Exit != 1 {
			t.Errorf("%s: %q exit %d", line, r.Stdout, r.Exit)
		}
	}
	r := bshCommand(h.Clone(), "echo $$; pgrep -fa bash; exit 0")
	if self, rest, _ := strings.Cut(r.Stdout, "\n"); rest != self+" bash -c echo $$; pgrep -fa bash; exit 0\n" || r.Exit != 0 {
		t.Errorf("under bash -c: %q exit %d", r.Stdout, r.Exit)
	}
}

// TestPvExecLastProc: /proc/$$ of the program bash -c ran in place of itself is that program's:
// cmdline, status, stat, exe and environ (what bash exported to it); a builtin last keeps bash's.
func TestPvExecLastProc(t *testing.T) {
	h := rootHost(t)
	if r := bshCommand(h.Clone(), "cat /proc/$$/cmdline"); !regexp.MustCompile(`^cat\x00/proc/\d+/cmdline\x00$`).MatchString(r.Stdout) {
		t.Errorf("cmdline: %q %q", r.Stdout, r.Stderr)
	}
	r := bshCommand(h.Clone(), "echo $$ $PPID; export FOO=1; cat /proc/$$/status /proc/$$/environ /proc/self/stat")
	head, rest, _ := strings.Cut(r.Stdout, "\n")
	ids := strings.Fields(head)
	if len(ids) != 2 {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	for _, want := range []string{"Name:\tcat\n", "\nState:\tR (running)\n", "\nPid:\t" + ids[0] + "\n", "\nPPid:\t" + ids[1] + "\n", "FOO=1\x00", "\x00" + ids[0] + " (cat) R " + ids[1] + " "} {
		if !strings.Contains(rest, want) {
			t.Errorf("lacks %q:\n%q", want, rest)
		}
	}
	if r := bshCommand(h.Clone(), "readlink /proc/$$/exe"); r.Stdout != "/usr/bin/readlink\n" {
		t.Errorf("exe: %q %q", r.Stdout, r.Stderr)
	}
	if r := bshCommand(h.Clone(), "readlink /proc/$$/exe; exit"); r.Stdout != "/usr/bin/bash\n" {
		t.Errorf("exe under bash -c: %q %q", r.Stdout, r.Stderr)
	}
	if r := bshCommand(h.Clone(), "cat /proc/$$/cmdline; exit 0"); r.Stdout != "bash\x00-c\x00cat /proc/$$/cmdline; exit 0\x00" {
		t.Errorf("cmdline under bash -c: %q", r.Stdout)
	}
}

// pvTop parses top -bn1: its Tasks total and its rows by pid (PID USER PR NI VIRT RES SHR S %CPU
// %MEM TIME+ COMMAND).
func pvTop(t *testing.T, out string) (int, map[int][]string) {
	head, body, ok := strings.Cut(out, "    PID USER")
	m := regexp.MustCompile(`Tasks: +(\d+) total`).FindStringSubmatch(head)
	if !ok || m == nil {
		t.Fatalf("no top screen: %q", out)
	}
	rows := map[int][]string{}
	for _, l := range strings.Split(body, "\n")[1:] {
		if f := strings.Fields(l); len(f) == 12 {
			rows[atoi(f[0])] = f
		}
	}
	return atoi(m[1]), rows
}

// pvSecs is a TIME (ps's [[hh:]mm:]ss or top's m:ss.hh) in whole seconds.
func pvSecs(tm string) int {
	tm, _, _ = strings.Cut(tm, ".")
	n := 0
	for _, f := range strings.Split(tm, ":") {
		v, _ := strconv.Atoi(f)
		n = n*60 + v
	}
	return n
}

// TestPvTop: top in a line after ps lists what ps lists, itself at a pid after ps's in place of ps,
// as the only process running, with a fresh TIME+ and top's own size; the session's shell, its sshd
// and user manager are there (a terminal login's too), and TIME+ agrees with ps's TIME.
func TestPvTop(t *testing.T) {
	h := rootHost(t)
	for _, c := range []struct {
		name string
		r    ExecResult
	}{
		{"ssh command", bshCommand(h.Clone(), "echo $$; ps -ef; top -bn1; exit 0")},
		{"terminal", Exec(ExecRequest{Host: h.Clone(), Line: "echo $$; ps -ef; top -bn1", Sess: bshLive(h)})},
	} {
		self, out, _ := strings.Cut(c.r.Stdout, "\n")
		psOut, topOut, _ := strings.Cut(out, "top - ")
		ps, times := bshPs(psOut), map[int]string{}
		psPID := 0
		for pid, r := range ps {
			if r[2] == "ps -ef" {
				psPID = pid
			}
		}
		for _, l := range strings.Split(psOut, "\n") {
			if f := strings.Fields(l); len(f) > 7 {
				times[atoi(f[1])] = f[6]
			}
		}
		total, top := pvTop(t, topOut)
		topPID := 0
		for pid, f := range top {
			if f[7] == "R" {
				if topPID != 0 {
					t.Errorf("%s: %d and %d both running", c.name, topPID, pid)
				}
				topPID = pid
			}
		}
		me := top[topPID]
		if psPID == 0 || topPID <= psPID || me[11] != "top" || !regexp.MustCompile(`^0:00\.0\d$`).MatchString(me[10]) ||
			atoi(me[4]) < 10000 || atoi(me[4]) > 12000 || atoi(me[5]) < 3500 || atoi(me[5]) > 4500 {
			t.Errorf("%s: ps %d, top %v", c.name, psPID, me)
		}
		users, topUsers := 0, 0 // kernel workers come and go between the two
		for pid, r := range ps {
			f, ok := top[pid]
			switch {
			case ok && pvSecs(f[10]) != pvSecs(times[pid]):
				t.Errorf("%s: %d TIME+ %s, ps TIME %s", c.name, pid, f[10], times[pid])
			case !ok && pid != psPID && !strings.HasPrefix(r[2], "["):
				t.Errorf("%s: top lacks %d %v", c.name, pid, r)
			}
			if !strings.HasPrefix(r[2], "[") {
				users++
			}
		}
		for _, f := range top {
			if f[4] != "0" {
				topUsers++
			}
		}
		if total != len(top) || topUsers != users {
			t.Errorf("%s: Tasks %d, %d rows, %d not kernel threads; ps lists %d", c.name, total, len(top), topUsers, users)
		}
		if sh := top[atoi(self)]; sh == nil || sh[7] != "S" || sh[11] != "bash" || !strings.HasPrefix(sh[10], "0:00.") {
			t.Errorf("%s: the shell %v", c.name, sh)
		}
		for pid, r := range ps {
			if f := top[pid]; strings.HasPrefix(r[2], "sshd: root@") && (f == nil || f[11] != "sshd") {
				t.Errorf("%s: %v in top %v", c.name, r, top[pid])
			}
		}
	}
	r := bshCommand(h.Clone(), "echo $$; top -bn1")
	self, out, _ := strings.Cut(r.Stdout, "\n")
	total, top := pvTop(t, out)
	if me := top[atoi(self)]; me == nil || me[7] != "R" || me[11] != "top" || total != len(top) {
		t.Errorf("top run in place of bash: %v, Tasks %d, %d rows", me, total, len(top))
	}
}
