package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// dateU is how date -u prints t.
func dateU(t time.Time) string { return t.UTC().Format("Mon Jan _2 15:04:05 MST 2006") }

// upHeader is the header w and uptime print at t on a host booted at boot.
func upHeader(t, boot time.Time) string {
	up := t.Sub(boot)
	return fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.12, 0.13, 0.14", t.UTC().Format("15:04:05"),
		int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60)
}

// showsClock tells an answer that shows the clock from one that does not: a unit that reads it, and
// the clock in the text whatever the unit, as date(1), RFC 2822, ISO 8601, epoch counters, uptime,
// w, docker, ls and Windows print it. A time or date far from the answer's own is not its clock, nor
// is an address's port or the boot time.
func TestShowsClock(t *testing.T) {
	at := time.Date(2026, 12, 30, 14, 59, 47, 123456789, time.UTC)
	epoch := fmt.Sprint(at.Unix())
	for _, c := range []struct{ unit, text string }{
		{"date -u", dateU(at) + "\n"},
		{"date -R", at.Format(time.RFC1123Z) + "\n"},
		{"date +%s", epoch + "\n"},
		{"date +%s%N", fmt.Sprint(at.UnixNano()) + "\n"},
		{"date --iso-8601=seconds", at.Format("2006-01-02T15:04:05-07:00") + "\n"},
		{"w -i", upHeader(at, at.Add(-71*24*time.Hour)) + "\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"},
		{"uptime -p", "up 10 weeks, 1 day, 16 hours, 36 minutes\n"},
		{"uptime --pretty", "up 1 week, 2 days\n"},
		{`python3 -c 'import time;print(time.time())'`, epoch + ".1234567\n"},
		{"echo %TIME%", "14:59:47.12\n"},
		{"echo %DATE% %TIME%", "Wed 12/30/2026 14:59:47.12\n"},
		{"powershell: Get-Date", "\nWednesday, December 30, 2026 2:59:47 PM\n\n"},
		{"time /t", "02:59 PM\n"},
	} {
		if !showsClock(c.unit, "", at) {
			t.Errorf("%q: the unit does not read the clock", c.unit)
		}
		if !showsClock("cat out.txt", c.text, at) {
			t.Errorf("%q: no clock in %q", c.unit, c.text)
		}
	}
	for _, text := range []string{
		"-rw-r--r-- 1 root root 0 Dec 30 14:58 out.txt\n",
		"ActiveEnterTimestamp=Wed 2026-12-30 14:58:01 UTC\n",
		fmt.Sprint(at.UnixMilli()) + "\n",
		"backup-20261231-0010.tar.gz\n",
		"30.12.2026\n",
		" 15:10:02 up 3:12,  0 users,  load average: 0.00, 0.01, 0.05\n",
		"CONTAINER ID   IMAGE   STATUS\n3f2a9c   nginx   Up 3 days\n",
		"started at 15:12\n",
		"Last login: Tue Dec 29 23:10:04 2026 from 10.0.0.1\n",
	} {
		if !showsClock("cat out.txt", text, at) {
			t.Errorf("no clock in %q", text)
		}
	}
	for _, text := range []string{
		"uid=0(root) gid=0(root) groups=0(root)\n",
		"Linux bwp-db 5.15.0-148-generic #158-Ubuntu SMP Tue Jul 1 12:00:00 UTC 2025 x86_64 x86_64 x86_64 GNU/Linux\n",
		"reboot   system boot  5.15.0-148-gener Mon Oct 19 22:23   still running\n",
		"2026-10-19 22:23:00\n", // uptime -s: the boot time
		"tcp        0      0 10.0.0.14:55            0.0.0.0:*               LISTEN\n",
		"4294967296 1048576\n",
		"-rw-r--r-- 1 root root 220 Jan  6  2022 .bash_logout\n",
		"Dec 3 09:00\n",
		"14:10\n",
	} {
		if showsClock("cat out.txt", text, at) {
			t.Errorf("a clock in %q", text)
		}
	}
	for _, unit := range []string{"TZ=Asia/Tokyo date +%H:%M", "LC_ALL=C uptime", "env TZ=UTC date", "/bin/date +%j", "x=$(/usr/bin/uptime)",
		"cat /proc/loadavg", "sudo w"} {
		if !showsClock(unit, "", at) {
			t.Errorf("%q: the unit does not read the clock", unit)
		}
	}
	for _, unit := range []string{`python3 -c "open('/tmp/zz.out','w').write('x')"`, "wc -w notes.txt", "apt-get update", "ls /var/www", "lscpu -e",
		"./update.sh", "ls /usr/bin/w", "FOO=1 ./dated.sh"} {
		if showsClock(unit, "", at) {
			t.Errorf("%q reads the clock", unit)
		}
	}
	if showsClock("cat out.txt", dateU(at)+"\n", at.Add(5*24*time.Hour+3*time.Hour)) {
		t.Error("an answer made five days before shows the clock of now")
	}
}

// An answer that shows the clock is not shared or saved: two sessions with the same records that run
// a unit that reads the clock, or get an answer whose output shows it, each ask the model, and the
// cache keeps nothing to save. Linux: date, w and uptime forms, Python's time.time() and output that
// shows the time for a unit that does not name the clock; Windows: Get-Date, %TIME% and the same.
func TestSharedAnswerClock(t *testing.T) {
	const pyTime = `python3 -c 'import time;print(time.time())'`
	var boot atomic.Int64
	url, calls := rawModel(t, func(unit string) string {
		now := time.Now().UTC()
		booted := time.Unix(boot.Load(), 0)
		up := now.Sub(booted)
		days := int(up.Hours()) / 24
		out := map[string]string{
			"date -u":                 dateU(now),
			"date -R":                 now.Format(time.RFC1123Z),
			"date +%s":                fmt.Sprint(now.Unix()),
			"date +%s%N":              fmt.Sprint(now.UnixNano()),
			"date --iso-8601=seconds": now.Format("2006-01-02T15:04:05-07:00"),
			"w -i":                    upHeader(now, booted),
			"uptime -p":               fmt.Sprintf("up %d weeks, %d days, %d hours, %d minutes", days/7, days%7, int(up.Hours())%24, int(up.Minutes())%60),
			pyTime:                    fmt.Sprintf("%d.%06d", now.Unix(), now.Nanosecond()/1000),
			"stat -c %Y /tmp":         fmt.Sprint(now.Unix()),
			"systemctl show -p ActiveEnterTimestamp cron": "ActiveEnterTimestamp=" + now.Format("Mon 2006-01-02 15:04:05 MST"),
			"powershell: Get-Date":                        now.Format("Monday, January 2, 2006 3:04:05 PM"),
			"echo %TIME%":                                 now.Format("15:04:05.00"),
			"powershell: Write-Output $stamp":             now.Format("1/2/2006 3:04:05 PM"),
		}[unit]
		b, _ := json.Marshal(map[string]any{"stdout": out + "\n", "exit": 0})
		return string(b)
	})
	s := personaServer(t, url, &lockedBuf{})
	p := filepath.Join(t.TempDir(), "answers.jsonl")
	sh := s.SharedAnswers()
	sh.Load(p)
	host := s.P.DBHost()
	tw := twins(t, s, host, "root", "date -u", 2)
	boot.Store(sshView(s, tw[0], host, "root").BootTime().Unix())
	for _, unit := range []string{"date -u", "date -R", "date +%s", "date +%s%N", "date --iso-8601=seconds", "w -i", "uptime -p", pyTime,
		"stat -c %Y /tmp", "systemctl show -p ActiveEnterTimestamp cron"} {
		var stable []string
		for _, x := range tw {
			m := linuxModelOf(sshView(s, x, host, "root"))
			_, records, _ := m.prompt(unit)
			stable = append(stable, m.stableText(records))
		}
		if stable[0] != stable[1] {
			t.Fatalf("%q: the two sessions' records differ", unit)
		}
		n := calls.Load()
		for i, x := range tw {
			if !s.fallback(t.Context(), x, host, []string{unit}, linuxModelOf(sshView(s, x, host, "root"))) {
				t.Fatalf("%q: session %d got no answer", unit, i)
			}
		}
		if got := calls.Load() - n; got != 2 {
			t.Errorf("%q: %d model calls: the answer was shared", unit, got)
		}
	}
	web := s.P.world.Web.Host
	for _, unit := range []string{"powershell: Get-Date", "echo %TIME%", "powershell: Write-Output $stamp"} {
		a, b, ma, mb := winTwins(t, s, unit)
		n := calls.Load()
		if !s.fallback(t.Context(), a, web, []string{unit}, ma) || !s.fallback(t.Context(), b, web, []string{unit}, mb) {
			t.Fatalf("%q: no answer", unit)
		}
		if got := calls.Load() - n; got != 2 {
			t.Errorf("%q: %d model calls: the answer was shared", unit, got)
		}
	}
	if n := sh.Len(); n != 0 {
		t.Errorf("%d answers kept", n)
	}
	if err := sh.Save(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
		t.Errorf("saved:\n%s", b)
	}
}

// The second guard: a kept answer that shows the clock as it was when it was made is refused once it
// is older than clockMax, and removed for every session; a younger one, and one that shows no clock
// however old, are used. A saved answer with no time is not loaded.
func TestSharedAnswerClockAge(t *testing.T) {
	c := newAnswerCache("fp")
	m := stubModel("web01", "root", "/root")
	now := time.Now()
	add := func(key, stdout string, made time.Time) *answerRec {
		r := &answerRec{FP: "fp", Key: key, Made: made.Unix(), Stdout: stdout}
		c.add(r)
		return r
	}
	old := now.Add(-2 * clockMax)
	stale := add("stale", dateU(old)+"\n", old)
	young := add("young", dateU(now)+"\n", now.Add(-clockMax/2))
	plain := add("plain", "ok\n", now.AddDate(0, 0, -30))
	if c.fit(m, "cat out.txt", stale) || c.has(stale) {
		t.Error("a clock older than clockMax was used or kept")
	}
	if !c.fit(m, "cat out.txt", young) || !c.fit(m, "lscpu", plain) || !c.has(plain) {
		t.Error("a young clock, or an old answer with no clock, was refused")
	}
	p := filepath.Join(t.TempDir(), "answers.jsonl")
	if err := os.WriteFile(p, []byte(`{"fp":"fp","key":"k1","stdout":"x"}`+"\n"+`{"fp":"fp","key":"k2","made":1798600000,"stdout":"y"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, skipped := newAnswerCache("fp").Load(p); n != 1 || skipped != 1 {
		t.Errorf("loaded %d, skipped %d", n, skipped)
	}
}

// A session's own copy of an answer that shows the clock is printed for clockMax, then removed with
// its asked mark, so the next run asks the model again; an answer that shows no clock stays. Linux
// (the host view the shell reads) and Windows (winAnswers).
func TestSessionClockAnswer(t *testing.T) {
	url, calls := rawModel(t, func(unit string) string {
		out := "ok"
		switch unit {
		case "date -u":
			out = dateU(time.Now())
		case "powershell: Get-Date":
			out = time.Now().UTC().Format("Monday, January 2, 2006 3:04:05 PM")
		}
		b, _ := json.Marshal(map[string]any{"stdout": out + "\n", "exit": 0})
		return string(b)
	})
	s := personaServer(t, url, &lockedBuf{})
	host := s.P.DBHost()
	a, _ := s.T.Resolve(nil, "ssh|198.51.100.120")
	ask := func(units ...string) {
		t.Helper()
		if !s.fallback(t.Context(), a, host, units, linuxModelOf(sshView(s, a, host, "root"))) {
			t.Fatalf("%v: no answer", units)
		}
	}
	age := func(key, unit string) { // as if the answer were two minutes old
		s.ov(a).PutAnswer(clockKey(key), unit, shell.Answer{Stdout: fmt.Sprint(time.Now().Add(-2 * clockMax).Unix())})
	}
	name := s.hostView(a, host).Hostname
	ask("date -u", "lscpu -e")
	if got := s.hostView(a, host).Answers; got["date -u"].Stdout == "" || got["lscpu -e"].Stdout != "ok\n" || calls.Load() != 2 {
		t.Fatalf("answers %v, %d model calls", got, calls.Load())
	}
	if _, ok := s.ov(a).Answers(clockKey(name))["date -u"]; !ok {
		t.Fatal("no time kept for the answer that shows the clock")
	}
	age(name, "date -u")
	got := s.hostView(a, host).Answers
	if _, ok := got["date -u"]; ok || got["lscpu -e"].Stdout != "ok\n" {
		t.Errorf("a minute later: %v", got)
	}
	if _, ok := s.ov(a).Answers(askedKey(name))["date -u"]; ok {
		t.Error("the unit is still marked asked")
	}
	ask("date -u", "lscpu -e")
	if _, ok := s.hostView(a, host).Answers["date -u"]; !ok || calls.Load() != 3 {
		t.Errorf("asked again: %d model calls", calls.Load())
	}

	web := s.P.world.Web.Host
	m := s.winModel(a, web, winshell.NewConn(s.P.world.WinHost(web).Addr, "80", "192.0.2.9", "40000"))
	unit := "powershell: Get-Date"
	if !s.fallback(t.Context(), a, web, []string{unit}, m) || s.winAnswers(a, web, m.account)[unit].Stdout == "" {
		t.Fatal("Windows: no answer")
	}
	age(answerKey(web, m.account), unit)
	if _, ok := s.winAnswers(a, web, m.account)[unit]; ok {
		t.Error("Windows: the old clock is printed")
	}
	if !s.fallback(t.Context(), a, web, []string{unit}, m) || calls.Load() != 5 {
		t.Errorf("Windows: %d model calls", calls.Load())
	}
}
