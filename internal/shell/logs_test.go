package shell

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

// The logs say what the host runs, in pid order, and agree with last and the shell's own pid.
func TestSysLogs(t *testing.T) {
	defer salt.Set(nil)
	for _, seed := range []string{"", "logs-seed-0123456789"} {
		salt.Set([]byte(seed))
		h := testHost(t)
		h.Users = append(h.Users, User{Name: "bwpadmin", UID: 1000, GID: 1000, Home: "/home/bwpadmin", Shell: "/bin/bash"})
		h.User = "root"
		o := Run(h, "cat /var/log/syslog; echo ==; cat /var/log/auth.log; echo ==; last; echo ==; echo $$", "")
		parts := strings.Split(o.Stdout, "==\n")
		if len(parts) != 4 || o.Stderr != "" {
			t.Fatalf("%q", o.Stderr)
		}
		sys, auth, last := parts[0], parts[1], parts[2]
		self, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
		if !strings.Contains(sys, "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)") && time.Now().UTC().Hour() > 1 {
			t.Errorf("no hourly cron in syslog:\n%s", sys)
		}
		if !strings.Contains(auth, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)") {
			t.Errorf("no cron sessions in auth.log:\n%s", auth)
		}
		prev := 0
		for _, m := range regexp.MustCompile(`CRON\[(\d+)\]: \(`).FindAllStringSubmatch(sys, -1) {
			pid, _ := strconv.Atoi(m[1])
			if pid <= prev || pid >= self {
				t.Errorf("seed %q: cron pid %d after %d, shell %d", seed, pid, prev, self)
			}
			prev = pid
		}
		for _, m := range regexp.MustCompile(`(\w{3} [ \d]\d \d\d:\d\d):\d\d \S+ sshd\[\d+\]: Accepted password for (\S+) from (\S+)`).FindAllStringSubmatch(auth, -1) {
			if !regexp.MustCompile(m[2] + ` +pts/0 +` + regexp.QuoteMeta(m[3]) + ` +\w{3} ` + m[1]).MatchString(last) {
				t.Errorf("seed %q: login %v is not in last:\n%s", seed, m, last)
			}
		}
	}
	for _, c := range []struct {
		f    string
		v    int
		want bool
	}{{"*/15", 30, true}, {"*/15", 31, false}, {"1-5", 3, true}, {"1-5", 6, false}, {"2,14", 14, true}, {"10-20/5", 15, true}, {"10-20/5", 25, false}} {
		if cronField(c.f, c.v, 0) != c.want {
			t.Errorf("cron %q at %d: want %v", c.f, c.v, c.want)
		}
	}
}

// Failed logins the listener received are in auth.log as OpenSSH and pam_unix write them.
func TestTriesLog(t *testing.T) {
	h := testHost(t)
	h.User = "root"
	at := time.Now().Add(-time.Hour).Unix()
	h.Tries = []AuthTry{{at, "203.0.113.50", 40112, "oracle"}, {at + 3, "203.0.113.50", 40112, "oracle"}, {at + 60, "198.51.100.7", 51000, "root"},
		{at + 90, "198.51.100.9", 41000, ""}}
	auth := Run(h, "cat /var/log/auth.log", "").Stdout
	for _, want := range []string{"]: Invalid user oracle from 203.0.113.50 port 40112\n", "]: pam_unix(sshd:auth): check pass; user unknown\n",
		"]: Connection closed by 198.51.100.9 port 41000 [preauth]\n",
		"]: Failed password for invalid user oracle from 203.0.113.50 port 40112 ssh2\n",
		"]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root\n",
		"]: Failed password for root from 198.51.100.7 port 51000 ssh2\n", "authenticating user root 198.51.100.7 port 51000 [preauth]\n"} {
		if !strings.Contains(auth, want) {
			t.Errorf("auth.log lacks %q", want)
		}
	}
	if n := strings.Count(auth, "Invalid user oracle"); n != 1 {
		t.Errorf("one connection, %d Invalid user lines", n)
	}
}

// uptime and /proc/loadavg give the same averages, damped from one series: the 15-minute one moves
// least, and none sits at zero beside the others.
func TestLoadAverages(t *testing.T) {
	h := testHost(t)
	up := Run(h, "uptime; cat /proc/loadavg", "").Stdout
	m := regexp.MustCompile(`load average: (\S+), (\S+), (\S+)\n(\S+) (\S+) (\S+) 1/\d+ \d+\n$`).FindStringSubmatch(up)
	if m == nil || m[1] != m[4] || m[2] != m[5] || m[3] != m[6] {
		t.Fatalf("uptime and /proc/loadavg disagree:\n%s", up)
	}
	now := time.Now()
	var d1, d15 float64 // over many minutes the 15-minute average moves least (one minute alone can tie)
	for i := range 50 {
		a, b := h.loadAvg(now.Add(time.Duration(i)*time.Hour)), h.loadAvg(now.Add(time.Duration(i)*time.Hour+time.Minute))
		if a[2] < 0.01 || math.Abs(b[2]-a[2]) > 0.15 {
			t.Fatalf("15-minute average not smooth: %v then %v", a, b)
		}
		d1, d15 = d1+math.Abs(b[0]-a[0]), d15+math.Abs(b[2]-a[2])
	}
	if d15 >= d1 {
		t.Errorf("15-minute average moved %.2f over 50 minutes, the 1-minute one %.2f", d15, d1)
	}
}

// ps aux lists processes in pid order, the login's own among the host's.
func TestPsPidOrder(t *testing.T) {
	h := testHost(t)
	last := 0
	for _, l := range strings.Split(strings.TrimSpace(Run(h, "ps aux", "").Stdout), "\n")[1:] {
		f := strings.Fields(l)
		pid, err := strconv.Atoi(f[1])
		if err != nil || pid <= last {
			t.Fatalf("pid %q after %d:\n%s", f[1], last, l)
		}
		last = pid
	}
}
