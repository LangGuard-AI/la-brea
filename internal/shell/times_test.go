package shell

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A directory the history makes, its parent and what was put in it are no older than the mkdir.
func TestDirsMadeByHistory(t *testing.T) {
	hist := "ls -la /opt\nsudo mkdir -p /opt/kit/sql\ncd /opt/kit\nexit\n"
	h := &Host{Hostname: "db1", Addr: "10.1.3.15", Peers: map[string]string{"db2": "10.1.3.16"},
		Users:  []User{{Name: "ops", UID: 1000, GID: 1000, Home: "/home/ops", Shell: "/bin/bash", Groups: []string{"sudo"}}},
		Groups: []Group{{Name: "ops", GID: 1000}},
		Files:  map[string]string{"/home/ops/.bash_history": hist, "/opt/kit/sql/001_init.sql": "select 1;\n"}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	made, ok := h.histAt("ops", strings.Split(strings.TrimSpace(hist), "\n"), 1)
	if !ok {
		t.Fatal("ops has no sessions")
	}
	for _, p := range []string{"/opt", "/opt/kit", "/opt/kit/sql", "/opt/kit/sql/001_init.sql"} {
		if h.mtime(p).Before(made) {
			t.Errorf("%s (%v) is older than the mkdir (%v)", p, h.mtime(p), made)
		}
	}
}

// A folder's time is the last run of a job that makes or deletes files in it, directly or through its
// script, also when that was before the last boot.
func TestCronWroteAcrossBoot(t *testing.T) {
	h := testHost(t)
	h.Files["/etc/cron.d/dump"] = "15 2 * * * postgres pg_dump x | gzip > /var/backups/x/x_$(date +\\%F).sql.gz\n40 3 * * * postgres /usr/local/bin/prune.sh\n"
	h.Files["/usr/local/bin/prune.sh"] = "#!/bin/sh\nfind /srv/old -name '*.gz' -mtime +7 -delete\n"
	h.Dirs = append(h.Dirs, "/var/backups/x", "/srv/old")
	now := h.bootTime().Add(time.Minute)
	last := func(hh, mm int) time.Time {
		d := now.Truncate(24 * time.Hour).Add(time.Duration(hh)*time.Hour + time.Duration(mm)*time.Minute)
		if d.After(now) {
			d = d.Add(-24 * time.Hour)
		}
		return d
	}
	for d, want := range map[string]time.Time{"/var/backups/x": last(2, 15), "/srv/old": last(3, 40)} {
		if got := h.cronWrote(d, now).Truncate(time.Minute); !got.Equal(want) {
			t.Errorf("%s: %v, want %v", d, got, want)
		}
	}
}

// The kernel follows Ubuntu's train: about one ABI a month from the flavour's base build, the build
// number the flavour's few above the ABI (less the 1000 a cloud flavour adds).
func TestKernelTrain(t *testing.T) {
	for _, k := range []struct {
		kernel string
		gap    int
		since  time.Time
	}{{"6.8.0-1021-azure", 4, time.Date(2025, 1, 16, 0, 0, 0, 0, time.UTC)}, {"5.15.0-1075-azure", 9, time.Date(2024, 10, 11, 0, 0, 0, 0, time.UTC)},
		{"5.15.0-126-generic", 10, time.Date(2024, 11, 6, 0, 0, 0, 0, time.UTC)}} {
		h := &Host{Hostname: "vm1", Addr: "10.1.0.4", Kernel: k.kernel}
		if err := h.Fill(); err != nil {
			t.Fatal(err)
		}
		var base, abi, build int
		fmt.Sscanf(k.kernel[strings.Index(k.kernel, "-")+1:], "%d", &base)
		r, v := h.Release(), h.kernelBuild()
		fmt.Sscanf(r[strings.Index(r, "-")+1:], "%d", &abi)
		fmt.Sscanf(v, "#%d", &build)
		built, err := time.Parse("Mon Jan _2 15:04:05 UTC 2006", v[strings.Index(v, "SMP ")+4:])
		months := int(built.Sub(k.since) / (730 * time.Hour))
		if err != nil || build-abi%1000 != k.gap || abi-base < months-1 || abi-base > months+1 {
			t.Errorf("%s: %s %s, %d months on", k.kernel, r, v, months)
		}
	}
}

// The seeded snaps are at revisions their stable channels reach by now, the one before a little below.
func TestSnapRevisionsFollowTheDate(t *testing.T) {
	h := testHost(t)
	months := int64(time.Since(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)) / (730 * time.Hour))
	cur := map[string]int64{}
	for _, r := range h.snapRows() {
		var name string
		var rev int64
		fmt.Sscanf(strings.ReplaceAll(strings.TrimPrefix(r.mount, "/snap/"), "/", " "), "%s %d", &name, &rev)
		if prev := cur[name]; prev != 0 && (rev <= prev || rev-prev > 600) {
			t.Errorf("%s: %d then %d", name, prev, rev)
		}
		cur[name] = rev
	}
	for name, lo := range map[string][2]int64{"core20": {2501, 20}, "lxd": {31333, 250}, "snapd": {23771, 200}} {
		if min, max := lo[0]+lo[1]*(months-2), lo[0]+lo[1]*2*(months+2); cur[name] < min || cur[name] > max {
			t.Errorf("%s at %d, want %d to %d", name, cur[name], min, max)
		}
	}
}

// A date is read as people write one in a note, and not out of an address, a version or a password.
func TestNewestDate(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	for text, want := range map[string]string{
		"db02 (10.20.30.40) - ask ops -- r.mbeki 28.09.26\n": "2026-09-28", "rotated 2026-03-02, next 2027-01-05": "2026-03-02",
		"see FWPAY-12 / jd 03/11/2026": "2026-11-03", "owner: ops (since Feb 2026)": "2026-02-01", "pass Alfie21.06.01!": "",
		"v16.04.22 on 10.12.11.10": "", "until 31.12.26 only": "",
	} {
		got, ok := newestDate(text, now)
		if s := got.Format("2006-01-02"); ok != (want != "") || ok && s != want {
			t.Errorf("%q: %v %v, want %q", text, s, ok, want)
		}
	}
}
