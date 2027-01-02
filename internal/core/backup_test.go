package core

import (
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/shell"
)

// TestBackupFolder: the backup folder has the files its cron line and the handover name: the newest
// is last night's, they open, and one the session removed stays gone.
func TestBackupFolder(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.91")
	const dir = "/var/backups/bwpay/"
	run := func(line string) string {
		r := shell.Exec(shell.ExecRequest{Host: s.hostView(a, "bwp-db01"), Line: line, Command: true})
		s.ov(a).PutFiles("bwp-db01", r.Files)
		return r.Stdout + r.Stderr
	}
	files := slices.DeleteFunc(strings.Fields(run("ls "+dir)), func(f string) bool { return !strings.HasSuffix(f, ".sql.gz") })
	if len(files) < 7 {
		t.Fatalf("dumps: %q", files)
	}
	newest := files[len(files)-1]
	if at, err := time.Parse("bwpay_2006-01-02.sql.gz", newest); err != nil || time.Since(at) > 27*time.Hour {
		t.Errorf("the newest dump is %s", newest)
	}
	live := run("pg_dump bwpay")
	for _, cmd := range []string{"zcat ", "gunzip -c ", "gzip -dc ", "less "} {
		if d := run(cmd + dir + newest); !strings.HasPrefix(d, "--\n-- PostgreSQL database dump\n") || strings.Count(d, "\nCOPY ") != 3 || len(d) != len(live) {
			t.Errorf("%s: %d bytes, pg_dump gives %d: %.300q", cmd, len(d), len(live), d)
		}
	}
	if d := run("du -sh " + dir); !strings.HasSuffix(d, "M\t"+dir+"\n") {
		t.Errorf("du: %q", d)
	}
	run("rm " + dir + files[0])
	if d := run("ls " + dir); strings.Contains(d, files[0]) || !strings.Contains(d, newest) {
		t.Errorf("after rm: %q", d)
	}
}
