package shell

import (
	"strings"
	"testing"
)

// A user's home holds what their own programs leave there, and nothing for what they ran under sudo.
func TestHistoryDotfiles(t *testing.T) {
	h := &Host{Hostname: "db1", Addr: "10.1.3.15",
		Users:    []User{{Name: "ops", UID: 1000, GID: 1000, Home: "/home/ops", Shell: "/bin/bash", Groups: []string{"sudo"}}},
		Groups:   []Group{{Name: "ops", GID: 1000}},
		SSHLogin: map[string]string{"ops": "x"},
		Files: map[string]string{"/home/ops/.bash_history": "cd /opt/kit\nvim run.sh\nsudo vim /etc/hosts\ncrontab -e\nssh -p 2222 ops@db2\nscp a.sql 10.1.3.40:/tmp/\npsql -h localhost -c 'select 1'\nexit\n",
			"/opt/kit/run.sh": "#!/bin/sh\necho hi\n"}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "ops", "/home/ops"
	out := Run(h, "ls -la ~ ~/.ssh; cat ~/.viminfo ~/.ssh/known_hosts ~/.selected_editor", "").Stdout
	for _, want := range []string{"-rw------- 1 ops  ops   ", ".viminfo", "drwx------ 2 ops  ops  4096", ".selected_editor", "known_hosts",
		"'0  ", "/opt/kit/run.sh", `SELECTED_EDITOR="/usr/bin/vim.basic"`, " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "/etc/hosts") || strings.Contains(out, ".psql_history") || strings.Contains(out, ".lesshst") {
		t.Errorf("sudo vim, psql -c or no pager left a file in the user's home:\n%s", out)
	}
	if n := strings.Count(out, "|1|"); n != 2 {
		t.Errorf("known_hosts has %d hashed hosts, want 2 (db2 and 10.1.3.40)", n)
	}
}

// /var/backups keeps seven of each dpkg-db-backup rotation, cron.daily's passwd copies, and is no
// older than what is in it.
func TestVarBackups(t *testing.T) {
	h := testHost(t)
	out := Run(h, "ls -la /var/backups", "").Stdout
	for _, want := range []string{"dpkg.status.6.gz", "apt.extended_states.6.gz", "passwd.bak", "shadow.bak"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	dir := h.mtime("/var/backups")
	for _, k := range h.children("/var/backups") {
		if p := "/var/backups/" + k; h.mtime(p).After(dir) {
			t.Errorf("%s (%v) is newer than its folder (%v)", p, h.mtime(p), dir)
		}
	}
}

// A PostgreSQL server shows idle backends for the peers its pg_hba lets in, started since boot.
func TestPoolBackends(t *testing.T) {
	h := testHost(t)
	h.Files["/etc/postgresql/16/main/pg_hba.conf"] = "local all postgres peer\nhost bwpay postgres 10.20.2.0/24 scram-sha-256\n"
	h.Procs = append(h.Procs, Proc{845, 812, "postgres", "postgres: 16/main: checkpointer "})
	out := Run(h, "ps aux", "").Stdout
	if !strings.Contains(out, "postgres: 16/main: postgres bwpay 10.20.2.11(") || !strings.Contains(out, ") idle") {
		t.Fatalf("no pooled backend from bwp-web01:\n%s", out)
	}
}
