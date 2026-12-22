package core

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// TestMazeLinux walks generated Linux servers over ssh from the database host's postgres shell: each
// host's cron job, Ansible inventory or stray private key logs on to the next, and the next one's files
// lead on. Each command is a separate run from the database host, as through COPY ... FROM PROGRAM.
func TestMazeLinux(t *testing.T) {
	s := load(t)
	w := s.P.world
	db := w.DB.Host
	best, dbs := 0, 0
	for i := 0; i < 20; i++ {
		fp := fmt.Sprintf("fp|192.0.2.%d", 100+i)
		a, _ := s.T.Resolve(nil, fp)
		root := s.T.Root(a).ID
		run := func(cmd string) string {
			o := shell.Run(s.hostView(a, db), cmd, "")
			s.linuxResults(a, db, o.Remote, o.Reached)
			return o.Stdout + o.Stderr
		}
		via, cur, hops := "", db, 0
		for hops < 5 {
			files, _ := w.MazeLinuxCrumbs(root, rawHost(s, cur))
			var next, path string
			for _, n := range w.MazeNext(root, cur) {
				if u, secret, ok := w.MazeLogin(n); ok && next == "" {
					low := strings.ToLower(n)
					for p, d := range files { // the file with the credential: a script, inventory, key, note, history...
						pg := w.MazeDB(n)
						if strings.Contains(d, secret) && !strings.Contains(d, "${sshpub") || pg != nil && strings.Contains(d, pg.Password) { // a public key opens nothing
							next, path = low, p
						}
					}
					named := strings.Contains(files[path], low) || strings.Contains(path, low)
					for _, d := range files { // or a job that uses it names the host
						named = named || strings.Contains(d, path) && strings.Contains(d, low)
					}
					if next != "" && !named && !strings.Contains(files[path], u) {
						t.Fatalf("%s: %s gives a credential for %s without saying where it opens:\n%s", cur, path, low, files[path])
					}
				}
			}
			if next == "" {
				break // this host leads only to Windows servers
			}
			user, _, _ := w.MazeLogin(next)
			secret := s.T.Peek(a, "ssh", user+"@"+next)
			crumb := run(via + "cat " + path)
			if pg := w.MazeDB(next); pg != nil && strings.Contains(files[path], pg.Password) {
				dbs++
				pw := s.T.Peek(a, "postgres", pg.User+"@"+next)
				if !strings.Contains(crumb, pw) {
					t.Fatalf("%s hop %d: %s on %s has no database password:\n%s", fp, hops, path, cur, crumb)
				}
				psql := fmt.Sprintf("psql -h %s -U %s -d %s ", next, pg.User, pg.Database)
				if out := run(via + "PGPASSWORD='Winter2026!' " + psql + "-c 'select 1'"); !strings.Contains(out, "password authentication failed") {
					t.Fatalf("a guessed database password: %s", out)
				}
				q := "\"CREATE TABLE o(t text); COPY o FROM PROGRAM 'id; hostname'; SELECT * FROM o\""
				if via != "" { // nested inside ssh's single-quoted command
					q = "\\\"CREATE TABLE o(t text); COPY o FROM PROGRAM 'id; hostname'; SELECT * FROM o\\\""
					q = "\"PGPASSWORD='" + pw + "' " + psql + "-c " + q + "\""
					if out := run(via + q); !strings.Contains(out, "postgres") || !strings.Contains(out, next) || !strings.Contains(out, "(2 rows)") {
						t.Fatalf("%s hop %d: COPY FROM PROGRAM on %s:\n%s", fp, hops, next, out)
					}
				} else if out := run("PGPASSWORD='" + pw + "' " + psql + "-c " + q); !strings.Contains(out, "uid=") || !strings.Contains(out, next) || !strings.Contains(out, "(2 rows)") {
					t.Fatalf("%s hop %d: COPY FROM PROGRAM on %s:\n%s", fp, hops, next, out)
				}
				crumb = secret // walk on over ssh, which the test knows the password for
			}
			if !strings.Contains(crumb, secret) && !shell.KeyHolds(crumb, secret) {
				t.Fatalf("%s hop %d: %s on %s:\n%s", fp, hops, path, cur, crumb)
			}
			if out := run(via + "sshpass -p Winter2026! ssh -o StrictHostKeyChecking=no " + user + "@" + next + " hostname"); strings.Contains(out, next+"\n") {
				t.Fatalf("a guessed password reached %s", next)
			}
			if out := run(via + "ssh " + user + "@" + next + " id"); strings.Contains(out, "uid=") || !strings.Contains(out, "Host key verification failed") && !strings.Contains(out, "Permission denied") {
				t.Fatalf("no host key or password check: %s", out)
			}
			via = fmt.Sprintf("sshpass -p '%s' ssh -o StrictHostKeyChecking=no %s@%s ", secret, user, next)
			if out := run(via + "hostname"); !strings.Contains(out, next) {
				t.Fatalf("%s hop %d: ssh to %s:\n%s", fp, hops, next, out)
			}
			if strings.Contains(crumb, "PRIVATE KEY") {
				first := run(fmt.Sprintf("ssh -i %s -o StrictHostKeyChecking=no %s@%s hostname", path, user, next))
				if cur == db && !strings.Contains(first, next) {
					t.Fatalf("key login to %s: %s", next, first)
				}
			}
			if out := run(via + "'echo hi > /tmp/x; cat /tmp/x'"); !strings.Contains(out, "hi") {
				t.Fatalf("write over ssh: %s", out)
			}
			cur, hops = next, hops+1
		}
		best = max(best, hops)
		if hops > 0 && !strings.Contains(run(via+"cat /tmp/x"), "hi") {
			t.Errorf("%s: a write over ssh did not stay", fp)
		}
		if hops > 0 && i == 0 { // a page asked for from an ssh peer is fetched through the caller
			url := "http://" + strings.ToLower(w.Hostname) + "/?via=ssh"
			o := shell.Run(s.hostView(a, db), via+"curl -s "+url, "")
			if len(o.Fetch) != 1 || !s.fetch(context.Background(), a, db, s.hostView(a, db).Addr, o.Fetch) {
				t.Fatalf("no fetch from the peer: %v %q %q", o.Fetch, o.Stdout, o.Stderr)
			}
			if out := run(via + "curl -s " + url); !strings.Contains(out, "<title>") {
				t.Fatalf("curl from an ssh peer: %s", out)
			}
		}
		if hops > 0 {
			if out := run(via + "\"echo hostname | " + strings.TrimSpace(via) + "\""); !strings.Contains(out, "Pseudo-terminal will not be allocated") {
				t.Errorf("%s: ssh reading its commands from stdin: %s", fp, out)
			}
		}
	}
	if dbs == 0 {
		t.Fatal("no route went through a database")
	}
	if best < 3 {
		t.Fatalf("the longest ssh route was %d hops", best)
	}
}

// rawHost is a host as baseView starts from it, before its crumbs: building them again on a view
// that already has them adds files the host does not have.
func rawHost(s *Server, name string) *shell.Host {
	if base := s.P.world.Host(name); base != nil {
		return base.Clone()
	}
	return s.P.world.MazeLinux(name)
}
