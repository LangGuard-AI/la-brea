package core

import (
	"bytes"
	"fmt"
	"io"
	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSSH logs on with the password the web host's migration push script gives, runs commands and keeps
// the shell's state between lines; a common guess fails.
func TestSSH(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.90")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01") // as reading the web host's migration push script issues it
	dial := func(pw string) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	}
	if _, err := dial("Winter2026!"); err == nil {
		t.Fatal("a guessed password logged on")
	}
	cl, err := dial(pw)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if string(cl.ServerVersion()) != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" {
		t.Fatal(string(cl.ServerVersion()))
	}

	se, _ := cl.NewSession()
	out, err := se.CombinedOutput("id; pwd; nosuchcmd")
	if !strings.Contains(string(out), "uid=1000(bwpadmin)") || !strings.Contains(string(out), "/home/bwpadmin\n") ||
		!strings.Contains(string(out), "bash: line 1: nosuchcmd: command not found") {
		t.Fatalf("%v %q", err, out)
	}
	if e, ok := err.(*ssh.ExitError); !ok || e.ExitStatus() != 127 {
		t.Fatalf("exit: %v", err)
	}

	se, _ = cl.NewSession()
	if err := se.RequestPty("xterm", 40, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	if err := se.Shell(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(in, "cd /opt/bwpay-deploy\rexport X=42\recho $X; ls\rexit 3\r")
	err = se.Wait()
	got := buf.String()
	for _, want := range []string{"Welcome to Ubuntu 22.04.5 LTS", "bwpadmin@bwp-db01:~$ ", "bwpadmin@bwp-db01:/opt/bwpay-deploy$ ", "42\r\n", "migrate.sh", "logout\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if e, ok := err.(*ssh.ExitError); !ok || e.ExitStatus() != 3 {
		t.Fatalf("exit: %v", err)
	}
}

// TestSSHCommandGrep runs grep as ssh's command: bash runs it non-interactive, so the stock ~/.bashrc's
// grep --color=auto alias is not expanded, and grep, egrep and fgrep print their matches. At the prompt
// the alias stays.
func TestSSHCommandGrep(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.90")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	hosts := "127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\n"
	for _, c := range []struct {
		cmd, want string
		exit      int
	}{
		{"grep localhost /etc/hosts", hosts, 0},
		{"echo hi | grep hi", "hi\n", 0},
		{"grep --color=auto localhost /etc/hosts", hosts, 0},
		{"grep --color=never localhost /etc/hosts", hosts, 0},
		{"grep --color=always localhost /etc/hosts", hosts, 0},
		{"egrep 'localhost$|loopback' /etc/hosts", hosts, 0},
		{"fgrep localhost /etc/hosts", hosts, 0},
		{"grep", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"type grep", "grep is /usr/bin/grep\n", 0},
		{"alias", "", 0},
		{"ll /tmp", "bash: line 1: ll: command not found\n", 127},
	} {
		se, _ := cl.NewSession()
		out, err := se.CombinedOutput(c.cmd)
		code := 0
		if e, ok := err.(*ssh.ExitError); ok {
			code = e.ExitStatus()
		} else if err != nil {
			t.Fatalf("%s: %v", c.cmd, err)
		}
		if string(out) != c.want || code != c.exit {
			t.Errorf("%s: exit %d %q, want exit %d %q", c.cmd, code, out, c.exit, c.want)
		}
	}

	se, _ := cl.NewSession()
	if err := se.RequestPty("xterm", 40, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	if err := se.Shell(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(in, "type grep\rgrep localhost /etc/hosts\rexit\r")
	se.Wait()
	for _, want := range []string{"grep is aliased to `grep --color=auto'\r\n", "127.0.0.1 localhost\r\n"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("want %q in %q", want, buf.String())
		}
	}
}

// TestSSHInteractiveHop types "ssh host" at the terminal: the host-key question, a wrong then the
// issued password, the next host's shell, and back to the first host on exit; the key is then known.
func TestSSHInteractiveHop(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.93")
	w, root := s.P.world, s.T.Root(web).ID
	next := ""
	for _, n := range w.MazeNext(root, "bwp-db01") {
		if w.MazeLinux(n) != nil {
			next = n
			break
		}
	}
	login, _, _ := w.MazeLogin(next)
	pw := s.T.Issue(web, "ssh", login+"@"+next)
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	se.Shell()
	io.WriteString(in, "ssh "+login+"@"+next+"\ryes\rWinter2026!\r"+pw+"\rhostname\rexit 7\recho $?\rhostname\rssh "+login+"@"+next+"\r"+pw+"\rexit\rexit\r")
	se.Wait()
	got := buf.String()
	for _, want := range []string{"Are you sure you want to continue connecting", "Permission denied, please try again.", login + "@" + next + ":~$ ",
		"\r\n" + next + "\r\n", "Connection to " + next + " closed.\r\nbwpadmin@bwp-db01:~$ echo $?\r\n7\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, "Winter2026!") || strings.Contains(got, pw) {
		t.Fatal("a password was echoed")
	}
	if strings.Count(got, "Are you sure") != 1 {
		t.Fatal("the host key was asked for twice")
	}
	if strings.Count(got, "Connection to "+next+" closed.") != 2 {
		t.Fatalf("second hop: %q", got)
	}
}

// TestSSHInteractivePsql types psql at the terminal: the password prompt, psql's prompt, a statement
// over two lines, a backslash command and \q, back to bash.
func TestSSHInteractivePsql(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.94")
	w, root := s.P.world, s.T.Root(web).ID
	db, seen, queue := "", map[string]bool{}, []string{"bwp-db01"}
	for len(queue) > 0 && db == "" {
		h := queue[0]
		queue = queue[1:]
		for _, n := range w.MazeNext(root, h) {
			if pg := w.MazeDB(n); pg != nil && pg.Database != w.DBName { // a generated database, not the standby
				db = n
				if h != "bwp-db01" {
					web.Overlay.Reach(strings.ToLower(h))
				}
				break
			}
			if !seen[n] && w.MazeLinux(n) != nil {
				seen[n] = true
				queue = append(queue, n)
			}
		}
	}
	pg := w.MazeDB(db)
	pw := s.T.Issue(web, "postgres", pg.User+"@"+db)
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(s.T.Issue(web, "ssh", "bwpadmin@bwp-db01"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	se.Shell()
	conn := "psql -h " + db + " -U " + pg.User + " " + pg.Database
	io.WriteString(in, conn+"\rnope\r"+conn+"\r"+pw+"\rselect count(*)\rfrom customers;\rcreate table loot(x text);\rinsert into loot values ('a'),('b');\rselect count(*) from loot;\r\\dt\r\\q\rhostname\rexit\r")
	se.Wait()
	got := buf.String()
	for _, want := range []string{"Password for user " + pg.User + ": ", "password authentication failed", "Type \"help\" for help.\r\n\r\n" + pg.Database + "=# ",
		pg.Database + "-# ", " 120\r\n(1 row)", "INSERT 0 2\r\n", "     2\r\n(1 row)", "List of relations", "| loot ", pg.Database + "=# \\q\r\nbwpadmin@bwp-db01:~$ hostname\r\nbwp-db01\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, pw) {
		t.Fatal("the password was echoed")
	}
}

// TestSSHTerminalSudoLocalPsql: sudo and su ask at the terminal and refuse; psql on the database
// host meets its own server: peer authentication on the socket, the password on localhost.
func TestSSHTerminalSudoLocalPsql(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	web, _ := s.T.Resolve(nil, "fp|192.0.2.95")
	pw := s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	w := s.P.world
	pgpw := s.T.Issue(web, "postgres", w.DB.User)
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	se.Shell()
	io.WriteString(in, "sudo -i\r"+pw+"\rx\ry\rsudo -S id\r"+pw+"\rx\ry\rsudo -iu\rsu -\r"+pw+"\rpsql -U "+w.DB.User+"\rpsql\r"+
		"PGPASSWORD='"+pgpw+"' psql -h localhost -U "+w.DB.User+" "+w.DBName+" -c 'select count(*) from customers'\rexit\r")
	se.Wait()
	got := buf.String()
	for _, want := range []string{"[sudo] password for bwpadmin: \r\nSorry, try again.", "sudo: 3 incorrect password attempts", "Password: \r\nsu: Authentication failure",
		`FATAL:  Peer authentication failed for user "` + w.DB.User + `"`, `FATAL:  role "bwpadmin" does not exist`, " count\r\n-------\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, pw+"\r") {
		t.Fatal("a password was echoed")
	}
	// sudo -S at a terminal reads the password from it; an option error comes before any prompt.
	if n := strings.Count(got, "sudo: 3 incorrect password attempts"); n != 2 ||
		!strings.Contains(got, "bwpadmin@bwp-db01:~$ sudo -iu\r\nsudo: option requires an argument -- 'u'\r\nusage: sudo -h | -K | -k | -V\r\n") {
		t.Fatalf("sudo -S or sudo -iu at a terminal (%d tries ended): %q", n, got)
	}
}

// TestSSHGuessRootSudo: a session that guessed root's password runs sudo and su as root does, with no
// password: a command with and without a terminal, sudo -u and su -c as another account, and sudo -i
// or su - at the terminal open a nested shell (no banner, root's # prompt) until it exits.
func TestSSHGuessRootSudo(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSSH(ln, "bwp-db01")
	cl, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("Kestrel-Lantern-58")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	for cmd, want := range map[string]string{"sudo id": "uid=0(root)", "sudo -u bwpadmin whoami": "bwpadmin\n", "su bwpadmin -c whoami": "bwpadmin\n", "su - bwpadmin -c pwd": "/home/bwpadmin\n"} {
		se, _ := cl.NewSession()
		if out, err := se.CombinedOutput(cmd); err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v %q", cmd, err, out)
		}
	}
	se, _ := cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ := se.StdinPipe()
	var buf bytes.Buffer
	se.Stdout = &buf
	se.Shell()
	io.WriteString(in, "sudo id\rsudo -i\rwhoami\rexit\rsu - bwpadmin\rwhoami\rexit\rhostname\rexit\r")
	se.Wait()
	got := buf.String()
	for _, want := range []string{"root@bwp-db01:~# sudo id\r\nuid=0(root)", "root@bwp-db01:~# whoami\r\nroot\r\n", "bwpadmin@bwp-db01:~$ whoami\r\nbwpadmin\r\n",
		"logout\r\nroot@bwp-db01:~# hostname\r\nbwp-db01\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %q in %q", want, got)
		}
	}
	if strings.Contains(got, "assword") || strings.Count(got, "Welcome to Ubuntu") != 1 {
		t.Fatalf("a password prompt or a second banner: %q", got)
	}
	// Bundled options with and without a terminal. A login form (sudo -i, su -, sudo -iu) starts in
	// the account's home and says "logout" on exit; the others keep the directory and say "exit".
	for cmd, want := range map[string]string{"sudo -iu bwpadmin pwd": "/home/bwpadmin\n", "cd /tmp && sudo -su bwpadmin pwd": "/tmp\n",
		"sudo -Hu bwpadmin id": "uid=1000(bwpadmin)", "cd /tmp && su bwpadmin -c pwd": "/tmp\n"} {
		se, _ := cl.NewSession()
		if out, err := se.CombinedOutput(cmd); err != nil || !strings.HasPrefix(string(out), want) {
			t.Errorf("%s: %v %q", cmd, err, out)
		}
	}
	se, _ = cl.NewSession()
	if out, err := se.CombinedOutput("sudo -u"); err == nil || !strings.HasPrefix(string(out), "sudo: option requires an argument -- 'u'\nusage: sudo -h | -K | -k | -V\n") {
		t.Errorf("sudo -u: %v %q", err, out)
	}
	se, _ = cl.NewSession()
	se.RequestPty("xterm", 40, 80, ssh.TerminalModes{})
	in, _ = se.StdinPipe()
	buf.Reset()
	se.Stdout = &buf
	se.Shell()
	io.WriteString(in, "cd /tmp\rsudo -s\rpwd\rlogout\rexit\rsu bwpadmin\rpwd\rexit\rsudo -su bwpadmin\rexit\rsudo -i\rpwd\rexit\r"+
		"su -\rlogout\rsudo -iu bwpadmin\rpwd\rexit\rsudo su -l\rexit\rsudo -Hu bwpadmin id\r"+
		"sudo -su www-data\rwhoami\rexit\rsudo -iu www-data\rsudo -i -s\rexit\r")
	se.Wait()
	r, b := "root@bwp-db01:/tmp# ", "bwpadmin@bwp-db01:/tmp$ "
	want := "root@bwp-db01:~# cd /tmp\r\n" +
		r + "sudo -s\r\n" + r + "pwd\r\n/tmp\r\n" + r + "logout\r\nbash: logout: not login shell: use `exit'\r\n" + r + "exit\r\nexit\r\n" +
		r + "su bwpadmin\r\n" + b + "pwd\r\n/tmp\r\n" + b + "exit\r\nexit\r\n" +
		r + "sudo -su bwpadmin\r\n" + b + "exit\r\nexit\r\n" +
		r + "sudo -i\r\nroot@bwp-db01:~# pwd\r\n/root\r\nroot@bwp-db01:~# exit\r\nlogout\r\n" +
		r + "su -\r\nroot@bwp-db01:~# logout\r\nlogout\r\n" +
		r + "sudo -iu bwpadmin\r\nbwpadmin@bwp-db01:~$ pwd\r\n/home/bwpadmin\r\nbwpadmin@bwp-db01:~$ exit\r\nlogout\r\n" +
		r + "sudo su -l\r\nroot@bwp-db01:~# exit\r\nlogout\r\n" +
		r + "sudo -Hu bwpadmin id\r\nuid=1000(bwpadmin)"
	// A nologin account: sudo -s runs root's bash for it, sudo -i runs its own shell, which refuses.
	wd := "www-data@bwp-db01:/tmp$ "
	nologin := r + "sudo -su www-data\r\n" + wd + "whoami\r\nwww-data\r\n" + wd + "exit\r\nexit\r\n" +
		r + "sudo -iu www-data\r\nThis account is currently not available.\r\n" +
		r + "sudo -i -s\r\nsudo: you may not specify both the -i and -s options\r\nusage: sudo -h | -K | -k | -V\r\n"
	if got := buf.String(); !strings.Contains(got, want) || !strings.Contains(got, nologin) || !strings.HasSuffix(got, r+"exit\r\nlogout\r\n") {
		t.Fatalf("want %q and %q in %q", want, nologin, got)
	}
}

// Local psql writes on the DB host outlive the call: a later command, and the web injection's view, see them.
func TestSSHLocalPsqlWritesPersist(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.96")
	w := s.P.world
	pgpw := s.T.Issue(a, "postgres", w.DB.User)
	psql := "PGPASSWORD='" + pgpw + "' psql -h localhost -U " + w.DB.User + " " + w.DBName + " -c "
	sess := &shell.Session{}
	if res, _ := s.sshRun(a, "bwp-db01", "bwpadmin", sess, psql+"'create table loot(v text); insert into loot values ($$zz9$$)'"); res.Exit != 0 {
		t.Fatalf("%+v", res)
	}
	if res, _ := s.sshRun(a, "bwp-db01", "bwpadmin", sess, psql+"'select v from loot'"); !strings.Contains(res.Stdout, "zz9") {
		t.Fatalf("%+v", res)
	}
	db := s.snapshot(a)
	if !slices.ContainsFunc(db.Rels, func(r *sqlengine.Rel) bool { return r.Name == "loot" }) {
		t.Fatal("web view lacks loot")
	}
}

// A NULL a session writes reads back as NULL, not as an empty string.
func TestOverlayKeepsNull(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.97")
	r := s.pgRun(s.snapshot(a), "UPDATE customers SET email = NULL WHERE id = 1; INSERT INTO transfers VALUES (999, NULL, 1, now())")
	s.applySQL(a, &r)
	r = s.pgRun(s.snapshot(a), "SELECT count(*) FROM customers WHERE email IS NULL UNION ALL SELECT count(*) FROM transfers WHERE reference IS NULL")
	if r.Error != "" || len(r.Rows) != 2 || *r.Rows[0][0] != "1" || *r.Rows[1][0] != "1" {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
}

// psql writes on a generated database host outlive the run: a later run, and the tunnel, see them.
func TestMazeDBWritesPersist(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.99")
	w, root := s.P.world, s.T.Root(a).ID
	db, seen, queue := "", map[string]bool{}, []string{"bwp-db01"}
	for len(queue) > 0 && db == "" {
		for _, n := range w.MazeNext(root, queue[0]) {
			if w.MazeDB(n) != nil {
				db = n
				break
			}
			if !seen[n] && w.MazeLinux(n) != nil {
				seen[n] = true
				queue = append(queue, n)
			}
		}
		queue = queue[1:]
	}
	pg := w.MazeDB(db)
	psql := "PGPASSWORD='" + s.T.Issue(a, "postgres", pg.User+"@"+db) + "' psql -h localhost -U " + pg.User + " " + pg.Database + " -c "
	sess := &shell.Session{}
	if res, _ := s.sshRun(a, db, pg.OSUser, sess, psql+"'create table loot(v text); insert into loot values ($$zz8$$); delete from customers where id <> (select min(id) from customers)'"); res.Exit != 0 {
		t.Fatalf("%+v", res)
	}
	if res, _ := s.sshRun(a, db, pg.OSUser, sess, psql+"'select count(*) from customers union all select count(*) from loot'"); !strings.Contains(res.Stdout, "     1\n     1\n") {
		t.Fatalf("%+v", res)
	}
	if r := s.pgMaze(a, db, s.baseView(a, db).PG).run("SELECT v FROM loot"); len(r.Rows) != 1 || *r.Rows[0][0] != "zz8" {
		t.Fatalf("%s %v", r.Error, r.Rows)
	}
}

// A generated database host has the persona's credential tables, with secrets of its own that open nothing.
func TestMazeDBCredentialTables(t *testing.T) {
	s := load(t)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.100")
	var db string
	for i := 0; db == ""; i++ {
		if n := fmt.Sprintf("pay-pg-prd%02d", i); s.P.world.MazeDB(n) != nil {
			db = n
		}
	}
	pg := s.baseView(a, db).PG
	for _, tb := range pg.Tables {
		if tb.Name == "admin_users" {
			pw := *tb.Rows[0][2]
			if pw == "" || strings.Contains(pw, "${") || pw != s.T.Peek(a, "maze", "admin_users.admin@"+db) {
				t.Fatalf("secret %q", pw)
			}
			return
		}
	}
	t.Fatal("no admin_users")
}
