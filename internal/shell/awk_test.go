package shell

import (
	"strings"
	"testing"
)

// TestAwkMatchesMawk holds outputs recorded from mawk 1.3.4 on the same files.
func TestAwkMatchesMawk(t *testing.T) {
	h := testHost(t)
	for _, c := range []struct{ prog, want string }{
		{"-F: '{print $1}' /etc/passwd", "root\ndaemon\nbin\nsys\nsync\ngames\nman\nlp\nmail\nnews\nuucp\nproxy\nwww-data\nbackup\nlist\nirc\ngnats\nnobody\nsystemd-network\nsystemd-resolve\nmessagebus\nsystemd-timesync\nsyslog\n_apt\ntss\nuuidd\ntcpdump\nsshd\npollinate\nlandscape\nfwupd-refresh\npostgres\n"},
		{"-F: '$3 >= 1000 {print $1, $NF}' /etc/passwd", "nobody /usr/sbin/nologin\n"},
		{"'NR==2, NR==4 {print NR\": \"$0}' /etc/passwd", "2: daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n3: bin:x:2:2:bin:/bin:/usr/sbin/nologin\n4: sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"},
		{"'BEGIN{FS=\":\"; OFS=\"|\"} {$2=\"x\"; print; n++} END{printf \"%d lines, %5.2f avg\\n\", n, n/2}' /etc/passwd", "root|x|0|0|root|/root|/bin/bash\ndaemon|x|1|1|daemon|/usr/sbin|/usr/sbin/nologin\nbin|x|2|2|bin|/bin|/usr/sbin/nologin\nsys|x|3|3|sys|/dev|/usr/sbin/nologin\nsync|x|4|65534|sync|/bin|/bin/sync\ngames|x|5|60|games|/usr/games|/usr/sbin/nologin\nman|x|6|12|man|/var/cache/man|/usr/sbin/nologin\nlp|x|7|7|lp|/var/spool/lpd|/usr/sbin/nologin\nmail|x|8|8|mail|/var/mail|/usr/sbin/nologin\nnews|x|9|9|news|/var/spool/news|/usr/sbin/nologin\nuucp|x|10|10|uucp|/var/spool/uucp|/usr/sbin/nologin\nproxy|x|13|13|proxy|/bin|/usr/sbin/nologin\nwww-data|x|33|33|www-data|/var/www|/usr/sbin/nologin\nbackup|x|34|34|backup|/var/backups|/usr/sbin/nologin\nlist|x|38|38|Mailing List Manager|/var/list|/usr/sbin/nologin\nirc|x|39|39|ircd|/run/ircd|/usr/sbin/nologin\ngnats|x|41|41|Gnats Bug-Reporting System (admin)|/var/lib/gnats|/usr/sbin/nologin\nnobody|x|65534|65534|nobody|/nonexistent|/usr/sbin/nologin\nsystemd-network|x|100|102|systemd Network Management,,,|/run/systemd|/usr/sbin/nologin\nsystemd-resolve|x|101|103|systemd Resolver,,,|/run/systemd|/usr/sbin/nologin\nmessagebus|x|102|105||/nonexistent|/usr/sbin/nologin\nsystemd-timesync|x|103|106|systemd Time Synchronization,,,|/run/systemd|/usr/sbin/nologin\nsyslog|x|104|111||/home/syslog|/usr/sbin/nologin\n_apt|x|105|65534||/nonexistent|/usr/sbin/nologin\ntss|x|106|112|TPM software stack,,,|/var/lib/tpm|/bin/false\nuuidd|x|107|113||/run/uuidd|/usr/sbin/nologin\ntcpdump|x|108|114||/nonexistent|/usr/sbin/nologin\nsshd|x|109|65534||/run/sshd|/usr/sbin/nologin\npollinate|x|110|1||/var/cache/pollinate|/bin/false\nlandscape|x|111|116||/var/lib/landscape|/usr/sbin/nologin\nfwupd-refresh|x|999|999|Firmware update daemon|/var/lib/fwupd|/usr/sbin/nologin\npostgres|x|112|121|PostgreSQL administrator,,,|/var/lib/postgresql|/bin/bash\n32 lines, 16.00 avg\n"},
		{"'BEGIN { x = 2^10; y = -2^2; print x, y, 7%3, int(-3.7), length(\"héllo\"), substr(\"abcdef\", 2, 3), index(\"foobar\",\"ob\"), toupper(\"q\") }'", "1024 -4 1 -3 6 bcd 3 Q\n"},
		{"'BEGIN { s = \"a,b,,c\"; n = split(s, p, \",\"); print n, p[1] p[4]; t=\"aaa\"; print gsub(/a/, \"[&]\", t), t; u=\"x.y\"; sub(/\\./, \"\\\\&\", u); print u; print match(\"foobar\", /o+/), RSTART, RLENGTH }'", "4 ac\n3 [a][a][a]\nx&y\n2 2 2\n"},
		{"'{ if ($3 > 100) print \"big\", $1; else if ($3 == 0) print \"root\"; else next }' FS=: /etc/passwd", "root\nbig nobody\nbig systemd-resolve\nbig messagebus\nbig systemd-timesync\nbig syslog\nbig _apt\nbig tss\nbig uuidd\nbig tcpdump\nbig sshd\nbig pollinate\nbig landscape\nbig fwupd-refresh\nbig postgres\n"},
		{"'BEGIN { for (i = 0; i < 5; i++) { if (i == 1) continue; if (i == 3) break; print i } ; while (j < 2) print \"w\" j++; do print \"d\"; while (0) }'", "0\n2\nw0\nw1\nd\n"},
		{"'BEGIN { printf \"%s|%5s|%-5s|%c|%c|%x|%o|%e|%.3f|%%\\n\", \"a\", \"b\", \"c\", 65, \"hello\", 255, 8, 1234.5, 3.14159 }'", "a|    b|c    |A|h|ff|10|1.234500e+03|3.142|%\n"},
		{"'BEGIN { x; if (x == 0 && x == \"\") print \"uninit ok\"; print 1==1.0, \"10\" < \"9\", 10 < 9, \"abc\" ~ /b/, \"abc\" !~ \"^a\" }'", "uninit ok\n1 1 0 1 0\n"},
		{"-v n=3 'BEGIN { print n * 2, ENVIRON_X }'", "6 \n"},
		{"'length > 20' /etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\nuucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\nproxy:x:13:13:proxy:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nlist:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\nirc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\ngnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsystemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\nsystemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nmessagebus:x:102:105::/nonexistent:/usr/sbin/nologin\nsystemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\ntss:x:106:112:TPM software stack,,,:/var/lib/tpm:/bin/false\nuuidd:x:107:113::/run/uuidd:/usr/sbin/nologin\ntcpdump:x:108:114::/nonexistent:/usr/sbin/nologin\nsshd:x:109:65534::/run/sshd:/usr/sbin/nologin\npollinate:x:110:1::/var/cache/pollinate:/bin/false\nlandscape:x:111:116::/var/lib/landscape:/usr/sbin/nologin\nfwupd-refresh:x:999:999:Firmware update daemon:/var/lib/fwupd:/usr/sbin/nologin\npostgres:x:112:121:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"},
		{"'/root/,/daemon/' /etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"},
		{"'{ $5 = \"\"; print NF }' /etc/passwd", "5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n5\n"},
		{"'BEGIN { print 1/3, 100000 * 100000, 0.1 + 0.2, 1e300*1e10, -0 }'", "0.333333 10000000000 0.3 inf 0\n"},
		{"'{ print $NF; print $(NF-1) }' /etc/hostname", "bwp-db01\nbwp-db01\n"},
		{"'BEGIN { a[\"x\"]=1; delete a[\"x\"]; print length(a); a[1,2]=3; for (k in a) { split(k, q, SUBSEP); print q[1], q[2] } ; if ((1,2) in a) print \"in\" }'", "0\n1 2\nin\n"},
		{"'BEGIN { print length() }'", "0\n"},
		{"'{ print }' ", "bwp-db01\n"},
		{"'BEGIN { print 1 > \"/tmp/awk_out\"; print 2 >> \"/tmp/awk_out\" }'", ""},
		{"'BEGIN { x = 1/0 }'", ""},
		{"'{ print $1' /etc/passwd", "mawk: line 2: missing } near end of file\n"},
		{"'BEGIN { print 1/0, -1/0, 0/0 }'", "inf -inf -nan\n"},
		{"'BEGIN { if (1) { print 1 }'", "mawk: line 2: missing } near end of file\n"},
	} {
		o := Run(h, "awk "+c.prog+" </etc/hostname", "")
		if got := o.Stdout + o.Stderr; got != c.want || o.Uncovered != nil {
			t.Errorf("awk %s:\n got %q\nwant %q", c.prog, got, c.want)
		}
	}
	// POSIX substr, as gawk and mawk before 2024 give it.
	if o := Run(h, `awk 'BEGIN{print substr("hello",0,2) substr("hello",-1)}'`, ""); o.Stdout != "hhello\n" {
		t.Errorf("substr: %q", o.Stdout)
	}
}

func FuzzAwk(f *testing.F) {
	for _, s := range []string{`{print $1}`, `BEGIN{x=2^10; printf "%5.2f\n", x/3}`, `NR==2,/x/{a[$1]++} END{for(k in a) print k}`, `{gsub(/o+/,"[&]"); print substr($0,2,3)}`, `BEGIN{while(i<3)print i++}`, `function f(a,n){a[n]=n;return n?f(a,n-1):0} BEGIN{f(x,3);for(k in x)print k}`, `BEGIN{while((getline l<"/etc/group")>0)n++;"id"|getline u;print n,u;system("echo hi");print 1|"cat"}`} {
		f.Add(s)
	}
	base := testHost(f)
	f.Fuzz(func(t *testing.T, prog string) {
		out := Run(base.Clone(), "printf 'a b c\\nd:e f\\n' | awk '"+strings.ReplaceAll(prog, "'", `'\''`)+"' /etc/group", "")
		if len(out.Stdout) > maxOut || len(out.Stderr) > maxOut {
			t.Fatal("output over cap")
		}
	})
}

// TestAwkFunctionsAndIO holds mawk 1.3.4's output for user functions, getline, pipes and system().
func TestAwkFunctionsAndIO(t *testing.T) {
	h := testHost(t) // in order: a later case may read what an earlier one wrote
	for _, c := range []struct{ prog, want string }{
		{"'function f(x) { return x*2 } BEGIN { print f(21) }'", "42\nrc=0\n"},
		{"'function fib(n) { return n < 2 ? n : fib(n-1) + fib(n-2) } BEGIN { print fib(15) }'", "610\nrc=0\n"},
		{"'function fill(a, n,  i) { for (i = 1; i <= n; i++) a[i] = i*i } BEGIN { fill(sq, 4); print sq[3], length(sq); print i \"|\" }'", "9 4\n|\nrc=0\n"},
		{"'function g(s) { s = \"changed\"; return } BEGIN { x = \"orig\"; g(x); print x, g(x) \"|\" }'", "orig |\nrc=0\n"},
		{"'function cnt(arr, k, n) { for (k in arr) n++; return n } { a[$1] } END { print cnt(a) }' /etc/group", "61\nrc=0\n"},
		{"'function bye() { exit 3 } { bye() } END { print \"end\", NR }' /etc/group", "end 1\nrc=3\n"},
		{"'BEGIN { while ((getline line < \"/etc/hostname\") > 0) n++; print n, line; close(\"/etc/hostname\"); getline line < \"/etc/hostname\"; print line }'", "1 bwp-db01\nbwp-db01\nrc=0\n"},
		{"'BEGIN { print getline x < \"/nope\" }'", "-1\nrc=0\n"},
		{"'NR == 1 { getline; print \"after getline:\", $1, NR } NR == 3 { getline v; print \"v=\" v, NR, $1 }' /etc/group", "after getline: daemon:x:1: 2\nv=sys:x:3: 4 bin:x:2:\nrc=0\n"},
		{"'BEGIN { \"echo hello world\" | getline; print $2, NR; \"date +%Y\" | getline y; print (y > 2000) }'", "world 0\n1\nrc=0\n"},
		{"'BEGIN { cmd = \"printf \\\"b\\\\na\\\\nc\\\\n\\\"\"; while ((cmd | getline l) > 0) s = s l; close(cmd); print s }'", "bac\nrc=0\n"},
		{"'{ print $1 | \"sort -r\" } END { close(\"sort -r\"); print \"done\" }' /etc/hostname /etc/group", "www-data:x:33:\nvoice:x:22:\nvideo:x:44:\nuuidd:x:113:\nuucp:x:10:\nutmp:x:43:\nusers:x:100:\ntty:x:5:\ntss:x:112:\ntcpdump:x:114:\ntape:x:26:\nsystemd-timesync:x:106:\nsystemd-resolve:x:103:\nsystemd-network:x:102:\nsystemd-journal:x:101:\nsyslog:x:111:\nsys:x:3:\nsudo:x:27:\nstaff:x:50:\nssl-cert:x:120:postgres\nsrc:x:40:\nshadow:x:42:\nsgx:x:108:\nsasl:x:45:\nroot:x:0:\nrender:x:110:\nproxy:x:13:\npostgres:x:121:\nplugdev:x:46:\noperator:x:37:\nnogroup:x:65534:\nnews:x:9:\nnetdev:x:118:\nmessagebus:x:105:\nman:x:12:\nmail:x:8:\nlxd:x:119:\nlp:x:7:\nlist:x:38:\nlandscape:x:116:\nkvm:x:109:\nkmem:x:15:\nirc:x:39:\ninput:x:107:\ngnats:x:41:\ngames:x:60:\nfwupd-refresh:x:999:\nfloppy:x:25:\nfax:x:21:\ndisk:x:6:\ndip:x:30:\ndialout:x:20:\ndaemon:x:1:\ncrontab:x:104:\ncdrom:x:24:\nbwp-db01\nbin:x:2:\nbackup:x:34:\naudio:x:29:\nadmin:x:117:\nadm:x:4:syslog\n_ssh:x:115:\ndone\nrc=0\n"},
		{"'BEGIN { r = system(\"echo from system; exit 4\"); print \"rc\", r }'", "from system\nrc 4\nrc=0\n"},
		{"'BEGIN { print \"x\" > \"/tmp/a\"; close(\"/tmp/a\"); print \"y\" > \"/tmp/a\"; close(\"/tmp/a\"); while ((getline l < \"/tmp/a\") > 0) print \"got\", l }'", "got y\nrc=0\n"},
		{"'BEGIN { getline; print \"first:\", $0; getline; print NR }' /etc/group", "first: root:x:0:\n2\nrc=0\n"},
		{"'function f(a) { a[\"k\"] = 1 } BEGIN { f(z); for (k in z) print k }'", "k\nrc=0\n"},
		{"'function r(n) { return n ? r(n-1) : \"bottom\" } BEGIN { print r(50) }'", "bottom\nrc=0\n"},
		{"'BEGIN { printf \"%s\\n\", \"p\" | \"tr p q\" }'", "q\nrc=0\n"},
	} {
		o := Run(h, "awk "+c.prog+" </etc/hostname; echo rc=$?", "")
		if got := o.Stdout + o.Stderr; got != c.want || o.Uncovered != nil {
			t.Errorf("awk %s:\n got %q\nwant %q", c.prog, got, c.want)
		}
	}
	for prog, msg := range map[string]string{
		`function skip() { next } { skip() }`:                "mawk: line 1: improper use of next\n",
		`BEGIN { return 1 }`:                                 "mawk: line 1: return outside function body\n",
		`function f(x) { return x } BEGIN { print f(1, 2) }`: "mawk: line 1: too many arguments in call to f\n",
		`BEGIN { print nosuch(1) }`:                          "mawk: line 2: function nosuch never defined\n",
	} {
		if o := Run(h, "awk '"+prog+"'", ""); o.Stderr != msg || o.Exit != 2 {
			t.Errorf("%s: %q %d", prog, o.Stderr, o.Exit)
		}
	}
}
