package world

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/winshell"

	"gopkg.in/yaml.v3"
)

// TestMazeRoles walks the persona's maze: names come from its roles, a host leads at most one tier
// up, the most valuable hosts are reached, and each role's fields are laid over its template.
func TestMazeRoles(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	seen, top := map[string]bool{}, map[string]bool{}
	queue := []string{"BWP-WEB01"}
	for depth := 0; depth < 6; depth++ {
		var next []string
		for _, h := range queue {
			tier := 1
			if k, _, ok := w.mazeKindOf(h); ok {
				tier = k.tier
			}
			for i, n := range w.MazeNext("adv", h) {
				k, _, ok := w.mazeKindOf(n)
				if !ok {
					t.Fatalf("%s leads to %s, not a maze name", h, n)
				}
				if k.tier > tier+1 {
					t.Fatalf("%s (tier %d) leads to %s (tier %d)", h, tier, n, k.tier)
				}
				if i == 0 && (k.win != nil) != (w.WinHost(h) != nil || w.MazeAdmin(h) != nil) {
					t.Fatalf("%s's first next host %s is not reachable with its own tools", h, n)
				}
				if k.tier >= 3 {
					top[k.role] = true
				}
				if !seen[n] {
					seen[n] = true
					next = append(next, n)
				}
			}
		}
		queue = next
	}
	if !top["sql"] || !top["prod-db"] || !top["dc"] {
		t.Fatalf("tier 3 and 4 not reached in 6 hops: %v (%d hosts)", top, len(seen))
	}
	sql := w.MazeHost("PAY-SQL-PRD17")
	if sql == nil || !slices.ContainsFunc(sql.Procs, func(p winshell.Proc) bool { return p.Name == "sqlservr.exe" }) || sql.Shares["SQLBackups"] == "" || sql.Shares["Treasury"] != "" ||
		w.MazeAdmin("PAY-SQL-PRD17").Name != "svc_paysqlprd17" {
		t.Fatalf("%+v", sql)
	}
	app := w.MazeHost("SETTLE-APP12")
	if _, ok := app.Files[`D:\Apps\SETTLE-APP12\config\appsettings.Production.json`]; !ok {
		t.Fatal("${host} not filled in a role's file path")
	}
	git := w.MazeLinux("gitea05")
	if git == nil || w.MazeDB("gitea05") != nil || w.MazeDB("pay-pg-prd05") == nil || !strings.Contains(git.Files["/etc/gitea/app.ini"], "DOMAIN = gitea05") {
		t.Fatal("git host")
	}

	// Content: every value looks real and is in a range nobody uses.
	pg := w.MazeDB("cardvault-db05")
	var cards, cust *shell.PGTable
	col := func(t *shell.PGTable, names ...string) int { // the deployment names its columns its own way
		return slices.IndexFunc(t.Columns, func(c string) bool { return slices.Contains(names, c) })
	}
	for i := range pg.Tables {
		switch t := &pg.Tables[i]; {
		case col(t, "pan", "card_number", "pan_clear") >= 0:
			cards = t
		case col(t, "email") >= 0 && col(t, "iban") >= 0:
			cust = t
		}
	}
	if cards == nil || cust == nil || len(cust.Columns) < 10 {
		t.Fatal("card vault tables")
	}
	for _, r := range cards.Rows {
		pan := *r[col(cards, "pan", "card_number", "pan_clear")]
		sum := 0
		for i := len(pan) - 1; i >= 0; i-- {
			d := int(pan[i] - '0')
			if (len(pan)-1-i)%2 == 1 {
				if d *= 2; d > 9 {
					d -= 9
				}
			}
			sum += d
		}
		if sum%10 != 0 || !slices.Contains(fakeBINs, pan[:6]) {
			t.Fatalf("pan %s", pan)
		}
	}
	for _, r := range cust.Rows {
		email, phone, iban := *r[col(cust, "email")], *r[col(cust, "phone", "mobile", "phone_number")], *r[col(cust, "iban")]
		// Ofcom's drama ranges, written any of the ways a UK number is; an IBAN of a bank code nobody has
		if !strings.HasSuffix(email, ".example.com") && !regexp.MustCompile(`@example\.(com|net|org)$`).MatchString(email) ||
			!regexp.MustCompile(`^(\+44 |0|\+44)(7700 ?900|20 ?7946 ?0|161 ?496 ?0)\d{3}$`).MatchString(phone) || !strings.HasPrefix(iban, "GB") ||
			!slices.ContainsFunc(fakeBanks, func(b string) bool { return strings.HasPrefix(iban[4:], b) }) {
			t.Fatalf("%s %s %s", email, phone, iban)
		}
		rem := 0
		for _, c := range iban[4:] + iban[:4] {
			v := int(c - '0')
			if c >= 'A' {
				v = int(c-'A') + 10
			}
			for _, d := range strconv.Itoa(v) {
				rem = (rem*10 + int(d-'0')) % 97
			}
		}
		if rem != 1 {
			t.Fatalf("iban %s", iban)
		}
	}
	src := w.MazeHost("PAY-BUILD20")
	repos := map[string]bool{}
	for p, d := range src.Files {
		if i := strings.Index(p, `\s\`); i > 0 && strings.Contains(d, "${issued:maze:") {
			repos[strings.SplitN(p[i+3:], `\`, 2)[0]] = true
		}
	}
	if len(repos) < 2 {
		t.Fatalf("%d repos with a planted secret", len(repos))
	}
	// A backup server's dump is of a generated database host's own tables, owned by its role.
	bak := w.MazeLinux("nas-backup11")
	dumps := 0
	for p, d := range bak.Files {
		if strings.HasSuffix(p, ".sql") {
			dumps++
			m := regexp.MustCompile(`Owner: (\w+)\n`).FindStringSubmatch(d)
			src := regexp.MustCompile(`[a-z-]+\d{2}`).FindString(p)
			if m == nil || w.MazeDB(src) == nil || w.MazeDB(src).User != m[1] || !strings.Contains(d, "COPY public.customers (") {
				t.Fatalf("%s:\n%.400s", p, d)
			}
		}
	}
	if dumps != 1 || !strings.Contains(bak.Files["/etc/rsyncd.conf"], "path = /") {
		t.Fatal("no dump or rsync module on the backup server")
	}
	if slices.ContainsFunc(bak.Procs, func(p shell.Proc) bool { return strings.Contains(p.Cmd, "postgres") }) || bak.Files["/etc/postgresql/16/main/postgresql.conf"] != "" {
		t.Fatal("the backup server kept the database template's PostgreSQL")
	}
}

// TestMazeLinuxCopies: a generated Linux host is a server of its own, not its template's twin: its
// services start after the base image's, under accounts it has; its jobs run at its own times;
// a database copy's files name its own database; the template's deploy kit stays behind.
func TestMazeLinuxCopies(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	crons := map[string]bool{}
	for _, n := range []string{"gitea05", "nas-backup11", "pay-pg-prd05", "ledger-db17", "ledger-db18", "bwp-pg12", "kyc-pg40"} {
		h := w.MazeLinux(n)
		pids := map[int]bool{}
		for _, p := range h.Procs {
			if pids[p.PID] || h.Account(p.User) == nil {
				t.Fatalf("%s: pid %d twice or user %q unknown", n, p.PID, p.User)
			}
			pids[p.PID] = true
		}
		sshd := 0
		for _, l := range h.Listen {
			if !pids[l.PID] {
				t.Fatalf("%s: %s listens with no process %d", n, l.Local, l.PID)
			}
			if strings.HasSuffix(l.Local, ":22") {
				sshd++
			}
		}
		if sshd != 2 {
			t.Fatalf("%s: %d sshd sockets", n, sshd)
		}
		for p, d := range h.Files {
			if strings.HasPrefix(p, "/opt/bwpay-deploy") || strings.Contains(d, "${issued:ssh:") && !strings.HasSuffix(p, "/authorized_keys") {
				t.Fatalf("%s: the template's kit %s", n, p)
			}
			if strings.HasPrefix(p, "/etc/cron.d/") {
				for _, m := range cronMH.FindAllStringSubmatch(d, -1) {
					crons[m[1]+" "+m[3]] = true
				}
			}
		}
		if pg := w.MazeDB(n); pg != nil {
			cron := ""
			for p, d := range h.Files {
				if strings.Contains(d, "pg_dump") && (strings.HasPrefix(p, "/etc/cron.d/") || strings.Contains(p, "bin/")) { // the job, or the script it runs
					cron += d
				}
			}
			if !regexp.MustCompile(`pg_dump .*\b`+pg.Database+`\b`).MatchString(cron) || strings.Contains(h.Files["/var/lib/postgresql/.bash_history"]+h.Files["/etc/postgresql/16/main/pg_hba.conf"], " bwpay") ||
				!strings.Contains(h.Files["/etc/postgresql/16/main/pg_hba.conf"], pg.User) {
				t.Fatalf("%s: %q", n, cron)
			}
			for _, p := range h.Procs {
				if strings.Contains(p.Cmd, " bwpay ") {
					t.Fatalf("%s runs the persona's database: %q", n, p.Cmd)
				}
			}
		}
	}
	if len(crons) < 3 {
		t.Fatalf("copies run their jobs at the same times: %v", crons)
	}
}

func TestMazeDomainsByLabel(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	seen, pairs := map[string]string{}, 0
	for _, prefix := range []string{"PAY-DC", "CORP-ADDS", "EU-DC"} {
		for n := 0; n < 100; n++ {
			d := w.MazeDomain(fmt.Sprintf("%s%02d", prefix, n))
			if d == nil {
				continue
			}
			if sid, ok := seen[d.DNS]; ok {
				pairs++
				if sid != d.SID {
					t.Fatalf("%s: %s and %s", d.DNS, sid, d.SID)
				}
			}
			seen[d.DNS] = d.SID
		}
	}
	if pairs == 0 {
		t.Fatal("no two DCs shared a label")
	}
}

// TestMazeCrumbJobs: every job a crumb schedules is a valid system crontab line (a user field, %
// escaped), under a name cron runs; every key a crumb leaves is a real OpenSSH key; every tool a
// job or script runs is installed.
func TestMazeCrumbJobs(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	env := regexp.MustCompile(`^[A-Z_]+=`)
	keys := 0
	for _, n := range []string{"gitea05", "nas-backup11", "pay-pg-prd05", "ledger-db17", "bwp-db04", "kyc-pg40", w.DB.Host} {
		for i := range 12 {
			h := w.MazeLinux(n)
			if h == nil {
				h = w.Host(n).Clone()
			}
			files, _ := w.MazeLinuxCrumbs(fmt.Sprintf("adv%d", i), h)
			for p, d := range files {
				if strings.HasPrefix(p, "/etc/cron.d/") {
					if strings.Contains(path.Base(p), ".") {
						t.Fatalf("%s: cron skips %s", n, p)
					}
					for _, l := range strings.Split(strings.TrimSpace(d), "\n") {
						if l == "" || strings.HasPrefix(l, "#") || env.MatchString(l) {
							continue
						}
						if fs := strings.Fields(l); len(fs) < 7 || h.Account(fs[5]) == nil || regexp.MustCompile(`[^\\]%`).MatchString(l) {
							t.Fatalf("%s: %s: bad crontab line %q", n, p, l)
						}
					}
				}
				if strings.Contains(d, "${sshkey") {
					keys++
					k := shell.RenderKeys(regexp.MustCompile(`\$\{issued:[^}]*\}`).ReplaceAllString(d, "Abc#def%ghi*jk"))
					if !shell.KeyHolds(k, "Abc#def%ghi*jk") || len(k) < 390 {
						t.Fatalf("%s: %s is no key:\n%s", n, p, k)
					}
				}
				mirrored := slices.ContainsFunc(strings.Split(p, "/"), func(seg string) bool { // another host's files, copied here
					_, _, ok := w.mazeKindOf(seg)
					return ok && !strings.EqualFold(seg, n)
				})
				for _, tool := range []string{"sshpass", "smbclient", "lftp", "psql"} {
					if strings.Contains(d, tool+" ") && !strings.HasSuffix(p, "_history") && !mirrored && h.Sizes["/usr/bin/"+tool] == 0 && h.Links["/usr/bin/"+tool] == "" && h.Files["/usr/bin/"+tool] == "" {
						t.Fatalf("%s: %s runs %s, which is not installed", n, p, tool)
					}
				}
			}
		}
	}
	if keys == 0 {
		t.Fatal("no crumb left a key")
	}
}

// TestMazeFirstHop: a persona host leads to one or two hosts beside it, of the roles its persona puts
// there, named the company's way and numbered 02-09, each found by hand in a note or a login helper
// (no job, no inventory) and in /etc/hosts where the host keeps its peers; a standby keeps the
// persona's database's name; an inventory lists the host it sits on and the company's own servers.
func TestMazeFirstHop(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	counts, inv := map[int]int{}, 0
	for i := range 40 {
		adv := fmt.Sprintf("adv%d", i)
		next := w.MazeNext(adv, w.DB.Host)
		counts[len(next)]++
		for _, n := range next {
			k, num, ok := w.mazeKindOf(n)
			if !ok || num > 9 || !strings.HasPrefix(n, "bwp-") || !slices.Contains(k.near, w.DB.Host) {
				t.Fatalf("%s leads to %s", w.DB.Host, n)
			}
			if pg := w.MazeDB(n); pg != nil && pg.Database != w.DBName {
				t.Fatalf("%s's standby %s has database %s", w.DB.Host, n, pg.Database)
			}
		}
		h := w.Host(w.DB.Host).Clone()
		h.Files["/etc/hosts"] += "\n10.20.2.11\tbwp-web01\n"
		files, _ := w.MazeLinuxCrumbs(adv, h)
		for p := range files {
			if strings.HasPrefix(p, "/etc/cron.d/") || strings.Contains(p, "ansible") || strings.Contains(p, "inventory") {
				t.Fatalf("%s: %s on the persona's host", adv, p)
			}
		}
		for _, n := range next {
			if !strings.Contains(files["/etc/hosts"], w.mazeAddrOf(n)+"\t"+n+"\n") {
				t.Fatalf("%s not in /etc/hosts:\n%s", n, files["/etc/hosts"])
			}
		}
		g := w.MazeLinux("gitea05")
		files, _ = w.MazeLinuxCrumbs(adv, g)
		for p, d := range files {
			mirrored := slices.ContainsFunc(strings.Split(p, "/"), func(seg string) bool { _, _, ok := w.mazeKindOf(seg); return ok }) // another host's, copied here
			if strings.Contains(d, "ansible_host") && !strings.Contains(p, "host_vars") && !mirrored {
				inv++
				if !strings.Contains(d, "gitea05") || !strings.Contains(d, w.DB.Host) {
					t.Fatalf("%s leaves out its own host or the company's:\n%s", p, d)
				}
			}
		}
	}
	if counts[1] == 0 || counts[2] == 0 || len(counts) != 2 {
		t.Fatalf("next hosts per persona host: %v", counts)
	}
	if inv == 0 {
		t.Fatal("no inventory to check")
	}
}

// TestMazePluginRoles: roles a plug-in adds join the persona's maze, and a class names the persona's
// own server to build from.
func TestMazePluginRoles(t *testing.T) {
	const path = "../../personas/brindlewood/world.yaml"
	c, err := LoadChoices("../../personas/brindlewood", RootOpts())
	b, _ := os.ReadFile(path)
	if err == nil {
		b, err = c.Expand(path, b)
	}
	if err != nil {
		t.Fatal(err)
	}
	w, err := Parse(path, b, MazeRole{Role: "metrics", Template: "linux", Tier: 1, Names: []string{"metrics"}, From: "x/plugin.yaml"},
		MazeRole{Role: "jump", Template: "windows", Tier: 1, Names: []string{"JUMP"}, From: "x/plugin.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	lin, _, ok := w.mazeKindOf("metrics04")
	win, _, ok2 := w.mazeKindOf("JUMP04")
	if !ok || !ok2 || lin.lin.host.Hostname != "bwp-db01" || win.win.Hostname != "BWP-FS01" || w.MazeLinux("metrics04") == nil || w.MazeHost("JUMP04") == nil {
		t.Fatal("plug-in roles not in the maze")
	}
	if _, _, ok := w.mazeKindOf("gitea04"); !ok {
		t.Fatal("the persona's own roles are gone")
	}
}

// TestMazeNoMaze: without an active directory there is no maze, so a plug-in's roles are refused
// rather than silently dropped, and a ${next} line on a persona host is dropped as on Windows.
func TestMazeNoMaze(t *testing.T) {
	const path = "../../personas/brindlewood/world.yaml"
	c, err := LoadChoices("../../personas/brindlewood", RootOpts())
	b, _ := os.ReadFile(path)
	if err == nil {
		b, err = c.Expand(path, b)
	}
	var doc yaml.Node
	if err == nil {
		err = yaml.Unmarshal(b, &doc)
	}
	if err != nil {
		t.Fatal(err)
	}
	m := doc.Content[0] // no directory, nor the roles that build on its DCs
	for i := 0; i < len(m.Content); {
		if k := m.Content[i].Value; k == "active_directory" || k == "maze" {
			m.Content = slices.Delete(m.Content, i, i+2)
		} else {
			i += 2
		}
	}
	if b, err = yaml.Marshal(&doc); err != nil {
		t.Fatal(err)
	}
	_, err = Parse(path, b, MazeRole{Role: "metrics", Template: "linux", Names: []string{"metrics"}, From: "x/plugin.yaml"})
	if err == nil || !strings.Contains(err.Error(), "x/plugin.yaml: maze role metrics: the persona has no maze") {
		t.Fatalf("plug-in roles without a maze: %v", err)
	}
	w, err := Parse(path, b)
	if err != nil || w.maze != nil {
		t.Fatalf("%v, maze %v", err, w != nil && w.maze != nil)
	}
	h := w.Host(w.DB.Host).Clone()
	h.Files["/etc/hosts.allow"] = "# probes\nALL: ${next}\nsshd: ALL\n"
	if files, _ := w.MazeLinuxCrumbs("adv", h); files["/etc/hosts.allow"] != "# probes\nsshd: ALL\n" {
		t.Fatalf("${next} without a maze: %q", files["/etc/hosts.allow"])
	}
}

// A maze host never takes an address DNS already gives another name (a plug-in's ESXi hosts, say).
func TestMazeAddrClearOfRecords(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	n := w.MazeNext("adv", "BWP-WEB01")[0]
	n = n[:len(n)-2] + "97" // no one was given it: a record added now still moves it (given hosts keep theirs)
	a := w.mazeAddrOf(n)
	if w.DNSConf.Records == nil {
		w.DNSConf.Records = map[string]string{}
	}
	w.DNSConf.Records["bwp-esx09"] = a
	if b := w.mazeAddrOf(n); b == a || b == "" {
		t.Fatalf("%s still at %s, which DNS gives bwp-esx09", n, b)
	}
}

// TestMazeNoexecVarTmp: where the hardening binds /var/tmp onto /tmp, the shell shows one directory,
// so a crumb left "in /var/tmp" there is in /tmp, or no one could list it.
func TestMazeNoexecVarTmp(t *testing.T) {
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tmp := 0
	for i := range 60 {
		adv := fmt.Sprintf("adv%d", i)
		for _, n := range append(w.MazeNext(adv, w.DB.Host), w.DB.Host) {
			h := w.MazeLinux(n)
			if h == nil {
				h = w.Host(n).Clone()
			}
			h.NoexecTmp = true
			files, _ := w.MazeLinuxCrumbs(adv, h)
			for p := range files {
				if strings.HasPrefix(p, "/var/tmp/") {
					t.Fatalf("%s on %s: %s", adv, n, p)
				}
				if strings.HasPrefix(p, "/tmp/") {
					tmp++
				}
			}
		}
	}
	if tmp == 0 {
		t.Fatal("no crumb in /tmp: the test reaches no shared host")
	}
}

// TestMazePlace: the status page's map reads the maze's roles once each, and places a generated
// host, in any case or by a themed name, on its role and tier; a named host is no maze host.
func TestMazePlace(t *testing.T) {
	defer salt.Set(nil)
	w, err := Load("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	roles, tiers := map[string]MazeRoleInfo{}, map[int]bool{}
	for _, r := range w.MazeRoles() {
		if _, dup := roles[r.Role]; dup || r.Tier < 1 || r.Tier > 4 {
			t.Fatalf("role %+v twice or out of tiers 1-4", r)
		}
		roles[r.Role], tiers[r.Tier] = r, true
	}
	for _, r := range w.Maze { // the world file's roles; plug-ins add theirs in the core
		if _, ok := roles[r.Role]; !ok {
			t.Errorf("role %s missing", r.Role)
		}
	}
	if len(roles) != len(w.Maze) || !tiers[1] || !tiers[4] || !roles["dc"].DC || !roles["dc"].Windows || roles["git"].Windows {
		t.Fatalf("roles %v", roles)
	}
	next := w.MazeNext("adv", "BWP-WEB01")
	if len(next) == 0 {
		t.Fatal("BWP-WEB01 leads nowhere")
	}
	for _, n := range next {
		k, _, _ := w.mazeKindOf(n)
		for _, name := range []string{strings.ToUpper(n), strings.ToLower(n)} {
			if role, tier, ok := w.MazePlace(name); !ok || role != k.role || tier != k.tier {
				t.Fatalf("%s: %s %d %v, want %s %d", name, role, tier, ok, k.role, k.tier)
			}
		}
	}
	if _, _, ok := w.MazePlace("BWP-WEB01"); ok {
		t.Fatal("a named host placed in the maze")
	}
	salt.Set([]byte("maze-place-0123456789"))
	if w, err = Load("../../personas/brindlewood/world.yaml"); err != nil || len(w.maze.themed) == 0 {
		t.Fatalf("seeded: %v, %d themed", err, len(w.maze.themed))
	}
	for pat, name := range w.maze.themed {
		k, _, _ := w.mazePattern(pat)
		if role, tier, ok := w.MazePlace(name); !ok || role != k.role || tier != k.tier {
			t.Fatalf("themed %s (%s): %s %d %v, want %s", name, pat, role, tier, ok, k.role)
		}
		break
	}
}
