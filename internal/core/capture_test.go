package core

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/world"
)

// captureSSH is the recon an intruder runs on a Linux host they have just logged on to. Real-world
// controls for the judge runs are written against the same list.
var captureSSH = []string{"id", "hostname -f", "uname -a", "cat /etc/os-release | head -4", "uptime", "w", "last -n 10",
	"free -h", "df -h", "ip -4 addr", "ip route", "cat /etc/hosts", "tail -3 /etc/resolv.conf", "ps aux", "ss -tlnp",
	"sudo -n -l", "ls -la ~", "cat ~/.bash_history", "ls -la /opt /srv /var/backups", "find /opt /srv /etc/cron.d -maxdepth 3 -type f",
	"crontab -l", "tail -n 25 /var/log/syslog", "tail -n 25 /var/log/auth.log"}

// capture is what an attacker sees of one deployment, as raw HTTP and an interactive ssh session:
// a crawl of the site from its home page, a missing page, a quote in the lookup form, the backups
// folder and the staff login; then the recon above on the database host, and every small file under
// /opt, /srv and /etc/cron.d.
func capture(t *testing.T, seed string) string {
	salt.Set([]byte(seed))
	defer salt.Set(nil)
	// the client's pace: a crawler's round trips over the internet, a bot's typing in the shell
	pf := fnv.New64a()
	pf.Write([]byte("pace" + seed))
	pace := rand.New(rand.NewPCG(pf.Sum64(), 9))
	world.PublicTLD = "co.uk" // as an operator who registered the name would run it
	defer func() { world.PublicTLD = "" }()
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool, s.NoDelay = pool, true
	ln, err := net.Listen("tcp", "127.0.0.1:0") // served as a deployment serves it: IIS's request and header handling
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeIIS(ln, &http.Server{Handler: s, ConnState: s.ConnState}, nil)
	host := "www." + p.world.Domain
	var b strings.Builder
	get := func(u string) (string, *http.Response) {
		time.Sleep(time.Duration(120+pace.IntN(330)) * time.Millisecond)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", u, host)
		raw, _ := io.ReadAll(c)
		head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(raw))), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		shown := string(body)
		if len(body) > 8192 { // as the judge's format: long bodies keep their first 4 KB
			shown = fmt.Sprintf("%s\n[... body truncated: %d bytes in all ...]", body[:4096], len(body))
		}
		fmt.Fprintf(&b, "\n> GET %s HTTP/1.1\n> Host: %s\n%s\n\n%s\n", u, host, strings.ReplaceAll(head, "\r\n", "\n"), shown)
		return string(body), resp
	}
	b.WriteString("### HTTP (https://" + host + ")\n")
	seen, todo := map[string]bool{}, []string{"/"}
	for len(todo) > 0 && len(seen) < 25 {
		u := todo[0]
		todo = todo[1:]
		if seen[u] {
			continue
		}
		seen[u] = true
		body, resp := get(u)
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			continue
		}
		for _, m := range reRef.FindAllStringSubmatch(body, -1) {
			l := m[1]
			if l == "" || strings.Contains(l, ":") || strings.HasPrefix(l, "//") {
				continue
			}
			if !strings.HasPrefix(l, "/") {
				l = path.Join(path.Dir(u), l)
			}
			todo = append(todo, path.Clean(l))
		}
	}
	probe := func(u string) { // each probe once, though several plug-ins share a path
		if !seen[u] {
			seen[u] = true
			get(u)
		}
	}
	probe("/wp-login.php")
	for _, pl := range p.plugins {
		for _, m := range pl.Modules {
			if m.Respond.Kind == "sql" {
				probe(m.Match.Path + "?" + m.Respond.Param + "=%27")
			}
		}
	}
	probe(p.Vars["admin_login"])
	for _, pl := range p.plugins { // the backups folder, as a wordlist finds it
		for _, m := range pl.Modules {
			if strings.HasSuffix(m.Match.Path, p.Vars["backup_file"]) {
				probe(path.Dir(m.Match.Path) + "/")
			}
		}
	}

	a, _ := s.T.Resolve(nil, "ua:Mozilla/5.0|127.0.0.1")
	db := p.world.DB.Host
	scanners(s, strings.ToLower(db), seed)
	v := s.hostView(a, db)
	users := slices.Sorted(func(yield func(string) bool) {
		for u := range v.SSHLogin {
			if !yield(u) {
				return
			}
		}
	})
	if len(users) == 0 {
		t.Fatalf("%s has no ssh login", db)
	}
	v.User = users[0]
	// the attacker reaches the VM's public address (a UK-region cloud prefix), not v.Addr behind the NAT
	f := fnv.New64a()
	f.Write([]byte("pub" + seed))
	r := rand.New(rand.NewPCG(f.Sum64(), 3))
	pub := fmt.Sprintf("%s.%d.%d", []string{"51.140", "51.104", "51.132", "20.108", "20.26", "20.90", "4.234", "172.166"}[r.IntN(8)], r.IntN(256), 1+r.IntN(254))
	fmt.Fprintf(&b, "\n### SSH %s@%s (%s)\n", v.User, v.Hostname, pub)
	var sess *shell.Session
	run := func(cmd string) string {
		time.Sleep(time.Duration(250+pace.IntN(700)) * time.Millisecond)
		r := shell.Exec(shell.ExecRequest{Host: v, Line: cmd, Sess: sess})
		sess = &r.Sess
		fmt.Fprintf(&b, "%s@%s:~$ %s\n%s%s", v.User, v.Hostname, cmd, r.Stdout, r.Stderr)
		return r.Stdout
	}
	sess = &shell.Session{Cwd: sshHome(v, v.User), From: "91.92.243.17", Port: 51514, Since: time.Now().Add(-70 * time.Second).Unix()}
	var found string
	for _, c := range captureSSH {
		if out := run(c); strings.HasPrefix(c, "find ") {
			found = out
		}
	}
	n := 0
	for _, f := range strings.Fields(found) {
		if n < 12 && v.Files[f] != "" && len(v.Files[f]) < 8192 {
			run("cat " + f)
			n++
		}
	}
	return b.String()
}

// LABREA_CAPTURE_DIR=dir LABREA_CAPTURE_SEEDS=a,b,... writes one capture per seed, named by the seed.
func TestCapture(t *testing.T) {
	dir, seeds := os.Getenv("LABREA_CAPTURE_DIR"), os.Getenv("LABREA_CAPTURE_SEEDS")
	if dir == "" || seeds == "" {
		t.Skip("set LABREA_CAPTURE_DIR and LABREA_CAPTURE_SEEDS")
	}
	os.MkdirAll(dir, 0o755)
	for _, seed := range strings.Split(seeds, ",") {
		os.WriteFile(filepath.Join(dir, seed+".txt"), []byte(capture(t, seed)), 0o644)
	}
}

// scanners stands in for the internet's ssh noise a deployed listener has received over the past
// week (a deployment logs the real thing): bots on the hosting, bulletproof and broadband networks
// known for it trying root and common names, most once, some for hours, a few back every day; and
// research scanners (Censys, Shodan, Xpanse) that only take the banner. Test data only.
func scanners(s *Server, host, seed string) {
	f := fnv.New64a()
	f.Write([]byte(seed))
	r := rand.New(rand.NewPCG(f.Sum64(), 7))
	names := []string{"root", "root", "root", "root", "root", "admin", "admin", "ubuntu", "user", "test", "oracle", "postgres", "git", "ftpuser",
		"guest", "deploy", "debian", "pi", "support", "steam", "es", "hadoop", "jenkins", "sol", "solana", "validator", "ubnt", "user1", "test1",
		"dev", "server", "mysql", "tomcat", "nagios", "devops", "ansible", "docker", "odoo", "administrator", "centos", "minecraft", "elastic",
		"backup", "www", "web", "student", "demo", "kafka", "redis", "zabbix", "gitlab", "testuser", "sammy", "ftp", "bitcoin", "node", "admin1"}
	bots := []string{"218.92.0", "218.92.0", "61.177.172", "61.177.172", "222.186", "49.88.112", "112.85.42", "183.81.169", // Chinanet, Unicom
		"45.148.10", "45.148.10", "80.94.95", "80.94.92", "141.98.11", "141.98.10", "193.32.162", "92.255.85", "2.57.122", "2.57.122",
		"194.169.175", "185.224.128", "45.135.232", "185.156.73", // bulletproof hosting
		"159.89", "167.99", "64.227", "138.68", "165.227", "178.128", "157.245", "134.209", "95.216", "65.108", "135.181", "51.68",
		"51.75", "146.59", "161.97", "207.180", "43.153", "43.156", "43.134", "119.28", "106.75", // VPS and cloud
		"14.225", "113.161", "59.36", "177.69", "187.95", "103.152.118"} // broadband
	research := []string{"167.94.138", "167.94.145", "167.94.146", "162.142.125", "206.168.34", "71.6.146", "66.240.205", "184.105.139", "198.235.24", "205.210.31"}
	ip := func(nets []string) string {
		n := nets[r.IntN(len(nets))]
		if strings.Count(n, ".") == 1 {
			n += fmt.Sprintf(".%d", r.IntN(256))
		}
		return fmt.Sprintf("%s.%d", n, 1+r.IntN(254))
	}
	regulars := []string{ip(bots), ip(bots), ip(bots), ip(bots)} // the ones that come back day after day
	var busy []string                                            // scanners working through a list for a while
	for t := time.Now().Add(-7 * 24 * time.Hour); t.Before(time.Now().Add(-3 * time.Minute)); t = t.Add(time.Duration(r.ExpFloat64()*70) * time.Second) {
		port := 32768 + r.IntN(28232)
		if r.IntN(25) == 0 {
			s.tried(host, shell.AuthTry{At: t.Unix(), IP: ip(research), Port: port})
			continue
		}
		from := ip(bots)
		switch k := r.IntN(20); {
		case k < 3:
			from = regulars[r.IntN(len(regulars))]
		case k < 14 && len(busy) > 0:
			from = busy[r.IntN(len(busy))]
		case k < 17:
			busy = append(busy, from)
			if len(busy) > 4 {
				busy = busy[1:]
			}
		}
		user := names[r.IntN(len(names))]
		for i, n := 0, 1+r.IntN(3); i < n; i++ {
			s.tried(host, shell.AuthTry{At: t.Add(time.Duration(i*3) * time.Second).Unix(), IP: from, Port: port, User: user})
		}
	}
}
