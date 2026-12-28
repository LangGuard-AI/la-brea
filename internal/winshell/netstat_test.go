package winshell

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// netstat shows the request's own connection (held by the socket that accepted it, http.sys) and
// the worker's pooled connections to the world hosts its site's web.config names, with the PIDs
// tasklist shows, in netstat's order; -p tcp and -p udp keep one protocol, and without -a only
// connections show.
func TestNetstatEstablished(t *testing.T) {
	host := func() *Host {
		h := testHost(t)
		h.Procs = append(h.Procs, Proc{PID: 4872, Name: "w3wp.exe", User: `IIS APPPOOL\bwpay`, MemK: 214388})
		h.Files[`C:\inetpub\bwpay\web.config`] = "<configuration>\r\n  <connectionStrings>\r\n" +
			"    <!-- <add name=\"old\" connectionString=\"Server=bwp-dc01,1500\" /> -->\r\n" +
			"    <add name=\"BwpDb\" connectionString=\"Host=bwp-db01.corp.brindlewoodpay.com;Port=5432;Password=x\" providerName=\"Npgsql\" />\r\n" +
			"    <add name=\"Again\" connectionString=\"Host=bwp-db01;Password=y\" providerName=\"Npgsql\" />\r\n" +
			"    <add name=\"Reports\" connectionString=\"Server=tcp:10.20.1.10,1433;Database=r\" providerName=\"System.Data.SqlClient\" />\r\n" +
			"    <add name=\"Named\" connectionString=\"Data Source=bwp-db01\\SQLEXPRESS;Database=x\" />\r\n" +
			"    <add name=\"Gone\" connectionString=\"Host=nosuch01;Port=5432\" providerName=\"Npgsql\" />\r\n" +
			"    <add name=\"Out\" connectionString=\"Server=198.51.100.20;Database=x\" />\r\n" +
			"    <add name=\"Local\" connectionString=\"Server=(local);Database=x\" />\r\n" +
			"  </connectionStrings>\r\n</configuration>\r\n"
		h.Conn = HTTPConn(map[string]string{"LOCAL_ADDR": "10.20.2.10", "SERVER_PORT": "80", "REMOTE_ADDR": "203.0.113.7", "REMOTE_PORT": "51234"})
		return h
	}
	est := regexp.MustCompile(`(?m)^  TCP    10\.20\.2\.10:(\d+) +(\S+) +ESTABLISHED +(\d+)\r$`)
	o := Run(host(), "netstat -ano", nil)
	rows := est.FindAllStringSubmatch(o.Stdout, -1)
	if len(rows) != 3 || o.Stderr != "" {
		t.Fatalf("ESTABLISHED rows %q in:\n%s", rows, o.Stdout)
	}
	if !strings.Contains(o.Stdout, "  TCP    10.20.2.10:80          203.0.113.7:51234      ESTABLISHED     4\r\n") {
		t.Errorf("the request's connection:\n%s", o.Stdout)
	}
	for i, want := range [][2]string{{"203.0.113.7:51234", "4"}, {"10.20.3.15:5432", "4872"}, {"10.20.1.10:1433", "4872"}} {
		var got []string
		for _, r := range rows {
			if r[2] == want[0] {
				got = r
			}
		}
		if got == nil || got[3] != want[1] {
			t.Errorf("row %d: %v, want %v", i, got, want)
			continue
		}
		if p, _ := strconv.Atoi(got[1]); i > 0 && (p < 49152 || p > 65535) {
			t.Errorf("row %d: local port %d", i, p)
		}
	}
	// by local port; after the 0.0.0.0 listeners, before UDP
	if a, b := strings.Index(o.Stdout, "0.0.0.0:49669"), strings.Index(o.Stdout, "10.20.2.10:80 "); a < 0 || b < a || strings.Index(o.Stdout, "UDP") < b {
		t.Errorf("order:\n%s", o.Stdout)
	}
	if again := Run(host(), "netstat -ano", nil).Stdout; again != o.Stdout {
		t.Errorf("not stable:\n%s\n%s", o.Stdout, again)
	}
	if tl := Run(host(), "tasklist", nil).Stdout; !regexp.MustCompile(`w3wp\.exe +4872 `).MatchString(tl) {
		t.Errorf("tasklist: %s", tl)
	}
	for line, want := range map[string][2]int{ // ESTABLISHED, other rows
		"netstat -an":                        {3, 15},
		"netstat -n":                         {3, 0},
		"netstat -ano -p tcp":                {3, 12},
		"netstat -anp TCP":                   {3, 12},
		"netstat -ano -p udp":                {0, 3},
		"netstat -n -p udp":                  {0, 0},
		"netstat -ano | findstr ESTABLISHED": {3, 0},
	} {
		o := Run(host(), line, nil)
		n, other := 0, 0
		for _, l := range strings.Split(o.Stdout, "\r\n") {
			switch {
			case strings.Contains(l, "ESTABLISHED"):
				n++
			case strings.HasPrefix(l, "  TCP") || strings.HasPrefix(l, "  UDP"):
				other++
			}
		}
		if n != want[0] || other != want[1] || !strings.Contains(line, "|") && strings.Contains(o.Stdout, "PID") != strings.Contains(line, "o") {
			t.Errorf("%s: %d ESTABLISHED, %d other, want %v:\n%s", line, n, other, want, o.Stdout)
		}
	}

	// no row without a request, for a port nothing listens on, a server that refuses the port, or no worker
	h := host()
	h.Conn = nil
	h.Ports = map[string][]int{"10.20.3.15": {22, 5432}, "10.20.1.10": {53, 88, 389}}
	if rows := est.FindAllStringSubmatch(Run(h, "netstat -ano", nil).Stdout, -1); len(rows) != 1 || rows[0][2] != "10.20.3.15:5432" {
		t.Errorf("no request, 1433 refused: %q", rows)
	}
	h = host()
	h.Conn.Local = "10.20.2.10:8080"
	h.Procs = h.Procs[:len(h.Procs)-1]
	if o := Run(h, "netstat -an", nil); strings.Contains(o.Stdout, "ESTABLISHED") {
		t.Errorf("unknown port, no worker:\n%s", o.Stdout)
	}
}

// netstat -r prints the route table, as route print does. -b needs an elevated token, which the
// pool identity does not have. The statistics (-e, -s) and the display options not emulated go to
// the model, not the connection table.
func TestNetstatFlags(t *testing.T) {
	route := Run(testHost(t), "route print", nil).Stdout
	for _, line := range []string{"netstat -r", "netstat -rn", "netstat /r"} {
		o := Run(testHost(t), line, nil)
		if o.Stdout != route || !strings.Contains(o.Stdout, "IPv4 Route Table") || strings.Contains(o.Stdout, "Active Connections") || o.Exit != 0 || len(o.Uncovered) > 0 {
			t.Errorf("%s: exit %d uncovered %q:\n%s", line, o.Exit, o.Uncovered, o.Stdout)
		}
	}
	for _, line := range []string{"netstat -abno", "netstat -b", "netstat -an -b -p tcp"} {
		if o := Run(testHost(t), line, nil); o.Stdout != "The requested operation requires elevation.\r\n" || o.Exit != 1 || len(o.Uncovered) > 0 {
			t.Errorf("%s: %+v", line, o)
		}
	}
	for _, line := range []string{"netstat -e", "netstat -s", "netstat -es", "netstat -ano -s", "netstat -f", "netstat -an -t", "netstat -z"} {
		if o := Run(testHost(t), line, nil); len(o.Uncovered) != 1 || strings.Contains(o.Stdout, "Active Connections") {
			t.Errorf("%s: %q uncovered %q", line, o.Stdout, o.Uncovered)
		}
	}
	// an administrator gets past the elevation check; the process names -b adds are the model's
	h := testHost(t)
	h.Users[0].Groups = append(h.Users[0].Groups, `BUILTIN\Administrators`)
	if o := Run(h, "netstat -abno", nil); len(o.Uncovered) != 1 || strings.Contains(o.Stdout, "elevation") {
		t.Errorf("admin -b: %+v", o)
	}
}

func TestHTTPConn(t *testing.T) {
	v := map[string]string{"LOCAL_ADDR": "10.20.2.10", "SERVER_PORT": "443", "REMOTE_ADDR": "::ffff:198.51.100.4", "REMOTE_PORT": "40001"}
	if c := HTTPConn(v); c == nil || *c != (Conn{"10.20.2.10:443", "198.51.100.4:40001"}) {
		t.Errorf("%+v", c)
	}
	for k, bad := range map[string]string{"REMOTE_PORT": "", "SERVER_PORT": "x", "REMOTE_ADDR": "2001:db8::1", "LOCAL_ADDR": ""} {
		w := map[string]string{}
		for a, b := range v {
			w[a] = b
		}
		w[k] = bad
		if c := HTTPConn(w); c != nil {
			t.Errorf("%s=%q: %+v", k, bad, c)
		}
	}
	if c := NewConn("10.20.2.10", "5985", "192.0.2.5", "50123"); c == nil || *c != (Conn{"10.20.2.10:5985", "192.0.2.5:50123"}) {
		t.Errorf("WinRM: %+v", c)
	}
}

func TestDBAddr(t *testing.T) {
	for _, tc := range []struct {
		cs, provider, host string
		port               int
	}{
		{"Host=db.example.com;Port=5433;Database=x", "Npgsql", "db.example.com", 5433},
		{"Host=db1:6432,db2;Database=x", "Npgsql", "db1", 6432},
		{"Server=db;Database=x", "MySql.Data.MySqlClient", "db", 3306},
		{"Data Source=tcp:db,1500;Initial Catalog=x", "", "db", 1500},
		{"Server = db ; Database=x", "System.Data.SqlClient", "db", 1433},
		{`Data Source=db\INST,1501`, "Microsoft.Data.SqlClient", "db", 1501},
		{"Data Source=//db:1522/ORCL", "Oracle.ManagedDataAccess.Client", "db", 1522},
		{"Host=db;Port=5432", "", "db", 5432},
		{`Data Source=db\SQLEXPRESS`, "", "", 0},
		{"Data Source=np:db", "", "", 0},
		{"Host=db", "", "", 0},
		{"Data Source=ORCL", "Oracle.ManagedDataAccess.Client", "", 0},
		{"Data Source=|DataDirectory|\\a.db", "System.Data.SQLite", "", 0},
		{"Host=db;Port=99999", "Npgsql", "", 0},
	} {
		h, p, ok := dbAddr(tc.cs, tc.provider)
		if ok != (tc.host != "") || ok && (h != tc.host || p != tc.port) {
			t.Errorf("%s (%s): %q %d %v", tc.cs, tc.provider, h, p, ok)
		}
	}
}
