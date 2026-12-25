package shell

import (
	"strings"
	"testing"
)

// connectHost is testHost with a peer, bwp-app01, whose chosen set is known: it kept 8080, the
// seed dropped 6379 (no socket), and it added an extra on 9100. The web host, bwp-web01, has no
// entry in Ports: connects to it answer as the egress profile (timeout) says.
func connectHost(t *testing.T) *Host {
	t.Helper()
	h := &Host{Hostname: "bwp-db01", Addr: "10.20.3.15",
		Users:  []User{{Name: "postgres", UID: 112, GID: 121, Home: "/var/lib/postgresql", Shell: "/bin/bash"}},
		Groups: []Group{{Name: "postgres", GID: 121}},
		Procs:  []Proc{{PID: 812, PPID: 1, User: "postgres", Cmd: "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main"}},
		Listen: []Sock{{Proto: "tcp", Local: "0.0.0.0:5432", PID: 812, Prog: "postgres"}, {Proto: "tcp", Local: "127.0.0.1:6432", PID: 812, Prog: "postgres"}},
		Peers:  map[string]string{"bwp-web01": "10.20.2.11", "bwp-app01": "10.20.2.21"}, Domains: []string{"corp.brindlewoodpay.example"}, Resolvers: []string{"10.20.1.10"}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd, h.Egress, h.Quota = "postgres", "/var/lib/postgresql", "timeout", 1<<20
	h.Ports = map[string][]int{"10.20.2.21": {22, 8080, 9100}}
	return h.Clone()
}

// Connects from a shell to a world host agree with its chosen set: a kept service's port and an
// extra's port open, a dropped service's port is refused at once (no timeout), as is any other port
// of that host. This host's own ports answer from its sockets, loopback ones from itself only.
func TestConnectChosenSet(t *testing.T) {
	cases := []struct {
		cmd, out, err string
		exit          int
	}{
		{"nc -zv bwp-app01 8080", "", "=Connection to bwp-app01 (10.20.2.21) 8080 port [tcp/*] succeeded!\n", 0},     // kept
		{"nc -zv 10.20.2.21 9100", "", "=Connection to 10.20.2.21 9100 port [tcp/*] succeeded!\n", 0},                // extra
		{"nc -zv 10.20.2.21 6379", "", "=nc: connect to 10.20.2.21 port 6379 (tcp) failed: Connection refused\n", 1}, // dropped
		{"nc -z 10.20.2.21 6379", "", "=", 1},
		{"nc -zv bwp-app01 20-23 2>&1", "=nc: connect to bwp-app01 port 20 (tcp) failed: Connection refused\nnc: connect to bwp-app01 port 21 (tcp) failed: Connection refused\nConnection to bwp-app01 (10.20.2.21) 22 port [tcp/ssh] succeeded!\nnc: connect to bwp-app01 port 23 (tcp) failed: Connection refused\n", "", 0},
		{"nc -zv 10.20.2.21 1-65535 2>&1 | grep succeeded | wc -l", "=3\n", "", 0},
		{"nc -zvn 10.20.2.21 9000 9100", "", "nc: connect to 10.20.2.21 port 9000 (tcp) failed: Connection refused\nConnection to 10.20.2.21 9100 port [tcp/*] succeeded!\n", 0},
		{"nc -zv 10.20.2.11 8080", "", "Connection timed out", 1}, // not in Ports: the egress profile
		{"bash -c 'echo hi > /dev/tcp/10.20.2.21/8080' && echo open", "=open\n", "=", 0},
		{"bash -c 'cat < /dev/tcp/bwp-app01/9100'; echo $?", "=0\n", "=", 0},
		{"bash -c 'echo hi > /dev/tcp/10.20.2.21/6379'", "", "=bash: connect: Connection refused\nbash: line 1: /dev/tcp/10.20.2.21/6379: Connection refused\n", 1},
		{"bash -c 'echo hi > /dev/tcp/10.20.2.11/80'", "", "Connection timed out", 1},
		{"telnet bwp-app01 8080", "=Trying 10.20.2.21...\nConnected to bwp-app01.\nEscape character is '^]'.\n", "=Connection closed by foreign host.\n", 1},
		{"telnet 10.20.2.21 6379", "", "Connection refused", 1},
		{"curl http://bwp-app01:9100/metrics", "", "=curl: (52) Empty reply from server\n", 52},
		{"curl -s http://10.20.2.21:6379/", "", "=", 7},
		{"curl http://10.20.2.21:6379/", "", "(7) Failed to connect to 10.20.2.21 port 6379 after 2 ms: Connection refused", 7},
		{"wget -q -O- http://10.20.2.21:8080/", "", "=", 4},
		{"ssh -p 8080 10.20.2.21", "", "=kex_exchange_identification: Connection closed by remote host\nConnection closed by 10.20.2.21 port 8080\n", 255},
		{"ssh -p 6379 10.20.2.21", "", "=ssh: connect to host 10.20.2.21 port 6379: Connection refused\n", 255},
		{"psql -h 10.20.2.21 -U app", "", "port 5432 failed: Connection refused", 2},
		{"nc -zv 127.0.0.1 5432", "", "succeeded!", 0}, // its own server, on every address
		{"nc -zv 127.0.0.1 6432", "", "succeeded!", 0}, // its own, loopback only
		{"nc -zv 10.20.3.15 6432", "", "refused", 1},   // ... which its own address does not reach
		{"nc -zv 10.20.3.15 22", "", "succeeded!", 0},  // sshd
		{"nc -zv localhost 3306", "", "refused", 1},    // nothing there
	}
	for _, tc := range cases {
		h := connectHost(t)
		o := Run(h, tc.cmd, "")
		check := func(what, got, want string) {
			if eq, ok := strings.CutPrefix(want, "="); ok && got != eq || !ok && !strings.Contains(got, want) {
				t.Errorf("%s: %s %q, want %q", tc.cmd, what, got, want)
			}
		}
		check("stdout", o.Stdout, tc.out)
		check("stderr", o.Stderr, tc.err)
		if o.Exit != tc.exit {
			t.Errorf("%s: exit %d, want %d", tc.cmd, o.Exit, tc.exit)
		}
		if refused := strings.Contains(o.Stderr, "refused") || tc.exit == 0; refused && o.Sleep >= 130 {
			t.Errorf("%s: waited %v s for a host that answers at once", tc.cmd, o.Sleep)
		}
	}
}
