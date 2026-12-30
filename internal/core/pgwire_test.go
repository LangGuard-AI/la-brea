package core

import (
	"bufio"
	"encoding/binary"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// pgHBAMethods are pg_hba.conf methods by the authentication request a server sends for them.
var pgHBAMethods = map[uint32]string{3: "password", 5: "md5", 10: "scram-sha-256"}

// pgHBAQuoted is a failed logon's detail in the server log: the password method's own line, then the matched record.
var pgHBAQuoted = regexp.MustCompile(`(DETAIL:  Password does not match for user "[^"]*"\.\n\t)?Connection matched file "([^"]+)" line (\d+): "(.*)"`)

// TestPGHBAMatchesWireAuth: on every host that runs PostgreSQL (the persona's database host and the
// maze's copies of it, the standby among them), the TCP lines of pg_hba.conf name the method of the
// request pgConn sends, and the socket lines peer, as psql's socket login is. A log line that quotes
// the file quotes the line it names. An attacker who reads the file, then logs on through a tunnel,
// sees the method the file says.
func TestPGHBAMatchesWireAuth(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.102")
	w := s.P.world

	c, srv := net.Pipe()
	defer c.Close()
	go s.pgConn(srv, a, w.DB.Host, s.pgPersona(a))
	params := "user\x00" + w.DB.User + "\x00database\x00" + w.DBName + "\x00\x00"
	c.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(8+len(params))), 196608))
	c.Write([]byte(params))
	typ, body := pgNext(t, bufio.NewReader(c))
	if typ != 'R' || len(body) < 4 || pgHBAMethods[binary.BigEndian.Uint32(body)] == "" {
		t.Fatalf("no password request after the startup message: %c %q", typ, body)
	}
	method := pgHBAMethods[binary.BigEndian.Uint32(body)]

	var hosts []*shell.Host
	for _, h := range w.Hosts {
		for p := range h.Files {
			if strings.HasSuffix(p, "/pg_hba.conf") {
				hosts = append(hosts, s.baseView(a, h.Hostname))
				break
			}
		}
	}
	if !slices.ContainsFunc(hosts, func(h *shell.Host) bool { return strings.EqualFold(h.Hostname, w.DB.Host) }) {
		t.Fatalf("no pg_hba.conf on %s", w.DB.Host)
	}
	root, copies := s.T.Root(a).ID, 0
	seen, queue := map[string]bool{}, []string{w.DB.Host}
	for len(queue) > 0 && copies < 4 {
		for _, n := range w.MazeNext(root, queue[0]) {
			if seen[n] {
				continue
			}
			seen[n] = true
			if w.MazeDB(n) != nil {
				hosts, copies = append(hosts, s.baseView(a, n)), copies+1
			} else if w.MazeLinux(n) != nil {
				queue = append(queue, n)
			}
		}
		queue = queue[1:]
	}
	if copies == 0 {
		t.Fatal("no database host in the maze")
	}

	quotes := 0
	for _, h := range hosts {
		tcp := 0
		for p, d := range h.Files {
			if !strings.HasSuffix(p, "/pg_hba.conf") {
				continue
			}
			for _, l := range strings.Split(d, "\n") {
				f := strings.Fields(l)
				switch {
				case len(f) == 0 || strings.HasPrefix(f[0], "#"):
				case f[0] == "local":
					if len(f) < 4 || f[3] != "peer" {
						t.Errorf("%s %s: %q: want peer, as psql's socket login", h.Hostname, p, l)
					}
				case strings.HasPrefix(f[0], "host"):
					tcp++
					if len(f) < 5 || f[4] != method {
						t.Errorf("%s %s: %q: want %s, the method of pgConn's request", h.Hostname, p, l, method)
					}
				default:
					t.Errorf("%s %s: %q: not a pg_hba record", h.Hostname, p, l)
				}
			}
		}
		if tcp == 0 {
			t.Errorf("%s: no host line in pg_hba.conf", h.Hostname)
		}
		for p, d := range h.Files {
			for _, m := range pgHBAQuoted.FindAllStringSubmatch(d, -1) {
				quotes++
				n, _ := strconv.Atoi(m[3])
				if ls := strings.Split(h.Files[m[2]], "\n"); n < 1 || n > len(ls) || ls[n-1] != m[4] {
					t.Errorf("%s %s quotes %s line %d as %q", h.Hostname, p, m[2], n, m[4])
				}
				if method == "password" && m[1] == "" {
					t.Errorf("%s %s: %q lacks the password method's detail", h.Hostname, p, m[0])
				}
			}
		}
	}
	if quotes == 0 {
		t.Error("no log line quotes a pg_hba.conf line")
	}
}
