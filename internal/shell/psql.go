package shell

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// PGServer is a PostgreSQL server on a host psql can reach: one login role, its database and tables.
type PGServer struct {
	Banner   string    `json:"banner"`
	Version  string    `json:"version"`
	User     string    `json:"user"`
	Password string    `json:"password"`
	Database string    `json:"database"`
	OSUser   string    `json:"os_user"`
	DataDir  string    `json:"data_dir"`
	Tables   []PGTable `json:"tables,omitempty"`
}

// Keep stores tables a query changed: replaces those it already has by name, adds the rest.
func (pg *PGServer) Keep(ts []PGTable) {
	for _, t := range ts {
		if i := slices.IndexFunc(pg.Tables, func(o PGTable) bool { return o.Name == t.Name }); i >= 0 {
			pg.Tables[i] = t
		} else {
			pg.Tables = append(pg.Tables, t)
		}
	}
}

// PGWrite is a psql script that changed Host's own server.
type PGWrite struct {
	Host string `json:"host"`
	SQL  string `json:"sql"`
}

// PGTable is a table on a PGServer, in the SQL engine's shape.
type PGTable struct {
	Name    string      `json:"name"`
	Columns []string    `json:"columns"`
	Types   []string    `json:"types"`
	Rows    [][]*string `json:"rows"`
	// PKey and PKeyName are the primary key a session's CREATE TABLE gave (sqlengine.Rel's).
	PKey     []string `json:"pkey,omitempty"`
	PKeyName string   `json:"pkey_name,omitempty"`
}

// PGQuery runs SQL on v's server as v.PG.User, with programs running on v; the SQL engine sets it,
// since it imports this package. It returns psql's output and the tables the SQL created.
var PGQuery func(v *Host, sql string, tuplesOnly bool) (Out, []PGTable)

// cmdPsql is psql to a server on a host this one can reach: the password comes from the URI,
// PGPASSWORD or ~/.pgpass, and each -c, -f or stdin script runs there.
func cmdPsql(c *call) int {
	host, port, user, db, pw := c.s.env["PGHOST"], "5432", c.s.env["PGUSER"], c.s.env["PGDATABASE"], ""
	var scripts []string
	tuples, pos, list := false, 0, false
	args := c.args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(short, long string) (string, bool) {
			if a == short || a == long {
				if i+1 < len(args) {
					i++
					return args[i], true
				}
				return "", true
			}
			if strings.HasPrefix(a, long+"=") {
				return a[len(long)+1:], true
			}
			if len(short) == 2 && strings.HasPrefix(a, short) && !strings.HasPrefix(a, "--") {
				return a[2:], true
			}
			return "", false
		}
		if v, ok := val("-h", "--host"); ok {
			host = v
		} else if v, ok := val("-p", "--port"); ok {
			port = v
		} else if v, ok := val("-U", "--username"); ok {
			user = v
		} else if v, ok := val("-d", "--dbname"); ok {
			db = v
		} else if v, ok := val("-c", "--command"); ok {
			scripts = append(scripts, v)
		} else if v, ok := val("-f", "--file"); ok {
			d, err := c.h.read(c.path(v))
			if err != nil {
				fmt.Fprintf(&c.err, "psql: error: %s: %v\n", v, err)
				return 1
			}
			scripts = append(scripts, d)
		} else if a == "-l" || a == "--list" {
			list = true
		} else if a == "-t" || a == "--tuples-only" || a == "-tA" || a == "-At" {
			tuples = true
		} else if a == "-A" || a == "-q" || a == "-X" || a == "-w" || a == "-W" || a == "-wq" || a == "-qX" || a == "--no-psqlrc" || a == "--no-password" {
		} else if strings.HasPrefix(a, "-") {
			return uncov
		} else if strings.HasPrefix(a, "postgres://") || strings.HasPrefix(a, "postgresql://") {
			u, err := url.Parse(a)
			if err != nil {
				fmt.Fprintf(&c.err, "psql: error: invalid URI: %q\n", a)
				return 1
			}
			host, user, db = u.Hostname(), u.User.Username(), strings.TrimPrefix(u.Path, "/")
			pw, _ = u.User.Password()
			if u.Port() != "" {
				port = u.Port()
			}
		} else if pos == 0 {
			db, pos = a, 1
		} else {
			user = a
		}
	}
	if user == "" {
		user = c.h.User
	}
	if list { // psql -l connects to postgres, lists the databases and exits
		scripts = []string{"\\l"}
		db = cmp.Or(db, "postgres")
	}
	if db == "" {
		db = user
	}
	peer := false // the local socket: pg_hba's "local all all peer", so the OS user must be the role
	if host == "" || strings.HasPrefix(host, "/") {
		sock := "psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: "
		switch {
		case c.h.PG == nil:
			c.err.WriteString(sock + "No such file or directory\n\tIs the server running locally and accepting connections on that socket?\n")
			return 2
		case user != c.h.User:
			fmt.Fprintf(&c.err, "%sFATAL:  Peer authentication failed for user \"%s\"\n", sock, user)
			return 2
		case user != c.h.PG.User:
			fmt.Fprintf(&c.err, "%sFATAL:  role \"%s\" does not exist\n", sock, user)
			return 2
		}
		peer, host = true, "localhost"
	}
	r, key, ok := c.h.sshHost(host)
	if l := strings.ToLower(host); c.h.PG != nil && (l == "localhost" || strings.HasPrefix(l, "127.") || l == "::1" || l == strings.ToLower(c.h.Hostname) || l == c.h.Addr) {
		r, key, ok = c.h, strings.ToLower(c.h.Hostname), true // this host's own server
	}
	if !ok || r.PG == nil || port != "5432" || PGQuery == nil {
		c.s.out.Targets = append(c.s.out.Targets, host+":"+port)
		closed := false // a world host with nothing on the port refuses, as nc finds it (connect.go)
		if n, err := strconv.Atoi(port); err == nil && !ok {
			if addrs, _, _, res := c.h.lookup(host); res == resOK {
				open, known := c.h.portOpen(addrs[0], n)
				closed = known && !open
			}
		}
		switch {
		case !ok && !closed && c.h.Egress == "dns":
			fmt.Fprintf(&c.err, "psql: error: could not translate host name \"%s\" to address: Name or service not known\n", host)
		case !ok && !closed && c.h.Egress == "timeout":
			c.s.out.Sleep += 130
			fmt.Fprintf(&c.err, "psql: error: connection to server at \"%s\", port %s failed: Connection timed out\n\tIs the server running on that host and accepting TCP/IP connections?\n", host, port)
		default:
			fmt.Fprintf(&c.err, "psql: error: connection to server at \"%s\", port %s failed: Connection refused\n\tIs the server running on that host and accepting TCP/IP connections?\n", host, port)
		}
		return 2
	}
	addr := r.Addr
	if l := strings.ToLower(host); l == "localhost" || strings.HasPrefix(l, "127.") {
		addr = "127.0.0.1"
	}
	at := fmt.Sprintf("psql: error: connection to server at \"%s\" (%s), port %s failed: ", host, addr, port)
	if peer {
		pw = r.PG.Password
	}
	if pw == "" {
		pw = c.s.env["PGPASSWORD"]
	}
	if pw == "" {
		pw = pgpass(c, host, port, db, user)
	}
	if pw == "" {
		c.err.WriteString(at + "fe_sendauth: no password supplied\n")
		return 2
	}
	if !peer {
		c.cloud("postgres", "", user+"@"+key, pw, 1) // the core logs it in cred_tried
	}
	if user != r.PG.User || pw != r.PG.Password {
		fmt.Fprintf(&c.err, "%sFATAL:  password authentication failed for user \"%s\"\n", at, user)
		return 2
	}
	if db != r.PG.Database && db != "postgres" && db != "template1" {
		fmt.Fprintf(&c.err, "%sFATAL:  database \"%s\" does not exist\n", at, db)
		return 2
	}
	if len(scripts) == 0 {
		scripts = []string{c.in} // psql reads SQL from stdin when it is not a terminal
	}
	v := r.Clone()
	v.User, v.Cwd, v.Egress, v.Quota, v.SSHHosts, v.sshDepth = r.PG.OSUser, r.PG.DataDir, c.h.Egress, c.h.Quota, c.h.SSHHosts, c.h.sshDepth+1
	all, code := Out{}, 0
	for _, sql := range scripts {
		o, made := PGQuery(v, sql, tuples)
		c.out.WriteString(o.Stdout)
		c.err.WriteString(o.Stderr)
		if o.Exit != 0 {
			code = 1
		}
		r.PG.Keep(made) // what one psql call changed, seen by the next in this run
		if up := strings.ToUpper(sql); r == c.h && len(made) > 0 && o.Exit == 0 && !strings.Contains(up, "PROGRAM") && !strings.Contains(up, "PG_SLEEP") {
			c.s.out.PGWrites = append(c.s.out.PGWrites, PGWrite{r.Hostname, sql}) // replayed by the core into the session's database; programs and sleeps are not run twice
		}
		all.Remote, all.Reached = mergeRemote(all.Remote, o.Remote), append(all.Reached, o.Reached...)
		all.Targets, all.Cloud, all.Sleep = append(all.Targets, o.Targets...), append(all.Cloud, o.Cloud...), all.Sleep+o.Sleep
	}
	c.sshKeep(key, v, &all)
	return code
}

// pgpass is the password ~/.pgpass gives for this connection: host:port:db:user:password, * matching any.
func pgpass(c *call, host, port, db, user string) string {
	d, err := c.h.read(c.h.home(c.h.User) + "/.pgpass")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(d, "\n") {
		f := strings.SplitN(line, ":", 5)
		if len(f) < 5 || strings.HasPrefix(line, "#") {
			continue
		}
		match := func(p, v string) bool { return p == "*" || strings.EqualFold(p, v) }
		if match(f[0], host) && match(f[1], port) && match(f[2], db) && match(f[3], user) {
			return f[4]
		}
	}
	return ""
}

func mergeRemote(to, from map[string]map[string]Change) map[string]map[string]Change {
	for k, ch := range from {
		if to == nil {
			to = map[string]map[string]Change{}
		}
		if to[k] == nil {
			to[k] = map[string]Change{}
		}
		for p, v := range ch {
			to[k][p] = v
		}
	}
	return to
}
