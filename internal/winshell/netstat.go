package winshell

import (
	"cmp"
	"fmt"
	"html"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The TCP connections netstat shows ESTABLISHED: the connection the shell came in on (a web
// shell's or injected code's HTTP request, a WinRM or SMB session), held by the process of the
// socket that accepted it (the System process, PID 4, for http.sys and SMB), and each IIS
// worker's pooled connection to the database its site's web.config names. Nothing else: a
// connection the world does not give is not invented.

// Conn is the connection the shell this run answers came in on.
type Conn struct {
	Local  string `json:"local"`  // address:port on this host
	Remote string `json:"remote"` // the client's address:port
}

// HTTPConn is the connection IIS's server variables describe: LOCAL_ADDR:SERVER_PORT to
// REMOTE_ADDR:REMOTE_PORT. Nil when one is missing or not IPv4.
func HTTPConn(vars map[string]string) *Conn {
	return NewConn(vars["LOCAL_ADDR"], vars["SERVER_PORT"], vars["REMOTE_ADDR"], vars["REMOTE_PORT"])
}

// NewConn is the connection from addr:port (the client) to localAddr:localPort (this host). Nil
// when one is missing or not IPv4.
func NewConn(localAddr, localPort, addr, port string) *Conn {
	local, err1 := netip.ParseAddr(localAddr)
	remote, err2 := netip.ParseAddr(addr)
	lp, err3 := strconv.ParseUint(localPort, 10, 16)
	rp, err4 := strconv.ParseUint(port, 10, 16)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || lp == 0 || rp == 0 {
		return nil
	}
	local, remote = local.Unmap(), remote.Unmap()
	if !local.Is4() || !remote.Is4() {
		return nil // shortcut: an IPv6 client gets no row; netstat would list it under [::]
	}
	return &Conn{netip.AddrPortFrom(local, uint16(lp)).String(), netip.AddrPortFrom(remote, uint16(rp)).String()}
}

// nsRow is one line of netstat's table.
type nsRow struct {
	proto, local, foreign, state string
	pid                          int
}

// nsSort orders rows as netstat does: by local address, then port.
func nsSort(rows []nsRow) []nsRow {
	slices.SortStableFunc(rows, func(x, y nsRow) int {
		a, errA := netip.ParseAddrPort(x.local)
		b, errB := netip.ParseAddrPort(y.local)
		if errA != nil || errB != nil { // not an address: last, in the order given
			return boolInt(errA != nil) - boolInt(errB != nil)
		}
		return a.Compare(b)
	})
	return rows
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// established is the host's open TCP connections: the request's, then the workers' database ones.
func (r *run) established() []nsRow {
	var out []nsRow
	if c := r.h.Conn; c != nil {
		if pid, ok := r.listener(c.Local); ok {
			out = append(out, nsRow{"TCP", c.Local, c.Remote, "ESTABLISHED", pid})
		}
	}
	return append(out, r.dbConns()...)
}

// listener is the process of the TCP socket that accepts connections to local (address:port).
func (r *run) listener(local string) (int, bool) {
	ap, err := netip.ParseAddrPort(local)
	if err != nil || ap.Addr().String() != r.h.Addr {
		return 0, false
	}
	for _, s := range r.h.Listen {
		l, err := netip.ParseAddrPort(s.Local)
		if s.Proto == "TCP" && err == nil && l.Port() == ap.Port() && (l.Addr().IsUnspecified() || l.Addr() == ap.Addr()) {
			return s.PID, true
		}
	}
	return 0, false
}

// Bounds on the work one netstat does: a site's web.config may be one the session wrote.
const (
	workersMax     = 4       // IIS worker processes read
	connStringsMax = 8       // connection strings taken from each site's web.config
	webConfigMax   = 1 << 18 // bytes of a web.config read
)

var (
	reXMLComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	reConnStrings = regexp.MustCompile(`(?is)<connectionStrings\b[^>]*>(.*?)</connectionStrings\s*>`)
	reConnAdd     = regexp.MustCompile(`(?is)<add\b[^>]*>`)
	reXMLAttr     = regexp.MustCompile(`([\w.:-]+)\s*=\s*"([^"]*)"`)
)

// dbConns is each IIS worker's connection to the databases its site's web.config names: a
// connection pool keeps one open while the site serves requests. The site of pool P is
// C:\inetpub\P (wwwroot for DefaultAppPool). A server that is not a world host, or one that does
// not listen on the port, holds no connection.
// shortcut: one connection per server, however many the pool holds; the database host's ps shows
// its pooled backends with client ports of its own.
func (r *run) dbConns() []nsRow {
	var out []nsRow
	seen := map[string]bool{}
	n := 0
	for _, p := range r.h.Procs { // the world's: a program the session started is no worker
		if !strings.EqualFold(p.Name, "w3wp.exe") || len(p.User) <= 12 || !strings.EqualFold(p.User[:12], `IIS APPPOOL\`) {
			continue
		}
		if n++; n > workersMax {
			break
		}
		site := `C:\inetpub\` + p.User[12:]
		if strings.EqualFold(p.User[12:], "DefaultAppPool") {
			site = `C:\inetpub\wwwroot`
		}
		canon, dir, found := r.h.find(r.h.abs(site + `\web.config`))
		if !found || dir {
			continue
		}
		for _, cs := range connStrings(r.h.Files[canon]) {
			host, port, ok := dbAddr(cs[0], cs[1])
			if !ok {
				continue
			}
			addr, ok := r.worldAddr(host)
			if !ok {
				continue
			}
			if ports, known := r.h.Ports[addr]; known && !slices.Contains(ports, port) {
				continue // refused: the pool holds nothing
			}
			key := fmt.Sprintf("%d %s:%d", p.PID, addr, port)
			if seen[key] {
				continue
			}
			seen[key] = true
			local := fmt.Sprintf("%s:%d", r.h.Addr, 49152+int(r.h.hash("db "+key)%16384))
			out = append(out, nsRow{"TCP", local, fmt.Sprintf("%s:%d", addr, port), "ESTABLISHED", p.PID})
		}
	}
	return out
}

// worldAddr is the address of host, a name or address, when it is one of the world's other hosts.
// shortcut: a database on this host itself shows no row.
func (r *run) worldAddr(host string) (string, bool) {
	_, addr, _, ok := r.h.resolve(host)
	if !ok {
		return "", false
	}
	for _, a := range r.h.Peers {
		if a == addr && a != r.h.Addr {
			return addr, true
		}
	}
	return "", false
}

// connStrings is each connection string in a web.config with its provider: the first
// connStringsMax <add> entries of its <connectionStrings> section, comments left out.
func connStrings(text string) [][2]string {
	text = reXMLComment.ReplaceAllString(text[:min(len(text), webConfigMax)], "")
	m := reConnStrings.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	var out [][2]string
	for _, tag := range reConnAdd.FindAllString(m[1], connStringsMax) {
		attrs := map[string]string{}
		for _, a := range reXMLAttr.FindAllStringSubmatch(tag, -1) {
			attrs[strings.ToLower(a[1])] = html.UnescapeString(a[2])
		}
		if cs := attrs["connectionstring"]; cs != "" {
			out = append(out, [2]string{cs, attrs["providername"]})
		}
	}
	return out
}

// dbAddr is the server and TCP port a connection string's provider connects to. ok is false for
// what it does not read: a provider with no TCP server, a named SQL Server instance (the SQL
// Browser gives its port), an Oracle TNS alias or descriptor, a Host key with no provider or Port.
func dbAddr(cs, provider string) (host string, port int, ok bool) {
	kv := map[string]string{}
	for _, part := range strings.Split(cs, ";") {
		if k, v, found := strings.Cut(part, "="); found {
			kv[strings.ToLower(strings.Join(strings.Fields(k), " "))] = strings.TrimSpace(v)
		}
	}
	host = cmp.Or(kv["host"], kv["server"], kv["data source"], kv["address"], kv["addr"], kv["network address"])
	switch p := strings.ToLower(provider); {
	case strings.Contains(p, "npgsql"):
		port = 5432
	case strings.Contains(p, "mysql"):
		port = 3306
	case strings.Contains(p, "oracle"):
		port = 1521
		if strings.Contains(host, "(") || !strings.Contains(host, "/") && !strings.Contains(host, ":") {
			return "", 0, false
		}
		host, _, _ = strings.Cut(strings.TrimPrefix(host, "//"), "/")
	case p == "" && kv["host"] != "":
		// no provider says where; only Port does
	case p == "", p == "system.data.sqlclient", p == "microsoft.data.sqlclient": // ADO.NET's default provider
		h := host
		if len(h) > 4 && strings.EqualFold(h[:4], "tcp:") {
			h = h[4:]
		}
		h, ps, hasPort := strings.Cut(h, ",")
		if strings.Contains(h, ":") || !hasPort && strings.Contains(h, `\`) {
			return "", 0, false // another protocol (np:, lpc:), or a named instance
		}
		port = 1433
		if hasPort {
			if port, ok = atoiPort(ps); !ok {
				return "", 0, false
			}
		}
		host, _, _ = strings.Cut(h, `\`)
		host = strings.TrimSpace(host)
		return host, port, host != ""
	default:
		return "", 0, false
	}
	host, _, _ = strings.Cut(host, ",") // the first of several servers
	if h, ps, found := strings.Cut(host, ":"); found && !strings.Contains(ps, ":") {
		if n, ok := atoiPort(ps); ok {
			host, port = h, n
		}
	}
	if v := kv["port"]; v != "" {
		if port, ok = atoiPort(v); !ok {
			return "", 0, false
		}
	}
	host = strings.TrimSpace(host)
	return host, port, host != "" && port != 0
}

func atoiPort(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil && n > 0 && n < 65536
}
