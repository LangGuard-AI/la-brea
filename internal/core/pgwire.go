package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"labrea/internal/world"
)

// pgConn speaks the PostgreSQL wire protocol, version 3, for a generated database host reached
// through an SSH tunnel (ssh -L 5432:cust-db-prd042:5432, then psql or a driver). The login is
// the host's own role with its per-session password (cleartext auth, the world's pg_hba.conf
// method password, so the password tried is logged in clear in cred_tried); each simple query runs
// in the sandboxed SQL engine on that host.
// pgTarget is a database the wire server poses as: its login role and the secret key it was
// issued under, and how a query runs on it.
type pgTarget struct {
	user, database, version, credUser string
	run                               func(sql string) sqlengine.Result
}

func (s *Server) pgConn(c net.Conn, a *Adversary, host string, pg pgTarget) {
	a = s.T.Root(a)
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	send := func(typ byte, body []byte) {
		w.WriteByte(typ)
		binary.Write(w, binary.BigEndian, int32(len(body)+4))
		w.Write(body)
	}
	fail := func(code, msg string) {
		send('E', pgFields("FATAL", code, msg))
		w.Flush()
	}
	// Startup: SSL and GSS encryption requests are declined, as a server without TLS does.
	var params map[string]string
	for params == nil {
		body, err := pgRead(r)
		if err != nil || len(body) < 4 {
			return
		}
		switch v := binary.BigEndian.Uint32(body); v {
		case 80877103, 80877104:
			w.WriteByte('N')
			w.Flush()
		case 196608:
			params = map[string]string{}
			f := strings.Split(string(body[4:]), "\x00")
			for i := 0; i+1 < len(f); i += 2 {
				params[f[i]] = f[i+1]
			}
		default:
			fail("0A000", "unsupported frontend protocol "+strconv.Itoa(int(v>>16))+"."+strconv.Itoa(int(v&0xffff))+": server supports 3.0 to 3.0")
			return
		}
	}
	user, db := params["user"], params["database"]
	if db == "" {
		db = user
	}
	send('R', []byte{0, 0, 0, 3}) // AuthenticationCleartextPassword
	w.Flush()
	typ, body, err := pgMsg(r)
	if err != nil || typ != 'p' {
		return
	}
	pw := strings.TrimSuffix(string(body), "\x00")
	ok := user == pg.user && pw != "" && s.T.CheckIssued(a, "postgres", pg.credUser, pw)
	s.Tel.Log("cred_tried", credEvent(a.ID, "postgres", user, pw, ok)) // tunnelled in: no guess policy (README, Credentials)
	if !ok {
		s.pause(a)
		fail("28P01", `password authentication failed for user "`+user+`"`)
		return
	}
	if db != pg.database && db != "postgres" && db != "template1" {
		fail("3D000", `database "`+db+`" does not exist`)
		return
	}
	s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "postgres", "host": host, "user": user, "database": db, "result": "ok"})
	send('R', []byte{0, 0, 0, 0})
	ver := strings.Fields(pg.version + " 14.11")[0]
	if f := strings.Fields(pg.version); len(f) > 1 && f[0] == "PostgreSQL" {
		ver = f[1]
	}
	for _, kv := range [][2]string{{"server_version", ver}, {"server_encoding", "UTF8"}, {"client_encoding", "UTF8"}, {"DateStyle", "ISO, MDY"},
		{"integer_datetimes", "on"}, {"standard_conforming_strings", "on"}, {"session_authorization", user}, {"TimeZone", "Etc/UTC"}, {"application_name", params["application_name"]}} {
		send('S', []byte(kv[0]+"\x00"+kv[1]+"\x00"))
	}
	send('K', binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, rand.Uint32N(60000)+1000), rand.Uint32()))
	send('Z', []byte{'I'})
	w.Flush()

	// Extended query protocol (drivers): prepared statements and bound portals of this connection.
	stmts, portals, stmtOIDs := map[string]string{}, map[string]*pgPortal{}, map[string][]uint32{}
	failed := false // after an error, the rest up to Sync is skipped
	for {
		typ, body, err := pgMsg(r)
		if err != nil || typ == 'X' {
			return
		}
		if failed && typ != 'S' {
			continue
		}
		switch typ {
		case 'Q':
			sql := strings.TrimSuffix(string(body), "\x00")
			if strings.TrimSpace(strings.Trim(sql, "; \t\r\n")) == "" {
				send('I', nil)
			} else {
				res := s.pgExec(a, host, pg, sql)
				pgSend(send, sql, &res, true)
				s.T.Reveal(a, pgShown(&res))
			}
			send('Z', []byte{'I'})
		case 'P': // Parse: name, query, parameter types
			f := bytes.SplitN(body, []byte{0}, 3)
			if len(f) < 3 {
				return
			}
			stmts[string(f[0])] = string(f[1])
			var oids []uint32 // parameter types the driver declared, for binary values
			if t := f[2]; len(t) >= 2 {
				for n, t := int(binary.BigEndian.Uint16(t)), t[2:]; n > 0 && len(t) >= 4; n, t = n-1, t[4:] {
					oids = append(oids, binary.BigEndian.Uint32(t))
				}
			}
			stmtOIDs[string(f[0])] = oids
			send('1', nil)
			continue
		case 'B': // Bind: portal, statement, parameter formats, values, result formats
			_, stmt0, _, _ := pgBind(body, nil)
			portal, stmt, vals, ok := pgBind(body, stmtOIDs[stmt0])
			sql, known := stmts[stmt]
			if !ok || !known {
				send('E', pgFields("ERROR", "26000", `prepared statement "`+stmt+`" does not exist`))
				failed = true
				continue
			}
			portals[portal] = &pgPortal{sql: pgSubst(sql, vals)}
			send('2', nil)
			continue
		case 'D': // Describe a statement ('S') or portal ('P')
			if len(body) < 2 {
				return
			}
			name := strings.TrimSuffix(string(body[1:]), "\x00")
			if body[0] == 'S' {
				sql, ok := stmts[name]
				if !ok {
					send('E', pgFields("ERROR", "26000", `prepared statement "`+name+`" does not exist`))
					failed = true
					continue
				}
				n := pgParams(sql)
				d := binary.BigEndian.AppendUint16(nil, uint16(n))
				for range n { // type 0, unspecified: drivers then send any value as text (with text, pgx refuses ints)
					d = binary.BigEndian.AppendUint32(d, 0)
				}
				send('t', d)
				if !pgReturnsRows(sql) {
					send('n', nil)
					continue
				}
				// The columns of a query that has not run: run it with NULL parameters, without keeping anything.
				res := pg.run(pgSubst(sql, make([][]byte, n)))
				if res.Columns == nil {
					send('n', nil)
				} else {
					send('T', pgDesc(res.Columns, res.OIDs))
				}
				continue
			}
			po := portals[name]
			if po == nil {
				send('E', pgFields("ERROR", "34000", `portal "`+name+`" does not exist`))
				failed = true
				continue
			}
			res := s.pgExec(a, host, pg, po.sql)
			po.res = &res
			if res.Error == "" && res.Columns != nil {
				send('T', pgDesc(res.Columns, res.OIDs))
			} else if res.Error == "" {
				send('n', nil)
			}
			continue
		case 'E': // Execute a portal (its rows were described, or are not)
			name, _, _ := strings.Cut(string(body), "\x00")
			po := portals[name]
			if po == nil {
				send('E', pgFields("ERROR", "34000", `portal "`+name+`" does not exist`))
				failed = true
				continue
			}
			if po.res == nil {
				res := s.pgExec(a, host, pg, po.sql)
				po.res = &res
			}
			if pgSend(send, po.sql, po.res, false) {
				failed = true
			}
			s.T.Reveal(a, pgShown(po.res))
			delete(portals, name)
			continue
		case 'C': // Close a statement or portal
			if len(body) > 1 {
				if name := strings.TrimSuffix(string(body[1:]), "\x00"); body[0] == 'S' {
					delete(stmts, name)
				} else {
					delete(portals, name)
				}
			}
			send('3', nil)
			continue
		case 'H': // Flush
			if w.Flush() != nil {
				return
			}
			continue
		case 'S': // Sync
			failed = false
			send('Z', []byte{'I'})
		default:
			continue
		}
		if w.Flush() != nil || !s.pause(a) {
			return
		}
	}
}

type pgPortal struct {
	sql string
	res *sqlengine.Result // set once Describe ran it
}

// pgExec runs one query on host's database and logs it.
func (s *Server) pgExec(a *Adversary, host string, pg pgTarget, sql string) sqlengine.Result {
	res := pg.run(sql)
	s.Tel.Log("pg_query", map[string]any{"adversary": a.ID, "host": host, "sql": truncate(sql, 4096), "rows": len(res.Rows), "error": res.Error,
		replyKey: sqlReply(pgTag(sql, &res), &res)})
	return res
}

// pgSend sends a result's rows (with their description when desc is set), command tag or error;
// it reports whether it was an error. Every column is text, whose binary form is the same bytes,
// so a driver that asked for binary results reads them too.
func pgSend(send func(byte, []byte), sql string, res *sqlengine.Result, desc bool) bool {
	switch {
	case res.Error != "":
		code := res.Code
		if code == "" {
			code = "42601"
		}
		send('E', pgFields("ERROR", code, res.Error, res.Detail))
		return true
	case res.Columns != nil:
		if desc {
			send('T', pgDesc(res.Columns, res.OIDs))
		}
		for _, row := range res.Rows {
			d := binary.BigEndian.AppendUint16(nil, uint16(len(row)))
			for _, cell := range row {
				if cell == nil {
					d = binary.BigEndian.AppendUint32(d, 0xffffffff)
					continue
				}
				d = append(binary.BigEndian.AppendUint32(d, uint32(len(*cell))), *cell...)
			}
			send('D', d)
		}
		send('C', []byte(pgTag(sql, res)+"\x00"))
	default:
		send('C', []byte(pgTag(sql, res)+"\x00"))
	}
	return false
}

// pgTag is the command tag pgSend sends for a result that is no error.
func pgTag(sql string, res *sqlengine.Result) string {
	t := sqlengine.Tag(sql, res)
	if res.Columns != nil && !strings.HasPrefix(t, "INSERT") && !strings.HasPrefix(t, "UPDATE") && !strings.HasPrefix(t, "DELETE") {
		return "SELECT " + strconv.Itoa(len(res.Rows)) // INSERT, UPDATE and DELETE keep theirs: ... RETURNING
	}
	return t
}

// pgShown is the text of a result's cells, for Reveal.
func pgShown(res *sqlengine.Result) []byte {
	var b strings.Builder
	for _, row := range res.Rows {
		for _, cell := range row {
			if cell != nil {
				b.WriteString(*cell + "\n")
			}
		}
	}
	return []byte(b.String())
}

// pgDesc is a RowDescription of the columns, with their types' oids (text when not given); values go as text.
func pgDesc(cols []string, oids []uint32) []byte {
	desc := binary.BigEndian.AppendUint16(nil, uint16(len(cols)))
	for i, col := range cols {
		oid := uint32(25)
		if i < len(oids) {
			oid = oids[i]
		}
		desc = append(append(desc, col...), 0)
		desc = binary.BigEndian.AppendUint32(desc, 0) // table oid
		desc = binary.BigEndian.AppendUint16(desc, 0) // column number
		desc = binary.BigEndian.AppendUint32(desc, oid)
		desc = binary.BigEndian.AppendUint16(desc, 0xffff)     // variable length
		desc = binary.BigEndian.AppendUint32(desc, 0xffffffff) // no modifier
		desc = binary.BigEndian.AppendUint16(desc, 0)          // text format
	}
	return desc
}

// pgBind parses a Bind body: the portal and statement names and the parameter values (nil for NULL),
// binary ones turned to text by the types the statement declared (oids).
func pgBind(b []byte, oids []uint32) (portal, stmt string, vals [][]byte, ok bool) {
	cstr := func() (string, bool) {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return "", false
		}
		v := string(b[:i])
		b = b[i+1:]
		return v, true
	}
	u16 := func() (int, bool) {
		if len(b) < 2 {
			return 0, false
		}
		v := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		return v, true
	}
	var ok1, ok2 bool
	if portal, ok1 = cstr(); !ok1 {
		return
	}
	if stmt, ok2 = cstr(); !ok2 {
		return
	}
	nf, okf := u16()
	if !okf || len(b) < 2*nf {
		return
	}
	formats := make([]uint16, nf)
	for i := range formats {
		formats[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	b = b[2*nf:]
	np, okp := u16()
	if !okp {
		return
	}
	for range np {
		if len(b) < 4 {
			return
		}
		n := int32(binary.BigEndian.Uint32(b))
		b = b[4:]
		if n < 0 {
			vals = append(vals, nil)
			continue
		}
		if int(n) > len(b) {
			return
		}
		v := b[:n:n]
		if f := formats; len(f) == 1 && f[0] == 1 || len(vals) < len(f) && f[len(vals)] == 1 {
			var oid uint32
			if len(vals) < len(oids) {
				oid = oids[len(vals)]
			}
			v = []byte(pgBinText(oid, v))
		}
		vals = append(vals, v)
		b = b[n:]
	}
	return portal, stmt, vals, true
}

// pgBinText is a binary-format parameter as text: by its declared type, else an int by its width.
func pgBinText(oid uint32, v []byte) string {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	switch {
	case oid == 16 && len(v) == 1:
		return map[bool]string{true: "t", false: "f"}[v[0] != 0]
	case oid == 700 && len(v) == 4:
		return strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(v))), 'g', -1, 32)
	case oid == 701 && len(v) == 8:
		return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(v)), 'g', -1, 64)
	case (oid == 1114 || oid == 1184) && len(v) == 8:
		return epoch.Add(time.Duration(int64(binary.BigEndian.Uint64(v))) * time.Microsecond).Format("2006-01-02 15:04:05.999999")
	case oid == 1082 && len(v) == 4:
		return epoch.AddDate(0, 0, int(int32(binary.BigEndian.Uint32(v)))).Format("2006-01-02")
	case oid == 17:
		return `\x` + hex.EncodeToString(v)
	case (oid == 0 || oid == 21 || oid == 23 || oid == 20) && (len(v) == 2 || len(v) == 4 || len(v) == 8):
		var n int64
		switch len(v) {
		case 2:
			n = int64(int16(binary.BigEndian.Uint16(v)))
		case 4:
			n = int64(int32(binary.BigEndian.Uint32(v)))
		default:
			n = int64(binary.BigEndian.Uint64(v))
		}
		return strconv.FormatInt(n, 10)
	}
	return string(v) // text types are the same in both formats
}

// pgSubst puts parameter values into $1, $2 ... outside string literals and quoted names, as quoted
// literals (NULL for a missing or NULL value). The engine never executes anything, so this is text only.
func pgSubst(sql string, vals [][]byte) string {
	var out strings.Builder
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if c == '\'' || c == '"' {
			j := strings.IndexByte(sql[i+1:], c)
			if j < 0 {
				out.WriteString(sql[i:])
				break
			}
			out.WriteString(sql[i : i+j+2])
			i += j + 1
			continue
		}
		if c == '$' && i+1 < len(sql) && sql[i+1] >= '0' && sql[i+1] <= '9' {
			j := i + 1
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				j++
			}
			n, _ := strconv.Atoi(sql[i+1 : j])
			if n >= 1 && n <= len(vals) && vals[n-1] != nil {
				out.WriteString("'" + strings.ReplaceAll(string(vals[n-1]), "'", "''") + "'")
			} else {
				out.WriteString("NULL")
			}
			i = j - 1
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}

// pgParams is the highest $N a query names.
func pgParams(sql string) int {
	n := 0
	for _, m := range pgParamPat.FindAllStringSubmatch(sql, -1) {
		if v, _ := strconv.Atoi(m[1]); v > n && v <= 65535 {
			n = v
		}
	}
	return n
}

var pgParamPat = regexp.MustCompile(`\$(\d{1,5})`)

// pgReturnsRows reports whether a statement's first word is one that returns rows.
func pgReturnsRows(sql string) bool {
	f := strings.Fields(strings.TrimLeft(sql, "( \t\r\n"))
	return len(f) > 0 && slices.Contains([]string{"SELECT", "WITH", "VALUES", "TABLE", "SHOW"}, strings.ToUpper(f[0]))
}

// pgFields is an ErrorResponse body.
func pgFields(sev, code, msg string, detail ...string) []byte {
	f := "S" + sev + "\x00V" + sev + "\x00C" + code + "\x00M" + msg + "\x00"
	for _, d := range detail {
		if d != "" {
			f += "D" + d + "\x00"
		}
	}
	return []byte(f + "\x00")
}

// pgMaxMsg bounds one frontend message; a query bigger than this ends the connection.
const pgMaxMsg = 1 << 20

// pgMsg reads one typed frontend message.
func pgMsg(r *bufio.Reader) (byte, []byte, error) {
	typ, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	b, err := pgRead(r)
	return typ, b, err
}

// pgRead reads a length-prefixed message body.
func pgRead(r *bufio.Reader) ([]byte, error) {
	var n int32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n < 4 || n > pgMaxMsg {
		return nil, errors.New("pg: bad message length")
	}
	b := make([]byte, n-4)
	_, err := io.ReadFull(r, b)
	return b, err
}

// pgMaze is a generated database host's PostgreSQL: tables this connection makes stay for its
// later queries, as on the server, and go with it.
func (s *Server) pgMaze(a *Adversary, host string, pg *shell.PGServer) pgTarget {
	v := s.baseView(a, host)
	v.User, v.Cwd = pg.OSUser, pg.DataDir
	return pgTarget{user: pg.User, database: pg.Database, version: pg.Version, credUser: pg.User + "@" + host, run: func(sql string) sqlengine.Result {
		db := sqlengine.DB{Banner: pg.Banner, Version: pg.Version, User: pg.User, Database: pg.Database, Addr: v.Addr, DataDir: pg.DataDir,
			Host: v, Quota: s.ov(a).QuotaLeft(), Password: pg.Password}
		for _, t := range pg.Tables {
			db.Rels = append(db.Rels, &sqlengine.Rel{Name: t.Name, Columns: t.Columns, Types: t.Types, Rows: t.Rows, Scratch: true, PKey: t.PKey, PKeyName: t.PKeyName})
		}
		res := s.pgCovered(a, host, func() sqlengine.Result { return s.pgRun(db, sql) })
		for _, r := range res.Scratch { // kept for this connection and, in the overlay, for later runs
			pg.Keep([]shell.PGTable{{Name: r.Name, Columns: r.Columns, Types: r.Types, Rows: r.Rows, PKey: r.PKey, PKeyName: r.PKeyName}})
			s.ov(a).PutScratch(&world.Scratch{Host: strings.ToLower(host), Name: r.Name, Columns: r.Columns, Types: r.Types, Rows: r.Rows, PKey: r.PKey, PKeyName: r.PKeyName})
		}
		for _, d := range res.Dropped {
			s.ov(a).DropScratch(strings.ToLower(host), d)
			pg.Tables = slices.DeleteFunc(pg.Tables, func(t shell.PGTable) bool { return t.Name == d })
		}
		s.cloudResults(a, res.Cloud, res.Azure)
		s.linuxResults(a, host, res.Remote, res.Reached)
		return res
	}}
}

// pgPersona is the persona database host's own PostgreSQL (ssh -L 5432:localhost:5432 to it): the
// same database the web app's SQL injection reaches, its changes kept in the session's overlay.
func (s *Server) pgPersona(a *Adversary) pgTarget {
	w := s.P.world
	return pgTarget{user: w.DB.User, database: w.DBName, version: w.DBVersion, credUser: w.DB.User, run: func(sql string) sqlengine.Result {
		res := s.pgCovered(a, w.DB.Host, func() sqlengine.Result { return s.pgRun(s.snapshot(a), sql) })
		s.applySQL(a, &res)
		return res
	}}
}

// pgCovered runs a query, then again once the web host's pages and the model have answered what
// programs it ran (COPY ... FROM PROGRAM) fetched or left uncovered, as the web injection does.
func (s *Server) pgCovered(a *Adversary, host string, run func() sqlengine.Result) sqlengine.Result {
	ctx := context.Background()
	res := run()
	if len(res.Fetch) > 0 && s.fetch(ctx, a, host, s.hostView(a, host).Addr, res.Fetch) {
		res = run()
	}
	if len(res.Uncovered) > 0 && s.fallback(ctx, a, host, res.Uncovered, s.linuxModel(a, host)) {
		res = run()
	}
	return res
}

// pgRun runs sql in the sandboxed engine as psql would, reporting the last statement.
func (s *Server) pgRun(db sqlengine.DB, sql string) (res sqlengine.Result) {
	if err := s.Pool.Call("sql", sqlengine.Request{Template: "{input}", Input: sql, DB: db, Last: true}, &res); err != nil {
		res = sqlengine.Result{Code: "XX000", Error: "server closed the connection unexpectedly"}
	}
	return res
}
