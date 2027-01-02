package shell

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/bulk"
)

var (
	cronDump    = regexp.MustCompile(`^pg_dump (\w+) \| gzip > (/\S+/)(\w+_)\$\(date \+\\%F\)(\.sql\.gz)$`)
	cronGlobals = regexp.MustCompile(`^pg_dumpall --globals-only > (/\S+/)(\w+_)\$\(date \+\\%F\)(\.sql)$`)
	cronKeep    = regexp.MustCompile(`^find (/\S+) -name '(\S+)' -mtime \+(\d+) -delete$`)
)

// AddPGBackups puts the files the host's nightly pg_dump cron lines have left by now where they write
// them, each with pg's rows as they stood that night: as many days as the cleanup line keeps, and
// every roles dump since the cron file was written.
func (h *Host) AddPGBackups(pg *PGServer, now time.Time) error {
	jobs := h.cronJobs()
	for _, j := range jobs {
		dump, globals := cronDump.FindStringSubmatch(j.cmd), cronGlobals.FindStringSubmatch(j.cmd)
		var dir, base, ext string
		switch {
		case dump != nil && dump[1] == pg.Database:
			dir, base, ext = dump[2], dump[3], dump[4]
		case globals != nil:
			dir, base, ext = globals[1], globals[2], globals[3]
		default:
			continue
		}
		keep := 0 // days, 0: never deleted
		var clean cronJob
		for _, k := range jobs {
			if m := cronKeep.FindStringSubmatch(k.cmd); m != nil && m[1] == strings.TrimSuffix(dir, "/") {
				if ok, _ := path.Match(m[2], base+"x"+ext); ok {
					keep, _ = strconv.Atoi(m[3])
					clean = k
				}
			}
		}
		since := now.AddDate(0, 0, -400)
		for p := range h.Files {
			if strings.HasPrefix(p, "/etc/cron.d/") && strings.Contains(h.Files[p], j.cmd) {
				since = h.mtime(p)
			}
		}
		for d := now.Truncate(24 * time.Hour); d.After(since); d = d.Add(-24 * time.Hour) {
			at, ok := j.on(d)
			at = at.Add(3 * time.Second)
			if !ok || at.After(now) || at.Before(since) {
				continue
			}
			if keep > 0 {
				ran, ok := clean.on(now.Truncate(24 * time.Hour))
				if !ok || ran.After(now) {
					ran = ran.Add(-24 * time.Hour)
				}
				if ran.Sub(at) >= time.Duration(keep+1)*24*time.Hour { // find's -mtime +N: over N whole days
					break
				}
			}
			p := dir + base + d.Format("2006-01-02") + ext
			raw := []byte(h.globalsSQL(pg))
			if dump != nil {
				raw = gzipped(DumpSQL(pg, at))
			}
			if err := h.AddBulk(p, bulk.Spec{Name: p, Raw: raw, Size: int64(len(raw))}, "0644 "+j.user+" "+j.user, at); err != nil {
				return err
			}
		}
	}
	return nil
}

// on is when the job runs on day d, if it does: its first run.
func (j cronJob) on(d time.Time) (time.Time, bool) {
	for m := range 24 * 60 {
		if t := d.Add(time.Duration(m) * time.Minute); j.at(t) {
			return t, true
		}
	}
	return d, false
}

// gzipped is d as gzip writes it from a pipe: no name, no time, made on Unix.
func gzipped(d string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.OS = 3
	w.Write([]byte(d))
	w.Close()
	return b.Bytes()
}

// DumpSQL is what pg_dump writes for pg's database, with the rows there were at asOf (zero: all).
func DumpSQL(pg *PGServer, asOf time.Time) string {
	ver, _, _ := strings.Cut(strings.TrimPrefix(pg.Banner, "PostgreSQL "), " on ")
	var b strings.Builder
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version " + ver + "\n-- Dumped by pg_dump version " + ver + "\n\n" +
		"SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET client_encoding = 'UTF8';\n" +
		"SET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\n" +
		"SET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\nSET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n")
	ts := slices.Clone(pg.Tables)
	slices.SortFunc(ts, func(x, y PGTable) int { return strings.Compare(x.Name, y.Name) })
	for _, t := range ts {
		fmt.Fprintf(&b, "--\n-- Name: %s; Type: TABLE; Schema: public; Owner: %s\n--\n\nCREATE TABLE public.%s (\n", t.Name, pg.User, t.Name)
		for i, c := range t.Columns {
			typ := "text"
			if i < len(t.Types) {
				typ = strings.Replace(t.Types[i], "varchar", "character varying", 1)
			}
			if b.WriteString("    " + c + " " + typ); i < len(t.Columns)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, ");\n\n\nALTER TABLE public.%s OWNER TO %s;\n\n", t.Name, pg.User)
	}
	esc := strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r")
	for _, t := range ts {
		fmt.Fprintf(&b, "--\n-- Data for Name: %s; Type: TABLE DATA; Schema: public; Owner: %s\n--\n\nCOPY public.%s (%s) FROM stdin;\n", t.Name, pg.User, t.Name, strings.Join(t.Columns, ", "))
	rows:
		for _, row := range t.Rows {
			cells := make([]string, len(row))
			for i, c := range row {
				if c == nil {
					cells[i] = `\N`
					continue
				}
				v := *c
				if at, err := time.Parse(time.DateTime, v); err == nil && !asOf.IsZero() && at.After(asOf) {
					if t.Columns[i] == "created_at" {
						continue rows // not there yet
					}
					days := at.Sub(asOf)/(24*time.Hour) + 1 // a last login: an earlier one stood then
					v = at.Add(-days * 24 * time.Hour).Format(time.DateTime)
				}
				cells[i] = esc.Replace(v)
			}
			b.WriteString(strings.Join(cells, "\t") + "\n")
		}
		b.WriteString("\\.\n\n\n")
	}
	for _, t := range ts {
		key, name := t.PKey, t.PKeyName
		if key == nil && len(t.Types) > 0 && strings.HasSuffix(t.Types[0], " NOT NULL") {
			key = t.Columns[:1]
		}
		if key == nil {
			continue
		}
		if name == "" {
			name = t.Name + "_pkey"
		}
		fmt.Fprintf(&b, "--\n-- Name: %s %s; Type: CONSTRAINT; Schema: public; Owner: %s\n--\n\nALTER TABLE ONLY public.%s\n    ADD CONSTRAINT %s PRIMARY KEY (%s);\n\n\n",
			t.Name, name, pg.User, t.Name, name, strings.Join(key, ", "))
	}
	b.WriteString("--\n-- PostgreSQL database dump complete\n--\n\n")
	return b.String()
}

// PGVerifier is the SCRAM verifier pg_authid shows for a password; the SQL engine sets it.
var PGVerifier func(h *Host, password string) string

// globalsSQL is what pg_dumpall --globals-only writes: the one role, with its password's verifier.
func (h *Host) globalsSQL(pg *PGServer) string {
	verifier := ""
	if PGVerifier != nil {
		verifier = " PASSWORD '" + PGVerifier(h, pg.Password) + "'"
	}
	return "--\n-- PostgreSQL database cluster dump\n--\n\nSET default_transaction_read_only = off;\n\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\n" +
		"--\n-- Roles\n--\n\nCREATE ROLE " + pg.User + ";\nALTER ROLE " + pg.User + " WITH SUPERUSER INHERIT CREATEROLE CREATEDB LOGIN REPLICATION BYPASSRLS" + verifier + ";\n\n" +
		"--\n-- User Configurations\n--\n\n\n\n\n\n\n\n\n--\n-- PostgreSQL database cluster dump complete\n--\n\n"
}

// cmdZcat is zcat, gunzip and gzip -d: each file's text on stdout, or with gunzip alone in its place.
// Compressing is left to the model.
func cmdZcat(c *call) int {
	name := path.Base(c.args[0])
	set, _, files, ok := c.flags("cdfkqv", "")
	if !ok || name == "gzip" && !set['d'] {
		return uncov
	}
	out := name == "zcat" || set['c'] || len(files) == 0
	c.args[0] = "gzip"
	if len(files) == 0 && c.in == "" && c.s.tty[0] {
		c.err.WriteString("gzip: compressed data not read from a terminal. Use -f to force decompression.\nFor help, type: gzip -h\n")
		return 1
	}
	code := 0
	one := func(f, d string) (string, bool) {
		if f == "-" {
			f = "stdin"
		}
		text, err := Inflate([]byte(d), "gzip", bulk.MaxSize)
		if len(d) < 2 || d[:2] != "\x1f\x8b" {
			fmt.Fprintf(&c.err, "\ngzip: %s: not in gzip format\n", f)
		} else if err != nil {
			fmt.Fprintf(&c.err, "\ngzip: %s: unexpected end of file\n", f)
		} else {
			return string(text), true
		}
		code = 1
		return string(text), false
	}
	if len(files) == 0 {
		t, _ := one("-", c.in)
		c.out.WriteString(t)
		return code
	}
	for _, f := range files {
		if _, k := c.h.stat(c.path(f)); k == none && !strings.HasSuffix(f, ".gz") {
			f += ".gz"
		}
		d, err := c.h.read(c.path(f))
		if err != nil {
			fmt.Fprintf(&c.err, "gzip: %s: %v\n", f, err)
			code = 1
			continue
		}
		t, good := one(f, d)
		if out {
			c.out.WriteString(t)
			continue
		}
		to, had := strings.CutSuffix(f, ".gz")
		if !good || !had {
			if good {
				fmt.Fprintf(&c.err, "gzip: %s: unknown suffix -- ignored\n", f)
				code = 2
			}
			continue
		}
		if err := c.h.write(c.path(to), t, false); err != nil {
			fmt.Fprintf(&c.err, "gzip: %s: %v\n", to, err)
			code = 1
		} else if !set['k'] {
			c.h.remove(c.path(f), false)
		}
	}
	return code
}

// cmdLess is less and more, as less -F shows a short text: all of it, and back at the prompt.
func cmdLess(c *call) int {
	if len(c.args) == 1 && c.in == "" {
		c.out.WriteString("Missing filename (\"less --help\" for help)\n")
		return 0
	}
	var files []string
	for _, a := range c.args[1:] {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			files = append(files, a)
		}
	}
	code := 0
	if len(files) == 0 {
		c.out.WriteString(c.in)
	}
	for _, f := range files {
		d, err := c.h.read(c.path(f))
		if err == nil && strings.HasPrefix(d, "\x1f\x8b") { // Ubuntu's lesspipe
			t, _ := Inflate([]byte(d), "gzip", bulk.MaxSize)
			d = string(t)
		}
		if err != nil {
			fmt.Fprintf(&c.err, "%s: %v\n", f, err)
			code = 1
			continue
		}
		c.out.WriteString(d)
	}
	return code
}

// duSkip are the system's own trees: the host lists only part of what they hold, so a sum would be far off.
var duSkip = regexp.MustCompile(`^/($|usr|snap|boot|lib|proc|sys|dev|run|var$|var/(lib|cache|log)$)`)

// cmdDu is du over what the host lists, in 4 KiB blocks.
func cmdDu(c *call) int {
	set, vals, files, ok := c.flags("shacbkmx", "d")
	depth := 1 << 20
	if v, has := vals['d']; has {
		var err error
		if depth, err = strconv.Atoi(v); err != nil {
			return uncov
		}
	}
	if !ok || set['b'] || set['m'] {
		return uncov
	}
	if set['s'] {
		depth = 0
	}
	if len(files) == 0 {
		files = []string{"."}
	}
	show := func(kb int64, name string) {
		if set['h'] {
			fmt.Fprintf(&c.out, "%s\t%s\n", human(kb*1024), name)
			return
		}
		fmt.Fprintf(&c.out, "%d\t%s\n", kb, name)
	}
	code := 0
	var total int64
	var walk func(p, name string, level int) int64
	walk = func(p, name string, level int) int64 {
		_, k := c.h.stat(p)
		if k != dir {
			if k == link {
				return 0
			}
			kb := (c.h.size(p, k) + 4095) / 4096 * 4
			if level == 0 || set['a'] && level <= depth {
				show(kb, name)
			}
			return kb
		}
		kb := int64(4)
		if !c.h.can(p, k, 4) || !c.h.can(p, k, 1) {
			c.errf("cannot read directory '%s': Permission denied", name)
			code = 1
		} else {
			for _, e := range c.h.children(p) {
				kb += walk(path.Join(p, e), strings.TrimSuffix(name, "/")+"/"+e, level+1)
			}
		}
		if level <= depth {
			show(kb, name)
		}
		return kb
	}
	for _, f := range files {
		p, k := c.h.stat(c.path(f))
		if k != none && duSkip.MatchString(p) {
			return uncov
		}
		if k == none || !c.h.reachable(p) {
			c.errf("cannot access '%s': No such file or directory", f)
			code = 1
			continue
		}
		total += walk(p, f, 0)
	}
	if set['c'] {
		show(total, "total")
	}
	return code
}

// cmdPgDump is pg_dump of this host's own database in plain format: psql's connection rules, then
// the dump.
func cmdPgDump(c *call) int {
	probe, to := []string{"psql"}, ""
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		switch {
		case a == "-f" && i+1 < len(c.args):
			i++
			to = c.args[i]
		case slices.Contains([]string{"-U", "-h", "-p", "-d"}, a) && i+1 < len(c.args):
			i++
			probe = append(probe, a, c.args[i])
		case a == "--version" || a == "-V":
			if c.h.PG == nil {
				return uncov
			}
			ver, _, _ := strings.Cut(strings.TrimPrefix(c.h.PG.Banner, "PostgreSQL "), " on ")
			c.out.WriteString("pg_dump (PostgreSQL) " + ver + "\n")
			return 0
		case a == "-w" || a == "-Fp" || a == "--no-password":
		case strings.HasPrefix(a, "-"):
			return uncov
		default:
			probe = append(probe, a)
		}
	}
	t := &call{s: c.s, h: c.h, args: append(probe, "-c", "SELECT 1")}
	if code := cmdPsql(t); code != 0 {
		c.err.WriteString(strings.Replace(t.err.String(), "psql: error:", "pg_dump: error:", 1))
		return 1
	}
	if c.h.PG == nil || slices.ContainsFunc(probe, func(a string) bool { return a == "postgres" || a == "template1" }) && !slices.Contains(probe, c.h.PG.Database) {
		return uncov
	}
	d := DumpSQL(c.h.PG, time.Time{})
	if to == "" {
		c.out.WriteString(d)
		return 0
	}
	if err := c.h.write(c.path(to), d, false); err != nil {
		fmt.Fprintf(&c.err, "pg_dump: error: could not open output file \"%s\": %v\n", to, err)
		return 1
	}
	return 0
}
