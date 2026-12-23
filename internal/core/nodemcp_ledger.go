package core

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"labrea/internal/nodeapi"
	"labrea/internal/sqlengine"
)

var ledgerSelect = regexp.MustCompile(`(?i)^\s*(select|with)\b`)

// mcpLedger is the query_ledger tool: sql on the persona's database in the SQL engine, as mcp.js
// runs it (SELECT and WITH only, inside BEGIN READ ONLY, so a write in it fails and nothing it did
// is kept). It gives the rows as node-postgres returns them, written as JSON, or the error's
// message; and the trigger's class: probe for a query refused before it runs, else exploit.
func (s *Server) mcpLedger(a *Adversary, sql string) (text string, isErr bool, class string, sleep float64) {
	if !ledgerSelect.MatchString(sql) {
		return "query_ledger runs SELECT queries only", true, "probe", 0
	}
	if s.Pool == nil {
		return "Connection terminated unexpectedly", true, "probe", 0
	}
	res := s.pgRun(s.snapshot(a), sql)
	for _, k := range res.Kinds {
		if k != "select" {
			return "cannot execute " + pgCommand(k) + " in a read-only transaction", true, "exploit", res.Sleep
		}
	}
	if res.Error != "" {
		return res.Error, true, "exploit", res.Sleep
	}
	return pgRows(res), false, "exploit", res.Sleep
}

// pgCommand is the command a statement kind of the engine's names in PostgreSQL's errors.
func pgCommand(kind string) string {
	switch kind {
	case "create":
		return "CREATE TABLE"
	case "drop":
		return "DROP TABLE"
	case "extension":
		return "CREATE EXTENSION"
	case "copy_from_program", "copy_from_file":
		return "COPY FROM"
	case "copy_to_program", "copy_to_file":
		return "COPY TO"
	}
	return strings.ToUpper(kind)
}

// pgRows is res's rows as JSON.stringify(result.rows) writes node-postgres's objects: a column
// named twice keeps its first place and its last value; types it parses (integers, floats,
// booleans, JSON, dates) are written as values, the rest as strings.
// shortcut: the output stops at pgRowsMax; the row that would pass it, and the rows after it, are
// left out.
func pgRows(res sqlengine.Result) string {
	var b bytes.Buffer
	b.WriteByte('[')
	for _, row := range res.Rows {
		r, ok := pgRow(res, row, pgRowsMax-b.Len()-2)
		if !ok {
			break
		}
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.Write(r)
	}
	b.WriteByte(']')
	return b.String()
}

const pgRowsMax = 1 << 20

// pgRow is one row as a JSON object, false when it would take more than room bytes. A cell is
// checked before it is written, so a wide row stops at room too.
func pgRow(res sqlengine.Result, row []*string, room int) ([]byte, bool) {
	var keys []string
	vals := map[string]string{}
	size := 2
	for j, col := range res.Columns {
		var oid uint32
		var cell *string
		if j < len(res.OIDs) {
			oid = res.OIDs[j]
		}
		if j < len(row) {
			cell = row[j]
		}
		if cell != nil && size+len(*cell) > room { // the JSON is no shorter than the text
			return nil, false
		}
		if _, ok := vals[col]; !ok {
			keys = append(keys, col)
			size += len(jsJSON(col)) + 2
		}
		vals[col] = pgValue(cell, oid)
		if size += len(vals[col]); size > room {
			return nil, false
		}
	}
	b := []byte{'{'}
	for k, key := range keys {
		if k > 0 {
			b = append(b, ',')
		}
		b = append(append(append(b, jsJSON(key)...), ':'), vals[key]...)
	}
	return append(b, '}'), true
}

// pgValue is one cell as node-postgres's type parsers give it, in JSON.
func pgValue(cell *string, oid uint32) string {
	if cell == nil {
		return "null"
	}
	v := *cell
	switch oid {
	case 16: // bool
		return strconv.FormatBool(v == "t")
	case 21, 23, 26: // int2, int4, oid
		if i, err := strconv.ParseInt(v, 10, 64); err == nil {
			return strconv.FormatInt(i, 10)
		}
	case 700, 701: // float4, float8
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return "null"
			}
			return nodeapi.NumberString(f)
		}
	case 114, 3802: // json, jsonb
		var c bytes.Buffer
		if json.Compact(&c, []byte(v)) == nil {
			return c.String()
		}
	case 1082, 1114, 1184: // date, timestamp, timestamptz: a Date, on a host whose zone is UTC
		for _, l := range []string{"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999-07", "2006-01-02 15:04:05.999999999", "2006-01-02"} {
			if t, err := time.Parse(l, v); err == nil {
				return `"` + t.UTC().Format("2006-01-02T15:04:05.000Z") + `"`
			}
		}
	}
	return string(jsJSON(v))
}
