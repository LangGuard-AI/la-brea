package shell

import (
	_ "embed"
	"regexp"
	"strings"
)

// pgConfStock is postgresql.conf as pg_createcluster writes it for a 16/main cluster on Ubuntu,
// byte for byte: the sample with the cluster's paths and initdb's settings filled in.
//
//go:embed skel/postgresql.conf
var pgConfStock string

var (
	pgConfPath = regexp.MustCompile(`^/etc/postgresql/(\d+)/main/postgresql\.conf$`)
	pgConfSet  = regexp.MustCompile(`^\s*(\w+)\s*=\s*(.*?)\s*$`)
)

// stockPGConf makes a PostgreSQL cluster's config whole: a host that gives only its settings gets
// the stock file with each one in its place, as an admin edits it (uncommented, its comment kept).
func (h *Host) stockPGConf() {
	for p, d := range h.Files {
		m := pgConfPath.FindStringSubmatch(p)
		if m == nil || strings.Contains(d, "# PostgreSQL configuration file") {
			continue
		}
		out := strings.NewReplacer("16/main", m[1]+"/main", "16-main", m[1]+"-main").Replace(pgConfStock)
		for _, l := range strings.Split(d, "\n") {
			kv := pgConfSet.FindStringSubmatch(l)
			if kv == nil || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			re := regexp.MustCompile(`(?m)^#?` + kv[1] + ` = \S+( [^\t#]\S*)*([ \t]+#.*)?$`)
			if loc := re.FindStringSubmatchIndex(out); loc != nil {
				tail := ""
				if loc[4] >= 0 {
					tail = out[loc[4]:loc[5]]
				}
				out = out[:loc[0]] + kv[1] + " = " + kv[2] + tail + out[loc[1]:]
			} else {
				out += kv[1] + " = " + kv[2] + "\n"
			}
		}
		h.Files[p] = out
	}
}
