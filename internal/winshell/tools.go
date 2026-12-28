package winshell

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"labrea/internal/shell"
)

// Tool is a program profile from plug-in data (shell.Tool); Windows ones have OS "" or "windows".
type Tool = shell.Tool

type ToolArgs = shell.ToolArgs

const keepText = 64 << 10

// FileInfo is what the overlay keeps of an uploaded or written file: text up to 64 KiB is kept
// so scripts and handlers can be read back; binaries keep only size, hash and the matching tool.
func FileInfo(tools []Tool, name string, data []byte) shell.Change {
	sum := sha256.Sum256(data)
	c := shell.Change{Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Tool: shell.MatchTool(tools, "windows", name, data, hex.EncodeToString(sum[:])), Exe: shell.Inspect(data)}
	if s := string(data[:min(len(data), keepText+1)]); len(s) <= keepText && plainText(s) {
		c.Data = s
	}
	return c
}

// plainText reports bytes the overlay keeps as text: valid UTF-8 with no control character but
// tab, CR and LF. Anything else is binary and keeps only its size and hash. JSON escapes such text
// to at most twice its size (a quote, a backslash, a tab, a line end, U+2028), so the session's kept
// text (world.OverlayCap, 8 MiB) is at most 16 MiB in a run view; a control byte would take 6 and a
// byte that is not UTF-8 3.
func plainText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return utf8.ValidString(s)
}

// InfoRequest is an uploaded file for FileInfo in the sandbox: Inspect and the tool match read
// attacker bytes, so the core asks a sandbox child for them.
type InfoRequest struct {
	Tools []Tool `json:"tools"`
	Name  string `json:"name"`
	Data  []byte `json:"data"`
}

// tool answers a program the session put on the host.
func (r *run) tool(path string, c *call) int {
	inf, known := r.h.Info[path]
	from, file := r.h, path           // the host and path of the program's file
	if _, _, _, ok := unc(path); ok { // run from a share: profiled from the share's copy
		if v, local, e := r.openUNC(path); e == 0 {
			if canon, _, ok := v.find(local); ok {
				inf, known = v.Info[canon]
				from, file = v, canon
				defer r.keep(v)
			}
		}
	}
	lp := strings.ToLower(path)
	if !strings.HasSuffix(lp, ".exe") && !strings.HasSuffix(lp, ".com") {
		c.errorf("'%s' is not recognized as an internal or external command,\noperable program or batch file.\n", c.name)
		return 9009
	}
	var t *Tool
	for i := range r.tools {
		if r.tools[i].Name == inf.Tool && inf.Tool != "" {
			t = &r.tools[i]
			break
		}
	}
	if t == nil && !known {
		return r.uncoveredInto(c, strings.TrimSpace(c.name+" "+c.raw)) // a program in the base world with no profile
	}
	if t == nil || t.Detect == "" {
		if !r.appLockerAllows(path) {
			c.errorf(blocked)
			return 1
		}
	}
	if t == nil {
		return r.implant(path, inf, c)
	}
	if t.Class != "" {
		r.class(t.Class)
	}
	if t.Detect != "" {
		r.out.Events = append(r.out.Events, Event{Kind: "detection", Threat: t.Detect, Path: path, Image: path})
		from.remove(file)
		c.errorf("Operation did not complete successfully because the file contains a virus or potentially unwanted software.\n")
		return 1
	}
	if known {
		r.ran(path, inf, c, 0, nil)
	}
	vars := strings.NewReplacer("${host}", r.h.Hostname, "${domain}", r.h.Domain, "${dnsdomain}", r.h.DNSDomain,
		"${user}", r.h.identity().Name, "${args}", c.raw, "${path}", path)
	c.out.WriteString(vars.Replace(t.Banner))
	// Each argument is answered in order, the way mimikatz runs its command-line commands.
	matched, code := false, t.Exit
	if t.Engine == "rubeus" || t.Engine == "certify" {
		// whole-command-line tools: one verb and its options
		if n, ok := r.engine(t.Engine, c.raw, c, fields(c.raw)); ok {
			return n
		}
	}
	for _, arg := range fields(c.raw) {
		if t.Engine == "mimikatz" {
			if n, ok := r.engine(t.Engine, arg, c, nil); ok {
				matched, code = true, n
				continue
			}
		}
		for _, a := range t.Args {
			if regexp.MustCompile("(?i)" + a.Match).MatchString(arg) {
				c.out.WriteString(strings.ReplaceAll(vars.Replace(a.Out), "${arg}", arg))
				matched, code = true, a.Exit
				break
			}
		}
	}
	if !matched {
		c.out.WriteString(vars.Replace(t.Default))
	}
	return code
}
