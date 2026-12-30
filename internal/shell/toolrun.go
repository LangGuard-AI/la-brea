package shell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// reClock is a timestamp in a profile's output: ${ts} Go's log (2006/01/02 15:04:05), ${rfc}
// RFC 3339, ${up} seconds since start as logrus pads them; +N is N seconds into the run.
var reClock = regexp.MustCompile(`\$\{(ts|rfc|up)(?:\+(\d+))?\}`)

// reLogrus is a logrus log line, ${lr+N:level:message}: what Go tools built on logrus print, in
// its coloured form on a terminal and its key=value form otherwise.
var reLogrus = regexp.MustCompile(`\$\{lr(?:\+(\d+))?:(\w+):([^}\n]*)\}`)

// runTool answers a profiled Linux program from its plug-in data and, for what depends on the
// world, the engine it names.
func (s *sh) runTool(t *Tool, r string, words []string, run *ProgRun) (string, string) {
	now := time.Now()
	args := words[1:]
	argv := strings.Join(args, " ")
	run.Tool = t.Name
	ttyOut, ttyErr := s.tty[0], s.tty[1] // an ssh login's terminal, unless redirected or piped; a command over ssh has pipes
	eg := s.h.egress()
	fp := sha256.Sum256([]byte(fmt.Sprint(run.SHA256, run.PID)))
	vars := strings.NewReplacer("${host}", s.h.Hostname, "${user}", s.h.User, "${args}", argv, "${path}", r, "${prog}", words[0],
		"${qpath}", "'"+strings.ReplaceAll(r, "'", `'\''`)+"'", "${uname_r}", s.h.Release(), "${uname_v}", s.h.kernelBuild(),
		"${pid}", strconv.Itoa(run.PID), "${fp}", base64.StdEncoding.EncodeToString(fp[:]), "${fphex}", strings.ToUpper(hex.EncodeToString(fp[:])),
		"${neterr}", map[string]string{"timeout": "connect: connection timed out", "refused": "connect: connection refused",
			"dns": "connect: network is unreachable"}[eg],
		"${uverr}", map[string]string{"timeout": "connection timed out", "refused": "connection refused", "dns": "network is unreachable"}[eg])
	conds := map[string]bool{}
	for _, x := range []string{"timeout", "refused", "dns"} {
		conds[x], conds["no"+x] = eg == x, eg != x
	}
	var o, e strings.Builder
	// emit writes a profile's text: ${next} is the argument after the matched one and ${ws} it as
	// a websocket URL; a line "?cond text" is printed only when cond holds (tty, notty, the egress
	// profile timeout/refused/dns or its negation, notimeout) and "2>text" goes to stderr.
	emit := func(out, arg, next string) {
		_, addr, _ := strings.Cut(arg, ":") // a socat address's host:port, without its options
		addr, _, _ = strings.Cut(addr, ",")
		out = strings.NewReplacer("${arg}", arg, "${next}", next, "${ws}", wsURL(next), "${argaddr}", addr).Replace(vars.Replace(out))
		out = reLogrus.ReplaceAllStringFunc(out, func(m string) string {
			g := reLogrus.FindStringSubmatch(m)
			n, _ := strconv.Atoi(g[1])
			if ttyErr { // logrus writes to stderr and colours it on a terminal
				color := map[string]int{"debug": 37, "warning": 33, "error": 31, "fatal": 31, "info": 36}[g[2]]
				return fmt.Sprintf("\x1b[%dm%s\x1b[0m[%04d] %-44s ", color, strings.ToUpper(g[2])[:4], n, g[3])
			}
			return fmt.Sprintf("time=%q level=%s msg=%q", now.Add(time.Duration(n)*time.Second).UTC().Format(time.RFC3339), g[2], g[3])
		})
		out = reClock.ReplaceAllStringFunc(out, func(m string) string {
			g := reClock.FindStringSubmatch(m)
			n, _ := strconv.Atoi(g[2])
			at := now.Add(time.Duration(n) * time.Second).UTC()
			switch g[1] {
			case "ts":
				return at.Format("2006/01/02 15:04:05")
			case "rfc":
				return at.Format(time.RFC3339)
			}
			return fmt.Sprintf("%04d", n)
		})
		for _, l := range strings.SplitAfter(out, "\n") {
			var cs []string
			for strings.HasPrefix(l, "?") { // conditions, each "?cond "
				c, rest, _ := strings.Cut(l, " ")
				cs, l = append(cs, c[1:]), rest
			}
			tty := map[bool]bool{true: ttyErr, false: ttyOut}[strings.HasPrefix(l, "2>")] // the line's own stream
			keep := true
			for _, c := range cs {
				keep = keep && map[string]bool{"tty": tty, "notty": !tty}[c] || keep && c != "tty" && c != "notty" && conds[c]
			}
			if !keep {
				continue
			}
			if strings.HasPrefix(l, "2>") {
				e.WriteString(l[2:])
			} else {
				o.WriteString(l)
			}
		}
	}
	emit(t.Banner, "", "")
	matched, code, runs := false, t.Exit, t.Runs
	try := func(i int, arg, next string) {
		for _, a := range t.Args {
			if (a.Pos == 0 || a.Pos == i+1) && regexp.MustCompile("(?i)"+a.Match).MatchString(arg) {
				emit(a.Out, arg, next)
				matched, code = true, a.Exit
				if a.Runs != "" {
					runs = a.Runs
				}
				return
			}
		}
	}
	if len(args) == 0 {
		try(0, "", "") // a profile's "^$" at position 1: no arguments
	}
	for i, arg := range args {
		if matched {
			break
		}
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		try(i, arg, next)
	}
	if !matched {
		emit(t.Default, "", "")
	}
	for _, st := range t.Steps {
		out := ""
		if st.Cmd != "" {
			if out = strings.TrimSuffix(s.shellOut(vars.Replace(st.Cmd)), "\n"); out == "" {
				continue
			}
		}
		text := strings.ReplaceAll(st.Out, "${out}", strings.ReplaceAll(out, "${", "$\x00{")) // the world's text is not expanded again
		if st.Stderr {
			text = "2>" + strings.ReplaceAll(text, "\n", "\n2>")
			text = strings.TrimSuffix(text, "2>")
		}
		emit(text, "", "")
	}
	if t.Engine == "pspy" {
		o.WriteString(s.pspy(now))
	}
	listen := ""
	if t.Listen != "" && regexp.MustCompile(t.Listen).MatchString(argv) {
		listen, runs = listenAddr(t.Listen, argv, t.Port), "always" // a server waits for a peer that never comes
	}
	running := runs == "always" || runs != "" && conds[runs]
	if listen == "" {
		run.Dial = ipPorts(argv) // a client mode dials what its command line names
		s.out.Targets = append(s.out.Targets, run.Dial...)
	}
	hold := 0.0
	if running || len(t.Steps) > 0 || t.Engine != "" {
		hold = t.Hold
	}
	switch {
	case s.bg && running:
		life := time.Duration(20000+s.h.hash(run.SHA256)%20000) * time.Second
		if runs != "always" { // it gives up when its connect times out
			life = time.Duration(s.connectHold()) * time.Second
		}
		s.startProg(r, run.PID, words, run.Dial, true, now, life, listen, code)
	case s.bg:
		s.startProg(r, run.PID, words, run.Dial, true, now, time.Duration(max(hold, 1))*time.Second, "", code)
	case running: // it would run on: the reply ends when the operator gives up and presses ^C
		s.out.Sleep += hold
		if ttyOut {
			o.WriteString("^C\n")
		}
		code = 130
	default:
		s.out.Sleep += hold
	}
	s.last = code
	return strings.ReplaceAll(o.String(), "$\x00{", "${"), strings.ReplaceAll(e.String(), "$\x00{", "${")
}

// wsURL is a chisel server argument as the websocket URL it dials: http(s) becomes ws(s), and a
// missing port the scheme's.
func wsURL(server string) string {
	if server == "" {
		return ""
	}
	if !strings.Contains(server, "://") {
		server = "http://" + server
	}
	scheme, rest, _ := strings.Cut(server, "://")
	host, _, _ := strings.Cut(rest, "/")
	if !strings.Contains(host, ":") {
		rest = strings.Replace(rest, host, host+map[bool]string{true: ":443", false: ":80"}[scheme == "https"], 1)
	}
	return map[bool]string{true: "wss", false: "ws"}[scheme == "https"] + "://" + rest
}

// listenAddr is the address a server mode binds: the pattern's "port" group, else the profile's port.
func listenAddr(pat, argv string, port int) string {
	re := regexp.MustCompile(pat)
	if m := re.FindStringSubmatch(argv); m != nil {
		if i := re.SubexpIndex("port"); i > 0 && m[i] != "" {
			return "0.0.0.0:" + m[i]
		}
	}
	return fmt.Sprintf("0.0.0.0:%d", port)
}

// shellOut runs emulated commands for an engine, as the program would through its own shell.
func (s *sh) shellOut(src string) string {
	sub := *s
	sub.depth, sub.exited, sub.last, sub.scripts, sub.bg = s.depth+1, false, 0, 0, false
	sub.out = &Out{}
	o, _, _ := sub.script(src, "")
	s.steps = sub.steps
	return o
}

// pspy prints what its first scan of /proc finds: every process, coloured by uid as pspy colours.
func (s *sh) pspy(now time.Time) string {
	var b strings.Builder
	b.WriteString("Config: Printing events (colored=true): processes=true | file-system-events=false ||| Scanning for processes every 100ms and on inotify events ||| Watching directories: [/usr /tmp /etc /home /var /opt] (recursive) | [] (non-recursive)\n")
	b.WriteString("Draining file system events due to startup...\ndone\n")
	at := now.Add(time.Second).UTC().Format("2006/01/02 15:04:05")
	procs := append(s.h.running(now), s.h.sessProcs()...)
	slices.SortFunc(procs, func(a, b Proc) int { return b.PID - a.PID }) // pspy reports newest first on its first scan
	for _, p := range procs {
		uid := -1
		if u := s.h.user(p.User); u != nil {
			uid = u.UID
		}
		h := fnv.New32a()
		h.Write([]byte(strconv.Itoa(uid)))
		color := int(h.Sum32())%6 + 1
		us := strconv.Itoa(uid)
		if uid < 0 {
			us = "???"
		}
		cmd := p.Cmd
		if strings.HasPrefix(cmd, "[") && strings.HasSuffix(cmd, "]") { // a kernel thread's /proc/<pid>/cmdline is empty
			cmd = ""
		}
		fmt.Fprintf(&b, "%s \x1b[%d;1mCMD: UID=%-5s PID=%-6d | %s\x1b[0m\n", at, 30+color, us, p.PID, cmd)
	}
	return b.String()
}

// cmdPgrep lists processes by name, or by command line with -f (procps-ng 3.3.17).
func cmdPgrep(c *call) int {
	set, vals, rest, ok := c.flags("flaxnoc", "u")
	if !ok || len(rest) != 1 {
		return uncov
	}
	pat := rest[0]
	if set['x'] { // the whole name (or command line with -f)
		pat = "^(?:" + pat + ")$"
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		fmt.Fprintf(&c.err, "pgrep: invalid regular expression: %s\n", rest[0])
		return 2
	}
	procs := append(c.h.running(c.s.now()), c.h.sessProcs()...)
	if cn := c.s.conn; c.h.live == nil && cn != nil && cn.line != "" && !c.s.execNow() { // pgrep leaves itself out, also run in place of bash
		procs = append(procs, c.s.shellProc())
	}
	slices.SortFunc(procs, func(a, b Proc) int { return a.PID - b.PID })
	if set['n'] || set['o'] { // the newest or oldest match only: by pid, as the session's own start in pid order
		var hit []Proc
		for _, p := range procs {
			comm := strings.Trim(path.Base(strings.Fields(p.Cmd + " x")[0]), "[]:")
			if len(comm) > 15 {
				comm = comm[:15]
			}
			if re.MatchString(map[bool]string{true: p.Cmd, false: comm}[set['f']]) && (vals['u'] == "" || vals['u'] == p.User) {
				hit = append(hit, p)
			}
		}
		procs = nil
		if len(hit) > 0 {
			procs = []Proc{hit[len(hit)-1]}
			if set['o'] {
				procs = []Proc{hit[0]}
			}
		}
	}
	n := 0
	for _, p := range procs {
		comm := path.Base(strings.Fields(p.Cmd + " x")[0])
		comm = strings.Trim(comm, "[]:")
		if len(comm) > 15 {
			comm = comm[:15]
		}
		if !re.MatchString(map[bool]string{true: p.Cmd, false: comm}[set['f']]) || vals['u'] != "" && vals['u'] != p.User {
			continue
		}
		n++
		if set['c'] {
			continue
		}
		switch {
		case set['a']:
			fmt.Fprintf(&c.out, "%d %s\n", p.PID, p.Cmd)
		case set['l']:
			fmt.Fprintf(&c.out, "%d %s\n", p.PID, comm)
		default:
			fmt.Fprintf(&c.out, "%d\n", p.PID)
		}
	}
	if set['c'] {
		fmt.Fprintf(&c.out, "%d\n", n)
	}
	if n == 0 {
		return 1
	}
	return 0
}
