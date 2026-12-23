package shell

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// sshHost finds a host ssh can log on to by name, FQDN or address.
func (h *Host) sshHost(target string) (*Host, string, bool) {
	t := strings.ToLower(target)
	for k, r := range h.SSHHosts {
		if t == k || strings.HasPrefix(t, k+".") || t == r.Addr {
			return r, k, true
		}
	}
	return nil, "", false
}

// cmdSshpass runs a command with the password for the ssh inside it: -p PASS, -e ($SSHPASS) or -f FILE.
func cmdSshpass(c *call) int {
	args, pw, set := c.args[1:], "", false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		args = args[1:]
		val := func() string {
			if len(a) > 2 {
				return a[2:]
			}
			if len(args) == 0 {
				return ""
			}
			v := args[0]
			args = args[1:]
			return v
		}
		switch {
		case strings.HasPrefix(a, "-p"):
			pw, set = val(), true
		case a == "-e":
			pw, set = c.s.env["SSHPASS"], true
		case strings.HasPrefix(a, "-f"):
			d, err := c.h.read(c.path(val()))
			if err != nil {
				c.errf("Failed to open password file: %v", err)
				return 3
			}
			pw, _, _ = strings.Cut(d, "\n")
			set = true
		case a == "-v":
		default:
			return uncov
		}
	}
	if len(args) == 0 || !set {
		c.err.WriteString("Usage: sshpass [-f|-d|-p|-e] [-hV] command parameters\n")
		return 1
	}
	prev := c.s.sshpass
	c.s.sshpass = pw
	o, e := c.s.exec(args, c.in)
	c.s.sshpass = prev
	c.out.WriteString(o)
	c.err.WriteString(e)
	if c.s.last == 255 && strings.Contains(e, "Permission denied") {
		return 5 // sshpass: invalid password
	}
	return c.s.last
}

// sshLogon answers ssh or scp to a host that has accounts here: a password from sshpass or a private
// key (-i, else the user's ~/.ssh/id_*) holding the account's secret logs on, and the command runs there.
func sshLogon(c *call, name, target, key string, r *Host) int {
	user, strict, cmdAt := c.h.User, true, -1
	var keys, scpOps []string
	flags := valueFlags[name]
	for i := 1; i < len(c.args); i++ {
		a := c.args[i]
		if strings.HasPrefix(a, "-") && cmdAt < 0 {
			if len(a) == 2 && strings.Contains(flags, a[1:]) && i+1 < len(c.args) {
				i++
				switch a {
				case "-l":
					user = c.args[i]
				case "-i":
					keys = append(keys, c.args[i])
				case "-o":
					if l := strings.ToLower(strings.ReplaceAll(c.args[i], " ", "=")); strings.Contains(l, "stricthostkeychecking=no") || strings.Contains(l, "stricthostkeychecking=accept-new") {
						strict = false
					}
				}
			} else if strings.HasPrefix(a, "-i") && len(a) > 2 {
				keys = append(keys, a[2:])
			}
			continue
		}
		if name == "scp" {
			scpOps = append(scpOps, a)
			if h, _, ok := strings.Cut(a, ":"); ok {
				if at := strings.LastIndex(h, "@"); at >= 0 {
					user = h[:at]
				}
			}
			continue
		}
		if cmdAt < 0 {
			if at := strings.LastIndex(a, "@"); at >= 0 {
				user = a[:at]
			}
			cmdAt = i + 1
			break
		}
	}
	if strict && !KnownHost(c.h.Files[c.h.home(c.h.User)+"/.ssh/known_hosts"], key, target, r.Addr) {
		c.err.WriteString("Host key verification failed.\n")
		if name == "scp" {
			c.err.WriteString("scp: Connection closed\n")
		}
		return 255
	}
	if !strict {
		fmt.Fprintf(&c.err, "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\r\n", target)
	}
	secret, ok := r.SSHLogin[user]
	// sshpass's password logs on when it is the account's, or the one the session logged on to it with
	auth := ok && secret != "" && c.s.sshpass == secret || c.s.sshpass != "" && r.Pinned[user] == c.s.sshpass
	if !auth && ok && secret != "" {
		if len(keys) == 0 {
			home := c.h.home(c.h.User)
			keys = []string{home + "/.ssh/id_rsa", home + "/.ssh/id_ecdsa", home + "/.ssh/id_ed25519"}
		}
		for _, k := range keys {
			if d, err := c.h.read(c.path(k)); err == nil && KeyHolds(d, secret) {
				auth = true
			}
		}
	}
	if c.s.sshpass != "" {
		c.cloud("ssh", "", user+"@"+key, c.s.sshpass, 1) // the core logs it in cred_tried, as sudo -S
	}
	if !auth {
		if c.s.sshpass != "" {
			c.err.WriteString("Permission denied, please try again.\r\n")
		} else {
			fmt.Fprintf(&c.err, "%s@%s: Permission denied (publickey,password).\r\n", user, target)
		}
		if name == "scp" {
			c.err.WriteString("scp: Connection closed\n")
		}
		return 255
	}
	if c.h.sshDepth >= 8 {
		c.err.WriteString("ssh_exchange_identification: read: Connection reset by peer\r\n")
		return 255
	}
	v := r.Clone()
	v.User, v.Cwd, v.Egress, v.Quota, v.SSHHosts, v.sshDepth = user, v.home(user), c.h.Egress, c.h.Quota, c.h.SSHHosts, c.h.sshDepth+1
	v.Answers = withFetches(v.Answers, c.h.Answers)
	if v.Web == "" && c.h.Web != "" { // the site is on the same network for a peer as for its caller
		v.Web, v.Peers = c.h.Web, maps.Clone(v.Peers)
		if v.Peers == nil {
			v.Peers = map[string]string{}
		}
		if _, ok := v.Peers[c.h.Web]; !ok {
			v.Peers[c.h.Web] = c.h.Peers[c.h.Web]
		}
	}
	if v.Cwd == "" {
		v.Cwd = "/"
	}
	if name == "scp" {
		return scpCopy(c, v, key, scpOps)
	}
	script, stdin := "", ""
	if cmdAt > 0 && cmdAt < len(c.args) {
		script = strings.Join(c.args[cmdAt:], " ")
	} else {
		c.err.WriteString("Pseudo-terminal will not be allocated because stdin is not a terminal.\r\n")
		script = c.in
	}
	o := Run(v, script, stdin)
	c.out.WriteString(o.Stdout)
	c.err.WriteString(o.Stderr)
	c.sshKeep(key, v, &o)
	c.passFetches(o.Fetch)
	return o.Exit
}

// scpCopy copies between this host and v, which ssh logged on to: one source and a destination, either side remote.
func scpCopy(c *call, v *Host, key string, ops []string) int {
	if len(ops) != 2 {
		c.err.WriteString("usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           [-P port] [-S program] [-X sftp_option] source ... target\n")
		return 1
	}
	remote := func(op string) (string, bool) {
		h, p, ok := strings.Cut(op, ":")
		if !ok || strings.Contains(h, "/") {
			return "", false
		}
		if p == "" {
			p = "."
		}
		return p, true
	}
	src, dst := ops[0], ops[1]
	if rp, ok := remote(src); ok { // download
		d, err := v.read(v.abs(v.Cwd, rp))
		if err != nil {
			fmt.Fprintf(&c.err, "scp: %s: %v\n", rp, err)
			return 1
		}
		to := c.path(dst)
		if _, k := c.h.stat(to); k == dir {
			to = path.Join(to, path.Base(rp))
		}
		if err := c.h.write(to, d, false); err != nil {
			fmt.Fprintf(&c.err, "scp: %s: %v\n", dst, err)
			return 1
		}
		c.sshKeep(key, v, &Out{})
		return 0
	}
	rp, ok := remote(dst)
	if !ok {
		return uncov // a local copy: cp's job
	}
	d, err := c.h.read(c.path(src))
	if err != nil {
		fmt.Fprintf(&c.err, "scp: %s: %v\n", src, err)
		return 1
	}
	to := v.abs(v.Cwd, rp)
	if _, k := v.stat(to); k == dir {
		to = path.Join(to, path.Base(src))
	}
	if err := v.write(to, d, false); err != nil {
		fmt.Fprintf(&c.err, "scp: %s: %v\n", rp, err)
		return 1
	}
	c.h.Quota = v.Quota
	c.sshKeep(key, v, &Out{})
	return 0
}

// sshKeep records what a run over ssh did for the caller: writes on the host, where it went, what it reached.
func (c *call) sshKeep(key string, v *Host, o *Out) {
	out := c.s.out
	rk := key // a host of a world inside the maze is reported with its world: <id>|<host>
	if v.World != "" {
		rk = v.World + "|" + key
	}
	if !slices.Contains(out.Reached, rk) {
		out.Reached = append(out.Reached, rk)
	}
	for _, k := range o.Reached {
		if !slices.Contains(out.Reached, k) {
			out.Reached = append(out.Reached, k)
		}
	}
	if out.Remote == nil {
		out.Remote = map[string]map[string]Change{}
	}
	if len(v.Changes) > 0 {
		if out.Remote[rk] == nil {
			out.Remote[rk] = map[string]Change{}
		}
		maps.Copy(out.Remote[rk], v.Changes)
		c.h.SSHHosts[key].Apply(v.Changes) // later commands in this run see the write
		c.h.Quota = v.Quota
	}
	for k, ch := range o.Remote {
		if out.Remote[k] == nil {
			out.Remote[k] = map[string]Change{}
		}
		maps.Copy(out.Remote[k], ch)
	}
	for _, r := range o.Runs {
		if r.Host == "" {
			r.Host = key
		}
		out.Runs = append(out.Runs, r)
	}
	out.Targets = append(out.Targets, o.Targets...)
	out.Cloud = append(out.Cloud, o.Cloud...)
	out.Sleep += o.Sleep
}

func (h *Host) home(user string) string {
	if u := h.user(user); u != nil {
		return u.Home
	}
	return ""
}
