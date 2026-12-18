package core

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"labrea/internal/salt"
	"labrea/internal/shell"
)

// hostsSeen is what an attacker with a root shell would read on each Linux host a deployment has:
// the persona's hosts and the generated ones two jumps out. stockFiles are left out: they are the
// same on every Ubuntu 22.04 server.
func hostsSeen(t *testing.T, seed string) map[string]string {
	salt.Set([]byte(seed))
	defer salt.Set(nil)
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool, s.NoDelay = pool, true
	a, _ := s.T.Resolve(nil, "fp|198.51.100.77")
	root := s.T.Root(a).ID
	var names []string
	for _, h := range p.world.Hosts {
		names = append(names, h.Hostname)
	}
	for _, n := range slices.Clone(names) {
		for _, m := range p.world.MazeNext(root, n) {
			if p.world.MazeLinux(m) != nil {
				names = append(names, strings.ToLower(m))
				for _, m2 := range p.world.MazeNext(root, m) {
					if p.world.MazeLinux(m2) != nil {
						names = append(names, strings.ToLower(m2))
					}
				}
			}
		}
	}
	out := map[string]string{}
	for _, n := range names {
		v := s.baseView(a, n)
		if v == nil {
			continue
		}
		var b strings.Builder
		var paths []string
		for f := range v.Files {
			if !stockFiles[f] {
				paths = append(paths, f)
			}
		}
		slices.Sort(paths)
		for _, f := range paths {
			fmt.Fprintf(&b, "==> %s <==\n%s\n", f, v.Files[f])
		}
		v.User = "root"
		o := shell.Run(v, "uname -a; uptime; free -h; df -h; last | head -5; ps -ef; ss -tlnp; tail -15 /var/log/syslog; tail -15 /var/log/auth.log", "")
		out[n] = b.String() + "==> commands <==\n" + o.Stdout + o.Stderr
	}
	return out
}

// stockFiles are the base image's files whose text is Ubuntu's, not the machine's.
var stockFiles = map[string]bool{"/etc/crontab": true, "/etc/shells": true, "/etc/sudoers": true, "/etc/ssh/sshd_config": true,
	"/etc/lsb-release": true, "/etc/issue": true, "/etc/os-release": true, "/usr/lib/os-release": true, "/proc/cpuinfo": true}

// LABREA_DUMP_DIR=dir writes each deployment's Linux hosts there for reading side by side.
func TestHostsDump(t *testing.T) {
	dir := os.Getenv("LABREA_DUMP_DIR")
	if dir == "" {
		t.Skip("set LABREA_DUMP_DIR")
	}
	for _, seed := range []string{"", "hosts-seed-one-0123456789", "hosts-seed-two-0123456789", "hosts-seed-three-012345678"} {
		for n, text := range hostsSeen(t, seed) {
			f := filepath.Join(dir, "seed-"+seed, n)
			os.MkdirAll(filepath.Dir(f), 0o755)
			os.WriteFile(f, []byte(text), 0o644)
		}
	}
}
