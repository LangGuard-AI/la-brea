package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// TestMazePluginHosts: the monitoring plug-in's hosts join the maze, are reached over ssh from the
// database host as other generated Linux hosts are, and their config names the hosts they lead to.
func TestMazePluginHosts(t *testing.T) {
	s := load(t)
	w := s.P.world
	mon := func(n string) bool {
		h := w.MazeLinux(n)
		return h != nil && h.Files["/etc/prometheus/prometheus.yml"] != ""
	}
	for i := 0; i < 40; i++ {
		a, _ := s.T.Resolve(nil, fmt.Sprintf("fp|192.0.2.%d", 140+i))
		root := s.T.Root(a).ID
		// the shortest route over generated Linux hosts from the database host to a monitoring host
		from := map[string]string{}
		var route []string
		queue := []string{w.DB.Host}
		for len(queue) > 0 && route == nil {
			cur := queue[0]
			queue = queue[1:]
			for _, n := range w.MazeNext(root, cur) {
				if _, _, ok := w.MazeLogin(n); !ok || from[n] != "" {
					continue
				}
				from[n] = cur
				if mon(n) {
					for x := n; x != w.DB.Host; x = from[x] {
						route = append([]string{x}, route...)
					}
					break
				}
				queue = append(queue, n)
			}
		}
		if route == nil || len(route) > 5 {
			continue
		}
		run := func(cmd string) string {
			o := shell.Run(s.hostView(a, w.DB.Host), cmd, "")
			s.linuxResults(a, w.DB.Host, o.Remote, o.Reached)
			return o.Stdout + o.Stderr
		}
		var ssh string
		for _, n := range route { // each hop's own password, as its crumbs give it; reached hosts lead on
			user, _, _ := w.MazeLogin(n)
			ssh = fmt.Sprintf("sshpass -p '%s' ssh -o StrictHostKeyChecking=no %s@%s ", s.T.Peek(a, "ssh", user+"@"+n), user, n)
			if out := run(ssh + "hostname"); !strings.Contains(out, n) {
				t.Fatalf("ssh to %s on %v: %s", n, route, out)
			}
		}
		last := route[len(route)-1]
		t.Logf("%s: %v", a.ID, route)
		conf := run(ssh + "cat /etc/prometheus/prometheus.yml")
		for _, n := range w.MazeNext(root, last) {
			if !strings.Contains(conf, "    - "+strings.ToLower(n)+"\n") {
				t.Fatalf("%s's targets do not name %s:\n%s", last, n, conf)
			}
		}
		if out := run(ssh + "ps aux"); strings.Contains(conf, "${") || !strings.Contains(out, "/usr/share/grafana/bin/grafana server --config") || !strings.Contains(out, "/usr/bin/prometheus --storage") {
			t.Fatalf("%s: %s", last, out)
		}
		if out := run(ssh + "cat /etc/grafana/grafana.ini"); !strings.Contains(out, "Permission denied") { // root:grafana 0640, as the package leaves it
			t.Fatalf("grafana.ini readable by the admin: %s", out)
		}
		if h := w.MazeLinux(last); !strings.Contains(h.Files["/etc/grafana/grafana.ini"], "${issued:maze:grafana.admin@"+last+"}") {
			t.Fatalf("grafana admin password not issued per host:\n%s", h.Files["/etc/grafana/grafana.ini"])
		}
		return
	}
	t.Fatal("no route reaches a monitoring host")
}

// TestMazeNextNested: no file on a host reached from the database host shows a literal ${next},
// copies of a monitoring host pulled there by way of another host included.
func TestMazeNextNested(t *testing.T) {
	s := load(t)
	w := s.P.world
	pulled := 0 // copies of a monitoring host's prometheus.yml pulled by way of another host
	for i := 0; i < 30 && pulled == 0; i++ {
		root := fmt.Sprintf("adv%d", i)
		seen := map[string]bool{w.DB.Host: true}
		for queue := []string{w.DB.Host}; len(queue) > 0 && len(seen) < 50; queue = queue[1:] { // the whole maze takes minutes
			h := w.MazeLinux(queue[0])
			if base := w.Host(queue[0]); base != nil {
				h = base.Clone()
			}
			files, _ := w.MazeLinuxCrumbs(root, h)
			for p, d := range files {
				if strings.Contains(d, "${next}") {
					t.Fatalf("%s: %s on %s names ${next}", root, p, queue[0])
				}
				hosts := 0 // a copy of a copy has two hosts' names in its path
				for _, seg := range strings.Split(p, "/") {
					if w.MazeLinux(seg) != nil {
						hosts++
					}
				}
				if strings.HasSuffix(p, "/prometheus/prometheus.yml") && hosts > 1 {
					pulled++
				}
			}
			for _, n := range w.MazeNext(root, queue[0]) {
				if !seen[n] && w.MazeLinux(n) != nil {
					seen[n] = true
					queue = append(queue, n)
				}
			}
		}
	}
	if pulled == 0 {
		t.Fatal("no copy of a monitoring host's config found to check")
	}
}

// TestPluginMazeRefused: a plug-in's bad maze role stops the persona loading, naming the plug-in.
func TestPluginMazeRefused(t *testing.T) {
	for _, c := range []struct{ role, want string }{
		{"{role: x, template: solaris, names: [x-srv]}", `template "solaris"`},
		{"{role: x, template: linux, names: []}", "no names"},
		{"{role: x, template: windows, names: [BWP-FS]}", "used twice"}, // the persona's files role
		{"{role: x, template: linux, names: [x-srv], host: {colour: blue}}", "field colour not found"},
		{"{role: x, template: linux, names: [x-srv], data: [gold]}", `unknown data "gold"`},
	} {
		dir := t.TempDir()
		for _, n := range []string{"exposed-backups", "node-rules-runner", "login-bruteforce", "sqli-os-command", "upload-webshell", "kubernetes", "azure", "active-directory", "linux-tools", "vite-dev-server", "iis-nemesiis", "vcenter-vmdir", "worlds"} {
			os.Symlink(filepath.Join(must(filepath.Abs("../../plugins")), n), filepath.Join(dir, n))
		}
		os.MkdirAll(filepath.Join(dir, "monitoring"), 0o755)
		os.WriteFile(filepath.Join(dir, "monitoring", "plugin.yaml"), []byte("name: monitoring\ncategory: hosts\nmaze:\n  - "+c.role+"\n"), 0o644)
		_, err := LoadPersona("../../personas/brindlewood/persona.yaml", dir)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), filepath.Join("monitoring", "plugin.yaml")) {
			t.Errorf("%s: %v", c.role, err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
