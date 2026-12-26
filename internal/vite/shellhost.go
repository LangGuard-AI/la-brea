package vite

import (
	"hash/fnv"
	"maps"
	"path"
	"sort"
	"strings"

	"labrea/internal/shell"
)

// ShellRequest is one request for the sandboxed engine: the dev host as the world has it, and
// the request with the dev server's state.
type ShellRequest struct {
	Host *shell.Host `json:"host"` // User and Cwd set: the dev user, the project root
	Node string      `json:"node"` // process.version
	PID  int         `json:"pid"`  // the dev server's node process
	Req  Request     `json:"req"`
}

// ShellResult is the answer, what the payload's commands did, and the files they wrote.
type ShellResult struct {
	Res   Response                `json:"res"`
	Outs  []shell.Out             `json:"outs,omitempty"`
	Files map[string]shell.Change `json:"files,omitempty"`
}

// ServeShell answers r on the emulated Linux host; commands run in the shell emulator.
func ServeShell(r ShellRequest) ShellResult {
	sh := &shellHost{h: r.Host, node: r.Node, pid: r.PID}
	if r.PID > 0 { // /proc/self is node, with the environment npm gave it
		r.Host.Self, r.Host.Environ = r.PID, map[int]map[string]string{r.PID: sh.Env()}
	}
	res := Serve(sh, r.Req)
	return ShellResult{Res: res, Outs: sh.outs, Files: r.Host.Changes}
}

type shellHost struct {
	h    *shell.Host
	node string
	pid  int
	outs []shell.Out
}

func (s *shellHost) Root() string        { return s.h.Cwd }
func (s *shellHost) User() string        { return s.h.User }
func (s *shellHost) Hostname() string    { return s.h.Hostname }
func (s *shellHost) Kernel() string      { return s.h.Kernel }
func (s *shellHost) NodeVersion() string { return s.node }
func (s *shellHost) PID() int            { return s.pid }

func (s *shellHost) Home() string {
	if u := s.h.Account(s.h.User); u != nil {
		return u.Home
	}
	return "/home/" + s.h.User
}

func (s *shellHost) UID() int {
	if u := s.h.Account(s.h.User); u != nil {
		return u.UID
	}
	return 1000
}

// Env is the environment npm run gives the dev server.
func (s *shellHost) Env() map[string]string {
	env := map[string]string{"HOME": s.Home(), "USER": s.h.User, "LOGNAME": s.h.User, "SHELL": "/bin/bash",
		"PWD": s.h.Cwd, "INIT_CWD": s.h.Cwd, "LANG": "C.UTF-8", "NODE": "/usr/bin/node",
		"PATH":        s.h.Cwd + "/node_modules/.bin:/home/" + s.h.User + "/node_modules/.bin:/home/node_modules/.bin:/node_modules/.bin:/usr/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"npm_command": "run-script", "npm_lifecycle_event": "dev", "npm_lifecycle_script": "vite --host",
		"npm_package_name": path.Base(s.h.Cwd), "npm_package_version": "0.0.0", "npm_package_json": s.h.Cwd + "/package.json",
		"npm_node_execpath": "/usr/bin/node", "npm_execpath": "/usr/lib/node_modules/npm/bin/npm-cli.js",
		"npm_config_user_agent": "npm/10.9.4 node/" + s.node + " linux x64 workspaces/false"}
	maps.Copy(env, s.h.Env)
	return env
}

func (s *shellHost) Stat(p string) (Info, bool) {
	dir, size, mt, readable, ok := s.h.Stat(p)
	if !ok {
		return Info{}, false
	}
	ms := mt.UnixMilli()
	if ms%1000 == 0 { // the emulator keeps seconds; a real file's time has milliseconds
		f := fnv.New32a()
		f.Write([]byte(s.h.Hostname + s.h.Realpath(p)))
		ms += int64(f.Sum32() % 1000)
	}
	return Info{Dir: dir, Size: size, Mtime: ms, Readable: readable, Unreachable: !s.h.Reachable(p)}, true
}

func (s *shellHost) Realpath(p string) string { return s.h.Realpath(p) }

func nodeErr(err error) error {
	switch {
	case err == nil:
		return nil
	case shell.IsNotExist(err):
		return ErrNoEnt
	case strings.Contains(err.Error(), "directory"):
		return ErrIsDir
	}
	return ErrAccess
}

func (s *shellHost) Read(p string) (string, error) {
	d, err := s.h.ReadFile(p)
	return d, nodeErr(err)
}

func (s *shellHost) List(p string) ([]string, error) {
	names, err := s.h.ReadDir(p)
	if err != nil {
		return nil, nodeErr(err)
	}
	sort.Strings(names)
	return names, nil
}

func (s *shellHost) Write(p, data string, appendTo bool) error {
	if appendTo {
		if old, err := s.h.ReadFile(p); err == nil {
			data = old + data
		}
	}
	if s.h.Meta == nil {
		s.h.Meta = map[string]string{}
	}
	return nodeErr(s.h.WriteFile(p, data))
}

// Exec runs line as /bin/sh -c does, as the dev user in the project root.
func (s *shellHost) Exec(line string) Exec {
	out := shell.Run(s.h, line, "")
	s.outs = append(s.outs, out)
	return Exec{Stdout: out.Stdout, Exit: out.Exit}
}
