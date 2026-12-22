package vite

import (
	"errors"
	"path"
	"strings"
)

// Host is the dev server's machine as the emulation sees it: the project, the files the dev
// user can read, and a shell that runs (emulates) what a payload's child_process calls start.
type Host interface {
	Root() string // the project root, also the server's cwd
	Home() string
	User() string
	UID() int
	Hostname() string
	Kernel() string
	NodeVersion() string
	PID() int
	Env() map[string]string
	Stat(p string) (Info, bool) // follows symbolic links
	Realpath(p string) string   // symbolic links resolved; p when it does not exist
	Read(p string) (string, error)
	List(p string) ([]string, error)
	Write(p, data string, appendTo bool) error
	Exec(line string) Exec // /bin/sh -c line, as the dev user in the project root
}

// Info is what stat says about a path.
type Info struct {
	Dir         bool
	Size        int64
	Mtime       int64 // milliseconds
	Readable    bool  // by the dev user
	Unreachable bool  // the dev user cannot search a directory above it: its own stat fails (EACCES)
}

// exists is fs.existsSync for the dev user: false under a directory it cannot search, and for a
// file named with a trailing slash (ENOTDIR).
func exists(h Host, p string) bool {
	info, ok := h.Stat(p)
	return ok && !info.Unreachable && (info.Dir || !strings.HasSuffix(p, "/"))
}

// Exec is a command's result.
type Exec struct {
	Stdout string
	Exit   int
}

// Errors a Host returns, worded as Node words them.
var (
	ErrNoEnt  = errors.New("ENOENT: no such file or directory")
	ErrAccess = errors.New("EACCES: permission denied")
	ErrIsDir  = errors.New("EISDIR: illegal operation on a directory, read")
)

// cleanPath is path.Clean for absolute paths, as Node's path.posix.normalize leaves them.
func cleanPath(p string) string {
	if p == "" {
		return "."
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// relPath is path.posix.relative(from, to) for absolute paths.
func relPath(from, to string) string {
	f := strings.Split(strings.Trim(path.Clean(from), "/"), "/")
	t := strings.Split(strings.Trim(path.Clean(to), "/"), "/")
	if f[0] == "" {
		f = nil
	}
	if t[0] == "" {
		t = nil
	}
	i := 0
	for i < len(f) && i < len(t) && f[i] == t[i] {
		i++
	}
	var out []string
	for range f[i:] {
		out = append(out, "..")
	}
	out = append(out, t[i:]...)
	return strings.Join(out, "/")
}

// resolvePath is path.posix.resolve(base, p).
func resolvePath(base, p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(base, p)
}
