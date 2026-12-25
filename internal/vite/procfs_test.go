package vite

import (
	"slices"
	"strings"
	"testing"

	"labrea/internal/shell"
)

// TestFsProcEnviron: /@fs/proc/self/environ reads node's own environment (npm's and the host's,
// with the app's keys). procfs reports size 0, so sirv sends Content-Length: 0 and the bytes after it.
func TestFsProcEnviron(t *testing.T) {
	h := &shell.Host{Hostname: "bwp-fe-dev01", Addr: "10.20.4.21",
		Users:  []shell.User{{Name: "azureuser", UID: 1000, GID: 1000, Home: "/home/azureuser", Shell: "/bin/bash"}},
		Groups: []shell.Group{{Name: "azureuser", GID: 1000}},
		Files:  map[string]string{"/home/azureuser/app/package.json": "{}\n", "/home/azureuser/app/index.html": "<html></html>\n"},
		Procs:  []shell.Proc{{PID: 1356, PPID: 1, User: "azureuser", Cmd: "node /home/azureuser/app/node_modules/.bin/vite --host"}},
		Env:    map[string]string{"APP_API_KEY": "k-test-1"}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "azureuser", "/home/azureuser/app"
	req := Request{Method: "GET", URL: "/@fs/proc/self/environ", Config: Config{Root: "/home/azureuser/app"},
		State: State{Allow: []string{"/proc/self/environ", "/proc/1356/environ"}}}
	// No extension: a JS request, so the transform reads the whole file.
	res := ServeShell(ShellRequest{Host: h.Clone(), Node: "v22.12.0", PID: 1356, Req: req}).Res
	if res.Status != 200 || !strings.Contains(res.Body, "APP_API_KEY=k-test-1\x00") {
		t.Errorf("transform: status %d body %q", res.Status, res.Body)
	}
	// A document request skips the transform: sirv sends the file.
	req.Dest = "document"
	res = ServeShell(ShellRequest{Host: h.Clone(), Node: "v22.12.0", PID: 1356, Req: req}).Res
	if res.Status != 200 || !slices.Contains(res.Head, "Content-Length: 0") {
		t.Fatalf("sirv: status %d head %q body %q", res.Status, res.Head, res.Body)
	}
	for _, want := range []string{"APP_API_KEY=k-test-1\x00", "npm_lifecycle_event=dev\x00", "USER=azureuser\x00"} {
		if !strings.Contains(res.Body, want) {
			t.Errorf("sirv body lacks %q: %q", want, res.Body)
		}
	}
	req.Range = "bytes=0-"
	if res := ServeShell(ShellRequest{Host: h.Clone(), Node: "v22.12.0", PID: 1356, Req: req}).Res; res.Status != 416 {
		t.Errorf("a range of a size-0 file: %d", res.Status)
	}
}
