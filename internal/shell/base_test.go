package shell

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAzureHost: an -azure kernel makes the host an Azure VM throughout: NIC, routes, disks, CPU.
func TestAzureHost(t *testing.T) {
	h := &Host{Hostname: "vm1", Addr: "10.1.0.4", Kernel: "6.8.0-1021-azure"}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "root", "/"
	o := Run(h, "ip a; ip r; df -h; uname -v; grep 'model name' /proc/cpuinfo | head -1", "")
	for _, want := range []string{"2: eth0:", "link/ether 00:0d:3a:", "inet 10.1.0.4/24 metric 100 brd", "169.254.169.254 via 10.1.0.1 dev eth0 proto dhcp",
		"/dev/root        62G", "/dev/sdb1        16G", "~22.04.1-Ubuntu SMP", "Platinum 8370C"} {
		if !strings.Contains(o.Stdout, want) {
			t.Errorf("missing %q in\n%s", want, o.Stdout)
		}
	}
	if _, ok := ParseAnswer(h, "curl -s http://169.254.169.254/x", `{"stdout": "route via 168.63.129.16", "exit": 0}`); !ok {
		t.Error("Azure's wireserver address refused in a model answer")
	}
}

// TestBaseMatchesJammyImage compares the base with an extracted ubuntu-22.04 server cloud image
// (LABREA_JAMMY_ROOT, e.g. from ubuntu-22.04-server-cloudimg-amd64-root.tar.xz).
func TestBaseMatchesJammyImage(t *testing.T) {
	root := os.Getenv("LABREA_JAMMY_ROOT")
	if root == "" {
		t.Skip("LABREA_JAMMY_ROOT not set")
	}
	h := &Host{Hostname: "x", Addr: "10.0.0.5"}
	h.Fill()
	for _, f := range []string{"/etc/passwd", "/etc/group"} {
		real, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := h.read(f); got != string(real) {
			t.Errorf("%s differs:\n%s", f, got)
		}
	}
	// Every setuid or setgid file in the image, with its mode, owner and size.
	filepath.WalkDir(filepath.Join(root, "usr"), func(p string, d fs.DirEntry, err error) error {
		info, e := d.Info()
		if err != nil || e != nil || !info.Mode().IsRegular() || info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) == 0 {
			return nil
		}
		rel := strings.TrimPrefix(p, root)
		if _, ok := h.Meta[rel]; !ok || h.Sizes[rel] != info.Size() {
			t.Errorf("%s: meta %q size %d, image size %d", rel, h.Meta[rel], h.Sizes[rel], info.Size())
		}
		return nil
	})
}
