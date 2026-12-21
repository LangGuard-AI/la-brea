package shell

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"labrea/internal/salt"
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

// TestFilledUsersUnique: no two users of a filled host share a uid, and _chrony, which adduser --system
// adds after the host's own accounts, takes the first free id at or above 100, not 1000 after
// fwupd-refresh's 999, which is the first login's.
func TestFilledUsersUnique(t *testing.T) {
	defer salt.Set(nil)
	chrony := 0
	for _, seed := range []string{"", "uid-0", "uid-1", "uid-2", "uid-3", "uid-4", "uid-5"} {
		salt.Set(nil)
		if seed != "" {
			salt.Set([]byte(seed))
		}
		h := &Host{Hostname: "gitea05", Addr: "10.20.5.5", Kernel: "6.8.0-1021-azure",
			Users:  []User{{Name: "postgres", UID: 112, GID: 121, Home: "/var/lib/postgresql", Shell: "/bin/bash"}, {Name: "bwpadmin", UID: 1000, GID: 1000, Home: "/home/bwpadmin", Shell: "/bin/bash"}},
			Groups: []Group{{Name: "postgres", GID: 121}, {Name: "bwpadmin", GID: 1000}}}
		if err := h.Fill(); err != nil {
			t.Fatal(err)
		}
		uids, gids := map[int]string{}, map[int]string{}
		for _, u := range h.Users {
			if o, dup := uids[u.UID]; dup {
				t.Errorf("seed %q: %s and %s share uid %d", seed, o, u.Name, u.UID)
			}
			uids[u.UID] = u.Name
			if u.Name == "_chrony" && (u.UID < 100 || u.UID > 999 || u.GID < 100 || u.GID > 999) {
				t.Errorf("seed %q: _chrony is %d:%d", seed, u.UID, u.GID)
			}
		}
		for _, g := range h.Groups {
			if o, dup := gids[g.GID]; dup {
				t.Errorf("seed %q: groups %s and %s share gid %d", seed, o, g.Name, g.GID)
			}
			gids[g.GID] = g.Name
		}
		if h.chrony() {
			chrony++
		}
		if h.chrony() && uids[113] != "_chrony" {
			t.Errorf("seed %q: _chrony is not uid 113 (%v)", seed, uids[113])
		}
	}
	if chrony == 0 {
		t.Fatal("no seed gave the host chrony")
	}
}

// A host by the same name in two worlds of one deployment has its own ssh host key and machine id;
// the root world's are what they were before there were worlds.
func TestWorldsApart(t *testing.T) {
	defer salt.Set(nil)
	salt.Set([]byte("worlds-apart-0123456789"))
	ids := map[string]bool{}
	keys := map[string]bool{}
	for _, w := range []string{"", "a1b2c3d4e5f6", "0f9e8d7c6b5a"} {
		h := &Host{Hostname: "db01", Addr: "10.1.0.4", World: w}
		if err := h.Fill(); err != nil {
			t.Fatal(err)
		}
		ids[h.Files["/etc/machine-id"]] = true
		keys[string(HostKey(w, "db01"))] = true
	}
	if len(ids) != 3 || len(keys) != 3 {
		t.Errorf("%d machine ids, %d host keys for one name in three worlds", len(ids), len(keys))
	}
}
