package shell

import (
	"strings"
	"testing"
)

// fileLine is the line of the host's file p that starts with prefix.
func fileLine(h *Host, p, prefix string) string {
	for _, l := range strings.Split(h.content(p), "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// TestUseradd: root's useradd adds the account to /etc/passwd, /etc/shadow (locked), /etc/group
// and /etc/gshadow, and with -m makes its home with the skel files, so chpasswd sets its password
// (cred_set) and id and su know it, in the same run and in a later one.
func TestUseradd(t *testing.T) {
	h := rootHost(t)
	out := Run(h, "useradd -m -s /bin/bash sysbak && echo 'sysbak:Pw-Example-1' | chpasswd && id sysbak", "")
	if out.Exit != 0 || out.Stderr != "" || out.Stdout != "uid=1000(sysbak) gid=1000(sysbak) groups=1000(sysbak)\n" ||
		len(out.Cloud) != 1 || !credSetIs(out.Cloud[0], "chpasswd", "sysbak@bwp-db01", "Pw-Example-1") {
		t.Fatalf("%+v", out)
	}
	for p, want := range map[string]string{
		"/etc/passwd":  "sysbak:x:1000:1000::/home/sysbak:/bin/bash",
		"/etc/group":   "sysbak:x:1000:",
		"/etc/gshadow": "sysbak:!::",
	} {
		if l := fileLine(h, p, "sysbak:"); l != want {
			t.Errorf("%s: %q", p, l)
		}
	}
	if l := shadowLine(h, "sysbak"); !strings.HasPrefix(l, "sysbak:$y$j9T$") || !strings.HasSuffix(l, ":"+today()+":0:99999:7:::") {
		t.Errorf("shadow %q", l)
	}
	if h.Meta["/home/sysbak"] != "0750 sysbak sysbak" || h.Meta["/home/sysbak/.bashrc"] != "0644 sysbak sysbak" || h.Files["/home/sysbak/.profile"] != profile ||
		h.Mtimes["/home/sysbak/.bashrc"] != skelTimes[bashrc].Unix() || !h.Changes["/home/sysbak"].Dir {
		t.Errorf("home: %q %q %d", h.Meta["/home/sysbak"], h.Meta["/home/sysbak/.bashrc"], h.Mtimes["/home/sysbak/.bashrc"])
	}
	later := rootHost(t) // a later run: the session's files on the base host
	later.Apply(h.Changes)
	if out := Run(later, "id sysbak; su sysbak -c id; groups sysbak", ""); out.Exit != 0 || out.Stdout != strings.Repeat("uid=1000(sysbak) gid=1000(sysbak) groups=1000(sysbak)\n", 2)+"sysbak : sysbak\n" {
		t.Fatalf("a later run: %+v", out)
	}
	if out := Run(later, "useradd -m sysbak", ""); out.Exit != 9 || out.Stderr != "useradd: user 'sysbak' already exists\n" {
		t.Fatalf("%+v", out)
	}

	h = rootHost(t)
	out = Run(h, "useradd -g users -G sudo,adm -c 'Ops,,,' ops1 && useradd -p '$6$Mq0b$Xy' svc1 && id ops1", "")
	if out.Exit != 0 || out.Stdout != "uid=1000(ops1) gid=100(users) groups=100(users),4(adm),27(sudo)\n" || len(out.Cloud) != 1 {
		t.Fatalf("%+v", out)
	}
	if c := out.Cloud[0]; c.Service != "cred_set" || c.Class != "useradd" || c.Principal != "svc1@bwp-db01" || c.Call != "$6$Mq0b$Xy" || c.Status != CredHashed {
		t.Fatalf("%+v", c)
	}
	if l := fileLine(h, "/etc/passwd", "ops1:"); l != "ops1:x:1000:100:Ops,,,:/home/ops1:/bin/sh" {
		t.Errorf("%q", l)
	}
	if !strings.HasSuffix(fileLine(h, "/etc/group", "sudo:"), ":ops1") || fileLine(h, "/etc/group", "ops1:") != "" || fileLine(h, "/etc/passwd", "svc1:") != "svc1:x:1001:1001::/home/svc1:/bin/sh" ||
		shadowLine(h, "svc1") != "svc1:$6$Mq0b$Xy:"+today()+":0:99999:7:::" || shadowLine(h, "ops1") != "ops1:!:"+today()+":0:99999:7:::" {
		t.Errorf("%q %q %q", fileLine(h, "/etc/group", "sudo:"), shadowLine(h, "svc1"), shadowLine(h, "ops1"))
	}
	if _, ok := h.Changes["/home/ops1"]; ok {
		t.Error("a home without -m")
	}
	if out := Run(rootHost(t), "useradd -m -d /tmp tmpusr", ""); out.Exit != 0 ||
		out.Stderr != "useradd: warning: the home directory /tmp already exists.\nuseradd: Not copying any file from skel directory into it.\n" {
		t.Fatalf("%+v", out)
	}

	for cmd, want := range map[string]struct {
		err  string
		exit int
	}{
		"useradd postgres":           {"useradd: user 'postgres' already exists\n", 9},
		"useradd ssl-cert":           {"useradd: group ssl-cert exists - if you want to add this user to that group, use -g.\n", 9},
		"useradd -g nosuch x1":       {"useradd: group 'nosuch' does not exist\n", 6},
		"useradd -G sudo,nosuch x1":  {"useradd: group 'nosuch' does not exist\n", 6},
		"useradd -u 112 x1":          {"useradd: UID 112 is not unique\n", 4},
		"useradd -u x x1":            {"useradd: invalid user ID 'x'\n", 3},
		"useradd 'bad:name'":         {"useradd: invalid user name 'bad:name'\n", 3},
		"useradd -s bash x1":         {"useradd: invalid shell 'bash'\n", 3},
		"useradd -d home x1":         {"useradd: invalid home directory 'home'\n", 3},
		"useradd -m -d /nosuch/x x1": {"useradd: cannot create directory /nosuch/x\n", 12},
	} {
		h := rootHost(t)
		out := Run(h, cmd, "")
		if out.Exit != want.exit || out.Stderr != want.err || out.Exit != 12 && len(h.Changes) != 0 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	for _, cmd := range []string{"useradd", "useradd --help", "useradd -r svc", "useradd -D", "useradd -m -M x1"} {
		if out := Run(rootHost(t), cmd, ""); len(out.Uncovered) != 1 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	h = testHost(t)
	if out := Run(h, "useradd -m x1", ""); out.Exit != 126 || out.Stderr != "sh: 1: useradd: Permission denied\n" || len(h.Changes) != 0 {
		t.Fatalf("as postgres: %+v", out)
	}
}
