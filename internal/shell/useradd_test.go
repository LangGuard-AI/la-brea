package shell

import (
	"fmt"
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
	// The uses it does not cover go to the model; with no answer root's run prints nothing and
	// exits 0, not the syntax error of an emulated command.
	for _, cmd := range []string{"useradd -r svc", "useradd -m -M x1", "useradd -o x1"} {
		if out := Run(rootHost(t), cmd, ""); len(out.Uncovered) != 1 || out.Exit != 0 || out.Stderr != "" || out.Stdout != "" {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	// The usage text and -D need no model: shadow 4.8.1's, under Ubuntu's /etc/default/useradd.
	usage := shadowTools["useradd"].usage
	for _, c := range []struct {
		cmd, out, err string
		exit          int
	}{
		{"useradd", "", usage, 2},
		{"useradd --help", usage, "", 0},
		{"useradd -D", "GROUP=100\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\n", "", 0},
	} {
		if out := Run(rootHost(t), c.cmd, ""); len(out.Uncovered) != 0 || out.Exit != c.exit || out.Stderr != c.err || out.Stdout != c.out {
			t.Errorf("%s: %+v", c.cmd, out)
		}
	}
	h = rootHost(t)
	if out := Run(h, "useradd -o -u 112 x1 && id x1", ""); out.Exit != 0 || !strings.HasPrefix(out.Stdout, "uid=112(") || !strings.HasPrefix(fileLine(h, "/etc/passwd", "x1:"), "x1:x:112:") {
		t.Fatalf("-o: %+v %q", out, fileLine(h, "/etc/passwd", "x1:"))
	}
	// A user who is not root gets useradd's checks, then its failure to lock the files.
	lock := "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n"
	for cmd, want := range map[string]struct {
		err  string
		exit int
	}{
		"useradd -m x1":        {lock, 1},
		"useradd -u 112 x1":    {lock, 1},
		"useradd postgres":     {"useradd: user 'postgres' already exists\n", 9},
		"useradd -g nosuch x1": {"useradd: group 'nosuch' does not exist\n", 6},
	} {
		h := testHost(t)
		if out := Run(h, cmd, ""); out.Exit != want.exit || out.Stderr != want.err || len(h.Changes) != 0 || len(out.Cloud) != 0 {
			t.Errorf("%s as postgres: %+v", cmd, out)
		}
	}
}

// TestAddAccountsBounded: the accounts a session's /etc/passwd and /etc/group add are read once
// and within bounds, so a huge group file costs one pass at each view, not one per account.
func TestAddAccountsBounded(t *testing.T) {
	h := rootHost(t)
	users, groups := h.Users, h.Groups
	var pw, gr strings.Builder
	pw.WriteString(h.content("/etc/passwd"))
	gr.WriteString(h.content("/etc/group"))
	for i := range accountsMax + 1 {
		fmt.Fprintf(&pw, "u%d:x:%d:%d::/home/u%d:/bin/sh\n", i, 2000+i, 2000+i, i)
	}
	members := "u1," + strings.Repeat("nobody,", membersMax) + "u0"
	for i := 0; gr.Len() < accountsScanMax; i++ {
		fmt.Fprintf(&gr, "g%d:x:%d:%s\n", i, 3000+i, members)
	}
	gr.WriteString("late:x:4000:u2\n") // past the bytes read
	h.Apply(map[string]Change{"/etc/passwd": {Data: pw.String()}, "/etc/group": {Data: gr.String()}})
	if u := h.user("u0"); u == nil || len(u.Groups) != 0 { // u0 is past membersMax on every line
		t.Fatalf("u0: %+v", u)
	}
	if u := h.user("u1"); u == nil || len(u.Groups) != userGroupsMax || u.Groups[0] != "g0" {
		t.Fatalf("u1: %+v", u)
	}
	if u2 := h.user("u2"); u2 == nil || len(u2.Groups) != 0 || h.user(fmt.Sprint("u", accountsMax-1)) == nil || h.user(fmt.Sprint("u", accountsMax)) != nil {
		t.Error("the accounts read are not the first accountsMax within the bytes read")
	}
	// one pass over the files: an account's groups do not cost a scan of the group file each
	if n := testing.AllocsPerRun(5, func() {
		h.Users, h.Groups = users, groups
		h.addAccounts()
	}); n > 5000 {
		t.Errorf("%.0f allocations a view", n)
	}
	h = rootHost(t)
	h.Apply(map[string]Change{"/etc/passwd": {Data: h.content("/etc/passwd") + "ops9:x:2100:2100::/home/ops9:/bin/sh\n"},
		"/etc/group": {Data: h.content("/etc/group") + "ops9:x:2100:\nteam:x:2101:ops9,ops9\nwheel2:x:2102:nobody,ops9\n"}})
	if u := h.user("ops9"); u == nil || strings.Join(u.Groups, ",") != "team,wheel2" || h.gid("team") != 2101 {
		t.Fatalf("ops9: %+v", u)
	}
}
