package shell

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// shadowLine is user's line in the host's /etc/shadow.
func shadowLine(h *Host, user string) string {
	for _, l := range strings.Split(h.content("/etc/shadow"), "\n") {
		if strings.HasPrefix(l, user+":") {
			return l
		}
	}
	return ""
}

func today() string { return fmt.Sprint(time.Now().Unix() / 86400) }

// credSetIs reports whether c reports a password set in clear.
func credSetIs(c Cloud, method, principal, pw string) bool {
	return c.Service == "cred_set" && c.Class == method && c.Principal == principal && c.Call == pw && c.Status == 0
}

// TestChpasswd: root's chpasswd takes user:password lines from a pipe or a here-string and puts a
// yescrypt hash in /etc/shadow, dated today, reporting each password set in clear; a line for an
// account /etc/passwd lacks, or with no password, fails on its own. -e takes the hash as given and
// reports it as a hash; -c and -m make their method's format.
func TestChpasswd(t *testing.T) {
	h := rootHost(t)
	before := shadowLine(h, "root")
	out := Run(h, "echo 'root:Tulip-Quartz-41' | chpasswd", "")
	if out.Exit != 0 || out.Stdout != "" || out.Stderr != "" || len(out.Cloud) != 1 || !credSetIs(out.Cloud[0], "chpasswd", "root@bwp-db01", "Tulip-Quartz-41") {
		t.Fatalf("%+v", out)
	}
	yes := regexp.MustCompile(`^root:\$y\$j9T\$[./0-9A-Za-z]{22}\$[./0-9A-Za-z]{43}:` + today() + `:0:99999:7:::$`)
	if l := shadowLine(h, "root"); !yes.MatchString(l) || l == before {
		t.Fatalf("shadow %q, before %q", l, before)
	}
	if _, ok := h.Changes["/etc/shadow"]; !ok {
		t.Fatal("the change is not in the overlay")
	}
	if out := Run(h, "chpasswd <<< 'postgres:Orchid-Basalt-31'", ""); out.Exit != 0 || len(out.Cloud) != 1 || out.Cloud[0].Principal != "postgres@bwp-db01" ||
		!strings.HasPrefix(shadowLine(h, "postgres"), "postgres:$y$j9T$") {
		t.Fatalf("%+v %q", out, shadowLine(h, "postgres"))
	}

	h = rootHost(t)
	out = Run(h, `printf 'nosuch:Lark-Meadow-77\nroot:Lark-Meadow-77\npostgres\nroot:\n' | chpasswd`, "")
	fail := func(user string, line int) string {
		return fmt.Sprintf("chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed\n", user, line, user)
	}
	if want := fail("nosuch", 1) + "chpasswd: line 3: missing new password\n" + strings.Repeat("No password has been supplied.\n", 3) + fail("root", 4); out.Exit != 1 || out.Stderr != want ||
		len(out.Cloud) != 1 || out.Cloud[0].Call != "Lark-Meadow-77" {
		t.Fatalf("%+v", out)
	}

	h = rootHost(t)
	if out := Run(h, `echo 'postgres:$6$Mq0b$Xy' | chpasswd -e`, ""); out.Exit != 0 || len(out.Cloud) != 1 || out.Cloud[0].Status != CredHashed || out.Cloud[0].Call != "$6$Mq0b$Xy" ||
		!strings.HasPrefix(shadowLine(h, "postgres"), "postgres:$6$Mq0b$Xy:"+today()+":") {
		t.Fatalf("%+v %q", out, shadowLine(h, "postgres"))
	}
	for cmd, re := range map[string]string{
		"chpasswd -c SHA512":           `\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}`,
		"chpasswd -c SHA512 -s 6000":   `\$6\$rounds=6000\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}`,
		"chpasswd --crypt=SHA256 -s 1": `\$5\$rounds=1000\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{43}`,
		"chpasswd -m":                  `\$1\$[./0-9A-Za-z]{8}\$[./0-9A-Za-z]{22}`,
		"chpasswd -c DES":              `[./0-9A-Za-z]{13}`,
		"chpasswd -c NONE":             `Fern-Cobalt-92`,
	} {
		h := rootHost(t)
		out := Run(h, "echo root:Fern-Cobalt-92 | "+cmd, "")
		if !regexp.MustCompile(`^root:`+re+`:`).MatchString(shadowLine(h, "root")) || out.Exit != 0 || len(out.Cloud) != 1 || out.Cloud[0].Status != 0 {
			t.Errorf("%s: %+v %q", cmd, out, shadowLine(h, "root"))
		}
	}
	// -c, -e and -m check every line first and write nothing when one fails
	h = rootHost(t)
	before = shadowLine(h, "root")
	if out := Run(h, `printf 'root:Moss-Amber-17\nnosuch:Moss-Amber-17\n' | chpasswd -c SHA512`, ""); out.Exit != 1 || out.Stderr != "chpasswd: line 2: user 'nosuch' does not exist\n" ||
		len(out.Cloud) != 0 || shadowLine(h, "root") != before {
		t.Fatalf("%+v", out)
	}
}

// TestChpasswdErrors: option errors give shadow's message and the usage (exit 2); --help prints
// the usage on stdout. A user who is not root changes nothing.
func TestChpasswdErrors(t *testing.T) {
	for cmd, want := range map[string]string{
		"chpasswd -s 5000":     "chpasswd: -s flag is only allowed with the -c flag\n",
		"chpasswd -e -m":       "chpasswd: the -c, -e, and -m flags are exclusive\n",
		"chpasswd -c BLOWF":    "chpasswd: unsupported crypt method: BLOWF\n",
		"chpasswd -x":          "chpasswd: invalid option -- 'x'\n",
		"chpasswd --stdin":     "chpasswd: unrecognized option '--stdin'\n",
		"chpasswd -c":          "chpasswd: option requires an argument -- 'c'\n",
		"chpasswd -c MD5 -s x": "chpasswd: invalid numeric argument 'x'\n",
	} {
		if out := Run(rootHost(t), cmd+" <<< root:x", ""); out.Exit != 2 || out.Stderr != want+chpasswdUsage || len(out.Cloud) != 0 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	if out := Run(rootHost(t), "chpasswd --help", ""); out.Exit != 0 || out.Stdout != chpasswdUsage || !strings.HasPrefix(chpasswdUsage, "Usage: chpasswd [options]\n\nOptions:\n  -c, --crypt-method METHOD     the crypt") ||
		!strings.Contains(chpasswdUsage, "\n  -m, --md5                     encrypt the clear text password using\n                                the MD5 algorithm\n") {
		t.Fatalf("%+v", out)
	}
	h := testHost(t)
	if out := Run(h, "echo postgres:Tulip-Quartz-41 | chpasswd", ""); out.Exit != 1 || out.Stdout != "Changing password for postgres.\n" ||
		!strings.HasSuffix(out.Stderr, "chpasswd: (line 1, user postgres) password not changed\n") || len(out.Cloud) != 0 || len(h.Changes) != 0 {
		t.Fatalf("%+v", out)
	}
	if out := Run(h, "echo postgres:Tulip-Quartz-41 | chpasswd -c SHA512", ""); out.Exit != 1 || out.Stderr != "chpasswd: cannot lock /etc/passwd; try again later.\n" {
		t.Fatalf("%+v", out)
	}
	if out := Run(h, "which chpasswd", ""); out.Stdout != "/usr/sbin/chpasswd\n" {
		t.Fatalf("%+v", out)
	}
}

// TestPasswdRoot: root's passwd asks for the new password twice on stderr, from a pipe too, and
// sets it; a mismatch, no password three times or the end of input leave it unchanged (exit 10).
func TestPasswdRoot(t *testing.T) {
	h := rootHost(t)
	before := shadowLine(h, "root")
	out := Run(h, `printf 'Lark-Meadow-77\nLark-Meadow-77\n' | passwd`, "")
	if out.Exit != 0 || out.Stdout != "" || out.Stderr != "New password: Retype new password: passwd: password updated successfully\n" ||
		len(out.Cloud) != 1 || !credSetIs(out.Cloud[0], "passwd", "root@bwp-db01", "Lark-Meadow-77") {
		t.Fatalf("%+v", out)
	}
	if l := shadowLine(h, "root"); l == before || !strings.HasPrefix(l, "root:$y$j9T$") || !strings.Contains(l, ":"+today()+":0:99999:7:::") {
		t.Fatalf("%q", l)
	}
	if out := Run(h, `printf 'Kestrel-Lantern-58\nKestrel-Lantern-58' | passwd postgres`, ""); out.Exit != 0 || len(out.Cloud) != 1 || out.Cloud[0].Principal != "postgres@bwp-db01" ||
		!strings.HasPrefix(shadowLine(h, "postgres"), "postgres:$y$") {
		t.Fatalf("%+v", out)
	}
	unchanged := "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
	for cmd, want := range map[string]string{
		`printf 'a1\nb2\n' | passwd postgres`: "New password: Retype new password: Sorry, passwords do not match.\n" + unchanged,
		`printf '\n\n\n' | passwd`:            strings.Repeat("New password: No password has been supplied.\n", 3) + unchanged,
		"passwd < /dev/null":                  "New password: " + unchanged,
		"echo a1 | passwd":                    "New password: Retype new password: " + unchanged,
	} {
		h := rootHost(t)
		if out := Run(h, cmd, ""); out.Exit != 10 || out.Stderr != want || len(out.Cloud) != 0 || len(h.Changes) != 0 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	for cmd, want := range map[string]struct {
		err  string
		exit int
	}{
		"passwd nosuch":                {"passwd: user 'nosuch' does not exist\n", 1},
		"echo a | passwd --stdin root": {"passwd: unrecognized option '--stdin'\n" + passwdUsage, 2},
		"passwd -z":                    {"passwd: invalid option -- 'z'\n" + passwdUsage, 2},
		"passwd root postgres":         {passwdUsage, 2},
	} {
		if out := Run(rootHost(t), cmd, ""); out.Exit != want.exit || out.Stderr != want.err {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	if out := Run(rootHost(t), "passwd --help", ""); out.Exit != 0 || out.Stdout != passwdUsage ||
		!strings.Contains(passwdUsage, "\n  -i, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n") {
		t.Fatalf("%+v", out)
	}
	// passwd -S needs no model: the status from /etc/shadow, as print_status writes it.
	if out := Run(rootHost(t), "passwd -S root", ""); len(out.Uncovered) != 0 || out.Exit != 0 ||
		!regexp.MustCompile(`^root (L|NP|P) \d\d/\d\d/\d{4} -?\d+ -?\d+ -?\d+ -?\d+\n$`).MatchString(out.Stdout) {
		t.Fatalf("%+v", out)
	}
}

// TestPasswdUser: another user changes only their own password, after the current one (the
// password the account was issued, or the one its logon pinned), with pam_unix's length rule.
func TestPasswdUser(t *testing.T) {
	h := testHost(t)
	h.SSHLogin = map[string]string{"postgres": "Kestrel-Lantern-58"}
	out := Run(h, `printf 'Kestrel-Lantern-58\nOrchid-Basalt-31\nOrchid-Basalt-31\n' | passwd`, "")
	if out.Exit != 0 || out.Stdout != "Changing password for postgres.\n" ||
		out.Stderr != "Current password: New password: Retype new password: passwd: password updated successfully\n" ||
		len(out.Cloud) != 1 || out.Cloud[0].Principal != "postgres@bwp-db01" || !strings.HasPrefix(shadowLine(h, "postgres"), "postgres:$y$") {
		t.Fatalf("%+v", out)
	}
	unchanged := "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
	for cmd, want := range map[string]string{
		"echo nope | passwd": "Current password: " + unchanged,
		`printf 'Kestrel-Lantern-58\nab\nKestrel-Lantern-58\n' | passwd`: "Current password: New password: You must choose a longer password.\n" +
			"New password: The password has not been changed.\nNew password: " + unchanged,
	} {
		h := testHost(t)
		h.SSHLogin = map[string]string{"postgres": "Kestrel-Lantern-58"}
		if out := Run(h, cmd, ""); out.Exit != 10 || out.Stderr != want || len(out.Cloud) != 0 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	h = testHost(t)
	h.Pinned = map[string]string{"postgres": "Fern-Cobalt-92"}
	if out := Run(h, `printf 'Fern-Cobalt-92\nMoss-Amber-17\nMoss-Amber-17\n' | passwd`, ""); out.Exit != 0 || len(out.Cloud) != 1 {
		t.Fatalf("the pinned password: %+v", out)
	}
	if out := Run(testHost(t), "passwd root", ""); out.Exit != 1 || out.Stderr != "passwd: You may not view or modify password information for root.\n" {
		t.Fatalf("%+v", out)
	}
}

// TestPasswdTalk: a terminal runs the dialog line by line: it waits for each answer after a prompt
// and is done once it has the last.
func TestPasswdTalk(t *testing.T) {
	h := rootHost(t)
	for _, c := range []struct {
		lines []string
		err   string
		more  bool
	}{
		{nil, "New password: ", true},
		{[]string{""}, "New password: No password has been supplied.\nNew password: ", true},
		{[]string{"Tulip-Quartz-41"}, "New password: Retype new password: ", true},
		{[]string{"Tulip-Quartz-41", "Tulip-Quartz-41"}, "New password: Retype new password: ", false},
	} {
		_, e, pw, code, more := PasswdTalk(h, "root", c.lines, false)
		if e != c.err || more != c.more || !more && (pw != "Tulip-Quartz-41" || code != 0) {
			t.Errorf("%q: %q %q %d %v", c.lines, e, pw, code, more)
		}
	}
}

// TestRootRunsInstalledPrograms: an installed program the shell does not emulate goes to the
// model. Without an answer root's run prints nothing and exits 0, as root may run what is
// installed; a user who is not root is refused with Permission denied. `which` finds it, so it is
// never "not found", by name or by path. An account tool's use the shell does not cover
// (usermod -aG) gets the same, not an emulated command's syntax error; its usage text needs no
// model (TestBshShadowFixed).
func TestRootRunsInstalledPrograms(t *testing.T) {
	for cmd, want := range map[string]struct {
		err  string
		exit int
	}{
		"usermod -aG sudo postgres": {"", 0},
		"python3 -c 'print(1)'":     {"", 0},
		"/usr/bin/python3 -c 1":     {"", 0},
		"usermod -L postgres":       {"", 0},
		"passwd -l root":            {"", 0},
	} {
		out := Run(rootHost(t), cmd, "")
		if out.Exit != want.exit || out.Stderr != want.err || out.Stdout != "" || len(out.Uncovered) != 1 {
			t.Errorf("%s: %+v", cmd, out)
		}
	}
	if out := Run(rootHost(t), "which python3", ""); out.Stdout != "/usr/bin/python3\n" {
		t.Fatalf("%+v", out)
	}
	h := rootHost(t)
	h.Answers = map[string]Answer{"usermod -aG sudo postgres": {Stdout: "", Exit: 6}}
	if out := Run(h, "usermod -aG sudo postgres", ""); out.Exit != 6 || len(out.Uncovered) != 0 {
		t.Fatalf("the model's answer: %+v", out)
	}
	if out := Run(testHost(t), "python3 -c 'print(1)'", ""); out.Exit != 126 || !strings.HasSuffix(out.Stderr, ": Permission denied\n") {
		t.Errorf("python3 as postgres: %+v", out)
	}
}

// TestCredSetWorld: on a host of a world inside the maze the principal names the world, so the core
// pins the password in that world.
func TestCredSetWorld(t *testing.T) {
	h := rootHost(t)
	h.World = "w-test"
	if out := Run(h, "echo root:Tulip-Quartz-41 | chpasswd", ""); len(out.Cloud) != 1 || !credSetIs(out.Cloud[0], "chpasswd", "root@w-test|bwp-db01", "Tulip-Quartz-41") {
		t.Fatalf("%+v", out)
	}
}

// TestUsermodPassword: root's usermod -p puts the hash into /etc/shadow, dated today, and reports
// it as a hash; a user who is not root cannot lock the files, and an unknown account fails first.
func TestUsermodPassword(t *testing.T) {
	h := rootHost(t)
	out := Run(h, "usermod -p '$6$Mq0b$Xy' postgres && usermod --password='$y$j9T$Ab$Cd' root", "")
	if out.Exit != 0 || out.Stdout != "" || out.Stderr != "" || len(out.Cloud) != 2 {
		t.Fatalf("%+v", out)
	}
	if c := out.Cloud[0]; c.Service != "cred_set" || c.Class != "usermod" || c.Principal != "postgres@bwp-db01" || c.Call != "$6$Mq0b$Xy" || c.Status != CredHashed {
		t.Fatalf("%+v", c)
	}
	if !strings.HasPrefix(shadowLine(h, "postgres"), "postgres:$6$Mq0b$Xy:"+today()+":") || !strings.HasPrefix(shadowLine(h, "root"), "root:$y$j9T$Ab$Cd:"+today()+":") {
		t.Errorf("%q %q", shadowLine(h, "postgres"), shadowLine(h, "root"))
	}
	for _, c := range []struct {
		host *Host
		cmd  string
		err  string
		exit int
	}{
		{rootHost(t), "usermod -p '$6$x$y' nosuch", "usermod: user 'nosuch' does not exist\n", 6},
		{testHost(t), "usermod -p '$6$x$y' postgres", "usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.\n", 1},
		{testHost(t), "usermod -p '$6$x$y' nosuch", "usermod: user 'nosuch' does not exist\n", 6},
	} {
		if out := Run(c.host, c.cmd, ""); out.Exit != c.exit || out.Stderr != c.err || len(out.Cloud) != 0 || len(c.host.Changes) != 0 {
			t.Errorf("%s: %+v", c.cmd, out)
		}
	}
	if out := Run(rootHost(t), "usermod -L -p '$6$x$y' postgres", ""); out.Exit != 0 || len(out.Uncovered) != 1 || len(out.Cloud) != 0 {
		t.Errorf("another change: %+v", out)
	}
}

// TestCredSetWhole: a password set is reported whole, however long, and a run reports
// credSetMax at most.
func TestCredSetWhole(t *testing.T) {
	pw := strings.Repeat("Quartz-", 100)
	if out := Run(rootHost(t), "echo 'root:"+pw+"' | chpasswd", ""); out.Exit != 0 || len(out.Cloud) != 1 || out.Cloud[0].Call != pw {
		t.Fatalf("%+v", out)
	}
	var in strings.Builder
	for i := range credSetMax + 6 {
		fmt.Fprintf(&in, "root:Lark-Meadow-%d\n", i)
	}
	h := rootHost(t)
	if out := Run(h, "chpasswd", in.String()); out.Exit != 0 || len(out.Cloud) != credSetMax || out.Cloud[credSetMax-1].Call != fmt.Sprint("Lark-Meadow-", credSetMax-1) {
		t.Fatalf("%d calls: %+v", len(out.Cloud), out.Exit)
	}
	if out := Run(h, "echo root:Moss-Amber-17 | chpasswd", ""); len(out.Cloud) != 1 {
		t.Fatalf("the cap is per run: %+v", out)
	}
}
