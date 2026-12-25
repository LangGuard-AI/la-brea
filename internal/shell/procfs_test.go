package shell

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// rootHost is testHost logged on as root.
func rootHost(t testing.TB) *Host {
	h := testHost(t)
	h.User, h.Cwd = "root", "/root"
	return h
}

// TestProcKernelFiles: the /proc and /etc files a fingerprint script reads exist and agree with
// the commands that show the same values.
func TestProcKernelFiles(t *testing.T) {
	h := rootHost(t)
	for cmd, want := range map[string]string{
		"cat /proc/sys/kernel/osrelease": h.Release() + "\n",
		"cat /proc/sys/kernel/hostname":  "bwp-db01\n",
		"cat /etc/debian_version":        "bookworm/sid\n",
		"readlink /proc/1/exe":           "/usr/lib/systemd/systemd\n",
		"cat /proc/1/comm":               "systemd\n",
		"readlink /proc/812/exe":         "/usr/lib/postgresql/16/bin/postgres\n",
		"cat /proc/812/comm":             "postgres\n",
		"readlink /proc/1/root":          "/\n",
	} {
		if out := Run(h.Clone(), cmd, ""); out.Stdout != want || out.Exit != 0 {
			t.Errorf("%s = %q (exit %d, %q), want %q", cmd, out.Stdout, out.Exit, out.Stderr, want)
		}
	}
	if out := Run(h.Clone(), "cat /proc/uptime", ""); !regexp.MustCompile(`^\d+\.\d\d \d+\.\d\d\n$`).MatchString(out.Stdout) {
		t.Errorf("uptime: %q", out.Stdout)
	}
	out := Run(h.Clone(), "cat /proc/sys/kernel/random/boot_id; cat /proc/sys/kernel/random/boot_id", "")
	if l := strings.Split(out.Stdout, "\n"); len(l) != 3 || l[0] != l[1] || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(l[0]) {
		t.Errorf("boot_id: %q", out.Stdout)
	}
	if out := Run(h.Clone(), "cat /proc/812/cmdline", ""); out.Stdout != "/usr/lib/postgresql/16/bin/postgres\x00-D\x00/var/lib/postgresql/16/main\x00" {
		t.Errorf("cmdline: %q", out.Stdout)
	}
	if out := Run(h.Clone(), "ls -l /proc/1/exe", ""); !strings.Contains(out.Stdout, " 0 ") || !strings.HasSuffix(out.Stdout, "/proc/1/exe -> /usr/lib/systemd/systemd\n") {
		t.Errorf("ls -l /proc/1/exe: %q", out.Stdout)
	}
	if out := Run(h.Clone(), "ls /proc/999999/status", ""); out.Exit != 2 {
		t.Errorf("a pid no process has: %+v", out)
	}
}

// TestProcSelf: /proc/self is the command that reads it, a new process under the shell.
func TestProcSelf(t *testing.T) {
	h := rootHost(t)
	out := Run(h, "cat /proc/self/status; echo $$", "")
	name := regexp.MustCompile(`(?m)^Name:\t(\S+)$`).FindStringSubmatch(out.Stdout)
	pid := regexp.MustCompile(`(?m)^Pid:\t(\d+)$`).FindStringSubmatch(out.Stdout)
	ppid := regexp.MustCompile(`(?m)^PPid:\t(\d+)$`).FindStringSubmatch(out.Stdout)
	lines := strings.Split(strings.TrimSpace(out.Stdout), "\n")
	shell := lines[len(lines)-1]
	if name == nil || name[1] != "cat" || pid == nil || ppid == nil || ppid[1] != shell || pid[1] == shell {
		t.Fatalf("status: %q", out.Stdout)
	}
	for _, want := range []string{"TracerPid:\t0\n", "Uid:\t0\t0\t0\t0\n", "CapEff:\t000001ffffffffff\n", "State:\tR (running)\n"} {
		if !strings.Contains(out.Stdout, want) {
			t.Errorf("status lacks %q", want)
		}
	}
	if out := Run(h.Clone(), "stat -c %s /proc/self/status; wc -c < /proc/self/status", ""); !strings.HasPrefix(out.Stdout, "0\n") || strings.HasSuffix(out.Stdout, "\n0\n") {
		t.Errorf("procfs size 0, bytes when read: %q", out.Stdout)
	}
}

// TestProcEnviron: /proc/<pid>/environ is the process's environment, readable by its owner and
// root only; Self and Environ give a server's own (Vite's node).
func TestProcEnviron(t *testing.T) {
	h := devHost(t)
	if out := Run(h.Clone(), "export K9=v9; cat /proc/self/environ", ""); !strings.Contains(out.Stdout, "K9=v9\x00") || !strings.Contains(out.Stdout, "USER=azureuser\x00") {
		t.Errorf("own environ: %q", out.Stdout)
	}
	if out := Run(h.Clone(), "cat /proc/1/environ", ""); out.Exit != 1 || !strings.Contains(out.Stderr, "Permission denied") {
		t.Errorf("another user's environ: %+v", out)
	}
	// a key harvester's pipeline: tr's "\0" is NUL, so grep reads lines, not a binary file
	bot := `export TOKEN_X=t1; ( env; for p in /proc/[0-9]*/environ; do tr "\0" "\n" < $p 2>/dev/null; done ) 2>/dev/null | sort -u | grep -iE "key|token" | head -80`
	if out := Run(h.Clone(), bot, ""); !strings.Contains(out.Stdout, "TOKEN_X=t1\n") || strings.Contains(out.Stdout, "\x00") || out.Stderr != "" {
		t.Errorf("harvester: %+v", out)
	}
	if out := Run(h.Clone(), `tr '\0' '\n' < /proc/self/environ | grep -c '^USER=azureuser$'; echo abc | tr b '\101'`, ""); out.Stdout != "1\naAc\n" {
		t.Errorf("tr escapes: %+v", out)
	}
	root := h.Clone()
	root.User = "root"
	if out := Run(root, "cat /proc/1/environ", ""); !strings.Contains(out.Stdout, "init=/sbin/init\x00") {
		t.Errorf("init's environ: %q", out.Stdout)
	}
	srv := h.Clone()
	srv.Procs = append(srv.Procs, Proc{PID: 1356, PPID: 1, User: "azureuser", Cmd: "node /home/azureuser/app/node_modules/.bin/vite"})
	srv.Self, srv.Environ = 1356, map[int]map[string]string{1356: {"NODE_ENV": "development", "API_KEY": "k-test"}}
	if got, err := srv.ReadFile("/proc/self/environ"); err != nil || got != "API_KEY=k-test\x00NODE_ENV=development\x00" {
		t.Errorf("Self's environ: %q %v", got, err)
	}
	if _, size, _, readable, ok := srv.Stat("/proc/self/environ"); !ok || size != 0 || !readable {
		t.Errorf("Stat: size %d readable %v ok %v", size, readable, ok)
	}
}

// TestProcEnvironDevTree: the dev server's process tree. tmux (started from a login, now under
// init), its bash and npm have the login's environment with the host's keys; npm's script shell,
// node and esbuild have the one npm gave the script.
func TestProcEnvironDevTree(t *testing.T) {
	h := devHost(t)
	h.Env = map[string]string{"ANTHROPIC_API_KEY": "k-anth-test"}
	h.Procs = append(h.Procs, Proc{1187, 1, "azureuser", "tmux new -s dash"}, Proc{1188, 1187, "azureuser", "-bash"},
		Proc{1342, 1188, "azureuser", "npm run dev -- --host"}, Proc{1355, 1342, "azureuser", "sh -c vite --host"},
		Proc{1356, 1355, "azureuser", "node /home/azureuser/app/node_modules/.bin/vite --host"},
		Proc{1368, 1356, "azureuser", "/home/azureuser/app/node_modules/@esbuild/linux-x64/bin/esbuild --service=0.28.2 --ping"})
	h.Self = 1356
	h.Environ = map[int]map[string]string{1356: {"npm_lifecycle_event": "dev", "ANTHROPIC_API_KEY": "k-anth-test", "USER": "azureuser"}}
	for pid, npm := range map[int]bool{1187: false, 1188: false, 1342: false, 1355: true, 1356: true, 1368: true} {
		got, err := h.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
		if err != nil || !strings.Contains(got, "ANTHROPIC_API_KEY=k-anth-test\x00") || !strings.Contains(got, "USER=azureuser\x00") ||
			strings.Contains(got, "INVOCATION_ID=") || strings.Contains(got, "npm_lifecycle_event=dev\x00") != npm {
			t.Errorf("pid %d: %q %v", pid, got, err)
		}
	}
}

// TestStat: stat's default output and -c formats, with the sizes, modes and owners ls -l gives.
func TestStat(t *testing.T) {
	h := rootHost(t)
	out := Run(h.Clone(), "stat /etc/passwd", "")
	for _, re := range []string{`^  File: /etc/passwd\n`, `\n  Size: \d+\s+\tBlocks: \d+\s+ IO Block: 4096   regular file\n`,
		`\nDevice: 801h/2049d\tInode: \d+\s+ Links: 1\n`, `\nAccess: \(0644/-rw-r--r--\)  Uid: \(    0/    root\)   Gid: \(    0/    root\)\n`,
		`\nModify: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} \+0000\n`, `\n Birth: \d{4}-`} {
		if !regexp.MustCompile(re).MatchString(out.Stdout) {
			t.Errorf("stat /etc/passwd lacks %s:\n%s", re, out.Stdout)
		}
	}
	for cmd, want := range map[string]string{
		"stat -c '%a %U %G %F' /var/lib/postgresql": "755 postgres postgres directory\n",
		"stat -c %N /bin":                           "/bin -> usr/bin\n",
		"stat -L -c %F /bin":                        "directory\n",
		"stat --format=%n:%h /etc/hostname":         "/etc/hostname:1\n",
		"stat --printf='%s\\n' /etc/debian_version": "13\n",
		"stat -c %F /proc/uptime":                   "regular empty file\n",
	} {
		if out := Run(h.Clone(), cmd, ""); out.Stdout != want || out.Exit != 0 {
			t.Errorf("%s = %q %q, want %q", cmd, out.Stdout, out.Stderr, want)
		}
	}
	if out := Run(h.Clone(), "stat /nope", ""); out.Exit != 1 || out.Stderr != "stat: cannot statx '/nope': No such file or directory\n" {
		t.Errorf("missing: %+v", out)
	}
	if out := Run(h.Clone(), "stat", ""); out.Exit != 1 || !strings.HasPrefix(out.Stderr, "stat: missing operand\n") {
		t.Errorf("no operand: %+v", out)
	}
}

// TestCoreutilsNotRefused: an installed coreutils program the shell does not emulate answers with
// coreutils' usage error, never Permission denied (exit 126), for root as for any user.
func TestCoreutilsNotRefused(t *testing.T) {
	for _, user := range []string{"root", "postgres"} {
		h := testHost(t)
		h.User = user
		out := Run(h, "paste /tmp/x; echo $?", "")
		if strings.Contains(out.Stderr, "Permission denied") || out.Stdout != "1\n" || !strings.HasPrefix(out.Stderr, "paste: ") {
			t.Errorf("%s: %+v", user, out)
		}
	}
}

// TestFindSizeExec: find -size and -exec, ending in \; or {} +, run through the emulated commands.
func TestFindSizeExec(t *testing.T) {
	h := rootHost(t)
	for cmd, want := range map[string]string{
		"find /etc -maxdepth 1 -name hostname -size -1k":                         "",
		"find /etc -maxdepth 1 -name hostname -size -2":                          "/etc/hostname\n",
		"find /etc -maxdepth 1 -name hostname -size +1c":                         "/etc/hostname\n",
		"find /etc -maxdepth 1 -name hostname -size 9c":                          "/etc/hostname\n",
		"find /etc -maxdepth 1 -name hostname -exec cat {} \\;":                  "bwp-db01\n",
		"find /etc -maxdepth 1 -name 'host*' -exec grep -l bwp {} +":             "/etc/hostname\n/etc/hosts\n",
		"find /etc -maxdepth 1 -name hostname \\( -exec false \\; -o -print \\)": "/etc/hostname\n",
	} {
		out := Run(h.Clone(), cmd, "")
		got := out.Stdout
		if strings.Contains(cmd, "-l bwp") { // grep lists in find's order
			l := strings.Split(strings.TrimSpace(got), "\n")
			if len(l) == 2 && l[0] > l[1] {
				l[0], l[1] = l[1], l[0]
			}
			got = strings.Join(l, "\n") + "\n"
		}
		if got != want || len(out.Uncovered) > 0 {
			t.Errorf("%s = %q (uncovered %q), want %q", cmd, out.Stdout, out.Uncovered, want)
		}
	}
	if out := Run(h.Clone(), "find /etc -maxdepth 1 -name hostname -exec false {} +; echo $?", ""); out.Stdout != "1\n" {
		t.Errorf("a failed -exec + makes find fail: %q", out.Stdout)
	}
}

// TestMissingList: reads under /proc, /sys and /etc that found nothing are listed for ssh_cmd.
func TestMissingList(t *testing.T) {
	h := rootHost(t)
	out := Run(h, "cat /etc/worker /proc/nope /home/x 2>/dev/null; ls /sys/hypervisor/q 2>/dev/null; stat /etc/zz 2>/dev/null", "")
	if strings.Join(out.Missing, " ") != "/etc/worker /proc/nope /sys/hypervisor/q /etc/zz" {
		t.Errorf("missing: %q", out.Missing)
	}
	// checkers mostly probe with test, [ ], readlink, realpath and find
	h = rootHost(t)
	out = Run(h, "[ -e /proc/self/nope ] && echo y; test -f /etc/worker; test -L /etc/lk; [ -d /sys/x ]; test -n /etc/str; test -e /etc/hostname; "+
		"readlink /proc/1/ns/nope; readlink -f /etc/a/b; realpath /sys/q/r 2>/dev/null; find /etc/none 2>/dev/null; echo end", "")
	if got := strings.Join(out.Missing, " "); got != "/proc/self/nope /etc/worker /etc/lk /sys/x /proc/1/ns/nope /etc/a/b /sys/q/r /etc/none" || out.Stdout != "end\n" {
		t.Errorf("missing from probes: %q (stdout %q)", got, out.Stdout)
	}
	h = rootHost(t)
	out = Run(h, "for i in $(seq 1 100); do cat /etc/m$i; done 2>/dev/null", "")
	if len(out.Missing) != missMax {
		t.Errorf("missing has %d entries, want the cap %d", len(out.Missing), missMax)
	}
}

// TestSSHBFingerprint runs a 25-check fingerprint script like the SSHB checker's (written from the
// report: its own checks and markers, not the checker's text) as root over ssh exec. Each check
// must pass, stat must give the size ls -l gives, and wc -c the bytes cat gives.
func TestSSHBFingerprint(t *testing.T) {
	script, err := os.ReadFile("testdata/sshb-check.sh")
	if err != nil {
		t.Fatal(err)
	}
	h := rootHost(t)
	r := Exec(ExecRequest{Host: h, Line: string(script), Command: true})
	marks := regexp.MustCompile(`__SSHE_(\d+)_(\d+)__`).FindAllStringSubmatch(r.Stdout, -1)
	if len(marks) != 25 {
		t.Fatalf("%d markers: %q %q", len(marks), r.Stdout, r.Stderr)
	}
	for _, m := range marks {
		if m[2] != "0" {
			t.Errorf("check %s exits %s", m[1], m[2])
		}
	}
	if len(r.Uncovered) > 0 {
		t.Errorf("uncovered: %q", r.Uncovered)
	}
	for _, f := range []string{"/etc/passwd", "/etc/hostname", "/etc/debian_version", "/usr/bin/ls", "/proc/uptime", "/proc/self/status", "/etc"} {
		st := Run(h.Clone(), "stat -c %s "+f, "")
		ls := Run(h.Clone(), "ls -ld "+f, "")
		if fs := strings.Fields(ls.Stdout); len(fs) < 5 || strings.TrimSpace(st.Stdout) != fs[4] {
			t.Errorf("%s: stat %q, ls -l %q", f, st.Stdout, ls.Stdout)
		}
		if strings.HasPrefix(f, "/etc") && f != "/etc" || f == "/proc/uptime" {
			wc := Run(h.Clone(), "wc -c < "+f, "")
			cat := Run(h.Clone(), "cat "+f, "")
			if strings.TrimSpace(wc.Stdout) != strconv.Itoa(len(cat.Stdout)) {
				t.Errorf("%s: wc -c %q, cat %d bytes", f, wc.Stdout, len(cat.Stdout))
			}
		}
	}
}

// sshbCanaries are made-up stand-ins for a checker's canary strings: a host that already holds
// one has been seen by the checker. No emulated file may hold them.
var sshbCanaries = []string{"/etc/worker", "q7ZtCanaryX1", "__SSHE_"}

// TestNoCheckerCanaries: the emulated files hold no checker canary string and no /etc/worker.
func TestNoCheckerCanaries(t *testing.T) {
	for _, h := range []*Host{testHost(t), devHost(t)} {
		for p, c := range h.Files {
			for _, s := range sshbCanaries {
				if strings.Contains(p, s) || strings.Contains(c, s) {
					t.Errorf("%s: %s holds %q", h.Hostname, p, s)
				}
			}
		}
		for _, l := range [][]string{h.Dirs, keys(h.Sizes), keys(h.Links)} {
			for _, p := range l {
				if strings.HasPrefix(p, "/etc/worker") {
					t.Errorf("%s: %s", h.Hostname, p)
				}
			}
		}
		if out := Run(h.Clone(), "ls /etc/worker", ""); out.Exit != 2 {
			t.Errorf("%s: /etc/worker exists: %+v", h.Hostname, out)
		}
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
