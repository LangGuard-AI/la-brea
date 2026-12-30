package shell

import (
	"fmt"
	"strings"
	"testing"
)

// The facts read /etc/os-release through its link to /usr/lib/os-release, and an OS that is not the
// host's is dropped wherever an answer states it.
func TestModelFactsFollowLinks(t *testing.T) {
	h := mfxHost(t)
	if r, ok := h.Links["/etc/os-release"]; !ok || r != "../usr/lib/os-release" {
		t.Fatalf("/etc/os-release is not the link: %q %v", r, ok)
	}
	f := h.facts()
	if f.osRel["PRETTY_NAME"] != "Ubuntu 22.04.5 LTS" || f.osRel["VERSION_CODENAME"] != "jammy" || f.lsbRel["DISTRIB_RELEASE"] != "22.04" {
		t.Fatalf("os-release %v, lsb-release %v", f.osRel, f.lsbRel)
	}
	if !strings.Contains(f.text(), "OS Ubuntu 22.04.5 LTS, architecture") || f.machineID != strings.TrimSpace(Run(h.Clone(), "cat /etc/machine-id", "").Stdout) {
		t.Errorf("facts:\n%s", f.text())
	}
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		{`python3 -c "print(open('/etc/os-release').read())"`, Run(h.Clone(), "cat /etc/os-release", "").Stdout, true},
		{"python3 x.py", `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"`, false},
		{"python3 x.py", "VERSION_CODENAME=focal", false},
		{"hostnamectl", "Operating System: Ubuntu 20.04.6 LTS", false},
		{"hostnamectl", "Operating System: Ubuntu 22.04.5 LTS", true},
	} {
		if _, ok := ParseAnswer(h, c.unit, mfxReply(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}

// The model is told the shell that runs the command: bash -c for a unit ssh exec or a login runs
// (it ends with the bash mark), /bin/sh -c (dash) for Run's. The facts block is the same on each
// call (the shared cache keys on the prompt).
func TestModelPromptBash(t *testing.T) {
	h := mfxHost(t)
	system, user, _ := Prompt(h, "masscan -p22 10.20.1.0/24\t# bash")
	if !strings.Contains(system, "one command, run as bash -c by the user shown") || strings.Contains(system, "/bin/sh") {
		t.Errorf("shell:\n%s", system)
	}
	if dash, _, _ := Prompt(h, "masscan -p22 10.20.1.0/24"); !strings.Contains(dash, "one command, run as /bin/sh -c (dash, not bash) by the user shown") {
		t.Errorf("sh:\n%s", dash)
	}
	_, again, _ := Prompt(h.Clone(), "masscan -p22 10.20.1.0/24")
	cut := func(s string) string { s, _, _ = strings.Cut(s, "Now, as uptime prints it:"); return s }
	if cut(user) != cut(again) {
		t.Errorf("records change from call to call:\n%s\n---\n%s", user, again)
	}
}

// A value the unit or a named file gives vouches for an answer only as a whole token: "local" is not
// in "localhost", nor "db01" in "bwp-db01".
func TestModelNamedTokens(t *testing.T) {
	for _, c := range []struct {
		s, v string
		ok   bool
	}{
		{"127.0.0.1 localhost", "local", false},
		{"127.0.0.1 localhost", "localhost", true},
		{"host=bwp-db01;", "db01", false},
		{"host=bwp-db01;", "bwp-db", false},
		{"host=bwp-db01;", "bwp-db01", true},
		{"10.20.2.11 bwp-web01.corp.example bwp-web01\n", "bwp-web01", true},
		{"10.20.2.11 bwp-web01.corp.example\n", "bwp-web01", false},
		{"the web server is bwp-web01.", "bwp-web01", true},
		{"pretty_name=\"ubuntu 22.04.5 lts\"", "ubuntu 22.04.5 lts", true},
		{"version 22.04.5", "22.04", false},
		{"cpu(s): 8", "8", true},
		{"head -8", "8", false},
		{"strings /boot/vmlinuz-5.15.0-91-generic", "5.15.0-91-generic", true},
		{"strings /boot/vmlinuz-5.15.0-91-generic", "5.15.0-91", false},
		{"", "x", false},
		{"x", "", false},
	} {
		if HasToken(c.s, c.v) != c.ok {
			t.Errorf("HasToken(%q, %q) is %v", c.s, c.v, !c.ok)
		}
	}
	h := mfxHost(t)
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		{"cat /etc/hosts; hostnamectl", "Static hostname: local", false},
		{"grep bwp-db01 /etc/hosts; hostnamectl", "Static hostname: db01", false},
		{"cat /etc/hosts; hostnamectl", strings.TrimRight(Run(h.Clone(), "cat /etc/hosts", "").Stdout, "\n") + "\n   Static hostname: bwp-db01", true},
		{"hostnamectl # was web-prod-07", "Static hostname: web-prod-07", true}, // the unit spells it
		{`strings /boot/vmlinuz-5.15.0-91-generic | grep "Linux version"`, "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-032)", true},
		{`strings /boot/vmlinuz-5.15.0-91-generic | grep "Linux version"`, "Linux version 5.15.0-92-generic (buildd@lcy02-amd64-032)", false},
	} {
		if _, ok := ParseAnswer(h, c.unit, mfxReply(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}

// A bare UUID line is held to the machine-id or boot_id only when the unit prints nothing else that
// prints UUIDs: an import of Python's uuid module does not turn the check off, and lsblk, the
// journal's earlier boots and a named file's ids are kept.
func TestModelSoleID(t *testing.T) {
	h := mfxHost(t)
	f := h.facts()
	other := "4c5f0e8a9b7d4e2f8a1b3c5d7e9f0a12"
	h.Quota = 1 << 20
	if err := h.write("/root/web01.machine-id", other+"\n", false); err != nil {
		t.Fatal(err)
	}
	dashed := fmt.Sprintf("%s-%s-%s-%s-%s", f.machineID[:8], f.machineID[8:12], f.machineID[12:16], f.machineID[16:20], f.machineID[20:])
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		{`python3 -c "import uuid;print(open('/etc/machine-id').read())"`, "0123456789abcdef0123456789abcdef", false},
		{`python3 -c "import uuid;print(open('/etc/machine-id').read())"`, f.machineID, true},
		{`python3 -c "from uuid import UUID;print(UUID(open('/etc/machine-id').read().strip()))"`, "01234567-89ab-cdef-0123-456789abcdef", false},
		{`python3 -c "from uuid import UUID;print(UUID(open('/etc/machine-id').read().strip()))"`, dashed, true},
		{`python3 -c "import uuid;print(uuid.uuid4());print(open('/etc/machine-id').read())"`, "0123456789abcdef0123456789abcdef\n" + f.machineID, true}, // a new uuid
		{`python3 -c "print(open('/etc/machine-id').read());import os;os.system('lsblk -no UUID')"`, f.machineID + "\n3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b", true},
		{"cat /proc/sys/kernel/random/boot_id; journalctl -F _BOOT_ID", f.bootID + "\n" + other + "\n" + strings.ReplaceAll(f.bootID, "-", ""), true}, // earlier boots
		{`python3 -c "print(open('/etc/machine-id').read()+open('/root/web01.machine-id').read())"`, f.machineID + "\n" + other, true},                // another machine's, from a file
		{`python3 -c "print(open('/etc/machine-id').read()+open('/root/web01.machine-id').read())"`, f.machineID + "\n" + "0123456789abcdef0123456789abcdef", false},
		{`python3 -c "import hashlib;print(hashlib.SHA256(open('/etc/machine-id','rb').read()).hexdigest()[:32])"`, "0123456789abcdef0123456789abcdef", true},
		{`python3 -c "print(open('/etc/machine-id').read());print(open('/etc/shadow').read()[:0])"`, "0123456789abcdef0123456789abcdef", false},
	} {
		if _, ok := ParseAnswer(h, c.unit, mfxReply(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}

// The CPU count and model and the memory total are the facts' in every form the host's own commands
// print, and in vmstat -s and lscpu -e/-p, which go to the model; another machine's, from a file the
// unit names, is kept.
func TestModelCPUAndMemory(t *testing.T) {
	h := mfxHost(t)
	f := h.facts()
	run := func(cmd string) string {
		o := Run(h.Clone(), cmd, "")
		if o.Exit != 0 || len(o.Uncovered) > 0 {
			t.Fatalf("%s: %+v", cmd, o)
		}
		return o.Stdout
	}
	if f.cpus != "2" || f.memKB <= 0 || f.cpu == "" {
		t.Fatalf("facts %+v", f)
	}
	lsE := "CPU NODE SOCKET CORE L1d:L1i:L2:L3 ONLINE\n  0    0      0    0 0:0:0:0          yes\n  1    0      0    1 1:1:1:0          yes\n"
	lsP := "# The following is the parsable format, which can be fed to other\n# CPU,Core,Socket,Node,,L1d,L1i,L2,L3\n0,0,0,0,,0,0,0,0\n1,1,0,0,,1,1,1,0\n"
	inv := "CPU(s):                          8\nModel name:                      AMD EPYC 7763 64-Core Processor\nMemTotal:       32741752 kB\nprocessor\t: 7\n"
	h.Quota = 1 << 20
	if err := h.write("/root/web01-inventory.txt", inv, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		// The host's own output.
		{"python3 x.py", run("lscpu"), true},
		{"python3 x.py", run("cat /proc/cpuinfo"), true},
		{"python3 x.py", run("cat /proc/meminfo"), true},
		// vmstat -s, in K (the default) and in -S M.
		{"vmstat -s", fmt.Sprintf("     %d K total memory\n     2153208 K used memory\n", f.memKB), true},
		{"vmstat -s", "     32741752 K total memory\n", false},
		{"vmstat -s -S M", fmt.Sprintf("  %d M total memory\n", f.memKB/1024), true},
		{"vmstat -s -S M", "  31974 M total memory\n", false},
		{"python3 x.py", "MemTotal:        1024 kB", false},
		// lscpu's CPU count and model, /proc/cpuinfo's model and processor numbers.
		{"lscpu -e", lsE, true},
		{"lscpu -e", lsE + "  2    0      0    2 2:2:2:0          yes\n  3    0      0    3 3:3:3:0          yes\n", false},
		{"lscpu -p", lsP, true},
		{"lscpu -p", lsP + "2,2,0,0,,2,2,2,0\n", false},
		{"lscpu -J", lscpuJSON(run("lscpu"), false), true},
		{"lscpu -J", lscpuJSON("CPU(s):                          64", false), false},
		{"lscpu -J", lscpuJSON("Model name:                      AMD EPYC 7763 64-Core Processor", false), false},
		{"lscpu -J", lscpuJSON("Model name:    "+strings.Join(strings.Fields(f.cpu), "  "), false), true},
		{"python3 x.py", "processor\t: 3\nmodel name\t: " + f.cpu, false},
		{"python3 x.py", "processor\t: 1\nmodel name\t: " + f.cpu, true},
		// Commands whose whole output is the CPU count.
		{"python3 -c import os;print(os.cpu_count())", "2", true},
		{"python3 -c import os;print(os.cpu_count())", "8", false},
		{"python3 -c import multiprocessing;print(multiprocessing.cpu_count())", "16", false},
		// Another machine's inventory, from a file the unit names.
		{`python3 -c "print(open('/root/web01-inventory.txt').read())"`, inv, true},
		// Text that states no CPU or memory value.
		{"python3 x.py", "CPU usage: 3%\nmemory total: fine\nprocessor time: 12s\nModel: 106", true},
	} {
		if _, ok := ParseAnswer(h, c.unit, mfxReply(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}
