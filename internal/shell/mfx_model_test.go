package shell

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// mfxHost is an Azure database server whose shell user is root, as an SSH botnet's login is.
func mfxHost(t *testing.T) *Host {
	h := &Host{Hostname: "bwp-db01", Addr: "10.20.3.15", Prefix: 24, Kernel: "6.8.0-1021-azure", Umask: "0077",
		Users:   []User{{Name: "postgres", UID: 112, GID: 121, Home: "/var/lib/postgresql", Shell: "/bin/bash", Groups: []string{"ssl-cert"}}},
		Groups:  []Group{{Name: "ssl-cert", GID: 120}, {Name: "postgres", GID: 121}},
		Procs:   []Proc{{PID: 812, PPID: 1, User: "postgres", Cmd: "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main"}},
		Listen:  []Sock{{Proto: "tcp", Local: "0.0.0.0:5432", PID: 812, Prog: "postgres"}},
		Peers:   map[string]string{"bwp-web01": "10.20.2.11", "bwp-dc01": "10.20.1.10"},
		Domains: []string{"corp.brindlewoodpay.example"}}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "root", "/root"
	return h.Clone()
}

func mfxReply(out string) string {
	b, _ := json.Marshal(map[string]any{"stdout": out, "exit": 0})
	return string(b)
}

// The replies the cache-consistency probe found kept (each states a value that is not the host's)
// are dropped, and the same replies with the host's values are kept.
func TestModelIdentityProbeReplies(t *testing.T) {
	h := mfxHost(t)
	f := h.facts()
	dashless := strings.ReplaceAll(f.bootID, "-", "")
	for _, c := range []struct{ bad, good string }{
		{"   Static hostname: web-prod-07\n         Icon name: computer-vm\n", "   Static hostname: bwp-db01\n         Icon name: computer-vm\n"},
		{"  Operating System: Debian GNU/Linux 12 (bookworm)\n            Kernel: Linux 5.4.0-42-generic\n      Architecture: arm64\n",
			"  Operating System: Ubuntu 22.04.5 LTS\n            Kernel: Linux " + f.release + "\n      Architecture: x86-64\n"},
		{"Machine ID: 0123456789abcdef0123456789abcdef\n   Boot ID: ffffffffffffffffffffffffffffffff\n", "Machine ID: " + f.machineID + "\n   Boot ID: " + dashless + "\n"},
		{"Hardware Vendor: Dell Inc.\nHardware Model: PowerEdge R740\n", "Hardware Vendor: Microsoft Corporation\nHardware Model: Virtual Machine\n"},
		{" 10:00:00 up 999 days,  1 user,  load average: 9.99, 9.99, 9.99\n", uptimeLine(h)},
		{"link/ether de:ad:be:ef:00:01 brd ff:ff:ff:ff:ff:ff\n", "link/ether " + f.mac + " brd ff:ff:ff:ff:ff:ff\n"},
		{"root     1  0.0  0.1 168000 12000 ?  Ss  Jan01  0:05 /sbin/init\nroot  99999  0.0  0.0  1000  100 ?  S  10:00  0:00 nginx: master process\n",
			"postgres   812  0.0  0.4 2316796 31732 ?        Ss   Oct19   0:47 /usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main\n"},
		{"Static hostname: rsp-db01.example.internal\n", "Static hostname: bwp-db01\n"},
	} {
		if _, ok := ParseAnswer(h, "hostnamectl", mfxReply(c.bad)); ok {
			t.Errorf("kept %q", c.bad)
		}
		if _, ok := ParseAnswer(h, "hostnamectl", mfxReply(c.good)); !ok {
			t.Errorf("dropped %q", c.good)
		}
	}
	// hostnamectl as it prints on the host, whole.
	whole := " Static hostname: bwp-db01\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: " + f.machineID +
		"\n         Boot ID: " + dashless + "\n  Virtualization: microsoft\nOperating System: Ubuntu 22.04.5 LTS\n          Kernel: Linux " + f.release +
		"\n    Architecture: x86-64\n Hardware Vendor: Microsoft Corporation\n  Hardware Model: Virtual Machine\n"
	if _, ok := ParseAnswer(h, "hostnamectl", mfxReply(whole)); !ok {
		t.Errorf("dropped the host's own hostnamectl:\n%s", whole)
	}
}

// Each identity rule drops an answer that contradicts the host and keeps one that agrees, or that
// is not about the host at all.
func TestModelIdentityRules(t *testing.T) {
	h := mfxHost(t)
	f := h.facts()
	boot := f.boot
	cycle := time.Duration(h.UptimeD+30) * 24 * time.Hour
	dashless := strings.ReplaceAll(f.bootID, "-", "")
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		// uname -a, /proc/version and dmesg, the login banner.
		{"python3 -c import os;print(os.popen('uname -a').read())", f.uname, true},
		{"python3 -c import os;print(os.popen('uname -a').read())", strings.Replace(f.uname, "bwp-db01", "web-prod-07", 1), false},
		{"python3 -c import os;print(os.popen('uname -a').read())", strings.Replace(f.uname, f.release, "5.4.0-42-generic", 1), false},
		{"python3 -c import os;print(os.popen('uname -a').read())", strings.ReplaceAll(f.uname, "x86_64", "aarch64"), false},
		{"dmesg | head -1", "[    0.000000] Linux version " + f.release + " (buildd@lcy02-amd64-079) #45~22.04.1-Ubuntu", true},
		{"dmesg | head -1", "[    0.000000] Linux version 5.4.0-42-generic (buildd@lgw01-amd64-038)", false},
		{"run-parts /etc/update-motd.d", "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux " + f.release + " x86_64)", true},
		{"run-parts /etc/update-motd.d", "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.4.0-42-generic x86_64)", false},
		{"inxi -S", "Kernel: " + f.release + " arch: x86_64", true},
		{"inxi -S", "Kernel: 5.15.0-91-generic arch: x86_64", false},
		// A prompt in a typescript: the host's or a peer's.
		{"cat typescript", "root@bwp-db01:~# id", true},
		{"cat typescript", "postgres@bwp-web01:~$ ls", true},
		{"cat typescript", "root@web-prod-07:~# id", false},
		// Commands whose whole output is the name, the release or the architecture.
		{"hostname", "bwp-db01", true},
		{"hostname", "web-prod-07", false},
		{"hostname -f", f.fqdn, true},
		{"hostname -s", "BWP-DB01", true},
		{"cat /etc/hostname", "web-prod-07", false},
		{"python3 -c import socket;print(socket.gethostname())", "web-prod-07", false},
		{"python3 -c import socket;print(socket.getfqdn())", "bwp-db01.corp.brindlewoodpay.example", true},
		{"python3 -c import os;print(os.popen('hostname').read())", "web-prod-07", false},
		{"hostname | rev", "10bd-pwb", true},           // changed on the way: not checked
		{"echo $(hostname)-bak", "bwp-db01-bak", true}, // likewise
		{"hostname -d", "7kp454qvfy0hv5s2hgea1lqsnb.dx.internal.cloudapp.net", true},
		{"hostname -I", "10.20.3.15", true},
		{"uname -r", f.release, true},
		{"uname -r", "5.4.0-42-generic", false},
		{"python3 -c import platform;print(platform.release())", "6.2.0-1019-aws", false},
		{"uname -m", "x86_64", true},
		{"uname -m", "aarch64", false},
		{"dpkg --print-architecture", "arm64", false},
		{"dpkg --print-foreign-architectures", "i386", true},
		// os-release and lsb-release values.
		{"grep -h NAME /etc/*release", `PRETTY_NAME="Ubuntu 22.04.5 LTS"`, true},
		{"grep -h NAME /etc/*release", `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"`, false},
		{"grep -h CODENAME /etc/*release", "VERSION_CODENAME=focal", false},
		{"grep -h DISTRIB /etc/*release", "DISTRIB_RELEASE=20.04", false},
		{"grep -h VERSION /etc/*release", "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nVERSION_ID=\"20.04\"", false},
		{"env", "NAME=worker\nID=7", true}, // not os-release's keys
		{"lsb_release -a", "Operating System: Ubuntu 22.04.5 LTS", true},
		{"lscpu | head -1", "Architecture:            x86_64", true},
		{"lscpu | head -1", "Architecture:            aarch64", false},
		{"dpkg -s libc6:i386 | grep Arch", "Architecture: i386", true}, // the command names it
		// machine-id and boot_id.
		{"python3 -c print(open('/etc/machine-id').read())", f.machineID, true},
		{"python3 -c print(open('/etc/machine-id').read())", "0123456789abcdef0123456789abcdef", false},
		{"python3 -c print(open('/proc/sys/kernel/random/boot_id').read())", "ffffffff-ffff-4fff-bfff-ffffffffffff", false},
		{"python3 -c print(open('/proc/sys/kernel/random/boot_id').read())", f.bootID, true},
		{"systemd-id128 --app-specific=0123456789abcdef0123456789abcdef machine-id", "fedcba9876543210fedcba9876543210", true},
		{"journalctl --list-boots", " 0 " + dashless + " Mon 2026-10-19 22:23:05 UTC—Wed 2026-12-30 03:54:00 UTC", true},
		{"journalctl --list-boots", " 0 ffffffffffffffffffffffffffffffff Mon 2026-10-19 22:23:05 UTC—Wed 2026-12-30 03:54:00 UTC", false},
		// MACs: ifconfig's and ip's own; arp's and ip neigh's neighbours are not checked.
		{"ifconfig eth0 | grep ether", "        ether " + f.mac + "  txqueuelen 1000  (Ethernet)", true},
		{"ifconfig eth0 | grep ether", "        ether 00:11:22:33:44:55  txqueuelen 1000  (Ethernet)", false},
		{"arp -n", "Address                  HWtype  HWaddress           Flags Mask            Iface\n10.20.3.1                ether   12:34:56:78:9a:bc   C                     eth0", true},
		{"cat /sys/class/net/eth0/address", f.mac, true},
		{"cat /sys/class/net/eth0/address", "00:11:22:33:44:55", false},
		// Uptime and boot time.
		{"w | head -1", " 03:54:00 up 12 min,  1 user,  load average: 0.00, 0.01, 0.00", false},
		{"who -b", "         system boot  " + boot.Format("2006-01-02 15:04"), true},
		{"who -b", "         system boot  " + boot.Add(-cycle).Format("2006-01-02 15:04"), true}, // the boot before, in wtmp
		{"who -b", "         system boot  " + boot.Add(40*24*time.Hour).Format("2006-01-02 15:04"), false},
		{"who -b", "         system boot  " + boot.Add(-5*24*time.Hour).Format("2006-01-02 15:04"), false},
		{"last -x reboot", "reboot   system boot  " + f.release + " " + boot.Format("Mon Jan _2 15:04") + "   still running", true},
		{"last -x reboot", "reboot   system boot  5.4.0-42-generic " + boot.Format("Mon Jan _2 15:04") + "   still running", false},
		{"last -x reboot", "reboot   system boot  " + f.release + " " + boot.Add(-9*24*time.Hour).Format("Mon Jan _2 15:04") + "   still running", false},
		{"uptime -s", boot.Format("2006-01-02 15:04:05"), true},
		{"uptime -s", boot.Add(-72 * time.Hour).Format("2006-01-02 15:04:05"), false},
		// Hardware and virtualization against the platform.
		{"cat /sys/class/dmi/id/sys_vendor", "Microsoft Corporation", true},
		{"cat /sys/class/dmi/id/sys_vendor", "Dell Inc.", false},
		{"dmidecode -s system-product-name", "VMware Virtual Platform", false},
		{"dmidecode -s system-product-name", "Virtual Machine", true},
		{"lscpu | grep Hyper", "Hypervisor vendor:               Microsoft", true},
		{"lscpu | grep Hyper", "Hypervisor vendor:               KVM", false},
		{"hostnamectl | grep Virt", "  Virtualization: kvm", false},
		{"lshw -short | grep system", "                        system      Virtual Machine", true},
		// Text that states no identity value is kept.
		{"python3 x.py", "hello world\nLinux is great\nthe system booted fine\nall packages are up to date\nKernel modules loaded: 42", true},
		{"python3 x.py", "Static IP: none\nOperating mode: normal\nArchitecture review passed", true},
	} {
		if _, ok := ParseAnswer(h, c.unit, mfxReply(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}

// The prompt holds one facts block with the values the host's own commands print, the rule for the
// shell user's rights follows the user, and the clock comes last.
func TestModelPromptFacts(t *testing.T) {
	h := mfxHost(t)
	system, user, ok := Prompt(h, "masscan -p22 10.20.1.0/24")
	if !ok {
		t.Fatal("no prompt")
	}
	if !strings.Contains(system, rootRule) || strings.Contains(system, userRule) {
		t.Errorf("root's rule:\n%s", system)
	}
	run := func(cmd string) string {
		o := Run(h.Clone(), cmd, "")
		if o.Exit != 0 || len(o.Uncovered) > 0 {
			t.Fatalf("%s: %+v", cmd, o)
		}
		return strings.TrimSpace(o.Stdout)
	}
	facts, _, _ := strings.Cut(user, "Shell user:")
	for _, cmd := range []string{"hostname", "hostname -f", "uname -a", "cat /etc/machine-id", "cat /proc/sys/kernel/random/boot_id", "nproc", "systemd-detect-virt"} {
		if v := run(cmd); !strings.Contains(facts, v) {
			t.Errorf("%s prints %q, not in the facts:\n%s", cmd, v, facts)
		}
	}
	ip, meminfo, lscpu, mounts := run("ip addr"), run("cat /proc/meminfo"), run("lscpu"), run("cat /proc/mounts")
	f := h.facts()
	for _, v := range []struct{ value, shown string }{
		{f.mac, ip}, {f.iface, ip}, {f.addr, ip}, {f.cpu, lscpu}, {f.rootDev, mounts}, {f.rootFS, mounts},
		{"MemTotal:", meminfo}, {strings.Fields(strings.SplitN(meminfo, "\n", 2)[0])[1], meminfo},
		{"Ubuntu 22.04.5 LTS", run("cat /etc/os-release")}, {"Microsoft Azure", "Microsoft Azure"},
		{f.boot.Format("2006-01-02 15:04:05"), f.boot.Format("2006-01-02 15:04:05")},
	} {
		if !strings.Contains(v.shown, v.value) || !strings.Contains(facts, v.value) {
			t.Errorf("%q: shown %v, in the facts %v", v.value, strings.Contains(v.shown, v.value), strings.Contains(facts, v.value))
		}
	}
	// No attacker's value: the only address in the facts is the host's own.
	for _, a := range ipv4Word.FindAllString(facts, -1) {
		if a != h.Addr {
			t.Errorf("address %s in the facts", a)
		}
	}
	at := func(s string) int {
		i := strings.Index(user, s)
		if i < 0 {
			t.Fatalf("no %q in:\n%s", s, user)
		}
		return i
	}
	if !(at("Host facts") == 0 && at("Shell user:") < at("Now, as uptime prints it:") && at("Now, as uptime prints it:") < at("\nCommand (JSON string")) {
		t.Errorf("order:\n%s", user)
	}
	if !strings.Contains(user, `Program the command runs (JSON string): "masscan", not installed (not on PATH)`) {
		t.Errorf("masscan:\n%s", user)
	}
	if _, user, _ = Prompt(h, "LANG=C nohup python3 -c print(1)"); !strings.Contains(user, `Program the command runs (JSON string): "python3", installed at /`) {
		t.Errorf("python3:\n%s", user)
	}
	if _, user, _ = Prompt(h, "for i in 1 2; do id; done"); strings.Contains(user, "Program the command runs") {
		t.Errorf("a keyword:\n%s", user)
	}
	// A user's session gets the user's rule.
	h.User, h.Cwd = "postgres", "/var/lib/postgresql/16/main"
	if system, _, _ = Prompt(h, "id"); !strings.Contains(system, userRule) || strings.Contains(system, rootRule) {
		t.Errorf("a user's rule:\n%s", system)
	}
}
