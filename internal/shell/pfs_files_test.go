package shell

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestPfsRunTree: a VM has systemd's /run tree with the owners and modes its units give it; a pod has
// none of it and keeps resolv.conf a file.
func TestPfsRunTree(t *testing.T) {
	h := rootHost(t)
	for cmd, want := range map[string]string{
		"test -d /run/systemd/system; echo $?": "0\n",
		"stat -c '%a %U %G %n' /run/systemd/resolve /run/systemd/netif /run/sshd /run/user/0 /run/utmp /run/lock": "755 systemd-resolve systemd-resolve /run/systemd/resolve\n" +
			"755 systemd-network systemd-network /run/systemd/netif\n755 root root /run/sshd\n700 root root /run/user/0\n664 root utmp /run/utmp\n1777 root root /run/lock\n",
		"ls -1 /run/systemd": "journal\nnetif\nresolve\nseats\nsessions\nsystem\nusers\n",
		"ls -1 /run/user":    "0\n",
		"cat /run/systemd/resolve/stub-resolv.conf | tail -1": "search .\n",
		"readlink /etc/resolv.conf":                           "../run/systemd/resolve/stub-resolv.conf\n",
		"readlink -f /etc/resolv.conf":                        "/run/systemd/resolve/stub-resolv.conf\n",
		"readlink /etc/os-release":                            "../usr/lib/os-release\n",
		"head -1 /etc/os-release":                             "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\n",
		"readlink /var/lib/dbus/machine-id":                   "/etc/machine-id\n",
		"cat /etc/timezone":                                   "Etc/UTC\n",
		"readlink /etc/localtime":                             "/usr/share/zoneinfo/Etc/UTC\n",
		"wc -c < /usr/share/zoneinfo/Etc/UTC":                 "114\n",
		"stat -c %a /root/.bashrc /root/.profile":             "644\n644\n",
	} {
		if o := Run(h.Clone(), cmd, ""); o.Stdout != want {
			t.Errorf("%s = %q (%q), want %q", cmd, o.Stdout, o.Stderr, want)
		}
	}
	if o := Run(h.Clone(), "cat /var/lib/dbus/machine-id /etc/machine-id", ""); len(o.Stdout) != 66 || o.Stdout[:33] != o.Stdout[33:] {
		t.Errorf("machine ids: %q", o.Stdout)
	}
	// utmp: boot, run level and tty1's getty, in glibc's 384-byte records
	o := Run(h.Clone(), "wc -c < /run/utmp; ls -l /run/utmp", "")
	if f := strings.Fields(o.Stdout); len(f) < 6 || f[0] != "1152" || f[5] != "1152" {
		t.Errorf("utmp: %q", o.Stdout)
	}
	if u := h.utmp(); len(u) != 1152 || u[44:50] != "reboot" || u[384+44:384+52] != "runlevel" || u[768+8:768+12] != "tty1" || u[768+44:768+49] != "LOGIN" {
		t.Errorf("utmp records: %q", u)
	}

	a := azureHost(t)
	if got, want := a.search(), []string{a.searchDomain()}; !slices.Equal(got, want) || !strings.HasSuffix(want[0], ".internal.cloudapp.net") {
		t.Errorf("resolver's search list through the link: %q, want %q", got, want)
	}
	if o := Run(a.Clone(), "wc -c < /run/utmp", ""); o.Stdout != "1536\n" { // and ttyS0's getty
		t.Errorf("Azure utmp: %q", o.Stdout)
	}

	pod := &Host{Hostname: "api-7d9f8b6c5-x2kqp", Addr: "10.244.1.7", Files: map[string]string{"/var/run/secrets/kubernetes.io/serviceaccount/token": "t"}}
	if err := pod.Fill(); err != nil {
		t.Fatal(err)
	}
	pod.User, pod.Cwd = "root", "/"
	for cmd, want := range map[string]string{
		"test -d /run/systemd/system; echo $?":                    "1\n",
		"test -L /etc/resolv.conf; echo $?":                       "1\n",
		"tail -1 /etc/resolv.conf":                                "search .\n",
		"test -e /etc/ssh/ssh_host_ed25519_key; echo $?":          "1\n",
		"test -e /boot/vmlinuz; echo $?":                          "1\n",
		"cat /var/run/secrets/kubernetes.io/serviceaccount/token": "t",
		"readlink /etc/os-release":                                "../usr/lib/os-release\n",
	} {
		if o := Run(pod.Clone(), cmd, ""); o.Stdout != want {
			t.Errorf("pod: %s = %q (%q), want %q", cmd, o.Stdout, o.Stderr, want)
		}
	}
}

// TestPfsHostKeyFiles: /etc/ssh's host key files hold the keys sshd presents, the private halves
// root's alone, and ls shows the sizes cat reads.
func TestPfsHostKeyFiles(t *testing.T) {
	h := rootHost(t)
	ed, err := ssh.NewPublicKey(HostKey(h.World, h.Hostname).Public())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ssh.NewPublicKey(&HostKeyECDSA(h.World, h.Hostname).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsa, err := ssh.NewPublicKey(&HostKeyRSA(h.World, h.Hostname).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]ssh.PublicKey{"ed25519": ed, "ecdsa": ec, "rsa": rsa} {
		p := "/etc/ssh/ssh_host_" + name + "_key"
		o := Run(h.Clone(), "cat "+p+".pub", "")
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(o.Stdout))
		if err != nil || ssh.FingerprintSHA256(pub) != ssh.FingerprintSHA256(want) || comment != "root@bwp-db01" || !strings.HasSuffix(o.Stdout, "\n") {
			t.Errorf("%s.pub = %q (%v), want %s", p, o.Stdout, err, ssh.FingerprintSHA256(want))
		}
		o = Run(h.Clone(), "cat "+p, "")
		signer, err := ssh.ParsePrivateKey([]byte(o.Stdout))
		if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != ssh.FingerprintSHA256(want) {
			t.Errorf("%s: %v %q", p, err, o.Stdout)
		}
		// a 3072-bit RSA key file's size can differ by one pad block from the worked-out one, about once in 65,536 keys for this name
		for _, f := range []string{p, p + ".pub"} {
			o := Run(h.Clone(), "stat -c '%a %U %s' "+f+"; wc -c < "+f, "")
			fl := strings.Fields(o.Stdout)
			mode := map[bool]string{true: "644", false: "600"}[strings.HasSuffix(f, ".pub")]
			if len(fl) != 4 || fl[0] != mode || fl[1] != "root" || fl[2] != fl[3] {
				t.Errorf("%s: mode, owner, size, bytes = %q", f, o.Stdout)
			}
		}
	}
	h.User, h.Cwd = "postgres", "/tmp"
	if o := Run(h.Clone(), "cat /etc/ssh/ssh_host_ed25519_key", ""); o.Exit == 0 {
		t.Errorf("postgres reads the private host key: %q", o.Stdout)
	}
}

// TestPfsSSHFiles: ssh_config, the .d folders and moduli are there.
func TestPfsSSHFiles(t *testing.T) {
	h := rootHost(t)
	o := Run(h.Clone(), "ls /etc/ssh", "")
	for _, n := range []string{"moduli", "ssh_config", "ssh_config.d", "sshd_config", "sshd_config.d", "ssh_host_rsa_key", "ssh_host_rsa_key.pub",
		"ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key", "ssh_host_ed25519_key.pub"} {
		if !slices.Contains(strings.Fields(o.Stdout), n) {
			t.Errorf("ls /etc/ssh lacks %s: %q", n, o.Stdout)
		}
	}
	if o := Run(h.Clone(), "grep -c '^Include /etc/ssh/ssh_config.d/\\*.conf$' /etc/ssh/ssh_config", ""); o.Stdout != "1\n" {
		t.Errorf("ssh_config Include: %q", o.Stdout)
	}
	m := sshModuli()
	lines := strings.Split(strings.TrimSuffix(m, "\n"), "\n")
	if len(lines) != 2+437 || !strings.HasPrefix(lines[0], "#    $OpenBSD: moduli,") {
		t.Fatalf("moduli: %d lines, %q", len(lines), lines[0])
	}
	prev := ""
	for _, l := range lines[2:] {
		f := strings.Fields(l)
		bits, _ := strconv.Atoi(f[4])
		if len(f) != 7 || f[0] <= prev || f[1] != "2" || len(f[6]) != (bits+1)/4 || f[6][0] < '8' || (f[5] == "2") != strings.ContainsAny(f[6][len(f[6])-1:], "7F") {
			t.Fatalf("moduli line %q", l)
		}
		prev = f[0]
	}
	if o := Run(h.Clone(), "wc -c < /etc/ssh/moduli", ""); o.Stdout != strconv.Itoa(len(m))+"\n" {
		t.Errorf("moduli size %q, want %d", o.Stdout, len(m))
	}
}

// TestPfsFirstBoot: the machine id, the host name and the host keys share first boot's minute, before
// the current boot.
func TestPfsFirstBoot(t *testing.T) {
	h := rootHost(t)
	o := Run(h.Clone(), "stat -c %Y /etc/machine-id /etc/hostname /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_rsa_key.pub", "")
	var ts []int64
	for _, f := range strings.Fields(o.Stdout) {
		n, _ := strconv.ParseInt(f, 10, 64)
		ts = append(ts, n)
	}
	if len(ts) != 4 || ts[0]%60 != 7 || ts[1] != ts[0]+4 || ts[2] != ts[0]+17 || ts[3] != ts[2] || ts[0] >= h.bootTime().Unix() {
		t.Errorf("first boot times %v (boot %d)", ts, h.bootTime().Unix())
	}
}

// TestPfsBoot: /boot has the running kernel's files and links, with the images' heads as file reads
// them; Azure adds the EFI partition, a server install its own /boot's lost+found.
func TestPfsBoot(t *testing.T) {
	h := rootHost(t)
	r := h.Release()
	o := Run(h.Clone(), "ls /boot; readlink /boot/vmlinuz /boot/initrd.img; ls /lib/modules", "")
	for _, n := range []string{"config-" + r, "initrd.img-" + r, "System.map-" + r, "vmlinuz-" + r, "vmlinuz", "initrd.img", "grub", "lost+found",
		"vmlinuz-" + r + "\ninitrd.img-" + r + "\n"} {
		if !strings.Contains(o.Stdout, n) {
			t.Errorf("/boot lacks %q: %q", n, o.Stdout)
		}
	}
	if !slices.Contains(strings.Fields(o.Stdout), r) {
		t.Errorf("/lib/modules lacks %s: %q", r, o.Stdout)
	}
	if old := h.prevRelease(); old != "" && !strings.Contains(o.Stdout, "vmlinuz-"+old) {
		t.Errorf("/boot lacks the kernel before, %s: %q", old, o.Stdout)
	}
	o = Run(h.Clone(), "stat -c '%a %s' /boot/vmlinuz-"+r+" /boot/config-"+r+" /boot/System.map-"+r+" /boot/initrd.img-"+r, "")
	want := "600 " + strconv.FormatInt(h.Sizes["/boot/vmlinuz-"+r], 10) + "\n644 " + strconv.FormatInt(h.Sizes["/boot/config-"+r], 10) +
		"\n600 " + strconv.FormatInt(h.Sizes["/boot/System.map-"+r], 10) + "\n644 " + strconv.FormatInt(h.Sizes["/boot/initrd.img-"+r], 10) + "\n"
	if o.Stdout != want || h.Sizes["/boot/vmlinuz-"+r] < 10<<20 {
		t.Errorf("/boot modes and sizes %q, want %q", o.Stdout, want)
	}
	img := h.content("/boot/vmlinuz-" + r)
	if !strings.HasPrefix(img, "MZ") || img[0x1fe:0x200] != "\x55\xaa" || img[0x202:0x206] != "HdrS" ||
		!strings.HasPrefix(img[0xf00:], r+" (buildd@lcy02-amd64-080) "+h.kernelBuild()+"\x00") {
		t.Errorf("bzImage head: %q", img[:0x210])
	}
	if c := h.content("/boot/initrd.img-" + r); !strings.HasPrefix(c, "07070100000001000041ED") || !strings.Contains(c, "kernel/x86/microcode\x00") {
		t.Errorf("initrd head: %q", c[:200])
	}
	if o := Run(h.Clone(), "grep -c '^CONFIG_SECURITY_APPARMOR=y$' /boot/config-$(uname -r)", ""); o.Stdout != "1\n" {
		t.Errorf("grep the config: %q %q", o.Stdout, o.Stderr)
	}
	// the kernel's files have its build time; the links its initrd's
	if mt := h.mtime("/boot/vmlinuz-" + r); !mt.Equal(h.kernelBuilt(false)) || !h.mtime("/boot/vmlinuz").Equal(h.mtime("/boot/initrd.img-"+r)) ||
		!h.mtime("/boot/initrd.img-"+r).After(mt) || !h.mtime("/boot/initrd.img-"+r).Before(h.bootTime()) {
		t.Errorf("kernel times: vmlinuz %v initrd %v link %v boot %v", mt, h.mtime("/boot/initrd.img-"+r), h.mtime("/boot/vmlinuz"), h.bootTime())
	}

	a := azureHost(t)
	o = Run(a.Clone(), "ls -ld /boot/efi; ls /boot/efi/EFI/ubuntu; test -d /var/lib/waagent; echo $?; test -e /boot/lost+found; echo $?", "")
	if !strings.HasPrefix(o.Stdout, "drwx------ ") || !strings.Contains(o.Stdout, "shimx64.efi") || !strings.HasSuffix(o.Stdout, "\n0\n1\n") {
		t.Errorf("Azure /boot: %q", o.Stdout)
	}
	if c := a.content("/boot/vmlinuz-" + a.Release()); binaryLE32(c[0x3c:]) != 0x40 || c[0x40:0x44] != "PE\x00\x00" {
		t.Errorf("6.x bzImage has no DOS message: %q", c[:0x50])
	}
}

func binaryLE32(s string) uint32 {
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24
}

// TestPfsBinaries: the system programs checkers look for are installed where Ubuntu puts them.
func TestPfsBinaries(t *testing.T) {
	h := rootHost(t)
	var files []string
	for _, b := range []string{"hostnamectl", "timedatectl", "loginctl", "journalctl", "dmesg", "ssh-keygen", "dnsdomainname", "domainname", "lsattr", "kmod"} {
		files = append(files, "/usr/bin/"+b)
	}
	files = append(files, "/usr/sbin/dmidecode", "/usr/sbin/lsmod", "/usr/bin/lsmod")
	slices.Sort(files)
	o := Run(h.Clone(), "ls "+strings.Join(files, " ")+"; readlink /usr/sbin/lsmod; test -e /usr/bin/dmidecode; echo $?", "")
	if want := strings.Join(files, "\n") + "\n/bin/kmod\n1\n"; o.Stdout != want {
		t.Errorf("binaries: %q (%q), want %q", o.Stdout, o.Stderr, want)
	}
	h.User, h.Cwd = "postgres", "/tmp"
	if o := Run(h.Clone(), "dmidecode", ""); o.Exit != 1 || !strings.Contains(o.Stderr, "/dev/mem: Permission denied") {
		t.Errorf("dmidecode from /usr/sbin: %q %q", o.Stdout, o.Stderr)
	}
}
