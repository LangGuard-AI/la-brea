package shell

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestPfsHostRSAKeySize: the RSA host key file's size is the length of its bytes, also for a key whose
// d or iqmp has its top bit set, which makes the file a pad block longer than the usual 2590 bytes.
func TestPfsHostRSAKeySize(t *testing.T) {
	HostKey("", "x") // the seed is set once per process
	old := hostKeys.seed
	defer func() { hostKeys.seed = old }()
	hostKeys.seed = sha256.Sum256([]byte("labrea test host seed"))
	h := &Host{Hostname: "db0003", Addr: "10.1.0.4"}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "root", "/root"
	const p = "/etc/ssh/ssh_host_rsa_key"
	o := Run(h.Clone(), "stat -c %s "+p+" "+p+".pub; wc -c < "+p+"; wc -c < "+p+".pub; ls -l "+p, "")
	f := strings.Fields(o.Stdout)
	if len(f) < 9 || f[0] != "2602" || f[2] != f[0] || f[1] != f[3] || f[8] != f[0] {
		t.Errorf("stat, stat .pub, wc -c, wc -c .pub, ls -l: %q (%q)", o.Stdout, o.Stderr)
	}
	want, err := ssh.NewPublicKey(&HostKeyRSA("", "db0003").PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(h.content(p)))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != ssh.FingerprintSHA256(want) {
		t.Errorf("the file does not hold the key sshd presents: %v", err)
	}
}

// TestPfsHyperVGuest: every VM is the Hyper-V guest systemd-detect-virt says it is: the KVP daemon and
// its unit, VMBus's and the balloon driver's threads, each work queue's rescuer named as its kernel
// names it, and nothing of VMware's.
func TestPfsHyperVGuest(t *testing.T) {
	hwe := &Host{Hostname: "app07", Addr: "10.20.4.7", Kernel: "6.8.0-51-generic"}
	if err := hwe.Fill(); err != nil {
		t.Fatal(err)
	}
	hwe.User, hwe.Cwd = "root", "/root"
	for _, c := range []struct {
		h         *Host
		has, not  []string
		rescueVMB int // VMBus queues' rescuers named kworker/R-hv_vm
	}{
		{rootHost(t), []string{"[hv_vmbus_con]", "[hv_pri_chan]", "[hv_sub_chan]", "[hv_balloon]", "[kdmflush]", "[jbd2/dm-0-8]", "[jbd2/sda2-8]", "[ext4-rsv-conver]"},
			[]string{"[kworker/R-", "[jbd2/sda1-8]"}, 0},
		{hwe, []string{"[kworker/R-hv_pr]", "[kworker/R-hv_su]", "[hv_balloon]", "[kworker/R-kdmfl]", "[jbd2/dm-0-8]", "[jbd2/sda2-8]", "[kworker/R-ext4-]"},
			[]string{"[hv_vmbus_con]", "[kdmflush]", "[ext4-rsv-conver]", "[kaluad]"}, 2},
		{azureHost(t), []string{"[kworker/R-hv_pr]", "[kworker/R-hv_su]", "[hv_balloon]", "[jbd2/sda1-8]", "[kworker/R-kalua]"},
			[]string{"[hv_vmbus_con]", "[kworker/R-kdmfl]", "[jbd2/dm-0-8]", "[ext4-rsv-conver]"}, 2},
	} {
		name := c.h.Hostname
		ps := Run(c.h.Clone(), "ps auxww", "").Stdout
		units := Run(c.h.Clone(), "systemctl list-units --type=service --no-pager", "").Stdout
		if !strings.Contains(ps, " /usr/sbin/hv_kvp_daemon -n\n") || !strings.Contains(units, "hv-kvp-daemon.service") {
			t.Errorf("%s: no KVP daemon or unit:\n%s\n%s", name, ps, units)
		}
		for _, s := range append([]string{"vmtoolsd", "VGAuthService", "vmwgfx", "[ttm]", "[mpt"}, c.not...) {
			if strings.Contains(ps, s) {
				t.Errorf("%s: ps shows %s", name, s)
			}
		}
		for _, s := range []string{"open-vm-tools", "vgauth"} {
			if strings.Contains(units, s) {
				t.Errorf("%s: systemctl shows %s", name, s)
			}
		}
		for _, s := range c.has {
			if !strings.Contains(ps, " "+s+"\n") {
				t.Errorf("%s: ps lacks %s", name, s)
			}
		}
		if n := strings.Count(ps, " [kworker/R-hv_vm]\n"); n != c.rescueVMB {
			t.Errorf("%s: %d kworker/R-hv_vm threads, want %d", name, n, c.rescueVMB)
		}
		if o := Run(c.h.Clone(), "systemd-detect-virt", ""); o.Stdout != "microsoft\n" {
			t.Errorf("%s: systemd-detect-virt = %q", name, o.Stdout)
		}
	}
	for _, k := range []string{"[hv_vmbus_con]", "[hv_pri_chan]", "[hv_sub_chan]", "[kdmflush]", "[kworker/R-hv_vm]"} {
		if s := procStat(Proc{Cmd: k}); s != "I<" { // a rescuer waits idle, at nice -20
			t.Errorf("%s: stat %s, want I<", k, s)
		}
	}
}

// TestPfsPodNoSystemdClients: a pod's image has no systemd, so neither hostnamectl nor timedatectl;
// a VM has both.
func TestPfsPodNoSystemdClients(t *testing.T) {
	pod := &Host{Hostname: "api-7d9f8b6c5-x2kqp", Addr: "10.244.1.7", Files: map[string]string{"/var/run/secrets/kubernetes.io/serviceaccount/token": "t"}}
	if err := pod.Fill(); err != nil {
		t.Fatal(err)
	}
	pod.User, pod.Cwd = "root", "/"
	for _, cmd := range []string{"hostnamectl", "timedatectl"} {
		if o := Run(pod.Clone(), cmd, ""); o.Exit != 127 || o.Stdout != "" || o.Stderr != "sh: 1: "+cmd+": not found\n" {
			t.Errorf("pod: %s = %q %q exit %d", cmd, o.Stdout, o.Stderr, o.Exit)
		}
		if o := Run(pod.Clone(), "test -e /usr/bin/"+cmd+"; echo $?", ""); o.Stdout != "1\n" {
			t.Errorf("pod: /usr/bin/%s exists", cmd)
		}
	}
	h := rootHost(t)
	if o := Run(h.Clone(), "hostnamectl >/dev/null && timedatectl >/dev/null; echo $?", ""); o.Stdout != "0\n" {
		t.Errorf("VM: hostnamectl and timedatectl: %q %q", o.Stdout, o.Stderr)
	}
}

// TestPfsCPUTopology: an Azure Dsv5 or Esv5's two vCPUs are one core's two threads, an on-prem VM's two
// cores of a thread each; lscpu, /proc/cpuinfo and nproc agree, and lscpu sums each core's caches.
func TestPfsCPUTopology(t *testing.T) {
	for _, c := range []struct {
		h                       *Host
		threads, cores, coreIDs string
		caches                  []string // L1d, L1i, L2, L3
	}{
		{rootHost(t), "1", "2", "0 1", []string{"64 KiB (2 instances)", "64 KiB (2 instances)", "2 MiB (2 instances)", "35.8 MiB (1 instance)"}},
		{azureHost(t), "2", "1", "0 0", []string{"48 KiB (1 instance)", "32 KiB (1 instance)", "1.3 MiB (1 instance)", "48 MiB (1 instance)"}},
	} {
		name := c.h.Hostname
		lscpu := map[string]string{}
		for _, l := range strings.Split(Run(c.h.Clone(), "lscpu", "").Stdout, "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok {
				lscpu[k] = strings.TrimSpace(v)
			}
		}
		if lscpu["Thread(s) per core"] != c.threads || lscpu["Core(s) per socket"] != c.cores || lscpu["Socket(s)"] != "1" {
			t.Errorf("%s: lscpu threads %q cores %q sockets %q", name, lscpu["Thread(s) per core"], lscpu["Core(s) per socket"], lscpu["Socket(s)"])
		}
		if got := []string{lscpu["L1d cache"], lscpu["L1i cache"], lscpu["L2 cache"], lscpu["L3 cache"]}; !slices.Equal(got, c.caches) {
			t.Errorf("%s: lscpu caches %q, want %q", name, got, c.caches)
		}
		field := map[string][]string{}
		for _, l := range strings.Split(Run(c.h.Clone(), "cat /proc/cpuinfo", "").Stdout, "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok {
				field[strings.TrimSpace(k)] = append(field[strings.TrimSpace(k)], strings.TrimSpace(v))
			}
		}
		nproc := strings.TrimSpace(Run(c.h.Clone(), "nproc", "").Stdout)
		if nproc != lscpu["CPU(s)"] || strings.Join(field["siblings"], " ") != nproc+" "+nproc || strings.Join(field["cpu cores"], " ") != c.cores+" "+c.cores ||
			strings.Join(field["core id"], " ") != c.coreIDs || strings.Join(field["apicid"], " ") != "0 1" || strings.Join(field["initial apicid"], " ") != "0 1" {
			t.Errorf("%s: nproc %s, lscpu CPU(s) %s, cpuinfo siblings %q cpu cores %q core id %q apicid %q initial apicid %q", name, nproc, lscpu["CPU(s)"],
				field["siblings"], field["cpu cores"], field["core id"], field["apicid"], field["initial apicid"])
		}
	}
	for kib, want := range map[int]string{48: "48 KiB", 1024: "1 MiB", 1280: "1.3 MiB", 36608: "35.8 MiB", 49152: "48 MiB", 2047: "2 MiB"} {
		if got := lscpuSize(kib); got != want {
			t.Errorf("lscpuSize(%d) = %q, want %q", kib, got, want)
		}
	}
}

// TestPfsKernelConfigBTF: Ubuntu 22.04's kernels are built with BTF, as their config says.
func TestPfsKernelConfigBTF(t *testing.T) {
	for _, h := range []*Host{rootHost(t), azureHost(t)} {
		o := Run(h.Clone(), "grep -c '^CONFIG_DEBUG_INFO_BTF=y$' /boot/config-$(uname -r); grep -c 'CONFIG_DEBUG_INFO_BTF is not set' /boot/config-$(uname -r)", "")
		if o.Stdout != "1\n0\n" {
			t.Errorf("%s: BTF in the config: %q %q", h.Hostname, o.Stdout, o.Stderr)
		}
	}
}
