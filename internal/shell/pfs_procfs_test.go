package shell

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// azureHost is a filled Azure VM on the 6.8 HWE kernel, run as root.
func azureHost(t *testing.T) *Host {
	h := &Host{Hostname: "vm1", Addr: "10.1.0.4", Kernel: "6.8.0-1021-azure"}
	if err := h.Fill(); err != nil {
		t.Fatal(err)
	}
	h.User, h.Cwd = "root", "/root"
	return h
}

// TestPfsThreadSelf: /proc/thread-self is the reader's one thread, and a thread's directory reads as
// its process's, without a task of its own.
func TestPfsThreadSelf(t *testing.T) {
	h := rootHost(t)
	o := Run(h.Clone(), "ls -ld /proc/thread-self/exe", "")
	if !strings.HasPrefix(o.Stdout, "l") || !strings.Contains(o.Stdout, "/proc/thread-self/exe -> /") || !strings.HasSuffix(o.Stdout, "/ls\n") {
		t.Errorf("ls -ld /proc/thread-self/exe = %q (%q)", o.Stdout, o.Stderr)
	}
	o = Run(h.Clone(), "ls -l /proc/self /proc/thread-self", "")
	m := regexp.MustCompile(`/proc/self -> (\d+)\n.*/proc/thread-self -> (\d+)/task/(\d+)\n$`).FindStringSubmatch(o.Stdout)
	if m == nil || m[1] != m[2] || m[2] != m[3] {
		t.Errorf("self and thread-self: %q", o.Stdout)
	}
	for cmd, want := range map[string]string{
		"cat /proc/812/task/812/comm":                       "postgres\n",
		"readlink /proc/812/task/812/exe":                   "/usr/lib/postgresql/16/bin/postgres\n",
		"ls /proc/812/task":                                 "812\n",
		"ls /proc/812 | grep -c task":                       "1\n",
		"ls /proc/812/task/812 | grep -c task":              "0\n",
		"test -e /proc/812/task/813; echo $?":               "1\n",
		"test -e /proc/812/task/812/task; echo $?":          "1\n",
		"stat -c '%a %F' /proc/812/task /proc/812/task/812": "555 directory\n555 directory\n",
		"cat /proc/sys/kernel/ostype":                       "Linux\n",
		"cat /proc/sys/kernel/domainname":                   "(none)\n",
		"cat /proc/sys/kernel/pid_max":                      "4194304\n",
		"cat /proc/sys/kernel/version":                      h.kernelBuild() + "\n",
	} {
		if o := Run(h.Clone(), cmd, ""); o.Stdout != want {
			t.Errorf("%s = %q (%q), want %q", cmd, o.Stdout, o.Stderr, want)
		}
	}
	o = Run(h.Clone(), "ls /proc", "")
	for _, n := range []string{"thread-self", "self", "meminfo", "stat", "cmdline", "filesystems", "swaps", "uptime", "cpuinfo", "version", "1", "812"} {
		if !slices.Contains(strings.Fields(o.Stdout), n) {
			t.Errorf("ls /proc lacks %s: %q", n, o.Stdout)
		}
	}
	o = Run(h.Clone(), "cat /proc/sys/kernel/random/uuid /proc/sys/kernel/random/uuid", "")
	u := strings.Fields(o.Stdout)
	v4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if len(u) != 2 || u[0] == u[1] || !v4.MatchString(u[0]) || !v4.MatchString(u[1]) {
		t.Errorf("random/uuid: %q", o.Stdout)
	}
}

// TestPfsProcStat: /proc/stat's boot time is the host's, with a line for each CPU, and its idle time
// is /proc/uptime's.
func TestPfsProcStat(t *testing.T) {
	h := rootHost(t)
	now := time.Now()
	s := h.kernelStat(now)
	if !strings.Contains(s, fmt.Sprintf("\nbtime %d\n", h.bootTime().Unix())) {
		t.Errorf("btime: want %d in %q", h.bootTime().Unix(), s)
	}
	lines := strings.Split(s, "\n")
	var idle int64
	for i, pre := range []string{"cpu  ", "cpu0 ", "cpu1 "} {
		f := strings.Fields(lines[i])
		if !strings.HasPrefix(lines[i], pre) || len(f) != 11 {
			t.Fatalf("line %d: %q", i, lines[i])
		}
		if i > 0 {
			n, _ := strconv.ParseInt(f[4], 10, 64)
			idle += n
		}
	}
	up := now.Sub(h.bootTime()).Seconds()
	if want := up * float64(h.ncpu()) * h.idleShare() * 100; float64(idle) < want*0.999 || float64(idle) > want*1.001 {
		t.Errorf("idle ticks %d, /proc/uptime's %.0f", idle, want)
	}
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "intr" && len(f) != 2+440 {
			t.Errorf("intr has %d counts", len(f)-2)
		}
	}
	for _, k := range []string{"\nctxt ", "\nprocesses ", "\nprocs_running 1\n", "\nprocs_blocked 0\n", "\nsoftirq "} {
		if !strings.Contains(s, k) {
			t.Errorf("no %q in /proc/stat", k)
		}
	}
	if o := Run(h.Clone(), "grep btime /proc/stat", ""); o.Stdout != fmt.Sprintf("btime %d\n", h.bootTime().Unix()) {
		t.Errorf("grep btime: %q", o.Stdout)
	}
}

// TestPfsCmdline: /proc/cmdline is a server install's (root on LVM, /boot its own partition) or an
// Azure image's, and PID 1's environment names the same kernel image.
func TestPfsCmdline(t *testing.T) {
	h := rootHost(t)
	if o := Run(h.Clone(), "cat /proc/cmdline", ""); o.Stdout != "BOOT_IMAGE=/vmlinuz-"+h.Release()+" root=/dev/mapper/ubuntu--vg-ubuntu--lv ro\n" {
		t.Errorf("on-prem cmdline: %q", o.Stdout)
	}
	a := azureHost(t)
	o := Run(a.Clone(), "cat /proc/cmdline; tr '\\0' '\\n' < /proc/1/environ | grep BOOT_IMAGE", "")
	img := "BOOT_IMAGE=/boot/vmlinuz-" + a.Release()
	if !strings.HasPrefix(o.Stdout, img+" root=PARTUUID=") || !strings.Contains(o.Stdout, " console=ttyS0 ") || !strings.HasSuffix(o.Stdout, "\n"+img+"\n") {
		t.Errorf("Azure cmdline and pid 1's BOOT_IMAGE: %q", o.Stdout)
	}
}

// TestPfsCPUInfo: each CPU's block has every field x86 prints, in order; the flags fit the model and
// bogomips is lscpu's.
func TestPfsCPUInfo(t *testing.T) {
	keys := []string{"processor", "vendor_id", "cpu family", "model", "model name", "stepping", "microcode", "cpu MHz", "cache size",
		"physical id", "siblings", "core id", "cpu cores", "apicid", "initial apicid", "fpu", "fpu_exception", "cpuid level", "wp",
		"flags", "bugs", "bogomips", "clflush size", "cache_alignment", "address sizes", "power management"}
	for _, c := range []struct {
		h        *Host
		has, not []string
	}{
		{rootHost(t), []string{"avx512_vnni", "avx512f"}, []string{"sha_ni", "avx512ifma", "gfni", "vmx", "la57"}},
		{azureHost(t), []string{"sha_ni", "avx512ifma", "avx512_vbmi2", "gfni", "vaes"}, []string{"vmx", "la57"}},
	} {
		o := Run(c.h.Clone(), "cat /proc/cpuinfo; lscpu | grep BogoMIPS", "")
		info, lscpu, _ := strings.Cut(o.Stdout, "BogoMIPS:")
		blocks := strings.Split(strings.TrimSuffix(info, "\n\n"), "\n\n")
		if len(blocks) != c.h.ncpu() || !strings.HasSuffix(info, "power management:\n\n") {
			t.Fatalf("%d blocks: %q", len(blocks), info)
		}
		for i, b := range blocks {
			var got []string
			fields := map[string]string{}
			for _, l := range strings.Split(b, "\n") {
				k, v, _ := strings.Cut(l, ":")
				got = append(got, strings.TrimSpace(k))
				fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
			if !slices.Equal(got, keys) {
				t.Errorf("cpu %d fields %q", i, got)
			}
			if fields["processor"] != strconv.Itoa(i) || fields["bogomips"] != strings.TrimSpace(lscpu) || fields["microcode"] != "0xffffffff" {
				t.Errorf("cpu %d: processor %q bogomips %q (lscpu %q) microcode %q", i, fields["processor"], fields["bogomips"], lscpu, fields["microcode"])
			}
			flags := strings.Fields(fields["flags"])
			for _, f := range c.has {
				if !slices.Contains(flags, f) {
					t.Errorf("cpu %d (%s) lacks %s", i, fields["model name"], f)
				}
			}
			for _, f := range c.not {
				if slices.Contains(flags, f) {
					t.Errorf("cpu %d (%s) has %s", i, fields["model name"], f)
				}
			}
		}
	}
}

// TestPfsMeminfo: /proc/meminfo has a 6.x kernel's lines on a 6.x kernel only, moves between reads 10 s
// apart, and agrees with free read at the same time.
func TestPfsMeminfo(t *testing.T) {
	keys := func(s string) []string {
		var k []string
		for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
			k = append(k, strings.TrimSpace(strings.SplitN(l, ":", 2)[0]))
		}
		return k
	}
	after := func(k []string, a, b string) bool {
		i := slices.Index(k, a)
		return i >= 0 && i+1 < len(k) && k[i+1] == b
	}
	six := keys(azureHost(t).meminfoAt(time.Now()))
	if !after(six, "SwapFree", "Zswap") || !after(six, "Zswap", "Zswapped") || !after(six, "Zswapped", "Dirty") ||
		!after(six, "PageTables", "SecPageTables") || !after(six, "FilePmdMapped", "Unaccepted") || !after(six, "Unaccepted", "HugePages_Total") {
		t.Errorf("6.8 layout: %q", six)
	}
	h := rootHost(t)
	five := keys(h.meminfoAt(time.Now()))
	for _, k := range []string{"Zswap", "Zswapped", "SecPageTables", "Unaccepted"} {
		if slices.Contains(five, k) {
			t.Errorf("5.15 has %s", k)
		}
	}
	if !after(five, "SwapFree", "Dirty") || len(five) != len(six)-4 {
		t.Errorf("5.15 layout: %q", five)
	}

	t0 := time.Unix(time.Now().Unix()/5*5, 0)
	if h.meminfoAt(t0) != h.meminfoAt(t0.Add(4*time.Second)) {
		t.Error("meminfo changes within one bucket")
	}
	for i := range 5 {
		a, b := t0.Add(time.Duration(i)*time.Minute), t0.Add(time.Duration(i)*time.Minute+10*time.Second)
		if h.meminfoAt(a) == h.meminfoAt(b) {
			t.Errorf("meminfo the same 10 s apart at %v", a)
		}
		base := h.memBase()
		for _, m := range []memInfo{h.memAt(a), h.memAt(b)} {
			if m.total != base.total || m.slab != base.slab || m.shared != base.shared || m.free <= 0 || m.avail > m.total || m.used() <= 0 {
				t.Errorf("memAt(%v) = %+v, base %+v", a, m, base)
			}
		}
	}

	field := func(s, k string) int64 {
		for _, l := range strings.Split(s, "\n") {
			if f := strings.Fields(l); len(f) > 1 && f[0] == k+":" {
				n, _ := strconv.ParseInt(f[1], 10, 64)
				return n
			}
		}
		return -1
	}
	var got, want []int64
	for range 3 { // a read can cross a bucket's edge between free and cat
		o := Run(h.Clone(), "free -k; cat /proc/meminfo", "")
		free, mi, _ := strings.Cut(o.Stdout, "MemTotal:")
		mi = "MemTotal:" + mi
		f := strings.Fields(strings.Split(free, "\n")[1])
		got = nil
		for _, s := range f[1:7] {
			n, _ := strconv.ParseInt(s, 10, 64)
			got = append(got, n)
		}
		tot, fr, bc := field(mi, "MemTotal"), field(mi, "MemFree"), field(mi, "Buffers")+field(mi, "Cached")+field(mi, "SReclaimable")
		want = []int64{tot, tot - fr - bc, fr, field(mi, "Shmem"), bc, field(mi, "MemAvailable")}
		if slices.Equal(got, want) {
			break
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("free -k %v, /proc/meminfo %v", got, want)
	}
}

// TestPfsProcFilesStat: the new kernel files read with size 0 and the modes procfs gives them.
func TestPfsProcFilesStat(t *testing.T) {
	h := rootHost(t)
	o := Run(h.Clone(), "stat -c '%a %s %n' /proc/meminfo /proc/stat /proc/cmdline /proc/sys/kernel/pid_max /proc/sys/kernel/ostype /proc/thread-self", "")
	want := "444 0 /proc/meminfo\n444 0 /proc/stat\n444 0 /proc/cmdline\n644 0 /proc/sys/kernel/pid_max\n444 0 /proc/sys/kernel/ostype\n777 0 /proc/thread-self\n"
	if o.Stdout != want {
		t.Errorf("stat: %q (%q), want %q", o.Stdout, o.Stderr, want)
	}
	want = fmt.Sprintf("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swap.img%31sfile\t\t%d\t\t0\t\t-2\n", "", h.mem().swap)
	if o := Run(h.Clone(), "cat /proc/swaps", ""); o.Stdout != want {
		t.Errorf("swaps: %q, want %q", o.Stdout, want)
	}
}
