package shell

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"labrea/internal/salt"
)

// The process table a jammy server has from boot: its kernel's threads and the cloud image's services.
// Taken from Ubuntu 22.04 VMs (5.15 GA and 6.8 HWE/azure kernels, 2 vCPUs); comm names are cut to 15
// characters as the kernel stores them.

// kthreads are the boot-time kernel threads in pid order; "+n" skips n pids, "*" is where each CPU
// after the first brings up its own group (perCPU).
var kthreads = map[bool][]string{
	false: {"kthreadd", "rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "+1", "kworker/0:0H-events_highpri", "+1", "mm_percpu_wq",
		"rcu_tasks_rude_", "rcu_tasks_trace", "ksoftirqd/0", "rcu_sched", "migration/0", "idle_inject/0", "+1", "cpuhp/0", "*", "kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd",
		"oom_reaper", "writeback", "kcompactd0", "ksmd", "khugepaged", "+46", "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq",
		"ata_sff", "md", "edac-poller", "devfreq_wq", "watchdogd", "+1", "kworker/0:1H-kblockd", "+1", "kswapd0", "ecryptfs-kthrea", "+1",
		"kthrotld", "+3", "acpi_thermal_pm", "+1", "scsi_eh_0", "scsi_tmf_0", "scsi_eh_1", "scsi_tmf_1", "+1", "vfio-irqfd-clea", "+1",
		"mld", "ipv6_addrconf", "+9", "kstrp", "+2", "zswap-shrink", "kworker/u5:0", "+4", "charger_manager", "+40", "kworker/1:1H-kblockd"},
	true: {"kthreadd", "pool_workqueue_", "kworker/R-rcu_g", "kworker/R-rcu_p", "kworker/R-slub_", "kworker/R-netns", "+1",
		"kworker/0:0H-events_highpri", "+1", "kworker/R-mm_pe", "rcu_tasks_kthre", "rcu_tasks_rude_", "rcu_tasks_trace", "ksoftirqd/0",
		"rcu_preempt", "migration/0", "idle_inject/0", "+1", "cpuhp/0", "*", "kdevtmpfs", "kworker/R-inet_", "kauditd", "khungtaskd", "oom_reaper", "kworker/R-write",
		"kcompactd0", "ksmd", "khugepaged", "kworker/R-kinte", "kworker/R-kbloc", "kworker/R-blkcg", "irq/9-acpi", "kworker/R-tpm_d",
		"kworker/R-ata_s", "kworker/R-md", "kworker/R-md_bi", "kworker/R-edac-", "kworker/R-devfr", "watchdogd", "+1",
		"kworker/0:1H-kblockd", "kswapd0", "ecryptfs-kthrea", "kworker/R-kthro", "+2", "kworker/R-acpi_", "+3", "kworker/R-mld",
		"kworker/R-ipv6_", "+5", "kworker/R-kstrp", "+2", "kworker/u5:0", "+4", "kworker/R-crypt", "kworker/R-charg", "+28",
		"kworker/1:1H-kblockd"},
}

var perCPU = []string{"cpuhp/%d", "idle_inject/%d", "migration/%d", "ksoftirqd/%d", "+1", "kworker/%d:0H-events_highpri"}

// hvThreads are a Hyper-V guest's threads after the generic set: VMBus's work queues, the storvsc
// hosts' error handlers, the balloon driver, the root file system's journal and multipath's queues.
// Azure's root is sda1; a server install's is LVM's dm-0 (its kdmflush queue first), with /boot on
// sda2 mounted later. A work queue's rescuer takes the queue's name, after "kworker/R-" on 6.x, cut
// to the kernel's 15 characters.
func hvThreads(six, azure bool) []string {
	wq := func(name string) string {
		if six {
			name = "kworker/R-" + name
		}
		return name[:min(len(name), 15)]
	}
	out := []string{wq("hv_vmbus_con"), wq("hv_pri_chan"), wq("hv_sub_chan"), "+1"}
	if six { // later kernels add a queue for rescinded channels
		out = []string{wq("hv_vmbus_con"), wq("hv_vmbus_rescind"), wq("hv_pri_chan"), wq("hv_sub_chan")}
	}
	out = append(out, "scsi_eh_2", wq("scsi_tmf_2"), "scsi_eh_3", wq("scsi_tmf_3"), "+3", "hv_balloon")
	mpath := []string{"+30", wq("kaluad"), wq("kmpath_rdacd"), wq("kmpathd"), wq("kmpath_handlerd")}
	if azure {
		out = append(out, "+12", "jbd2/sda1-8", wq("ext4-rsv-conversion"))
		return append(out, mpath...)
	}
	out = append(out, "+11", wq("kdmflush"), "jbd2/dm-0-8", wq("ext4-rsv-conversion"))
	return append(append(out, mpath...), "+2", "jbd2/sda2-8", wq("ext4-rsv-conversion"))
}

// stockServices are the image's daemons by boot pid, before the per-machine offset; 0 pid: not on this
// kind of host. Every host is a Hyper-V guest, on-prem or on Azure, so each runs the KVP daemon.
func stockServices(s salt.S, azure, chrony bool) []Proc {
	az, ch, ts := 0, 0, 1
	if azure {
		az = 1
	}
	if chrony {
		ch, ts = 1, 0
	}
	ps := []Proc{
		{1, 0, "root", "/sbin/init"}, {389, 1, "root", "/lib/systemd/systemd-journald"}, {414, 1, "root", "/sbin/multipathd -d -s"},
		{431, 1, "root", "/lib/systemd/systemd-udevd"}, {602, 1, "systemd-network", "/lib/systemd/systemd-networkd"},
		{604, 1, "systemd-resolve", "/lib/systemd/systemd-resolved"}, {611 * ts, 1, "systemd-timesync", "/lib/systemd/systemd-timesyncd"},
		{611 * ch, 1, "_chrony", "/usr/sbin/chronyd -F 1"}, {612 * ch, 611, "_chrony", "/usr/sbin/chronyd -F 1"},
		{663, 1, "root", "/usr/sbin/hv_kvp_daemon -n"}, {688, 1, "root", "/usr/sbin/cron -f -P"},
		{689, 1, "messagebus", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"},
		{690, 1, "root", "/usr/sbin/irqbalance --foreground"}, {691, 1, "root", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers"},
		{692, 1, "root", "/usr/libexec/polkitd --no-debug"}, {694, 1, "syslog", "/usr/sbin/rsyslogd -n -iNONE"},
		{696, 1, "root", "/usr/lib/snapd/snapd"}, {698, 1, "root", "/lib/systemd/systemd-logind"},
		{700, 1, "root", "/usr/libexec/udisks2/udisksd"}, {712 * az, 1, "root", "/usr/bin/python3 -u /usr/sbin/waagent -daemon"},
		{729 * az, 1, "root", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 ttyS0 vt220"},
		{731, 1, "root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux"},
		{735, 1, "root", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal"},
		{744, 1, "root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"},
		// the daemon's extension handler, at the agent version the fleet auto-updated to
		{1034 * az, 712, "root", "python3 -u bin/WALinuxAgent-" + []string{"2.10.0.8", "2.11.1.4", "2.11.1.12"}[s.Key("waagent")[0]%3] + "-py3.8.egg -run-exthandlers"},
	}
	out := ps[:0]
	for _, p := range ps {
		if p.PID != 0 {
			out = append(out, p)
		}
	}
	return out
}

// daemonSizes are the sizes of the image's daemon programs (Ubuntu 22.04, amd64), by the path
// /proc/PID/exe shows for them.
var daemonSizes = map[string]int64{
	"/usr/lib/systemd/systemd-journald": 162904, "/usr/lib/systemd/systemd-logind": 268568, "/usr/lib/systemd/systemd-networkd": 1352872,
	"/usr/lib/systemd/systemd-resolved": 547032, "/usr/lib/systemd/systemd-timesyncd": 55472, "/usr/bin/udevadm": 813048,
	"/usr/sbin/multipathd": 146344, "/usr/sbin/hv_kvp_daemon": 31064, "/usr/sbin/irqbalance": 64256, "/usr/libexec/polkitd": 117136,
	"/usr/sbin/rsyslogd": 724560, "/usr/lib/snapd/snapd": 29704376, "/usr/libexec/udisks2/udisksd": 471224,
	"/usr/bin/dbus-daemon": 249032, "/usr/sbin/chronyd": 342808,
}

// daemonFiles gives every process's program a file, so that /proc/PID/exe points at one: a stock
// daemon's at its package's size, any other at a size made from its path. systemd-udevd is a link
// to udevadm, as systemd 249 installs it.
func (h *Host) daemonFiles() {
	if h.kindOf("/usr/lib/systemd/systemd-udevd") == none {
		h.Links["/usr/lib/systemd/systemd-udevd"] = "../../bin/udevadm"
	}
	for _, p := range h.Procs {
		if strings.HasPrefix(p.Cmd, "[") || strings.HasPrefix(p.Cmd, "postgres: ") { // a kernel thread has no program; a backend's is its postmaster's
			continue
		}
		f := h.procExe(p)
		if !strings.HasPrefix(f, "/") || isProcPath(f) || strings.ContainsAny(path.Base(f), ":()[] ") || h.kindOf(f) != none {
			continue
		}
		n, ok := daemonSizes[f]
		if !ok {
			s := fnv.New32a()
			s.Write([]byte(f))
			n = 65536 + int64(s.Sum32()%(2<<20))
		}
		h.tool(f, n)
	}
}

// stockThreads lays out the kernel threads a host with cpus CPUs starts at boot.
func (h *Host) stockThreads(cpus int) []Proc {
	six := strings.HasPrefix(h.Kernel, "6.")
	names := append(append([]string(nil), kthreads[six]...), hvThreads(six, h.azure())...)
	var out []Proc
	pid := 2
	add := func(n string) {
		ppid := 2
		if n == "kthreadd" {
			ppid = 0
		}
		out = append(out, Proc{pid, ppid, "root", "[" + n + "]"})
		pid++
	}
	var walk func([]string, int)
	walk = func(ns []string, cpu int) {
		for _, n := range ns {
			var skip int
			switch _, err := fmt.Sscanf(n, "+%d", &skip); {
			case err == nil:
				pid += skip
			case n == "*":
				for c := 1; c < cpus; c++ {
					walk(perCPU, c)
				}
			case strings.Contains(n, "%d"):
				add(fmt.Sprintf(n, cpu))
			default:
				add(n)
			}
		}
	}
	walk(names, 0)
	return out
}

// procTable is the process table now: the host's processes and the kernel workers started lately,
// the newest a minute or so ago.
func (h *Host) procTable() []Proc {
	cpus, now := 2, time.Now()
	out := slices.Clone(h.Procs)
	for k, w := range []string{"kworker/%d:2-events", "kworker/u%d:1-events_unbound", "kworker/%d:1-events", "kworker/u%d:0-flush-8:0", "kworker/%d:0-mm_percpu_wq", "kworker/u%d:2-events_power_efficient"} {
		span := min(6*time.Hour, max(time.Minute, h.up()-time.Minute)) // started since boot, never before it
		ago := 40*time.Second + time.Duration(h.mixed(fmt.Sprint("kworker", k))%uint64(span/time.Second))*time.Second
		cpu := int(h.mixed(fmt.Sprint("kworker-cpu", k)) % uint64(cpus))
		if strings.Contains(w, "u%d") {
			cpu = 2 * cpus
		}
		out = append(out, Proc{h.pidAt(now.Add(-ago)) - 1, 2, "root", "[" + fmt.Sprintf(w, cpu) + "]"})
	}
	out = append(out, h.poolBackends(now)...)
	used := map[int]bool{}
	for i := range out { // two started in the same tick: the kernel gave the later one the next pid
		for used[out[i].PID] {
			out[i].PID++
		}
		used[out[i].PID] = true
	}
	slices.SortFunc(out, func(a, b Proc) int { return a.PID - b.PID })
	return out
}

// poolBackends are a PostgreSQL server's backends for its clients' connection pools: each peer
// pg_hba.conf lets in over the network keeps a few connections open, replaced now and then (an
// app restart, a pool prune), so each started a while ago and sits idle between queries.
func (h *Host) poolBackends(now time.Time) []Proc {
	var server Proc
	prefix := ""
	for _, p := range h.Procs {
		if p.PPID == 1 && strings.Contains(p.Cmd, "/bin/postgres -D") {
			server = p
		}
		if pre, _, ok := strings.Cut(p.Cmd, "checkpointer"); ok && strings.HasPrefix(p.Cmd, "postgres: ") {
			prefix = pre
		}
	}
	if server.PID == 0 || prefix == "" {
		return nil
	}
	var out []Proc
	for f, c := range h.Files {
		if !strings.HasSuffix(f, "/pg_hba.conf") {
			continue
		}
		for _, l := range strings.Split(c, "\n") {
			x := strings.Fields(l)
			if len(x) < 5 || x[0] != "host" && x[0] != "hostssl" || strings.HasPrefix(x[1], "#") || x[1] == "all" || x[2] == "all" || x[1] == "replication" {
				continue
			}
			pre, err := netip.ParsePrefix(x[3])
			if err != nil {
				continue
			}
			for name, ip := range h.Peers {
				a, err := netip.ParseAddr(ip)
				if err != nil || !pre.Contains(a) {
					continue
				}
				for k := range 1 + h.mixed("pool:"+name)%3 {
					key := fmt.Sprint("pool:", name, k)
					life := time.Duration(1200+h.mixed(key)%36000) * time.Second // how long a pooled connection lasts here
					start := now.Add(-time.Duration(now.Add(time.Duration(h.mixed(key+"ph")%uint64(life))).UnixNano() % int64(life)))
					if start.Before(h.bootTime()) {
						continue
					}
					out = append(out, Proc{h.pidAt(start), server.PID, "postgres",
						fmt.Sprintf("%s%s %s %s(%d) idle", prefix, x[2], x[1], ip, 32768+h.mixed(key+fmt.Sprint(start.Unix()))%28232)})
				}
			}
		}
	}
	return out
}

// startOf is when the pid clock reached pid.
func (h *Host) startOf(pid int) time.Time {
	lo, hi := h.bootTime(), time.Now()
	for hi.Sub(lo) > time.Second {
		mid := lo.Add(hi.Sub(lo) / 2)
		if h.pidAt(mid) > pid {
			hi = mid
		} else {
			lo = mid
		}
	}
	return lo.UTC()
}

// procStat is the STAT column ps prints for p.
func procStat(p Proc) string {
	c := p.Cmd
	switch {
	case strings.HasPrefix(c, "[kworker/R-") || strings.HasPrefix(c, "[kworker/") && strings.Contains(c, "H-") || c == "[kworker/u5:0]":
		return "I<"
	case strings.HasPrefix(c, "[kworker/") || c == "[rcu_sched]" || c == "[rcu_preempt]" || strings.HasPrefix(c, "[rcu_tasks"):
		return "I"
	case c == "[ksmd]" || c == "[khugepaged]":
		return "SN"
	case strings.HasPrefix(c, "["):
		if k := strings.TrimSuffix(c[1:], "]"); strings.Contains("rcu_gp rcu_par_gp slub_flushwq netns mm_percpu_wq inet_frag_wq writeback kintegrityd kblockd blkcg_punt_bio tpm_dev_wq ata_sff md edac-poller devfreq_wq kthrotld acpi_thermal_pm mld ipv6_addrconf kstrp zswap-shrink charger_manager ext4-rsv-conver kaluad kmpath_rdacd kmpathd kmpath_handlerd kdmflush hv_vmbus_con hv_pri_chan hv_sub_chan scsi_tmf_0 scsi_tmf_1 scsi_tmf_2 scsi_tmf_3 vfio-irqfd-clea", k) {
			return "I<"
		}
		return "S"
	case strings.Contains(c, "systemd-journald"):
		return "S<s"
	case strings.Contains(c, "multipathd"):
		return "SLsl"
	case strings.Contains(c, "WALinuxAgent"):
		return "Sl"
	case strings.HasPrefix(c, "/sbin/agetty"):
		return "Ss+"
	case strings.Contains(c, "polkitd") || strings.Contains(c, "rsyslogd") || strings.Contains(c, "snapd") || strings.Contains(c, "udisksd") ||
		strings.Contains(c, "unattended-upgrade") || strings.Contains(c, "irqbalance") || strings.Contains(c, "timesyncd") ||
		strings.Contains(c, "waagent") || strings.Contains(c, "containerd") || strings.Contains(c, "dockerd") ||
		strings.Contains(c, "k3s") || strings.Contains(c, "node_exporter") || strings.Contains(c, "gitea"):
		return "Ssl"
	case strings.HasPrefix(c, "postgres: ") || strings.Contains(c, "-bash") || strings.HasSuffix(c, "[priv]") || c == "/sbin/init" ||
		strings.Contains(c, "systemd") || strings.HasPrefix(c, "sshd: /usr/sbin") || strings.Contains(c, "cron") || strings.Contains(c, "dbus") ||
		strings.Contains(c, "/postgres ") || strings.HasPrefix(c, "/usr/bin/python3 /usr/bin/networkd") || strings.Contains(c, "hv_kvp"):
		return "Ss"
	}
	return "S"
}

// shapes are a stock program's size (VSZ and RSS in KiB) and the CPU seconds it gathers per hour
// up, as jammy machines show them; matched by the start of the command (kernel threads by name).
var shapes = []struct {
	cmd      string
	vsz, rss int
	rate     float64
}{
	{"/sbin/init", 167800, 12900, 0.12}, {"/lib/systemd/systemd-journald", 64200, 26800, 0.09}, {"/sbin/multipathd", 280200, 27100, 0.06},
	{"/lib/systemd/systemd-udevd", 25700, 6400, 0.02},
	{"/lib/systemd/systemd-networkd", 16400, 7900, 0.02}, {"/lib/systemd/systemd-resolved", 25500, 12900, 0.05},
	{"/lib/systemd/systemd-timesyncd", 89400, 6600, 0.01}, {"/usr/sbin/chronyd", 18900, 3500, 0.006}, {"/usr/sbin/hv_kvp_daemon", 6600, 1500, 0.01}, {"/usr/sbin/cron", 6900, 2800, 0.012},
	{"@dbus-daemon", 8800, 4900, 0.02}, {"/usr/sbin/irqbalance", 82700, 3900, 0.05}, {"/usr/bin/python3 /usr/bin/networkd-dispatcher", 32700, 19400, 0.001},
	{"/usr/libexec/polkitd", 234500, 7300, 0.003}, {"/usr/sbin/rsyslogd", 222400, 5900, 0.03}, {"/usr/lib/snapd/snapd", 1574200, 29800, 0.15},
	{"/lib/systemd/systemd-logind", 15100, 7600, 0.015}, {"/usr/libexec/udisks2/udisksd", 392600, 13100, 0.015},
	{"/usr/bin/python3 -u /usr/sbin/waagent", 44800, 22600, 0.02}, {"python3 -u bin/WALinuxAgent", 1239400, 46300, 2.0}, {"/sbin/agetty", 6200, 1100, 0},
	{"/usr/bin/python3 /usr/share/unattended-upgrades", 109700, 21600, 0.0005}, {"sshd: /usr/sbin/sshd", 15400, 9000, 0.008},
	{"sshd: ", 17300, 10700, 0}, {"ps ", 10500, 3500, 0}, {"/lib/systemd/systemd --user", 17100, 9700, 0}, {"(sd-pam)", 169100, 5000, 0}, {"-bash", 9000, 5500, 0},
	{"[rcu_sched]", 0, 0, 0.18}, {"[rcu_preempt]", 0, 0, 0.21}, {"[ksoftirqd/", 0, 0, 0.04}, {"[migration/", 0, 0, 0.004},
	{"[kcompactd0]", 0, 0, 0.006}, {"[jbd2/", 0, 0, 0.02}, {"[kswapd0]", 0, 0, 0.002}, {"[khungtaskd]", 0, 0, 0.001},
	{"[hv_balloon]", 0, 0, 0.008}, {"[kworker/0:1H", 0, 0, 0.004}, {"[kworker/1:1H", 0, 0, 0.004},
	{"[", 0, 0, 0},
}

func shapeOf(cmd string) (vsz, rss int, rate float64, ok bool) {
	for _, s := range shapes {
		if strings.HasPrefix(cmd, s.cmd) {
			return s.vsz, s.rss, s.rate, true
		}
	}
	return 0, 0, 0, false
}

// procTime is p's cumulative CPU as ps aux's TIME (M:SS): stock programs at their own rate, others
// (the persona's services) at one drawn per host; newly started processes have run too little to show.
func (h *Host) procTime(p Proc) string {
	jitter := 0.6 + float64(h.hash(fmt.Sprint("cpu-rate", p.Cmd))%800)/1000
	rate, hours := 0.0, h.up().Hours()
	if _, _, r, ok := shapeOf(p.Cmd); ok {
		rate = r * jitter
	} else {
		rate = 0.05 * jitter
	}
	if p.PID > h.pidAt(h.bootTime().Add(time.Hour)) { // started since: a dump, a backend, the session
		rate = 0
	}
	s := int(hours * rate)
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}
