package shell

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/salt"
)

// TestPf2DaemonPrograms: every process but a kernel thread has its program in the file system, where
// /proc/PID/exe points: the image's daemons at their packages' sizes on an on-prem VM, an Azure VM and
// one with chrony, and a world's own service at a size made from its path.
func TestPf2DaemonPrograms(t *testing.T) {
	defer salt.Set(nil)
	own := []Proc{{PID: 1301, PPID: 1, User: "root", Cmd: "/opt/acme/bin/acme-agentd --serve"},
		{PID: 1302, PPID: 1301, User: "root", Cmd: "/opt/acme/bin/acme-agentd: worker #1"}} // a title: no file named for it
	hosts := []*Host{rootHost(t), azureHost(t)}
	for i := 0; i < 16 && len(hosts) < 3; i++ {
		salt.Set([]byte("pf2-chrony-" + strconv.Itoa(i)))
		h := &Host{Hostname: "pf2-ntp", Addr: "10.1.0.5", Kernel: "6.8.0-1021-azure", Procs: slices.Clone(own)}
		if err := h.Fill(); err != nil {
			t.Fatal(err)
		}
		if h.chrony() {
			h.User, h.Cwd = "root", "/root"
			hosts = append(hosts, h)
		}
	}
	if len(hosts) < 3 {
		t.Fatal("no seed gave the host chrony")
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		for _, p := range h.Procs {
			if strings.HasPrefix(p.Cmd, "[") || strings.Contains(strings.Fields(p.Cmd)[0], ":") { // procExe keeps a title's colon
				continue
			}
			pid := strconv.Itoa(p.PID)
			exe := strings.TrimSuffix(Run(h.Clone(), "readlink /proc/"+pid+"/exe", "").Stdout, "\n")
			o := Run(h.Clone(), "stat -c '%F %a %s' "+exe, "")
			f := strings.Fields(o.Stdout)
			if len(f) != 4 || f[0]+" "+f[1] != "regular file" || f[2] != "755" {
				t.Errorf("%s: pid %s (%s): exe %q: %q %q", h.Hostname, pid, p.Cmd, exe, o.Stdout, o.Stderr)
				continue
			}
			seen[exe] = true
			if n, ok := daemonSizes[exe]; ok && f[3] != strconv.FormatInt(n, 10) {
				t.Errorf("%s: %s is %s bytes, want %d", h.Hostname, exe, f[3], n)
			}
			if n, _ := strconv.Atoi(f[3]); exe == "/opt/acme/bin/acme-agentd" && (n < 65536 || n >= 65536+2<<20) {
				t.Errorf("%s: %s is %d bytes", h.Hostname, exe, n)
			}
		}
	}
	for _, exe := range []string{"/usr/sbin/hv_kvp_daemon", "/usr/sbin/rsyslogd", "/usr/sbin/irqbalance", "/usr/libexec/polkitd",
		"/usr/sbin/multipathd", "/usr/lib/systemd/systemd-logind", "/usr/lib/systemd/systemd-journald", "/usr/bin/udevadm",
		"/usr/lib/systemd/systemd-timesyncd", "/usr/sbin/chronyd", "/usr/bin/dbus-daemon", "/usr/lib/snapd/snapd", "/opt/acme/bin/acme-agentd"} {
		if !seen[exe] {
			t.Errorf("no process runs %s", exe)
		}
	}
	if o := Run(hosts[2].Clone(), "ls /opt/acme/bin; readlink /lib/systemd/systemd-udevd", ""); o.Stdout != "acme-agentd\n../../bin/udevadm\n" {
		t.Errorf("ls /opt/acme/bin; readlink systemd-udevd: %q", o.Stdout)
	}
}
