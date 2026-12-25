package shell

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// unit is a systemd service: one of the host's processes that init started.
type unit struct {
	name, desc, prog string
	p                Proc
}

// unitNames names the services Ubuntu runs under the programs that are theirs.
var unitNames = map[string][2]string{
	"systemd-journald": {"systemd-journald", "Journal Service"}, "systemd-udevd": {"systemd-udevd", "Rule-based Manager for Device Events and Files"},
	"systemd-networkd": {"systemd-networkd", "Network Configuration"}, "systemd-resolved": {"systemd-resolved", "Network Name Resolution"},
	"systemd-timesyncd": {"systemd-timesyncd", "Network Time Synchronization"}, "chronyd": {"chrony", "chrony, an NTP client/server"}, "cron": {"cron", "Regular background program processing daemon"},
	"dbus-daemon": {"dbus", "D-Bus System Message Bus"}, "rsyslogd": {"rsyslog", "System Logging Service"},
	"systemd-logind": {"systemd-logind", "User Login Management"}, "agetty": {"getty@tty1", "Getty on tty1"},
	"sshd": {"ssh", "OpenBSD Secure Shell server"}, "gitea": {"gitea", "Gitea (Git with a cup of tea)"},
	"rsync": {"rsync", "fast remote file copy program daemon"}, "nginx": {"nginx", "A high performance web server and a reverse proxy server"},
	"dockerd": {"docker", "Docker Application Container Engine"}, "containerd": {"containerd", "containerd container runtime"},
	"kubelet": {"kubelet", "kubelet: The Kubernetes Node Agent"}, "redis-server": {"redis-server", "Advanced key-value store"},
	"multipathd": {"multipathd", "Device-Mapper Multipath Device Controller"}, "irqbalance": {"irqbalance", "irqbalance daemon"},
	"networkd-dispatcher": {"networkd-dispatcher", "Dispatcher daemon for systemd-networkd"}, "polkitd": {"polkit", "Authorization Manager"},
	"unattended-upgrade-shutdown": {"unattended-upgrades", "Unattended Upgrades Shutdown"}, "snapd": {"snapd", "Snap Daemon"},
	"udisksd": {"udisks2", "Disk Manager"}, "waagent": {"walinuxagent", "Azure Linux Agent"},
	"hv_kvp_daemon": {"hv-kvp-daemon", "Hyper-V KVP Protocol Daemon"}, "vmtoolsd": {"open-vm-tools", "Service for virtual machines hosted on VMware"},
	"VGAuthService": {"vgauth", "Authentication service for virtual machines hosted on VMware"},
	"prometheus":    {"prometheus", "Monitoring system and time series database"}, "prometheus-node-exporter": {"prometheus-node-exporter", "Prometheus exporter for machine metrics"},
	"prometheus-blackbox-exporter": {"prometheus-blackbox-exporter", "Blackbox exporter for Prometheus"}, "grafana": {"grafana-server", "Grafana instance"}, "zabbix_agentd": {"zabbix-agent", "Zabbix Agent"}, "snmpd": {"snmpd", "Simple Network Management Protocol (SNMP) Daemon."},
}

// stockUnits are the units a stock Ubuntu 22.04 server has besides its services: name, state,
// vendor preset, description; a timer also names the hours between its runs.
var stockUnits = []struct {
	name, state, preset, desc string
	every                     int
}{
	{"apt-daily-upgrade.timer", "enabled", "enabled", "Daily apt upgrade and clean activities", 24},
	{"apt-daily.timer", "enabled", "enabled", "Daily apt download activities", 12},
	{"dbus.socket", "static", "-", "D-Bus System Message Bus Socket", 0},
	{"dpkg-db-backup.timer", "enabled", "enabled", "Daily dpkg database backup timer", 24},
	{"e2scrub_all.timer", "enabled", "enabled", "Periodic ext4 Online Metadata Check for All Filesystems", 168},
	{"fstrim.timer", "enabled", "enabled", "Discard unused blocks once a week", 168},
	{"logrotate.timer", "enabled", "enabled", "Daily rotation of log files", 24},
	{"man-db.timer", "enabled", "enabled", "Daily man-db regeneration", 24},
	{"motd-news.timer", "enabled", "enabled", "Message of the Day", 12},
	{"multi-user.target", "static", "-", "Multi-User System", 0},
	{"ssh.socket", "disabled", "enabled", "OpenBSD Secure Shell server socket", 0},
	{"systemd-journald.socket", "static", "-", "Journal Socket", 0},
	{"systemd-tmpfiles-clean.timer", "static", "-", "Daily Cleanup of Temporary Directories", 24},
	{"ua-timer.timer", "enabled", "enabled", "Ubuntu Advantage Timer for running repeated jobs", 6},
	{"uuidd.socket", "enabled", "enabled", "UUID daemon activation socket", 0},
}

// timerTimes are a timer's last and next runs: steady per host, spread over its period.
func (h *Host) timerTimes(name string, every int) (last, next time.Time) {
	period := time.Duration(every) * time.Hour
	off := time.Duration(h.hash("timer:"+name)%uint64(period/time.Second)) * time.Second
	now := time.Now().UTC()
	last = now.Truncate(period).Add(off - period)
	for last.Add(period).Before(now) {
		last = last.Add(period)
	}
	return last, last.Add(period)
}

// units are the host's services, from the processes whose parent is init.
func (h *Host) units() []unit {
	var out []unit
	for _, p := range h.Procs {
		if p.PPID != 1 {
			continue
		}
		// "nginx: master process ...", "php-fpm: master process (...)": the title a daemon sets itself
		prog := strings.TrimSuffix(path.Base(strings.Fields(strings.TrimPrefix(strings.TrimPrefix(p.Cmd, "@"), "sshd: ") + " x")[0]), ":")
		if f := strings.Fields(p.Cmd); prog == "python3" { // the script it runs
			for _, a := range f[1:] {
				if !strings.HasPrefix(a, "-") {
					prog = path.Base(a)
					break
				}
			}
		}
		n, ok := unitNames[prog]
		switch {
		case prog == "agetty" && strings.Contains(p.Cmd, "ttyS0"):
			n = [2]string{"serial-getty@ttyS0", "Serial Getty on ttyS0"}
		case prog == "php-fpm" && strings.Contains(p.Cmd, "/etc/php/"): // (/etc/php/8.3/fpm/php-fpm.conf)
			v, _, _ := strings.Cut(p.Cmd[strings.Index(p.Cmd, "/etc/php/")+9:], "/")
			n, prog = [2]string{"php" + v + "-fpm", "The PHP " + v + " FastCGI Process Manager"}, "php-fpm"+v // its binary's name
		case prog == "postgres": // postgres -D /var/lib/postgresql/16/main
			v := "16"
			if f := strings.Split(p.Cmd, "/"); len(f) > 4 {
				v = f[4]
			}
			n = [2]string{"postgresql@" + v + "-main", "PostgreSQL Cluster " + v + "-main"}
		case !ok:
			n = [2]string{prog, prog}
		}
		out = append(out, unit{n[0] + ".service", n[1], prog, p})
	}
	slices.SortFunc(out, func(a, b unit) int { return strings.Compare(a.name, b.name) })
	return out
}

// cmdSystemctl answers list-units, status, is-active and is-enabled from the host's services; as the
// non-root user every session is, changes need authentication it cannot give.
func cmdSystemctl(c *call) int {
	var verb string
	var names []string
	for _, a := range c.args[1:] {
		switch {
		case strings.HasPrefix(a, "-"): // --no-pager, --type=service, --all, -l: the listing is the same
		case verb == "":
			verb = a
		default:
			names = append(names, a)
		}
	}
	us := c.h.units()
	find := func(n string) *unit {
		if i := strings.LastIndex(n, "."); i < 0 || !slices.Contains([]string{"service", "socket", "timer", "target", "mount", "path"}, n[i+1:]) {
			n += ".service" // php8.3-fpm too
		}
		for i := range us {
			if us[i].name == n {
				return &us[i]
			}
		}
		return nil
	}
	stock := func(n string) int {
		return slices.IndexFunc(stockUnits, func(u struct {
			name, state, preset, desc string
			every                     int
		}) bool {
			return u.name == n
		})
	}
	left := func(d time.Duration) string {
		if d < 0 {
			d = -d
		}
		switch {
		case d >= 24*time.Hour:
			days := int(d.Hours()) / 24
			return fmt.Sprintf("%d %s %dh", days, map[bool]string{true: "day", false: "days"}[days == 1], int(d.Hours())%24)
		case d >= time.Hour:
			return fmt.Sprintf("%dh %dmin", int(d.Hours()), int(d.Minutes())%60)
		}
		return fmt.Sprintf("%dmin", int(d.Minutes()))
	}
	switch verb {
	case "list-unit-files":
		type row struct{ name, state, preset string }
		var rows []row
		for _, u := range us {
			rows = append(rows, row{u.name, "enabled", "enabled"})
		}
		for _, u := range stockUnits {
			rows = append(rows, row{u.name, u.state, u.preset})
		}
		slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.name, b.name) })
		w := len("UNIT FILE")
		for _, r := range rows {
			w = max(w, len(r.name))
		}
		fmt.Fprintf(&c.out, "%-*s STATE    VENDOR PRESET\n", w, "UNIT FILE")
		for _, r := range rows {
			fmt.Fprintf(&c.out, "%-*s %-8s %s\n", w, r.name, r.state, r.preset)
		}
		fmt.Fprintf(&c.out, "\n%d unit files listed.\n", len(rows))
		return 0
	case "list-timers":
		type row struct {
			next, last time.Time
			name       string
		}
		var rows []row
		for _, u := range stockUnits {
			if u.every > 0 {
				l, n := c.h.timerTimes(u.name, u.every)
				rows = append(rows, row{n, l, u.name})
			}
		}
		slices.SortFunc(rows, func(a, b row) int { return a.next.Compare(b.next) })
		now := time.Now().UTC()
		const tf = "Mon 2006-01-02 15:04:05 MST"
		fmt.Fprintf(&c.out, "%-28s %-14s %-28s %-14s %-29s %s\n", "NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES")
		for _, r := range rows {
			fmt.Fprintf(&c.out, "%-28s %-14s %-28s %-14s %-29s %s\n", r.next.Format(tf), left(r.next.Sub(now))+" left", r.last.Format(tf), left(now.Sub(r.last))+" ago", r.name, strings.TrimSuffix(r.name, ".timer")+".service")
		}
		fmt.Fprintf(&c.out, "\n%d timers listed.\nPass --all to see loaded but inactive timers, too.\n", len(rows))
		return 0
	case "", "list-units":
		w := len("UNIT")
		for _, u := range us {
			w = max(w, len(u.name))
		}
		fmt.Fprintf(&c.out, "  %-*s LOAD   ACTIVE SUB     DESCRIPTION\n", w, "UNIT")
		for _, u := range us {
			fmt.Fprintf(&c.out, "  %-*s loaded active running %s\n", w, u.name, u.desc)
		}
		fmt.Fprintf(&c.out, "\nLOAD   = Reflects whether the unit definition was properly loaded.\nACTIVE = The high-level unit activation state, i.e. generalization of SUB.\nSUB    = The low-level unit activation state, values depend on unit type.\n%d loaded units listed. Pass --all to see loaded but inactive units, too.\nTo show all installed unit files use 'systemctl list-unit-files'.\n", len(us))
		return 0
	case "is-active", "is-enabled":
		code := 0
		for _, n := range names {
			if i := stock(n); i >= 0 {
				st := stockUnits[i]
				switch {
				case verb == "is-enabled":
					c.out.WriteString(st.state + "\n")
				case st.state == "disabled":
					c.out.WriteString("inactive\n")
					code = 3
				default:
					c.out.WriteString("active\n")
				}
				continue
			}
			switch u := find(n); {
			case u != nil && verb == "is-active":
				c.out.WriteString("active\n")
			case u != nil:
				c.out.WriteString("enabled\n")
			case verb == "is-active":
				c.out.WriteString("inactive\n")
				code = 3
			default:
				fmt.Fprintf(&c.err, "Failed to get unit file state for %s: No such file or directory\n", strings.TrimSuffix(n, ".service")+".service")
				code = 1
			}
		}
		return code
	case "status":
		code := 0
		for i, n := range names {
			if j := stock(n); j >= 0 && stockUnits[j].every > 0 {
				st := stockUnits[j]
				_, nx := c.h.timerTimes(st.name, st.every)
				if i > 0 {
					c.out.WriteString("\n")
				}
				boot := c.h.bootTime()
				fmt.Fprintf(&c.out, "● %s - %s\n     Loaded: loaded (/lib/systemd/system/%s; %s; vendor preset: %s)\n     Active: active (waiting) since %s; %s ago\n    Trigger: %s; %s left\n   Triggers: ● %s\n",
					st.name, st.desc, st.name, st.state, st.preset, boot.Add(9*time.Second).UTC().Format("Mon 2006-01-02 15:04:05 MST"), left(time.Since(boot)),
					nx.Format("Mon 2006-01-02 15:04:05 MST"), left(time.Until(nx)), strings.TrimSuffix(st.name, ".timer")+".service")
				continue
			}
			u := find(n)
			if u == nil {
				fmt.Fprintf(&c.err, "Unit %s could not be found.\n", strings.TrimSuffix(n, ".service")+".service")
				code = 4
				continue
			}
			if i > 0 {
				c.out.WriteString("\n")
			}
			boot := c.h.bootTime()
			since := time.Since(boot)
			ago := fmt.Sprintf("%d days ago", int(since.Hours())/24)
			if since < 48*time.Hour {
				ago = fmt.Sprintf("%dh ago", int(since.Hours()))
			}
			// No journal lines, as for a user outside systemd-journal; memory and CPU are fixed per pid
			fmt.Fprintf(&c.out, "● %s - %s\n     Loaded: loaded (/lib/systemd/system/%s; enabled; vendor preset: enabled)\n     Active: active (running) since %s; %s\n   Main PID: %d (%s)\n      Tasks: 1 (limit: 4558)\n     Memory: %.1fM\n        CPU: %.3fs\n     CGroup: /system.slice/%s\n             └─%d %s\n",
				u.name, u.desc, u.name, boot.Add(9*time.Second).UTC().Format("Mon 2006-01-02 15:04:05 MST"), ago, u.p.PID, u.prog,
				float64(u.p.PID%97)/7+2, float64(u.p.PID%997)/91+0.2, u.name, u.p.PID, u.p.Cmd)
		}
		return code
	case "start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "daemon-reload", "kill", "edit":
		if verb == "daemon-reload" || len(names) == 0 {
			c.err.WriteString("Failed to reload daemon: Interactive authentication required.\n")
			return 1
		}
		n := strings.TrimSuffix(names[0], ".service") + ".service"
		if verb == "enable" || verb == "disable" || verb == "mask" || verb == "unmask" {
			fmt.Fprintf(&c.err, "Failed to %s unit: Interactive authentication required.\n", verb)
			return 1
		}
		fmt.Fprintf(&c.err, "Failed to %s %s: Interactive authentication required.\nSee system logs and 'systemctl status %s' for details.\n", verb, n, n)
		return 1
	}
	return uncov
}
