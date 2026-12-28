package shell

import (
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The base below is taken from ubuntu-22.04-server-cloudimg-amd64 (users, groups, setuid and
// setgid modes, binary sizes and links).

// baseUsers and baseGroups are ubuntu-22.04-server-cloudimg-amd64's /etc/passwd and /etc/group.
var baseUsers = []User{
	{"root", 0, 0, "root", "/root", "/bin/bash", nil},
	{"daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin", nil},
	{"bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin", nil},
	{"sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin", nil},
	{"sync", 4, 65534, "sync", "/bin", "/bin/sync", nil},
	{"games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin", nil},
	{"man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin", nil},
	{"lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin", nil},
	{"mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin", nil},
	{"news", 9, 9, "news", "/var/spool/news", "/usr/sbin/nologin", nil},
	{"uucp", 10, 10, "uucp", "/var/spool/uucp", "/usr/sbin/nologin", nil},
	{"proxy", 13, 13, "proxy", "/bin", "/usr/sbin/nologin", nil},
	{"www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin", nil},
	{"backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin", nil},
	{"list", 38, 38, "Mailing List Manager", "/var/list", "/usr/sbin/nologin", nil},
	{"irc", 39, 39, "ircd", "/run/ircd", "/usr/sbin/nologin", nil},
	{"gnats", 41, 41, "Gnats Bug-Reporting System (admin)", "/var/lib/gnats", "/usr/sbin/nologin", nil},
	{"nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin", nil},
	{"systemd-network", 100, 102, "systemd Network Management,,,", "/run/systemd", "/usr/sbin/nologin", nil},
	{"systemd-resolve", 101, 103, "systemd Resolver,,,", "/run/systemd", "/usr/sbin/nologin", nil},
	{"messagebus", 102, 105, "", "/nonexistent", "/usr/sbin/nologin", nil},
	{"systemd-timesync", 103, 106, "systemd Time Synchronization,,,", "/run/systemd", "/usr/sbin/nologin", nil},
	{"syslog", 104, 111, "", "/home/syslog", "/usr/sbin/nologin", []string{"adm"}},
	{"_apt", 105, 65534, "", "/nonexistent", "/usr/sbin/nologin", nil},
	{"tss", 106, 112, "TPM software stack,,,", "/var/lib/tpm", "/bin/false", nil},
	{"uuidd", 107, 113, "", "/run/uuidd", "/usr/sbin/nologin", nil},
	{"tcpdump", 108, 114, "", "/nonexistent", "/usr/sbin/nologin", nil},
	{"sshd", 109, 65534, "", "/run/sshd", "/usr/sbin/nologin", nil},
	{"pollinate", 110, 1, "", "/var/cache/pollinate", "/bin/false", nil},
	{"landscape", 111, 116, "", "/var/lib/landscape", "/usr/sbin/nologin", nil},
	{"fwupd-refresh", 999, 999, "Firmware update daemon", "/var/lib/fwupd", "/usr/sbin/nologin", nil},
}

var baseGroups = []Group{
	{"root", 0}, {"daemon", 1}, {"bin", 2}, {"sys", 3}, {"adm", 4}, {"tty", 5}, {"disk", 6}, {"lp", 7}, {"mail", 8}, {"news", 9}, {"uucp", 10}, {"man", 12}, {"proxy", 13}, {"kmem", 15}, {"dialout", 20}, {"fax", 21}, {"voice", 22}, {"cdrom", 24}, {"floppy", 25}, {"tape", 26}, {"sudo", 27}, {"audio", 29}, {"dip", 30}, {"www-data", 33}, {"backup", 34}, {"operator", 37}, {"list", 38}, {"irc", 39}, {"src", 40}, {"gnats", 41}, {"shadow", 42}, {"utmp", 43}, {"video", 44}, {"sasl", 45}, {"plugdev", 46}, {"staff", 50}, {"games", 60}, {"users", 100}, {"nogroup", 65534}, {"systemd-journal", 101}, {"systemd-network", 102}, {"systemd-resolve", 103}, {"crontab", 104}, {"messagebus", 105}, {"systemd-timesync", 106}, {"input", 107}, {"sgx", 108}, {"kvm", 109}, {"render", 110}, {"syslog", 111}, {"tss", 112}, {"uuidd", 113}, {"tcpdump", 114}, {"_ssh", 115}, {"landscape", 116}, {"fwupd-refresh", 999}, {"admin", 117}, {"netdev", 118}, {"lxd", 119},
}

var baseDirs = []string{"/boot", "/dev", "/dev/shm", "/etc", "/etc/alternatives", "/etc/cron.d", "/etc/cron.daily", "/etc/ssh", "/etc/sudoers.d", "/usr/lib/dbus-1.0", "/usr/lib/openssh", "/usr/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu/utempter", "/usr/libexec",
	"/home", "/lost+found", "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/snap", "/srv", "/sys", "/tmp",
	"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libx32", "/usr/local", "/usr/local/bin", "/usr/share",
	"/var", "/var/backups", "/var/cache", "/var/lib", "/var/log", "/var/mail", "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs",
	"/var/tmp", "/var/www", "/run/lock", "/usr/local/sbin", "/usr/local/etc", "/usr/local/share", "/usr/local/games", "/usr/local/include",
	"/usr/local/lib", "/usr/local/src", "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants", "/var/lib/apt", "/var/lib/apt/lists",
	"/var/lib/dpkg", "/var/lib/systemd", "/var/lib/ucf", "/var/cache/apt"}

var baseMeta = map[string]string{
	"/root": "0700 root root", "/lost+found": "0700 root root", "/tmp": "1777 root root", "/var/tmp": "1777 root root",
	"/dev/shm": "1777 root root", "/proc": "0555 root root", "/sys": "0555 root root", "/run/lock": "1777 root root",
	"/etc/shadow": "0640 root shadow", "/etc/gshadow": "0640 root shadow", "/etc/sudoers": "0440 root root",
	"/etc/sudoers.d": "0755 root root", "/var/spool/cron/crontabs": "1730 root crontab", "/var/log": "0775 root syslog",
	"/var/mail": "2775 root mail", "/usr/bin/sudo": "4755 root root", "/usr/bin/passwd": "4755 root root",
	"/usr/bin/su": "4755 root root", "/usr/bin/mount": "4755 root root", "/usr/bin/umount": "4755 root root",
	"/usr/bin/chsh": "4755 root root", "/usr/bin/chfn": "4755 root root", "/usr/bin/newgrp": "4755 root root",
	"/usr/bin/gpasswd": "4755 root root", "/usr/bin/fusermount3": "4755 root root", "/usr/bin/pkexec": "4755 root root",
	"/usr/bin/crontab": "2755 root crontab", "/usr/bin/ssh-agent": "2755 root _ssh", "/usr/bin/expiry": "2755 root shadow",
	"/usr/bin/chage": "2755 root shadow", "/usr/sbin/unix_chkpwd": "2755 root shadow",
	"/usr/sbin/pam_extrausers_chkpwd": "2755 root shadow", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper": "4754 root messagebus",
	"/usr/lib/openssh/ssh-keysign": "4755 root root", "/usr/lib/x86_64-linux-gnu/utempter/utempter": "2755 root utmp",
	"/usr/libexec/polkit-agent-helper-1": "4755 root root",
}

// Commands installed on a stock server, with plausible binary sizes. Being installed is not the same
// as being emulated: an installed command the shell does not cover goes to the model fallback.
var baseTools = map[string]int64{
	"awk": 0, "base64": 35336, "basename": 35336, "bash": 1396520, "cat": 35288, "chage": 72184, "chfn": 72712, "chmod": 55816,
	"chown": 59912, "chsh": 44808, "cp": 141832, "crontab": 39568, "curl": 260328, "cut": 39432, "dash": 125688, "date": 104968,
	"df": 85072, "diff": 133680, "dig": 154448, "dirname": 31112, "du": 150024, "echo": 35128, "env": 43976, "expiry": 23136,
	"false": 26936, "file": 27200, "find": 282088, "free": 26864, "fusermount3": 35200, "gawk": 704984, "gpasswd": 72072,
	"grep": 182728, "groups": 35336, "gzip": 93424, "head": 43528, "host": 121672, "hostname": 22760, "id": 39432, "ip": 718896,
	"getent": 39576, "resolvectl": 59456, "nohup": 35240, "setsid": 14720, "nice": 35336, "timeout": 39880, "stdbuf": 43528, "pkill": 31144,
	"killall": 32096, "expr": 104872, "mktemp": 39432, "tac": 100776, "yes": 31112, "who": 51736, "users": 35336, "od": 68104, "dd": 68120,
	"top": 133184, "lsof": 167544, "xxd": 18720, "tty": 31240, "sync": 35240, "sha1sum": 43432, "sha512sum": 59816, "shuf": 47624,
	"nl": 100936, "paste": 35240, "realpath": 39336, "chgrp": 55816, "pidof": 0, "vmstat": 39160, "watch": 27240, "screen": 477432,
	"tmux": 971320, "lsblk": 125320, "getconf": 35112, "kill": 30952, "last": 35200, "lscpu": 100736, "nproc": 35336, "dmidecode": 131200, "systemd-detect-virt": 18808, "less": 199048, "ln": 59912, "ls": 138216, "lsb_release": 3638, "md5sum": 43432, "mkdir": 68104,
	"mount": 47488, "mv": 137752, "nano": 283160, "nc": 0, "netcat": 0, "newgrp": 40496, "nslookup": 121672, "openssl": 1001272,
	"passwd": 59976, "perl": 3806200, "pgrep": 30968, "ping": 76680, "pkexec": 30872, "printenv": 31112, "printf": 51648, "ps": 141776,
	"psql": 0, "pwd": 35336, "python3": 5913032, "readlink": 39336, "rm": 59912, "rmdir": 43432, "scp": 133720, "sed": 113224, "seq": 47624,
	"sh": 0, "sha256sum": 51624, "sleep": 35336, "sort": 101176, "ss": 128072, "ssh": 850984, "ssh-agent": 293304, "sshpass": 18672, "stat": 80400,
	"su": 55680, "sudo": 232416, "systemctl": 1119856, "tail": 68112, "tar": 526128, "tee": 35336, "telnet": 0, "touch": 92680,
	"tr": 47624, "true": 26936, "umount": 35200, "uname": 35336, "uniq": 43528, "uptime": 14568, "vi": 0, "w": 22760, "wc": 43440,
	"wget": 470032, "which": 0, "whoami": 31240, "xargs": 63912, "zcat": 1984, "rsync": 515688, "flock": 22912, "ionice": 18848,
	"git": 3998744, "zstd": 1047616, "xz": 80256, "bzip2": 39144, "logger": 35336, "run-parts": 27008,
}

// pgServer and pgClient are PostgreSQL's server and client programs as the PGDG packages install
// them under /usr/lib/postgresql/<version>/bin; postgresql-client-common links the client ones
// from /usr/bin to its pg_wrapper.
var (
	pgServer = map[string]int64{"postgres": 10511456, "pg_ctl": 68360, "initdb": 122464, "pg_controldata": 51624, "pg_resetwal": 60168,
		"pg_upgrade": 154568, "pg_rewind": 113560, "pg_checksums": 56024, "pg_archivecleanup": 39224, "pg_test_fsync": 39344}
	pgClient = map[string]int64{"psql": 790104, "pg_dump": 442928, "pg_dumpall": 122784, "pg_restore": 192320, "vacuumdb": 93592,
		"createdb": 80888, "dropdb": 68344, "createuser": 81240, "dropuser": 68280, "pg_isready": 39544, "pg_basebackup": 134656,
		"clusterdb": 76600, "reindexdb": 89080, "pgbench": 167704, "pg_receivewal": 93272}
)

// InstallPG installs PostgreSQL's client programs of version ver (e.g. 16) on the filled host, and
// its server's too.
func (h *Host) InstallPG(ver string, server bool) {
	dir := "/usr/lib/postgresql/" + ver + "/bin/"
	h.Dirs = append(h.Dirs, dir[:len(dir)-1])
	for t, n := range pgClient {
		h.Sizes[dir+t] = n
		h.Links["/usr/bin/"+t] = "../share/postgresql-common/pg_wrapper"
		delete(h.Sizes, "/usr/bin/"+t)
	}
	for t, n := range pgServer {
		if server {
			h.Sizes[dir+t] = n
		}
	}
}

// toolLinks are installed commands that are links to another one.
var toolLinks = map[string]string{"awk": "/etc/alternatives/awk", "sh": "dash", "psql": "../share/postgresql-common/pg_wrapper",
	"vi": "/etc/alternatives/vi", "which": "/etc/alternatives/which", "pidof": "/sbin/killall5", "telnet": "/etc/alternatives/telnet", "nc": "/etc/alternatives/nc",
	"netcat": "/etc/alternatives/netcat"}

// Debian alternatives the links above go through, and the real binaries behind them.
var alternatives = map[string]string{"awk": "/usr/bin/mawk", "which": "/usr/bin/which.debianutils", "vi": "/usr/bin/vim.basic", "telnet": "/usr/bin/telnet.netkit",
	"nc": "/bin/nc.openbsd", "netcat": "/bin/nc.openbsd"}
var altSizes = map[string]int64{"/usr/bin/mawk": 158504, "/usr/bin/vim.basic": 3787952, "/usr/bin/telnet.netkit": 110144,
	"/usr/bin/nc.openbsd": 39560, "/usr/share/postgresql-common/pg_wrapper": 6874, "/usr/bin/which.debianutils": 946, "/usr/sbin/killall5": 31112,
	"/usr/sbin/pam_extrausers_chkpwd": 22680, "/usr/lib/dbus-1.0/dbus-daemon-launch-helper": 35112, "/usr/lib/openssh/ssh-keysign": 338536,
	"/usr/lib/x86_64-linux-gnu/utempter/utempter": 14488, "/usr/libexec/polkit-agent-helper-1": 22832}

var sbinTools = map[string]int64{"sshd": 921288, "cron": 51792, "useradd": 130720, "usermod": 126424, "agetty": 56896,
	"unix_chkpwd": 26776, "visudo": 225064, "iptables": 0, "ip6tables": 0, "ufw": 4938, "sysctl": 30960, "chpasswd": 63960}

const osRelease = `PRETTY_NAME="Ubuntu 22.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=jammy
`

// skelTimes are the dotfiles' times in the jammy image, which useradd keeps when it copies them.
var skelTimes = map[string]time.Time{
	bashrc: time.Date(2022, 1, 6, 16, 23, 33, 0, time.UTC), profile: time.Date(2022, 1, 6, 16, 23, 33, 0, time.UTC),
	bashLogout: time.Date(2022, 1, 6, 16, 23, 33, 0, time.UTC), rootBashrc: time.Date(2021, 10, 15, 10, 6, 5, 0, time.UTC),
	rootProfile: time.Date(2019, 7, 9, 10, 5, 50, 0, time.UTC),
}

// Ubuntu 22.04's /etc/skel and /root dotfiles, byte for byte.
var (
	//go:embed skel/bashrc
	bashrc string
	//go:embed skel/profile
	profile string
	//go:embed skel/bash_logout
	bashLogout string
	//go:embed skel/root.bashrc
	rootBashrc string
	//go:embed skel/root.profile
	rootProfile string
)

// Fill adds what every stock Ubuntu 22.04 server has to the host's own records: system users and
// groups, the standard tree, installed commands, base processes and sockets. The host's records win.
func (h *Host) Fill() error {
	if h.filled {
		return nil
	}
	h.filled = true
	if h.OS == "" {
		h.OS = "ubuntu-22.04"
	}
	if h.OS != "ubuntu-22.04" {
		return fmt.Errorf("host %s: os %q: the shell emulates only ubuntu-22.04 so far", h.Hostname, h.OS)
	}
	if h.Kernel == "" {
		h.Kernel = "5.15.0-126-generic"
	}
	if h.Iface == "" {
		h.Iface = "eth0" // Hyper-V's netvsc keeps the kernel name
	}
	if h.Prefix == 0 {
		h.Prefix = 24
	}
	if h.UptimeD == 0 {
		h.UptimeD = 20 + int(h.seed()%60)
	}
	if h.Files == nil {
		h.Files = map[string]string{}
	}
	h.Authored = map[string]bool{}
	for p := range h.Files {
		h.Authored[p] = true
	}
	if h.Meta == nil {
		h.Meta = map[string]string{}
	}
	if h.Sizes == nil { // what a builder sized before (a generated host's older backups) stays
		h.Sizes = map[string]int64{}
	}
	h.Links = map[string]string{}
	for _, l := range []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		h.Links["/"+l] = "usr/" + l
	}
	// The files' order: the image's entries as it ships them, then what the host added, as useradd appends.
	users := []User{}
	for _, u := range baseUsers {
		if hu := h.user(u.Name); hu != nil {
			u = *hu
		}
		users = append(users, u)
	}
	for _, u := range h.Users {
		if !slices.ContainsFunc(baseUsers, func(b User) bool { return b.Name == u.Name }) {
			users = append(users, u)
		}
	}
	h.Users = users
	groups := []Group{}
	for _, g := range baseGroups {
		if i := slices.IndexFunc(h.Groups, func(x Group) bool { return x.Name == g.Name }); i >= 0 {
			g = h.Groups[i]
		}
		groups = append(groups, g)
	}
	for _, g := range h.Groups {
		if !slices.ContainsFunc(baseGroups, func(b Group) bool { return b.Name == g.Name }) {
			groups = append(groups, g)
		}
	}
	h.Groups = groups
	if h.chrony() { // the admin installed it after the image, as Azure's time-sync guide says, so after the host's own accounts
		// adduser --system takes the first free id from 100 up (systemd-sysusers' 999 is not in the way)
		uid, gid := 100, 100
		for slices.ContainsFunc(h.Users, func(u User) bool { return u.UID == uid }) {
			uid++
		}
		for slices.ContainsFunc(h.Users, func(u User) bool { return u.GID == gid }) || slices.ContainsFunc(h.Groups, func(g Group) bool { return g.GID == gid }) {
			gid++
		}
		h.Users = append(h.Users, User{"_chrony", uid, gid, "Chrony daemon,,,", "/var/lib/chrony", "/usr/sbin/nologin", nil})
	}
	for _, u := range h.Users {
		if h.groupName(u.GID) == fmt.Sprint(u.GID) {
			h.Groups = append(h.Groups, Group{u.Name, u.GID})
		}
	}
	h.Dirs = append(h.Dirs, baseDirs...)
	for k, v := range baseMeta {
		if _, ok := h.Meta[k]; !ok {
			h.Meta[k] = v
		}
	}
	for t, n := range baseTools {
		h.tool("/usr/bin/"+t, n)
	}
	for t, n := range sbinTools {
		h.tool("/usr/sbin/"+t, n)
	}
	for p, n := range h.Bins {
		h.tool(p, n)
	}
	for p, n := range altSizes {
		h.Sizes[p] = n
	}
	backups := map[string]int64{"alternatives.tar.0": 40960 + 10240*int64(h.mixed("alt-tar")%2), "dpkg.diversions.0": 261, "dpkg.statoverride.0": 172}
	status, ext := 640000+int64(h.mixed("dpkg.status")%50000), 36000+int64(h.mixed("apt.extended_states")%3000)
	backups["dpkg.status.0"], backups["apt.extended_states.0"] = status, ext
	for i := 1; i < 7; i++ { // dpkg-db-backup and apt's backups, savelog -c 7; older ones a little smaller
		status -= int64(h.mixed(fmt.Sprint("dps", i)) % 900)
		ext -= int64(h.mixed(fmt.Sprint("aes", i)) % 40)
		backups[fmt.Sprintf("dpkg.status.%d.gz", i)], backups[fmt.Sprintf("apt.extended_states.%d.gz", i)] = status*24/100, ext*11/100
	}
	for f, n := range backups {
		h.Sizes["/var/backups/"+f] = n
		h.setMeta("/var/backups/"+f, "0644 root root")
	}
	for so, n := range libc6 {
		h.Sizes["/usr/lib/x86_64-linux-gnu/"+so] = n
	}
	h.Dirs = append(h.Dirs, "/usr/lib64")
	h.Links["/usr/lib64/ld-linux-x86-64.so.2"] = "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
	h.tool("/usr/bin/findmnt", 68104)
	for t, target := range alternatives {
		h.Links["/etc/alternatives/"+t] = target
	}
	for t, target := range toolLinks {
		h.Links["/usr/bin/"+t] = target
		delete(h.Sizes, "/usr/bin/"+t)
	}
	if _, ok := h.Links["/usr/sbin/init"]; !ok { // pid 1: /proc/1/exe
		h.tool("/usr/lib/systemd/systemd", 1849336)
		h.Links["/usr/sbin/init"] = "../lib/systemd/systemd"
	}
	varRun := true
	for p := range h.Files {
		varRun = varRun && !strings.HasPrefix(p, "/var/run/") // a container's secrets mount keeps its own
	}
	if varRun {
		h.Links["/var/run"], h.Links["/var/lock"] = "/run", "/run/lock"
	}
	for _, p := range h.Procs { // a PostgreSQL server: its packages, its socket folder and the pid file its config names
		if rest, ok := strings.CutPrefix(p.Cmd, "/usr/lib/postgresql/"); ok && strings.HasPrefix(rest, strings.Split(rest, "/")[0]+"/bin/postgres ") {
			ver := strings.Split(rest, "/")[0]
			h.InstallPG(ver, true)
			h.Dirs = append(h.Dirs, "/run/postgresql")
			h.setMeta("/run/postgresql", "2775 postgres postgres")
			h.def("/run/postgresql/"+ver+"-main.pid", strconv.Itoa(p.PID)+"\n")
			h.setMeta("/run/postgresql/"+ver+"-main.pid", "0644 postgres postgres")
		}
	}
	h.stockPGConf()

	var passwd, shadow, group, gshadow strings.Builder
	for _, u := range h.Users {
		fmt.Fprintf(&passwd, "%s:x:%d:%d:%s:%s:%s\n", u.Name, u.UID, u.GID, u.Gecos, u.Home, u.Shell)
		switch {
		case u.Name == "fwupd-refresh": // made by systemd-sysusers, which leaves the aging fields empty
			fmt.Fprintf(&shadow, "%s:!*:20017::::::\n", u.Name)
		case h.SSHLogin[u.Name] != "" || u.Name == "root": // its password set (chpasswd, yescrypt as jammy's PAM has it) some time after the image; root's takes SSH guesses (PermitRootLogin yes)
			b := make([]byte, 66)
			for i := range b {
				b[i] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[h.mixed(fmt.Sprint("shadow", u.Name, i))%64]
			}
			fmt.Fprintf(&shadow, "%s:$y$j9T$%s$%s:%d:0:99999:7:::\n", u.Name, b[:22], b[23:], 20017+h.mixed("chpasswd"+u.Name)%400)
		case u.UID >= 1000 && u.UID < 65534:
			fmt.Fprintf(&shadow, "%s:!:20017:0:99999:7:::\n", u.Name)
		default:
			fmt.Fprintf(&shadow, "%s:*:20017:0:99999:7:::\n", u.Name)
		}
		if u.UID >= 1000 && u.UID < 65534 && u.Home != "" {
			h.Dirs = append(h.Dirs, u.Home)
			h.setMeta(u.Home, fmt.Sprintf("0750 %s %s", u.Name, h.groupName(u.GID)))
			own := " " + u.Name + " " + h.groupName(u.GID)
			for f, c := range map[string]string{"/.bashrc": bashrc, "/.profile": profile, "/.bash_logout": bashLogout} {
				h.def(u.Home+f, c)
				h.setMeta(u.Home+f, "0644"+own) // copied from /etc/skel, not made under the home's 0750
			}
			if _, ok := h.Files[u.Home+"/.bash_history"]; ok {
				h.setMeta(u.Home+"/.bash_history", "0600"+own)
				h.def(u.Home+"/.cache/motd.legal-displayed", "") // pam_motd, at the first interactive login
				h.Dirs = append(h.Dirs, u.Home+"/.cache")
				h.setMeta(u.Home+"/.cache", "0700"+own)
				h.setMeta(u.Home+"/.cache/motd.legal-displayed", "0644"+own)
				if strings.Contains(h.Files[u.Home+"/.bash_history"], "sudo ") && slices.Contains(u.Groups, "sudo") {
					h.def(u.Home+"/.sudo_as_admin_successful", "") // sudo's lecture-once marker
					h.setMeta(u.Home+"/.sudo_as_admin_successful", "0644"+own)
				}
				h.histReboot(&u)
				h.histDots(&u, own)
			}
		}
	}
	h.def("/root/.bashrc", rootBashrc)
	h.def("/root/.profile", rootProfile)
	for _, g := range h.Groups {
		var mem []string
		for _, u := range h.Users {
			if slices.Contains(u.Groups, g.Name) {
				mem = append(mem, u.Name)
			}
		}
		fmt.Fprintf(&group, "%s:x:%d:%s\n", g.Name, g.GID, strings.Join(mem, ","))
		fmt.Fprintf(&gshadow, "%s:*::%s\n", g.Name, strings.Join(mem, ","))
	}
	// The image's file (a cloud image has no 127.0.1.1 line), and on some hosts a few entries an
	// admin added for peers they work with; names otherwise resolve through DNS.
	hosts := "127.0.0.1 localhost\n127.0.1.1 " + h.Hostname + "\n\n# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"
	if h.azure() {
		hosts = "127.0.0.1 localhost\n\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\nff02::3 ip6-allhosts\n"
	}
	names := make([]string, 0, len(h.Peers))
	for n := range h.Peers {
		names = append(names, n)
	}
	sort.Strings(names)
	if x := h.mixed("etc-hosts"); len(names) > 0 && x%3 != 0 {
		added := []string{"", "# added " + h.bootTime().AddDate(0, 0, -int(x/7%200)).Format("2006-01-02") + "\n", "# DNS workaround\n", "#\n"}[x/3%4]
		for i, n := 0, int(x/11%uint64(len(names))); i < 1+int(x/13%2) && i < len(names); i++ {
			added += h.Peers[names[(n+i*int(1+x/17%3))%len(names)]] + []string{"\t", " ", "   "}[x/19%3] + names[(n+i*int(1+x/17%3))%len(names)] + "\n"
		}
		hosts += "\n" + added
	}
	for p, c := range map[string]string{
		"/etc/passwd": passwd.String(), "/etc/shadow": shadow.String(), "/etc/group": group.String(), "/etc/gshadow": gshadow.String(),
		"/etc/hostname": h.Hostname + "\n", "/etc/hosts": hosts, "/etc/machine-id": fmt.Sprintf("%016x%016x\n", h.hash("machine-id"), h.hash("machine-id#")), "/etc/os-release": osRelease, "/usr/lib/os-release": osRelease,
		"/etc/lsb-release":         "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"Ubuntu 22.04.5 LTS\"\n",
		"/etc/issue":               "Ubuntu 22.04.5 LTS \\n \\l\n\n",
		"/etc/debian_version":      "bookworm/sid\n", // jammy's base-files
		"/etc/resolv.conf":         stubResolv + "search " + h.searchDomain() + "\n",
		"/etc/shells":              "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n",
		"/etc/cron.d/e2scrub_all":  "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r\n",
		"/etc/cron.d/.placeholder": "# DO NOT EDIT OR REMOVE\n# This file is a simple placeholder to keep dpkg from removing this directory\n",
		"/etc/crontab":             "# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# Example of job definition:\n# .---------------- minute (0 - 59)\n# |  .------------- hour (0 - 23)\n# |  |  .---------- day of month (1 - 31)\n# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n# |  |  |  |  |\n# *  *  *  *  * user-name command to be executed\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )\n#\n",
		"/etc/sudoers":             "#\n# This file MUST be edited with the 'visudo' command as root.\n#\nDefaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\nDefaults\tuse_pty\n\n# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n# Allow members of group sudo to execute any command\n%sudo\tALL=(ALL:ALL) ALL\n\n@includedir /etc/sudoers.d\n",
		"/etc/ssh/sshd_config":     "Include /etc/ssh/sshd_config.d/*.conf\n\nPermitRootLogin yes\nKbdInteractiveAuthentication yes\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n",
		"/proc/version":            "Linux version " + h.Release() + " (buildd@lcy02-amd64-080) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) " + h.kernelBuild() + "\n",
		"/proc/meminfo":            h.meminfo(),
		"/proc/loadavg":            "", // made when read
		"/proc/mounts":             "", // made when read
		"/proc/self/mounts":        "",
		"/etc/fstab":               h.fstab(),
		"/proc/cpuinfo":            h.cpuinfo(0) + "\n" + h.cpuinfo(1),
		"/var/log/syslog":          "",
		"/var/log/auth.log":        "",
		"/usr/bin/egrep":           "#!/bin/sh\nexec grep -E \"$@\"\n", // jammy's grep 3.7-1build1 scripts (28 bytes), no 3.8 warning
		"/usr/bin/fgrep":           "#!/bin/sh\nexec grep -F \"$@\"\n",
	} {
		h.def(p, c)
	}
	for f, own := range map[string]string{"passwd": "root", "group": "root", "shadow": "shadow", "gshadow": "shadow"} { // cron.daily/passwd
		if _, ok := h.Sizes["/var/backups/"+f+".bak"]; !ok {
			h.Sizes["/var/backups/"+f+".bak"] = int64(len(h.Files["/etc/"+f]))
			h.setMeta("/var/backups/"+f+".bak", "0600 root "+own)
		}
	}
	for f, c := range h.Files { // PostgreSQL's start time: a few seconds after boot, when its unit ran
		if l := strings.SplitN(c, "\n", 4); strings.HasSuffix(f, "/postmaster.pid") && len(l) == 4 {
			l[2] = strconv.FormatInt(h.bootTime().Unix()+6+int64(h.mixed("pg-start")%20), 10)
			h.Files[f] = strings.Join(l, "\n")
		}
	}
	h.setMeta("/var/log/syslog", "0640 syslog adm")
	h.setMeta("/var/log/auth.log", "0640 syslog adm")
	h.setMeta("/usr/bin/egrep", "0755 root root")
	h.setMeta("/usr/bin/fgrep", "0755 root root")

	base := append(h.stockThreads(2), stockServices(h.salt(), h.azure(), h.chrony())...)
	d := h.salt().Offset(h.Hostname, 400) // userland PIDs differ per machine with the kernel threads before them
	listen := []Sock{{"tcp", "127.0.0.53%lo:53", 604, "systemd-resolve"}, {"tcp", "0.0.0.0:22", 744, "sshd"},
		{"tcp6", "[::]:22", 744, "sshd"}, {"udp", "127.0.0.53%lo:53", 604, "systemd-resolve"}}
	for i := range base {
		if base[i].PID >= 300 {
			base[i].PID += d
		}
		if base[i].PPID >= 300 {
			base[i].PPID += d
		}
	}
	if h.azure() { // networkd's DHCP client
		listen = append(listen, Sock{"udp", h.Addr + "%eth0:68", 602, "systemd-network"})
	}
	if h.chrony() { // chronyc's command port
		listen = append(listen, Sock{"udp", "127.0.0.1:323", 611, "chronyd"}, Sock{"udp6", "[::1]:323", 611, "chronyd"})
	}
	for i := range listen {
		listen[i].PID += d
	}
	for _, p := range base {
		if !slices.ContainsFunc(h.Procs, func(q Proc) bool { return q.PID == p.PID }) {
			h.Procs = append(h.Procs, p)
		}
	}
	sort.Slice(h.Procs, func(i, j int) bool { return h.Procs[i].PID < h.Procs[j].PID })
	h.Listen = append(listen, h.Listen...)
	env := map[string]string{"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
	for k, v := range h.Env {
		env[k] = v
	}
	h.Env = env
	return nil
}

func (h *Host) def(p, c string) {
	if _, ok := h.Files[p]; !ok {
		h.Files[p] = c
	}
}

func (h *Host) setMeta(p, m string) {
	if _, ok := h.Meta[p]; !ok {
		h.Meta[p] = m
	}
}

func (h *Host) tool(p string, n int64) {
	if n == 0 {
		n = 1024
	}
	h.Sizes[p] = n
}

// cpu is the host's processor: an Azure Dsv5's Xeon Platinum 8370C, or an on-prem Gold 6248R.
func (h *Host) cpu() (name string, model, stepping int, mhz string, cacheKB int) {
	if h.azure() {
		return "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz", 106, 6, "2793.437", 49152
	}
	return "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz", 85, 7, "2999.999", 36608
}

func (h *Host) cpuinfo(n int) string {
	name, model, step, mhz, cache := h.cpu()
	return fmt.Sprintf("processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: %d\nmodel name\t: %s\nstepping\t: %d\ncpu MHz\t\t: %s\ncache size\t: %d KB\nphysical id\t: 0\nsiblings\t: 2\ncore id\t\t: %d\ncpu cores\t: 2\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon nopl xtopology tsc_reliable nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves arat pku ospke avx512_vnni md_clear flush_l1d arch_capabilities\n", n, model, name, step, mhz, cache, n)
}

// stubResolv is systemd 249's stub-resolv.conf before its search line.
const stubResolv = "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n#\n# This file might be symlinked as /etc/resolv.conf. If you're looking at\n# /etc/resolv.conf and seeing this text, you have followed the symlink.\n#\n# This is a dynamic resolv.conf file for connecting local clients to the\n# internal DNS stub resolver of systemd-resolved. This file lists all\n# configured search domains.\n#\n# Run \"resolvectl status\" to see details about the uplink DNS servers\n# currently in use.\n#\n# Third party programs should typically not access this file directly, but only\n# through the symlink at /etc/resolv.conf. To manage man:resolv.conf(5) in a\n# different way, replace this symlink by a static file or a different symlink.\n#\n# See man:systemd-resolved.service(8) for details about the supported modes of\n# operation for /etc/resolv.conf.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"

// searchDomain is the host's DNS search domain: in a domain, the AD domain its admins set beside the
// DCs as its DNS servers; else what DHCP gave it: on Azure the virtual network's
// internal.cloudapp.net suffix (one per company, the same on all its VMs); elsewhere none.
func (h *Host) searchDomain() string {
	if len(h.Resolvers) > 0 && len(h.Domains) > 0 {
		return h.Domains[0] // the admins point the VMs at the DCs, with the AD domain to search (netplan)
	}
	if !h.azure() {
		return "."
	}
	k := h.salt().Key("azure-vnet-dns")
	b := make([]byte, 26)
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[k[i]%36]
	}
	return string(b) + "." + []string{"ax", "bx", "cx", "dx", "fx", "zx"}[k[26]%6] + ".internal.cloudapp.net"
}
