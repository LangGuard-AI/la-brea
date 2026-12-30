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
	"tmux": 971320, "lsblk": 125320, "getconf": 35112, "kill": 30952, "last": 35200, "lscpu": 100736, "nproc": 35336, "systemd-detect-virt": 18808, "less": 199048, "ln": 59912, "ls": 138216, "lsb_release": 3638, "md5sum": 43432, "mkdir": 68104,
	"mount": 47488, "mv": 137752, "nano": 283160, "nc": 0, "netcat": 0, "newgrp": 40496, "nslookup": 121672, "openssl": 1001272,
	"passwd": 59976, "perl": 3806200, "pgrep": 30968, "ping": 76680, "pkexec": 30872, "printenv": 31112, "printf": 51648, "ps": 141776,
	"psql": 0, "pwd": 35336, "python3": 5913032, "readlink": 39336, "rm": 59912, "rmdir": 43432, "scp": 133720, "sed": 113224, "seq": 47624,
	"sh": 0, "sha256sum": 51624, "sleep": 35336, "sort": 101176, "ss": 128072, "ssh": 850984, "ssh-agent": 293304, "sshpass": 18672, "stat": 80400,
	"su": 55680, "sudo": 232416, "systemctl": 1119856, "tail": 68112, "tar": 526128, "tee": 35336, "telnet": 0, "touch": 92680,
	"tr": 47624, "true": 26936, "umount": 35200, "uname": 35336, "uniq": 43528, "uptime": 14568, "vi": 0, "w": 22760, "wc": 43440,
	"wget": 470032, "which": 0, "whoami": 31240, "xargs": 63912, "zcat": 1984, "rsync": 515688, "flock": 22912, "ionice": 18848,
	"git": 3998744, "zstd": 1047616, "xz": 80256, "bzip2": 39144, "logger": 35336, "run-parts": 27008,
	"hostnamectl": 31232, "timedatectl": 47616, "loginctl": 63896, "journalctl": 84536, "dmesg": 80272, "ssh-keygen": 481552,
	"lsattr": 14832, "kmod": 170760,
	// hostname's other names are links to it on a real host; here they are plain files, as the shell runs
	// a link by its target's name and would print the host name for them
	"dnsdomainname": 22760, "domainname": 22760,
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

var sbinTools = map[string]int64{"sshd": 921288, "cron": 51792, "useradd": 130720, "usermod": 126424, "userdel": 88536, "groupadd": 68168, "groupdel": 63944, "agetty": 56896,
	"unix_chkpwd": 26776, "visudo": 225064, "iptables": 0, "ip6tables": 0, "ufw": 4938, "sysctl": 30960, "chpasswd": 63960,
	"dmidecode": 131200}

// kmodLinks are kmod's other names: lsmod and the module tools are links to it.
var kmodLinks = map[string]string{"/usr/bin/lsmod": "kmod", "/usr/sbin/depmod": "/bin/kmod", "/usr/sbin/insmod": "/bin/kmod",
	"/usr/sbin/lsmod": "/bin/kmod", "/usr/sbin/modinfo": "/bin/kmod", "/usr/sbin/modprobe": "/bin/kmod", "/usr/sbin/rmmod": "/bin/kmod"}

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
	vm := !h.container()
	for t, n := range baseTools {
		if !vm && (t == "hostnamectl" || t == "timedatectl") { // systemd's clients: a container's image has no systemd
			continue
		}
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
	for l, target := range kmodLinks {
		h.Links[l] = target
	}
	if vm { // a container's secrets mount keeps /var/run its own
		h.Links["/var/run"], h.Links["/var/lock"] = "/run", "/run/lock"
		h.vmRun()
		h.sshHostKeys()
		h.bootFiles()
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
	h.setMeta("/root/.bashrc", "0644 root root") // the image's, not made under /root's 0700
	h.setMeta("/root/.profile", "0644 root root")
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
		"/etc/hostname": h.Hostname + "\n", "/etc/hosts": hosts, "/etc/machine-id": fmt.Sprintf("%016x%016x\n", h.hash("machine-id"), h.hash("machine-id#")), "/usr/lib/os-release": osRelease,
		"/etc/lsb-release":         "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"Ubuntu 22.04.5 LTS\"\n",
		"/etc/issue":               "Ubuntu 22.04.5 LTS \\n \\l\n\n",
		"/etc/debian_version":      "bookworm/sid\n", // jammy's base-files
		"/etc/shells":              "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n",
		"/etc/cron.d/e2scrub_all":  "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r\n",
		"/etc/cron.d/.placeholder": "# DO NOT EDIT OR REMOVE\n# This file is a simple placeholder to keep dpkg from removing this directory\n",
		"/etc/crontab":             "# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# Example of job definition:\n# .---------------- minute (0 - 59)\n# |  .------------- hour (0 - 23)\n# |  |  .---------- day of month (1 - 31)\n# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n# |  |  |  |  |\n# *  *  *  *  * user-name command to be executed\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )\n#\n",
		"/etc/sudoers":             "#\n# This file MUST be edited with the 'visudo' command as root.\n#\nDefaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\nDefaults\tuse_pty\n\n# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n# Allow members of group sudo to execute any command\n%sudo\tALL=(ALL:ALL) ALL\n\n@includedir /etc/sudoers.d\n",
		"/etc/ssh/sshd_config":     "Include /etc/ssh/sshd_config.d/*.conf\n\nPermitRootLogin yes\nKbdInteractiveAuthentication yes\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n",
		"/proc/version":            "Linux version " + h.Release() + " (buildd@lcy02-amd64-080) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) " + h.kernelBuild() + "\n",
		"/proc/loadavg":            "", // made when read
		"/proc/mounts":             "", // made when read
		"/proc/self/mounts":        "",
		"/etc/fstab":               h.fstab(),
		"/proc/cpuinfo":            h.procCPUInfo(),
		"/var/log/syslog":          "",
		"/var/log/auth.log":        "",
		"/usr/bin/egrep":           "#!/bin/sh\nexec grep -E \"$@\"\n", // jammy's grep 3.7-1build1 scripts (28 bytes), no 3.8 warning
		"/usr/bin/fgrep":           "#!/bin/sh\nexec grep -F \"$@\"\n",
	} {
		h.def(p, c)
	}
	h.etcLinks(vm)
	h.def("/etc/timezone", "Etc/UTC\n")
	h.def("/usr/share/zoneinfo/Etc/UTC", tzUTC)
	h.def("/etc/ssh/ssh_config", sshConfig)
	h.def("/etc/ssh/moduli", "") // made when read
	h.Dirs = append(h.Dirs, "/etc/ssh/ssh_config.d", "/etc/ssh/sshd_config.d")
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

// cpuTopology is how the host's vCPUs sit on its cores: an Azure Dsv5 or Esv5 is hyper-threaded, so
// its two vCPUs are one core's two threads; an on-prem VM has two cores of one thread each.
func (h *Host) cpuTopology() (threads, cores int) {
	if h.azure() {
		return 2, h.ncpu() / 2
	}
	return 1, h.ncpu()
}

// coreCaches are one core's L1d, L1i and L2 caches in KiB: Ice Lake's on Azure, Cascade Lake's on-prem.
func (h *Host) coreCaches() (l1d, l1i, l2 int) {
	if _, model, _, _, _ := h.cpu(); model == 106 {
		return 48, 32, 1280
	}
	return 32, 32, 1024
}

// cpuFlags are the flags and bugs /proc/cpuinfo lists for the host's CPU as Hyper-V passes it through:
// no vmx (no nested virtualization, as lscpu shows no VT-x) and no la57 (48-bit virtual addresses).
func (h *Host) cpuFlags() (flags, bugs string) {
	const common = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx " +
		"pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology tsc_reliable nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 " +
		"pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch " +
		"invpcid_single ssbd ibrs ibpb stibp ibrs_enhanced fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid avx512f avx512dq rdseed adx smap"
	if _, model, _, _, _ := h.cpu(); model == 106 { // Ice Lake
		return common + " avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves arat avx512vbmi umip " +
				"pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid fsrm md_clear flush_l1d arch_capabilities",
			"spectre_v1 spectre_v2 spec_store_bypass swapgs mmio_stale_data eibrs_pbrsb gds bhi"
	}
	return common + " clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves arat pku ospke avx512_vnni md_clear flush_l1d arch_capabilities",
		"spectre_v1 spectre_v2 spec_store_bypass swapgs taa itlb_multihit mmio_stale_data retbleed eibrs_pbrsb gds bhi"
}

// cpuinfo is CPU n's block of /proc/cpuinfo: every field x86's show_cpuinfo prints, in its order. Its
// core and siblings are lscpu's (cpuTopology); Hyper-V hides the microcode revision.
func (h *Host) cpuinfo(n int) string {
	name, model, step, mhz, cache := h.cpu()
	threads, cores := h.cpuTopology()
	flags, bugs := h.cpuFlags()
	level := 22
	if model == 106 {
		level = 27
	}
	return fmt.Sprintf("processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: %d\nmodel name\t: %s\nstepping\t: %d\n"+
		"microcode\t: 0xffffffff\ncpu MHz\t\t: %s\ncache size\t: %d KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n"+
		"apicid\t\t: %d\ninitial apicid\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: %d\nwp\t\t: yes\nflags\t\t: %s\nbugs\t\t: %s\n"+
		"bogomips\t: %.2f\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n",
		n, model, name, step, mhz, cache, h.ncpu(), n/threads, cores, n, n, level, flags, bugs, h.bogomips())
}

// procCPUInfo is /proc/cpuinfo: a block for each CPU.
func (h *Host) procCPUInfo() string {
	var b strings.Builder
	for i := range h.ncpu() {
		b.WriteString(h.cpuinfo(i))
	}
	return b.String()
}

// container reports whether the host is a pod's container, not a VM: its secrets mount is under
// /var/run. A container runs no systemd, so it has none of a VM's /run tree, host keys or kernels.
func (h *Host) container() bool {
	for p := range h.Files {
		if strings.HasPrefix(p, "/var/run/") {
			return true
		}
	}
	return false
}

// vmRun is what systemd's units made in /run at boot: their state directories, sshd's privilege
// separation directory, root's runtime directory (root's session) and utmp, made when read.
func (h *Host) vmRun() {
	for _, d := range []struct{ p, meta string }{
		{"/run/systemd", "0755 root root"}, {"/run/systemd/system", "0755 root root"}, {"/run/systemd/journal", "0755 root root"},
		{"/run/systemd/seats", "0755 root root"}, {"/run/systemd/sessions", "0755 root root"}, {"/run/systemd/users", "0755 root root"},
		{"/run/systemd/resolve", "0755 systemd-resolve systemd-resolve"}, {"/run/systemd/netif", "0755 systemd-network systemd-network"},
		{"/run/systemd/netif/links", "0755 systemd-network systemd-network"}, {"/run/systemd/netif/leases", "0755 systemd-network systemd-network"},
		{"/run/sshd", "0755 root root"}, {"/run/dbus", "0755 root root"}, {"/run/user", "0755 root root"}, {"/run/user/0", "0700 root root"},
	} {
		h.Dirs = append(h.Dirs, d.p)
		h.setMeta(d.p, d.meta)
	}
	h.def("/run/utmp", "")
	h.setMeta("/run/utmp", "0664 root utmp")
}

// etcLinks are the image's links in /etc: os-release to the copy in /usr/lib and localtime to UTC's
// zone; on a VM resolv.conf to systemd-resolved's stub and D-Bus's machine id to systemd's. A file the
// world gave the host stays a file.
func (h *Host) etcLinks(vm bool) {
	if !h.Authored["/etc/os-release"] {
		h.Links["/etc/os-release"] = "../usr/lib/os-release"
	}
	if !h.Authored["/etc/localtime"] {
		h.Links["/etc/localtime"] = "/usr/share/zoneinfo/Etc/UTC"
	}
	resolv := stubResolv + "search " + h.searchDomain() + "\n"
	if !vm || h.Authored["/etc/resolv.conf"] {
		h.def("/etc/resolv.conf", resolv)
	} else {
		h.def("/run/systemd/resolve/stub-resolv.conf", resolv)
		h.setMeta("/run/systemd/resolve/stub-resolv.conf", "0644 systemd-resolve systemd-resolve")
		h.Links["/etc/resolv.conf"] = "../run/systemd/resolve/stub-resolv.conf"
	}
	if vm {
		h.Dirs = append(h.Dirs, "/var/lib/dbus")
		h.Links["/var/lib/dbus/machine-id"] = "/etc/machine-id"
	}
}

// sshHostKeys are the host key files ssh-keygen -A wrote at first boot. Their bytes are made when
// read, from the keys sshd presents. The RSA .pub's size is worked out here, so ls of it makes no key;
// the private file's size is the length of its bytes, which takes the key (made once, then kept).
func (h *Host) sshHostKeys() {
	for _, t := range []string{"rsa", "ecdsa", "ed25519"} {
		p := "/etc/ssh/ssh_host_" + t + "_key"
		h.def(p, "")
		h.def(p+".pub", "")
		h.setMeta(p, "0600 root root")
		h.setMeta(p+".pub", "0644 root root")
	}
	if p := "/etc/ssh/ssh_host_rsa_key.pub"; !h.Authored[p] {
		h.Sizes[p] = hostRSAPubSize(h.Hostname)
	}
}

// bootFiles are /boot as apt leaves it: the running kernel and the one before it (apt keeps two),
// with sizes as Ubuntu's builds of the flavour have them, the links to them, and grub's directory; the
// EFI partition on Azure, a server install's own /boot partition's lost+found elsewhere. Each kernel
// has its modules directory. The images' heads are made when read.
func (h *Host) bootFiles() {
	rels := []string{h.Release()}
	if old := h.prevRelease(); old != "" {
		rels = append(rels, old)
	}
	major, _ := h.kernelMajorMinor()
	// config, System.map, vmlinuz and initrd.img: the least size and the spread between builds
	sz := [4][2]int64{{261000, 2000}, {6240000, 60000}, {11710000, 200000}, {106000000, 8000000}} // a generic initrd carries every driver
	switch {
	case h.azure() && major >= 6:
		sz = [4][2]int64{{283000, 3000}, {8350000, 150000}, {14600000, 300000}, {37000000, 4000000}}
	case h.azure():
		sz = [4][2]int64{{256000, 3000}, {5990000, 120000}, {11270000, 250000}, {31000000, 4000000}}
	case major >= 6:
		sz = [4][2]int64{{287000, 2000}, {8900000, 150000}, {14900000, 300000}, {72000000, 6000000}}
	}
	for _, r := range rels {
		for i, f := range []struct{ name, meta, head string }{
			{"config-", "0644 root root", kernelConfig(r)}, {"System.map-", "0600 root root", systemMapHead},
			{"vmlinuz-", "0600 root root", ""}, {"initrd.img-", "0644 root root", ""},
		} {
			p := "/boot/" + f.name + r
			if f.head != "" {
				h.def(p, f.head)
			}
			h.Sizes[p] = sz[i][0] + int64(h.mixed(fmt.Sprint("boot-", r, i))%uint64(sz[i][1]))
			h.setMeta(p, f.meta)
		}
		h.Dirs = append(h.Dirs, "/usr/lib/modules/"+r, "/usr/lib/modules/"+r+"/kernel")
	}
	h.Links["/boot/vmlinuz"], h.Links["/boot/initrd.img"] = "vmlinuz-"+rels[0], "initrd.img-"+rels[0]
	if len(rels) > 1 {
		h.Links["/boot/vmlinuz.old"], h.Links["/boot/initrd.img.old"] = "vmlinuz-"+rels[1], "initrd.img-"+rels[1]
	}
	h.Dirs = append(h.Dirs, "/boot/grub", "/boot/grub/fonts")
	h.def("/boot/grub/grubenv", grubenv)
	h.setMeta("/boot/grub/grubenv", "0644 root root")
	if !h.azure() { // BIOS grub, and /boot on a partition of its own
		h.Dirs = append(h.Dirs, "/boot/grub/i386-pc", "/boot/lost+found")
		h.setMeta("/boot/lost+found", "0700 root root")
		return
	}
	// the vfat EFI partition, mounted fmask and dmask 0077: everything 0700 root
	for _, d := range []string{"/boot/efi", "/boot/efi/EFI", "/boot/efi/EFI/BOOT", "/boot/efi/EFI/ubuntu"} {
		h.Dirs = append(h.Dirs, d)
		h.setMeta(d, "0700 root root")
	}
	for p, n := range map[string]int64{"BOOT/BOOTX64.EFI": 955656, "BOOT/fbx64.efi": 85888, "BOOT/mmx64.efi": 856280,
		"ubuntu/shimx64.efi": 955656, "ubuntu/grubx64.efi": 2320264, "ubuntu/mmx64.efi": 856280} {
		h.Sizes["/boot/efi/EFI/"+p] = n
		h.setMeta("/boot/efi/EFI/"+p, "0700 root root")
	}
	// the agent's state and cloud-init's; its instance link needs the VM's id, which the host has no record of
	h.Dirs = append(h.Dirs, "/var/lib/waagent", "/var/lib/cloud", "/var/lib/cloud/data", "/var/lib/cloud/instances", "/var/lib/cloud/scripts")
	h.setMeta("/var/lib/waagent", "0700 root root")
}

// kernelConfig is the head of /boot/config-rel: Kconfig's header and the options checkers grep for.
// shortcut: not the other ten thousand lines; ls shows the full size.
func kernelConfig(rel string) string {
	return "#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 " + rel + " Kernel Configuration\n#\n" +
		"CONFIG_CC_VERSION_TEXT=\"x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0\"\nCONFIG_CC_IS_GCC=y\n" +
		"CONFIG_GCC_VERSION=120300\nCONFIG_CLANG_VERSION=0\nCONFIG_AS_IS_GNU=y\nCONFIG_AS_VERSION=23800\nCONFIG_LD_IS_BFD=y\n" +
		"CONFIG_LD_VERSION=23800\nCONFIG_LLD_VERSION=0\nCONFIG_CC_HAS_ASM_GOTO=y\nCONFIG_IRQ_WORK=y\nCONFIG_BUILDTIME_TABLE_SORT=y\n" +
		"CONFIG_THREAD_INFO_IN_TASK=y\n\n#\n# General setup\n#\nCONFIG_INIT_ENV_ARG_LIMIT=32\n# CONFIG_COMPILE_TEST is not set\n" +
		"# CONFIG_WERROR is not set\nCONFIG_LOCALVERSION=\"\"\n# CONFIG_LOCALVERSION_AUTO is not set\nCONFIG_BUILD_SALT=\"\"\n" +
		"CONFIG_HAVE_KERNEL_GZIP=y\nCONFIG_HAVE_KERNEL_BZIP2=y\nCONFIG_HAVE_KERNEL_LZMA=y\nCONFIG_HAVE_KERNEL_XZ=y\n" +
		"CONFIG_HAVE_KERNEL_LZO=y\nCONFIG_HAVE_KERNEL_LZ4=y\nCONFIG_HAVE_KERNEL_ZSTD=y\n# CONFIG_KERNEL_GZIP is not set\n" +
		"# CONFIG_KERNEL_BZIP2 is not set\n# CONFIG_KERNEL_LZMA is not set\n# CONFIG_KERNEL_XZ is not set\n# CONFIG_KERNEL_LZO is not set\n" +
		"# CONFIG_KERNEL_LZ4 is not set\nCONFIG_KERNEL_ZSTD=y\nCONFIG_DEFAULT_INIT=\"\"\nCONFIG_DEFAULT_HOSTNAME=\"(none)\"\n" +
		"CONFIG_SWAP=y\nCONFIG_SYSVIPC=y\nCONFIG_SYSVIPC_SYSCTL=y\nCONFIG_POSIX_MQUEUE=y\nCONFIG_POSIX_MQUEUE_SYSCTL=y\n" +
		"CONFIG_WATCH_QUEUE=y\nCONFIG_CROSS_MEMORY_ATTACH=y\nCONFIG_USELIB=y\nCONFIG_AUDIT=y\nCONFIG_HAVE_ARCH_AUDITSYSCALL=y\n" +
		"CONFIG_AUDITSYSCALL=y\n\n#\n# BPF subsystem\n#\nCONFIG_BPF_SYSCALL=y\nCONFIG_BPF_JIT=y\nCONFIG_BPF_JIT_ALWAYS_ON=y\n" +
		"CONFIG_BPF_JIT_DEFAULT_ON=y\nCONFIG_BPF_UNPRIV_DEFAULT_OFF=y\nCONFIG_BPF_LSM=y\n# end of BPF subsystem\n\n" +
		"CONFIG_PREEMPT_VOLUNTARY=y\nCONFIG_IKCONFIG=m\nCONFIG_IKCONFIG_PROC=y\nCONFIG_CGROUPS=y\nCONFIG_MEMCG=y\n" +
		"CONFIG_NAMESPACES=y\nCONFIG_UTS_NS=y\nCONFIG_TIME_NS=y\nCONFIG_IPC_NS=y\nCONFIG_USER_NS=y\nCONFIG_PID_NS=y\nCONFIG_NET_NS=y\n" +
		"CONFIG_CHECKPOINT_RESTORE=y\nCONFIG_BLK_DEV_INITRD=y\nCONFIG_KALLSYMS=y\nCONFIG_KALLSYMS_ALL=y\nCONFIG_USERFAULTFD=y\n" +
		"CONFIG_KEXEC=y\nCONFIG_KEXEC_FILE=y\nCONFIG_KEXEC_SIG=y\nCONFIG_CRASH_DUMP=y\nCONFIG_HYPERVISOR_GUEST=y\nCONFIG_PARAVIRT=y\n" +
		"CONFIG_KVM_GUEST=y\nCONFIG_RANDOMIZE_BASE=y\nCONFIG_RANDOMIZE_MEMORY=y\nCONFIG_SECCOMP=y\nCONFIG_SECCOMP_FILTER=y\n" +
		"CONFIG_STACKPROTECTOR=y\nCONFIG_STACKPROTECTOR_STRONG=y\nCONFIG_VMAP_STACK=y\nCONFIG_STRICT_KERNEL_RWX=y\n" +
		"CONFIG_STRICT_MODULE_RWX=y\nCONFIG_MODULES=y\nCONFIG_MODULE_UNLOAD=y\nCONFIG_MODULE_SIG=y\n# CONFIG_MODULE_SIG_FORCE is not set\n" +
		"CONFIG_MODULE_SIG_ALL=y\nCONFIG_MODULE_SIG_SHA512=y\nCONFIG_MODULE_SIG_HASH=\"sha512\"\nCONFIG_HYPERV=y\nCONFIG_HYPERV_UTILS=m\n" +
		"CONFIG_HYPERV_BALLOON=m\nCONFIG_HYPERV_STORAGE=m\nCONFIG_HYPERV_NET=m\nCONFIG_DEVTMPFS=y\nCONFIG_DEVTMPFS_MOUNT=y\n" +
		"CONFIG_EXT4_FS=y\nCONFIG_OVERLAY_FS=m\nCONFIG_SQUASHFS=y\nCONFIG_VFAT_FS=y\nCONFIG_TMPFS=y\nCONFIG_EFIVAR_FS=y\n" +
		"CONFIG_SECURITY=y\nCONFIG_SECURITY_NETWORK=y\nCONFIG_SECURITY_PATH=y\nCONFIG_HARDENED_USERCOPY=y\nCONFIG_FORTIFY_SOURCE=y\n" +
		"CONFIG_SECURITY_SELINUX=y\nCONFIG_SECURITY_SMACK=y\nCONFIG_SECURITY_TOMOYO=y\nCONFIG_SECURITY_APPARMOR=y\n" +
		"CONFIG_SECURITY_YAMA=y\nCONFIG_SECURITY_LANDLOCK=y\nCONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n" +
		"CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y\nCONFIG_INTEGRITY=y\nCONFIG_IMA=y\nCONFIG_EVM=y\nCONFIG_DEFAULT_SECURITY_APPARMOR=y\n" +
		"CONFIG_LSM=\"landlock,lockdown,yama,integrity,apparmor\"\n# CONFIG_KASAN is not set\nCONFIG_DEBUG_INFO_BTF=y\nCONFIG_PAHOLE_HAS_SPLIT_BTF=y\n" +
		"CONFIG_DEBUG_INFO_BTF_MODULES=y\n"
}

// systemMapHead is the head of a /boot/System.map-*: the per-CPU section's symbols that come first.
const systemMapHead = "0000000000000000 D __per_cpu_start\n0000000000000000 D fixed_percpu_data\n00000000000001e0 A kexec_control_code_size\n" +
	"0000000000001000 D cpu_debug_store\n0000000000002000 D irq_stack_backing_store\n0000000000006000 D cpu_tss_rw\n" +
	"000000000000b000 D gdt_page\n000000000000c000 d exception_stacks\n0000000000014000 d entry_stack_storage\n0000000000015000 D espfix_waddr\n"

// grubenv is grub-editenv's empty environment block, 1024 bytes.
var grubenv = func() string {
	s := "# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"
	return s + strings.Repeat("#", 1024-len(s))
}()

// tzUTC is tzdata's Etc/UTC: a TZif2 file of one zone type, UTC, with no transitions, then its TZ string.
var tzUTC = func() string {
	block := "TZif2" + strings.Repeat("\x00", 15) + // version, reserved
		"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04" + // one type, four name bytes
		"\x00\x00\x00\x00\x00\x00UTC\x00" // offset 0, not DST, name UTC
	return block + block + "\nUTC0\n"
}()

// sshConfig is openssh-client 8.9p1's /etc/ssh/ssh_config in Ubuntu 22.04, less its commented
// ProxyCommand sample: that names a reserved .example domain, which no host here may show.
const sshConfig = `
# This is the ssh client system-wide configuration file.  See
# ssh_config(5) for more information.  This file provides defaults for
# users, and the values can be changed in per-user configuration files
# or on the command line.

# Configuration data is parsed as follows:
#  1. command line options
#  2. user-specific file
#  3. system-wide file
# Any configuration value is only changed the first time it is set.
# Thus, host-specific definitions should be at the beginning of the
# configuration file, and defaults at the end.

# Site-wide defaults for some commonly used options.  For a comprehensive
# list of available options, their meanings and defaults, please see the
# ssh_config(5) man page.

Include /etc/ssh/ssh_config.d/*.conf

Host *
#   ForwardAgent no
#   ForwardX11 no
#   ForwardX11Trusted yes
#   PasswordAuthentication yes
#   HostbasedAuthentication no
#   GSSAPIAuthentication no
#   GSSAPIDelegateCredentials no
#   GSSAPIKeyExchange no
#   GSSAPITrustDNS no
#   BatchMode no
#   CheckHostIP yes
#   AddressFamily any
#   ConnectTimeout 0
#   StrictHostKeyChecking ask
#   IdentityFile ~/.ssh/id_rsa
#   IdentityFile ~/.ssh/id_dsa
#   IdentityFile ~/.ssh/id_ecdsa
#   IdentityFile ~/.ssh/id_ed25519
#   Port 22
#   Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,3des-cbc
#   MACs hmac-md5,hmac-sha1,umac-64@openssh.com
#   EscapeChar ~
#   Tunnel no
#   TunnelDevice any:any
#   PermitLocalCommand no
#   VisualHostKey no
#   RekeyLimit 1G 1h
#   UserKnownHostsFile ~/.ssh/known_hosts.d/%k
    SendEnv LANG LC_*
    HashKnownHosts yes
    GSSAPIAuthentication yes
`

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
