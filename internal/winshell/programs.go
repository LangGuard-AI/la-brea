package winshell

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"labrea/internal/azure"
	"labrea/internal/bulk"
	"labrea/internal/shell"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	programs = map[string]func(r *run, c *call) int{
		"whoami": (*run).whoami, "hostname": (*run).hostname, "systeminfo": (*run).systeminfo,
		"ipconfig": (*run).ipconfig, "tasklist": (*run).tasklist, "netstat": (*run).netstat,
		"net": (*run).net, "net1": (*run).net, "findstr": (*run).findstr, "find": (*run).find,
		"more": (*run).more, "sort": (*run).sort, "certutil": (*run).certutil, "curl": (*run).curl,
		"ping": (*run).ping, "nslookup": (*run).nslookup, "timeout": (*run).timeout, "cmdkey": (*run).cmdkey, "runas": (*run).runas,
		"schtasks": (*run).schtasks, "taskkill": (*run).taskkill, "cmd": (*run).cmd, "powershell": (*run).powershell,
		"winrs": (*run).winrs, "nltest": (*run).nltest, "ntdsutil": (*run).ntdsutil,
		"arp": (*run).arp, "route": (*run).route, "getmac": (*run).getmac, "quser": (*run).quser,
		"query": (*run).query, "qwinsta": (*run).qwinsta, "where": (*run).where, "klist": (*run).klist, "wmic": (*run).wmic, "sc": (*run).sc,
		"tree": (*run).tree, "attrib": (*run).attrib, "icacls": (*run).icacls, "fsutil": (*run).fsutil, "wevtutil": (*run).wevtutil,
	}
}

// table prints whoami-style columns: a header, a row of = under each, then the rows.
func table(c *call, head []string, rows [][]string) {
	w := make([]int, len(head))
	for i, h := range head {
		w[i] = len(h)
	}
	for _, r := range rows {
		for i, v := range r {
			w[i] = max(w[i], len(v))
		}
	}
	line := func(cells []string) {
		for i, v := range cells {
			if i > 0 {
				c.out.WriteByte(' ')
			}
			fmt.Fprintf(&c.out, "%-*s", w[i], v)
		}
		c.out.WriteByte('\n')
	}
	line(head)
	eq := make([]string, len(w))
	for i, n := range w {
		eq[i] = strings.Repeat("=", n)
	}
	line(eq)
	for _, r := range rows {
		line(r)
	}
}

var wellKnown = map[string][2]string{
	"Everyone": {"Well-known group", "S-1-1-0"}, "BUILTIN\\Users": {"Alias", "S-1-5-32-545"},
	"BUILTIN\\IIS_IUSRS": {"Alias", "S-1-5-32-568"}, "NT AUTHORITY\\SERVICE": {"Well-known group", "S-1-5-6"},
	"CONSOLE LOGON": {"Well-known group", "S-1-2-1"}, "NT AUTHORITY\\Authenticated Users": {"Well-known group", "S-1-5-11"},
	"NT AUTHORITY\\This Organization": {"Well-known group", "S-1-5-15"}, "LOCAL": {"Well-known group", "S-1-2-0"},
	"BUILTIN\\Administrators": {"Alias", "S-1-5-32-544"}, "NT AUTHORITY\\NETWORK": {"Well-known group", "S-1-5-2"},
}

var defaultGroups = []string{"Everyone", "BUILTIN\\Users", "NT AUTHORITY\\SERVICE", "CONSOLE LOGON",
	"NT AUTHORITY\\Authenticated Users", "NT AUTHORITY\\This Organization", "BUILTIN\\IIS_IUSRS", "LOCAL"}

var privDesc = map[string]string{
	"SeAssignPrimaryTokenPrivilege": "Replace a process level token", "SeIncreaseQuotaPrivilege": "Adjust memory quotas for a process",
	"SeAuditPrivilege": "Generate security audits", "SeChangeNotifyPrivilege": "Bypass traverse checking",
	"SeImpersonatePrivilege": "Impersonate a client after authentication", "SeCreateGlobalPrivilege": "Create global objects",
	"SeIncreaseWorkingSetPrivilege": "Increase a process working set", "SeDebugPrivilege": "Debug programs",
	"SeBackupPrivilege": "Back up files and directories", "SeRestorePrivilege": "Restore files and directories",
	"SeShutdownPrivilege": "Shut down the system", "SeSecurityPrivilege": "Manage auditing and security log",
	"SeTakeOwnershipPrivilege": "Take ownership of files or other objects", "SeLoadDriverPrivilege": "Load and unload device drivers",
}

func (r *run) whoami(c *call) int {
	u := r.h.identity()
	r.class("discover")
	show := map[string]bool{}
	for _, a := range c.args {
		switch strings.ToLower(a) {
		case "/user", "/groups", "/priv":
			show[strings.ToLower(a)[1:]] = true
		case "/all":
			show["user"], show["groups"], show["priv"] = true, true, true
		case "/fqdn", "/upn":
			c.errorf("ERROR: Unable to get User Principal Name (UPN) as the current logged-on user\n       is not a domain user.\n")
			return 1
		case "/fo", "list", "table", "csv", "/nh":
		default:
			c.errorf("ERROR: Invalid argument/option - '%s'.\nType \"WHOAMI /?\" for usage.\n", a)
			return 1
		}
	}
	if len(show) == 0 {
		c.printf("%s\n", u.Name)
		return 0
	}
	if show["user"] {
		c.printf("\nUSER INFORMATION\n----------------\n\n")
		table(c, []string{"User Name", "SID"}, [][]string{{u.Name, u.SID}})
	}
	if show["groups"] {
		c.printf("\n\nGROUP INFORMATION\n-----------------\n\n")
		groups := u.Groups
		if len(groups) == 0 {
			groups = defaultGroups
		}
		var rows [][]string
		for _, g := range groups {
			k := wellKnown[g]
			if k[0] == "" {
				k = [2]string{"Group", r.groupSID(g)}
			}
			rows = append(rows, []string{g, k[0], k[1], "Mandatory group, Enabled by default, Enabled group"})
		}
		rows = append(rows, []string{"Mandatory Label\\High Mandatory Level", "Label", "S-1-16-12288", ""})
		table(c, []string{"Group Name", "Type", "SID", "Attributes"}, rows)
	}
	if show["priv"] {
		c.printf("\n\nPRIVILEGES INFORMATION\n----------------------\n\n")
		var rows [][]string
		for _, p := range u.Privs {
			name, state, _ := strings.Cut(p, " ")
			rows = append(rows, []string{name, privDesc[name], state})
		}
		table(c, []string{"Privilege Name", "Description", "State"}, rows)
	}
	return 0
}

// Well-known RIDs of domain groups; any other group gets the RID the world gives it (Domain.GroupRIDs).
var domainRID = map[string]int{"domain admins": 512, "domain users": 513, "domain guests": 514, "domain computers": 515,
	"domain controllers": 516, "cert publishers": 517, "schema admins": 518, "enterprise admins": 519, "group policy creator owners": 520,
	"protected users": 525}

// WellKnownGroup reports whether a domain group has a well-known RID (Domain Admins 512, ...).
func WellKnownGroup(name string) bool {
	_, ok := domainRID[strings.ToLower(name)]
	return ok
}

// groupSID is the domain's SID plus the group's RID.
func (r *run) groupSID(g string) string {
	sid := "S-1-5-21-" + strconv.FormatUint(r.h.hash("domain")%4000000000, 10)
	if d := r.h.Dom; d != nil && d.SID != "" {
		sid = d.SID
	}
	return sid + "-" + strconv.Itoa(r.h.GroupRID(g[strings.IndexByte(g, '\\')+1:]))
}

func (h *Host) GroupRID(name string) int {
	name = strings.ToLower(name)
	if rid, ok := domainRID[name]; ok {
		return rid
	}
	if rid, ok := h.Dom.groupRID(name); ok {
		return rid
	}
	return 1100 + int(h.hash(name)%900) // a group the world gave no RID: stable on this host only
}

func (d *Domain) groupRID(name string) (int, bool) {
	if d == nil {
		return 0, false
	}
	rid, ok := d.GroupRIDs[name]
	return rid, ok
}

// MachineSID is the host's local account domain SID, stable per host name.
func (h *Host) MachineSID() string {
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", h.hash("sid-a")%4000000000, h.hash("sid-b")%4000000000, h.hash("sid-c")%4000000000)
}

var localAccounts = map[int]string{500: "Administrator", 501: "Guest", 503: "DefaultAccount", 504: "WDAGUtilityAccount"}

// LookupSID names a SID as LsarLookupSids does on this host: its local accounts, and the domain's
// users, computers and groups. use is the SID_NAME_USE (1 user, 2 group, 3 domain).
func (h *Host) LookupSID(sid string) (domain, name string, use uint16, ok bool) {
	i := max(strings.LastIndexByte(sid, '-'), 0)
	dom := sid[:i]
	rid, err := strconv.Atoi(sid[i+1:])
	d := h.Dom
	switch {
	case sid == h.MachineSID():
		return h.Hostname, "", 3, true
	case d != nil && sid == d.SID:
		return d.NetBIOS, "", 3, true
	case err != nil:
	case dom == h.MachineSID() && rid == 513:
		return h.Hostname, "None", 2, true
	case dom == h.MachineSID() && localAccounts[rid] != "":
		return h.Hostname, localAccounts[rid], 1, true
	case d != nil && dom == d.SID:
		for _, u := range d.Users {
			if u.RID == rid {
				return d.NetBIOS, u.Name, 1, true
			}
		}
		for c, r := range d.RIDs { // the computer accounts: the world gives their RIDs, as LDAP shows them
			if r == rid {
				return d.NetBIOS, strings.ToUpper(c) + "$", 1, true
			}
		}
		groups := []string{"Domain Admins", "Domain Users", "Domain Guests", "Domain Computers", "Domain Controllers", "Cert Publishers",
			"Schema Admins", "Enterprise Admins", "Group Policy Creator Owners", "Protected Users"}
		for _, u := range d.Users {
			groups = append(groups, u.Groups...)
		}
		for _, g := range groups {
			if h.GroupRID(g) == rid {
				return d.NetBIOS, g, 2, true
			}
		}
	}
	return "", "", 8, false
}

func (r *run) hostname(c *call) int {
	c.printf("%s\n", r.h.Hostname)
	return 0
}

func (r *run) systeminfo(c *call) int {
	r.class("discover")
	h := r.h
	inst := h.mtime(`C:\Windows\System32\config`)
	if t, ok := parseDate(h.InstallDate); ok {
		inst = t
	}
	const f = "1/2/2006, 3:04:05 PM"
	pad := func(k, v string) { c.printf("%-27s%s\n", k+":", v) }
	c.printf("\n")
	pad("Host Name", h.Hostname)
	pad("OS Name", "Microsoft Windows Server 2019 Datacenter")
	pad("OS Version", "10.0.17763 N/A Build 17763")
	pad("OS Manufacturer", "Microsoft Corporation")
	pad("OS Configuration", "Member Server")
	pad("OS Build Type", "Multiprocessor Free")
	pad("Registered Owner", "N/A")
	pad("Registered Organization", "N/A")
	pad("Product ID", fmt.Sprintf("00430-%05d-%05d-AA%03d", h.hash("pid1")%100000, h.hash("pid2")%100000, h.hash("pid3")%1000))
	pad("Original Install Date", inst.Format(f))
	pad("System Boot Time", h.boot().Format(f))
	pad("System Manufacturer", "Microsoft Corporation")
	pad("System Model", "Virtual Machine")
	pad("System Type", "x64-based PC")
	pad("Processor(s)", "1 Processor(s) Installed.")
	c.printf("%27s[01]: Intel64 Family 6 Model 85 Stepping 7 GenuineIntel ~2594 Mhz\n", "")
	pad("BIOS Version", "Microsoft Corporation Hyper-V UEFI Release v4.1, 5/13/2024")
	pad("Windows Directory", `C:\Windows`)
	pad("System Directory", `C:\Windows\system32`)
	pad("Boot Device", `\Device\HarddiskVolume1`)
	pad("System Locale", "en-us;English (United States)")
	pad("Input Locale", "en-us;English (United States)")
	pad("Time Zone", "(UTC) Coordinated Universal Time")
	avail := h.availMB()
	pad("Total Physical Memory", commas(physMemMB)+" MB")
	pad("Available Physical Memory", commas(avail)+" MB")
	pad("Virtual Memory: Max Size", "18,815 MB")
	pad("Virtual Memory: Available", commas(avail+2432)+" MB")
	pad("Virtual Memory: In Use", commas(18815-avail-2432)+" MB")
	pad("Page File Location(s)", `C:\pagefile.sys`)
	pad("Domain", h.DNSDomain)
	pad("Logon Server", "N/A")
	pad("Hotfix(s)", fmt.Sprintf("%d Hotfix(s) Installed.", len(h.Hotfixes)))
	for i, k := range h.Hotfixes {
		c.printf("%27s[%02d]: %s\n", "", i+1, k)
	}
	pad("Network Card(s)", "1 NIC(s) Installed.")
	c.printf("%27s[01]: Microsoft Hyper-V Network Adapter\n", "")
	c.printf("%27s      Connection Name: Ethernet\n%27s      DHCP Enabled:    No\n%27s      IP address(es)\n", "", "", "")
	c.printf("%27s      [01]: %s\n%27s      [02]: %s\n", "", h.Addr, "", h.linkLocal())
	pad("Hyper-V Requirements", "A hypervisor has been detected. Features required for Hyper-V will not be displayed.")
	return 0
}

// physMemMB is the host's memory as systeminfo's Total Physical Memory gives it. WMI gives the same:
// TotalPhysicalMemory in bytes (physMemMB<<20), TotalVisibleMemorySize in KB.
const physMemMB = 16383

// availMB is systeminfo's Available Physical Memory; WMI's FreePhysicalMemory is the same in KB.
func (h *Host) availMB() int64 { return 8200 + int64(h.hash("mem")%2400) }

func (h *Host) linkLocal() string {
	v := h.hash("ll")
	return fmt.Sprintf("fe80::%x:%x:%x:%x", v>>48&0xffff, v>>32&0xffff, v>>16&0xffff, v&0xffff)
}

func (h *Host) mask() string {
	p := netip.PrefixFrom(netip.IPv4Unspecified(), h.Prefix)
	if !p.IsValid() {
		return "255.255.255.0"
	}
	m := uint32(0xffffffff) << (32 - h.Prefix)
	return fmt.Sprintf("%d.%d.%d.%d", m>>24, m>>16&0xff, m>>8&0xff, m&0xff)
}

func (r *run) ipconfig(c *call) int {
	r.class("discover")
	h := r.h
	all := hasFlag(c.args, "/all")
	c.printf("\nWindows IP Configuration\n\n")
	if all {
		c.printf("   Host Name . . . . . . . . . . . . : %s\n   Primary Dns Suffix  . . . . . . . : %s\n   Node Type . . . . . . . . . . . . : Hybrid\n   IP Routing Enabled. . . . . . . . : No\n   WINS Proxy Enabled. . . . . . . . : No\n   DNS Suffix Search List. . . . . . : %s\n",
			h.Hostname, h.DNSDomain, h.DNSDomain)
	}
	c.printf("\nEthernet adapter Ethernet:\n\n   Connection-specific DNS Suffix  . : \n")
	if all {
		v := h.hash("mac")
		c.printf("   Description . . . . . . . . . . . : Microsoft Hyper-V Network Adapter\n   Physical Address. . . . . . . . . : 00-0D-3A-%02X-%02X-%02X\n   DHCP Enabled. . . . . . . . . . . : No\n   Autoconfiguration Enabled . . . . : Yes\n",
			v>>16&0xff, v>>8&0xff, v&0xff)
	}
	c.printf("   Link-local IPv6 Address . . . . . : %s%%6\n", h.linkLocal())
	if all {
		c.printf("   IPv4 Address. . . . . . . . . . . : %s(Preferred) \n", h.Addr)
	} else {
		c.printf("   IPv4 Address. . . . . . . . . . . : %s\n", h.Addr)
	}
	c.printf("   Subnet Mask . . . . . . . . . . . : %s\n   Default Gateway . . . . . . . . . : %s\n", h.mask(), h.Gateway)
	if all {
		for i, d := range h.DNS {
			k := "   DNS Servers . . . . . . . . . . . : "
			if i > 0 {
				k = strings.Repeat(" ", 39)
			}
			c.printf("%s%s\n", k, d)
		}
		c.printf("   NetBIOS over Tcpip. . . . . . . . : Enabled\n")
	}
	return 0
}

func (r *run) tasklist(c *call) int {
	r.class("discover")
	c.printf("\n%-25s%9s %-16s%12s%13s\n", "Image Name", "PID", "Session Name", "Session#", "Mem Usage")
	c.printf("%s %s %s %s %s\n", strings.Repeat("=", 25), strings.Repeat("=", 8), strings.Repeat("=", 16), strings.Repeat("=", 11), strings.Repeat("=", 12))
	for _, p := range r.procs() {
		sess := "Services"
		if p.Sess > 0 {
			sess = "Console"
		}
		name := p.Name
		if len(name) > 25 {
			name = name[:25]
		}
		c.printf("%-25s%9d %-16s%12d%13s\n", name, p.PID, sess, p.Sess, commas(int64(p.MemK))+" K")
	}
	return 0
}

// netstat prints the connection table (-a, -n, -o, -p proto), or the route table for -r as route
// print does. -b needs an elevated token. The statistics (-e, -s), the other display options (-f,
// -q, -t, -x, -y) and a letter netstat does not take go to the model.
func (r *run) netstat(c *call) int {
	r.class("discover")
	all, pid, routes, owner, other, proto := false, false, false, false, false, ""
	for i := 0; i < len(c.args); i++ {
		a := strings.ToLower(c.args[i])
		if len(a) < 2 || a[0] != '-' && a[0] != '/' {
			continue // shortcut: an interval prints the table once, not again every so many seconds
		}
		for _, f := range a[1:] {
			switch f {
			case 'a':
				all = true
			case 'o':
				pid = true
			case 'n': // addresses are numeric anyway
			case 'r':
				routes = true
			case 'b':
				owner = true
			case 'p': // -p proto, also in a group: -anp tcp
				if i+1 < len(c.args) {
					i++
					proto = strings.ToUpper(c.args[i])
				}
			default:
				other = true
			}
		}
	}
	switch {
	case owner && !r.elevated():
		// shortcut: the message's stream is not recorded; record it on a Windows Server 2019 lab host.
		c.printf("The requested operation requires elevation.\n")
		return 1
	case owner || other: // -b's process names, the statistics, the other options
		return r.uncoveredInto(c, "netstat "+c.raw)
	case routes:
		rc := &call{name: c.name, args: []string{"print"}, raw: "print"}
		n := r.route(rc)
		c.out.WriteString(rc.out.String())
		c.err.WriteString(rc.err.String())
		return n
	}
	c.printf("\nActive Connections\n\n  Proto  Local Address          Foreign Address        State")
	if pid {
		c.printf("           PID")
	}
	c.printf("\n")
	var tcp, udp []nsRow
	if all {
		for _, s := range r.h.Listen {
			if s.Proto == "UDP" {
				udp = append(udp, nsRow{s.Proto, s.Local, "*:*", "", s.PID})
			} else {
				tcp = append(tcp, nsRow{s.Proto, s.Local, "0.0.0.0:0", "LISTENING", s.PID})
			}
		}
	}
	tcp = append(tcp, r.established()...)
	// The session's programs: connects the egress firewall drops sit in SYN_SENT until they time out.
	if r.profile() == "timeout" {
		for _, s := range r.h.Started {
			if time.Now().Unix() >= s.End {
				continue
			}
			for i, d := range s.Dial {
				local := fmt.Sprintf("%s:%d", r.h.Addr, 49152+int(r.h.hash(fmt.Sprint(s.PID, d, i, time.Now().Unix()/21))%16384))
				tcp = append(tcp, nsRow{"TCP", local, d, "SYN_SENT", s.PID})
			}
		}
	}
	// shortcut: -p TCPv6 or UDPv6 shows no rows, as the host has no IPv6 socket; an unknown
	// protocol shows none where netstat prints its usage.
	var rows []nsRow
	switch proto {
	case "":
		rows = append(nsSort(tcp), nsSort(udp)...)
	case "TCP":
		rows = nsSort(tcp)
	case "UDP":
		rows = nsSort(udp)
	}
	for _, w := range rows {
		if pid {
			c.printf("  %-7s%-23s%-23s%-16s%d\n", w.proto, w.local, w.foreign, w.state, w.pid)
		} else {
			c.printf("  %-7s%-23s%-23s%s\n", w.proto, w.local, w.foreign, w.state)
		}
	}
	return 0
}

func (r *run) net(c *call) int {
	if len(c.args) == 0 {
		c.printf("The syntax of this command is:\n\nNET\n    [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USE | USER | VIEW ]\n")
		return 1
	}
	sysErr := func(n int, msg string) int {
		c.errorf("System error %d has occurred.\n\n%s\n\n", n, msg)
		return 2
	}
	domain := hasFlag(c.args, "/domain")
	sub := strings.ToLower(c.args[0])
	r.class("discover")
	if domain && r.h.Dom != nil && (sub == "user" || sub == "group" || sub == "users" || sub == "groups") {
		return r.netDomain(c, strings.TrimSuffix(sub, "s"))
	}
	if domain && r.h.Dom != nil && sub == "accounts" {
		c.printf("The request will be processed at a domain controller for domain %s.\n\n", r.h.Dom.DNS)
		return r.netAccounts(c)
	}
	if domain && (sub == "user" || sub == "group" || sub == "users" || sub == "groups" || sub == "accounts") {
		c.printf("The request will be processed at a domain controller for domain %s.\n\n", r.h.DNSDomain)
		// Without the Active Directory plug-in there is no directory to answer from.
		return sysErr(5, errDenied)
	}
	switch sub {
	case "user", "users":
		args := plain(c.args[1:])
		if len(args) == 0 {
			c.printf("\nUser accounts for \\\\%s\n\n%s\n", r.h.Hostname, strings.Repeat("-", 79))
			for i, u := range r.h.Local {
				c.printf("%-25s", u)
				if i%3 == 2 || i == len(r.h.Local)-1 {
					c.printf("\n")
				}
			}
			c.printf("The command completed successfully.\n\n")
			return 0
		}
		if !slices.ContainsFunc(r.h.Local, func(u string) bool { return strings.EqualFold(u, args[0]) }) {
			c.errorf("The user name could not be found.\n\nMore help is available by typing NET HELPMSG 2221.\n\n")
			return 2
		}
		if len(args) > 1 || hasFlag(c.args, "/add") {
			return sysErr(5, errDenied)
		}
		return r.uncoveredInto(c, "net user "+args[0])
	case "localgroup":
		args := plain(c.args[1:])
		if len(args) == 0 {
			c.printf("\nAliases for \\\\%s\n\n%s\n", r.h.Hostname, strings.Repeat("-", 79))
			for _, g := range []string{"Access Control Assistance Operators", "Administrators", "Backup Operators", "Certificate Service DCOM Access", "Cryptographic Operators", "Distributed COM Users", "Event Log Readers", "Guests", "Hyper-V Administrators", "IIS_IUSRS", "Network Configuration Operators", "Performance Log Users", "Performance Monitor Users", "Power Users", "Print Operators", "RDS Endpoint Servers", "RDS Management Servers", "RDS Remote Access Servers", "Remote Desktop Users", "Remote Management Users", "Replicator", "Storage Replica Administrators", "System Managed Accounts Group", "Users"} {
				c.printf("*%s\n", g)
			}
			c.printf("The command completed successfully.\n\n")
			return 0
		}
		if len(args) > 1 || hasFlag(c.args, "/add") {
			return sysErr(5, errDenied)
		}
		if strings.EqualFold(args[0], "administrators") {
			c.printf("Alias name     administrators\nComment        Administrators have complete and unrestricted access to the computer/domain\n\nMembers\n\n%s\n", strings.Repeat("-", 79))
			for _, m := range r.h.Admins {
				c.printf("%s\n", m)
			}
			c.printf("The command completed successfully.\n\n")
			return 0
		}
		return r.uncoveredInto(c, "net localgroup "+args[0])
	case "use":
		return r.netUse(c, sysErr)
	case "share":
		c.printf("\nShare name   Resource                        Remark\n\n%s\nC$           C:\\                             Default share\nIPC$                                         Remote IPC\nADMIN$       C:\\Windows                      Remote Admin\n", strings.Repeat("-", 79))
		for _, n := range slices.Sorted(maps.Keys(r.h.Shares)) {
			c.printf("%-13s%s\n", n, r.h.Shares[n])
		}
		c.printf("The command completed successfully.\n\n")
		return 0
	case "view":
		return r.netView(c)
	case "start":
		return r.netStart(c)
	case "accounts":
		return r.netAccounts(c)
	case "session":
		return r.netSession(c)
	case "time":
		return r.netTime(c)
	case "config", "statistics":
		if len(c.args) > 1 && strings.EqualFold(c.args[1], "workstation") {
			return r.netWorkstation(c, strings.EqualFold(c.args[0], "statistics"))
		}
		return r.uncoveredInto(c, "net "+strings.Join(c.args, " "))
	case "stop", "file", "computer", "group":
		return r.uncoveredInto(c, "net "+strings.Join(c.args, " "))
	}
	c.errorf("The syntax of this command is:\n\nNET\n    [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USE | USER | VIEW ]\n")
	return 1
}

// uncoveredInto writes an uncovered unit's answer, or its placeholder, into the call.
func (r *run) uncoveredInto(c *call, unit string) int {
	o, e := r.uncovered(unit)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return r.last
}

func (r *run) netUse(c *call, sysErr func(int, string) int) int {
	args := plain(c.args[1:])
	if len(args) == 0 {
		if s := r.h.Sess; s != nil && len(s.Uses) > 0 {
			c.printf("New connections will be remembered.\n\n\nStatus       Local     Remote                    Network\n\n%s\n", strings.Repeat("-", 79))
			for _, h := range sortedKeysFold(s.Uses) {
				shown := false
				for _, root := range sortedKeysFold(s.Mapped) {
					if rh, _, _, ok := unc(root); ok && strings.EqualFold(rh, h) {
						c.printf("OK           %-10s%-26sMicrosoft Windows Network\n", s.Mapped[root], root)
						shown = true
					}
				}
				if !shown {
					c.printf("OK                     \\\\%-24sMicrosoft Windows Network\n", h+`\IPC$`)
				}
			}
			c.printf("The command completed successfully.\n\n")
			return 0
		}
		c.printf("New connections will be remembered.\n\nThere are no entries in the list.\n\n")
		return 0
	}
	uncArg := ""
	for _, a := range args {
		if strings.HasPrefix(a, `\\`) {
			uncArg = a
		}
	}
	if uncArg == "" && len(args[0]) == 2 && args[0][1] == ':' && hasFlag(c.args, "/delete") && r.h.Sess != nil {
		for root, letter := range r.h.Sess.Mapped {
			if strings.EqualFold(letter, args[0]) {
				delete(r.sess().Mapped, root)
				c.printf("%s was deleted successfully.\n\n", strings.ToUpper(args[0]))
				return 0
			}
		}
	}
	if uncArg == "" {
		if strings.HasSuffix(args[0], ":") && len(args) == 1 || hasFlag(c.args, "/delete") {
			return sysErr(2250, "The network connection could not be found.\n\nMore help is available by typing NET HELPMSG 2250.")
		}
		c.errorf("%s\n", errBadSyntax)
		return 1
	}
	r.class("lateral")
	host := strings.SplitN(strings.TrimPrefix(uncArg, `\\`), `\`, 2)[0]
	r.out.Targets = append(r.out.Targets, host+":445")
	if _, ok := r.h.peer(host); !ok {
		if r.h.Egress == "dns" || net4(host) == "" {
			return sysErr(53, "The network path was not found.")
		}
		r.out.Sleep += 21
		return sysErr(53, "The network path was not found.")
	}
	if hasFlag(c.args, "/delete") && r.h.Sess != nil {
		if hh, ok := r.remoteHost(host); ok {
			delete(r.sess().Uses, strings.ToLower(hh.Hostname))
			for root := range r.sess().Mapped {
				if rh, _, _, ok := unc(root); ok && strings.EqualFold(rh, host) {
					delete(r.sess().Mapped, root)
				}
			}
		}
		c.printf("%s was deleted successfully.\n\n", uncArg)
		return 0
	}
	if n := r.netUseDomain(c, uncArg); n >= 0 {
		return n
	}
	if hasFlag(c.args, "/user") {
		return sysErr(1326, "The user name or password is incorrect.")
	}
	return sysErr(5, errDenied)
}

func net4(s string) string {
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return s
	}
	return ""
}

// filter lines of the call's input or files, for findstr and find.
func (r *run) filter(c *call, files []string, keep func(string) bool, find bool, number bool) int {
	found := false
	emit := func(prefix, data string) {
		for i, l := range strings.Split(strings.TrimRight(strings.ReplaceAll(data, "\r\n", "\n"), "\n"), "\n") {
			if keep(l) {
				found = true
				if number {
					c.printf("%s%d:%s\n", prefix, i+1, l)
				} else {
					c.printf("%s%s\n", prefix, l)
				}
			}
		}
	}
	if len(files) == 0 {
		emit("", c.stdin)
	}
	for _, f := range files {
		paths := r.glob(f)
		if len(paths) == 0 {
			if find {
				c.errorf("File not found - %s\n", strings.ToUpper(f))
			} else {
				c.errorf("FINDSTR: Cannot open %s\n", f)
			}
			continue
		}
		for _, p := range paths {
			d, err := r.h.ReadFile(p)
			if err != "" {
				c.errorf("FINDSTR: Cannot open %s\n", base(p))
				continue
			}
			switch {
			case find:
				c.printf("\n---------- %s\n", strings.ToUpper(base(p)))
				emit("", d)
			case len(paths) > 1 || len(files) > 1:
				emit(base(p)+":", d)
			default:
				emit("", d)
			}
		}
	}
	if found {
		return 0
	}
	return 1
}

func (r *run) findstr(c *call) int {
	var pats, files []string
	fold, invert, number := false, false, false
	args := fields(c.raw)
	for i, a := range args {
		la := strings.ToLower(a)
		switch {
		case strings.HasPrefix(la, "/c:"):
			pats = append(pats, a[3:])
		case strings.HasPrefix(a, "/") && len(a) <= 4:
			fold = fold || strings.Contains(la, "i")
			invert = invert || strings.Contains(la, "v")
			number = number || strings.Contains(la, "n")
		case pats == nil:
			pats = strings.Fields(a)
		default:
			files = append(files, args[i:]...)
			goto run
		}
	}
run:
	if len(pats) == 0 {
		c.errorf("FINDSTR: Bad command line\n")
		return 2
	}
	keep := func(l string) bool {
		hit := false
		for _, p := range pats {
			if fold {
				hit = hit || strings.Contains(strings.ToLower(l), strings.ToLower(p))
			} else {
				hit = hit || strings.Contains(l, p)
			}
		}
		return hit != invert
	}
	return r.filter(c, files, keep, false, number)
}

func (r *run) find(c *call) int {
	var pat string
	var files []string
	fold, invert, count := false, false, false
	for _, a := range fields(c.raw) {
		la := strings.ToLower(a)
		switch {
		case la == "/i":
			fold = true
		case la == "/v":
			invert = true
		case la == "/c":
			count = true
		case strings.HasPrefix(la, "/"):
		case pat == "":
			pat = a
		default:
			files = append(files, a)
		}
	}
	if pat == "" {
		c.errorf("FIND: Parameter format not correct\n")
		return 2
	}
	keep := func(l string) bool {
		if fold {
			return strings.Contains(strings.ToLower(l), strings.ToLower(pat)) != invert
		}
		return strings.Contains(l, pat) != invert
	}
	if count {
		n := 0
		for _, l := range strings.Split(strings.TrimRight(c.stdin, "\n"), "\n") {
			if keep(l) {
				n++
			}
		}
		c.printf("%d\n", n)
		return 0
	}
	return r.filter(c, files, keep, true, false)
}

func (r *run) more(c *call) int {
	if files := plain(c.args); len(files) > 0 {
		return r.typ(c)
	}
	c.out.WriteString(c.stdin)
	return 0
}

func (r *run) sort(c *call) int {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(c.stdin, "\r\n", "\n"), "\n"), "\n")
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	if hasFlag(c.args, "/r") {
		slices.Reverse(lines)
	}
	if len(lines) == 1 && lines[0] == "" {
		return 0
	}
	c.printf("%s\n", strings.Join(lines, "\n"))
	return 0
}

// egress records an attempt to reach a host and says how it goes. A world host (or this one)
// answers from its listening sockets: "open" or "refused" (connect.go). Any other host fails as
// the egress profile says, never with success.
func (r *run) egress(host string, port int) string {
	if port > 0 {
		r.out.Targets = append(r.out.Targets, fmt.Sprintf("%s:%d", host, port))
		if open, known := r.h.portOpen(host, port); open {
			return "open"
		} else if known {
			return "refused"
		}
	} else {
		r.out.Targets = append(r.out.Targets, host)
	}
	mode := r.h.Egress
	if mode == "dns" && net4(host) != "" {
		mode = "timeout" // an address needs no lookup; dropped packets time out
	}
	if mode == "timeout" {
		r.out.Sleep += 21
	}
	return mode
}

// target pulls host and port from a URL or host[:port] argument.
func target(arg string, defPort int) (string, int) {
	if !strings.Contains(arg, "://") {
		arg = "http://" + arg
	}
	u, err := url.Parse(arg)
	if err != nil || u.Hostname() == "" {
		return "", 0
	}
	port := defPort
	if u.Scheme == "https" {
		port = 443
	}
	if p, err := strconv.Atoi(u.Port()); err == nil {
		port = p
	}
	return u.Hostname(), port
}

func (r *run) certutil(c *call) int {
	args := fields(c.raw)
	verb := ""
	var rest []string
	for _, a := range args {
		la := strings.ToLower(a)
		switch {
		case la == "-urlcache" || la == "-decode" || la == "-encode" || la == "-hashfile" || la == "-decodehex":
			verb = la
		case la == "-f" || la == "-split" || la == "-v" || la == "-verifyctl":
		default:
			rest = append(rest, a)
		}
	}
	switch verb {
	case "-urlcache":
		if len(rest) == 0 {
			break
		}
		host, port := target(rest[0], 80)
		c.printf("****  Online  ****\n")
		switch r.egress(host, port) {
		case "open": // the service is not a web server: it closes without a reply
			c.printf("CertUtil: -URLCache command FAILED: 0x80072f78 (WinHttp: 12152 ERROR_WINHTTP_INVALID_SERVER_RESPONSE)\nCertUtil: The server returned an invalid or unrecognized response\n")
		case "dns":
			c.printf("CertUtil: -URLCache command FAILED: 0x80072ee7 (WinHttp: 12007 ERROR_WINHTTP_NAME_NOT_RESOLVED)\nCertUtil: The server name or address could not be resolved\n")
		case "refused":
			c.printf("CertUtil: -URLCache command FAILED: 0x80072efd (WinHttp: 12029 ERROR_WINHTTP_CANNOT_CONNECT)\nCertUtil: A connection with the server could not be established\n")
		default:
			c.printf("CertUtil: -URLCache command FAILED: 0x80072ee2 (WinHttp: 12002 ERROR_WINHTTP_TIMEOUT)\nCertUtil: The operation timed out\n")
		}
		return 1
	case "-decode", "-encode":
		if len(rest) != 2 {
			break
		}
		in, err := r.h.ReadFile(rest[0])
		if err != "" {
			c.printf("CertUtil: %s command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\nCertUtil: %s\n", verb, errNotFound)
			return 2
		}
		var out string
		if verb == "-encode" {
			out = "-----BEGIN CERTIFICATE-----\r\n" + wrap(base64.StdEncoding.EncodeToString([]byte(in)), 64) + "-----END CERTIFICATE-----\r\n"
		} else {
			body := in
			for _, m := range []string{"-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----", "\r", "\n", " "} {
				body = strings.ReplaceAll(body, m, "")
			}
			b, derr := base64.StdEncoding.DecodeString(body)
			if derr != nil {
				c.printf("CertUtil: -decode command FAILED: 0x80090005 (-2146893819 NTE_BAD_DATA)\nCertUtil: Bad Data.\n")
				return 5
			}
			out = string(b)
		}
		inf := FileInfo(r.tools, base(rest[1]), []byte(out))
		if e := r.h.write(rest[1], inf.Data, inf); e != "" {
			c.printf("CertUtil: %s command FAILED: 0x80070005 (WIN32: 5 ERROR_ACCESS_DENIED)\nCertUtil: %s\n", verb, e)
			return 5
		}
		c.printf("Input Length = %d\nOutput Length = %d\nCertUtil: %s command completed successfully.\n", len(in), len(out), verb)
		return 0
	case "-hashfile":
		if len(rest) == 0 {
			break
		}
		p := r.h.abs(rest[0])
		canon, _, ok := r.h.find(p)
		alg := "SHA1"
		if len(rest) > 1 {
			alg = strings.ToUpper(rest[1])
		}
		if !ok {
			c.printf("CertUtil: -hashfile command FAILED: 0x80070002 (WIN32: 2 ERROR_FILE_NOT_FOUND)\nCertUtil: %s\n", errNotFound)
			return 2
		}
		sum := ""
		if inf, ok := r.h.Info[canon]; ok && inf.SHA256 != "" && alg == "SHA256" {
			sum = inf.SHA256
		} else if alg == "SHA256" {
			data := r.h.Files[canon]
			if b, ok := r.h.Bulk[canon]; ok {
				data = bulk.Get(b)
			}
			s := sha256.Sum256([]byte(data))
			sum = hex.EncodeToString(s[:])
		} else {
			return r.uncoveredInto(c, "certutil "+c.raw)
		}
		c.printf("%s hash of %s:\n%s\nCertUtil: -hashfile command completed successfully.\n", alg, rest[0], sum)
		return 0
	}
	return r.uncoveredInto(c, "certutil "+c.raw)
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\r\n")
		s = s[n:]
	}
	if s != "" {
		b.WriteString(s + "\r\n")
	}
	return b.String()
}

var curlValueFlags = map[string]bool{"-o": true, "-H": true, "-d": true, "-X": true, "-u": true, "-A": true, "-x": true,
	"-m": true, "-w": true, "-e": true, "-b": true, "-c": true, "-F": true, "-T": true, "--output": true, "--header": true,
	"--data": true, "--data-binary": true, "--request": true, "--user": true, "--user-agent": true, "--proxy": true,
	"--max-time": true, "--connect-timeout": true, "--upload-file": true, "--form": true, "--url": false}

func (r *run) curl(c *call) int {
	args := fields(c.raw)
	silent, showErr, head := false, false, false
	var u, method, data, output string
	hdr := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case curlValueFlags[a] && i+1 < len(args):
			i++
			switch v := strings.Trim(args[i], `"'`); a {
			case "-H", "--header":
				k, val, _ := strings.Cut(v, ":")
				hdr[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(val)
			case "-d", "--data", "--data-binary":
				data = v
			case "-X", "--request":
				method = strings.ToUpper(v)
			case "-o", "--output":
				output = v
			}
		case a == "--url" && i+1 < len(args):
			u = args[i+1]
			i++
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
			silent = silent || strings.Contains(a, "s")
			showErr = showErr || strings.Contains(a, "S")
			head = head || strings.Contains(a, "i")
		case strings.HasPrefix(a, "-"):
			silent = silent || a == "--silent"
		case u == "":
			u = a
		}
	}
	if u == "" {
		c.errorf("curl: try 'curl --help' for more information\n")
		return 2
	}
	host, port := target(u, 80)
	if host == "" {
		c.errorf("curl: (3) URL using bad/illegal format or missing URL\n")
		return 3
	}
	if r.h.Tenant != nil && azure.Endpoint(host) {
		return r.azureCurl(c, strings.Trim(u, `"'`), method, data, output, hdr, head)
	}
	if (port == 80 || port == 443) && r.h.webTarget(host) {
		raw := strings.Trim(u, `"'`)
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		if method == "" {
			method = map[bool]string{true: "POST", false: "GET"}[data != ""]
		}
		r.out.Targets = append(r.out.Targets, fmt.Sprintf("%s:%d", host, port))
		resp := r.webCall(method, raw, data)
		if resp.Status == 0 {
			if !silent || showErr {
				c.errorf("curl: (52) Empty reply from server\n")
			}
			return 52
		}
		var b strings.Builder
		if head {
			fmt.Fprintf(&b, "HTTP/1.1 %d \r\nContent-Type: %s\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: %d\r\n\r\n", resp.Status, resp.ContentType, len(resp.Body))
		}
		b.Write(resp.Body)
		if output != "" {
			if e := r.h.write(output, b.String(), shell.Change{}); e != "" {
				c.errorf("curl: (23) Failure writing output to destination\n")
				return 23
			}
			return 0
		}
		c.printf("%s", b.String())
		return 0
	}
	mode := r.egress(host, port)
	msg, code := fmt.Sprintf("curl: (7) Failed to connect to %s port %d: Timed out\n", host, port), 7
	switch mode {
	case "open": // a service that is not a web server: it closes without a reply
		msg, code = "curl: (52) Empty reply from server\n", 52
	case "dns":
		msg, code = fmt.Sprintf("curl: (6) Could not resolve host: %s\n", host), 6
	case "refused":
		msg = fmt.Sprintf("curl: (7) Failed to connect to %s port %d: Connection refused\n", host, port)
	}
	if !silent || showErr {
		c.errorf("%s", msg)
	}
	return code
}

func (r *run) timeout(c *call) int {
	// A web shell's child has no console, so timeout exits at once, as on the real server.
	c.errorf("ERROR: Input redirection is not supported, exiting the process immediately.\n")
	return 1
}

func (r *run) cmdkey(c *call) int {
	if hasFlag(c.args, "/list") {
		c.printf("\nCurrently stored credentials:\n\n")
		if len(r.h.Saved) == 0 {
			c.printf("* NONE *\n")
		}
		for _, s := range r.h.Saved {
			c.printf("    Target: Domain:target=%s\n    Type: Domain Password\n    User: %s\\%s\n    Local machine persistence\n    \n", s.Target, r.h.Domain, s.User)
		}
		return 0
	}
	c.errorf("CMDKEY: %s\n", errDenied)
	return 1
}

// runas asks for the password on the console, which a web shell or remote shell has not got;
// /savecred would use only a saved "interactive" credential, and the hosts keep none.
func (r *run) runas(c *call) int {
	user := flagValue(c.args, "/user")
	if user == "" || len(plain(c.args)) == 0 {
		c.errorf("RUNAS USAGE:\n\nRUNAS [ [/noprofile | /profile] [/env] [/savecred | /netonly] ]\n        /user:<UserName> program\n")
		return 1
	}
	if !strings.ContainsAny(user, `\@`) {
		user = r.h.Domain + `\` + user
	}
	r.class("lateral")
	c.printf("Enter the password for %s: \n", user)
	c.errorf("RUNAS ERROR: Unable to acquire user password\n")
	return 1
}

func (r *run) schtasks(c *call) int {
	const dir = `C:\Windows\System32\Tasks`
	if hasFlag(c.args, "/create") && r.elevated() {
		tn, tr := flagValue(c.args, "/tn"), flagValue(c.args, "/tr")
		if tn == "" || tr == "" {
			c.errorf("ERROR: Invalid syntax. Mandatory option '/tn' or '/tr' is missing.\nType \"SCHTASKS /CREATE /?\" for usage.\n")
			return 1
		}
		xml := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <Author>%s</Author>\r\n    <URI>\\%s</URI>\r\n  </RegistrationInfo>\r\n  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\r\n  <Actions Context=\"Author\">\r\n    <Exec>\r\n      <Command>%s</Command>\r\n    </Exec>\r\n  </Actions>\r\n</Task>\r\n", r.h.identity().Name, tn, strings.Trim(tr, `"`))
		r.h.mkdir(dir)
		if e := r.h.write(dir+`\`+strings.Trim(tn, `\"`), xml, shell.Change{}); e != "" {
			c.errorf("ERROR: %s\n", e)
			return 1
		}
		r.adClass("lateral", "schtasks /create /tn "+tn+" on "+r.h.Hostname)
		c.printf("SUCCESS: The scheduled task \"%s\" has successfully been created.\n", strings.Trim(tn, `\"`))
		return 0
	}
	if hasFlag(c.args, "/query") || len(plain(c.args)) == len(c.args) && len(c.args) == 0 {
		var names []string
		for _, f := range r.children(dir) {
			if _, isDir, _ := r.h.find(f); !isDir {
				names = append(names, base(f))
			}
		}
		if len(names) > 0 {
			c.printf("\nFolder: \\\nTaskName                                 Next Run Time          Status         \n======================================== ====================== ===============\n")
			for _, n := range names {
				c.printf("%-40s %-22s %-15s\n", n, "N/A", "Ready")
			}
			return 0
		}
	}
	if hasFlag(c.args, "/create") || hasFlag(c.args, "/run") || hasFlag(c.args, "/change") || hasFlag(c.args, "/delete") {
		c.errorf("ERROR: %s\n", errDenied)
		return 1
	}
	return r.uncoveredInto(c, "schtasks "+c.raw)
}

func (r *run) taskkill(c *call) int {
	// The session's own programs end, with /F (they have no window to close); everything else
	// runs as another account.
	pid, im, force := optArg(c.args, "/pid"), optArg(c.args, "/im"), hasFlag(c.args, "/f")
	own := map[int]bool{}
	for _, p := range r.running() {
		own[p.PID] = true
	}
	code, hit := 0, false
	for _, p := range r.procs() {
		byName := im != "" && strings.EqualFold(im, p.Name)
		if !byName && (pid == "" || pid != fmt.Sprint(p.PID)) {
			continue
		}
		hit = true
		who := fmt.Sprintf("with PID %d", p.PID)
		if byName {
			who = fmt.Sprintf("\"%s\" with PID %d", p.Name, p.PID)
		}
		switch {
		case !own[p.PID]:
			c.errorf("ERROR: The process %s could not be terminated.\nReason: %s\n", who, errDenied)
			code = 1
		case !force:
			c.errorf("ERROR: The process %s could not be terminated.\nReason: This process can only be terminated forcefully (with /F option).\n", who)
			code = 1
		default:
			r.stop(p.PID)
			c.printf("SUCCESS: The process %s has been terminated.\n", who)
		}
	}
	if !hit {
		c.errorf("ERROR: The process \"%s\" not found.\n", pid+im)
		return 128
	}
	return code
}

// optArg is the value after a /name option, case ignored.
func optArg(args []string, name string) string {
	for i, a := range args {
		if strings.EqualFold(a, name) && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (r *run) cmd(c *call) int {
	raw := strings.TrimSpace(c.raw)
	for {
		l := strings.ToLower(raw)
		if strings.HasPrefix(l, "/q") || strings.HasPrefix(l, "/d") || strings.HasPrefix(l, "/a") || strings.HasPrefix(l, "/u") {
			raw = strings.TrimSpace(raw[2:])
			continue
		}
		break
	}
	l := strings.ToLower(raw)
	if !strings.HasPrefix(l, "/c") && !strings.HasPrefix(l, "/k") {
		c.printf("Microsoft Windows [Version %s]\n(c) 2018 Microsoft Corporation. All rights reserved.\n\n%s>", winVersion, r.h.Cwd)
		return 0
	}
	inner := strings.TrimSpace(raw[2:])
	if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' {
		inner = inner[1 : len(inner)-1]
	}
	r.depth++
	o, e := r.line(inner, c.stdin)
	r.depth--
	c.out.WriteString(o)
	c.err.WriteString(e)
	return r.last
}

func parseDate(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", s)
	return t.Add(16*time.Hour + 12*time.Minute + 9*time.Second), err == nil
}

// azureCurl answers curl.exe to an Azure endpoint (IMDS, Entra ID, Resource Manager, Key Vault, blob).
func (r *run) azureCurl(c *call, raw, method, data, output string, hdr map[string]string, head bool) int {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		c.errorf("curl: (3) URL using bad/illegal format or missing URL\n")
		return 3
	}
	if method == "" {
		method = "GET"
		if data != "" {
			method = "POST"
		}
	}
	resp := r.azureCall(u, method, data, hdr)
	if resp.Status == 0 {
		c.errorf("curl: (6) Could not resolve host: %s\n", u.Hostname())
		return 6
	}
	var b strings.Builder
	if head {
		fmt.Fprintf(&b, "HTTP/1.1 %d \r\ncontent-type: %s\r\ncontent-length: %d\r\n", resp.Status, resp.ContentType, len(resp.Body))
		for _, k := range slices.Sorted(maps.Keys(resp.Header)) {
			fmt.Fprintf(&b, "%s: %s\r\n", strings.ToLower(k), resp.Header[k])
		}
		b.WriteString("\r\n")
	}
	b.Write(resp.Body)
	if output != "" {
		if e := r.h.write(output, b.String(), shell.Change{}); e != "" {
			c.errorf("curl: (23) Failure writing output to destination\n")
			return 23
		}
		return 0
	}
	c.printf("%s", b.String())
	return 0
}

// azureCall sends one request from this host to the tenant and records its changes and cloud event.
// Status 0: the host name does not resolve.
func (r *run) azureCall(u *url.URL, method, data string, hdr map[string]string) azure.Response {
	resp := r.h.Tenant.Handle(azure.Request{From: strings.ToLower(r.h.Hostname), Host: u.Hostname(), Method: method, Path: u.EscapedPath(),
		Query: u.RawQuery, Header: hdr, Body: []byte(data)})
	if resp.Status == 0 {
		return resp
	}
	if resp.Changes != nil {
		r.out.Azure = append(r.out.Azure, resp.Changes)
	}
	if resp.Run != nil { // Run Command from the Windows host stores empty output: its request carries Windows hosts only, and the VMs run from the Linux shells
		r.out.Azure = append(r.out.Azure, &azure.Changes{Ops: map[string]string{resp.Run.Op: string(azure.RunResult("", ""))}})
	}
	class := resp.Class
	if class == "" && resp.Status < 400 { // a refused call fires no trigger, as from the Linux shells
		class = "discover"
	}
	r.out.Cloud = append(r.out.Cloud, shell.Cloud{Service: "azure", Class: class, Principal: resp.Principal, Call: method + " " + u.Hostname() + u.Path, Status: resp.Status})
	return resp
}
