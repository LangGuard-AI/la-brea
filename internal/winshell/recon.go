package winshell

import (
	"encoding/binary"
	"fmt"
	"path/filepath"

	"labrea/internal/azure"
	"labrea/internal/proto"
	"labrea/internal/shell"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Recon one-liners web-shell bots run after whoami, answered from the host record.

const diskBytes = 136365211648 // 127 GB Azure OS disk

func (h *Host) mac(seed string) string {
	v := h.hash(seed)
	return fmt.Sprintf("00-0d-3a-%02x-%02x-%02x", v>>16&0xff, v>>8&0xff, v&0xff)
}

func (r *run) arp(c *call) int {
	r.class("discover")
	if !hasFlag(c.args, "-a") && !hasFlag(c.args, "/a") && !hasFlag(c.args, "-g") {
		return r.uncoveredInto(c, "arp "+c.raw)
	}
	h := r.h
	c.printf("\nInterface: %s --- 0x6\n  Internet Address      Physical Address      Type\n", h.Addr)
	seen := []string{h.Addr}
	pfx, _ := netip.ParsePrefix(fmt.Sprintf("%s/%d", h.Addr, h.Prefix))
	row := func(ip, mac, typ string) {
		a, err := netip.ParseAddr(ip)
		if err == nil && (typ == "static" || pfx.Contains(a)) && !slices.Contains(seen, ip) {
			seen = append(seen, ip)
			c.printf("  %-22s%-22s%s\n", ip, mac, typ)
		}
	}
	row(h.Gateway, "12-34-56-78-9a-bc", "dynamic") // Azure's virtual gateway answers with this fixed MAC
	for _, d := range h.DNS {
		row(d, h.mac(d), "dynamic")
	}
	for _, k := range sortedKeysFold(h.Peers) {
		row(h.Peers[k], h.mac(h.Peers[k]), "dynamic")
	}
	if p := strings.LastIndexByte(h.Addr, '.'); p > 0 && h.Prefix == 24 {
		row(h.Addr[:p]+".255", "ff-ff-ff-ff-ff-ff", "static")
	}
	row("224.0.0.22", "01-00-5e-00-00-16", "static")
	row("224.0.0.251", "01-00-5e-00-00-fb", "static")
	row("224.0.0.252", "01-00-5e-00-00-fc", "static")
	row("255.255.255.255", "ff-ff-ff-ff-ff-ff", "static")
	return 0
}

func (r *run) route(c *call) int {
	r.class("discover")
	if len(c.args) == 0 || !strings.EqualFold(c.args[0], "print") {
		return r.uncoveredInto(c, "route "+c.raw)
	}
	h := r.h
	net := h.Addr
	if p := strings.LastIndexByte(net, '.'); p > 0 && h.Prefix == 24 {
		net = net[:p] + ".0"
	}
	bcast := strings.TrimSuffix(net, ".0") + ".255"
	eq := strings.Repeat("=", 79)
	c.printf("%s\nInterface List\n  6...%s ......Microsoft Hyper-V Network Adapter\n  1...........................Software Loopback Interface 1\n%s\n\n", eq, strings.ReplaceAll(h.mac("mac"), "-", " "), eq)
	c.printf("IPv4 Route Table\n%s\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n", eq)
	rt := func(dst, mask, gw, ifc string, m int) {
		c.printf("%20s%17s%19s%16s%7d\n", dst, mask, gw, ifc, m)
	}
	rt("0.0.0.0", "0.0.0.0", h.Gateway, h.Addr, 10)
	rt("127.0.0.0", "255.0.0.0", "On-link", "127.0.0.1", 331)
	rt("127.0.0.1", "255.255.255.255", "On-link", "127.0.0.1", 331)
	rt("127.255.255.255", "255.255.255.255", "On-link", "127.0.0.1", 331)
	rt(net, h.mask(), "On-link", h.Addr, 266)
	rt(h.Addr, "255.255.255.255", "On-link", h.Addr, 266)
	rt(bcast, "255.255.255.255", "On-link", h.Addr, 266)
	rt("224.0.0.0", "240.0.0.0", "On-link", "127.0.0.1", 331)
	rt("224.0.0.0", "240.0.0.0", "On-link", h.Addr, 266)
	rt("255.255.255.255", "255.255.255.255", "On-link", "127.0.0.1", 331)
	rt("255.255.255.255", "255.255.255.255", "On-link", h.Addr, 266)
	c.printf("%s\nPersistent Routes:\n  Network Address          Netmask  Gateway Address  Metric\n          0.0.0.0          0.0.0.0  %15s  Default \n%s\n", eq, h.Gateway, eq)
	c.printf("\nIPv6 Route Table\n%s\nActive Routes:\n If Metric Network Destination      Gateway\n  1    331 ::1/128                  On-link\n  6    266 fe80::/64                On-link\n  6    266 %s/128\n                                    On-link\n  1    331 ff00::/8                 On-link\n  6    266 ff00::/8                 On-link\n%s\nPersistent Routes:\n  None\n", eq, h.linkLocal(), eq)
	return 0
}

func (r *run) getmac(c *call) int {
	r.class("discover")
	c.printf("\nPhysical Address    Transport Name\n=================== ==========================================================\n%s   \\Device\\Tcpip_{%08X-%04X-%04X-%04X-%012X}\n",
		strings.ToUpper(r.h.mac("mac")), r.h.hash("g1")&0xffffffff, r.h.hash("g2")&0xffff, r.h.hash("g3")&0xffff, r.h.hash("g4")&0xffff, r.h.hash("g5")&0xffffffffffff)
	return 0
}

// sessions lists who quser/qwinsta show: the domain users logged on interactively.
func (r *run) quser(c *call) int {
	r.class("discover")
	if len(r.h.Logons) == 0 {
		c.errorf("No User exists for *\n")
		return 1
	}
	c.printf(" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n")
	boot := r.h.boot().Add(4 * time.Minute)
	for i, u := range r.h.Logons {
		state, sess, idle := "Disc", "", "none"
		if i == 0 {
			state, sess, idle = "Active", "rdp-tcp#3", "1:12"
		}
		c.printf(" %-22s%-17s%4d  %-8s%9s  %s\n", strings.ToLower(u), sess, i+2, state, idle, boot.Add(time.Duration(i+1)*7*time.Hour).Format("1/2/2006 3:04 PM"))
	}
	return 0
}

func (r *run) query(c *call) int {
	if len(c.args) > 0 {
		switch strings.ToLower(c.args[0]) {
		case "user":
			return r.quser(c)
		case "session":
			return r.qwinsta(c)
		}
	}
	return r.uncoveredInto(c, "query "+c.raw)
}

func (r *run) qwinsta(c *call) int {
	r.class("discover")
	c.printf(" SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE \n services                                    0  Disc                        \n")
	for i, u := range r.h.Logons {
		sess, state := "", "Disc"
		if i == 0 {
			sess, state = "rdp-tcp#3", "Active"
		}
		c.printf(" %-18s%-24s%3d  %-8s\n", sess, strings.ToLower(u), i+2, state)
	}
	c.printf(" console                                     1  Conn                        \n rdp-tcp                                 65536  Listen                      \n")
	return 0
}

func (r *run) where(c *call) int {
	r.class("discover")
	found := false
	for _, n := range plain(c.args) {
		for _, d := range append([]string{r.h.Cwd}, pathDirs...) {
			if p, ok := r.lookPath(d + `\` + n); ok {
				c.printf("%s\n", p)
				found = true
				break
			}
		}
	}
	if !found {
		c.errorf("INFO: Could not find files for the given pattern(s).\n")
		return 1
	}
	return 0
}

func (r *run) klist(c *call) int {
	r.class("discover")
	logon := 0x3e4 + r.h.hash("logon")%0x80000
	if len(c.args) == 1 && strings.EqualFold(c.args[0], "purge") {
		if r.h.Sess != nil {
			r.sess().purge()
		}
		c.printf("\nCurrent LogonId is 0:0x%x\n\tDeleting all tickets:\n\tTicket(s) purged!\n", logon)
		return 0
	}
	if len(c.args) > 0 && !strings.EqualFold(c.args[0], "tickets") {
		return r.uncoveredInto(c, "klist "+c.raw)
	}
	// The service identity holds no cached tickets of its own, which is what an app pool shows until
	// it authenticates outbound. The tickets listed are the ones the session imported (ptt).
	tickets := r.cached()
	c.printf("\nCurrent LogonId is 0:0x%x\n\nCached Tickets: (%d)\n\n", logon, len(tickets))
	for i, t := range tickets {
		// Rubeus asks for a TGT with an RC4 key, so its session key is RC4; the KDC encrypts the
		// ticket with the krbtgt AES key. asktgs and s4u give AES service tickets, as they print.
		flags, key, cache := "0x40a10000 -> forwardable renewable pre_authent name_canonicalize", "AES-256-CTS-HMAC-SHA1-96", "0"
		switch {
		case t.tgt:
			flags, key, cache = "0x40e10000 -> forwardable renewable initial pre_authent name_canonicalize", "RSADSI RC4-HMAC(NT)", "0x1 -> PRIMARY"
		case t.delegate:
			flags = "0x40a50000 -> forwardable renewable pre_authent ok_as_delegate name_canonicalize"
		}
		c.printf("#%d>\tClient: %s\n\tServer: %s\n\tKerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96\n\tTicket Flags %s \n\tStart Time: %s\n\tEnd Time:   %s\n\tRenew Time: %s\n\tSession Key Type: %s\n\tCache Flags: %s \n\tKdc Called: \n\n",
			i, t.client, t.server, flags, klistTime(t.start), klistTime(t.start.Add(ticketLife)), klistTime(t.start.Add(ticketRenew)), key, cache)
	}
	return 0
}

// klistTime is a time as klist prints it: month/day/year and a 24-hour clock, no leading zeros.
func klistTime(t time.Time) string {
	return fmt.Sprintf("%d/%d/%d %d:%02d:%02d (local)", t.Month(), t.Day(), t.Year(), t.Hour(), t.Minute(), t.Second())
}

// wmic answers "<alias> get a,b" and "<alias> list brief" for the classes bots ask about.
func (r *run) wmic(c *call) int {
	r.class("discover")
	h := r.h
	args := strings.Fields(strings.ToLower(c.raw))
	if len(args) == 0 {
		return r.uncoveredInto(c, "wmic")
	}
	type class struct {
		brief []string
		rows  []map[string]string
	}
	disk := fmt.Sprint(diskBytes)
	free := fmt.Sprint(freeBytes)
	classes := map[string]class{
		"os": {[]string{"BuildNumber", "Organization", "RegisteredUser", "SerialNumber", "SystemDirectory", "Version"}, []map[string]string{{
			"Caption": "Microsoft Windows Server 2019 Datacenter", "Version": "10.0.17763", "BuildNumber": "17763", "OSArchitecture": "64-bit",
			"CSName": h.Hostname, "SystemDirectory": `C:\Windows\system32`, "RegisteredUser": "N/A", "Organization": "", "SerialNumber": fmt.Sprintf("00430-%05d-%05d-AA%03d", h.hash("pid1")%100000, h.hash("pid2")%100000, h.hash("pid3")%1000),
			"Name": `Microsoft Windows Server 2019 Datacenter|C:\Windows|\Device\Harddisk0\Partition2`, "ServicePackMajorVersion": "0", "WindowsDirectory": `C:\Windows`,
			// The boot time, the clock and the memory systeminfo shows.
			"LastBootUpTime": dmtf(h.boot().Add(time.Second / 2)), "LocalDateTime": dmtf(h.now().Truncate(time.Millisecond)),
			"TotalVisibleMemorySize": fmt.Sprint(physMemMB << 10), "FreePhysicalMemory": fmt.Sprint(h.availMB()<<10 + int64(h.hash("freekb")%1024)),
		}}},
		"computersystem": {[]string{"Domain", "Manufacturer", "Model", "Name", "PrimaryOwnerName", "TotalPhysicalMemory"}, []map[string]string{{
			"Domain": h.DNSDomain, "Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "Name": h.Hostname, "PrimaryOwnerName": "N/A",
			"TotalPhysicalMemory": fmt.Sprint(int64(physMemMB) << 20), "PartOfDomain": "TRUE", "DomainRole": "3", "UserName": "", "Workgroup": "", "SystemType": "x64-based PC",
		}}},
		"logicaldisk": {[]string{"DeviceID", "DriveType", "FreeSpace", "ProviderName", "Size", "VolumeName"}, []map[string]string{
			{"DeviceID": "C:", "Name": "C:", "Caption": "C:", "DriveType": "3", "FreeSpace": free, "Size": disk, "FileSystem": "NTFS", "VolumeName": "", "ProviderName": "", "Description": "Local Fixed Disk"},
			{"DeviceID": "D:", "Name": "D:", "Caption": "D:", "DriveType": "3", "FreeSpace": "15521943552", "Size": "17177767936", "FileSystem": "NTFS", "VolumeName": "Temporary Storage", "ProviderName": "", "Description": "Local Fixed Disk"},
		}},
	}
	var qfe class
	qfe.brief = []string{"Description", "FixComments", "HotFixID", "InstallDate", "InstalledBy", "InstalledOn", "Name", "ServicePackInEffect", "Status"}
	for i, k := range h.Hotfixes {
		desc := "Security Update"
		if i == 0 {
			desc = "Update"
		}
		on := h.boot().AddDate(0, 0, -30*(len(h.Hotfixes)-i)).Format("1/2/2006")
		qfe.rows = append(qfe.rows, map[string]string{"Caption": "http://support.microsoft.com/?kbid=" + strings.TrimPrefix(k, "KB"), "CSName": h.Hostname, "Description": desc, "HotFixID": k, "InstalledBy": `NT AUTHORITY\SYSTEM`, "InstalledOn": on})
	}
	classes["qfe"] = qfe
	var proc class
	proc.brief = []string{"HandleCount", "Name", "Priority", "ProcessId", "ThreadCount", "WorkingSetSize"}
	for _, p := range h.Procs {
		proc.rows = append(proc.rows, map[string]string{"Name": p.Name, "Caption": p.Name, "ProcessId": fmt.Sprint(p.PID), "HandleCount": fmt.Sprint(100 + h.hash(p.Name)%900), "Priority": "8", "ThreadCount": fmt.Sprint(4 + h.hash(p.Name+"t")%20), "WorkingSetSize": fmt.Sprint(p.MemK * 1024), "SessionId": fmt.Sprint(p.Sess)})
	}
	classes["process"] = proc
	cl, ok := classes[args[0]]
	// Where clauses and other classes go to the model, which knows their stock output.
	if !ok || slices.Contains(args, "where") {
		return r.uncoveredInto(c, "wmic "+c.raw)
	}
	if len(cl.rows) == 0 {
		c.errorf("No Instance(s) Available.\n")
		return 0
	}
	var cols []string
	switch {
	case len(args) >= 2 && args[1] == "list" && (len(args) == 2 || args[2] == "brief"):
		cols = cl.brief
	// A format switch (/value, /format:list) goes to the model too (default), which knows its layout.
	case len(args) >= 3 && args[1] == "get" && !strings.Contains(strings.Join(args[2:], ""), "/"):
		for _, f := range strings.Split(strings.Join(strings.Fields(c.raw)[2:], ""), ",") {
			if f == "" {
				continue
			}
			name, ok := "", false
			for k := range cl.rows[0] {
				if strings.EqualFold(k, f) {
					name, ok = k, true
				}
			}
			if !ok {
				c.errorf("Node - %s\nERROR:\nDescription = Invalid query\n\n", h.Hostname)
				return 1
			}
			cols = append(cols, name)
		}
		slices.Sort(cols) // wmic prints columns in alphabetical order whatever the order asked
	default:
		return r.uncoveredInto(c, "wmic "+c.raw)
	}
	w := make([]int, len(cols))
	for i, k := range cols {
		w[i] = len(k)
		for _, row := range cl.rows {
			w[i] = max(w[i], len(row[k]))
		}
	}
	line := func(get func(string) string) {
		for i, k := range cols {
			c.printf("%-*s  ", w[i], get(k))
		}
		c.printf("\n")
	}
	line(func(k string) string { return k })
	for _, row := range cl.rows {
		line(func(k string) string { return row[k] })
	}
	c.printf("\n")
	return 0
}

// dmtf is t as WMI gives a datetime: the wall clock to the microsecond and the offset from UTC in
// minutes, +000 on this host (systeminfo's Time Zone).
func dmtf(t time.Time) string { return t.UTC().Format("20060102150405.000000") + "+000" }

// stockServices are the running services of a Server 2019 IIS member server: name, display name, shared process.
var stockServices = [][3]string{
	{"AppHostSvc", "Application Host Helper Service", "20"}, {"BFE", "Base Filtering Engine", "20"},
	{"BrokerInfrastructure", "Background Tasks Infrastructure Service", "30"}, {"CDPSvc", "Connected Devices Platform Service", "30"},
	{"CoreMessagingRegistrar", "CoreMessaging", "30"}, {"CryptSvc", "Cryptographic Services", "30"},
	{"DcomLaunch", "DCOM Server Process Launcher", "30"}, {"Dhcp", "DHCP Client", "30"}, {"Dnscache", "DNS Client", "30"},
	{"DPS", "Diagnostic Policy Service", "30"}, {"EventLog", "Windows Event Log", "30"}, {"EventSystem", "COM+ Event System", "30"},
	{"gpsvc", "Group Policy Client", "30"}, {"IISADMIN", "IIS Admin Service", "10"}, {"iphlpsvc", "IP Helper", "30"},
	{"LanmanServer", "Server", "30"}, {"LanmanWorkstation", "Workstation", "30"}, {"lmhosts", "TCP/IP NetBIOS Helper", "30"},
	{"LSM", "Local Session Manager", "30"}, {"MpsSvc", "Windows Defender Firewall", "30"}, {"MSDTC", "Distributed Transaction Coordinator", "10"},
	{"Netlogon", "Netlogon", "20"}, {"netprofm", "Network List Service", "30"}, {"NlaSvc", "Network Location Awareness", "30"},
	{"nsi", "Network Store Interface Service", "30"}, {"Power", "Power", "30"}, {"ProfSvc", "User Profile Service", "30"},
	{"RpcEptMapper", "RPC Endpoint Mapper", "30"}, {"RpcSs", "Remote Procedure Call (RPC)", "30"}, {"SamSs", "Security Accounts Manager", "20"},
	{"Schedule", "Task Scheduler", "30"}, {"SENS", "System Event Notification Service", "30"}, {"SessionEnv", "Remote Desktop Configuration", "30"},
	{"Spooler", "Print Spooler", "110"}, {"SystemEventsBroker", "System Events Broker", "30"}, {"TermService", "Remote Desktop Services", "30"},
	{"Themes", "Themes", "30"}, {"TrkWks", "Distributed Link Tracking Client", "30"}, {"UmRdpService", "Remote Desktop Services UserMode Port Redirector", "30"},
	{"UserManager", "User Manager", "30"}, {"W32Time", "Windows Time", "30"}, {"W3SVC", "World Wide Web Publishing Service", "20"},
	{"WAS", "Windows Process Activation Service", "20"}, {"WdNisSvc", "Windows Defender Antivirus Network Inspection Service", "10"},
	{"WinDefend", "Windows Defender Antivirus Service", "10"}, {"WinHttpAutoProxySvc", "WinHTTP Web Proxy Auto-Discovery Service", "30"},
	{"Winmgmt", "Windows Management Instrumentation", "30"}, {"WinRM", "Windows Remote Management (WS-Management)", "20"},
}

// stoppedServices are installed but stopped (demand-start) on the same server.
var stoppedServices = [][3]string{
	{"AppIDSvc", "Application Identity", "20"}, {"AppReadiness", "App Readiness", "20"}, {"BITS", "Background Intelligent Transfer Service", "30"},
	{"msiserver", "Windows Installer", "10"}, {"RemoteRegistry", "Remote Registry", "20"}, {"seclogon", "Secondary Logon", "30"},
	{"SNMPTRAP", "SNMP Trap", "10"}, {"TrustedInstaller", "Windows Modules Installer", "10"}, {"VSS", "Volume Shadow Copy", "10"},
	{"wuauserv", "Windows Update", "30"},
}

// allServices is every stock service, by name, and whether it runs: AppLocker enforces its
// rules only while the Application Identity service runs, so a host with it has AppIDSvc started.
func allServices(appLocker bool) (list [][3]string, running map[string]bool) {
	running = map[string]bool{"AppIDSvc": appLocker}
	for _, s := range stockServices {
		running[s[0]] = true
	}
	list = slices.SortedFunc(slices.Values(append(slices.Clone(stockServices), stoppedServices...)), func(a, b [3]string) int {
		return strings.Compare(strings.ToLower(a[0]), strings.ToLower(b[0]))
	})
	return list, running
}

// StockService finds a stock service by name: its name as installed and whether it runs.
func StockService(name string, appLocker bool) (string, bool, bool) {
	all, running := allServices(appLocker)
	for _, s := range all {
		if strings.EqualFold(s[0], name) {
			return s[0], running[s[0]], true
		}
	}
	return "", false, false
}

var svcType = map[string]string{"10": "WIN32_OWN_PROCESS", "20": "WIN32_SHARE_PROCESS", "30": "WIN32_SHARE_PROCESS", "110": "WIN32_OWN_PROCESS (interactive)"}

func (r *run) netStart(c *call) int {
	if len(c.args) > 1 {
		c.errorf("System error 5 has occurred.\n\n%s\n\n", errDenied)
		return 2
	}
	all, running := r.h.services()
	var names []string
	for _, s := range all {
		if running[s[0]] {
			names = append(names, s[1])
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	c.printf("These Windows services are started:\n\n")
	for _, n := range names {
		c.printf("   %s\n", n)
	}
	c.printf("\nThe command completed successfully.\n\n")
	return 0
}

func (r *run) netAccounts(c *call) int {
	role := "SERVER"
	if len(c.args) > 1 {
		if !strings.EqualFold(c.args[1], "/domain") || r.h.Dom == nil {
			c.errorf("System error 5 has occurred.\n\n%s\n\n", errDenied)
			return 2
		}
		role = "PRIMARY" // the answer comes from the PDC
		r.adClass("discover", "net accounts /domain")
	}
	// Default Domain Policy values: no lockout, so spraying looks free.
	for _, kv := range [][2]string{{"Force user logoff how long after time expires?", "Never"}, {"Minimum password age (days)", "1"},
		{"Maximum password age (days)", "42"}, {"Minimum password length", "7"}, {"Length of password history maintained", "24"},
		{"Lockout threshold", "Never"}, {"Lockout duration (minutes)", "30"}, {"Lockout observation window (minutes)", "30"}, {"Computer role", role}} {
		c.printf("%-54s%s\n", kv[0]+":", kv[1])
	}
	c.printf("The command completed successfully.\n\n")
	return 0
}

func (r *run) sc(c *call) int {
	r.class("discover")
	if len(c.args) == 0 || strings.HasPrefix(c.args[0], `\\`) {
		return r.uncoveredInto(c, "sc "+c.raw)
	}
	sub := strings.ToLower(c.args[0])
	var only string
	state := "active"
	for i := 1; i < len(c.args); i++ { // sc's options are "name= value", two words
		if a := strings.ToLower(c.args[i]); strings.HasSuffix(a, "=") && i+1 < len(c.args) {
			if i++; a == "state=" {
				state = strings.ToLower(c.args[i])
			}
		} else if !strings.Contains(a, "=") {
			only = c.args[i]
		}
	}
	all, running := r.h.services()
	find := func(n string) ([3]string, bool) {
		for _, s := range all {
			if strings.EqualFold(s[0], n) {
				return s, true
			}
		}
		return [3]string{}, false
	}
	switch sub {
	case "query", "queryex":
		var list [][3]string
		for _, s := range all {
			if state == "all" || running[s[0]] == (state != "inactive") {
				list = append(list, s)
			}
		}
		if only != "" {
			s, ok := find(only)
			if !ok {
				c.printf("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n")
				return 1060
			}
			list = [][3]string{s}
		}
		for _, s := range list {
			st, code, pid := "4  RUNNING \n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)", "0  (0x0)", 700+r.h.hash(s[0])%3000
			if p := r.h.servicePID(s[0]); p > 0 {
				pid = uint64(p) // the host's own service: its process in tasklist
			}
			if !running[s[0]] {
				st, code, pid = "1  STOPPED \n                                (NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)", "1077  (0x435)", 0
			}
			c.printf("\nSERVICE_NAME: %s\nDISPLAY_NAME: %s\n        TYPE               : %s  %s  \n        STATE              : %s\n        WIN32_EXIT_CODE    : %s\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0\n",
				s[0], s[1], s[2], svcType[s[2]], st, code)
			if sub == "queryex" {
				c.printf("        PID                : %d\n        FLAGS              : \n", pid)
			}
		}
		return 0
	case "qc":
		s, ok := find(only)
		if !ok {
			c.printf("[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n")
			return 1060
		}
		// Binary paths are known here only for W3SVC/WAS; the model knows the other stock ones.
		if !strings.EqualFold(s[0], "W3SVC") && !strings.EqualFold(s[0], "WAS") {
			return r.uncoveredInto(c, "sc "+c.raw)
		}
		c.printf("[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: %s\n        TYPE               : 20  WIN32_SHARE_PROCESS \n        START_TYPE         : 2   AUTO_START\n        ERROR_CONTROL      : 1   NORMAL\n        BINARY_PATH_NAME   : C:\\Windows\\system32\\svchost.exe -k iissvcs\n        LOAD_ORDER_GROUP   : \n        TAG                : 0\n        DISPLAY_NAME       : %s\n        DEPENDENCIES       : %s\n        SERVICE_START_NAME : LocalSystem\n",
			s[0], s[1], map[bool]string{true: "WAS\n                           : HTTP", false: "RPCSS"}[strings.EqualFold(s[0], "W3SVC")])
		return 0
	case "create", "config", "delete", "start", "stop", "failure", "sdset":
		if r.elevated() {
			return r.uncoveredInto(c, "sc "+c.raw)
		}
		c.printf("[SC] OpenSCManager FAILED 5:\n\nAccess is denied.\n\n")
		return 5
	}
	return r.uncoveredInto(c, "sc "+c.raw)
}

// webTarget says whether host names the web host, from itself (localhost too) or from another host.
func (h *Host) webTarget(host string) bool {
	t := strings.ToLower(strings.Trim(host, "[]"))
	if siteTarget(h.Sites, t) {
		return true
	}
	if h.Web == "" {
		return false
	}
	if strings.EqualFold(h.Hostname, h.Web) && (t == "localhost" || t == "127.0.0.1" || t == "::1" || t == h.Addr) {
		return true
	}
	return t == h.Web || strings.HasPrefix(t, h.Web+".") || t == h.Peers[h.Web]
}

// webCall is a request to the tarpit's own site: the page this session was served, or Status 0
// after recording the request for the caller to serve before the command runs again.
func (r *run) webCall(method, rawURL, data string) azure.Response {
	unit := shell.FetchUnit(method, rawURL, data)
	a, ok := r.h.Answers[unit]
	if !ok {
		if !slices.Contains(r.out.Fetch, unit) {
			r.out.Fetch = append(r.out.Fetch, unit)
		}
		return azure.Response{}
	}
	ctype, body, _ := strings.Cut(a.Stdout, "\n")
	return azure.Response{Status: a.Exit, ContentType: ctype, Body: []byte(body)}
}

// siteTarget says whether t names one of sites, by name, FQDN or address.
func siteTarget(sites map[string]string, t string) bool {
	for k, a := range sites {
		if t == k || strings.HasPrefix(t, k+".") || t == a {
			return true
		}
	}
	return false
}

// netSession lists inbound SMB sessions: administrators only.
func (r *run) netSession(c *call) int {
	if !r.elevated() {
		c.errorf("System error 5 has occurred.\n\n%s\n\n", errDenied)
		return 2
	}
	c.printf("There are no entries in the list.\n\n")
	return 0
}

// netTime asks the domain's time source (the PDC), or a named host.
func (r *run) netTime(c *call) int {
	host := ""
	for _, a := range c.args[1:] {
		if strings.HasPrefix(a, `\\`) {
			host = strings.TrimPrefix(a, `\\`)
		}
	}
	if host == "" {
		if r.h.Dom == nil {
			c.errorf("Could not locate a time-server.\n\nMore help is available by typing NET HELPMSG 3912.\n\n")
			return 2
		}
		host = strings.ToLower(firstOr(r.h.Dom.DCs, "")) + "." + r.h.Dom.DNS
	} else if _, ok := r.remoteHost(strings.SplitN(host, ".", 2)[0]); !ok && !strings.EqualFold(host, r.h.Hostname) {
		c.errorf("System error 53 has occurred.\n\n%s\n\n", netErrors[53])
		return 2
	}
	c.printf("Current time at \\\\%s is %s\n\nThe command completed successfully.\n\n", host, r.h.now().Format("1/2/2006 3:04:05 PM"))
	return 0
}

// netWorkstation answers net config workstation and net statistics workstation.
func (r *run) netWorkstation(c *call, stats bool) int {
	user := r.h.Env["USERNAME"] // as %USERNAME% says: the app pool's network identity is the computer account
	dom, logon := strings.ToUpper(r.h.Domain), strings.ToUpper(r.h.Domain)
	if stats {
		boot := r.h.boot()
		c.printf("Workstation Statistics for \\\\%s\n\n\nStatistics since %s\n\n\n", r.h.Hostname, boot.Format("1/2/2006 3:04:05 PM"))
		n := r.h.hash("smbstats") % 90000
		for _, kv := range [][2]any{{"Bytes received", 1200000 + n*37}, {"Server Message Blocks (SMBs) received", 9000 + n}, {"Bytes transmitted", 900000 + n*29},
			{"Server Message Blocks (SMBs) transmitted", 0}, {"Read operations", 0}, {"Write operations", 0}, {"Raw reads denied", 0}, {"Raw writes denied", 0},
			{"Network errors", 0}, {"Connections made", 40 + n%400}, {"Reconnections made", 0}, {"Server disconnects", 3}, {"Sessions started", 0},
			{"Hung sessions", 0}, {"Failed sessions", 0}, {"Failed operations", 0}, {"Use count", 40 + n%400}, {"Failed use count", 0}} {
			c.printf("  %-41s%v\n", kv[0], kv[1])
		}
		c.printf("\nThe command completed successfully.\n\n")
		return 0
	}
	if r.h.Dom == nil {
		dom, logon = "WORKGROUP", strings.ToUpper(r.h.Hostname)
	}
	for _, kv := range [][2]string{{"Computer name", `\\` + r.h.Hostname}, {"Full Computer name", strings.ToLower(r.h.Hostname) + "." + r.h.DNSDomain},
		{"User name", user}, {"", ""}, {"Workstation active on", ""}, {"\tNetBT_Tcpip_{" + strings.ToUpper(r.h.seedHex("nic", 4)) + "-0000-0000-0000-000000000000} (000000000000)", ""},
		{"", ""}, {"Software version", "Windows Server 2019 Standard"}, {"", ""}, {"Workstation domain", dom}, {"Workstation Domain DNS Name", strings.ToLower(r.h.DNSDomain)},
		{"Logon domain", logon}, {"", ""}, {"COM Open Timeout (sec)", "0"}, {"COM Send Count (byte)", "16"}, {"COM Send Timeout (msec)", "250"}} {
		if kv[0] == "" || kv[1] == "" && kv[0] != "Workstation active on" {
			c.printf("%s\n", kv[0])
			continue
		}
		c.printf("%-36s%s\n", kv[0], kv[1])
	}
	c.printf("The command completed successfully.\n\n")
	return 0
}

// tree draws a folder's subfolders (and files with /F) from the world.
func (r *run) tree(c *call) int {
	root, files := r.h.Cwd, false
	for _, a := range c.args {
		switch strings.ToLower(a) {
		case "/f":
			files = true
		case "/a":
		default:
			root = r.h.abs(a)
		}
	}
	e, ok := r.h.Lookup(root)
	c.printf("Folder PATH listing\nVolume serial number is %s\n", r.h.serial())
	if !ok || !e.Dir {
		c.printf("Invalid path - %s\nNo subfolders exist \n\n", strings.ToUpper(strings.TrimPrefix(root, root[:min(2, len(root))])))
		return 0
	}
	c.printf("%s\n", strings.ToUpper(e.Path))
	lines := 0
	var walk func(d, pre string)
	walk = func(d, pre string) { // files first, then subfolders, as tree prints them
		var dirs, fs []Entry
		for _, k := range r.h.List(d) {
			if k.Dir {
				dirs = append(dirs, k)
			} else if files {
				fs = append(fs, k)
			}
		}
		bar := "    "
		if len(dirs) > 0 {
			bar = "│   "
		}
		for _, k := range fs {
			if lines++; lines > 2000 { // deep trees stop at 2000 lines: a bounded reply
				return
			}
			c.printf("%s%s%s\n", pre, bar, k.Path[strings.LastIndex(k.Path, `\`)+1:])
		}
		if len(fs) > 0 {
			c.printf("%s\n", strings.TrimRight(pre+bar, " "))
		}
		for i, k := range dirs {
			if lines++; lines > 2000 {
				return
			}
			name := k.Path[strings.LastIndex(k.Path, `\`)+1:]
			if i == len(dirs)-1 {
				c.printf("%s└───%s\n", pre, name)
				walk(k.Path, pre+"    ")
			} else {
				c.printf("%s├───%s\n", pre, name)
				walk(k.Path, pre+"│   ")
			}
		}
	}
	walk(e.Path, "")
	if lines == 0 {
		c.printf("No subfolders exist \n\n")
	}
	return 0
}

// attrib lists the files of a folder (or a wildcard) with their attributes; changing them is left to the model.
func (r *run) attrib(c *call) int {
	target := ""
	for _, a := range c.args {
		if strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-") { // attributes are not kept: listings still show A
			return r.attribSet(c)
		}
		if !strings.HasPrefix(a, "/") {
			target = a
		}
	}
	dir, pat := r.h.Cwd, "*"
	if target != "" {
		p := r.h.abs(target)
		if e, ok := r.h.Lookup(p); ok && !e.Dir {
			c.printf("A            %s\n", e.Path)
			return 0
		} else if ok {
			dir = e.Path
		} else {
			dir, pat = parent(p), p[strings.LastIndex(p, `\`)+1:]
		}
	}
	n := 0
	for _, k := range r.h.List(dir) {
		if k.Dir {
			continue
		}
		name := k.Path[strings.LastIndex(k.Path, `\`)+1:]
		if ok, _ := filepath.Match(strings.ToLower(pat), strings.ToLower(name)); ok {
			c.printf("A            %s\n", k.Path)
			n++
		}
	}
	if n == 0 {
		c.printf("File not found - %s\n", filepath.Join(dir, pat))
	}
	return 0
}

// fsutil needs an administrator for nearly everything; drives is answered from the host.
func (r *run) fsutil(c *call) int {
	if !r.elevated() {
		c.printf("The FSUTIL utility requires that you have administrative privileges.\n")
		return 1
	}
	if len(c.args) >= 2 && strings.EqualFold(c.args[0], "fsinfo") && strings.EqualFold(c.args[1], "drives") {
		drives := []string{}
		for _, d := range "CDEFGH" {
			if e, ok := r.h.Lookup(string(d) + `:\`); ok && e.Dir {
				drives = append(drives, string(d)+`:\`)
			}
		}
		c.printf("\nDrives: %s\n", strings.Join(drives, " "))
		return 0
	}
	return r.uncoveredInto(c, "fsutil "+c.raw)
}

// wevtutil reads event logs: Security needs an administrator (or Event Log Readers).
func (r *run) wevtutil(c *call) int {
	if len(c.args) >= 2 && strings.EqualFold(c.args[1], "security") && !r.elevated() {
		c.printf("Failed to read events. Access is denied.\n")
		return 5
	}
	return r.uncoveredInto(c, "wevtutil "+c.raw)
}

// attribSet is attrib +x/-x: refused outside the writable folders, silent inside them.
func (r *run) attribSet(c *call) int {
	for _, a := range c.args {
		if strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-") || strings.HasPrefix(a, "/") {
			continue
		}
		paths := r.glob(a)
		if len(paths) == 0 {
			c.printf("File not found - %s\n", a)
			continue
		}
		for _, p := range paths {
			if !r.h.canWrite(p) {
				c.printf("Access denied - %s\n", p)
			}
		}
	}
	return 0
}

// icacls lists ACLs as the world's rules imply them: SYSTEM and Administrators everywhere, Users
// read, and the service identity Modify on its writable folders. Changes are refused: Modify
// carries no right to change permissions.
func (r *run) icacls(c *call) int {
	r.class("discover")
	var targets []string
	for _, a := range c.args {
		if strings.HasPrefix(a, "/") {
			c.printf("%s: Access is denied.\nSuccessfully processed 0 files; Failed processing 1 files\n", r.h.abs(firstOr(targets, ".")))
			return 5
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return r.uncoveredInto(c, "icacls")
	}
	ok, failed := 0, 0
	for _, t := range targets {
		paths := r.glob(t)
		if len(paths) == 0 {
			c.errorf("%s: The system cannot find the file specified.\n", r.h.abs(t))
			failed++
			continue
		}
		for _, p := range paths {
			if !r.h.canRead(p) {
				c.errorf("%s: Access is denied.\n", p)
				failed++
				continue
			}
			_, dir, _ := r.h.find(p)
			aces := r.aces(p, dir)
			pad := strings.Repeat(" ", len(p)+1)
			c.printf("%s %s\n", p, aces[0])
			for _, a := range aces[1:] {
				c.printf("%s%s\n", pad, a)
			}
			c.printf("\n")
			ok++
		}
	}
	c.printf("Successfully processed %d files; Failed processing %d files\n", ok, failed)
	if failed > 0 {
		return 2
	}
	return 0
}

func (r *run) aces(p string, dir bool) []string {
	var out []string
	for _, a := range r.h.ACL(p, dir) {
		var f strings.Builder
		for _, x := range []struct {
			bit  uint8
			name string
		}{{aceInherited, "(I)"}, {aceObject, "(OI)"}, {aceContainer, "(CI)"}, {aceInheritOnly, "(IO)"}} {
			if a.Flags&x.bit != 0 {
				f.WriteString(x.name)
			}
		}
		out = append(out, a.Name+":"+f.String()+map[uint32]string{maskFull: "(F)", maskModify: "(M)", maskRead: "(RX)"}[a.Mask])
	}
	return out
}

// ACE is one access-allowed entry of a file's DACL.
type ACE struct {
	Name, SID string
	Flags     uint8
	Mask      uint32
}

const (
	aceObject, aceContainer, aceInheritOnly, aceInherited = 1, 2, 8, 0x10
	maskFull, maskModify, maskRead                        = 0x1F01FF, 0x1301BF, 0x1200A9
)

// ACL is the DACL the world's rules imply for a path: SYSTEM and Administrators full control,
// Users read, the service identity Modify on its writable folders, all inherited from C:\.
func (h *Host) ACL(p string, dir bool) []ACE {
	inh := uint8(aceInherited)
	if dir {
		inh |= aceObject | aceContainer
	}
	var out []ACE
	if h.canWrite(p) {
		root := ""
		for _, w := range h.Writable {
			if under(p, []string{w}) && len(w) > len(root) {
				root = w
			}
		}
		id := h.identity()
		name := id.Name
		if d, n, ok := strings.Cut(name, `\`); ok { // whoami prints it lower case, ACLs as the account is named
			name = strings.ToUpper(d) + `\` + n
		}
		fl := inh
		if strings.EqualFold(strings.TrimSuffix(root, `\`), p) {
			fl = aceObject | aceContainer
		}
		out = append(out, ACE{name, id.SID, fl, maskModify})
	}
	out = append(out, ACE{`NT AUTHORITY\SYSTEM`, "S-1-5-18", inh, maskFull}, ACE{`BUILTIN\Administrators`, "S-1-5-32-544", inh, maskFull})
	if dir {
		out = append(out, ACE{"CREATOR OWNER", "S-1-3-0", aceInherited | aceObject | aceContainer | aceInheritOnly, maskFull})
	}
	return append(out, ACE{`BUILTIN\Users`, "S-1-5-32-545", inh, maskRead})
}

// SecurityDescriptor is a path's self-relative security descriptor: owner Administrators, group
// SYSTEM, and its DACL.
func (h *Host) SecurityDescriptor(p string) []byte {
	le := binary.LittleEndian
	_, dir, _ := h.find(p)
	sid := func(s string) []byte { return proto.SIDBytes(s)[4:] }
	var aces []byte
	acl := h.ACL(p, dir)
	for _, a := range acl {
		s := sid(a.SID)
		e := le.AppendUint16([]byte{0, a.Flags}, uint16(8+len(s)))
		aces = append(le.AppendUint32(append(aces, e...), a.Mask), s...)
	}
	owner, group := sid("S-1-5-32-544"), sid("S-1-5-18")
	b := []byte{1, 0}
	b = le.AppendUint16(b, 0x8000|0x0400|0x0004) // self-relative, DACL auto-inherited, DACL present
	b = le.AppendUint32(b, 20)
	b = le.AppendUint32(b, uint32(20+len(owner)))
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, uint32(20+len(owner)+len(group)))
	b = append(append(b, owner...), group...)
	b = append(b, 2, 0)
	b = le.AppendUint16(b, uint16(8+len(aces)))
	b = le.AppendUint16(b, uint16(len(acl)))
	return append(le.AppendUint16(b, 0), aces...)
}
