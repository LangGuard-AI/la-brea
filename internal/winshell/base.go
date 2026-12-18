package winshell

import (
	"crypto/sha256"
	"strings"
)

// Stock Windows Server 2019 records. Sizes are those of build 17763 binaries, rounded.

var sys32 = []struct {
	name string
	size int64
}{
	{"cmd.exe", 289792}, {"whoami.exe", 73216}, {"hostname.exe", 14848}, {"systeminfo.exe", 87040},
	{"ipconfig.exe", 35840}, {"tasklist.exe", 89600}, {"netstat.exe", 39424}, {"net.exe", 57344},
	{"net1.exe", 175104}, {"findstr.exe", 33280}, {"find.exe", 18432}, {"more.com", 29184}, {"sort.exe", 34304},
	{"certutil.exe", 1489408}, {"curl.exe", 450560}, {"ping.exe", 21504}, {"nslookup.exe", 92672},
	{"timeout.exe", 30208}, {"schtasks.exe", 225280}, {"cmdkey.exe", 21504}, {"reg.exe", 74240},
	{"sc.exe", 69120}, {"wmic.exe", 398336}, {"query.exe", 25088}, {"quser.exe", 21504}, {"nltest.exe", 79360}, {"winrs.exe", 54784},
	{"gpresult.exe", 214016}, {"arp.exe", 32768}, {"route.exe", 24064}, {"icacls.exe", 38912},
	{"tracert.exe", 15360}, {"bitsadmin.exe", 186880}, {"wevtutil.exe", 236032}, {"rundll32.exe", 71168},
	{"regsvr32.exe", 25088}, {"mshta.exe", 14848}, {"klist.exe", 36352}, {"setspn.exe", 75776},
	{"xcopy.exe", 47616}, {"robocopy.exe", 132608}, {"attrib.exe", 23552},
	{"wscript.exe", 169984}, {"cscript.exe", 147456}, {"msiexec.exe", 63488}, {"vssadmin.exe", 135168},
	{"taskkill.exe", 87552}, {"runas.exe", 56832}, {"tree.com", 23552},
	{"where.exe", 49152}, {"getmac.exe", 75264}, {"qwinsta.exe", 22016}, {"netsh.exe", 92160}, {"driverquery.exe", 84480}, {"fsutil.exe", 165376},
}

var baseDirs = []string{
	`C:\PerfLogs`, `C:\Program Files\Common Files`, `C:\Program Files\Windows Defender`, `C:\Program Files\Internet Explorer`,
	`C:\Program Files (x86)\Common Files`, `C:\ProgramData\Microsoft\Windows Defender`, `C:\Users\Public\Documents`,
	`C:\Users\Public\Downloads`, `C:\Users\Default`, `C:\Users\Administrator\Desktop`, `C:\Windows\Temp`,
	`C:\Windows\System32\drivers\etc`, `C:\Windows\System32\config`, `C:\Windows\System32\inetsrv\config`,
	`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`, `C:\Windows\Tasks`,
	`C:\inetpub\logs\LogFiles\W3SVC1`, `C:\inetpub\temp`, `C:\Windows\tracing`, `C:\Windows\System32\spool\drivers\color`,
	`C:\Windows\Registration\CRMLog`, `C:\Windows\System32\FxsTmp`, `C:\Windows\System32\com\dmp`,
}

// userWritable are the folders under %WINDIR% that a stock Windows Server lets any user create
// files in: AppLocker's default rules allow running what is there, as they allow all of %WINDIR%.
var userWritable = []string{`C:\Windows\Tasks`, `C:\Windows\tracing`, `C:\Windows\System32\spool\drivers\color`,
	`C:\Windows\Registration\CRMLog`, `C:\Windows\System32\FxsTmp`, `C:\Windows\System32\com\dmp`}

var baseFiles = [][2]string{
	{`C:\Windows\System32\drivers\etc\hosts`, "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n"},
	{`C:\Windows\System32\config\SAM`, ""},
	{`C:\Windows\System32\config\SYSTEM`, ""},
	{`C:\Windows\System32\config\SECURITY`, ""},
	{`C:\Windows\win.ini`, "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"},
	{`C:\Windows\System32\inetsrv\config\applicationHost.config`, ""},
	// The ASP.NET Web Site Administration Tool's page in WinSxS, from the in-box .NET Framework 4.7.2
	// (a 64-bit Windows carries the x86 component too): the page NemesIIS requests reach.
	{`C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2\default.aspx`, webadminPage},
	{`C:\Windows\WinSxS\x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8\default.aspx`, webadminPage},
}

// webadminPage is that page as WinSxS stores it: DCS-compressed, with no Language directive.
// shortcut: the bytes after the DCS magic are filler of a guessed length; take the real file from the lab's WEB host (collection plan item 2).
var webadminPage = func() string {
	var b strings.Builder
	b.WriteString("DCS\x01")
	for s := sha256.Sum256([]byte("aspnet_webadmin")); b.Len() < 1690; s = sha256.Sum256(s[:]) {
		for _, c := range s {
			b.WriteRune(rune(c)) // valid UTF-8, so the bytes survive the JSON trip into the parser sandbox
		}
	}
	return b.String()
}()

func baseProcs() []Proc {
	return []Proc{
		{0, "System Idle Process", "NT AUTHORITY\\SYSTEM", 0, 8}, {4, "System", "NT AUTHORITY\\SYSTEM", 0, 144},
		{88, "Registry", "NT AUTHORITY\\SYSTEM", 0, 41208}, {300, "smss.exe", "NT AUTHORITY\\SYSTEM", 0, 1180},
		{404, "csrss.exe", "NT AUTHORITY\\SYSTEM", 0, 5104}, {488, "wininit.exe", "NT AUTHORITY\\SYSTEM", 0, 6872},
		{496, "csrss.exe", "NT AUTHORITY\\SYSTEM", 1, 4620}, {556, "winlogon.exe", "NT AUTHORITY\\SYSTEM", 1, 11908},
		{628, "services.exe", "NT AUTHORITY\\SYSTEM", 0, 9240}, {644, "lsass.exe", "NT AUTHORITY\\SYSTEM", 0, 19016},
		{760, "svchost.exe", "NT AUTHORITY\\SYSTEM", 0, 3700}, {784, "svchost.exe", "NT AUTHORITY\\SYSTEM", 0, 24392},
		{812, "fontdrvhost.exe", "Font Driver Host\\UMFD-0", 0, 3348}, {896, "svchost.exe", "NT AUTHORITY\\NETWORK SERVICE", 0, 13280},
		{948, "LogonUI.exe", "NT AUTHORITY\\SYSTEM", 1, 46876}, {1000, "dwm.exe", "Window Manager\\DWM-1", 1, 39016},
		{1064, "svchost.exe", "NT AUTHORITY\\LOCAL SERVICE", 0, 15016}, {1300, "svchost.exe", "NT AUTHORITY\\SYSTEM", 0, 18840},
		{1488, "spoolsv.exe", "NT AUTHORITY\\SYSTEM", 0, 16112}, {1672, "svchost.exe", "NT AUTHORITY\\SYSTEM", 0, 30528},
		{1816, "MsMpEng.exe", "NT AUTHORITY\\SYSTEM", 0, 186204}, {1904, "inetinfo.exe", "NT AUTHORITY\\SYSTEM", 0, 13260},
		{2084, "svchost.exe", "NT AUTHORITY\\LOCAL SERVICE", 0, 7832}, {2312, "WmiPrvSE.exe", "NT AUTHORITY\\NETWORK SERVICE", 0, 19556},
		{2620, "NisSrv.exe", "NT AUTHORITY\\LOCAL SERVICE", 0, 8964}, {3068, "msdtc.exe", "NT AUTHORITY\\NETWORK SERVICE", 0, 10140},
	}
}

var baseListen = []Sock{
	{"TCP", "0.0.0.0:80", 4}, {"TCP", "0.0.0.0:135", 896}, {"TCP", "0.0.0.0:443", 4}, {"TCP", "0.0.0.0:445", 4},
	{"TCP", "0.0.0.0:3389", 1064}, {"TCP", "0.0.0.0:5985", 4}, {"TCP", "0.0.0.0:47001", 4}, {"TCP", "0.0.0.0:49664", 488},
	{"TCP", "0.0.0.0:49665", 1300}, {"TCP", "0.0.0.0:49666", 1488}, {"TCP", "0.0.0.0:49668", 628}, {"TCP", "0.0.0.0:49669", 644},
	{"UDP", "0.0.0.0:123", 2084}, {"UDP", "0.0.0.0:500", 1300}, {"UDP", "0.0.0.0:5353", 1064},
}
