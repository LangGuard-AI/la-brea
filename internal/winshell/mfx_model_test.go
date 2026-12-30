package winshell

import (
	"strings"
	"testing"
)

// An answer that names another computer, domain, OS build or Windows version than the host's own
// commands is dropped; the host's own output, and text that names none of them, is kept.
func TestModelIdentityChecked(t *testing.T) {
	h := testHost(t)
	run := func(cmd string) string {
		o := Run(h.Clone(), cmd, nil)
		if o.Exit != 0 || len(o.Uncovered) > 0 {
			t.Fatalf("%s: %+v", cmd, o)
		}
		return strings.ReplaceAll(o.Stdout, "\r\n", "\n")
	}
	si, ipc, ver := run("systeminfo"), run("ipconfig /all"), run("ver")
	for _, c := range []struct {
		unit, out string
		ok        bool
	}{
		// The host's own output, as a model may repeat it.
		{"powershell: systeminfo", si, true},
		{"powershell: ipconfig /all", ipc, true},
		{"powershell: cmd /c ver", ver, true},
		// systeminfo with one value changed.
		{"powershell: systeminfo", strings.Replace(si, "BWP-WEB01", "WEB-PROD-07", 1), false},
		{"powershell: systeminfo", strings.Replace(si, "corp.brindlewoodpay.com", "corp.example.org", 1), false},
		{"powershell: systeminfo", strings.Replace(si, "Build 17763", "Build 20348", 1), false},
		{"powershell: systeminfo", strings.Replace(si, "Windows Server 2019", "Windows Server 2022", 1), false},
		{"powershell: ipconfig /all", strings.Replace(ipc, "BWP-WEB01", "WEB-PROD-07", 1), false},
		{"powershell: cmd /c ver", "\nMicrosoft Windows [Version 10.0.20348.2340]\n", false},
		{"powershell: [Environment]::OSVersion.VersionString", "Microsoft Windows NT 10.0.14393.0", false},
		{"powershell: [Environment]::OSVersion.VersionString", "Microsoft Windows NT 10.0.17763.0", true},
		// net config, set, klist, net share.
		{"net config workstation", "Computer name                        \\\\BWP-WEB01\nFull Computer name                   bwp-web01.corp.brindlewoodpay.com\nWorkstation domain                   BWPAY\nWorkstation Domain DNS Name          corp.brindlewoodpay.com", true},
		{"net config workstation", "Computer name                        \\\\WEB-PROD-07", false},
		{"net config workstation", "Full Computer name                   bwp-web01.corp.example.org", false},
		{"net config workstation", "Workstation Domain DNS Name          corp.example.org", false},
		{"net config server", "Server Name                          \\\\BWP-WEB01\nSoftware version                     Windows Server 2019 Standard", true},
		{"net config server", "Software version                     Windows Server 2016 Standard", false},
		{"set", "COMPUTERNAME=BWP-WEB01\nUSERDOMAIN=BWPAY\nUSERNAME=BWP-WEB01$", true},
		{"set", "COMPUTERNAME=WEB-PROD-07", false},
		{"set", "USERNAME=WEB-PROD-07$", false},
		{"set", "USERDOMAIN=CONTOSO", false},
		{"set", "USERDNSDOMAIN=CORP.EXAMPLE.ORG", false},
		{"klist", "#0>\tClient: BWP-WEB01$ @ CORP.BRINDLEWOODPAY.COM\n\tServer: krbtgt/CORP.BRINDLEWOODPAY.COM @ CORP.BRINDLEWOODPAY.COM", true},
		{"klist", "#0>\tClient: WEB-PROD-07$ @ CORP.BRINDLEWOODPAY.COM", false},
		{"klist", "#0>\tClient: BWP-WEB01$ @ CORP.EXAMPLE.ORG", false},
		{"net share", "Shared resources at \\\\WEB-PROD-07", false},
		// WMI, Get-ComputerInfo and the registry.
		{"powershell: Get-WmiObject Win32_ComputerSystem", "Domain              : corp.brindlewoodpay.com\nManufacturer        : Microsoft Corporation\nModel               : Virtual Machine\nName                : BWP-WEB01", true},
		{"powershell: Get-WmiObject Win32_ComputerSystem", "Domain              : corp.example.org\nName                : BWP-WEB01", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "BuildNumber    : 17763\nCaption        : Microsoft Windows Server 2019 Datacenter\nCSName         : BWP-WEB01\nVersion        : 10.0.17763", true},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "BuildNumber    : 14393", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "Caption        : Microsoft Windows Server 2016 Datacenter", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "CSName         : WEB-PROD-07", false},
		{"powershell: Get-ComputerInfo", "WindowsProductName : Windows Server 2019 Datacenter\nOsBuildNumber      : 17763\nCsDomain           : corp.brindlewoodpay.com\nCsName             : BWP-WEB01", true},
		{"powershell: Get-ComputerInfo", "CsDNSHostName      : web-prod-07", false},
		{`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"`, "    CurrentBuild    REG_SZ    17763\n    ProductName    REG_SZ    Windows Server 2019 Datacenter", true},
		{`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"`, "    CurrentBuild    REG_SZ    14393", false},
		{`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"`, "    ProductName    REG_SZ    Windows 10 Enterprise", false},
		// Commands whose whole output is the computer name.
		{"powershell: $env:COMPUTERNAME", "BWP-WEB01", true},
		{"powershell: $env:COMPUTERNAME", "WEB-PROD-07", false},
		{"powershell: [System.Net.Dns]::GetHostName()", "web-prod-07", false},
		{"echo %COMPUTERNAME%", "WEB-PROD-07", false},
		// Other computers, the target's ComputerName and text that names no identity value are kept.
		{"powershell: Test-NetConnection bwp-db01 -Port 5432", "ComputerName     : bwp-db01\nRemoteAddress    : 10.20.3.15\nRemotePort       : 5432\nTcpTestSucceeded : True", true},
		{"powershell: Get-WmiObject Win32_UserAccount", "Domain       : BWP-WEB01\nName         : Administrator\n\nDomain       : BWPAY\nName         : svc_settle", true},
		{"powershell: .\\report.ps1", "Host Name lookup done\nThe domain is reachable\nBuild succeeded\nVersion 2.0.30319", true},
	} {
		if _, ok := ParseAnswer(h, c.unit, replyOf(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
	// In a file the answer writes too.
	if _, ok := ParseAnswer(h, "powershell: systeminfo > C:\\Users\\Public\\si.txt", replyOf("", `C:\Users\Public\si.txt`, "Host Name:                 WEB-PROD-07\n")); ok {
		t.Error("a file that names another computer was kept")
	}
}

// The prompt states the computer name, domain, OS, build, processor and memory that systeminfo,
// ver and set print.
func TestModelWindowsPromptFacts(t *testing.T) {
	h := testHost(t)
	_, user, ok := Prompt(h, "powershell: Get-ComputerInfo")
	if !ok {
		t.Fatal("no prompt")
	}
	si := Run(h.Clone(), "systeminfo", nil).Stdout
	shown := si + Run(h.Clone(), "ver", nil).Stdout + Run(h.Clone(), "set", nil).Stdout
	for _, v := range []string{"BWP-WEB01", "corp.brindlewoodpay.com", "BWPAY", "Microsoft Windows Server 2019 Datacenter", "10.0.17763 N/A Build 17763",
		"10.0.17763.6532", "x64-based PC", "Intel64 Family 6 Model 85 Stepping 7 GenuineIntel ~2594 Mhz", "16,383 MB", "NUMBER_OF_PROCESSORS=4",
		"(UTC) Coordinated Universal Time", "Virtual Machine"} {
		fact := strings.Replace(v, "NUMBER_OF_PROCESSORS=", "NUMBER_OF_PROCESSORS ", 1)
		if !strings.Contains(shown, v) || !strings.Contains(user, fact) {
			t.Errorf("%q: shown %v, in the prompt %v", v, strings.Contains(shown, v), strings.Contains(user, fact))
		}
	}
	if !strings.Contains(user, "full name bwp-web01.corp.brindlewoodpay.com") {
		t.Errorf("FQDN:\n%s", user)
	}
	for _, l := range strings.Split(si, "\n") {
		if k, v, ok := strings.Cut(l, "System Boot Time:"); ok && k == "" && !strings.Contains(user, "System Boot Time "+strings.TrimSpace(v)) {
			t.Errorf("boot time %q:\n%s", v, user)
		}
	}
}
