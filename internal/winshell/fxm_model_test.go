package winshell

import (
	"strings"
	"testing"
	"time"
)

// fxmCheck runs ParseAnswer over each case and reports the ones it keeps or drops wrongly.
func fxmCheck(t *testing.T, h *Host, cases []struct {
	unit, out string
	ok        bool
}) {
	t.Helper()
	for _, c := range cases {
		if _, ok := ParseAnswer(h, c.unit, replyOf(c.out)); ok != c.ok {
			t.Errorf("%s: %q kept %v", c.unit, c.out, ok)
		}
	}
}

// fxmRun is a command's output on the host, with LF line ends.
func fxmRun(t *testing.T, h *Host, cmd string) string {
	t.Helper()
	o := Run(h.Clone(), cmd, nil)
	if o.Exit != 0 || len(o.Uncovered) > 0 {
		t.Fatalf("%s: %+v", cmd, o)
	}
	return strings.ReplaceAll(o.Stdout, "\r\n", "\n")
}

// fxmTable is a one-row table as wmic (no dashes) or Format-Table (dashes) prints it, from column
// and value pairs: each column as wide as its header or value, and two spaces more.
func fxmTable(dashes bool, pairs ...string) string {
	var head, line, row string
	for i := 0; i+1 < len(pairs); i += 2 {
		w := max(len(pairs[i]), len(pairs[i+1])) + 2
		head += pairs[i] + strings.Repeat(" ", w-len(pairs[i]))
		line += strings.Repeat("-", len(pairs[i])) + strings.Repeat(" ", w-len(pairs[i]))
		row += pairs[i+1] + strings.Repeat(" ", w-len(pairs[i+1]))
	}
	if dashes {
		return "\n" + head + "\n" + line + "\n" + row + "\n\n"
	}
	return head + "\n" + row + "\n\n"
}

// The OS build and version are checked in WMI tables, KEY=value lines, Version lines and the bare
// values of units that read Win32_OperatingSystem or the CurrentVersion key; another program's
// Version and another computer's OS are kept.
func TestModelWindowsOSForms(t *testing.T) {
	h := testHost(t)
	wmicOS := fxmRun(t, h, "wmic os get caption,buildnumber")
	const where = "wmic os where primary=true get caption,buildnumber"
	const psTable = "powershell: Get-CimInstance Win32_OperatingSystem | select Caption,BuildNumber"
	const ours = "Microsoft Windows Server 2019 Datacenter"
	const old = "Microsoft Windows Server 2016 Standard"
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{where, wmicOS, true},
		{where, fxmTable(false, "BuildNumber", "17763", "Caption", ours), true},
		{where, fxmTable(false, "BuildNumber", "14393", "Caption", old), false},
		{where, fxmTable(false, "BuildNumber", "14393", "Caption", ours), false},
		{where, fxmTable(false, "BuildNumber", "17763", "Caption", old), false},
		{where, "BuildNumber=17763\nCaption=" + ours + "\nVersion=10.0.17763", true},
		{where, "BuildNumber=14393", false},
		{where, "Caption=" + old, false},
		{where, "Version=10.0.14393", false},
		{psTable, fxmTable(true, "Caption", ours, "BuildNumber", "17763"), true},
		{psTable, fxmTable(true, "Caption", old, "BuildNumber", "17763"), false},
		{psTable, fxmTable(true, "Caption", ours, "BuildNumber", "14393"), false},
		{"powershell: (Get-WmiObject Win32_OperatingSystem).Caption", ours, true},
		{"powershell: (Get-WmiObject Win32_OperatingSystem).Caption", old, false},
		{"powershell: (Get-WmiObject Win32_OperatingSystem).Version", "10.0.17763", true},
		{"powershell: (Get-WmiObject Win32_OperatingSystem).Version", "10.0.14393", false},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).BuildNumber", "17763", true},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).BuildNumber", "14393", false},
		{`powershell: (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild`, "14393", false},
		{`powershell: (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR`, "6532", true},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "SystemDirectory : C:\\Windows\\system32\nOrganization    :\nBuildNumber     : 17763\nRegisteredUser  : N/A\nVersion         : 10.0.17763", true},
		{"powershell: Get-WmiObject Win32_OperatingSystem", "SystemDirectory : C:\\Windows\\system32\nVersion         : 10.0.14393", false},
		{"powershell: [Environment]::OSVersion.Version", fxmTable(true, "Major", "10", "Minor", "0", "Build", "17763", "Revision", "0"), true},
		{"powershell: [Environment]::OSVersion.Version", fxmTable(true, "Major", "10", "Minor", "0", "Build", "14393", "Revision", "0"), false},
		// Another program's version is not the OS's.
		{"powershell: Get-WmiObject Win32_Product | select Name,Version", fxmTable(true, "Name", "Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219", "Version", "10.0.40219"), true},
		{"powershell: Get-WmiObject Win32_Product", "Name    : Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219\nVersion : 10.0.40219", true},
		// Another computer's OS.
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName 10.20.1.10", "BuildNumber : 14393\nCaption     : " + old + "\nCSName      : BWP-DC01\nVersion     : 10.0.14393", true},
	})
}

// Output about another world computer the unit points at, by address, variable or remoting cmdlet,
// may name it and give its own values; this computer by another name, and a host outside the world,
// may not.
func TestModelWindowsRemote(t *testing.T) {
	h := testHost(t)
	dc := "CSName         : BWP-DC01\nBuildNumber    : 14393\nLastBootUpTime : 20250101000000.500000+000"
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName 10.20.1.10", dc, true},
		{"powershell: Get-WmiObject Win32_OperatingSystem -cn bwp-dc01.corp.brindlewoodpay.com", dc, true},
		{"powershell: Invoke-Command -ComputerName 10.20.1.10 { Get-ComputerInfo }", "CsName                      : BWP-DC01\nCsDNSHostName               : bwp-dc01\nCsNumberOfLogicalProcessors : 8\nCsTotalPhysicalMemory       : 34359738368\nOsLastBootUpTime            : 1/1/2026 3:00:00 AM\nOsBuildNumber               : 14393", true},
		{"powershell: Invoke-Command 10.20.1.10 { Get-CimInstance Win32_ComputerSystem }", "Name     : BWP-DC01\n__SERVER : BWP-DC01", true},
		{"powershell: Get-ADComputer -Filter * | % { Get-WmiObject Win32_ComputerSystem -ComputerName $_.Name }", "Domain   : corp.brindlewoodpay.com\nName     : BWP-DC01\n__SERVER : BWP-DC01\n\nDomain   : corp.brindlewoodpay.com\nName     : BWP-DB01\n__SERVER : BWP-DB01", true},
		{"wmic /node:10.20.1.10 os get csname,buildnumber", fxmTable(false, "BuildNumber", "14393", "CSName", "BWP-DC01"), true},
		{"systeminfo /s 10.20.1.10", "Host Name:                 BWP-DC01\nOS Name:                   Microsoft Windows Server 2016 Standard\nOS Version:                10.0.14393 N/A Build 14393\nSystem Boot Time:          1/1/2026, 3:00:00 AM", true},
		// Not another world computer.
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName localhost", dc, false},
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName BWP-WEB01", "BuildNumber : 14393", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName $env:COMPUTERNAME", "BuildNumber : 14393", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName 10.20.9.99", "CSName : SRV-X", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName 10.20.1.10", "CSName : WEB-PROD-07", false},
		{"powershell: Get-WmiObject Win32_ComputerSystem", "__SERVER : BWP-DC01", false},
	})
}

// The boot time, processor counts and memory are the facts' in the forms systeminfo, set, net
// statistics, WMI and Get-ComputerInfo print; earlier boots in the event log are kept. The memory in
// bytes is exactly what the host's wmic prints (17178820608, 16,383 MB); MB and KB forms are held to
// the MB.
func TestModelWindowsBootCPUMemory(t *testing.T) {
	h := testHost(t)
	boot := h.boot()
	old := boot.AddDate(-6, 0, 0)
	si, set, stats := fxmRun(t, h, "systeminfo"), fxmRun(t, h, "set"), fxmRun(t, h, "net statistics workstation")
	siBoot := boot.Format("1/2/2006, 3:04:05 PM")
	if !strings.Contains(si, "System Boot Time:          "+siBoot) {
		t.Fatalf("systeminfo boot time:\n%s", si)
	}
	const lastBoot = "powershell: (Get-CimInstance Win32_OperatingSystem).LastBootUpTime"
	const wmicBoot = "wmic os where primary=true get lastbootuptime"
	const fl = "powershell: Get-CimInstance Win32_OperatingSystem | fl LastBootUpTime"
	const gci = "powershell: Get-ComputerInfo"
	const cs = "powershell: Get-WmiObject Win32_ComputerSystem"
	const wmicMem = `wmic computersystem where name="BWP-WEB01" get TotalPhysicalMemory /value`
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		// The host's own output.
		{"powershell: Get-CimInstance Win32_OperatingSystem; systeminfo; set; net statistics workstation",
			fxmRun(t, h, "wmic os get caption,buildnumber") + si + set + stats, true},
		// Boot time.
		{lastBoot, boot.Format("Monday, January 2, 2006 3:04:05 PM"), true},
		{lastBoot, old.Format("Monday, January 2, 2006 3:04:05 PM"), false},
		{wmicBoot, fxmTable(false, "LastBootUpTime", boot.Format("20060102150405")+".500000+000"), true},
		{wmicBoot, fxmTable(false, "LastBootUpTime", old.Format("20060102150405")+".500000+000"), false},
		{"wmic os where primary=true get lastbootuptime /value", "LastBootUpTime=" + old.Format("20060102150405") + ".500000+000", false},
		{fl, "LastBootUpTime : " + boot.Format("1/2/2006 3:04:05 PM"), true},
		{fl, "LastBootUpTime : " + boot.Add(-3*time.Hour).Format("1/2/2006 3:04:05 PM"), false},
		{gci + " -Property OsLastBootUpTime", "OsLastBootUpTime : " + old.Format("1/2/2006 3:04:05 PM"), false},
		{"powershell: systeminfo", strings.Replace(si, siBoot, old.Format("1/2/2006, 3:04:05 PM"), 1), false},
		{"net statistics server", "Server Statistics for \\\\BWP-WEB01\n\n\nStatistics since " + boot.Add(20*time.Second).Format("1/2/2006 3:04:05 PM"), true},
		{"net statistics server", "Server Statistics for \\\\BWP-WEB01\n\n\nStatistics since " + boot.AddDate(0, 0, -30).Format("1/2/2006 3:04:05 PM"), false},
		// Earlier boots, in the event log.
		{"powershell: Get-WinEvent -FilterHashtable @{LogName='System';Id=6005} | fl TimeCreated,Id", "TimeCreated : " + boot.AddDate(0, 0, -44).Format("1/2/2006 3:04:05 PM") + "\nId          : 6005", true},
		{"powershell: Get-EventLog System -InstanceId 6005 | select TimeGenerated", fxmTable(true, "TimeGenerated", boot.AddDate(0, 0, -44).Format("1/2/2006 3:04:05 PM")), true},
		// Processors.
		{"powershell: [Environment]::ProcessorCount", "4", true},
		{"powershell: [Environment]::ProcessorCount", "64", false},
		{"powershell: $env:NUMBER_OF_PROCESSORS", "64", false},
		{"powershell: cmd /c set", strings.Replace(set, "NUMBER_OF_PROCESSORS=4", "NUMBER_OF_PROCESSORS=64", 1), false},
		{cs, "NumberOfLogicalProcessors : 4\nNumberOfProcessors        : 1", true},
		{cs, "NumberOfLogicalProcessors : 64", false},
		{cs, "NumberOfProcessors        : 2", false},
		{"powershell: systeminfo", strings.Replace(si, "1 Processor(s) Installed.", "2 Processor(s) Installed.", 1), false},
		// Memory.
		{gci, "CsNumberOfLogicalProcessors : 4\nCsNumberOfProcessors        : 1\nCsTotalPhysicalMemory       : 17178820608\nOsTotalVisibleMemorySize    : 16776692", true},
		{gci, "CsTotalPhysicalMemory       : 17179332608", false},
		{gci, "CsTotalPhysicalMemory       : 999999999999", false},
		{gci, "OsTotalVisibleMemorySize    : 8388608", false},
		{gci, "CsPhyicallyInstalledMemory  : 16777216", true},
		{gci, "CsPhyicallyInstalledMemory  : 33554432", false},
		{wmicMem, "TotalPhysicalMemory=17178820608", true},
		{wmicMem, "TotalPhysicalMemory=17179869184", false},
		{wmicMem, "TotalPhysicalMemory=999999999999", false},
		{"powershell: systeminfo", strings.Replace(si, "16,383 MB", "65,535 MB", 1), false},
		// Another computer's, by its address.
		{"powershell: Get-CimInstance Win32_OperatingSystem -ComputerName 10.20.1.10 | fl CSName,LastBootUpTime", "CSName         : BWP-DC01\nLastBootUpTime : " + old.Format("1/2/2006 3:04:05 PM"), true},
	})
}

// A value a named file gives vouches for an answer only as a whole token: web.config's bwp-db01 does
// not vouch for DB01.
func TestModelWindowsNamedTokens(t *testing.T) {
	h := testHost(t)
	const unit = `powershell: Get-Content C:\inetpub\bwpay\web.config; Get-ComputerInfo -Property CsName`
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{unit, "CsName : DB01", false},
		{unit, "CsName : BWP-WEB01", true},
		{unit, "CsName : BWP-DB01", true}, // the file names it
	})
}
