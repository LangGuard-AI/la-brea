package winshell

import (
	"fmt"
	"strings"
	"testing"
)

// wmTable is a table as Format-Table prints it: a blank line, the header, dashes and the rows, each
// column as wide as its widest value and a space between columns.
func wmTable(cols []string, rows ...[]string) string {
	w := make([]int, len(cols))
	for i, c := range cols {
		w[i] = len(c)
		for _, r := range rows {
			w[i] = max(w[i], len(r[i]))
		}
	}
	line := func(cell func(int) string) string {
		var b strings.Builder
		for i := range cols {
			fmt.Fprintf(&b, "%-*s ", w[i], cell(i))
		}
		return strings.TrimRight(b.String(), " ") + "\n"
	}
	out := "\n" + line(func(i int) string { return cols[i] }) + line(func(i int) string { return strings.Repeat("-", len(cols[i])) })
	for _, r := range rows {
		out += line(func(i int) string { return r[i] })
	}
	return out + "\n"
}

// A script that mixes local and remote commands: only a record that names, as the computer it
// describes, a world computer the script points at may give that computer's values. Every other
// record is this host's, next to a connection test, a UNC path or a variable set to this computer.
func TestModelWindowsRemoteRecords(t *testing.T) {
	h := testHost(t)
	si := fxmRun(t, h, "systeminfo")
	dcSI := strings.NewReplacer("BWP-WEB01", "BWP-DC01", "Build 17763", "Build 14393", "16,383 MB", "65,535 MB").Replace(si)
	oldBuild := strings.Replace(si, "Build 17763", "Build 14393", 1)
	nameOnly := strings.Replace(si, "BWP-WEB01", "BWP-DC01", 1) // the Host Name line
	tnc := "\nComputerName     : bwp-dc01\nRemoteAddress    : 10.20.1.10\nRemotePort       : 445\nInterfaceAlias   : Ethernet\nSourceAddress    : 10.20.2.10\nTcpTestSucceeded : True\n"
	const tncUnit = "powershell: systeminfo; Test-NetConnection -ComputerName bwp-dc01 -Port 445"
	const uncUnit = `powershell: systeminfo; dir \\bwp-dc01\SYSVOL`
	const envVar = "powershell: $ComputerName = $env:COMPUTERNAME; Get-WmiObject Win32_OperatingSystem -ComputerName $ComputerName | fl CSName,BuildNumber,LastBootUpTime"
	const icm = "powershell: systeminfo; Invoke-Command -ComputerName bwp-dc01 { systeminfo }"
	const both = "powershell: Get-CimInstance Win32_OperatingSystem -ComputerName localhost,bwp-dc01 | "
	boot := h.boot().Format("20060102150405") + ".500000+000"
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		// A local command's record names another computer, or gives its build and memory.
		{tncUnit, dcSI + tnc, false},
		{tncUnit, nameOnly + tnc, false},
		{tncUnit, si + tnc, true},
		{uncUnit, dcSI, false},
		{uncUnit, nameOnly, false},
		{uncUnit, si + "\n Directory of \\\\bwp-dc01\\SYSVOL\n", true},
		// A variable the script sets to this computer points at this computer.
		{envVar, "CSName         : BWP-DC01\nBuildNumber    : 14393\nLastBootUpTime : 20200101000000.500000+000", false},
		{envVar, "CSName         : BWP-WEB01\nBuildNumber    : 14393\nLastBootUpTime : " + boot, false},
		{envVar, "CSName         : BWP-WEB01\nBuildNumber    : 17763\nLastBootUpTime : " + boot, true},
		{"powershell: $c = hostname; Get-WmiObject Win32_OperatingSystem -ComputerName $c | fl CSName,BuildNumber", "CSName      : BWP-WEB01\nBuildNumber : 14393", false},
		{"powershell: $c = '.'; Get-WmiObject Win32_OperatingSystem -ComputerName $c | fl CSName", "CSName : BWP-DC01", false},
		// Local and remote records in one script: each is held to its own computer.
		{icm, si + dcSI, true},
		{icm, oldBuild + dcSI, false},
		{both + "fl CSName,BuildNumber", "CSName      : BWP-WEB01\nBuildNumber : 17763\n\nCSName      : BWP-DC01\nBuildNumber : 14393", true},
		{both + "fl CSName,BuildNumber", "CSName      : BWP-WEB01\nBuildNumber : 14393\n\nCSName      : BWP-DC01\nBuildNumber : 14393", false},
		{both + "select CSName,BuildNumber", wmTable([]string{"CSName", "BuildNumber"}, []string{"BWP-WEB01", "17763"}, []string{"BWP-DC01", "14393"}), true},
		{both + "select CSName,BuildNumber", wmTable([]string{"CSName", "BuildNumber"}, []string{"BWP-WEB01", "14393"}, []string{"BWP-DC01", "14393"}), false},
		{both + "select PSComputerName,BuildNumber", wmTable([]string{"PSComputerName", "BuildNumber"}, []string{"localhost", "14393"}, []string{"bwp-dc01", "14393"}), false},
		{both + "select PSComputerName,BuildNumber", wmTable([]string{"PSComputerName", "BuildNumber"}, []string{"localhost", "17763"}, []string{"bwp-dc01", "14393"}), true},
		// One command pointed only at another computer: a record that names no computer is its.
		{"wmic /node:bwp-dc01 os get buildnumber,caption", fxmTable(false, "BuildNumber", "14393", "Caption", "Microsoft Windows Server 2016 Standard"), true},
		{"powershell: Invoke-Command -ComputerName bwp-dc01 { systeminfo | findstr /c:Build }", "OS Version:                10.0.14393 N/A Build 14393", true},
		// More than one command: such a record is this host's.
		{"wmic /node:bwp-dc01 os get buildnumber,csname & wmic os get buildnumber", fxmTable(false, "BuildNumber", "14393", "CSName", "BWP-DC01") + fxmTable(false, "BuildNumber", "14393"), false},
		{"wmic /node:bwp-dc01 os get buildnumber,csname & wmic os get buildnumber", fxmTable(false, "BuildNumber", "14393", "CSName", "BWP-DC01") + fxmTable(false, "BuildNumber", "17763"), true},
		{"powershell: (Get-CimInstance Win32_OperatingSystem -ComputerName bwp-dc01).BuildNumber", "14393", true},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).BuildNumber; Get-CimInstance Win32_BIOS -ComputerName bwp-dc01 | Out-Null", "14393", false},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).BuildNumber; Get-CimInstance Win32_BIOS -ComputerName bwp-dc01 | Out-Null", "17763", true},
		// A record that names this computer is this computer's, whatever other name it gives.
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName bwp-dc01 | fl __SERVER,CSName,BuildNumber", "__SERVER    : BWP-WEB01\nCSName      : BWP-DC01\nBuildNumber : 14393", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem -ComputerName bwp-dc01 | fl __SERVER,CSName,BuildNumber", "__SERVER    : BWP-DC01\nCSName      : BWP-DC01\nBuildNumber : 14393", true},
		// net view and a remote registry key name the computer a UNC path points at.
		{`net view \\bwp-dc01`, "Shared resources at \\\\BWP-DC01\n\n\n\nShare name  Type  Used as  Comment\n\n-------------------------------------------------------------------------------\nNETLOGON    Disk           Logon server share\nSYSVOL      Disk           Logon server share\nThe command completed successfully.\n", true},
		{`reg query "\\bwp-dc01\HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild`, "\n\\\\bwp-dc01\\HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\n    CurrentBuild    REG_SZ    14393\n\n", true},
	})
}

// A subexpression target (the computers Get-ADComputer or a host list gives) points at other
// computers, as a variable does; one that gives this computer's name does not.
func TestModelWindowsRemoteSubexpression(t *testing.T) {
	h := testHost(t)
	dcSI := strings.NewReplacer("BWP-WEB01", "BWP-DC01", "Build 17763", "Build 14393", "Windows Server 2019 Datacenter", "Windows Server 2016 Standard").Replace(fxmRun(t, h, "systeminfo"))
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{"powershell: Get-CimInstance Win32_OperatingSystem -ComputerName (Get-ADComputer -Filter *).Name | select CSName,BuildNumber,Caption",
			wmTable([]string{"CSName", "BuildNumber", "Caption"}, []string{"BWP-DC01", "14393", "Microsoft Windows Server 2016 Standard"},
				[]string{"BWP-DB01", "17763", "Microsoft Windows Server 2019 Datacenter"}), true},
		{`powershell: Invoke-Command -ComputerName (Get-Content C:\hosts.txt) { systeminfo }`, dcSI, true},
		{`powershell: Invoke-Command (Get-Content C:\hosts.txt) { systeminfo }`, dcSI, true},
		{"powershell: Get-CimInstance Win32_OperatingSystem -ComputerName @(Get-ADComputer -Filter *).Name | fl CSName,BuildNumber", "CSName      : BWP-DC01\nBuildNumber : 14393", true},
		{"powershell: Get-CimInstance Win32_OperatingSystem -ComputerName (hostname) | fl CSName,BuildNumber", "CSName      : BWP-DC01\nBuildNumber : 14393", false},
		{"powershell: Get-CimInstance Win32_OperatingSystem -ComputerName ($env:COMPUTERNAME) | fl CSName,BuildNumber", "CSName      : BWP-WEB01\nBuildNumber : 14393", false},
		// cmd's variables: a for loop's, and %COMPUTERNAME%.
		{`for /f %i in (C:\hosts.txt) do @systeminfo /s %i`, dcSI, true},
		{"systeminfo /s %COMPUTERNAME%", dcSI, false},
	})
}

// A table cell is the text under its column only when the row keeps to the columns: a value the
// model set a space or two off its column leaves the row unchecked, not read as a wrong value.
func TestModelWindowsTableColumns(t *testing.T) {
	h := testHost(t)
	cols := []string{"SystemDirectory", "Organization", "BuildNumber", "RegisteredUser", "SerialNumber", "Version"}
	row := func(build string) []string {
		return []string{`C:\Windows\system32`, "", build, "N/A", "00430-12345-67890-AA123", "10.0.17763"}
	}
	aligned := wmTable(cols, row("17763"))
	const unit = "powershell: Get-CimInstance Win32_OperatingSystem"
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{unit, aligned, true},
		{unit, wmTable(cols, row("14393")), false},
		{unit, strings.Replace(aligned, " 17763", "17763 ", 1), true},
		{unit, strings.Replace(aligned, "  17763", "17763  ", 1), true},
	})
}

// The OS's Version, Caption and build are checked only in its own records: another class's record
// (Win32_Product's) in the same script keeps its own Version and Caption.
func TestModelWindowsOSRecords(t *testing.T) {
	h := testHost(t)
	const ours = "Microsoft Windows Server 2019 Datacenter"
	const vc = "Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219"
	const tables = "powershell: Get-CimInstance Win32_OperatingSystem | select Caption,Version; Get-WmiObject Win32_Product | select Name,Version"
	product := "IdentifyingNumber : {1D8E6291-B0D5-35EC-8441-6616F567A0F7}\nName              : " + vc + "\nVendor            : Microsoft Corporation\nVersion           : 10.0.40219\nCaption           : " + vc
	sdk := "IdentifyingNumber : {2E1A7E52-61A7-4C4B-9C11-2B3C0D9E2F11}\nName              : Windows Software Development Kit - Windows 10.0.17763.132\nVendor            : Microsoft Corporation\nVersion           : 10.1.17763.132\nCaption           : Windows Software Development Kit - Windows 10.0.17763.132"
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{tables, wmTable([]string{"Caption", "Version"}, []string{ours, "10.0.17763"}) + wmTable([]string{"Name", "Version"}, []string{vc, "10.0.40219"}), true},
		{tables, wmTable([]string{"Caption", "Version"}, []string{ours, "10.0.14393"}) + wmTable([]string{"Name", "Version"}, []string{vc, "10.0.40219"}), false},
		{"powershell: Get-ComputerInfo; Get-WmiObject Win32_Product", "WindowsProductName : Windows Server 2019 Datacenter\nOsBuildNumber      : 17763\n\n" + product, true},
		{"powershell: Get-ComputerInfo; Get-WmiObject Win32_Product", "WindowsProductName : Windows Server 2016 Standard\nOsBuildNumber      : 17763\n\n" + product, false},
		{"powershell: Get-WmiObject Win32_Product", sdk, true},
		{"powershell: Get-WmiObject Win32_OperatingSystem; Get-WmiObject Win32_Product", "Caption : " + ours + "\nVersion : 10.0.17763\n\n" + sdk, true},
		// The OS's own records: its Name, or a Version with no other class's property.
		{"powershell: Get-WmiObject Win32_OperatingSystem | select Name,Version", "Name    : " + ours + "|C:\\Windows|\\Device\\Harddisk0\\Partition2\nVersion : 10.0.14393", false},
		{"powershell: Get-WmiObject Win32_OperatingSystem | select Name,Version", "Name    : " + ours + "|C:\\Windows|\\Device\\Harddisk0\\Partition2\nVersion : 10.0.17763", true},
		{"powershell: Get-WmiObject Win32_OperatingSystem | fl Caption", "Caption : Microsoft Windows Server 2016 Standard", false},
	})
}

// The memory in bytes is exactly what the host's wmic prints, in every form a model gives it; the
// prompt tells the model that byte count. MB and KB forms keep a 1 MB tolerance.
func TestModelWindowsMemoryBytes(t *testing.T) {
	h := testHost(t)
	wmic := fxmRun(t, h, "wmic computersystem get TotalPhysicalMemory")
	if !strings.Contains(wmic, "17178820608") {
		t.Fatalf("wmic computersystem:\n%s", wmic)
	}
	if _, user, _ := Prompt(h, "powershell: Get-ComputerInfo"); !strings.Contains(user, "TotalPhysicalMemory 17178820608 bytes") {
		t.Errorf("no byte count in the prompt:\n%s", user)
	}
	const bare = "powershell: (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory"
	const fl = "powershell: Get-CimInstance Win32_ComputerSystem | fl TotalPhysicalMemory"
	const where = `wmic computersystem where name="BWP-WEB01" get TotalPhysicalMemory`
	const table = "powershell: Get-CimInstance Win32_ComputerSystem"
	cs := func(mem string) string {
		return wmTable([]string{"Name", "PrimaryOwnerName", "Domain", "TotalPhysicalMemory", "Model", "Manufacturer"},
			[]string{"BWP-WEB01", "N/A", "corp.brindlewoodpay.com", fmt.Sprintf("%19s", mem), "Virtual Machine", "Microsoft Corporation"})
	}
	fxmCheck(t, h, []struct {
		unit, out string
		ok        bool
	}{
		{bare, "17178820608", true},
		{bare, "17179869184", false},
		{bare, "17179332608", false},
		{"powershell: Get-CimInstance Win32_ComputerSystem | Select-Object -ExpandProperty TotalPhysicalMemory", "17179869184", false},
		{"powershell: [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)", "16", true},
		{fl, "TotalPhysicalMemory : 17178820608", true},
		{fl, "TotalPhysicalMemory : 17179869184", false},
		{where, fxmTable(false, "TotalPhysicalMemory", "17178820608"), true},
		{where, fxmTable(false, "TotalPhysicalMemory", "17179869184"), false},
		{table, cs("17178820608"), true},
		{table, cs("17179869184"), false},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize", "16776192", true},
		{"powershell: (Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize", "33553408", false},
		// The unit gives the value, or points at another computer.
		{"powershell: $m = 17179869184; Get-CimInstance Win32_ComputerSystem | fl TotalPhysicalMemory", "TotalPhysicalMemory : 17179869184", true},
		{"powershell: Get-CimInstance Win32_ComputerSystem -ComputerName bwp-dc01 | fl Name,TotalPhysicalMemory", "Name                : BWP-DC01\nTotalPhysicalMemory : 34359738368\nPSComputerName      : bwp-dc01", true},
	})
}
