package winshell

import (
	"strings"
	"testing"
)

// Write-Output, echo and Write-Host print their arguments' values, as PowerShell's argument mode
// gives them, and the architecture checks recon one-liners send get the pool's answer.
func TestPSWriteOutput(t *testing.T) {
	// the one-liner an operator sent before choosing its 64-bit or 32-bit tools
	if o := Run(testHost(t), `powershell -c "Write-Output ([Environment]::Is64BitOperatingSystem.ToString())"`, nil); o.Stdout != "True\r\n" || len(o.Uncovered) > 0 {
		t.Errorf("Is64BitOperatingSystem: %q %q uncovered %q", o.Stdout, o.Stderr, o.Uncovered)
	}
	version := "\nMajor  Minor  Build  Revision\n-----  -----  -----  --------\n5      1      17763  6532\n\n\n"
	for _, tc := range [][2]string{
		{`Write-Output ('OS64=' + [Environment]::Is64BitOperatingSystem)`, "OS64=True\n"},
		{`Write-Output hello`, "hello\n"},
		{`echo 'a b'`, "a b\n"},
		{`echo hello world`, "hello\nworld\n"},
		{`write 'it''s'`, "it's\n"},
		{`$v = 'x'; Write-Output "v=$v on $env:COMPUTERNAME, $($v + 'y')"`, "v=x on BWP-WEB01, xy\n"},
		{`Write-Output $env:COMPUTERNAME 192.0.2.1 -5 007`, "BWP-WEB01\n192.0.2.1\n-5\n7\n"},
		{`Write-Output 1,2 3`, "1\n2\n3\n"},
		{"Write-Output \"a`tb\"", "a\tb\n"},
		{`Write-Output $true $null $false`, "True\nFalse\n"},
		{`Write-Output -InputObject 'x' -NoEnumerate`, "x\n"},
		{`Write-Output $PSVersionTable.PSVersion`, version},
		{`$PSVersionTable.PSVersion`, version},
		{`$host.Version`, version},
		{`$PSVersionTable.PSVersion.ToString(); $PSVersionTable.PSVersion.Major`, "5.1.17763.6532\n5\n"},
		{`[Environment]::Is64BitProcess; [System.Environment]::MachineName`, "True\nBWP-WEB01\n"},
		{`[Environment]::UserName; [Environment]::UserDomainName`, "bwpay\nIIS APPPOOL\n"},
		{`[Environment]::ProcessorCount; [IntPtr]::Size`, "4\n8\n"},
		{`[Environment]::OSVersion.Version.ToString(); "$([Environment]::OSVersion)"`, "10.0.17763.0\nMicrosoft Windows NT 10.0.17763.0\n"},
		{`([Environment]::Is64BitOperatingSystem).ToString()`, "True\n"},
		{`Write-Host a b -Separator ','`, "a,b\n"},
		{`Write-Host -NoNewline x; Write-Host y -ForegroundColor Green`, "xy\n"},
		{`Write-Host (1,2) $PSVersionTable.PSVersion`, "1 2 5.1.17763.6532\n"},
		{`Write-Host`, "\n"},
		{`$PSVersionTable | findstr PSVersion`, "PSVersion                      5.1.17763.6532\n"},
		{`Write-Output abc | Out-File C:\ProgramData\w.txt; Get-Content C:\ProgramData\w.txt`, "abc\n"},
	} {
		o := Run(testHost(t), psEnc(tc[0]), nil)
		if got := strings.ReplaceAll(o.Stdout, "\r\n", "\n"); got != tc[1] || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("%s:\n got %q\nwant %q\nstderr %q uncovered %q", tc[0], got, tc[1], o.Stderr, o.Uncovered)
		}
	}
	// what it cannot evaluate goes to the model; its text is never printed as it stands
	for _, script := range []string{
		`Write-Output (Get-Unknown)`,
		`Write-Output "pid=$PID"`,
		`"pid=$PID"`,
		`echo $nope`,
		`echo $(Get-Date)`,
		`Write-Output`,
		`Write-Output -Verbose x`,
		`echo @(1,2)`,
		`echo {whoami}`,
		"echo a`b",
		`Write-Host x -ForegroundColor Pink`,
		`Write-Output 0x10`,
		`Write-Output [Environment]::Is64BitProcess`, // a bare word in argument mode: not taken as an expression here
		`$s = 'abc'; $s.Length`,
		`[Environment]::NewLine`,
		`$PSVersionTable.PSVersion | ConvertTo-Json`,
	} {
		o := Run(testHost(t), psEnc(script), nil)
		if len(o.Uncovered) == 0 || o.Stdout != "" {
			t.Errorf("%s: %q uncovered %q", script, o.Stdout, o.Uncovered)
		}
	}
}
