package winshell

import (
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
)

func mkPE(machine uint16, extra string) []byte {
	b := make([]byte, 0x200)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x84:], machine)
	binary.LittleEndian.PutUint16(b[0x80+24:], 0x20b)
	return append(b, extra...)
}

// put writes a dropped file as an upload does.
func put(t *testing.T, h *Host, p string, data []byte) {
	inf := FileInfo(tools, p[strings.LastIndex(p, `\`)+1:], data)
	if e := h.write(p, inf.Data, inf); e != "" {
		t.Fatal(p, e)
	}
}

// AppLocker's default rules: %WINDIR% and %PROGRAMFILES% run, so do the user-writable folders
// under %WINDIR%; anything else is blocked, except for administrators.
func TestAppLockerAndImplants(t *testing.T) {
	h := testHost(t)
	h.AppLocker = true
	beacon := mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00")
	up := `C:\inetpub\bwpay\uploads\kyc\b.exe`
	put(t, h, up, beacon)
	put(t, h, `C:\Windows\Tasks\b.exe`, beacon)
	put(t, h, `C:\Windows\Tasks\arm.exe`, mkPE(0xaa64, ""))
	if o := Run(h.Clone(), up, tools); o.Stderr != strings.ReplaceAll(blocked, "\n", "\r\n") || o.Exit != 1 {
		t.Fatalf("outside %%WINDIR%%: %q", o.Stderr)
	}
	if o := Run(h.Clone(), `C:\Windows\Tasks\arm.exe`, tools); !strings.Contains(o.Stderr, "is not compatible with the version of Windows") {
		t.Fatalf("wrong machine: %q", o.Stderr)
	}
	o := Run(h.Clone(), `C:\Windows\Tasks\b.exe`, tools)
	if o.Stdout != "" || o.Stderr != "" || o.Exit != 1 || o.Sleep < 20 || !strings.Contains(strings.Join(o.Targets, ","), "203.0.113.9:8443") {
		t.Fatalf("foreground implant: %+v", o)
	}
	adm := h.Clone()
	adm.Users[0].Groups = append(adm.Users[0].Groups, `BUILTIN\Administrators`)
	if o := Run(adm, up, tools); o.Stderr != "" {
		t.Fatalf("administrators are exempt: %q", o.Stderr)
	}

	// start /b returns at once; the program is in tasklist and netstat until it is killed.
	h2 := h.Clone()
	o = Run(h2, `start /b C:\Windows\Tasks\b.exe & tasklist & netstat -ano`, tools)
	m := regexp.MustCompile(`(?m)^b\.exe +(\d+) Services +0 +[\d,]+ K\r$`).FindStringSubmatch(o.Stdout)
	if m == nil || o.Sleep > 1 || !regexp.MustCompile(`TCP    10\.20\.2\.10:\d+ +203\.0\.113\.9:8443 +SYN_SENT +`+m[1]).MatchString(o.Stdout) {
		t.Fatalf("started: %q sleep %v", o.Stdout, o.Sleep)
	}
	h3 := testHost(t)
	h3.Apply(h.Changes)
	h3.Apply(h2.Changes)
	o = Run(h3, `taskkill /F /PID `+m[1], tools)
	if o.Stdout != "SUCCESS: The process with PID "+m[1]+" has been terminated.\r\n" {
		t.Fatalf("taskkill: %q %q", o.Stdout, o.Stderr)
	}
	h4 := testHost(t)
	h4.Apply(h.Changes)
	h4.Apply(h2.Changes)
	h4.Apply(h3.Changes)
	if o := Run(h4, `tasklist`, tools); strings.Contains(o.Stdout, "b.exe") {
		t.Fatalf("killed program still listed")
	}
	if o := Run(h4.Clone(), `taskkill /PID 4`, tools); !strings.Contains(o.Stderr, "Access is denied") {
		t.Fatalf("system process: %q", o.Stderr)
	}
	// PowerShell's Start-Process starts it too, and Get-Process lists it.
	h5 := h.Clone()
	if o := Run(h5, `powershell -c "Start-Process C:\Windows\Tasks\b.exe -WindowStyle Hidden; Get-Process"`, tools); !strings.Contains(o.Stdout, " b\r\n") || o.Sleep > 1 {
		t.Fatalf("Start-Process: %q %q", o.Stdout, o.Stderr)
	}
}

// A copy, a move or a rename keeps what Inspect saw, and a program dropped in any folder a user
// may write under %WINDIR% runs as the dropped program, not as a System32 built-in.
func TestImplantCopiesAndSystem32Drops(t *testing.T) {
	h := testHost(t)
	beacon := mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00")
	put(t, h, `C:\Users\Public\b.exe`, beacon)
	for _, cmd := range []string{`copy C:\Users\Public\b.exe C:\Windows\Tasks\c.exe & C:\Windows\Tasks\c.exe`,
		`move C:\Users\Public\b.exe C:\Windows\Tasks\c.exe & C:\Windows\Tasks\c.exe`,
		`ren C:\Users\Public\b.exe c.exe & C:\Users\Public\c.exe`} {
		if o := Run(h.Clone(), cmd, tools); o.Sleep < 20 || !strings.Contains(strings.Join(o.Targets, ","), "203.0.113.9:8443") {
			t.Fatalf("%s: %+v", cmd, o)
		}
	}
	for _, d := range userWritable {
		h := testHost(t)
		put(t, h, d+`\whoami.exe`, beacon)
		if o := Run(h, d+`\whoami.exe`, tools); o.Stdout != "" || o.Sleep < 20 {
			t.Fatalf("%s: %+v", d, o)
		}
	}
}

// PowerShell reports a blocked or foreign program as an error record; the host's AppLocker
// shows in its services and policy; the session's programs end with /F or Stop-Process.
func TestPowerShellAppLockerAndKill(t *testing.T) {
	h := testHost(t)
	h.AppLocker = true
	put(t, h, `C:\Users\Public\b.exe`, mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00"))
	put(t, h, `C:\Windows\Tasks\arm.exe`, mkPE(0xaa64, ""))
	for cmd, want := range map[string]string{
		`powershell -c "C:\Users\Public\b.exe"`:               "Program 'b.exe' failed to run: This program is blocked by group policy. For more information, contact your system administrator.At line:1 char:1\r\n",
		`powershell -c "& 'C:\Users\Public\b.exe' -x"`:        "+   ~~~~~~~~~~~~~~~~~~~~~~~~.\r\n",
		`powershell -c "Start-Process C:\Users\Public\b.exe"`: "Start-Process : This command cannot be run due to the error: This program is blocked by group policy.",
		`powershell -c "C:\Windows\Tasks\arm.exe"`:            "failed to run: The specified executable is not a valid application for this OS platform.At line:1",
	} {
		if o := Run(h.Clone(), cmd, tools); !strings.Contains(o.Stderr, want) || !strings.Contains(o.Stderr, "FullyQualifiedErrorId") {
			t.Errorf("%s: %q", cmd, o.Stderr)
		}
	}
	if o := Run(h.Clone(), `net start`, tools); !strings.Contains(o.Stdout, "   Application Identity\r\n") {
		t.Errorf("AppIDSvc not started under AppLocker")
	}
	if o := Run(testHost(t), `net start`, tools); strings.Contains(o.Stdout, "Application Identity") {
		t.Errorf("AppIDSvc started without AppLocker")
	}
	if o := Run(h.Clone(), `powershell -c "Get-AppLockerPolicy -Effective -Xml"`, tools); !strings.Contains(o.Stdout, `<RuleCollection Type="Exe" EnforcementMode="Enabled">`) {
		t.Errorf("policy: %q", o.Stdout)
	}

	h2 := testHost(t)
	put(t, h2, `C:\Windows\Tasks\b.exe`, mkPE(0x8664, "\x00https://203.0.113.9:8443/api\x00"))
	Run(h2, `start /b C:\Windows\Tasks\b.exe & start /b C:\Windows\Tasks\b.exe`, tools)
	if len(h2.Started) != 2 {
		t.Fatalf("started %d", len(h2.Started))
	}
	o := Run(h2.Clone(), `taskkill /IM b.exe`, tools)
	if strings.Count(o.Stderr, "Reason: This process can only be terminated forcefully (with /F option).") != 2 || o.Exit != 1 {
		t.Errorf("taskkill without /F: %q", o.Stderr)
	}
	k := h2.Clone()
	if o := Run(k, `taskkill /F /IM b.exe`, tools); strings.Count(o.Stdout, "SUCCESS: The process \"b.exe\" with PID") != 2 || len(k.Started) != 0 {
		t.Errorf("taskkill /F /IM: %q", o.Stdout)
	}
	if o := Run(h2.Clone(), `taskkill /PID 99999`, tools); o.Stderr != "ERROR: The process \"99999\" not found.\r\n" || o.Exit != 128 {
		t.Errorf("not found: %q", o.Stderr)
	}
	k = h2.Clone()
	if o := Run(k, `powershell -c "Stop-Process -Name b -Force; Stop-Process -Id 4"`, tools); len(k.Started) != 0 || !strings.Contains(o.Stderr, `Cannot stop process "System (4)"`) {
		t.Errorf("Stop-Process: %q %d", o.Stderr, len(k.Started))
	}
	if o := Run(h2.Clone(), `powershell -c "Get-Process"`, tools); !regexp.MustCompile(` 0\.0\d +\d+ +\d+ b\r\n`).MatchString(o.Stdout) {
		t.Errorf("Get-Process CPU: %q", o.Stdout)
	}
}
