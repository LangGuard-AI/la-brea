package winshell

import (
	"slices"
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
		// bare words that start with -, . or a digit and are not numbers are text; # starts a comment
		{`echo ---; echo done`, "---\ndone\n"},
		{`echo 192.0.2.10:80 .\a.txt 1st -3x - ---`, "192.0.2.10:80\n.\\a.txt\n1st\n-3x\n-\n---\n"},
		{`echo hi # c; echo commented out`, "hi\n"},
		{`Write-Output [Environment]::Is64BitProcess`, "[Environment]::Is64BitProcess\n"}, // a bare word in argument mode is text, not an expression
		{"echo a#b\n# a whole line; echo no\nWrite-Host c #d", "a#b\nc\n"},
		// redirections of the error stream change nothing: these cmdlets write none
		{`Write-Output 'x' 2>&1; Write-Output y 2>$null; Write-Host z 2> $null`, "x\ny\nz\n"},
		// a variable with a path glued on is one expandable string
		{`echo $env:COMPUTERNAME\$env:USERNAME`, "BWP-WEB01\\BWP-WEB01$\n"},
		{`Write-Output $env:USERPROFILE\Desktop ${env:TEMP}/x.txt`, "C:\\Windows\\system32\\config\\systemprofile\\Desktop\nC:\\Windows\\TEMP/x.txt\n"},
		{`echo $nope\x`, "\\x\n"}, // a variable never set is $null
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
		`$s = 'abc'; $s.Length`,
		`[Environment]::NewLine`,
		`$PSVersionTable.PSVersion | ConvertTo-Json`,
		`echo 1kb`, `echo 1e3`, `echo 1d`, `echo +5`, `echo .5`, // numbers in forms not emulated
		`echo -- x`,
		`echo x 3>&1`,
		`echo $env:TEMP\a[1]`,
	} {
		o := Run(testHost(t), psEnc(script), nil)
		if len(o.Uncovered) == 0 || o.Stdout != "" {
			t.Errorf("%s: %q uncovered %q", script, o.Stdout, o.Uncovered)
		}
	}
}

// In argument mode a bare word that starts with [ is text, not an expression: status markers such as
// [+] and [*] print as typed, and so does [math]::pi, as PowerShell prints them. A blank inside the
// brackets ends the word in PowerShell, which the word split here does not do: the model's.
func TestPSWriteBracketWord(t *testing.T) {
	for _, tc := range [][2]string{
		{`powershell -c "Write-Host [+] Done"`, "[+] Done\r\n"},
		{psEnc(`Write-Output [math]::pi`), "[math]::pi\r\n"},
		{psEnc(`echo [*] $env:COMPUTERNAME`), "[*]\r\nBWP-WEB01\r\n"},
		{psEnc(`Write-Output [Environment]::MachineName`), "[Environment]::MachineName\r\n"},
		{psEnc(`Write-Host [+] user: $env:USERNAME`), "[+] user: BWP-WEB01$\r\n"},
		{psEnc(`echo [x]$env:COMPUTERNAME`), "[x]BWP-WEB01\r\n"},
	} {
		if o := Run(testHost(t), tc[0], nil); o.Stdout != tc[1] || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("%s:\n got %q\nwant %q\nstderr %q uncovered %q", tc[0], o.Stdout, tc[1], o.Stderr, o.Uncovered)
		}
	}
	for _, script := range []string{`echo [ OK ]`, `echo a[b c]d`, `echo [a,b]`, `echo [x](1)`} {
		if o := Run(testHost(t), psEnc(script), nil); len(o.Uncovered) == 0 || o.Stdout != "" {
			t.Errorf("%s: %q uncovered %q", script, o.Stdout, o.Uncovered)
		}
	}
}

// A variable this powershell.exe never set expands to nothing, as in PowerShell with Set-StrictMode
// off, also when an earlier powershell.exe of the same command line set it. The variables
// PowerShell sets itself ($PID, $HOME, $_, the preference variables ...) and drive-qualified names
// go to the model.
func TestPSUnsetVar(t *testing.T) {
	for _, tc := range [][2]string{
		{psEnc(`"x $nosuchvar y"`), "x  y\r\n"},
		{psEnc(`$a = 'set'; "$a $b"`), "set \r\n"},
		{psEnc(`Write-Output "[${not set}]" x$nosuch $env:TEMP\$nosuch`), "[]\r\nx\r\nC:\\Windows\\TEMP\\\r\n"},
		{psEnc(`$a = 'x'`) + " & " + psEnc(`"[$a]"`), "[]\r\n"},
	} {
		if o := Run(testHost(t), tc[0], nil); o.Stdout != tc[1] || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("%s:\n got %q\nwant %q\nstderr %q uncovered %q", tc[0], o.Stdout, tc[1], o.Stderr, o.Uncovered)
		}
	}
	for _, script := range []string{`"[$PID]"`, `echo $HOME`, `"$Host"`, `"$_"`, `"$ErrorActionPreference"`, `"$MaximumHistoryCount"`,
		`"$variable:a"`, `"${C:\x.txt}"`, `echo $nope`} {
		if o := Run(testHost(t), psEnc(script), nil); len(o.Uncovered) == 0 || o.Stdout != "" {
			t.Errorf("%s: %q uncovered %q", script, o.Stdout, o.Uncovered)
		}
	}
}

// A comma list that names one long value many times is joined (-Separator, an expansion) or
// formatted only up to psTextMax: the statement goes to the model and holds little memory.
func TestPSWriteListBound(t *testing.T) {
	long := `$a = '` + strings.Repeat("A", 1024) + `'` + strings.Repeat("\n$a = \"$a$a\"", 9) // 512 KiB
	list := strings.TrimSuffix(strings.Repeat("$a,", 200), ",")
	var o Out
	if n := allocMiB(func() { o = Run(testHost(t), psEnc(long+"\nWrite-Host -Separator "+list+" x y"), nil) }); n > 32 || len(o.Uncovered) == 0 || o.Stdout != "" {
		t.Errorf("-Separator: allocated %d MiB, %.40q uncovered %d", n, o.Stdout, len(o.Uncovered))
	}
	big := strings.Repeat("A", 512<<10)
	refs := make([]any, 200)
	for i := range refs {
		refs[i] = big
	}
	for _, body := range []string{"$l", "$($l)"} {
		r, ok := &run{h: testHost(t), out: &Out{}, vars: map[string]any{"l": refs}}, true
		if n := allocMiB(func() { _, ok = r.psExpandAll(nil, body) }); n > 16 || ok {
			t.Errorf("expansion %s: allocated %d MiB, ok %v", body, n, ok)
		}
	}
	r, handled := &run{h: testHost(t), out: &Out{}, vars: map[string]any{"o": map[string]any{"k": big}}}, true
	var c call
	if n := allocMiB(func() { handled = r.psStatement(&c, "Write-Output "+strings.ReplaceAll(list, "$a", "$o")) }); n > 16 || handled || c.out.Len() != 0 {
		t.Errorf("object list: allocated %d MiB, handled %v, printed %d", n, handled, c.out.Len())
	}
}

// psKnown reads an expression up to psKnownMax bytes only, so a deep .ToString() nest costs it
// bounded work; the script goes to the model.
func TestPSKnownBound(t *testing.T) {
	e := "$true"
	for len(e) <= psKnownMax {
		e = "(" + e + ").ToString()"
	}
	if _, _, done := (&run{h: testHost(t), out: &Out{}}).psKnown(nil, e); done {
		t.Errorf("psKnown read %d bytes", len(e))
	}
	if o := Run(testHost(t), psEnc("Write-Output ("+e+")"), nil); len(o.Uncovered) == 0 || o.Stdout != "" {
		t.Errorf("deep nest: %q uncovered %d", o.Stdout, len(o.Uncovered))
	}
}

// A | inside quotes is text, not a pipeline stage break: Start-Process passes it to the program and
// Write-Output prints it. A | outside quotes still feeds the next stage.
func TestPSPipeQuoted(t *testing.T) {
	h := testHost(t)
	put(t, h, `C:\Users\Public\b.exe`, mkPE(0x8664, ""))
	o := Run(h.Clone(), psEnc(`Start-Process C:\Users\Public\b.exe -ArgumentList '-p','a|b'`), tools)
	if len(o.Uncovered) != 1 || o.Stderr != "" {
		t.Fatalf("Start-Process: %+v", o)
	}
	if _, u, _ := parseBin(o.Uncovered[0]); u.Args != "-p a|b" {
		t.Errorf("Start-Process args %q", u.Args)
	}
	for _, tc := range [][2]string{
		{`Write-Output 'a|b' "c | d"`, "a|b\nc | d\n"},
		{`Write-Output 'x | findstr y'`, "x | findstr y\n"},
		{`Write-Output 'a|b' c | findstr a`, "a|b\n"},
		{`Write-Output a b | findstr b`, "b\n"},
	} {
		o := Run(testHost(t), psEnc(tc[0]), nil)
		if got := strings.ReplaceAll(o.Stdout, "\r\n", "\n"); got != tc[1] || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("%s:\n got %q\nwant %q\nstderr %q uncovered %q", tc[0], got, tc[1], o.Stderr, o.Uncovered)
		}
	}
	// a pipeline in parentheses is not unwrapped: its later stages would be lost
	for _, script := range []string{`(Get-Process | findstr nomatch)`, `(Get-ChildItem C:\ | Select-Object -First 1) | Out-String`} {
		if o := Run(testHost(t), psEnc(script), nil); len(o.Uncovered) == 0 || o.Stdout != "" {
			t.Errorf("%s: %.200q uncovered %q", script, o.Stdout, o.Uncovered)
		}
	}
}

// A <# ... #> block comment (across lines too) is a blank, so the statements after its #> run; a
// # or <# inside quotes is text, and a backtick escapes the next character.
func TestPSComments(t *testing.T) {
	out := func(script string) Out { return Run(testHost(t), psEnc(script), nil) }
	want := out("whoami").Stdout + out("hostname").Stdout
	if o := out("whoami <# c #>; hostname"); o.Stdout != want || o.Stderr != "" || len(o.Uncovered) > 0 {
		t.Errorf("whoami <# c #>; hostname: %q %q uncovered %q, want %q", o.Stdout, o.Stderr, o.Uncovered, want)
	}
	for _, tc := range [][2]string{
		{"Write-Output a <# c #>; Write-Output b", "a\nb\n"},
		{"<# head #>Write-Output a <# x #> b", "a\nb\n"},
		{"Write-Output a <# one\ntwo; Write-Output no\n#> ; Write-Output b", "a\nb\n"},
		{"Write-Output a\r\n<#\r\n Write-Output no\r\n#>\r\nWrite-Output b", "a\nb\n"},
		{"Write-Output 'a # b' \"c <# d #> e\"; Write-Output f # g", "a # b\nc <# d #> e\nf\n"},
		{"Write-Output a `\n b", "a\nb\n"},
	} {
		o := out(tc[0])
		if got := strings.ReplaceAll(o.Stdout, "\r\n", "\n"); got != tc[1] || o.Stderr != "" || len(o.Uncovered) > 0 {
			t.Errorf("%q:\n got %q\nwant %q\nstderr %q uncovered %q", tc[0], got, tc[1], o.Stderr, o.Uncovered)
		}
	}
	for in, want := range map[string][]string{
		"Write-Output \"x`\"; y\" 'p`'; hostname": {"Write-Output \"x`\"; y\" 'p`'", "hostname"},
		"echo `#x; echo `; hostname":              {"echo `#x", "echo `; hostname"},
		"echo a <# c":                             {"echo a"},
	} {
		if got := statements(in); !slices.Equal(got, want) {
			t.Errorf("statements(%q) = %q, want %q", in, got, want)
		}
	}
}
