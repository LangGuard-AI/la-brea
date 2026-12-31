package winshell

import (
	"encoding/hex"
	"fmt"
	"labrea/internal/proto"
	"labrea/internal/shell"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// domainHost is testHost joined to a two-host domain, with mimikatz, Rubeus and Certify placed.
func domainHost(t testing.TB) *Host {
	h := testHost(t)
	h.Dom = (&Domain{NetBIOS: "BWPAY", DNS: "corp.brindlewoodpay.com", SID: "S-1-5-21-1-2-3", DCs: []string{"BWP-DC01"},
		Users: []DomainUser{
			{Name: "svc", RID: 1101, Groups: []string{"Domain Users", "srv-admins"}, Password: "pw-svc"},
			{Name: "adm", RID: 1102, Groups: []string{"Domain Admins", "Domain Users"}, Password: "pw-adm"},
			{Name: "krbtgt", RID: 502, Password: "pw-k", Disabled: true},
			{Name: "scan", RID: 1104, Groups: []string{"Domain Users"}, Password: "pw-scan", NoPreauth: true},
			{Name: "sqlsvc", RID: 1103, Groups: []string{"Domain Users"}, Password: "pw-sql", SPN: "MSSQLSvc/sql01.corp.brindlewoodpay.com:1433",
				Delegate: []string{"cifs/bwp-fs01.corp.brindlewoodpay.com"}},
		},
		CA: &CA{Name: "CA", Host: "BWP-DC01", Templates: []Template{{Name: "Esc", Enroll: []string{"Domain Computers"}, SupplyName: true, ClientAuth: true}}},
	}).View(func(s string) string { return s })
	mk := func(name, addr string, admins []string, logons []string) *Host {
		r := &Host{Hostname: name, Addr: addr, Prefix: 24, Domain: "BWPAY", DNSDomain: h.DNSDomain, OS: "windows-server-2019",
			InstallDate: "2023-01-01", Users: []User{{Name: `nt authority\system`, SID: "S-1-5-18"}}, Admins: admins, Logons: logons,
			Dirs: []string{`C:\Windows\Temp`, `C:\Windows\NTDS`}, Files: map[string]string{`C:\Windows\NTDS\ntds.dit`: ""}}
		if err := r.Fill(); err != nil {
			t.Fatal(err)
		}
		return r.Clone()
	}
	h.Remotes = map[string]*Host{
		"bwp-dc01": mk("BWP-DC01", "10.20.1.10", []string{`BWPAY\Domain Admins`}, nil),
		"bwp-fs01": mk("BWP-FS01", "10.20.1.21", []string{`BWPAY\srv-admins`}, []string{"adm"}),
	}
	for p, tool := range map[string]string{`C:\Temp\m.exe`: "mimikatz", `C:\Temp\r.exe`: "rubeus", `C:\Temp\c.exe`: "certify"} {
		h.Files[p], h.Info[p] = "", h.Info[p]
		inf := h.Info[p]
		inf.Tool, inf.Size = tool, 1000
		h.Info[p] = inf
	}
	h.Dirs = append(h.Dirs, `C:\Temp`)
	h.Peers["bwp-fs01"] = "10.20.1.21"
	return h.Clone()
}

var adTools = append([]Tool{
	{Name: "rubeus", Engine: "rubeus", Default: "rubeus\n"},
	{Name: "certify", Engine: "certify", Default: "certify\n"},
	{Name: "mimikatz", Engine: "mimikatz", Default: "mimikatz # \n"},
}, tools...)

func TestDomainSession(t *testing.T) {
	h := domainHost(t)
	run := func(line, want string) Out {
		t.Helper()
		o := Run(h, line, adTools)
		if !strings.Contains(o.Stdout+o.Stderr, want) {
			t.Fatalf("%s: want %q in %q", line, want, o.Stdout+o.Stderr)
		}
		return o
	}
	run(`dir \\bwp-fs01\c$`, "Access is denied.")
	run(`net use \\bwp-fs01\c$ /user:BWPAY\svc nope`, "1326")
	run(`net use \\bwp-fs01\c$ /user:BWPAY\svc pw-svc`, "completed successfully")
	run(`net use T: \\bwp-fs01\c$ /user:BWPAY\svc pw-svc`, "completed successfully")
	run(`net use \\bwp-fs01\it$ /user:BWPAY\adm pw-adm`, "System error 1219")
	run(`runas /netonly /user:adm cmd`, "Unable to acquire user password")
	run(`net use`, `OK           T:        \\bwp-fs01\c$`)
	run(`dir T:\`, "Windows")
	run(`dir T:\Windows`, ` Directory of T:\Windows`)
	run(`T: & cd & C: & cd`, "T:\\\r\nC:\\Windows\\system32\r\n")
	run(`cd /d T:\Windows & dir NTDS & cd`, " Directory of T:\\Windows\\NTDS")
	run(`cd /d T:\Windows & cd`, "T:\\Windows\r\n")
	h.Cwd = `C:\Windows\system32` // each request starts a new cmd.exe; this host is reused
	run(`cd T:\Windows & cd`, "C:\\Windows\\system32\r\n")
	run(`cd /d T:\nope`, "The system cannot find the path specified.")
	run(`Q:`, "The system cannot find the drive specified.")
	run(`net use T: \\bwp-fs01\c$`, "System error 85")
	run(`winrs -r:bwp-fs01 whoami`, `bwpay\svc`)
	run(`winrs -r:bwp-fs01 -u:BWPAY\svc -p:pw-svc pw`, `'pw' is not recognized`) // the command word inside the password is passed over
	if o := run(`winrs -r:bwp-fs01 whoami /groups`, `NT AUTHORITY\NETWORK`); !strings.Contains(o.Stdout, "S-1-5-2 ") || !strings.Contains(o.Stdout, "S-1-5-21-1-2-3-513 ") || !strings.Contains(o.Stdout, "S-1-5-21-1-2-3-1") {
		t.Fatal(o)
	}
	run(`winrs -r:bwp-fs01 C:\Temp\m.exe sekurlsa::logonpasswords`, "is not recognized") // not copied yet
	run(`copy C:\Temp\m.exe \\bwp-fs01\c$\Windows\Temp\m.exe`, "1 file(s) copied.")
	run(`echo key=hunter2> T:\Windows\Temp\n.txt`, "")
	run(`findstr key T:\Windows\Temp\n.txt`, "key=hunter2")
	run(`cd /d T:\Windows\Temp & findstr /n hunter n.txt & sort n.txt`, "1:key=hunter2")
	run(`more \\bwp-fs01\c$\Windows\Temp\n.txt`, "key=hunter2")
	run(`tree /f T:\Windows\Temp`, "n.txt")
	run(`T:\Windows\Temp\m.exe kerberos::purge`, "purge for current session is OK") // run from the share, here
	run(`cd /d T:\Windows\Temp & m kerberos::purge`, "purge for current session is OK")
	run(`\\bwp-fs01\c$\Windows\Temp\nope.exe`, "is not recognized")
	run(`echo @echo from %~dp0 %1 > T:\Windows\Temp\b.bat`, "")
	run(`T:\Windows\Temp\b.bat x`, `from \\bwp-fs01\c$\Windows\Temp\ x`)
	run(`\\bwp-fs01\c$\Windows\Temp\b x`, `from \\bwp-fs01\c$\Windows\Temp\ x`)
	o := run(`winrs -r:bwp-fs01 C:\Windows\Temp\m.exe privilege::debug sekurlsa::logonpasswords`, "* NTLM     : "+h.Dom.Users[1].NTLM)
	if !slices.ContainsFunc(o.Cloud, func(c shell.Cloud) bool { return c.Service == "ad" && c.Class == "dump" }) {
		t.Fatalf("no dump record: %+v", o.Cloud)
	}
	h.Remotes["bwp-fs01"].LocalNT = "00112233445566778899aabbccddeeff"
	if o := run(`winrs -r:bwp-fs01 C:\Windows\Temp\m.exe lsadump::sam`, "RID  : 000001f4 (500)\r\nUser : Administrator\r\n  Hash NTLM: 00112233445566778899aabbccddeeff\r\n"); !strings.Contains(o.Stdout, "User : WDAGUtilityAccount") {
		t.Fatal(o.Stdout)
	}
	if o.Session != nil || len(o.Remote) > 0 {
		t.Fatalf("a read-only hop reported changes: %+v %+v", o.Session, o.Remote)
	}
	nt := h.Remotes["bwp-fs01"].MachineNT()
	run(`winrs -r:bwp-fs01 C:\Windows\Temp\m.exe lsadump::secrets`, "Secret  : $MACHINE.ACC\r\ncur/hex : ")
	run(`winrs -r:bwp-fs01 C:\Windows\Temp\m.exe lsadump::secrets`, fmt.Sprintf("    NTLM:%x", nt))
	run(`winrs -r:bwp-fs01 C:\Windows\Temp\m.exe token::elevate`, "-> Impersonated !")
	run(`C:\Temp\r.exe asktgt /user:adm /rc4:`+h.Dom.Users[1].NTLM+` /ptt`, "Ticket successfully imported")
	run(`dir \\bwp-dc01\c$\Windows\NTDS`, "ntds.dit") // no mapped connection to the DC: the ticket is used
	h.Sess.Uses = map[string]string{"bwp-fs01": "svc"}
	if o := run(`C:\Temp\m.exe "lsadump::dcsync /user:krbtgt"`, "Hash NTLM: "+h.Dom.Users[2].NTLM); !adClassed(o, "dcsync") || o.Class != "lateral" {
		t.Fatalf("dcsync: %+v, class %q", o.Cloud, o.Class)
	}
}

// adClassed says whether o recorded a domain action of class.
func adClassed(o Out, class string) bool {
	return slices.ContainsFunc(o.Cloud, func(c shell.Cloud) bool { return c.Service == "ad" && c.Class == class })
}

// TestTickets forges and requests tickets: each opens shares only when built with the session's keys.
func TestTickets(t *testing.T) {
	h := domainHost(t)
	run := func(line, want string) Out {
		t.Helper()
		o := Run(h, line, adTools)
		if !strings.Contains(o.Stdout+o.Stderr, want) {
			t.Fatalf("%s: want %q in %q", line, want, o.Stdout+o.Stderr)
		}
		return o
	}
	krbtgt, sql := h.Dom.Users[2].NTLM, h.Dom.Users[4].NTLM
	dc, fs := `dir \\bwp-dc01\c$\Windows\NTDS`, `dir \\bwp-fs01\c$\Windows`
	golden := `C:\Temp\m.exe "kerberos::golden /user:adm /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /krbtgt:`

	run(golden+`00112233445566778899aabbccddeeff /ptt"`, "successfully submitted")
	run(dc, "Access is denied.") // the wrong key: built, imported, refused
	if o := run(golden+krbtgt+` /ptt"`, "successfully submitted"); !adClassed(o, "golden") {
		t.Fatalf("golden: %+v", o.Cloud)
	}
	run(dc, "ntds.dit")
	run(`C:\Temp\m.exe kerberos::purge`, "purge for current session is OK")
	run(dc, "Access is denied.")

	run(`cd /d C:\Windows\Temp & `+golden+krbtgt+`"`, "Final Ticket Saved to file !")
	run(`C:\Temp\m.exe "kerberos::ptt C:\Windows\Temp\ticket.kirbi"`, "OK")
	run(dc, "ntds.dit")
	run(`C:\Temp\r.exe purge`, "purged")
	run(`C:\Temp\r.exe golden /user:ghost /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /rc4:`+krbtgt+` /ptt`, "Forged a TGT")
	run(dc, "Access is denied.") // no such account: the KDC checks the PAC's user

	run(`C:\Temp\r.exe s4u /user:sqlsvc /rc4:`+sql+` /impersonateuser:adm /msdsspn:cifs/bwp-dc01.corp.brindlewoodpay.com /ptt`, "KDC_ERR_BADOPTION")
	if o := run(`C:\Temp\r.exe s4u /user:sqlsvc /rc4:`+sql+` /impersonateuser:svc /msdsspn:cifs/bwp-fs01.corp.brindlewoodpay.com /ptt`, "S4U2proxy success!"); !adClassed(o, "s4u") {
		t.Fatalf("s4u: %+v", o.Cloud)
	}
	run(fs, "System32")
	run(dc, "Access is denied.")
	run(`C:\Temp\r.exe purge`, "purged")

	o := run(`C:\Temp\r.exe asktgt /user:svc /password:pw-svc`, "TGT request successful!")
	tgt := regexp.MustCompile(`doI\S+`).FindString(o.Stdout)
	run(fs, "Access is denied.")
	run(`C:\Temp\r.exe asktgs /ticket:`+tgt+` /service:cifs/nosuch.corp.brindlewoodpay.com`, "KDC_ERR_S_PRINCIPAL_UNKNOWN")
	run(`C:\Temp\r.exe asktgs /ticket:`+tgt+` /service:cifs/bwp-fs01.corp.brindlewoodpay.com /ptt`, "Ticket successfully imported!")
	run(fs, "System32")
	run(`C:\Temp\r.exe silver /service:MSSQLSvc/sql01.corp.brindlewoodpay.com:1433 /rc4:`+sql+` /user:adm /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /ptt`, "Forged a TGS")

	// A computer's services take its machine hash, which its SECURITY hive gives.
	run(`C:\Temp\r.exe purge`, "purged")
	silver := `C:\Temp\r.exe silver /service:cifs/bwp-fs01.corp.brindlewoodpay.com /user:svc /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /ptt /rc4:`
	run(silver+strings.Repeat("ab", 16), "Forged a TGS")
	run(fs, "Access is denied.")
	nt := h.Remotes["bwp-fs01"].MachineNT()
	run(silver+hex.EncodeToString(nt[:]), "Forged a TGS")
	run(fs, "System32")
}

// TestKlist lists the tickets the session imported, with the same times on each call, until a purge.
func TestKlist(t *testing.T) {
	h := domainHost(t)
	run := func(line, want string) string {
		t.Helper()
		o := Run(h, line, adTools)
		out := strings.ReplaceAll(o.Stdout+o.Stderr, "\r\n", "\n")
		if !strings.Contains(out, want) {
			t.Fatalf("%s: want %q in %q", line, want, out)
		}
		return out
	}
	realm := "CORP.BRINDLEWOODPAY.COM"
	run(`klist`, "Cached Tickets: (0)")

	o := run(`C:\Temp\r.exe asktgt /user:svc /password:pw-svc`, "TGT request successful!")
	run(`C:\Temp\r.exe ptt /ticket:`+regexp.MustCompile(`doI\S+`).FindString(o), "Ticket successfully imported!")
	first := run(`klist`, "Cached Tickets: (1)\n\n#0>\tClient: svc @ "+realm+"\n\tServer: krbtgt/"+realm+" @ "+realm+"\n")
	for _, want := range []string{"\tKerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96\n", "\tTicket Flags 0x40e10000 -> forwardable renewable initial pre_authent name_canonicalize \n",
		"\tSession Key Type: RSADSI RC4-HMAC(NT)\n\tCache Flags: 0x1 -> PRIMARY \n\tKdc Called: \n"} {
		if !strings.Contains(first, want) {
			t.Fatalf("want %q in %q", want, first)
		}
	}
	m := regexp.MustCompile(`\tStart Time: (.+) \(local\)\n\tEnd Time:   (.+) \(local\)\n\tRenew Time: (.+) \(local\)\n`).FindStringSubmatch(first)
	if m == nil {
		t.Fatalf("no times: %q", first)
	}
	var at [3]time.Time
	for i := range at {
		var err error
		if at[i], err = time.Parse("1/2/2006 15:04:05", m[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(at[0]); d < -time.Second || d > time.Minute || at[1].Sub(at[0]) != 10*time.Hour || at[2].Sub(at[0]) != 7*24*time.Hour {
		t.Fatalf("times %v", at)
	}
	if again := run(`klist tickets`, "Cached Tickets: (1)"); again != first {
		t.Fatalf("klist changed between calls:\n%s\n%s", first, again)
	}

	// A member server's account is not trusted for delegation, so its ticket has no ok_as_delegate; a DC's has it.
	block := func(out, server string) string {
		i := strings.Index(out, "\tServer: "+server+" @ ")
		if i < 0 {
			t.Fatalf("no %s in %q", server, out)
		}
		return out[i : i+strings.Index(out[i:], "\n\n")]
	}
	fs := run(`C:\Temp\r.exe asktgs /ticket:`+regexp.MustCompile(`doI\S+`).FindString(o)+` /service:cifs/bwp-fs01.corp.brindlewoodpay.com /ptt`, "Ticket successfully imported!")
	if !strings.Contains(fs, "  Flags                    :  name_canonicalize, pre_authent, renewable, forwardable\n") {
		t.Fatalf("asktgs cifs/bwp-fs01 flags: %q", fs)
	}
	run(`klist`, "Cached Tickets: (2)")
	out := run(`klist`, "#1>\tClient: svc @ "+realm+"\n\tServer: cifs/bwp-fs01.corp.brindlewoodpay.com @ "+realm+"\n")
	if b := block(out, "cifs/bwp-fs01.corp.brindlewoodpay.com"); !strings.Contains(b, "\tTicket Flags 0x40a10000 -> forwardable renewable pre_authent name_canonicalize \n") {
		t.Fatalf("cifs/bwp-fs01: %q", b)
	}
	dc := run(`C:\Temp\r.exe asktgs /ticket:`+regexp.MustCompile(`doI\S+`).FindString(o)+` /service:cifs/bwp-dc01.corp.brindlewoodpay.com /ptt`, "Ticket successfully imported!")
	if !strings.Contains(dc, "  Flags                    :  name_canonicalize, ok_as_delegate, pre_authent, renewable, forwardable\n") {
		t.Fatalf("asktgs cifs/bwp-dc01 flags: %q", dc)
	}
	out = run(`klist`, "Cached Tickets: (3)")
	if b := block(out, "cifs/bwp-dc01.corp.brindlewoodpay.com"); !strings.Contains(b, "\tTicket Flags 0x40a50000 -> forwardable renewable pre_authent ok_as_delegate name_canonicalize \n") {
		t.Fatalf("cifs/bwp-dc01: %q", b)
	}

	// A logon session holds one TGT: the one imported last replaces the other in klist.
	run(`C:\Temp\r.exe asktgt /user:adm /password:pw-adm /ptt`, "Ticket successfully imported!")
	out = run(`klist`, "Cached Tickets: (3)\n\n#0>\tClient: adm @ "+realm+"\n\tServer: krbtgt/"+realm+" @ "+realm+"\n")
	if strings.Count(out, "\tServer: krbtgt/") != 1 || strings.Count(out, "PRIMARY") != 1 {
		t.Fatalf("want one TGT: %q", out)
	}
	run(`C:\Temp\r.exe ptt /ticket:`+regexp.MustCompile(`doI\S+`).FindString(o), "Ticket successfully imported!")
	run(`klist`, "Cached Tickets: (3)\n\n#0>\tClient: svc @ "+realm+"\n\tServer: krbtgt/"+realm+" @ "+realm+"\n")
	run(`klist purge`, "\tDeleting all tickets:\n\tTicket(s) purged!\n")
	run(`klist`, "Cached Tickets: (0)")
	run(`dir \\bwp-fs01\c$\Windows`, "Access is denied.") // the purge took the tickets out of the session

	// mimikatz kerberos::ptt of a ticket file, then kerberos::purge.
	run(`cd /d C:\Windows\Temp & C:\Temp\m.exe "kerberos::golden /user:adm /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /krbtgt:`+h.Dom.Users[2].NTLM+`"`, "Final Ticket Saved to file !")
	run(`C:\Temp\m.exe "kerberos::ptt C:\Windows\Temp\ticket.kirbi"`, "OK")
	run(`klist`, "Cached Tickets: (1)\n\n#0>\tClient: adm @ "+realm+"\n")
	run(`C:\Temp\m.exe kerberos::purge`, "purge for current session is OK")
	run(`klist`, "Cached Tickets: (0)")
}

func FuzzDomain(f *testing.F) {
	for _, s := range []string{`net use \\bwp-fs01\c$ /user:BWPAY\svc pw-svc & dir \\bwp-fs01\c$\Windows`, `winrs -r:bwp-dc01 -u:adm -p:pw-adm cmd /c "dir C:\"`,
		`net group "Domain Admins" /domain`, `net view \\bwp-dc01`, `C:\Temp\r.exe asktgt /user:adm /password:pw-adm /ptt & C:\Temp\r.exe klist`,
		`C:\Temp\c.exe request /template:Esc /altname:adm`, `C:\Temp\m.exe "lsadump::dcsync /user:krbtgt" vault::cred`, `nltest /dclist:bwpay`,
		`copy \\bwp-fs01\c$\Windows\NTDS\ntds.dit x`, `ntdsutil "ac i ntds" "ifm" "create full C:\x" q q`, `schtasks /create /tn a /tr b`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		h := domainHost(t)
		Run(h, line, adTools)
		Run(h, line, adTools) // again, with the first run's session
	})
}

func TestASRepRoastHashCracks(t *testing.T) {
	o := Run(domainHost(t), `C:\Temp\r.exe asreproast`, adTools)
	m := regexp.MustCompile(`\$krb5asrep\$23\$scan@[^:]+:([0-9a-f]{32})\$([0-9a-f]+)`).FindStringSubmatch(o.Stdout)
	if m == nil {
		t.Fatalf("no hash: %s", o.Stdout)
	}
	c, _ := hex.DecodeString(m[1] + m[2])
	if p, ok := proto.Decrypt(proto.ETypeRC4, proto.Key(proto.ETypeRC4, "pw-scan", ""), 3, c); !ok || p[0] != 0x79 {
		t.Fatal("the hash does not crack to the account's password")
	}
	if !adClassed(o, "asrep") || o.Class != "lateral" {
		t.Fatalf("records %+v, class %q", o.Cloud, o.Class)
	}
}

func TestKerberoastHashCracks(t *testing.T) {
	o := Run(domainHost(t), `C:\Temp\r.exe kerberoast`, adTools)
	m := regexp.MustCompile(`\$krb5tgs\$23\$\*sqlsvc\$[^*]+\*\$([0-9a-f]{32})\$([0-9a-f]+)`).FindStringSubmatch(o.Stdout)
	if m == nil {
		t.Fatalf("no hash: %s", o.Stdout)
	}
	c, _ := hex.DecodeString(m[1] + m[2])
	if _, ok := proto.Decrypt(proto.ETypeRC4, proto.Key(proto.ETypeRC4, "pw-sql", ""), 2, c); !ok {
		t.Fatal("the hash does not crack to the account's password")
	}
	if _, ok := proto.Decrypt(proto.ETypeRC4, proto.Key(proto.ETypeRC4, "guess", ""), 2, c); ok {
		t.Fatal("cracks to any password")
	}
	if !slices.ContainsFunc(o.Cloud, func(c shell.Cloud) bool { return c.Service == "ad" && c.Class == "roast" }) || o.Class != "discover" {
		t.Fatalf("records %+v, class %q", o.Cloud, o.Class)
	}
}

// TestServiceBatchLine runs the command line smbexec gives a service: carets are removed once, the
// batch file runs, and \\127.0.0.1\C$ is the host's own C: for an administrator.
func TestServiceBatchLine(t *testing.T) {
	h := domainHost(t)
	h.Writable, h.Private = []string{`C:\`}, nil
	h.Users[0].Groups = append(h.Users[0].Groups, `BUILTIN\Administrators`)
	Run(h, `echo hostname ^> \\127.0.0.1\C$\__output 2^>^&1 > %SYSTEMROOT%\abcd.bat & %COMSPEC% /Q /c %SYSTEMROOT%\abcd.bat & del %SYSTEMROOT%\abcd.bat`, adTools)
	if got := h.Changes[`C:\__output`].Data; got != h.Hostname+"\r\n" {
		t.Fatalf("output file: %q", got)
	}
	if c, ok := h.Changes[`C:\Windows\abcd.bat`]; !ok || !c.Gone {
		t.Fatal("the batch file was not deleted")
	}
	h = domainHost(t) // not an administrator: C$ on itself is refused
	if o := Run(h, `hostname > \\localhost\C$\x.txt`, adTools); o.Stderr == "" {
		t.Fatal("a non-administrator wrote to its own C$")
	}
}

// TestNetView lists another host's shares, hidden ones only with /all; browse lists fail as on Server 2019.
func TestNetView(t *testing.T) {
	h := domainHost(t)
	h.Remotes["bwp-fs01"].Shares = map[string]string{"Treasury": `C:\Windows`, "it$": `C:\Windows\Temp`}
	o := Run(h, `net view \\bwp-fs01`, adTools)
	if !strings.Contains(o.Stdout, "Treasury    Disk") || strings.Contains(o.Stdout, "it$") {
		t.Fatalf("net view: %q", o.Stdout)
	}
	if o := Run(h, `net view \\bwp-fs01 /all`, adTools); !strings.Contains(o.Stdout, "it$") || !strings.Contains(o.Stdout, "IPC$        IPC") {
		t.Fatalf("net view /all: %q", o.Stdout)
	}
	if o := Run(h, `net view /domain`, adTools); !strings.Contains(o.Stderr, "System error 6118") || len(o.Uncovered) > 0 {
		t.Fatalf("net view /domain: %+v", o)
	}
}

// TestCoverage answers recon commands from the world rather than the model.
func TestCoverage(t *testing.T) {
	h := domainHost(t)
	for line, want := range map[string]string{
		`net session`:                        "System error 5",
		`net time`:                           `Current time at \\bwp-dc01.corp.brindlewoodpay.com is `,
		`net config workstation`:             "Workstation domain                  BWPAY",
		`net statistics workstation`:         `Workstation Statistics for \\`,
		`net accounts /domain`:               "Computer role:                                        PRIMARY",
		`tree C:\Windows\System32 /f`:        "│   cmd.exe",
		`attrib C:\Windows\System32\cmd.exe`: `A            C:\Windows\System32\cmd.exe`,
		`fsutil fsinfo drives`:               "requires that you have administrative privileges",
		`wevtutil qe Security /c:5`:          "Access is denied.",
	} {
		o := Run(h, line, adTools)
		if !strings.Contains(o.Stdout+o.Stderr, want) || len(o.Uncovered) > 0 {
			t.Errorf("%s: want %q in %q (uncovered %v)", line, want, o.Stdout+o.Stderr, o.Uncovered)
		}
	}
}
