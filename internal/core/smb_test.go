package core

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
	"labrea/internal/winshell"
)

type smbClient struct {
	t    *testing.T
	c    net.Conn
	msg  uint64
	sess uint64
	tree uint32
}

func (k *smbClient) rt(cmd uint16, body []byte) (status uint32, resp []byte) {
	k.msg++
	m := proto.SMB2Request(cmd, k.msg, k.sess, body)
	binary.LittleEndian.PutUint32(m[36:], k.tree)
	k.c.Write(append([]byte{0, byte(len(m) >> 16), byte(len(m) >> 8), byte(len(m))}, m...))
	var h [4]byte
	if _, err := io.ReadFull(k.c, h[:]); err != nil {
		k.t.Fatal(err)
	}
	b := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
	io.ReadFull(k.c, b)
	return binary.LittleEndian.Uint32(b[8:]), b
}

func smbDial(t *testing.T, addr, user, pass string) *smbClient {
	k, st := smbDialHash(t, addr, user, "BWPAY", proto.NTHash(pass))
	if st != 0 {
		t.Fatalf("logon %s: %#x", user, st)
	}
	return k
}

func smbDialHash(t *testing.T, addr, user, domain string, hash [16]byte) (*smbClient, uint32) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	k := &smbClient{t: t, c: c}
	k.rt(proto.SMBNegotiate, proto.SMB2Negotiate())
	_, ch := k.rt(proto.SMBSessionSetup, proto.SMB2SessionSetup(proto.ClientNegotiate()))
	k.sess = binary.LittleEndian.Uint64(ch[40:])
	st, _ := k.rt(proto.SMBSessionSetup, proto.SMB2SessionSetup(proto.ClientAuthenticate(ch[64:], user, domain, hash)))
	return k, st
}

// The local Administrator hash a SAM dump shows on one member server logs on to the web host:
// one password on every server, no LAPS.
func TestLocalAdminReuse(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.83")
	nt := s.winHostView(a, "BWP-FS01").LocalNT
	if nt == "" || nt != s.winHostView(a, "BWP-WEB01").LocalNT {
		t.Fatalf("local hash: %q", nt)
	}
	var hash [16]byte
	hex.Decode(hash[:], []byte(nt))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	if _, st := smbDialHash(t, ln.Addr().String(), "Administrator", "BWPAY", hash); st == 0 {
		t.Fatal("the local hash logged on as the domain Administrator")
	}
	k, st := smbDialHash(t, ln.Addr().String(), "administrator", ".", hash)
	if st != 0 {
		t.Fatalf("local admin logon: %#x", st)
	}
	if st := k.connect("C$"); st != 0 {
		t.Fatalf("C$ as local admin: %#x", st)
	}
	// samr: an administrator lists the host's local accounts (samrdump, netexec --users).
	k.connect("IPC$")
	st, pipe := k.open("samr", 0x12019f, 1, 0)
	if st != 0 {
		t.Fatalf("samr: %#x", st)
	}
	call := func(id uint32, opnum uint16, stub []byte) []byte {
		k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.RPCCall(id, opnum, stub)))
		_, r := k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
		pdu := r[64+16:]
		return pdu[24:binary.LittleEndian.Uint16(pdu[8:])]
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.SrvsvcBind(1)))
	k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
	srv := call(2, 0, make([]byte, 8))[:20]
	sid := proto.SIDBytes(s.winHostView(a, "BWP-WEB01").MachineSID())
	dom := call(3, 7, append(append(append([]byte(nil), srv...), 0, 0, 0, 2), sid...))[:20]
	users := call(4, 13, append(append([]byte(nil), dom...), make([]byte, 12)...))
	if !bytes.Contains(users, utf16le("WDAGUtilityAccount")) || binary.LittleEndian.Uint32(users[len(users)-4:]) != 0 {
		t.Errorf("samr users: %x", users)
	}
	user := call(5, 34, binary.LittleEndian.AppendUint32(append(append([]byte(nil), dom...), 0, 0, 0, 2), 500))[:20]
	if info := call(6, 47, append(append([]byte(nil), user...), 21, 0)); !bytes.Contains(info, utf16le("Built-in account for administering")) {
		t.Errorf("samr user info: %x", info)
	}
	if _, st := smbDialHash(t, ln.Addr().String(), "administrator", ".", proto.NTHash("Password1")); st == 0 {
		t.Fatal("a guessed local password worked")
	}
}

func (k *smbClient) connect(share string) uint32 { return k.connectTo("10.0.4.12", share) }

func (k *smbClient) connectTo(server, share string) uint32 {
	st, r := k.rt(proto.SMBTreeConnect, proto.SMB2TreeConnect(`\\`+server+`\`+share))
	if st == 0 {
		k.tree = binary.LittleEndian.Uint32(r[36:])
	}
	return st
}

func (k *smbClient) open(name string, access, disp, opts uint32) (uint32, [16]byte) {
	st, r := k.rt(proto.SMBCreate, proto.SMB2Create(name, access, disp, opts))
	var fid [16]byte
	if st == 0 {
		copy(fid[:], r[64+64:])
	}
	return st, fid
}

// TestSMBShares browses the web host's shares over SMB2 with issued credentials: an administrator
// lists and reads C$ and uploads into it, a plain user is turned away, and srvsvc enumerates shares.
func TestSMBShares(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.80")
	admin, user := s.T.Issue(web, "ad", "svc_settle"), s.T.Issue(web, "ad", "k.haddad")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)

	u := smbDial(t, ln.Addr().String(), "k.haddad", user)
	if st := u.connect("C$"); st != proto.StatusAccessDenied {
		t.Fatalf("plain user C$: %#x", st)
	}
	if st := u.connect("nosuch"); st != proto.StatusBadNetworkName {
		t.Fatalf("missing share: %#x", st)
	}

	k := smbDial(t, ln.Addr().String(), "svc_settle", admin)
	if st := k.connect("IPC$"); st != 0 {
		t.Fatalf("IPC$: %#x", st)
	}
	st, pipe := k.open("srvsvc", 0x12019f, 1, 0)
	if st != 0 {
		t.Fatalf("srvsvc: %#x", st)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.SrvsvcBind(1)))
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0)); st != 0 || r[64+16+2] != 12 {
		t.Fatalf("bind ack: %#x %x", st, r)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.SrvsvcShareEnum(2, `\\10.0.4.12`)))
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0)); st != 0 || !bytes.Contains(r, []byte("C\x00$\x00")) || !bytes.Contains(r, []byte("R\x00e\x00m\x00o\x00t\x00e\x00 \x00I\x00P\x00C")) {
		t.Fatalf("share enum: %#x %q", st, r)
	}

	if st := k.connect("C$"); st != 0 {
		t.Fatalf("admin C$: %#x", st)
	}
	st, dir := k.open(`inetpub\bwpay`, 0x100081, 1, 1)
	if st != 0 {
		t.Fatalf("open folder: %#x", st)
	}
	st, r := k.rt(proto.SMBQueryDir, proto.SMB2QueryDir(dir, 0x25, "*"))
	if st != 0 || !bytes.Contains(r, []byte("w\x00e\x00b\x00.\x00c\x00o\x00n\x00f\x00i\x00g")) {
		t.Fatalf("listing: %#x", st)
	}
	if st, _ := k.rt(proto.SMBQueryDir, proto.SMB2QueryDir(dir, 0x25, "*")); st != proto.StatusNoMoreFiles {
		t.Fatalf("second listing: %#x", st)
	}
	st, f := k.open(`inetpub\bwpay\web.config`, 0x120089, 1, 0x40)
	if st != 0 {
		t.Fatalf("open file: %#x", st)
	}
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(f, 65536, 0)); st != 0 || !bytes.Contains(r, []byte("connectionStrings")) {
		t.Fatalf("read: %#x", st)
	}
	if st, r := k.rt(proto.SMBQueryInfo, proto.SMB2QueryInfo(f, 3, 0, 4096)); st != 0 || !bytes.Contains(r, proto.SIDBytes("S-1-5-32-545")[4:]) {
		t.Fatalf("security descriptor: %#x %x", st, r)
	}
	k.rt(proto.SMBClose, proto.SMB2Close(f))
	if st, _ := k.open(`..\Windows`, 0x80, 1, 0); st != proto.StatusNameInvalid {
		t.Fatalf("dot-dot: %#x", st)
	}

	st, up := k.open(`Windows\Temp\x.bat`, 0x12019f, 5, 0x40)
	if st != 0 {
		t.Fatalf("create: %#x", st)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(up, 0, []byte("whoami > out.txt\r\n")))
	k.rt(proto.SMBClose, proto.SMB2Close(up))
	if _, _, ok := s.winHostView(web, s.P.world.Web.Host).Stat(`C:\Windows\Temp\x.bat`); !ok {
		t.Fatal("the uploaded file is not in the session's overlay")
	}
	// Opening without overwrite patches the file; a read sees the writes so far.
	st, up = k.open(`Windows\Temp\x.bat`, 0x12019f, 1, 0x40)
	if st != 0 {
		t.Fatalf("reopen: %#x", st)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(up, 0, []byte("hostname")))
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(up, 100, 0)); st != 0 || !bytes.Contains(r, []byte("hostname out.txt")) {
		t.Fatalf("patched read: %#x %q", st, r)
	}
	k.rt(proto.SMBClose, proto.SMB2Close(up))
	if data, _ := s.winHostView(web, s.P.world.Web.Host).ReadFile(`C:\Windows\Temp\x.bat`); data != "hostname out.txt\r\n" {
		t.Fatalf("patched file %q", data)
	}
	// Rename takes a name relative to the share.
	st, up = k.open(`Windows\Temp\x.bat`, 0x110080, 1, 0x40)
	if st != 0 {
		t.Fatalf("open for rename: %#x", st)
	}
	name := []byte("W\x00i\x00n\x00d\x00o\x00w\x00s\x00\\\x00T\x00e\x00m\x00p\x00\\\x00y\x00.\x00b\x00a\x00t\x00")
	info := binary.LittleEndian.AppendUint32(make([]byte, 16), uint32(len(name)))
	if st, _ := k.rt(proto.SMBSetInfo, proto.SMB2SetInfo(up, 10, append(info, name...))); st != 0 {
		t.Fatalf("rename: %#x", st)
	}
	k.rt(proto.SMBClose, proto.SMB2Close(up))
	v := s.winHostView(web, s.P.world.Web.Host)
	if data, _ := v.ReadFile(`C:\Windows\Temp\y.bat`); data != "hostname out.txt\r\n" {
		t.Fatalf("renamed file %q", data)
	}
	if _, _, ok := v.Stat(`C:\Windows\Temp\x.bat`); ok {
		t.Fatal("the old name is still there")
	}
}

// TestSMBExec walks impacket smbexec's steps over svcctl: an administrator creates and starts a
// service whose command writes to C$, reads and deletes the output; a plain user cannot open the manager.
func TestSMBExec(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.81")
	admin, user := s.T.Issue(web, "ad", "svc_settle"), s.T.Issue(web, "ad", "k.haddad")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	le := binary.LittleEndian
	call := func(k *smbClient, pipe [16]byte, id uint32, opnum uint16, stub []byte) []byte {
		k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.RPCCall(id, opnum, stub)))
		st, r := k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
		if st != 0 || len(r) < 64+16+24 {
			t.Fatalf("opnum %d: %#x", opnum, st)
		}
		return r[64+16+24:] // the stub after the response header
	}
	scm := func(k *smbClient) (pipe [16]byte, stub []byte) {
		k.connect("IPC$")
		st, pipe := k.open("svcctl", 0x12019f, 1, 0)
		if st != 0 {
			t.Fatalf("svcctl: %#x", st)
		}
		k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.SvcctlBind(1)))
		k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
		return pipe, call(k, pipe, 2, 15, make([]byte, 12))
	}

	u := smbDial(t, ln.Addr().String(), "k.haddad", user)
	if _, r := scm(u); le.Uint32(r[20:]) != 5 {
		t.Fatalf("plain user OpenSCManager: %d", le.Uint32(r[20:]))
	}

	k := smbDial(t, ln.Addr().String(), "svc_settle", admin)
	k.connectTo("BWP-DC01", "IPC$") // the pipes answer as the host the tree names: not an administrator there
	if st, dcPipe := k.open("svcctl", 0x12019f, 1, 0); st != 0 {
		t.Fatalf("DC svcctl: %#x", st)
	} else {
		k.rt(proto.SMBWrite, proto.SMB2Write(dcPipe, 0, proto.SvcctlBind(1)))
		k.rt(proto.SMBRead, proto.SMB2Read(dcPipe, 4280, 0))
		if r := call(k, dcPipe, 2, 15, make([]byte, 12)); le.Uint32(r[20:]) != 5 {
			t.Fatalf("DC OpenSCManager: %d", le.Uint32(r[20:]))
		}
	}
	pipe, r := scm(k)
	if le.Uint32(r[20:]) != 0 {
		t.Fatalf("OpenSCManager: %d", le.Uint32(r[20:]))
	}
	// Stock services: opened by name, a stopped one starts (RemoteRegistry, as secretsdump does), and it stays started.
	open := func(name string) []byte {
		r := call(k, pipe, 2, 16, append(append(r[:20:20], proto.NDRString(name)...), 0xff, 1, 0x0f, 0))
		if le.Uint32(r[20:]) != 0 {
			t.Fatalf("OpenService %s: %d", name, le.Uint32(r[20:]))
		}
		return r[:20:20]
	}
	state := func(h []byte) uint32 { return le.Uint32(call(k, pipe, 2, 6, h)[4:]) }
	if state(open("W3SVC")) != 4 || state(open("RemoteRegistry")) != 1 {
		t.Fatal("stock service states")
	}
	if r := call(k, pipe, 2, 19, append(open("RemoteRegistry"), make([]byte, 8)...)); le.Uint32(r) != 0 || state(open("remoteregistry")) != 4 {
		t.Fatalf("start RemoteRegistry: %d", le.Uint32(r))
	}
	if r := call(k, pipe, 2, 16, append(append(r[:20:20], proto.NDRString("nosuch")...), 0xff, 1, 0x0f, 0)); le.Uint32(r[20:]) != 1060 {
		t.Fatal("unknown service opened")
	}
	// the host's own service (a seed's extra, as sc and Get-Service list it) opens and runs
	wh := s.P.world.WinHost(s.P.world.Web.Host) // the tree's host
	wh.Services = append(wh.Services, winshell.Service{Name: "Zabbix Agent", Display: "Zabbix Agent", PID: 4012})
	if state(open("zabbix agent")) != 4 {
		t.Fatal("the host's own service not running")
	}
	bin := `%COMSPEC% /Q /c echo hostname ^> \\127.0.0.1\C$\__output 2^>^&1 > %SYSTEMROOT%\x.bat & %COMSPEC% /Q /c %SYSTEMROOT%\x.bat & del %SYSTEMROOT%\x.bat`
	cs := append(append(r[:20:20], proto.NDRString("BTOBTO")...), 0, 0, 0, 0)
	cs = le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(cs, 0xf01ff), 0x10), 3), 0)
	cs = append(cs, proto.NDRString(bin)...)
	r = call(k, pipe, 3, 12, append(cs, make([]byte, 24)...))
	if le.Uint32(r[24:]) != 0 {
		t.Fatalf("CreateService: %d", le.Uint32(r[24:]))
	}
	if r = call(k, pipe, 4, 19, append(r[4:24:24], make([]byte, 8)...)); le.Uint32(r) != 1053 {
		t.Fatalf("StartService: %d", le.Uint32(r))
	}

	k.connect("C$")
	st, f := k.open(`__output`, 0x120089, 1, 0x40)
	if st != 0 {
		t.Fatalf("open output: %#x", st)
	}
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(f, 65536, 0)); st != 0 || !bytes.Contains(r, []byte("BWP-WEB01")) {
		t.Fatalf("output: %#x %q", st, r)
	}
	k.rt(proto.SMBClose, proto.SMB2Close(f))
	if st, f = k.open(`__output`, 0x10000, 1, 0x1000); st != 0 { // DELETE, FILE_DELETE_ON_CLOSE
		t.Fatalf("open for delete: %#x", st)
	}
	k.rt(proto.SMBClose, proto.SMB2Close(f))
	if st, _ := k.open(`__output`, 0x120089, 1, 0x40); st != proto.StatusNameNotFound {
		t.Fatalf("after delete: %#x", st)
	}
	if _, _, ok := s.winHostView(web, s.P.world.Web.Host).Stat(`C:\Windows\x.bat`); ok {
		t.Fatal("the batch file was not deleted")
	}

	// PsExec: RemComSvc uploaded to ADMIN$ and started answers a command on its pipes.
	k.connect("ADMIN$")
	st, f = k.open(`rcsvc.exe`, 0x12019f, 5, 0x40)
	if st != 0 {
		t.Fatalf("upload: %#x", st)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(f, 0, append([]byte("MZ\x90\x00"), `\\.\pipe\RemCom_communicaton`...)))
	k.rt(proto.SMBClose, proto.SMB2Close(f))
	pipe, r = scm(k)
	cs = append(append(r[:20:20], proto.NDRString("RCSV")...), 0, 0, 0, 0)
	cs = le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(cs, 0xf01ff), 0x10), 3), 0)
	cs = append(cs, proto.NDRString(`%systemroot%\rcsvc.exe`)...)
	r = call(k, pipe, 3, 12, append(cs, make([]byte, 24)...))
	if r = call(k, pipe, 4, 19, append(r[4:24:24], make([]byte, 8)...)); le.Uint32(r) != 0 {
		t.Fatalf("StartService RemCom: %d", le.Uint32(r))
	}
	st, main := k.open("RemCom_communicaton", 0x12019f, 1, 0)
	if st != 0 {
		t.Fatalf("RemCom pipe: %#x", st)
	}
	msg := make([]byte, 4628)
	copy(msg, "hostname")
	le.PutUint32(msg[4360:], 4242)
	copy(msg[4364:], "KALI")
	k.rt(proto.SMBWrite, proto.SMB2Write(main, 0, msg))
	for _, p := range []string{"RemCom_stdout", "RemCom_stderr"} {
		if st, _ := k.open(p+"KALI4242", 0x12019f, 1, 0); st != 0 {
			t.Fatalf("%s: %#x", p, st)
		}
	}
	_, out := k.open("RemCom_stdoutKALI4242", 0x12019f, 1, 0)
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(out, 1024, 0)); st != 0 || !bytes.Contains(r, []byte("BWP-WEB01")) {
		t.Fatalf("RemCom stdout: %#x %q", st, r)
	}
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(main, 1024, 0)); st != 0 || len(r) < 64+16+8 {
		t.Fatalf("RemCom exit: %#x", st)
	}
	// netstat run through it lists the SMB connection itself: the client's address and port to 445, held by the System process
	copy(msg, "netstat -ano")
	le.PutUint32(msg[4360:], 4243)
	k.rt(proto.SMBWrite, proto.SMB2Write(main, 0, msg))
	for _, p := range []string{"RemCom_stdout", "RemCom_stderr"} {
		if st, _ := k.open(p+"KALI4243", 0x12019f, 1, 0); st != 0 {
			t.Fatalf("%s: %#x", p, st)
		}
	}
	_, out = k.open("RemCom_stdoutKALI4243", 0x12019f, 1, 0)
	row := fmt.Sprintf("  TCP    %-23s%-23sESTABLISHED     4\r\n", wh.Addr+":445", k.c.LocalAddr().String())
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(out, 65536, 0)); st != 0 || !bytes.Contains(r, []byte(row)) {
		t.Fatalf("netstat through RemCom has no row %q: %#x\n%s", row, st, r)
	}
}

// TestLsaLookupSids brute-forces domain RIDs over lsarpc as impacket lookupsid does, with a request
// split across fragments; any logged-on user may, and the reply names the domain's accounts.
func TestLsaLookupSids(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.82")
	pw := s.T.Issue(web, "ad", "k.haddad")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	le := binary.LittleEndian
	k := smbDial(t, ln.Addr().String(), "k.haddad", pw)
	k.connect("IPC$")
	st, pipe := k.open("lsarpc", 0x12019f, 1, 0)
	if st != 0 {
		t.Fatalf("lsarpc: %#x", st)
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.SrvsvcBind(1)))
	k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
	read := func() (stub []byte) { // one call's reply, fragment by fragment
		for {
			st, r := k.rt(proto.SMBRead, proto.SMB2Read(pipe, 4280, 0))
			if st != 0 {
				t.Fatalf("read: %#x", st)
			}
			pdu := r[64+16:]
			stub = append(stub, pdu[24:le.Uint16(pdu[8:])]...)
			if pdu[3]&2 != 0 {
				return stub
			}
		}
	}
	k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, proto.RPCCall(2, 44, make([]byte, 40))))
	var h [20]byte
	copy(h[:], read())

	var sids []string
	for rid := 500; rid < 1500; rid++ {
		sids = append(sids, "S-1-5-21-2318775160-1092873467-3870015823-"+strconv.Itoa(rid))
	}
	req := proto.LsaLookupSids(3, h, sids)
	stub := req[24:]
	for i := 0; i < len(stub); i += 4256 {
		part := stub[i:min(i+4256, len(stub))]
		f := append([]byte(nil), req[:24]...)
		f[3] = 0
		if i == 0 {
			f[3] |= 1
		}
		if i+len(part) == len(stub) {
			f[3] |= 2
		}
		le.PutUint16(f[8:], uint16(24+len(part)))
		k.rt(proto.SMBWrite, proto.SMB2Write(pipe, 0, append(f, part...)))
	}
	r := read()
	for _, want := range []string{"svc_settle", "Domain Admins", "BWP-DC01$", "BWPAY"} {
		if !bytes.Contains(r, utf16le(want)) {
			t.Errorf("reply lacks %s", want)
		}
	}
	if status := le.Uint32(r[len(r)-4:]); status != 0x107 {
		t.Errorf("status %#x, want STATUS_SOME_NOT_MAPPED", status)
	}
	_, sp := k.open("samr", 0x12019f, 1, 0)
	k.rt(proto.SMBWrite, proto.SMB2Write(sp, 0, proto.SrvsvcBind(1)))
	k.rt(proto.SMBRead, proto.SMB2Read(sp, 4280, 0))
	k.rt(proto.SMBWrite, proto.SMB2Write(sp, 0, proto.RPCCall(2, 0, make([]byte, 8))))
	if _, r := k.rt(proto.SMBRead, proto.SMB2Read(sp, 4280, 0)); le.Uint32(r[len(r)-4:]) != 0xC0000022 {
		t.Errorf("a domain user opened SAM remotely: %x", r)
	}
}

func utf16le(s string) []byte {
	var b []byte
	for _, c := range s {
		b = append(b, byte(c), 0)
	}
	return b
}

// TestSMBKerberos logs on to SMB with a cifs ticket from the tarpit's own KDC: the session links
// back to the one that got the ticket, mutual authentication gets an AP-REP, and other tickets fail.
func TestSMBKerberos(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	realm := "corp.brindlewoodpay.example"
	krb, _ := s.T.Resolve(nil, "krb|192.0.2.90")
	pw := s.T.Issue(krb, "ad", "svc_settle")
	key := proto.Key(proto.ETypeAES256, pw, proto.Salt(realm, "svc_settle"))
	sessET, sessKey, tgt, ok := proto.OpenReply(s.kdc("192.0.2.90", proto.ASReq("svc_settle", realm, pw, proto.ETypeAES256, 8)), key, 3)
	if !ok {
		t.Fatal("AS-REP")
	}
	ticket := func(sname string) (int, []byte, []byte) {
		et, k, tk, ok := proto.OpenReply(s.kdc("192.0.2.90", proto.TGSReq(tgt, sessET, sessKey, "svc_settle", realm, strings.Split(sname, "/"), []int{18}, 9)), sessKey, 8)
		if !ok {
			t.Fatalf("TGS-REP for %s", sname)
		}
		return et, k, tk
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	logon := func(tok []byte) (*smbClient, uint32, []byte) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(10 * time.Second))
		k := &smbClient{t: t, c: c}
		k.rt(proto.SMBNegotiate, proto.SMB2Negotiate())
		st, r := k.rt(proto.SMBSessionSetup, proto.SMB2SessionSetup(tok))
		k.sess = binary.LittleEndian.Uint64(r[40:])
		return k, st, r
	}

	et, k, tk := ticket("cifs/BWP-WEB01.corp.brindlewoodpay.example")
	c, st, r := logon(proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, bytes.Repeat([]byte{7}, 32), true))
	if st != 0 || !bytes.Contains(r, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00, 0x6f}) {
		t.Fatalf("kerberos logon: %#x, AP-REP in %x", st, r)
	}
	if st := c.connect("C$"); st != 0 {
		t.Fatalf("C$ after kerberos logon: %#x", st)
	}
	smbA, _ := s.T.Resolve(nil, "smb|127.0.0.1")
	if s.T.Root(smbA) != s.T.Root(krb) {
		t.Fatal("the ticket did not link the SMB session to the KDC session")
	}

	replay := proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, nil, false)
	if _, st, _ := logon(replay); st != 0 {
		t.Fatalf("second logon: %#x", st)
	}
	if _, st, _ := logon(replay); st != proto.StatusLogonFailure {
		t.Fatalf("a replayed AP-REQ: %#x", st)
	}

	forged := bytes.Clone(tk)
	forged[len(forged)-20] ^= 1
	if _, st, _ := logon(proto.SPNEGOKerberos(forged, et, k, "svc_settle", realm, nil, false)); st != proto.StatusLogonFailure {
		t.Fatalf("forged ticket: %#x", st)
	}
	et, k, tk = ticket("cifs/bwp-fs01.corp.brindlewoodpay.example")
	c, st, _ = logon(proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, nil, false))
	if st != 0 {
		t.Fatalf("file server ticket: %#x", st)
	}
	if st := c.connectTo("bwp-fs01.corp.brindlewoodpay.example", "it$"); st != 0 {
		t.Fatalf("file server it$: %#x", st)
	}
	et, k, tk = ticket("ldap/bwp-fs01.corp.brindlewoodpay.example")
	if _, st, _ := logon(proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, nil, false)); st != proto.StatusLogonFailure {
		t.Fatalf("an ldap ticket over SMB: %#x", st)
	}

	// LDAP: a Kerberos GSS-SPNEGO bind, then a search the client seals (RFC 4121, as impacket wraps it)
	ll, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ll.Close()
	go s.ServeLDAP(ll)
	lc, err := net.Dial("tcp", ll.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer lc.Close()
	lc.SetDeadline(time.Now().Add(10 * time.Second))
	et, k, tk = ticket("cifs/bwp-dc01.corp.brindlewoodpay.example")
	if r := ldapRoundTrip(t, lc, proto.LDAPBindSASL(1, "GSS-SPNEGO", proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, nil, false)), 0x61); !bytes.Contains(r[0], []byte("52e")) {
		t.Fatalf("a cifs ticket bound LDAP: %q", r[0])
	}
	sub := bytes.Repeat([]byte{5}, 32)
	et, k, tk = ticket("ldap/bwp-dc01.corp.brindlewoodpay.example")
	if r := ldapRoundTrip(t, lc, proto.LDAPBindSASL(2, "GSS-SPNEGO", proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, sub, false)), 0x61); bytes.Contains(r[0], []byte("52e")) {
		t.Fatalf("ldap ticket bind: %q", r[0])
	}
	req := proto.LDAPSearchReq(3, s.ldapBase(), 2, proto.LDAPEq("sAMAccountName", "Domain Admins"), []string{"member"}, 0, nil)
	tok := binary.BigEndian.AppendUint64([]byte{5, 4, 6, 0xff, 0, 0, 0, 0}, 0)
	enc := proto.Encrypt(proto.ETypeAES256, sub, 24, append(append([]byte(nil), req...), tok...))
	enc = append(enc[len(enc)-28:], enc[:len(enc)-28]...)
	tok[7] = 28
	msg := append(tok, enc...)
	lc.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...))
	n := make([]byte, 4)
	if _, err := io.ReadFull(lc, n); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, binary.BigEndian.Uint32(n))
	io.ReadFull(lc, rep)
	blob := append(rep[16+28:], rep[16:16+28]...)
	if p, ok := proto.Decrypt(proto.ETypeAES256, sub, 22, blob); !ok || !bytes.Contains(p, []byte("Nkem Okafor (admin)")) {
		t.Fatalf("sealed search: %v %q", ok, p)
	}

	// RDP: CredSSP with a termsrv ticket, the AP-REP back, then the key binding sealed with the context
	if _, err := s.P.RDPTLS(); err != nil {
		t.Fatal(err)
	}
	rl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rl.Close()
	go s.ServeRDP(rl, s.P.RDPTLS)
	rc, err := net.Dial("tcp", rl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	rc.SetDeadline(time.Now().Add(10 * time.Second))
	rc.Write(proto.X224Request("svc_settle", 3))
	if _, err := readTPKT(rc); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(rc, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	sub = bytes.Repeat([]byte{6}, 32)
	et, k, tk = ticket("TERMSRV/bwp-web01.corp.brindlewoodpay.example")
	tc.Write(proto.TSChallenge(6, proto.SPNEGOKerberos(tk, et, k, "svc_settle", realm, sub, true)))
	if r, err := readDER(tc); err != nil || !bytes.Contains(r, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00, 0x6f}) {
		t.Fatalf("AP-REP: %v %x", err, r)
	}
	var spki struct {
		Algo asn1.RawValue
		Key  asn1.BitString
	}
	asn1.Unmarshal(tc.ConnectionState().PeerCertificates[0].RawSubjectPublicKeyInfo, &spki)
	nonce := bytes.Repeat([]byte{3}, 32)
	bind := func(dir string) []byte {
		h := sha256.Sum256(append(append([]byte("CredSSP "+dir+" Binding Hash\x00"), nonce...), spki.Key.Bytes...))
		return h[:]
	}
	tok = binary.BigEndian.AppendUint64([]byte{5, 4, 6, 0xff, 0, 0, 0, 0}, 0)
	enc = proto.Encrypt(proto.ETypeAES256, sub, 24, append(bind("Client-To-Server"), tok...))
	enc = append(enc[len(enc)-28:], enc[:len(enc)-28]...)
	tok[7] = 28
	pka := append(tok, enc...)
	der := func(tag byte, b []byte) []byte {
		if len(b) < 128 {
			return append([]byte{tag, byte(len(b))}, b...)
		}
		return append([]byte{tag, 0x82, byte(len(b) >> 8), byte(len(b))}, b...)
	}
	tc.Write(der(0x30, slices.Concat(der(0xa0, []byte{2, 1, 6}), der(0xa3, der(4, pka)), der(0xa5, der(4, nonce)))))
	rr, err := readDER(tc)
	p, ok := s.parse("credssp", rr)
	if err != nil || !ok || p.TS == nil || len(p.TS.PubKeyAuth) < 16+28 {
		t.Fatalf("pubKeyAuth reply: %v %x", err, rr)
	}
	b := p.TS.PubKeyAuth
	if pl, ok := proto.Decrypt(proto.ETypeAES256, sub, 22, append(b[16+28:], b[16:16+28]...)); !ok || !bytes.HasPrefix(pl, bind("Server-To-Client")) {
		t.Fatalf("server binding: %v %x", ok, pl)
	}
}

// TestPsExecLive runs impacket's psexec.py against the SMB listener when LABREA_PSEXEC names its
// path: it uploads RemComSvc, starts it over svcctl and runs a command through the RemCom pipes.
func TestPsExecLive(t *testing.T) {
	py := os.Getenv("LABREA_PSEXEC")
	if py == "" {
		t.Skip("set LABREA_PSEXEC to psexec.py")
	}
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|127.0.0.1")
	admin := s.T.Issue(web, "ad", "svc_settle")
	ln, err := net.Listen("tcp", "127.0.0.1:445") // psexec.py dials only 139 or 445
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, c := range []struct{ in, want string }{
		{"", "nt authority\\system"},                   // one command: whoami
		{"hostname\r\ncd \\\r\nexit\r\n", "BWP-WEB01"}, // interactive cmd.exe
	} {
		args := []string{"BWPAY/svc_settle:" + admin + "@127.0.0.1", "-port", port}
		if c.in == "" {
			args = append(args, "whoami")
		}
		cmd := exec.Command(py, args...)
		cmd.Stdin = strings.NewReader(c.in)
		ctx := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() })
		out, err := cmd.CombinedOutput()
		ctx.Stop()
		if !strings.Contains(strings.ToLower(string(out)), strings.ToLower(c.want)) {
			t.Fatalf("psexec %q: %v\n%s", c.in, err, out)
		}
		t.Logf("%s", out)
	}
}

// TestSMBOtherHosts reaches the DC's and file server's shares by the server name in the tree path,
// as a client does when every name resolves to this listener.
func TestSMBOtherHosts(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.82")
	user := s.T.Issue(web, "ad", "k.haddad")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	k := smbDial(t, ln.Addr().String(), "k.haddad", user)
	if st := k.connectTo("bwp-dc01.brindlewood.local", "NETLOGON"); st != 0 {
		t.Fatalf("NETLOGON: %#x", st)
	}
	st, f := k.open(`map-drives.bat`, 0x120089, 1, 0x40)
	if st != 0 {
		t.Fatalf("open: %#x", st)
	}
	if st, r := k.rt(proto.SMBRead, proto.SMB2Read(f, 4096, 0)); st != 0 || !bytes.Contains(r, []byte("Treasury")) {
		t.Fatalf("read: %#x %q", st, r)
	}
	if st := k.connectTo("BWP-WEB01", "NETLOGON"); st != proto.StatusBadNetworkName {
		t.Fatalf("NETLOGON on the web host: %#x", st)
	}
	if st := k.connectTo("BWP-DC01", "C$"); st != proto.StatusAccessDenied {
		t.Fatalf("DC C$ as a user: %#x", st)
	}
}

// TestGoldenTicketLive forges a TGT with impacket's ticketer.py from the krbtgt hash a session was
// shown, and lists the DC's NETLOGON with it over the KDC and SMB listeners, when LABREA_IMPACKET
// names the directory holding impacket's scripts.
func TestGoldenTicketLive(t *testing.T) {
	bin := os.Getenv("LABREA_IMPACKET")
	if bin == "" {
		t.Skip("set LABREA_IMPACKET to impacket's script directory")
	}
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.83")
	nt := proto.NTHash(s.T.Issue(web, "ad", "krbtgt"))
	smb, err := net.Listen("tcp", "127.0.0.1:445")
	if err != nil {
		t.Fatal(err)
	}
	defer smb.Close()
	go s.ServeSMB(smb)
	kdc, err := net.Listen("tcp", "127.0.0.1:88")
	if err != nil {
		t.Fatal(err)
	}
	defer kdc.Close()
	go s.ServeKerberos(kdc, nil)
	dir := t.TempDir()
	py := func(stdin string, args ...string) string {
		cmd := exec.Command(bin+"/"+args[0], args[1:]...)
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(stdin)
		cmd.Env = append(os.Environ(), "KRB5CCNAME="+dir+"/adm.n.okafor.ccache")
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	t.Log(py("", "ticketer.py", "-nthash", hex.EncodeToString(nt[:]), "-domain-sid", "S-1-5-21-2318775160-1092873467-3870015823",
		"-domain", "corp.brindlewoodpay.example", "adm.n.okafor"))
	out := py("use NETLOGON\nls\nexit\n", "smbclient.py", "-k", "-no-pass", "-dc-ip", "127.0.0.1", "-target-ip", "127.0.0.1",
		"corp.brindlewoodpay.example/adm.n.okafor@bwp-dc01.corp.brindlewoodpay.example")
	if !strings.Contains(out, "map-drives.bat") {
		t.Fatalf("smbclient -k:\n%s", out)
	}
	kA, _ := s.T.Resolve(nil, "krb|127.0.0.1")
	if s.T.Root(kA) != s.T.Root(web) {
		t.Fatal("the golden ticket did not link the KDC session to the one shown the hash")
	}
}

// TestS4ULive runs impacket's getST.py S4U2self and S4U2proxy as svc_sqlrpt (constrained delegation
// to cifs/bwp-fs01) impersonating adm.n.okafor (the built-in Administrator is disabled), then lists the file server's C$ with the ticket,
// when LABREA_IMPACKET names the directory holding impacket's scripts.
func TestS4ULive(t *testing.T) {
	bin := os.Getenv("LABREA_IMPACKET")
	if bin == "" {
		t.Skip("set LABREA_IMPACKET to impacket's script directory")
	}
	s := load(t)
	s.NoDelay = true
	web, _ := s.T.Resolve(nil, "fp|192.0.2.84")
	pw := s.T.Issue(web, "ad", "svc_sqlrpt")
	smb, err := net.Listen("tcp", "127.0.0.1:445")
	if err != nil {
		t.Fatal(err)
	}
	defer smb.Close()
	go s.ServeSMB(smb)
	kdc, err := net.Listen("tcp", "127.0.0.1:88")
	if err != nil {
		t.Fatal(err)
	}
	defer kdc.Close()
	go s.ServeKerberos(kdc, nil)
	dir := t.TempDir()
	py := func(stdin string, args ...string) string {
		cmd := exec.Command(bin+"/"+args[0], args[1:]...)
		cmd.Dir, cmd.Stdin = dir, strings.NewReader(stdin)
		if args[0] == "smbclient.py" {
			cmd.Env = append(os.Environ(), "KRB5CCNAME="+dir+"/adm.n.okafor@cifs_bwp-fs01.corp.brindlewoodpay.example@CORP.BRINDLEWOODPAY.EXAMPLE.ccache")
		}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	realm := "corp.brindlewoodpay.example"
	if out := py("", "getST.py", "-spn", "cifs/bwp-fs01."+realm, "-impersonate", "adm.n.okafor", "-dc-ip", "127.0.0.1", realm+"/svc_sqlrpt:"+pw); !strings.Contains(out, "Saving ticket") {
		t.Fatalf("getST:\n%s", out)
	}
	out := py("use C$\nls\nexit\n", "smbclient.py", "-k", "-no-pass", "-dc-ip", "127.0.0.1", "-target-ip", "127.0.0.1", realm+"/adm.n.okafor@bwp-fs01."+realm)
	if !strings.Contains(out, "Windows") {
		t.Fatalf("smbclient -k:\n%s", out)
	}
	for _, c := range [][2]string{{"cifs/bwp-dc01." + realm, "adm.n.okafor"}, {"cifs/bwp-fs01." + realm, "Administrator"}} { // outside delegate_to; disabled
		if out := py("", "getST.py", "-spn", c[0], "-impersonate", c[1], "-dc-ip", "127.0.0.1", realm+"/svc_sqlrpt:"+pw); !strings.Contains(out, "KDC_ERR_BADOPTION") {
			t.Fatalf("%v:\n%s", c, out)
		}
	}
}
