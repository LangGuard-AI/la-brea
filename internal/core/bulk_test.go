package core

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"labrea/internal/bulk"
	"labrea/internal/proto"
	"labrea/internal/salt"
	"labrea/internal/winshell"
)

// The card token export reads the same over SMB, made in the server, as type prints it in the
// sandboxed engine: both make it from the deployment seed.
func TestBulkSMBMatchesShell(t *testing.T) {
	salt.Set([]byte("bulk-smb-0123456789abcdef"))
	defer salt.Set(nil)
	s := load(t)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.91")
	var host, file, rel, when string
	var spec bulk.Spec
	for _, h := range s.P.world.WinHosts {
		for p, sp := range h.Bulk {
			host, file, spec, when = h.Hostname, p, sp, h.Times[p]
			rel = strings.TrimPrefix(p, h.Shares["Finance$"]+`\`)
		}
	}
	if rel == file {
		t.Fatal("no export on the Finance$ share")
	}
	// the date shift under a seed moves the name's date with the file's time
	if d := regexp.MustCompile(`\d{4}-\d\d-\d\d`).FindString(rel); d == "" || !strings.HasPrefix(when, d) {
		t.Fatalf("%s written %s", rel, when)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.ServeSMB(ln)
	k := smbDial(t, ln.Addr().String(), "svc_settle", s.T.Issue(a, "ad", "svc_settle")) // an admin there; Finance's people are renamed per deployment
	if st := k.connectTo(host, "Finance$"); st != 0 {
		t.Fatalf("Finance$: %#x", st)
	}
	st, f := k.open(rel, 0x120089, 1, 0x40)
	if st != 0 {
		t.Fatalf("open %s: %#x", rel, st)
	}
	var got []byte
	for {
		st, r := k.rt(proto.SMBRead, proto.SMB2Read(f, 1<<20, uint64(len(got))))
		if st == proto.StatusEndOfFile {
			break
		}
		if st != 0 {
			t.Fatalf("read at %d: %#x", len(got), st)
		}
		off, n := int(r[66]), int(binary.LittleEndian.Uint32(r[68:]))
		got = append(got, r[off:off+n]...)
	}
	var res winshell.Response
	if err := s.Pool.Call("winexec", winshell.ExecRequest{Host: s.winRunView(a, host), Line: "type " + file}, &res); err != nil {
		t.Fatal(err)
	}
	if int64(len(got)) != spec.Size || res.Stdout != string(got) {
		t.Fatalf("SMB %d bytes, type %d, size %d", len(got), len(res.Stdout), spec.Size)
	}
}

// A command's big output comes back over several Receives that each fit WinRM's envelope, the
// command running until the last, which ends the streams with the exit code.
func TestReceiveParts(t *testing.T) {
	o := winshell.Out{Stdout: strings.Repeat("0123456789abcdef", 4<<20/16), Stderr: "warning\r\n", Exit: 3}
	var out, errs string
	for i := 0; ; i++ {
		part, rest, more := receivePart(o)
		reply := proto.WSReceived("C1", part.Stdout, part.Stderr, part.Exit, !more)
		if len(reply) > 500<<10 || more == strings.Contains(reply, "CommandState/Done") || more == strings.Contains(reply, `End="true"`) || more == strings.Contains(reply, "<rsp:ExitCode>3<") {
			t.Fatalf("part %d: %d bytes, more %v", i, len(reply), more)
		}
		out, errs, o = out+part.Stdout, errs+part.Stderr, rest
		if !more {
			break
		}
		if i > 20 {
			t.Fatal("no end")
		}
	}
	if len(out) != 4<<20 || errs != "warning\r\n" {
		t.Fatalf("%d bytes of stdout, stderr %q", len(out), errs)
	}
}

// Reveal reads a shared page body and writes nothing into it, while many requests serve it at once.
func TestRevealSharedPage(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	page := s.P.pages["/"]
	shared := append(make([]byte, 0, len(page)+4096), page...) // spare room an append would write into
	s.P.pages["/"] = shared
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:4100%d", 120+i, i)
			s.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()
	if tail := shared[len(shared):cap(shared)]; strings.Trim(string(tail), "\x00") != "" {
		t.Fatalf("a response wrote %q past the page", strings.Trim(string(tail), "\x00")[:40])
	}
}

// Reveal issues the pending secrets output shows, as they are or in base64, short or long, in any
// part, and no others.
func TestRevealScan(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.9")
	long := tr.Pending(a, "r", "long", "Winter-2026-Ledger!")
	enc := tr.Pending(a, "r", "enc", "svc-pass-77Qx")
	short := tr.Pending(a, "r", "short", "k9!")
	tr.Pending(a, "r", "unseen", "never-printed-secret")
	body := []byte(strings.Repeat("filler line\n", 5000) + "password=" + long + "\n")
	tr.Reveal(a, body, []byte("X-Token: "+base64.StdEncoding.EncodeToString([]byte(enc))), []byte("pin "+short))
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if got := a.issued; len(got) != 3 || got["r\x00long"] != long || got["r\x00enc"] != enc || got["r\x00short"] != short {
		t.Fatalf("issued %q", got)
	}
}
