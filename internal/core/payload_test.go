package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// A dropped program is logged when it lands and when it runs, with its hash, type and profile;
// its bytes never are (the typed command line is ssh_cmd's). On bwp-db01 /tmp is noexec, and the Linux tool profiles answer over ssh.
func TestPayloadTelemetry(t *testing.T) {
	s := load(t)
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.97")
	sess := &shell.Session{}
	secret := "zq-not-logged-" + "71"
	res, _ := s.sshRun(a, "bwp-db01", "bwpadmin", sess, `printf '#!/bin/sh\n# LinPEAS-ng by carlospolop `+secret+`\n' > /tmp/lp.sh; chmod +x /tmp/lp.sh; /tmp/lp.sh; sh /tmp/lp.sh | head -c 300`)
	if !strings.Contains(res.Stderr, "/tmp/lp.sh: Permission denied") || !strings.Contains(res.Stdout, "\x1b[38;2;26;43;21m▄") {
		t.Fatalf("%q %q", res.Stdout, res.Stderr)
	}
	var drop, run map[string]any
	for _, l := range strings.Split(log.String(), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) != nil {
			continue
		}
		switch ev["event"] {
		case "payload_drop":
			drop = ev
		case "payload_run":
			run = ev
		}
	}
	if drop == nil || drop["path"] != "/tmp/lp.sh" || drop["tool"] != "linpeas" || len(drop["sha256"].(string)) != 64 {
		t.Fatalf("drop: %v", drop)
	}
	if run == nil || run["tool"] != "linpeas" || run["sha256"] != drop["sha256"] {
		t.Fatalf("run: %v", run)
	}
	for _, ev := range []map[string]any{drop, run} {
		if b, _ := json.Marshal(ev); bytes.Contains(b, []byte(secret)) {
			t.Fatalf("payload bytes in telemetry: %s", b)
		}
	}
}

// A program dropped on a Windows host and started there is logged as it runs, whichever service
// ran the command (here a PsExec-style SYSTEM command line).
func TestWindowsPayloadRun(t *testing.T) {
	s := load(t)
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	s.NoDelay = true
	a, _ := s.T.Resolve(nil, "fp|192.0.2.98")
	pe := make([]byte, 0x200)
	copy(pe, "MZ")
	pe[0x3c] = 0x80
	copy(pe[0x80:], "PE\x00\x00\x64\x86")
	pe[0x80+24], pe[0x80+25] = 0x0b, 0x02
	inf := s.fileInfo(a, "b.exe", append(pe, "\x00https://203.0.113.9:8443/api\x00"...))
	if inf.Exe == nil || inf.Exe.Kind != "pe" {
		t.Fatalf("sandboxed FileInfo: %+v", inf)
	}
	a.Overlay.PutFiles("bwp-fs01", map[string]shell.Change{`C:\Windows\Tasks\b.exe`: inf})
	s.sysExec(a, "bwp-fs01", `start /b C:\Windows\Tasks\b.exe`, "", "", nil)
	if !strings.Contains(log.String(), `"event":"payload_run"`) || !strings.Contains(log.String(), `b.exe`) {
		t.Fatalf("no payload_run: %s", log.String())
	}
}

// A Windows script with bytes that are not UTF-8 keeps them as U+FFFD; its drop is logged with the
// hash and size of the bytes written, not of that text.
func TestPayloadDropCodePageText(t *testing.T) {
	s := load(t)
	var log bytes.Buffer
	s.Tel = NewTelemetry(&log)
	a, _ := s.T.Resolve(nil, "fp|192.0.2.99")
	sh := []byte("#!/bin/sh\n# \xd6\xd0\necho dropped\n")
	sum := sha256.Sum256(sh)
	inf := winshell.FileInfo(s.tools(), "s.sh", sh)
	if inf.Data == "" || inf.Data == string(sh) || inf.Exe == nil {
		t.Fatalf("FileInfo: %+v", inf)
	}
	s.payloads(a, "bwp-web01", "windows", map[string]shell.Change{`C:\Users\Public\s.sh`: inf}, nil)
	var drop map[string]any
	for _, l := range strings.Split(log.String(), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(l), &ev) == nil && ev["event"] == "payload_drop" {
			drop = ev
		}
	}
	if drop == nil || drop["sha256"] != hex.EncodeToString(sum[:]) || drop["size"] != float64(len(sh)) {
		t.Fatalf("drop: %v", drop)
	}
}
