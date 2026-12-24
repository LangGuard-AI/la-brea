package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for the P2 integration: what joins the lanes' work (HASSH in the ssh cluster rule, canary
// state in the tracker store, the operator's canary uses, the NemesIIS outcome of a load and a
// command, SSH grace after logon).

// TestSSHClusterByHASSH: two SSH clients in one /24 with one HASSH join by the ssh rule though
// their version strings differ; one with that HASSH in another /24 stays apart.
func TestSSHClusterByHASSH(t *testing.T) {
	l := newSSHLab(t)
	try := func(ip, version string) map[string]any {
		t.Helper()
		if cl, err := ssh.Dial("tcp", l.listen(ip), &ssh.ClientConfig{User: "nosuch", Auth: []ssh.AuthMethod{ssh.Password("Orchid-Basalt-31")},
			ClientVersion: version, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}); err == nil {
			cl.Close()
		}
		return l.failed(ip)
	}
	a := try("198.51.100.40", "SSH-2.0-ToolA_1.0")
	b := try("198.51.100.41", "SSH-2.0-ToolB_2.0")
	c := try("203.0.113.40", "SSH-2.0-ToolC_3.0")
	h, _ := a["hassh"].(string)
	if len(h) != 32 || b["hassh"] != h || c["hassh"] != h {
		t.Fatalf("one client, one HASSH: %v %v %v", a["hassh"], b["hassh"], c["hassh"])
	}
	aID, bID, cID := a["adversary"].(string), b["adversary"].(string), c["adversary"].(string)
	if aID == bID || b["cluster_id"] != aID || !slices.Contains(viewOf(t, l.s.T, bID).ClusterRules, "ssh") {
		t.Fatalf("one HASSH in one /24 did not join: %v", b)
	}
	if c["cluster_id"] != cID {
		t.Fatalf("joined across /24s: %v", c)
	}
}

// TestTrackerStoreCanaries: a save keeps each adversary's canary uses and the names of the canaries
// it holds. After a load into a new tracker that registers no canary, a use logged before the
// restart is not logged again, another session's use of that secret logs only the link, and a
// canary secret issued before the restart and never used logs lure_used at its first use.
func TestTrackerStoreCanaries(t *testing.T) {
	tr, _, clk := trackTracker(t)
	tr.Canary("openai", "merchant-dashboard", "llm-openai", nil)
	tr.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	tr.Canary("anthropic", "unused", "llm-anthropic", nil) // no session holds it: not saved
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	key := tr.Issue(a, "openai", "merchant-dashboard")
	vc := tr.Issue(a, "vcenter", "svc-vcbackup@vsphere.local")
	if !tr.CheckIssued(a, "openai", "merchant-dashboard", key) {
		t.Fatal("the canary's secret was refused")
	}
	path := trackPath(t)
	tr2, buf2, st := trackReload(t, tr, path, clk)
	if st.Adversaries != 1 {
		t.Fatalf("load %+v", st)
	}
	if !tr2.IsCanary("openai", "merchant-dashboard") || !tr2.IsCanary("vcenter", "svc-vcbackup@vsphere.local") || tr2.IsCanary("anthropic", "unused") {
		t.Fatal("the canaries the saved session holds were not loaded, or one it does not hold was")
	}
	a2 := advByID(tr2, a.ID)
	if a2 == nil || !tr2.CheckIssued(a2, "openai", "merchant-dashboard", key) {
		t.Fatal("the canary's secret was refused after the restart")
	}
	if n := len(buf2.events("lure_used")); n != 0 {
		t.Fatalf("a use logged before the restart was logged again: %d", n)
	}
	b, _ := tr2.Resolve(nil, "ua:python|198.51.100.7")
	if !tr2.CheckIssued(b, "openai", "merchant-dashboard", key) || tr2.Root(b) != tr2.Root(a2) {
		t.Fatal("another session's use did not link")
	}
	if len(buf2.events("lure_used")) != 0 || len(buf2.events("link")) != 1 {
		t.Fatalf("another session's use: lure_used %v, link %v", buf2.events("lure_used"), buf2.events("link"))
	}
	c, _ := tr2.Resolve(nil, "ua:go|192.0.2.4")
	if !tr2.CheckIssued(c, "vcenter", "svc-vcbackup@vsphere.local", vc) {
		t.Fatal("the vCenter canary's secret was refused after the restart")
	}
	used := buf2.events("lure_used")
	if len(used) != 1 || used[0]["adversary"] != a.ID || used[0]["used_by"] != c.ID || used[0]["lure"] != "vcenter-backup" ||
		used[0]["canary"] != true || used[0]["secret"] != vc || used[0]["orphan"] != nil {
		t.Fatalf("lure_used %v", used)
	}
	// a start that registers the canary keeps its own entry and sealing key: an orphan secret still logs on
	tr3, buf3 := trackTrackerOn(clk)
	tr3.Canary("vcenter", "svc-vcbackup@vsphere.local", "vcenter-backup", testCanaryKey)
	NewTrackerStore(path, tr3).Load()
	d, _ := tr3.Resolve(nil, "ua:go|192.0.2.5")
	if !tr3.CheckIssued(d, "vcenter", "svc-vcbackup@vsphere.local", canarySecret(testCanaryKey, "vcenter-backup")) {
		t.Fatal("the registered canary lost its key to the file's entry")
	}
	if u := buf3.events("lure_used"); len(u) != 1 || u[0]["orphan"] != true {
		t.Fatalf("lure_used %v", u)
	}
}

// TestTrackerStoreCanaryGen: a canary use, and a canary registered for a secret a session holds,
// make the next save write the file again.
func TestTrackerStoreCanaryGen(t *testing.T) {
	tr, _, _ := trackTracker(t)
	path := trackPath(t)
	st := NewTrackerStore(path, tr)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	key := tr.Issue(a, "openai", "merchant-dashboard")
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	read := func() trackerRead {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		rd, _, _, ok := readTracker(f)
		if !ok || len(rd.advs) != 1 {
			t.Fatalf("file %v %+v", ok, rd)
		}
		return rd
	}
	tr.Canary("openai", "merchant-dashboard", "llm-openai", nil)
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	if rd := read(); len(rd.cans) != 1 || rd.cans[0] != (canRec{T: "can", Realm: "openai", User: "merchant-dashboard", Name: "llm-openai"}) {
		t.Fatalf("the save after the canary's registration: %+v", rd.cans)
	}
	if !tr.CheckIssued(a, "openai", "merchant-dashboard", key) {
		t.Fatal("the canary's secret was refused")
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	if u := read().advs[0].CanaryUses; !slices.Equal(u, []string{"openai\x00merchant-dashboard\x00" + key}) {
		t.Fatalf("the save after the canary's use: %q", u)
	}
}

// TestCanaryOperatorUse: the operator's use of a canary, and of an orphan sealed secret, logs
// lure_used with operator: true and flags nothing in the feed; an attacker's use still does.
func TestCanaryOperatorUse(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	tr.IOC, _ = LoadIOCs("", nil)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	const realm, user = "vcenter", "svc-vcbackup@vsphere.local"
	tr.Canary(realm, user, "vcenter-backup", testCanaryKey)
	op, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	if !tr.CheckIssued(op, realm, user, tr.Issue(op, realm, user)) {
		t.Fatal("the operator's canary refused")
	}
	op2, _ := tr.Resolve(nil, "ua:check2|198.51.100.11")
	if !tr.CheckIssued(op2, realm, user, canarySecret(testCanaryKey, "vcenter-backup")) {
		t.Fatal("the operator's orphan secret refused")
	}
	used := buf.events("lure_used")
	if len(used) != 2 || used[0]["operator"] != true || used[0]["adversary"] != op.ID || used[1]["operator"] != true || used[1]["orphan"] != true {
		t.Fatalf("lure_used %v", used)
	}
	if tr.IOC.adv[op.ID] != nil || tr.IOC.adv[op2.ID] != nil {
		t.Fatal("the operator's canary use reached the feed's store")
	}
	att, _ := tr.Resolve(nil, "ua:bot|203.0.113.9")
	if !tr.CheckIssued(att, realm, user, tr.Issue(att, realm, user)) {
		t.Fatal("the attacker's canary refused")
	}
	if x := tr.IOC.adv[att.ID]; x == nil || !slices.Contains(x.Why, "lure") {
		t.Fatal("the attacker's canary use was not flagged")
	}
	if u := buf.events("lure_used"); len(u) != 3 || u[2]["operator"] != nil {
		t.Fatalf("lure_used %v", u)
	}
}

// TestTrackerStoreRemovesTemps: Load removes the temporary files a killed save left in the folder,
// with or without a tracker file, and nothing else.
func TestTrackerStoreRemovesTemps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tracker.jsonl")
	stale := filepath.Join(dir, ".tracker-1234567.tmp")
	keep := filepath.Join(dir, "iocs.json")
	for _, p := range []string{stale, keep} {
		if err := os.WriteFile(p, []byte(`{"labrea_tracker":1}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone := func() bool {
		_, err := os.Stat(stale)
		return errors.Is(err, fs.ErrNotExist)
	}
	tr, _, clk := trackTracker(t)
	NewTrackerStore(path, tr).Load() // no tracker file yet
	if !gone() {
		t.Fatal("the stale temporary file is still there")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("another file was removed")
	}
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	tr.Issue(a, "ssh", "root@db01")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, st := trackReload(t, tr, path, clk); st.Adversaries != 1 || !gone() {
		t.Fatalf("with a tracker file: %+v, removed %v", st, gone())
	}
}

// TestVBLoaderThenCommandTrigger: a NemesIIS request that loads an assembly and runs a command
// with no class of its own fires nemesiis.command (T1059.003), in either order, and still records
// the load and T1620.
func TestVBLoaderThenCommandTrigger(t *testing.T) {
	n := newNemTest(t)
	asm := nemPE(0x8664, true, "")
	load := "Assembly.Load(Request.BinaryRead(Request.TotalBytes))"
	cmd := `Response.Write(CreateObject("WScript.Shell").Exec("cmd /c hostname").StdOut.ReadAll())`
	for ua, code := range map[string][]string{"load-first": {load, cmd}, "command-first": {cmd, load}} {
		if rec := n.send("POST", ua, asm, false, code, "Content-Type", "application/octet-stream"); rec.Code != 200 {
			t.Fatalf("%s: %d %q", ua, rec.Code, rec.Body.String())
		}
		ev := n.last("nemesiis", ua)
		if l := nemOneLoad(ev); l["source"] != "body" || l["ok"] != true || ev["class"] != "" || !nemHas(ev["attack"], "T1620") {
			t.Errorf("%s: nemesiis %v", ua, ev)
		}
		req := n.last("request", ua)
		if req["trigger"] != "nemesiis.command" || !nemHas(req["attack"], "T1059.003") {
			t.Errorf("%s: request %v", ua, req)
		}
		if !slices.ContainsFunc(n.events("attack"), func(e map[string]any) bool {
			return e["adversary"] == req["adversary"] && e["technique"] == "T1620" && e["trigger"] == "nemesiis.command"
		}) {
			t.Errorf("%s: no T1620 attack event", ua)
		}
	}
}

// TestNemesIISLoadDecoded: Assembly.Load of bytes the code decodes (source "code") records the
// load's SHA-256, kind and .NET flag, and gives a file IOC (nemesiis load) and the address in its
// strings.
func TestNemesIISLoadDecoded(t *testing.T) {
	n := newNemTest(t)
	asm := nemPE(0x14c, true, "\x00http://198.51.100.8/stage5\x00")
	sum := sha256.Sum256(asm)
	sha := hex.EncodeToString(sum[:])
	form := "a=" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(base64.StdEncoding.EncodeToString(asm))
	code := []string{`Assembly.Load(Convert.FromBase64String(Request.Form("a"))).GetType("X").GetMethod("Y").Invoke(Nothing, Nothing)`}
	if rec := n.send("POST", "decoded", []byte(form), false, code, "Content-Type", "application/x-www-form-urlencoded"); rec.Code != 200 {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	ev := n.last("nemesiis", "decoded")
	if l := nemOneLoad(ev); l["source"] != "code" || l["ok"] != true || l["sha256"] != sha || l["kind"] != "pe" || l["dotnet"] != true || l["size"] != float64(len(asm)) {
		t.Fatalf("loads %v", ev["loads"])
	}
	if ev["class"] != "loader" || !nemHas(ev["attack"], "T1620") {
		t.Errorf("nemesiis %v", ev)
	}
	if !slices.ContainsFunc(n.events("ioc"), func(e map[string]any) bool {
		return e["kind"] == "file" && e["value"] == sha && e["service"] == "nemesiis load"
	}) || !n.ioc("url", "http://198.51.100.8/") {
		t.Errorf("IOCs %v", n.events("ioc"))
	}
}

// TestSSHGraceAfterLogon: LoginGraceTime ends at logon: a logged-on session stays open past it.
func TestSSHGraceAfterLogon(t *testing.T) {
	l := newSSHLab(t)
	defer func(g time.Duration) { sshGrace = g }(sshGrace)
	sshGrace = 500 * time.Millisecond
	ip := "198.51.100.45"
	addr := l.listen(ip)
	web, _ := l.s.T.Resolve(nil, "fp|198.51.100.46")
	pw := l.s.T.Issue(web, "ssh", "bwpadmin@bwp-db01")
	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "bwpadmin", Auth: []ssh.AuthMethod{ssh.Password(pw)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	time.Sleep(4 * sshGrace)
	if _, _, err := cl.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("the session was cut after the grace time: %v", err)
	}
	sess, err := cl.NewSession()
	if err != nil {
		t.Fatalf("no session after the grace time: %v", err)
	}
	sess.Close()
	for _, e := range eventsNamed(l.log, "listener") {
		if e["ip"] == ip && e["result"] == "failed" {
			t.Fatalf("a logged-on connection logged failed: %v", e)
		}
	}
}

// TestSSHFailedBytesAndDuration: the failed event counts every byte the client sent (bytes_in) and
// the connection's time (dur_ms), here the grace time.
func TestSSHFailedBytesAndDuration(t *testing.T) {
	l := newSSHLab(t)
	defer func(g time.Duration) { sshGrace = g }(sshGrace)
	sshGrace = time.Second
	hello := "SSH-2.0-x\r\n"
	ip := "198.51.100.47"
	rawSSH(t, l.listen(ip), hello)
	e := l.failed(ip)
	if d, _ := e["dur_ms"].(float64); e["reason"] != "timeout" || e["bytes_in"] != float64(len(hello)) || d < 1000 || d > 5000 {
		t.Fatalf("timeout: %v", e)
	}
	hello = "SSH-2.0-libssh-0.6.0\r\n" + string(sshPacket(clientKexInit("diffie-hellman-group1-sha1", "aes128-cbc", "hmac-sha1")))
	ip = "198.51.100.48"
	rawSSH(t, l.listen(ip), hello)
	e = l.failed(ip)
	if d, ok := e["dur_ms"].(float64); e["reason"] != "kex_failed" || e["bytes_in"] != float64(len(hello)) || !ok || d < 0 {
		t.Fatalf("kex_failed: %v", e)
	}
}
