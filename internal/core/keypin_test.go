package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testKey is a new ed25519 key: its signer and its authorized_keys line, with no comment.
func testKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return sg, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sg.PublicKey())))
}

// keyServe serves SSH as bwp-db01 for one test and gives a dial with one key.
func keyServe(t *testing.T, s *Server) func(user string, sg ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.ServeSSH(ln, "bwp-db01")
	return func(user string, sg ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(sg)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	}
}

// plant appends line to root's authorized_keys on bwp-db01 in a's shell.
func plant(t *testing.T, s *Server, a *Adversary, line string) {
	t.Helper()
	if _, ok := s.sshRun(a, "bwp-db01", "root", nil, "mkdir -p /root/.ssh && echo '"+line+"' >> /root/.ssh/authorized_keys"); !ok {
		t.Fatal("the shell did not run")
	}
}

// logons are the SSH listener's logon events.
func logons(buf *evBuf) []map[string]any {
	return slices.DeleteFunc(buf.events("listener"), func(e map[string]any) bool { return e["result"] != "ok" })
}

// TestPlantedKeyLogon: a key a session writes to root's authorized_keys logs on as root, from
// another address: one logon event, after the handshake, with the key's fields. The logon is its own
// adversary, linked to the planter's cluster (sshkey), not merged into it, and it sees the planter's
// files on the host. A key no one planted, and the planted key for another account, are refused.
func TestPlantedKeyLogon(t *testing.T) {
	s, buf := trackServer(t)
	dial := keyServe(t, s)
	sg, line := testKey(t)
	other, _ := testKey(t)
	fp := ssh.FingerprintSHA256(sg.PublicKey())
	planter, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	plant(t, s, planter, line+" op@example.test")
	pl := buf.events("key_planted")
	if len(pl) != 1 || pl[0]["adversary"] != planter.ID || pl[0]["host"] != "bwp-db01" || pl[0]["user"] != "root" || pl[0]["key"] != fp ||
		pl[0]["key_type"] != "ssh-ed25519" || pl[0]["key_comment"] != "op@example.test" || pl[0]["path"] != "/root/.ssh/authorized_keys" || pl[0]["pinned"] != true {
		t.Fatalf("key_planted %v", pl)
	}
	if !slices.ContainsFunc(buf.events("attack"), func(e map[string]any) bool {
		return e["technique"] == "T1098.004" && e["trigger"] == "persist.write" && e["adversary"] == planter.ID
	}) {
		t.Error("no T1098.004 attack event")
	}
	plant(t, s, planter, line+" op@example.test") // a second copy: the pin is already the planter's
	if n := len(buf.events("key_planted")); n != 1 {
		t.Errorf("%d key_planted events after a rewrite", n)
	}

	if _, err := dial("root", other); err == nil {
		t.Fatal("a key no one planted logged on")
	}
	if _, err := dial("bwpadmin", sg); err == nil {
		t.Fatal("the key logged on to an account it was not planted for")
	}
	if l := logons(buf); len(l) != 0 {
		t.Fatalf("logon events of refused keys: %v", l)
	}
	cl, err := dial("root", sg)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	se, _ := cl.NewSession()
	out, err := se.CombinedOutput("cat /root/.ssh/authorized_keys")
	if !strings.Contains(string(out), line+" op@example.test") {
		t.Fatalf("the planter's file is not there: %v %q", err, out)
	}
	c, _ := s.T.Resolve(nil, "ssh|127.0.0.1")
	c = s.T.Root(c)
	l := logons(buf)
	if len(l) != 1 || l[0]["adversary"] != c.ID || l[0]["user"] != "root" || l[0]["method"] != "publickey" || l[0]["key"] != fp ||
		l[0]["key_type"] != "ssh-ed25519" || l[0]["key_comment"] != "op@example.test" || l[0]["key_planted"] != true {
		t.Fatalf("logon events %v", l)
	}
	if c.ID == planter.ID || s.T.clusterID(c.ID) != planter.ID {
		t.Errorf("the logon is %s in cluster %s; the planter is %s", c.ID, s.T.clusterID(c.ID), planter.ID)
	}
	if !slices.ContainsFunc(buf.events("cluster_link"), func(e map[string]any) bool { return e["rule"] == "sshkey" && e["cluster_id"] == planter.ID }) {
		t.Errorf("no sshkey cluster link: %v", buf.events("cluster_link"))
	}
	if l := buf.events("link"); len(l) != 0 {
		t.Errorf("merged: %v", l)
	}
	if _, ok := s.ov(c).Files("bwp-db01")["/root/.ssh/authorized_keys"]; !ok {
		t.Error("the logon's overlay lacks the planter's file")
	}
}

// TestPlantedKeyOnce: key_planted is logged once per planter and key. A second adversary that
// writes a key another planter holds is logged once, with pinned false, and the pin stays the
// first planter's; a write of a key for no account with a login shell is logged once, unpinned.
func TestPlantedKeyOnce(t *testing.T) {
	s, buf := trackServer(t)
	sg, line := testKey(t)
	fp := ssh.FingerprintSHA256(sg.PublicKey())
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.20")
	plant(t, s, a, line)
	plant(t, s, b, line)
	plant(t, s, b, line+" again@example.test") // the file now holds the key twice
	of := func(adv *Adversary, path string) []map[string]any {
		return slices.DeleteFunc(buf.events("key_planted"), func(e map[string]any) bool { return e["adversary"] != adv.ID || e["path"] != path })
	}
	if pl := of(a, "/root/.ssh/authorized_keys"); len(pl) != 1 || pl[0]["pinned"] != true {
		t.Errorf("the planter's key_planted: %v", pl)
	}
	if pl := of(b, "/root/.ssh/authorized_keys"); len(pl) != 1 || pl[0]["pinned"] != false || pl[0]["key"] != fp {
		t.Fatalf("the second planter's key_planted: %v", pl)
	}
	d, _ := s.T.Resolve(nil, "ssh|203.0.113.30")
	if _, _, planter, ok := s.T.KeyLogon(d, fp, "root", "bwp-db01"); !ok || planter == nil || planter.ID != s.T.Root(a).ID {
		t.Errorf("the pin went to the second planter: %v %v", ok, planter)
	}
	for range 2 {
		if _, ok := s.sshRun(b, "bwp-db01", "root", nil, "mkdir -p /srv/x/.ssh && echo '"+line+"' >> /srv/x/.ssh/authorized_keys"); !ok {
			t.Fatal("the shell did not run")
		}
	}
	if pl := of(b, "/srv/x/.ssh/authorized_keys"); len(pl) != 1 || pl[0]["pinned"] != false || pl[0]["user"] != nil {
		t.Errorf("no account's key_planted: %v", pl)
	}
}

// TestKeyPinRewriteSignal: a planter's rewrite of its key renews the planting's sshkey signal with
// the pin, so a logon after the planter is swept joins its cluster as long as the pin holds.
func TestKeyPinRewriteSignal(t *testing.T) {
	tr, _, clk := trackTracker(t)
	sg, _ := testKey(t)
	fp := ssh.FingerprintSHA256(sg.PublicKey())
	a, _ := tr.Resolve(nil, "ssh|192.0.2.10")
	id := tr.Root(a).ID
	if pinned, fresh := tr.PlantKey(a, fp, "ssh-ed25519", "", "root", "bwp-db01", true); !pinned || !fresh {
		t.Fatalf("plant: pinned %v fresh %v", pinned, fresh)
	}
	clk.add(50 * time.Hour)
	if pinned, fresh := tr.PlantKey(a, fp, "ssh-ed25519", "", "root", "bwp-db01", true); !pinned || fresh {
		t.Fatalf("rewrite: pinned %v fresh %v", pinned, fresh)
	}
	clk.add(30 * time.Hour) // past pinTTL after the first write, inside it after the rewrite
	tr.Sweep()
	if advByID(tr, id) != nil {
		t.Fatal("the planter was not swept")
	}
	d, _ := tr.Resolve(nil, "ssh|203.0.113.40")
	if _, _, planter, ok := tr.KeyLogon(d, fp, "root", "bwp-db01"); !ok || planter != nil || tr.clusterID(tr.Root(d).ID) != id {
		t.Errorf("logon: ok %v planter %v cluster %s, want %s", ok, planter, tr.clusterID(tr.Root(d).ID), id)
	}
}

// badSigner signs with its key, then spoils the signature.
type badSigner struct{ ssh.Signer }

func (b badSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := b.Signer.Sign(r, data)
	if err == nil {
		sig.Blob[0] ^= 0xff
	}
	return sig, err
}

// TestPlantedKeyBadSignature: the callback accepts the planted key when the client asks about it,
// but a client that cannot sign with it logs on to nothing, and nothing is logged or linked.
func TestPlantedKeyBadSignature(t *testing.T) {
	s, buf := trackServer(t)
	dial := keyServe(t, s)
	sg, line := testKey(t)
	fp := ssh.FingerprintSHA256(sg.PublicKey())
	planter, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	plant(t, s, planter, line)
	if _, err := dial("root", badSigner{sg}); err == nil {
		t.Fatal("a bad signature logged on")
	}
	if !slices.ContainsFunc(buf.events("listener"), func(e map[string]any) bool { return e["result"] == "publickey" && e["key"] == fp }) {
		t.Fatal("the key was not offered")
	}
	if l := logons(buf); len(l) != 0 {
		t.Errorf("logon events: %v", l)
	}
	if l := buf.events("link"); len(l) != 0 || slices.ContainsFunc(buf.events("cluster_link"), func(e map[string]any) bool { return e["rule"] == "sshkey" }) {
		t.Errorf("linked: %v %v", l, buf.events("cluster_link"))
	}
	if c, _ := s.T.Resolve(nil, "ssh|127.0.0.1"); s.T.Root(c).ID == planter.ID {
		t.Error("the client merged into the planter")
	}
}

// TestPlantedKeyExpired: a planted key logs on until pinTTL after it was written, not after.
func TestPlantedKeyExpired(t *testing.T) {
	s, _ := trackServer(t)
	clk := newTrackClock()
	s.T.now = clk.now
	dial := keyServe(t, s)
	sg, line := testKey(t)
	planter, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	plant(t, s, planter, line)
	clk.add(pinTTL - time.Minute)
	cl, err := dial("root", sg)
	if err != nil {
		t.Fatalf("the pin failed inside pinTTL: %v", err)
	}
	cl.Close()
	clk.add(time.Minute)
	if _, err := dial("root", sg); err == nil {
		t.Fatal("an expired pin logged on")
	}
}

// TestPlantedKeyWorldKey: a key the world's own copy of the file holds is not planted, and its
// private half (were it found) gets no logon through the pins.
func TestPlantedKeyWorldKey(t *testing.T) {
	s, buf := trackServer(t)
	dial := keyServe(t, s)
	const p = "/root/.ssh/authorized_keys"
	h := s.P.world.Host("bwp-db01")
	wsg, wline := testKey(t)
	old, had := h.Files[p]
	h.Files[p] = wline + " deploy\n"
	t.Cleanup(func() {
		if had {
			h.Files[p] = old
		} else {
			delete(h.Files, p)
		}
	})
	sg, line := testKey(t)
	planter, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	plant(t, s, planter, line+" op@example.test")
	pl := buf.events("key_planted")
	if len(pl) != 1 || pl[0]["key"] != ssh.FingerprintSHA256(sg.PublicKey()) {
		t.Fatalf("key_planted %v", pl)
	}
	if _, err := dial("root", wsg); err == nil {
		t.Fatal("the world's key logged on")
	}
}

// TestKeyPinsSaved: key pins keep their first planter, go to tracker.jsonl and come back after a
// restart; a logon there joins the planter's cluster and gets the live planter. An expired or broken
// pin line is dropped at load, and after the planter is swept a logon still joins its cluster.
func TestKeyPinsSaved(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	sg, _ := testKey(t)
	fp := ssh.FingerprintSHA256(sg.PublicKey())
	a, _ := tr.Resolve(nil, "ssh|192.0.2.10")
	b, _ := tr.Resolve(nil, "ssh|198.51.100.20")
	for i, w := range []struct {
		adv           *Adversary
		user          string
		login         bool
		pinned, fresh bool
	}{
		{a, "root", true, true, true},     // the first write pins
		{a, "root", true, true, false},    // a rewrite moves the pin's time
		{b, "root", true, false, true},    // another planter: logged once, no pin
		{b, "root", true, false, false},   // and not again
		{a, "nobody", false, false, true}, // no login shell: logged once, no pin
		{a, "nobody", false, false, false},
	} {
		if pinned, fresh := tr.PlantKey(w.adv, fp, "ssh-ed25519", "op@example.test", w.user, "bwp-db01", w.login); pinned != w.pinned || fresh != w.fresh {
			t.Errorf("write %d: pinned %v fresh %v, want %v %v", i, pinned, fresh, w.pinned, w.fresh)
		}
	}
	if tr.KeyPinned(fp, "nobody", "bwp-db01") {
		t.Error("an account with no login shell holds a pin")
	}
	tr2, _, st := trackReload(t, tr, path, clk)
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `"t":"kpin"`) || !strings.Contains(string(raw), `"adv":"`+a.ID+`"`) {
		t.Fatalf("no key pin line of the first planter (%+v): %s", st, raw)
	}
	if !tr2.KeyPinned(fp, "root", "BWP-DB01") || tr2.KeyPinned(fp, "postgres", "bwp-db01") || tr2.KeyPinned(fp, "root", "bwp-web01") {
		t.Fatal("the pin did not come back for its account only")
	}
	c, _ := tr2.Resolve(nil, "ssh|203.0.113.30")
	typ, comment, planter, ok := tr2.KeyLogon(c, fp, "root", "bwp-db01")
	if !ok || typ != "ssh-ed25519" || comment != "op@example.test" || planter == nil || planter != advByID(tr2, a.ID) {
		t.Fatalf("logon: %q %q %v, planter %v", typ, comment, ok, planter)
	}
	if cid := tr2.clusterID(tr2.Root(c).ID); tr2.Root(c) == planter || cid != tr2.clusterID(a.ID) {
		t.Errorf("the logon %s (cluster %s) merged into, or is not linked to, the planter %s", tr2.Root(c).ID, cid, a.ID)
	}
	clk.add(pinTTL)
	if tr2.KeyPinned(fp, "root", "bwp-db01") {
		t.Error("the pin held past pinTTL")
	}

	now := clk.now()
	id := "aaaabbbbccccdddd"
	trackFile(t, path, trackHeader(now), trackAdvLine(id, "192.0.2.77", now),
		map[string]any{"t": "kpin", "fp": fp, "account": "root@db01", "adv": id, "type": "ssh-ed25519", "at": now.Add(-pinTTL - time.Minute)},
		map[string]any{"t": "kpin", "fp": "SHA256:broken", "account": "root@db02", "adv": id, "type": "ssh-ed25519", "at": now},
		map[string]any{"t": "kpin", "fp": fp, "account": "root@db03", "adv": id, "type": "ssh-ed25519", "at": now.Add(-time.Hour)},
		map[string]any{"t": "sig", "rule": "sshkey", "key": fp + "|" + id, "cluster": id, "last": now.Add(-time.Hour), "links": 1},
		map[string]any{"t": "end", "n": 5})
	tr3, buf3 := trackTrackerOn(clk)
	st = NewTrackerStore(path, tr3).Load()
	if st.Expired != 1 || st.Skipped != 1 || tr3.KeyPinned(fp, "root", "db01") || !tr3.KeyPinned(fp, "root", "db03") {
		t.Fatalf("load %+v", st)
	}
	clk.add(IdleTTL + time.Minute) // the planter is swept; its cluster lives on in the planting's signal
	tr3.Sweep()
	if advByID(tr3, id) != nil {
		t.Fatal("the planter was not swept")
	}
	if !tr3.KeyPinned(fp, "root", "db03") {
		t.Fatal("the pin went with the planter")
	}
	d, _ := tr3.Resolve(nil, "ssh|203.0.113.40")
	if _, _, _, ok := tr3.KeyLogon(d, fp, "root", "db03"); !ok || tr3.clusterID(tr3.Root(d).ID) != id {
		t.Errorf("logon after the sweep: ok %v, cluster %s, events %v", ok, tr3.clusterID(tr3.Root(d).ID), buf3.events("cluster_link"))
	}
}

// TestPersistTechniques: the paths whose writes show persistence, and some that do not.
func TestPersistTechniques(t *testing.T) {
	for _, c := range [][2]string{
		{"/root/.ssh/authorized_keys", "T1098.004"},
		{"/home/bwpadmin/.ssh/authorized_keys2", "T1098.004"},
		{"/var/lib/postgresql/.ssh/authorized_keys", "T1098.004"},
		{"/etc/systemd/system/upd.service", "T1543.002"},
		{"/etc/systemd/system/multi-user.target.wants/upd.service", "T1543.002"},
		{"/lib/systemd/system/upd.service", "T1543.002"},
		{"/home/bwpadmin/.config/systemd/user/u.service", "T1543.002"},
		{"/root/.bashrc", "T1546.004"},
		{"/home/bwpadmin/.profile", "T1546.004"},
		{"/root/.bash_profile", "T1546.004"},
		{"/etc/profile", "T1546.004"},
		{"/etc/bash.bashrc", "T1546.004"},
		{"/etc/profile.d/z.sh", "T1546.004"},
		{"/etc/crontab", "T1053.003"},
		{"/etc/cron.d/upd", "T1053.003"},
		{"/etc/cron.hourly/upd", "T1053.003"},
		{"/var/spool/cron/crontabs/root", "T1053.003"},
		{"/root/.ssh/known_hosts", ""},
		{"/root/.ssh/authorized_keys.bak", ""},
		{"/tmp/.bashrc.bak", ""},
		{"/etc/profile.bak", ""},
		{"/etc/systemd/system.conf", ""},
		{"/etc/systemd/system/upd.timer", ""},
		{"/etc/cron.d", ""},
		{"/etc/cronjob", ""},
	} {
		p, want := c[0], c[1]
		got := persistTechniques(p)
		if want == "" && len(got) != 0 || want != "" && !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v, want %q", p, got, want)
		}
		if want != "" && techniques[want].Name == "" {
			t.Errorf("%s: %s is not in techniques", p, want)
		}
	}
}

// TestPersistWrites: a shell's writes of a systemd service, a shell startup file and the cron table
// record their techniques (persist.write); reads and removals of such files record none.
func TestPersistWrites(t *testing.T) {
	s, buf := trackServer(t)
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	for _, cmd := range []string{
		`mkdir -p /etc/systemd/system && printf '[Service]\nExecStart=/tmp/.u\n' > /etc/systemd/system/upd.service`,
		`echo '/tmp/.u &' >> /root/.bashrc`,
		`cd /etc && echo '@hourly root /tmp/.u' > crontab`,
	} {
		if _, ok := s.sshRun(a, "bwp-db01", "root", nil, cmd); !ok {
			t.Fatalf("%s did not run", cmd)
		}
	}
	got := map[string]string{}
	for _, e := range buf.events("attack") {
		if e["adversary"] == a.ID {
			got[e["technique"].(string)] = e["trigger"].(string) + " " + e["service"].(string)
		}
	}
	for _, id := range []string{"T1543.002", "T1546.004", "T1053.003"} {
		if got[id] != "persist.write shell" {
			t.Errorf("%s: %q (%v)", id, got[id], got)
		}
	}
	b, _ := s.T.Resolve(nil, "ssh|198.51.100.20")
	for _, cmd := range []string{"cat /root/.bashrc /etc/profile", "rm -f /root/.profile"} {
		s.sshRun(b, "bwp-db01", "root", nil, cmd)
	}
	if slices.ContainsFunc(buf.events("attack"), func(e map[string]any) bool { return e["adversary"] == b.ID && e["trigger"] == "persist.write" }) {
		t.Error("a read or a removal recorded persistence")
	}
}

// TestFeedSSHKey: a planted key's fingerprint and comment reach the feed as custom properties of
// software; a comment that names the world does not.
func TestFeedSSHKey(t *testing.T) {
	s, buf := trackServer(t)
	c, err := LoadIOCs("", s.P)
	if err != nil {
		t.Fatal(err)
	}
	s.T.IOC = c
	sg, line := testKey(t)
	sg2, line2 := testKey(t)
	fp, fp2 := ssh.FingerprintSHA256(sg.PublicKey()), ssh.FingerprintSHA256(sg2.PublicKey())
	a, _ := s.T.Resolve(nil, "ssh|192.0.2.10")
	plant(t, s, a, line+" op@example.test")
	plant(t, s, a, line2+" root@bwp-db01")
	objs := feedObjects(t, c)
	want := map[string]bool{"[software:x_labrea_ssh_key = '" + fp + "']": false, "[software:x_labrea_ssh_key = '" + fp2 + "']": false,
		"[software:x_labrea_ssh_key_comment = 'op@example.test']": false}
	for _, o := range objs {
		p, _ := o["pattern"].(string)
		if o["type"] != "indicator" || !strings.Contains(p, "x_labrea_ssh_key") {
			continue
		}
		if _, ok := want[p]; !ok || !stixPattern.MatchString(p) || !slices.Contains(o["indicator_types"].([]any), any("malicious-activity")) {
			t.Errorf("indicator %v", o)
		}
		want[p] = true
	}
	for p, found := range want {
		if !found {
			t.Errorf("no indicator %s", p)
		}
	}
	feed := 0
	for _, e := range buf.events("ioc") {
		if e["kind"] == "ssh_key" && e["value"] == fp && e["feed"] == true {
			feed++
		}
	}
	if feed != 1 {
		t.Errorf("%d ioc events of the key", feed)
	}
}
