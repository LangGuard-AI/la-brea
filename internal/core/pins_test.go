package core

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestClusterPinsBudget: the pin lines have a byte budget of their own, newest first. Long guesses
// of control characters (6 bytes each in JSON) do not push the adversaries out of the file.
func TestClusterPinsBudget(t *testing.T) {
	defer func(n int64) { trackerFileMax = n }(trackerFileMax)
	trackerFileMax = 64 << 10
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	var ids []string
	for i := range 20 {
		a, _ := tr.Resolve(nil, fmt.Sprintf("ssh|198.51.100.%d", i+1))
		tr.Advance(a, 3)
		ids = append(ids, a.ID)
	}
	now := clk.now()
	tr.mu.Lock()
	if tr.cpins == nil {
		tr.cpins = map[string]clusterPin{}
	}
	for i := range 200 {
		tr.cpins[fmt.Sprintf("%016x\x00ssh\x00root@db%03d", i, i)] = clusterPin{pw: strings.Repeat("\x01", 128), at: now.Add(-time.Duration(i) * time.Second)}
	}
	tr.mu.Unlock()
	tr2, _, _ := trackReload(t, tr, path, clk)
	for _, id := range ids {
		if advByID(tr2, id) == nil {
			t.Fatalf("adversary %s pushed out by pin lines", id)
		}
	}
	raw, _ := os.ReadFile(path)
	pinB, newest := 0, false
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.Contains(l, `"t":"pin"`) {
			pinB += len(l) + 1
			newest = newest || strings.Contains(l, "root@db000")
		}
	}
	if pinB == 0 || pinB > int(trackerFileMax/16) || !newest {
		t.Errorf("pin lines: %d bytes (budget %d), newest kept %v", pinB, trackerFileMax/16, newest)
	}
}

// TestClusterPins: the first guess accepted for an account pins it for the whole cluster; a
// cluster-mate's other guess fails, the pinned one works, another cluster guesses on its own, and
// after pinTTL the next accepted guess pins it again while the first session keeps its own pin.
func TestClusterPins(t *testing.T) {
	tr, _, clk := trackTracker(t)
	join := func(ip string) *Adversary {
		a, _ := tr.Resolve(nil, "ssh|"+ip)
		tr.Signal(a, "ssh", "SSH-2.0-pin-test", "")
		return a
	}
	a, b := join("192.0.2.10"), join("198.51.100.20")
	c, _ := tr.Resolve(nil, "ssh|203.0.113.30")
	const acct = "root@db01"
	if !tr.Guess(a, "ssh", acct, "root", "Tulip-Quartz-41") {
		t.Fatal("the first guess failed")
	}
	if tr.Guess(b, "ssh", acct, "root", "Fern-Cobalt-92") {
		t.Error("a cluster-mate's other guess logged on")
	}
	if !tr.Guess(b, "ssh", acct, "root", "Tulip-Quartz-41") {
		t.Error("the cluster's pinned password failed")
	}
	if !tr.Guess(c, "ssh", acct, "root", "Fern-Cobalt-92") {
		t.Error("another cluster's own guess failed")
	}
	clk.add(pinTTL - time.Hour)
	tr.Signal(a, "ssh", "SSH-2.0-pin-test", "") // keeps the signal live
	if d := join("192.0.2.44"); tr.Guess(d, "ssh", acct, "root", "Moss-Amber-17") {
		t.Error("a guess logged on inside pinTTL")
	}
	clk.add(time.Hour)
	if e := join("192.0.2.55"); !tr.Guess(e, "ssh", acct, "root", "Moss-Amber-17") {
		t.Error("the pin did not rotate after pinTTL")
	}
	if !tr.Guess(a, "ssh", acct, "root", "Tulip-Quartz-41") || tr.Guess(a, "ssh", acct, "root", "Moss-Amber-17") {
		t.Error("the first session lost its own pin")
	}
}

// TestClusterPinsJoined: a pin made in a cluster still holds after that cluster joins an older one:
// a later adversary of the joined cluster, and a member of the older one, log on with the pinned
// password only.
func TestClusterPinsJoined(t *testing.T) {
	tr, _, clk := trackTracker(t)
	join := func(ip, sig string) *Adversary {
		a, _ := tr.Resolve(nil, "ssh|"+ip)
		tr.Signal(a, "ssh", sig, "")
		return a
	}
	a := join("192.0.2.10", "SSH-2.0-pin-old")
	clk.add(time.Minute) // a's cluster is the older one, so it wins the join
	x, y := join("198.51.100.20", "SSH-2.0-pin-new"), join("198.51.100.21", "SSH-2.0-pin-new")
	const acct = "root@db01"
	if !tr.Guess(y, "ssh", acct, "root", "Tulip-Quartz-41") {
		t.Fatal("the first guess failed")
	}
	tr.Signal(x, "ssh", "SSH-2.0-pin-old", "") // x's cluster joins a's
	d := join("192.0.2.44", "SSH-2.0-pin-old")
	if id := tr.clusterID(a.ID); tr.clusterID(y.ID) != id || tr.clusterID(d.ID) != id {
		t.Fatalf("clusters did not join: a %s, y %s, d %s", id, tr.clusterID(y.ID), tr.clusterID(d.ID))
	}
	if tr.Guess(d, "ssh", acct, "root", "Fern-Cobalt-92") || tr.Guess(a, "ssh", acct, "root", "Fern-Cobalt-92") {
		t.Error("another password logged on after the clusters joined")
	}
	if !tr.Guess(d, "ssh", acct, "root", "Tulip-Quartz-41") || !tr.Guess(a, "ssh", acct, "root", "Tulip-Quartz-41") {
		t.Error("the joined cluster's pin failed")
	}
}

// TestClusterPinsSaved: cluster pins go to tracker.jsonl in clear and come back after a restart;
// a pin older than pinTTL is dropped at load.
func TestClusterPinsSaved(t *testing.T) {
	tr, _, clk := trackTracker(t)
	path := trackPath(t)
	a, _ := tr.Resolve(nil, "ssh|192.0.2.10")
	b, _ := tr.Resolve(nil, "ssh|198.51.100.20")
	tr.Signal(a, "ssh", "SSH-2.0-pin-test", "")
	tr.Signal(b, "ssh", "SSH-2.0-pin-test", "")
	if !tr.Guess(a, "ssh", "root@db01", "root", "Tulip-Quartz-41") {
		t.Fatal("the first guess failed")
	}
	tr2, _, st := trackReload(t, tr, path, clk)
	if st.Adversaries != 2 {
		t.Fatalf("load %+v", st)
	}
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `"t":"pin"`) || !strings.Contains(string(raw), `"pw":"Tulip-Quartz-41"`) {
		t.Fatalf("no pin line in clear: %s", raw)
	}
	b2 := advByID(tr2, b.ID)
	if b2 == nil || tr2.Guess(b2, "ssh", "root@db01", "root", "Fern-Cobalt-92") || !tr2.Guess(b2, "ssh", "root@db01", "root", "Tulip-Quartz-41") {
		t.Error("the cluster pin did not survive the restart")
	}

	now := clk.now()
	id := "aaaabbbbccccdddd"
	trackFile(t, path, trackHeader(now), trackAdvLine(id, "192.0.2.77", now),
		map[string]any{"t": "pin", "scope": id, "key": "ssh\x00root@db01", "pw": "Old-Pin-11", "at": now.Add(-pinTTL - time.Minute)},
		map[string]any{"t": "pin", "scope": id, "key": "ssh\x00root@db02", "pw": "Live-Pin-22", "at": now.Add(-time.Hour)},
		map[string]any{"t": "end", "n": 3})
	tr3, _ := trackTrackerOn(clk)
	st = NewTrackerStore(path, tr3).Load()
	x := advByID(tr3, id)
	if st.Expired != 1 || x == nil {
		t.Fatalf("load %+v", st)
	}
	if !tr3.Guess(x, "ssh", "root@db01", "root", "Fresh-Pin-33") {
		t.Error("an expired pin still held")
	}
	if tr3.Guess(x, "ssh", "root@db02", "root", "Fresh-Pin-33") || !tr3.Guess(x, "ssh", "root@db02", "root", "Live-Pin-22") {
		t.Error("a live pin from the file did not hold")
	}
}
