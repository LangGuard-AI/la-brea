package core

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// checkCredIx fails the test when Holds' index is not what cred holds now.
func checkCredIx(t *testing.T, tr *Tracker, when string) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	want, got := map[string]map[string]int{}, map[string]map[string]int{}
	var lens [credTail + 1]int
	for k := range tr.cred {
		s := credSecret(k)
		if len(s) < credMin {
			continue
		}
		ls := strings.ToLower(s)
		end := ls[len(ls)-min(len(ls), credTail):]
		if want[end] == nil {
			want[end] = map[string]int{}
		}
		if want[end][ls] == 0 {
			lens[len(end)]++
		}
		want[end][ls]++
	}
	for end, refs := range tr.credIx {
		got[end] = map[string]int{}
		for _, r := range refs {
			got[end][r.s] += r.n
		}
		if len(got[end]) != len(refs) {
			t.Fatalf("%s: a secret ending %q is in the index twice", when, end)
		}
	}
	if !reflect.DeepEqual(got, want) || lens != tr.credLens {
		t.Fatalf("%s: the index does not match cred\n got %v %v\nwant %v %v", when, got, tr.credLens, want, lens)
	}
}

// TestHoldsIndexFollowsCred: Holds' index of the issued secrets stays what cred holds through
// issue, peek, adopt, plant, a merge, an eviction, a restart and the idle sweep, and Holds reads it
// as it read cred: case aside, a long secret only whole, a secret shorter than credMin never.
func TestHoldsIndexFollowsCred(t *testing.T) {
	defer func(n int) { advCap = n }(advCap)
	advCap = 8
	tr, _, clk := trackTracker(t)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	x, _ := tr.Resolve(nil, "ua:wget|192.0.2.9") // issued nothing: it only reads
	pw := tr.Issue(a, "web", "admin")
	peek := tr.Peek(a, "db", "backup")
	tok := "eyJhbGciOiJSUzI1NiJ9.Q2x1c3RlclRva2Vu.SigNature-0123456789AbC"
	tr.Adopt(a, "k8s", "sa", tok)
	tr.Plant(b, "web", "eve", "Abc")
	tr.Plant(b, "web", "bob", "Winter2026!")
	tr.Plant(a, "ssh", "bob", "WINTER2026!") // the same secret, case aside, under another key
	checkCredIx(t, tr, "issued")
	holds := func(tr *Tracker, x *Adversary, when, v string, want bool) {
		t.Helper()
		if got := tr.Holds(x, v); got != want {
			t.Errorf("%s: Holds(%q) = %v, want %v", when, v, got, want)
		}
	}
	const u = "http://exfil.example.com/k/"
	holds(tr, x, "issued", u+pw, true)
	holds(tr, x, "peeked", u+peek+"/", true)
	holds(tr, x, "long, upper case", u+strings.ToUpper(tok), true)
	holds(tr, x, "long secret's end only", u+tok[len(tok)-credTail:], false)
	holds(tr, x, "long secret without its first byte", u+tok[1:], false)
	holds(tr, x, "planted", u+"winter2026!", true)
	holds(tr, x, "shorter than credMin", u+"abc", false)
	holds(tr, x, "nothing issued", u+"nothing-issued", false)

	c, _ := tr.Resolve(nil, "ua:go|192.0.2.4")
	cpw := tr.Issue(c, "vpn", "carol")
	if !tr.CheckIssued(c, "web", "admin", pw) || tr.Root(c) != tr.Root(a) {
		t.Fatal("the use did not link")
	}
	checkCredIx(t, tr, "merged")
	holds(tr, x, "merged", u+cpw, true)

	// b is the longest idle: the next adversary past advCap forgets it, and its keys of cred
	clk.add(time.Minute)
	tr.Resolve(nil, "ua:curl|203.0.113.5")
	tr.Resolve(nil, "ua:wget|192.0.2.9")
	for i := range advCap - 2 {
		clk.add(time.Second)
		tr.Resolve(nil, fmt.Sprintf("ua:bot|198.51.100.%d", i+20))
	}
	if advByID(tr, b.ID) != nil || advByID(tr, a.ID) == nil {
		t.Fatal("the eviction did not forget b alone")
	}
	checkCredIx(t, tr, "evicted")
	holds(tr, x, "the other key's copy", u+"winter2026!", true)

	// room for y after the load: at advCap 8 with 8 saved, y would evict a or x (both last seen at
	// the same time) at random, and evicting a rightly forgets pw
	advCap = 16
	tr2, _, _ := trackReload(t, tr, trackPath(t), clk)
	checkCredIx(t, tr2, "loaded")
	y, _ := tr2.Resolve(nil, "ua:java|203.0.113.77")
	holds(tr2, y, "loaded", u+pw, true)
	holds(tr2, y, "loaded, long", u+tok, true)

	clk.add(IdleTTL + time.Minute)
	tr2.Sweep()
	checkCredIx(t, tr2, "swept")
	holds(tr2, y, "swept", u+pw, false)
}

// TestHoldsCostFlat: Holds no longer walks every issued secret under the tracker's lock. With
// 20000 secrets issued to another adversary, a value that holds none costs no allocation (the
// walk made one for each secret).
func TestHoldsCostFlat(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "ua:curl|203.0.113.5")
	b, _ := tr.Resolve(nil, "ua:python|198.51.100.7")
	var last string
	for i := range 20000 {
		last = tr.Issue(a, "web", fmt.Sprintf("user%05d", i))
	}
	if !tr.Holds(b, "http://exfil.example.com/k/"+last) {
		t.Fatal("another adversary's secret is not caught")
	}
	v := "http://exfil.example.com/" + strings.Repeat("q", 200)
	if tr.Holds(b, v) {
		t.Fatal("a value with no secret is caught")
	}
	if n := testing.AllocsPerRun(50, func() { tr.Holds(b, v) }); n > 5 {
		t.Fatalf("Holds made %.0f allocations for one value", n)
	}
}
