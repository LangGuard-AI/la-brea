package core

import (
	"crypto/tls"
	"slices"
	"testing"
	"time"
)

func TestRawLimits(t *testing.T) {
	var u udpLimit
	now := time.Now()
	for i := 0; i < udpPerSec; i++ {
		if !u.allow("192.0.2.1", now) {
			t.Fatal("under the limit refused")
		}
	}
	if u.allow("192.0.2.1", now) || !u.allow("192.0.2.2", now) {
		t.Fatal("limit is not per source")
	}
	if !u.allow("192.0.2.1", now.Add(time.Second)) {
		t.Fatal("window did not reset")
	}

	n := 0
	for take() {
		n++
	}
	for i := 0; i < n; i++ {
		give()
	}
	if n != cap(rawSlots) {
		t.Fatalf("took %d slots", n)
	}

	for i := 0; i < rawPerSource; i++ {
		if !takeFor("192.0.2.1") {
			t.Fatal("under the per-source cap refused")
		}
	}
	if takeFor("192.0.2.1") || !takeFor("192.0.2.2") {
		t.Fatal("per-source cap")
	}
	giveFor("192.0.2.2")
	for i := 0; i < rawPerSource; i++ {
		giveFor("192.0.2.1")
	}
	bySource.Lock()
	defer bySource.Unlock()
	if n := bySource.n["192.0.2.1"] + bySource.n["192.0.2.2"]; n != 0 {
		t.Fatalf("%d left", n)
	}
}

func TestTrackerSecretIndex(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "fp|192.0.2.70")
	b, _ := tr.Resolve(nil, "fp|192.0.2.71")
	s1, s2 := tr.Issue(a, "ad", "u"), tr.Peek(b, "ad", "u")
	got := tr.SecretsFor("ad", "u")
	if len(got) != 2 || !slices.Contains(got, s1) || !slices.Contains(got, s2) || len(tr.SecretsFor("ad", "v")) != 0 {
		t.Fatalf("%v", got)
	}
}

// IssuedIn lists only a's own secrets, adopted ones included, and follows a merge.
func TestIssuedInIndex(t *testing.T) {
	tr := NewTracker(DefaultBudget, nil)
	a, _ := tr.Resolve(nil, "fp|192.0.2.80")
	b, _ := tr.Resolve(nil, "fp|192.0.2.81")
	tr.Adopt(a, "k8s", "x", "tokA1")
	tr.Adopt(a, "k8s", "x", "tokA2")
	tr.Adopt(b, "k8s", "y", "tokB")
	if got := tr.IssuedIn(a, "k8s"); len(got) != 2 || got["tokA2"] != "x" {
		t.Fatalf("%v", got)
	}
	tr.CheckIssued(a, "k8s", "y", "tokB") // a uses b's token: they merge
	if got := tr.IssuedIn(a, "k8s"); len(got) != 3 || got["tokB"] != "y" || len(tr.IssuedIn(a, "azure")) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestKrbKeyCache(t *testing.T) {
	s := &Server{}
	k1 := s.krbKey(18, "pw", "SALTu")
	if k2 := s.krbKey(18, "pw", "SALTu"); &k1[0] != &k2[0] || s.krbKeyN.Load() != 1 {
		t.Fatal("not cached")
	}
}

// A raw-listener reply holds a request slot like an HTTP reply; over budget, the oldest is dropped.
func TestRawPauseCountsAgainstBudget(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	s.T.budget.Concurrent, s.T.budget.Held = 1, 1
	a, _ := s.T.Resolve(nil, "fp|192.0.2.80")
	h1, release, ok := s.T.Admit(a, 0, nil) // takes the only slot and is never released
	if !ok {
		t.Fatal("first admit refused")
	}
	defer release()
	got := make(chan bool)
	go func() { got <- s.pause(a) }()
	<-h1.kill                               // pause is held, and pushed the first request out
	go s.T.Admit(a, 0, make(chan struct{})) // a newer request pushes the waiting pause out
	select {
	case ok := <-got:
		if ok {
			t.Fatal("pause over budget went ahead")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pause never dropped")
	}
}

// A raw-listener pause is credited as the time it slept: all of it, or up to the moment it is cut.
func TestRawPauseCreditsTimeSlept(t *testing.T) {
	s := load(t)
	s.Lim.Jitter = 0
	a, _ := s.T.Resolve(nil, "fp|192.0.2.81")
	if !s.pauseFor(a, DelayParams{Base: map[int]float64{0: 0.1}}) {
		t.Fatal("pause refused")
	}
	floor := s.Lim.Floor().Milliseconds()
	ms := slowedMS(t, s, floor-10) // held to the floor
	if ms > floor+500 {
		t.Fatalf("a 0.1 s pause credited %d ms", ms)
	}
	// the commands' own run time (a sleep's 0.3 s) is no delay of La Brea's
	if !s.pauseExtra(a, DelayParams{Base: map[int]float64{0: 0.1}}, 0.3, 0) {
		t.Fatal("pause refused")
	}
	if d := s.T.Snapshot()[0].SlowedMS - ms; d < floor-10 || d >= floor+300 {
		t.Fatalf("a floored pause with 0.3 s of work credited %d ms", d)
	}
	s.T.budget.Held = 1
	got := make(chan bool)
	go func() { got <- s.pauseFor(a, DelayParams{Base: map[int]float64{0: 5}}) }()
	time.Sleep(100 * time.Millisecond)
	go s.T.Admit(a, 0, make(chan struct{})) // a newer request pushes the pause out
	if <-got {
		t.Fatal("pause over budget went ahead")
	}
	if ms := s.T.Snapshot()[0].SlowedMS; ms < 150 || ms > 2000 {
		t.Fatalf("a pause cut after about 100 ms: %d ms in all", ms)
	}
}

// FoxIO's published Chrome example: t13d1516h2_8daaf6152771_e5627efa2ab1.
func TestJA4(t *testing.T) {
	h := &tls.ClientHelloInfo{
		SupportedVersions: []uint16{0x7a7a, tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:      []uint16{0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions:        []uint16{0x2a2a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x0015, 0x4469},
		SupportedProtos:   []string{"h2", "http/1.1"},
		SignatureSchemes:  []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	if got := helloFP(h); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(got)
	}
	// the same client with no server name: another JA4, the same ja4 rule key
	bare := *h
	bare.Extensions = slices.DeleteFunc(slices.Clone(h.Extensions), func(e uint16) bool { return e == 0 })
	if got := helloFP(&bare); got != "t13i1515h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(got)
	}
	if ja4Key(helloFP(h), "198.51.100.7") != ja4Key(helloFP(&bare), "198.51.100.9") {
		t.Error("the server name changed the ja4 rule key")
	}
	if ja4Key(helloFP(h), "198.51.100.7") == ja4Key("t13d1516h2_8daaf6152771_000000000000", "198.51.100.7") {
		t.Error("another client got the same key")
	}
}
