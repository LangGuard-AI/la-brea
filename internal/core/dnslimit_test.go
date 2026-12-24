package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"labrea/internal/dnsz"
)

func TestBucket(t *testing.T) {
	b := bucket{rate: 2, burst: 4}
	t0 := time.Now()
	for i := 0; i < 4; i++ {
		if !b.take(1, t0) {
			t.Fatalf("take %d: not full at its first use", i)
		}
	}
	if b.take(1, t0) {
		t.Fatal("took past the burst")
	}
	if !b.take(1, t0.Add(500*time.Millisecond)) || b.take(1, t0.Add(500*time.Millisecond)) {
		t.Fatal("half a second at 2 a second refills one token")
	}
	if !b.take(4, t0.Add(10*time.Second)) || b.take(1, t0.Add(10*time.Second)) {
		t.Fatal("refilled above the burst")
	}
	if b.take(2, t0.Add(10500*time.Millisecond)) || !b.take(1, t0.Add(10500*time.Millisecond)) {
		t.Fatal("a take with too few tokens took some")
	}
	if b.take(1, t0.Add(5*time.Second)) {
		t.Fatal("a clock step back added tokens")
	}
}

func TestDNSLimitAdmit(t *testing.T) {
	l := newDNSLimitWith(2, 2, 1<<20, 1<<20, 1, 1)
	t0 := time.Now()
	var got []dnsMode
	for i := 0; i < 5; i++ {
		got = append(got, l.admit("192.0.2.1", t0))
	}
	got = append(got, l.admit("192.0.2.1", t0.Add(time.Second)))
	want := []dnsMode{dnsFull, dnsFull, dnsSlip, dnsDrop, dnsDrop, dnsFull}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("modes %v, want %v", got, want)
	}
	for _, m := range got {
		if m != dnsDrop {
			l.done("192.0.2.1", m, 100)
		}
	}
	f := l.flush(t0.Add(time.Second))
	if f["replies"] != 3 || f["bytes"] != 300 || f["slipped"] != 1 || f["by_rate"] != 2 || f["dropped"] != 2 || f["sources"] != 1 {
		t.Fatalf("%v", f)
	}
}

func TestDNSLimitBytes(t *testing.T) {
	l := newDNSLimitWith(100, 100, 100, 100, 1, 1)
	t0 := time.Now()
	if m := l.size("192.0.2.1", 60, t0); m != dnsFull {
		t.Fatalf("first: %v", m)
	}
	if m := l.size("192.0.2.1", 60, t0); m != dnsSlip {
		t.Fatalf("out of bytes: %v, want a slip", m)
	}
	if m := l.size("192.0.2.1", 60, t0); m != dnsDrop {
		t.Fatalf("out of bytes and slips: %v", m)
	}
	if f := l.flush(t0); f["by_bytes"] != 1 || f["by_rate"] != 0 || f["dropped"] != 1 {
		t.Fatalf("%v", f)
	}
}

func TestDNSLimitFlush(t *testing.T) {
	l := newDNSLimit()
	t0 := time.Now()
	l.since = t0
	if f := l.flush(t0); f != nil {
		t.Fatalf("nothing slipped or dropped: %v", f)
	}
	l.done("192.0.2.9", dnsFull, 80) // a full reply alone gives no summary
	if f := l.flush(t0); f != nil {
		t.Fatalf("full replies only: %v", f)
	}
	for i := 1; i <= 7; i++ {
		for j := 0; j < i; j++ {
			l.drop(fmt.Sprintf("192.0.2.%d", i), "slots")
		}
	}
	l.drop("192.0.2.200", "queue")
	l.done("192.0.2.200", dnsSlip, 40)
	f := l.flush(t0.Add(time.Minute))
	top, _ := f["top"].([]dnsTop)
	if f["interval_s"] != 60 || f["by_slots"] != 28 || f["by_queue"] != 1 || f["slipped"] != 1 || f["dropped"] != 29 || f["sources"] != 8 ||
		fmt.Sprint(top) != "[{192.0.2.7 7} {192.0.2.6 6} {192.0.2.5 5} {192.0.2.4 4} {192.0.2.3 3}]" {
		t.Fatalf("%v", f)
	}
	if f := l.flush(t0.Add(2 * time.Minute)); f != nil {
		t.Fatalf("counters kept after a flush: %v", f)
	}
	for i := 0; i < 5000; i++ {
		l.drop(fmt.Sprintf("2001:db8::%x", i), "source")
	}
	if f := l.flush(t0.Add(3 * time.Minute)); f["sources"] != dnsLimitIPs || f["by_source"] != 5000 || f["dropped"] != 5000 {
		t.Fatalf("%v", f)
	}
	if len(l.by) != 0 {
		t.Fatalf("%d sources kept after a flush", len(l.by))
	}
}

func TestUDPLimitSources(t *testing.T) {
	var u udpLimit
	now := time.Now()
	for i := 0; i < udpLimitSources; i++ {
		if !u.allow(fmt.Sprintf("2001:db8::%x", i), now) {
			t.Fatalf("source %d refused", i)
		}
	}
	if u.allow("2001:db8::1:0", now) {
		t.Fatal("a new source past the cap allowed")
	}
	if !u.allow("2001:db8::0", now) || u.n["2001:db8::0"] != 2 {
		t.Fatal("a known source is not counted")
	}
	if !u.allow("2001:db8::1:0", now.Add(time.Second)) {
		t.Fatal("the next window refuses new sources")
	}
}

func TestSendLaterFull(t *testing.T) {
	s := &Server{Lim: DefaultLimits, T: NewTracker(DefaultBudget, nil)}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for end := time.Now().Add(3 * time.Second); len(udpLater) > 0 && time.Now().Before(end); { // earlier tests' replies
		time.Sleep(50 * time.Millisecond)
	}
	n := 0
fill:
	for {
		select {
		case udpLater <- struct{}{}:
			n++
		default:
			break fill
		}
	}
	full := s.sendLater(pc, []byte("x"), pc.LocalAddr(), "192.0.2.1", time.Now())
	for range n {
		<-udpLater
	}
	if full {
		t.Fatal("a reply was queued past udpLater's cap")
	}
	if !s.sendLater(pc, []byte("x"), pc.LocalAddr(), "192.0.2.1", time.Now()) {
		t.Fatal("a reply with room was dropped")
	}
	s.NoDelay = true
	if !s.sendLater(pc, []byte("x"), pc.LocalAddr(), "192.0.2.1", time.Now()) {
		t.Fatal("a reply written now reports a drop")
	}
}

// Past the global limit a UDP query gets a TC=1 reply or none, and only full replies are logged.
func TestDNSUDPGlobalLimit(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	tel := &lockedBuf{}
	s.Tel = NewTelemetry(tel)
	s.dnsLim = newDNSLimitWith(2, 2, 1<<20, 1<<20, 1, 1)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go s.ServeDNS(nopListener{}, pc, "192.0.2.53")
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	name := "bwp-dc01." + strings.ToLower(s.P.world.AD.DNS)
	for i := 0; i < 6; i++ {
		q := dnsQuery(name, dnsz.A, -1)
		binary.BigEndian.PutUint16(q, uint16(i+1))
		c.Write(q)
	}
	var full, slip []uint16
	for {
		c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			break
		}
		r := parseReply(t, buf[:n])
		id := binary.BigEndian.Uint16(buf)
		switch {
		case !r.tc && r.an >= 1 && bytes.HasSuffix(r.raw, []byte{192, 0, 2, 53}):
			full = append(full, id)
		case r.tc && r.an == 0 && r.ns == 0:
			slip = append(slip, id)
		default:
			t.Fatalf("reply %x", r.raw)
		}
	}
	if len(full) != 2 || len(slip) != 1 || slip[0] != 3 {
		t.Fatalf("full replies %v, slips %v", full, slip)
	}
	pc.Close()
	var lim []map[string]any
	for end := time.Now().Add(5 * time.Second); len(lim) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		lim = dnsTelEvents(t, tel.String(), "dns_limit")
	}
	if len(lim) != 1 {
		t.Fatalf("%d dns_limit events:\n%s", len(lim), tel.String())
	}
	f := lim[0]
	if f["replies"] != 2.0 || f["slipped"] != 1.0 || f["by_rate"] != 3.0 || f["dropped"] != 3.0 || f["sources"] != 1.0 || f["adversary"] != nil {
		t.Fatalf("dns_limit: %v", f)
	}
	if top, _ := f["top"].([]any); len(top) != 1 || top[0].(map[string]any)["ip"] != "127.0.0.1" || top[0].(map[string]any)["n"] != 4.0 {
		t.Fatalf("top: %v", f["top"])
	}
	if q := dnsTelEvents(t, tel.String(), "dns_query"); len(q) != 2 {
		t.Fatalf("%d dns_query events, want one per full reply", len(q))
	}
}
