package core

import (
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOperatorNetsParse(t *testing.T) {
	defer func(f func() ([]net.Addr, error)) { interfaceAddrs = f }(interfaceAddrs)
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.5"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)}}, nil
	}
	got, err := OperatorNets("own", []string{"198.51.100.1", "[2001:db8::9]", "0.0.0.0", "", "not-an-ip"})
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	for _, want := range []string{"192.0.2.5/32", "2001:db8::5/128", "127.0.0.0/8", "::1/128", "198.51.100.1/32", "2001:db8::9/128"} {
		if !slices.Contains(s, want) {
			t.Errorf("own lacks %s: %v", want, s)
		}
	}
	if slices.Contains(s, "192.0.2.0/24") || slices.Contains(s, "0.0.0.0/32") {
		t.Errorf("own holds a subnet or the unspecified address: %v", s)
	}
	for _, spec := range []string{"", "none"} {
		if p, err := OperatorNets(spec, []string{"198.51.100.1"}); p != nil || err != nil {
			t.Errorf("%q: %v %v", spec, p, err)
		}
	}
	if p, err := OperatorNets("own,198.51.100.0/24", nil); err != nil || !slices.ContainsFunc(p, func(x netip.Prefix) bool { return x.String() == "198.51.100.0/24" }) {
		t.Errorf("own and a CIDR: %v %v", p, err)
	}
	if p, _ := OperatorNets("203.0.113.9, 203.0.113.9/32", nil); len(p) != 1 {
		t.Errorf("not deduped: %v", p)
	}
	for _, bad := range []string{"10.0.0.0/7", "2001:db8::/15", "example.com", strings.Repeat("192.0.2.1,", operatorNetsMax) + "192.0.2.2"} {
		if _, err := OperatorNets(bad, nil); err == nil {
			t.Errorf("%.40q accepted", bad)
		}
	}
}

func TestOperatorTagged(t *testing.T) {
	c := &collector{events: map[string][]map[string]any{}}
	srv := httptest.NewServer(c)
	defer srv.Close()
	tr, buf, _ := trackTracker(t)
	tel := tr.tel
	if err := tel.Export(srv.URL+"/export", ""); err != nil {
		t.Fatal(err)
	}
	if err := tel.Webhook(srv.URL+"/hook", "", []string{"adversary_new", "adversary_detected"}); err != nil {
		t.Fatal(err)
	}
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	a, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	tr.Advance(a, 1)
	tel.Log("ssh_cmd", map[string]any{"adversary": a.ID, "cmd": "id"})
	tel.Flush(5 * time.Second)
	if !viewOf(t, tr, a.ID).Operator {
		t.Fatal("not the operator's")
	}
	for _, e := range buf.events("") {
		if e["operator"] != true {
			t.Fatalf("event %v", e)
		}
	}
	_, counts := tel.Recent()
	if len(counts) != 0 {
		t.Fatalf("counted %v", counts)
	}
	if oc := tel.OperatorCounts(); oc["adversary_new"] != 1 || oc["adversary_detected"] != 1 || oc["ssh_cmd"] != 1 {
		t.Fatalf("operator counts %v", oc)
	}
	if h := c.get("/hook"); len(h) != 0 {
		t.Fatalf("webhook got %v", h)
	}
	if n := len(c.get("/export")); n < 4 {
		t.Fatalf("export got %d events", n)
	}
}

func TestOperatorIPFieldTagged(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	tr.tel.Log("dns_query", map[string]any{"ip": "198.51.100.10", "name": "x.example.com"})
	tr.tel.Log("dns_query", map[string]any{"ip": "203.0.113.9", "name": "x.example.com"})
	ev := buf.events("dns_query")
	if ev[0]["operator"] != true || ev[1]["operator"] != nil {
		t.Fatalf("events %v", ev)
	}
}

func TestOperatorKeptOutOfFeed(t *testing.T) {
	docReportable(t)
	tr, buf, clk := trackTracker(t)
	tr.IOC, _ = LoadIOCs("", nil)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	const ua = "EvilScan/1.0"
	op, _ := tr.Resolve(nil, "ua:"+ua+"|198.51.100.10")
	tr.Advance(op, 1)
	tr.See("ip", "198.51.100.10", "http", op.ID, "198.51.100.10", "", "")
	tr.See("ua", ua, "http", op.ID, "198.51.100.10", "", "")
	tr.Attack(op, []string{"T1190"})
	if tr.IOC.adv[op.ID] != nil || len(buf.events("ioc")) != 0 {
		t.Fatal("the operator's traffic reached the feed's store")
	}
	clk.add(time.Second)
	h, _ := tr.Resolve(nil, "ua:"+ua+"|203.0.113.9")
	tr.See("ip", "203.0.113.9", "http", h.ID, "203.0.113.9", "", "")
	tr.See("ua", ua, "http", h.ID, "203.0.113.9", "", "")
	tr.Advance(h, 1)
	objs := feedObjects(t, tr.IOC)
	if indicatorFor(objs, ua) == "" || indicatorFor(objs, "203.0.113.9") == "" {
		t.Fatal("the attacker's indicators are missing")
	}
	if indicatorFor(objs, "198.51.100.10") != "" {
		t.Fatal("the operator's address is in the feed")
	}
}

func TestOperatorTokenNotShared(t *testing.T) {
	tr, _, clk := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	att, _ := tr.Resolve(nil, "ua:bot|203.0.113.9")
	tr.BindToken(att, "tok-att-0123456789")
	seen := att.LastSeen
	keys := len(att.keys)
	clk.add(time.Minute)
	op, isNew := tr.Resolve([]string{"tok-att-0123456789"}, "ua:bot|198.51.100.10")
	if !isNew || op.ID == att.ID || !op.operator {
		t.Fatal("the operator took the attacker's adversary")
	}
	if !att.LastSeen.Equal(seen) || len(att.keys) != keys {
		t.Fatal("the attacker's record changed")
	}
}

func TestOperatorCredNoMerge(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "198.51.100.0/24"))
	att, _ := tr.Resolve(nil, "ua:bot|203.0.113.9")
	sec := tr.Peek(att, "ssh", "root@db01")
	op, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	if !tr.CheckIssued(op, "ssh", "root@db01", sec) {
		t.Fatal("the logon failed: the world would not be consistent")
	}
	if tr.Root(op) == tr.Root(att) || len(buf.events("link")) != 0 || len(buf.events("cluster_link")) != 0 {
		t.Fatal("the operator and the attacker linked")
	}
	if len(buf.events("cred_issued")) != 0 || att.pending["ssh\x00root@db01"] != sec {
		t.Fatal("the attacker's pending secret was issued")
	}
}

func TestOperatorNeverClusters(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	tr.SetOperatorNets(netsOf(t, "198.51.100.10/32"))
	op, _ := tr.Resolve(nil, "ua:check|198.51.100.10")
	att, _ := tr.Resolve(nil, "ua:bot|203.0.113.9")
	tr.Signal(op, "tpl", "k", "")
	tr.Signal(att, "tpl", "k", "")
	tr.Signal(op, "tpl", "k", "")
	tr.SetOperatorNets(nil) // an attacker on the same address, once it is not the operator's
	att2, _ := tr.Resolve(nil, "ua:bot2|198.51.100.10")
	if viewOf(t, tr, op.ID).ClusterID != op.ID || viewOf(t, tr, att2.ID).ClusterID == op.ID || len(buf.events("cluster_link")) != 0 {
		t.Fatal("the operator joined a cluster")
	}
}

func TestOperatorNone(t *testing.T) {
	tr, buf, _ := trackTracker(t)
	a, _ := tr.Resolve(nil, "ua:bot|127.0.0.1")
	tr.Advance(a, 1)
	tr.tel.Log("dns_query", map[string]any{"ip": "127.0.0.1"})
	for _, e := range buf.events("") {
		if _, set := e["operator"]; set {
			t.Fatalf("event %v", e)
		}
	}
	if fmt.Sprint(tr.OperatorNets()) != "[]" {
		t.Fatal(tr.OperatorNets())
	}
}
