package core

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A request event names the module that answered it, as plug-in/module: modules share triggers.
// An API module that answers a POST without reading it (the static reply to POST /sdk) logs the
// body's first apiBodyRead bytes, as an unmatched body is logged; the reply stays the recorded one.
func TestRequestModuleAndAPIBody(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s := NewServer(p, NewTelemetry(&log))
	s.Pool, s.NoDelay = pool, true
	const soap = `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></soapenv:Body></soapenv:Envelope>`
	body := soap + "<!--" + strings.Repeat("x", 600) + "-->"
	send := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.61:40000"
		rec := httptest.NewRecorder()
		s.Listener("vcenter").ServeHTTP(rec, req)
		return rec
	}
	last := func() map[string]any {
		evs := eventsNamed(&log, "request")
		return evs[len(evs)-1]
	}
	if rec := send("POST", "/sdk", body); rec.Code != 200 || !strings.Contains(rec.Body.String(), "<apiType>VirtualCenter</apiType>") {
		t.Fatalf("POST /sdk: %d", rec.Code)
	}
	ev := last()
	got, _ := ev["body"].(string)
	if ev["module"] != "vcenter-vmdir/sdk" || ev["trigger"] != "vcenter.page" || fmt.Sprint(ev["body_len"]) != fmt.Sprintf("map[declared:%d read:%d]", len(body), apiBodyRead) ||
		ev["body_truncated"] != true || got != body[:apiBodyRead] || ev["body_sha256"] == nil {
		t.Errorf("POST /sdk: module %v trigger %v body_len %v truncated %v, %d bytes of body", ev["module"], ev["trigger"], ev["body_len"], ev["body_truncated"], len(got))
	}
	if send("POST", "/sdk", soap); last()["body_truncated"] != false || last()["body"] != soap {
		t.Error("a short body is not logged whole")
	}
	// a GET has no body; a module's static page has no body fields; a 404 names no module
	send("GET", "/", "")
	if ev := last(); ev["module"] != "vcenter-vmdir/landing" || ev["body_len"] != nil {
		t.Errorf("GET /: module %v body_len %v", ev["module"], ev["body_len"])
	}
	send("GET", "/nothing-here", "")
	if ev := last(); ev["module"] != "vcenter-vmdir/client" {
		t.Errorf("a path the client module answers: module %v", ev["module"])
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/no-such.aspx", strings.NewReader("a=1"))
	req.RemoteAddr = "198.51.100.61:40000"
	s.ServeHTTP(rec, req)
	if ev := last(); rec.Code != 404 || ev["module"] != nil || ev["body"] != "a=1" {
		t.Errorf("IIS 404: %d module %v body %v", rec.Code, ev["module"], ev["body"])
	}
}

// node and mcp events go out after the core's hold, with the time it took and the client's
// User-Agent and fingerprint, as the web server's request events have them.
func TestNodeEventsAfterHold(t *testing.T) {
	_, addr, tel := rulesMCP(t, func(s *Server) {
		s.NoDelay = false
		s.Lim = Limits{DMin: 0.6, DMax: 1, BaseMax: 5, GrowthMax: 3, WMax: 10, Jitter: 0.25} // every hold 0.6 s or more
	})
	const ua = "Mozilla/5.0 (compatible; rules-probe/1.0)"
	c := dialRules(t, addr)
	for _, tc := range []struct{ event, method, target, body string }{
		{"node", "GET", "/health", ""},
		{"mcp", "POST", "/mcp", fmt.Sprintf(mcpInit, "2025-06-18")},
	} {
		c.send(tc.method, tc.target, tc.body, "User-Agent: "+ua, jsonCT)
		time.Sleep(200 * time.Millisecond)
		if n := len(eventsNamed(tel, tc.event)); n != 0 {
			t.Errorf("%s %s: %d %s events before the hold ended", tc.method, tc.target, n, tc.event)
		}
		res, err := http.ReadResponse(c.br, nil)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.target, err)
		}
		res.Body.Close()
		evs := eventsNamed(tel, tc.event)
		if len(evs) != 1 {
			t.Fatalf("%s %s: %d %s events", tc.method, tc.target, len(evs), tc.event)
		}
		ev := evs[0]
		if d, _ := ev["delay_ms"].(float64); res.StatusCode != 200 || ev["ua"] != ua || ev["fp"] != "ua:"+ua || d < 600 || ev["dropped"] != nil {
			t.Errorf("%s %s: %d, ua %v fp %v delay_ms %v dropped %v", tc.method, tc.target, res.StatusCode, ev["ua"], ev["fp"], ev["delay_ms"], ev["dropped"])
		}
	}
}
