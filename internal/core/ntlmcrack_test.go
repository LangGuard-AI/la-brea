package core

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"labrea/internal/proto"
)

// ntlmBudgetReset starts the recovery budget's minute over.
func ntlmBudgetReset() {
	ntlmBudget.mu.Lock()
	defer ntlmBudget.mu.Unlock()
	ntlmBudget.by = nil
}

// rdpNTLM logs on over RDP as domain\user with pw (NTLMv2) and returns the logon's listener event.
func rdpNTLM(t *testing.T, s *Server, log fmt.Stringer, user, domain, pw string) map[string]any {
	t.Helper()
	rdpTry(t, s, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		tc.Write(proto.TSChallenge(6, proto.ClientNegotiate()))
		ch, err := readDER(tc)
		if err != nil {
			t.Fatal(err)
		}
		tc.Write(proto.TSChallenge(6, proto.ClientAuthenticate(ch, user, domain, proto.NTHash(pw))))
		readDER(tc)
	})
	var got map[string]any
	netWait(t, "rdp logon", func() bool {
		for _, e := range netEvents(log, "listener", "") {
			if e["service"] == "rdp" && e["phase"] == "logon" {
				got = e
			}
		}
		return got != nil
	})
	return got
}

// An RDP logon's password is recovered from its NTLMv2 response when it is a blank one, the user
// name, an issued or lure secret, or a common password in any of three cases: it is logged in clear
// on the logon event and as cred_tried (realm rdp). The logon's outcome does not change.
func TestRDPNTLMRecover(t *testing.T) {
	ntlmBudgetReset()
	for _, c := range []struct {
		name, user, domain, pw string
		src                    string
		ok                     bool
		setup                  func(s *Server) string // returns the password when the case makes it
	}{
		{"common upper", "administrator", ".", "PASSWORD", "common", false, nil},
		{"common capital", "administrator", ".", "Letmein", "common", false, nil},
		{"common lower", "k.haddad", "BWPAY", "qwerty", "common", false, nil},
		{"user name", "server", ".", "Server", "user", false, nil},
		{"blank", "user", ".", "", "blank", false, nil},
		{"another account's issued secret", "administrator", ".", "", "issued", false, func(s *Server) string {
			web, _ := s.T.Resolve(nil, "fp|192.0.2.85")
			return s.T.Issue(web, "web:admin", "bi_reader")
		}},
		{"lure kit", "administrator", ".", "", "lure", false, func(s *Server) string {
			s.T.LureKey, s.T.Lures = testLureKey, []string{"shop"}
			k, err := s.P.Lure(testLureKey, "shop", "backoffice.example.net", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			return k.Pass
		}},
		{"issued, logs on", "svc_settle", "BWPAY", "", "issued", true, func(s *Server) string {
			web, _ := s.T.Resolve(nil, "fp|192.0.2.86")
			return s.T.Issue(web, "ad", "svc_settle")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, log := netServer(t)
			pw := c.pw
			if c.setup != nil {
				pw = c.setup(s)
			}
			e := rdpNTLM(t, s, log, c.user, c.domain, pw)
			if e["password"] != pw || e["password_src"] != c.src || (e["result"] == "ok") != c.ok || e["netntlmv2"] != nil {
				t.Fatalf("logon %v, want password %q from %s, ok %v", e, pw, c.src, c.ok)
			}
			if c.name == "another account's issued secret" && (e["issued_realm"] != "web:admin" || e["issued_user"] != "bi_reader") {
				t.Fatalf("issued for: %v", e)
			}
			var tried map[string]any
			netWait(t, "cred_tried", func() bool {
				for _, x := range netEvents(log, "cred_tried", "") {
					tried = x
				}
				return tried != nil
			})
			if tried["realm"] != "rdp" || tried["password"] != pw || tried["user"] != c.user || tried["domain"] != c.domain ||
				tried["ok"] != c.ok || tried["password_src"] != c.src || tried["adversary"] == nil {
				t.Fatalf("cred_tried %v", tried)
			}
		})
	}
}

// A logon whose hold the budget refuses (the session is over it) is still logged, with the password
// the recovery found and its cred_tried: every password is logged.
func TestRDPLogonOverBudget(t *testing.T) {
	ntlmBudgetReset()
	s, log := netServer(t)
	s.T.mu.Lock()
	s.T.budget.AllHeldBytes, s.T.heldB = 1, 2 // every hold refused, as on an overloaded server
	s.T.mu.Unlock()
	e := rdpNTLM(t, s, log, "administrator", ".", "Letmein")
	if e["password"] != "Letmein" || e["password_src"] != "common" {
		t.Fatalf("logon %v", e)
	}
	netWait(t, "cred_tried", func() bool {
		x := netEvents(log, "cred_tried", "")
		return len(x) == 1 && x[0]["password"] == "Letmein"
	})
}

// With no match the logon event has the response as hashcat's NetNTLMv2 line (mode 5600), which
// cracks to the password; no password and no cred_tried are logged.
func TestRDPNTLMHashcatLine(t *testing.T) {
	ntlmBudgetReset()
	s, log := netServer(t)
	e := rdpNTLM(t, s, log, "k.haddad", "BWPAY", "Ink-Harbour-4471")
	line, _ := e["netntlmv2"].(string)
	f := strings.Split(line, ":")
	if len(f) != 6 || f[0] != "k.haddad" || f[1] != "" || f[2] != "BWPAY" || len(f[3]) != 16 || len(f[4]) != 32 || e["password"] != nil || e["result"] != "bad_password" {
		t.Fatalf("logon %v", e)
	}
	ch, _ := hex.DecodeString(f[3])
	proof, _ := hex.DecodeString(f[4])
	blob, _ := hex.DecodeString(f[5])
	if !proto.VerifyV2(proto.NTHash("Ink-Harbour-4471"), f[0], f[2], [8]byte(ch), append(proof, blob...)) {
		t.Fatal("the line does not crack to the password")
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(netEvents(log, "cred_tried", "")); n != 0 {
		t.Fatalf("%d cred_tried with no password", n)
	}
}

// The recovery's CPU is bounded: past the minute's budget (in all, and per address) a logon gets
// only the hashcat line; a response longer than ntlmRespMax is neither tried nor logged; NTLMv1 and
// anonymous logons have nothing to try.
func TestNTLMRecoverBounds(t *testing.T) {
	ntlmBudgetReset()
	s, log := netServer(t)
	ntlmBudget.mu.Lock()
	ntlmBudget.since, ntlmBudget.n, ntlmBudget.by = time.Now(), 0, map[string]int{"127.0.0.1": ntlmCrackPerSource}
	ntlmBudget.mu.Unlock()
	e := rdpNTLM(t, s, log, "administrator", ".", "password")
	if e["crack_skipped"] != "busy" || e["password"] != nil || e["netntlmv2"] == nil {
		t.Fatalf("past the budget: %v", e)
	}
	ntlmBudgetReset()

	var b crackBudget
	now := time.Now()
	for i := range ntlmCrackPerSource {
		if !b.take("192.0.2.1", now) {
			t.Fatalf("refused at %d", i)
		}
	}
	if b.take("192.0.2.1", now) {
		t.Fatal("past the per-address share")
	}
	for i := ntlmCrackPerSource; i < ntlmCrackPerMin; i++ {
		if !b.take(fmt.Sprintf("192.0.2.%d", 2+i%200), now) {
			t.Fatalf("refused at %d", i)
		}
	}
	if b.take("198.51.100.1", now) || len(b.by) > ntlmCrackPerMin {
		t.Fatalf("past the minute's budget, %d addresses kept", len(b.by))
	}
	if !b.take("198.51.100.1", now.Add(time.Minute)) {
		t.Fatal("a new minute")
	}

	var ch [8]byte
	long := &proto.NTLM{Type: 3, User: "administrator", NTResp: make([]byte, ntlmRespMax+1)}
	if c := s.ntlmRecover("192.0.2.9", long, ch, authResult{}); c.skipped != "size" || c.line != "" || c.found() {
		t.Fatalf("long response: %+v", c)
	}
	for _, m := range []*proto.NTLM{{Type: 3, User: "administrator", NTResp: make([]byte, 24)}, {Type: 3, NTResp: make([]byte, 64)}} {
		if c := s.ntlmRecover("192.0.2.9", m, ch, authResult{}); c != (ntlmCrack{}) {
			t.Fatalf("%+v: %+v", m, c)
		}
	}
}

// Past ntlmIssuedMax issued secrets, those of the logon's own account (any realm, any case) still
// come first, so its recovery does not depend on the map's order.
func TestIssuedSampleOwnFirst(t *testing.T) {
	s, _ := netServer(t)
	web, _ := s.T.Resolve(nil, "fp|192.0.2.87")
	for i := range ntlmIssuedMax + 44 {
		s.T.Issue(web, "web:admin", fmt.Sprintf("u%03d", i))
	}
	want := s.T.Issue(web, "web:admin", "bi_reader")
	for range 20 { // Go's map order changes from one range to the next
		got := s.T.issuedSample(ntlmIssuedMax, "BI_Reader")
		if len(got) != ntlmIssuedMax || got[0].secret != want || got[0].realm != "web:admin" || got[0].user != "bi_reader" {
			t.Fatalf("%d secrets, first %+v", len(got), got[0])
		}
	}
	ntlmBudgetReset()
	s2, log := netServer(t)
	web, _ = s2.T.Resolve(nil, "fp|192.0.2.88")
	for i := range ntlmIssuedMax + 44 {
		s2.T.Issue(web, "web:admin", fmt.Sprintf("u%03d", i))
	}
	pw := s2.T.Issue(web, "web:admin", "bi_reader")
	if e := rdpNTLM(t, s2, log, "bi_reader", ".", pw); e["password"] != pw || e["password_src"] != "issued" {
		t.Fatalf("logon %v", e)
	}
}

// The common list is tried as written, in lower and upper case and capitalised, each once.
func TestCommonNTVariants(t *testing.T) {
	seen := map[string]int{}
	for _, c := range commonNT() {
		seen[c.pw]++
		if c.nt != proto.NTHash(c.pw) {
			t.Fatalf("%q: wrong hash", c.pw)
		}
	}
	for _, pw := range []string{"password", "PASSWORD", "Password", "winter2024!", "WINTER2024!", "Winter2024!", "123456"} {
		if seen[pw] != 1 {
			t.Errorf("%q: %d times", pw, seen[pw])
		}
	}
	if n := len(seen); n < len(commonPasswords) || n > 4*len(commonPasswords) {
		t.Fatalf("%d candidates for %d entries", n, len(commonPasswords))
	}
}
