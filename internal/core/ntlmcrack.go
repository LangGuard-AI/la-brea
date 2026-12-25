package core

import (
	"encoding/hex"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"labrea/internal/proto"
)

// NTLMv2 password recovery on RDP logons. NTLM never shows the password, but an NTLMv2 response is
// a MAC keyed by the password's NT hash, so La Brea tries the passwords a bot is likely to send: a
// blank one, the user name, the secrets it issued or a lure kit leaked, and the common-password
// list (guess.go) in three cases. A match logs the password in clear; with none, the response is
// logged in hashcat's NetNTLMv2 form (mode 5600). The logon's outcome does not change.

const (
	ntlmRespMax        = 2048 // bytes of an NTLMv2 response tried or logged: a real one is 100 to 600 bytes (its AV pairs)
	ntlmCrackPerMin    = 120  // logons a minute, from all sources, that get the full try: each costs about 10 ms of CPU (more for a long response), so at most a few s a minute
	ntlmCrackPerSource = 20   // of those, one address's share a minute
	ntlmIssuedMax      = 256  // issued secrets tried per logon: each costs an MD4 more
)

// ntCand is a candidate password and its NT hash.
type ntCand struct {
	pw string
	nt [16]byte
}

// commonNT is the common-password list as written, in lower and upper case and with a capital
// first letter, each with its NT hash: about 4000 entries, hashed once.
var commonNT = sync.OnceValue(func() []ntCand {
	seen := map[string]bool{}
	var out []ntCand
	for _, l := range strings.Split(commonFile, "\n") {
		if l = strings.TrimRight(l, "\r"); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		for _, v := range caseVariants(l) {
			if !seen[v] {
				seen[v] = true
				out = append(out, ntCand{v, proto.NTHash(v)})
			}
		}
	}
	return out
})

// caseVariants are s as given, in lower and upper case and with a capital first letter.
func caseVariants(s string) []string {
	low := strings.ToLower(s)
	if low == "" {
		return []string{s}
	}
	r, n := utf8.DecodeRuneInString(low)
	return []string{s, low, strings.ToUpper(s), string(unicode.ToUpper(r)) + low[n:]}
}

// crackBudget lets ntlmCrackPerMin logons a minute through, ntlmCrackPerSource from one address,
// so a fast bot costs a bounded amount of CPU. Its map holds at most ntlmCrackPerMin addresses.
type crackBudget struct {
	mu    sync.Mutex
	since time.Time
	n     int
	by    map[string]int
}

func (b *crackBudget) take(ip string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.by == nil || now.Sub(b.since) >= time.Minute {
		b.since, b.n, b.by = now, 0, map[string]int{}
	}
	if b.n >= ntlmCrackPerMin || b.by[ip] >= ntlmCrackPerSource {
		return false
	}
	b.n++
	b.by[ip]++
	return true
}

var ntlmBudget crackBudget

// ntlmCrack is what the recovery found for one logon.
type ntlmCrack struct {
	pw, src                 string // the password and where it came from: issued, lure, blank, user or common
	issuedRealm, issuedUser string // the account an issued secret was issued for, when it is another account's
	line                    string // the hashcat line, when no password matched
	skipped                 string // busy (the minute's budget is spent) or size (a response longer than ntlmRespMax)
}

func (c *ntlmCrack) found() bool { return c.src != "" }

// fields adds the result to an event.
func (c *ntlmCrack) fields(ev map[string]any) {
	switch {
	case c.found():
		ev["password"], ev["password_src"] = clean(c.pw, credMax), c.src
		if c.issuedRealm != "" {
			ev["issued_realm"], ev["issued_user"] = c.issuedRealm, c.issuedUser
		}
	case c.line != "":
		ev["netntlmv2"] = c.line
	}
	if c.skipped != "" {
		ev["crack_skipped"] = c.skipped
	}
}

// ntlmRecover finds the password of the NTLMv2 logon m, which answered challenge ch from ip, or
// gives its hashcat line. res is the logon check's result: a password it took is known already.
func (s *Server) ntlmRecover(ip string, m *proto.NTLM, ch [8]byte, res authResult) ntlmCrack {
	if res.ok && res.pw != "" {
		return ntlmCrack{pw: res.pw, src: "issued"}
	}
	if m == nil || m.Type != 3 || m.User == "" || len(m.NTResp) < 16+28 {
		return ntlmCrack{} // anonymous, or NTLMv1: nothing to try
	}
	if len(m.NTResp) > ntlmRespMax {
		return ntlmCrack{skipped: "size"}
	}
	c := ntlmCrack{line: hashcat5600(m, ch)}
	if !ntlmBudget.take(ip, time.Now()) {
		c.skipped = "busy"
		return c
	}
	try := func(pw string, nt [16]byte, src string) bool {
		if !proto.VerifyV2(nt, m.User, m.Domain, ch, m.NTResp) {
			return false
		}
		c.pw, c.src, c.line = pw, src, ""
		return true
	}
	if try("", proto.NTHash(""), "blank") {
		return c
	}
	if len(m.User) <= guessMax {
		for _, v := range caseVariants(m.User) {
			if try(v, proto.NTHash(v), "user") {
				return c
			}
		}
	}
	for _, x := range s.T.issuedSample(ntlmIssuedMax, m.User) {
		if try(x.secret, proto.NTHash(x.secret), "issued") {
			c.issuedRealm, c.issuedUser = x.realm, x.user
			return c
		}
	}
	for _, pw := range s.lureSecrets() {
		if try(pw, proto.NTHash(pw), "lure") {
			return c
		}
	}
	for _, x := range commonNT() {
		if try(x.pw, x.nt, "common") {
			return c
		}
	}
	return c
}

// hashcat5600 is m's response in hashcat's NetNTLMv2 form (mode 5600),
// user::domain:challenge:NTProofStr:blob, with the names as sent, cleaned and cut at credMax.
func hashcat5600(m *proto.NTLM, ch [8]byte) string {
	return clean(m.User, credMax) + "::" + clean(m.Domain, credMax) + ":" + hex.EncodeToString(ch[:]) + ":" +
		hex.EncodeToString(m.NTResp[:16]) + ":" + hex.EncodeToString(m.NTResp[16:])
}

// issuedSecret is a secret issued for realm/user.
type issuedSecret struct{ realm, user, secret string }

// issuedSample lists at most n of the secrets issued in any realm to any session, none longer than
// credMax (a token, not a password). The secrets issued for user (any case, also as user@host) come
// first, so a logon's own account is always tried.
// shortcut: past n, the map's order picks which of the other accounts' secrets are tried.
func (t *Tracker) issuedSample(n int, user string) []issuedSecret {
	t.mu.Lock()
	defer t.mu.Unlock()
	own := func(u string) bool {
		name, _, _ := strings.Cut(u, "@")
		return strings.EqualFold(u, user) || strings.EqualFold(name, user)
	}
	var out []issuedSecret
	for _, first := range []bool{true, false} {
		for k, set := range t.byUser {
			realm, u, _ := strings.Cut(k, "\x00")
			if own(u) != first {
				continue
			}
			for sec := range set {
				if len(out) >= n {
					return out
				}
				if sec != "" && len(sec) <= credMax {
					out = append(out, issuedSecret{realm, u, sec})
				}
			}
		}
	}
	return out
}

// lureSecrets are the passwords the listed lure kits leak: the back office's and the SSH login's.
func (s *Server) lureSecrets() []string {
	if len(s.T.LureKey) == 0 {
		return nil
	}
	var out []string
	for _, name := range s.T.Lures {
		k, err := s.P.Lure(s.T.LureKey, name, "lure.invalid", s.SSHHost, s.SSHPort, nil)
		if err != nil {
			continue
		}
		for _, pw := range []string{k.Pass, k.SSHPass} {
			if pw != "" {
				out = append(out, pw)
			}
		}
	}
	return out
}

// rdpCredTried logs a recovered RDP password as cred_tried (realm rdp), in clear as every tried
// password is; ok is the logon's outcome.
func (s *Server) rdpCredTried(a *Adversary, m *proto.NTLM, c ntlmCrack, ok bool, ja4 string) {
	ev := credEvent(s.T.Root(a).ID, "rdp", m.User, c.pw, ok)
	ev["domain"] = clean(m.Domain, credMax)
	c.fields(ev)
	if ja4 != "" {
		ev["ja4"] = ja4
	}
	s.Tel.Log("cred_tried", ev)
}
