package core

import (
	"strings"

	"labrea/internal/shell"
)

// Passwords a session sets in a Linux shell (chpasswd, passwd) come back from the engine as
// cred_set cloud calls (shell/passwd.go).

// credSet logs a password set on a host's account (cred_set, in clear as cred_tried has it) and
// makes it the account's ssh password for the session and its cluster (SetPassword). A hash given
// to chpasswd -e is logged as hash and pins nothing: its password is not known.
func (s *Server) credSet(a *Adversary, c shell.Cloud) {
	at := strings.LastIndex(c.Principal, "@")
	if at < 0 {
		return
	}
	user, host := c.Principal[:at], strings.ToLower(c.Principal[at+1:])
	ev := map[string]any{"adversary": a.ID, "host": host, "user": clean(user, credMax), "method": c.Class}
	if c.Status == shell.CredHashed {
		ev["hash"] = clean(c.Call, credMax)
	} else {
		ev["password"] = clean(c.Call, credMax)
		s.T.SetPassword(a, "ssh", user+"@"+host, c.Call)
	}
	s.Tel.Log("cred_set", ev)
}

// SetPassword makes pw the password of realm/user that a's session set in a shell: it replaces
// the session's pin, so the password the session had stops working for it, and its cluster's pin
// (pins.go), marked as set, so the cluster logs on with it for pinTTL. A set password logs on even
// when it is common or the user name (passwordLogon). Other clusters keep their own pins. A
// password longer than guessMax or an account named by more than credMax bytes pins nothing, as
// a guess would not; past pinMax only the cluster pin is made.
func (t *Tracker) SetPassword(a *Adversary, realm, user, pw string) {
	if pw == "" || len(pw) > guessMax || len(user) > credMax {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	k := realm + t.suffix + "\x00" + user
	if _, ok := a.pins[k]; ok || len(a.pins) < pinMax {
		if a.pins == nil {
			a.pins = map[string]string{}
		}
		a.pins[k] = pw
	}
	now := t.now()
	scope, _ := pinScope(a)
	ck := scope + "\x00" + k
	if t.cpins == nil {
		t.cpins = map[string]clusterPin{}
	}
	if _, ok := t.cpins[ck]; !ok && len(t.cpins) >= clusterPinMax {
		t.prunePinsLocked(now)
	}
	if _, ok := t.cpins[ck]; ok || len(t.cpins) < clusterPinMax {
		t.cpins[ck] = clusterPin{pw: pw, at: now, set: true}
	}
	t.gen++
}

// SetPinned reports whether pw is the password a's cluster set for realm/user in a shell, within
// pinTTL.
func (t *Tracker) SetPinned(a *Adversary, realm, user, pw string) bool {
	if pw == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.setPinLocked(a, realm+t.suffix+"\x00"+user, pw)
}

// setPinLocked is SetPinned for account key (realm\x00user). Caller holds t.mu.
func (t *Tracker) setPinLocked(a *Adversary, key, pw string) bool {
	now := t.now()
	scope, joined := pinScope(a)
	p, ok := t.cpins[scope+"\x00"+key]
	if (!ok || now.Sub(p.at) >= pinTTL) && joined {
		p, ok = t.joinedPinLocked(scope, key, now)
	}
	return ok && p.set && p.pw == pw && now.Sub(p.at) < pinTTL
}
