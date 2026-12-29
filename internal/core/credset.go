package core

import (
	"strings"
	"time"

	"labrea/internal/shell"
)

// Passwords a session sets in a Linux shell (chpasswd, passwd, useradd -p, usermod -p) come back
// from the engine as cred_set cloud calls (shell/passwd.go).

// credSet logs a password set on a host's account (cred_set, in clear and whole) and makes it the
// account's password for the session, and for its cluster when the account has an ssh login there
// (SetPassword). A hash given to chpasswd -e, useradd -p or usermod -p is logged as hash and pins
// nothing: its password is not known. The principal is user@host or user@<world id>|host (shell's credSet): the
// world's server pins and logs it, so its event has that world. When the world is not loaded any
// more, the event is logged here, with the world, and nothing is pinned.
func (s *Server) credSet(a *Adversary, c shell.Cloud) {
	at := strings.LastIndex(c.Principal, "@")
	if at < 0 {
		return
	}
	user := c.Principal[:at]
	t, h, release := s.worldOf(c.Principal[at+1:])
	host := strings.ToLower(h)
	ev := map[string]any{"adversary": a.ID, "host": host, "user": clean(user, credMax), "method": c.Class}
	pin := t != nil
	if pin {
		defer release()
	} else {
		ev["world"], _, _ = strings.Cut(c.Principal[at+1:], "|")
		t = s
	}
	if c.Status == shell.CredHashed {
		ev["hash"] = c.Call
	} else {
		ev["password"] = c.Call
		if pin {
			t.T.SetPassword(a, "ssh", user+"@"+host, c.Call, t.sshAccount(h, user))
		}
	}
	t.Tel.Log("cred_set", ev)
}

// SetPassword makes pw the password of realm/user that a's session set in a shell: it replaces
// the session's pin, so the password the session had stops working for it, and, for an account
// with an ssh login (login), its cluster's pin (pins.go), marked as set, so the cluster logs on with
// it for pinTTL. A set password logs on even when it is common or the user name (passwordLogon).
// Other clusters keep their own pins. A password longer than guessMax, an account named by more than
// credMax bytes, or a new account past pinMax pins nothing, as a guess would not.
func (t *Tracker) SetPassword(a *Adversary, realm, user, pw string, login bool) {
	if pw == "" || len(pw) > guessMax || len(user) > credMax {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	k := realm + t.suffix + "\x00" + user
	if _, ok := a.pins[k]; !ok && len(a.pins) >= pinMax {
		return
	}
	if a.pins == nil {
		a.pins = map[string]string{}
	}
	a.pins[k] = pw
	t.gen++
	if !login {
		return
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
		t.setLocked(k, now)
	}
}

// setLocked records that a cluster pin for account key was set at at, for setPinLocked. Caller
// holds t.mu.
func (t *Tracker) setLocked(key string, at time.Time) {
	if t.setAt == nil {
		t.setAt = map[string]time.Time{}
	}
	if at.After(t.setAt[key]) {
		t.setAt[key] = at
	}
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

// setPinLocked is SetPinned for account key (realm\x00user). It looks for a joined cluster's pin
// (a scan of the pins) only when a cluster set a password for key within pinTTL. Caller holds t.mu.
func (t *Tracker) setPinLocked(a *Adversary, key, pw string) bool {
	now := t.now()
	scope, joined := pinScope(a)
	p, ok := t.cpins[scope+"\x00"+key]
	if (!ok || now.Sub(p.at) >= pinTTL) && joined && now.Sub(t.setAt[key]) < pinTTL {
		p, ok = t.joinedPinLocked(scope, key, now)
	}
	return ok && p.set && p.pw == pw && now.Sub(p.at) < pinTTL
}
