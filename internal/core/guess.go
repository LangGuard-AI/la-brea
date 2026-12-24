package core

import (
	"crypto/subtle"
	_ "embed"
	"strings"
)

// The guess policy (README, Credentials): a password La Brea issued for an account logs on, and so
// does a guess when it is uncommon. Common guesses fail, so a dictionary bot fails on its first,
// most common entries and gets in later on an uncommon one. Attackers are not users: the passwords
// they try are logged in clear.

//go:embed common-passwords.txt
var commonFile string

// commonPasswords are the guesses that never log on, in lower case.
var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(commonFile, "\n") {
		if l = strings.TrimRight(l, "\r"); l != "" && !strings.HasPrefix(l, "#") {
			m[strings.ToLower(l)] = true
		}
	}
	return m
}()

// commonPassword reports whether pw is in the common-password list, case and surrounding white
// space aside: a wordlist with CRLF line ends sends "123456\r".
func commonPassword(pw string) bool { return commonPasswords[strings.ToLower(strings.TrimSpace(pw))] }

// credMax caps the user name and password a cred_tried event holds.
const credMax = 256

// guessMax is the longest guess the policy takes: no real account has a longer password, and a
// pinned password is kept for the session's life.
const guessMax = 128

// pinMax caps the accounts one session pins a password for. Pins last the session's life, outside
// the overlay caps: past pinMax a new account takes no guess.
const pinMax = 64

// credEvent is a cred_tried event's fields: the user name and the password as the client sent them,
// in clear, cleaned of control characters and cut at credMax bytes. They stay out of the threat
// intelligence feed, whose observables come from See alone.
func credEvent(adv, realm, user, pw string, ok bool) map[string]any {
	return map[string]any{"adversary": adv, "realm": realm, "user": clean(user, credMax), "password": clean(pw, credMax), "ok": ok}
}

// hideLure keeps a listed lure kit's password out of ev, a cred_tried event: an issued canary
// secret is logged only as its hash, secret_sha256, as lure_used logs it. Any kit's password
// counts, whatever account or host it is tried on (a reused password, a gateway's far side).
func (s *Server) hideLure(ev map[string]any, pw string) {
	if pw == "" {
		return
	}
	for _, k := range s.root().lureSecrets() {
		if subtle.ConstantTimeCompare([]byte(pw), []byte(k)) == 1 {
			delete(ev, "password")
			delete(ev, "nt_hash") // the same text, typed as an NT hash
			ev["secret_sha256"] = Hash(pw)
			return
		}
	}
}

// Guess applies the guess policy's password rules to a guess for an account that exists (the
// caller checked): it logs on when it is not empty, not longer than guessMax, not the user name
// (case aside), not a common password and not a secret held for cracking (Hold), and no other
// password was accepted for the account in a's session. The first password accepted is pinned: a
// real account has one password. An account named by more than credMax bytes, or a new account
// past pinMax pins, takes no guess. realm and user name the account as CheckIssued does; name is
// its user name.
func (t *Tracker) Guess(a *Adversary, realm, user, name, pw string) bool {
	if pw == "" || len(pw) > guessMax || len(user) > credMax || strings.EqualFold(pw, name) || commonPassword(pw) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	k := realm + t.suffix + "\x00" + user
	if t.held[k+"\x00"+pw] { // a weak secret the session is meant to crack from its hash
		return false
	}
	a = root(a)
	if p, ok := a.pins[k]; ok {
		return p == pw
	}
	if len(a.pins) >= pinMax {
		return false
	}
	if a.pins == nil {
		a.pins = map[string]string{}
	}
	a.pins[k] = pw
	return true
}

// Pin records pw as the password a's session logged on to realm/user with, unless one already is
// or the session holds pinMax pins (the issued password keeps working without one).
func (t *Tracker) Pin(a *Adversary, realm, user, pw string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	k := realm + t.suffix + "\x00" + user
	if _, ok := a.pins[k]; ok || len(a.pins) >= pinMax {
		return
	}
	if a.pins == nil {
		a.pins = map[string]string{}
	}
	a.pins[k] = pw
}

// Pinned reports whether pw is the password pinned for realm/user in a's session.
func (t *Tracker) Pinned(a *Adversary, realm, user, pw string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := root(a).pins[realm+t.suffix+"\x00"+user]
	return ok && pw != "" && p == pw
}

// pinsAt are the passwords a's session logged on to host's accounts with in realm (accounts named
// user@host): user -> password, nil if none.
func (t *Tracker) pinsAt(a *Adversary, realm, host string) map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	pre, at := realm+t.suffix+"\x00", "@"+strings.ToLower(host)
	var out map[string]string
	for k, pw := range root(a).pins {
		if u, ok := strings.CutPrefix(k, pre); ok && strings.HasSuffix(u, at) {
			if out == nil {
				out = map[string]string{}
			}
			out[strings.TrimSuffix(u, at)] = pw
		}
	}
	return out
}

// passwordLogon is the check every cleartext logon that a guess may pass makes. A password issued
// for the account (issued) logs on first and keeps working. Otherwise, for an account that exists,
// the guess policy decides (Guess). A lure kit's password that issued refused (the session was
// shown another password for the account: the leak reads as an old config) is refused too, not
// taken as a guess. guessed says a guess logged on. realm and user name the account as CheckIssued
// does; name is its user name.
func (s *Server) passwordLogon(a *Adversary, realm, user, name, pw string, exists bool, issued func() bool) (ok, guessed bool) {
	if pw != "" && issued() {
		s.T.Pin(a, realm, user, pw)
		return true, false
	}
	if !exists || s.T.IsLure(realm, user, pw) || !s.T.Guess(a, realm, user, name, pw) {
		return false, false
	}
	return true, true
}

// sshAccount reports whether user is an ssh account of host: one its records give an ssh login, or
// root, which every Linux host has.
func (s *Server) sshAccount(host, user string) bool {
	if user == "root" {
		return true
	}
	h := s.P.world.Host(host)
	if h == nil {
		h = s.P.world.MazeLinux(host)
	}
	if h == nil {
		return false
	}
	_, ok := h.SSHLogin[user]
	return ok
}
