package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"regexp"
	"strings"
)

// Canary is a credential a plug-in plants for every session (plugin.yaml canaries). Each session
// gets its own secret, as for any ${issued:realm:user}; any use of one logs lure_used.
type Canary struct {
	Name   string `yaml:"name"`   // 1 to 40 of a-z, 0-9 and -, never containing "crown"
	Realm  string `yaml:"realm"`  // the ${issued:realm:user} realm
	User   string `yaml:"user"`   // lower case, as the logon code looks it up
	Sealed bool   `yaml:"sealed"` // the secret carries a check value under the deployment seed
	// Lure says the canary is given away outside the world, on the operator's own site (the 404
	// seep's bait files). Its use marks the adversary as lured (x_labrea_lure credential) when the
	// value went to a seep client (IOCs.flagLureCanary): the account may show inside the world too.
	// A canary inside the world, such as a backup script's account on a fake file server, is found
	// by scanning La Brea: not a lure.
	Lure bool `yaml:"lure"`
}

// canaryMax bounds the canaries of all loaded plug-ins together.
const canaryMax = 16

// canaryUsesMax bounds the canary uses one adversary keeps for lure_used's once-only rule. Past it,
// a new use logs nothing.
const canaryUsesMax = 256

var (
	canaryName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	canaryRealm = regexp.MustCompile(`^[a-z0-9][a-z0-9:-]{0,39}$`) // : as in web:admin, a back office's realm
	canaryUser  = regexp.MustCompile(`^[a-z0-9_.$:@-]{1,128}$`)    // a lower-case ${issued:realm:user} user
)

// checkCanaries checks pl's canaries: their names, realms and users, and, with seen shared by every
// plug-in of the persona, that names and accounts are unique and there are canaryMax at most.
func (pl *Plugin) checkCanaries(file string, seen map[string]bool) error {
	for _, c := range pl.Canaries {
		switch {
		case !canaryName.MatchString(c.Name) || strings.Contains(c.Name, "crown"):
			return fmt.Errorf("%s: canary name %q: use 1 to 40 lowercase letters, digits and -", file, c.Name)
		case !canaryRealm.MatchString(c.Realm):
			return fmt.Errorf("%s: canary %s: realm %q: use 1 to 40 lowercase letters, digits, - and :", file, c.Name, c.Realm)
		case !canaryUser.MatchString(c.User):
			return fmt.Errorf("%s: canary %s: user %q: give a lower-case user name, as the logon looks it up", file, c.Name, c.User)
		case seen["name\x00"+c.Name]:
			return fmt.Errorf("%s: canary name %s is used twice", file, c.Name)
		case seen["account\x00"+c.Realm+"\x00"+c.User]:
			return fmt.Errorf("%s: canary %s: another canary has realm %s and user %s", file, c.Name, c.Realm, c.User)
		}
		seen["name\x00"+c.Name], seen["account\x00"+c.Realm+"\x00"+c.User] = true, true
		if len(seen)/2 > canaryMax {
			return fmt.Errorf("%s: more than %d canaries in the loaded plug-ins", file, canaryMax)
		}
	}
	return nil
}

// RegisterCanaries plants the serving plug-ins' canaries in the tracker. Call it once at start,
// after the deployment seed is set: a sealed canary's key comes from the seed, which -seed-file
// keeps across restarts.
func (s *Server) RegisterCanaries() {
	for _, pl := range s.enabled {
		for _, c := range pl.Canaries {
			var key []byte
			if c.Sealed {
				k := s.salt().Key("canary " + c.Name)
				key = k[:]
			}
			if c.Lure {
				s.T.LureCanary(c.Realm, c.User, c.Name, key)
			} else {
				s.T.Canary(c.Realm, c.User, c.Name, key)
			}
		}
	}
}

// canary is a registered canary: its name, its key when sealed, and whether it is a lure (Canary.Lure).
type canary struct {
	name string
	key  []byte
	lure bool
}

// Canary registers realm/user as the canary name; key seals its secrets (nil: not sealed). A
// canary matches in the root world only: a world inside the maze plants none.
func (t *Tracker) Canary(realm, user, name string, key []byte) {
	t.addCanary(realm, user, canary{name: name, key: key})
}

// LureCanary registers a canary as Canary does, for one given away outside the world (Canary.Lure):
// an attacker's use also marks it as lured in the feed.
func (t *Tracker) LureCanary(realm, user, name string, key []byte) {
	t.addCanary(realm, user, canary{name: name, key: key, lure: true})
}

func (t *Tracker) addCanary(realm, user string, c canary) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.canaries == nil {
		t.canaries = map[string]canary{}
	}
	t.canaries[realm+"\x00"+user] = c
	t.gen++ // the store keeps the names of the canaries a saved session holds
}

// IsCanary reports whether realm/user is a canary in this view's world.
func (t *Tracker) IsCanary(realm, user string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.canaries[realm+t.suffix+"\x00"+user] // keys hold no world suffix: none matches in the maze
	return ok
}

// sealedMint is a new secret for k (realm\x00user as keys hold it) when k is a sealed canary, ""
// otherwise. Caller holds t.mu.
func (t *Tracker) sealedMint(k string) string {
	if c, ok := t.canaries[k]; ok && c.key != nil {
		return canarySecret(c.key, c.name)
	}
	return ""
}

// canaryUsed logs lure_used when a, with secret, used the canary k that owner was issued: once per
// owner and secret, so a later use by another session logs only the link. used_by names a when it
// is another adversary (the merge follows). The operator's use is logged with operator: true and
// flags nothing in the feed (CheckIssued never brings the operator and an attacker here together).
// Caller holds t.mu.
func (t *Tracker) canaryUsed(owner, a *Adversary, k, secret string) {
	c, ok := t.canaries[k]
	if !ok || !owner.useCanary(k+"\x00"+secret) {
		return
	}
	t.gen++
	realm, user, _ := strings.Cut(k, "\x00")
	ev := map[string]any{"adversary": owner.ID, "lure": c.name, "realm": realm, "user": user, "secret": secret, "canary": true}
	if a != owner {
		ev["used_by"] = a.ID
	}
	t.canaryLog(owner, ev, c.lure)
}

// canaryOrphan accepts a sealed canary's secret that no live session holds: the session that read
// it is gone (a restart, the idle sweep). The secret becomes a's, so a later use links to a, and
// lure_used logs once with orphan: true. The operator's use takes nothing: the secret stays orphan,
// so an attacker's later use still logs and flags. Caller holds t.mu.
func (t *Tracker) canaryOrphan(a *Adversary, k, secret string) bool {
	c, ok := t.canaries[k]
	if !ok || c.key == nil || !canaryValid(c.key, c.name, secret) {
		return false
	}
	if !a.operator {
		if _, had := a.issued[k]; !had {
			a.issued[k] = secret // later views of the account agree with the password that logged on
		}
		t.setCred(k, secret, a)
	}
	if a.useCanary(k + "\x00" + secret) {
		t.gen++
		realm, user, _ := strings.Cut(k, "\x00")
		t.canaryLog(a, map[string]any{"adversary": a.ID, "lure": c.name, "realm": realm, "user": user, "secret": secret, "canary": true, "orphan": true}, c.lure)
	}
	return true
}

// canaryLog logs a canary's lure_used for owner. An attacker's use flags it in the feed, and marks
// it as lured when the canary is a lure (Canary.Lure); the operator's is logged with operator: true
// and goes nowhere else (no feed, no webhook). Caller holds t.mu.
func (t *Tracker) canaryLog(owner *Adversary, ev map[string]any, lure bool) {
	if owner.operator {
		ev["operator"] = true
	}
	t.tel.Log("lure_used", ev)
	switch {
	case owner.operator:
	case lure:
		t.IOC.flagLureCanary(owner.ID)
	default:
		t.IOC.flag(owner.ID, "lure")
	}
}

// useCanary records a canary use (realm\x00user\x00secret) on a; false when it was recorded before,
// or a keeps canaryUsesMax already.
func (a *Adversary) useCanary(k string) bool {
	if a.canaryUses[k] || len(a.canaryUses) >= canaryUsesMax {
		return false
	}
	if a.canaryUses == nil {
		a.canaryUses = map[string]bool{}
	}
	a.canaryUses[k] = true
	return true
}

// mergeCanaryUses gives a the canary uses b logged, so a merge logs none of them again.
func mergeCanaryUses(a, b *Adversary) {
	for k := range b.canaryUses {
		if len(a.canaryUses) >= canaryUsesMax {
			return
		}
		if a.canaryUses == nil {
			a.canaryUses = map[string]bool{}
		}
		a.canaryUses[k] = true
	}
}

// canaryAlpha are a sealed secret's 64 symbols: no quote, @, ?, $, backslash or look-alikes, so the
// secret sits as is in a PowerShell single-quoted string and in Basic auth. In a URL's user part,
// '#' and '%' must be percent-encoded; no plant puts a sealed secret in a URL.
const canaryAlpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=-_"

// canarySecret is a sealed canary's secret: 8 random symbols (a 48-bit nonce), then 12 symbols
// (72 bits) of HMAC-SHA256 under key of the name and the nonce. 20 characters.
func canarySecret(key []byte, name string) string {
	nonce := randFrom(canaryAlpha, 8)
	return nonce + canaryMAC(key, name, nonce)
}

// canaryMAC is the check value: the MAC's first 9 bytes, 6 bits a symbol.
func canaryMAC(key []byte, name, nonce string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("canary\x00" + name + "\x00" + nonce))
	sum := m.Sum(nil)
	b := make([]byte, 0, 12)
	for i := 0; i < 9; i += 3 {
		v := uint32(sum[i])<<16 | uint32(sum[i+1])<<8 | uint32(sum[i+2])
		b = append(b, canaryAlpha[v>>18&63], canaryAlpha[v>>12&63], canaryAlpha[v>>6&63], canaryAlpha[v&63])
	}
	return string(b)
}

// canaryValid reports whether secret is a sealed secret of canary name under key.
func canaryValid(key []byte, name, secret string) bool {
	if len(secret) != 20 || strings.Trim(secret[:8], canaryAlpha) != "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(secret[8:]), []byte(canaryMAC(key, name, secret[:8]))) == 1
}
