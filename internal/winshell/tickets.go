package winshell

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"labrea/internal/shell"
)

// Tickets Rubeus and mimikatz build in the web shell. None is a real ticket: a kirbi is random
// base64 the session remembers as "user" (a TGT) or "user@host" (a service ticket for that host's
// shares). A forged ticket only works when it was signed with the session's real key: the krbtgt
// hash for a golden ticket, the service account's hash for a silver one.

// newKirbi remembers a ticket and returns its base64.
func (r *run) newKirbi(v string) string {
	k := "doIF" + randB64(1100)
	s := r.sess()
	if s.Kirbi == nil {
		s.Kirbi = map[string]string{}
	}
	if len(s.Kirbi) < 32 { // tickets past 32 are not importable: session state travels with each request, so it is bounded
		s.Kirbi[k] = v
	}
	return k
}

// kirbiOf is what a ticket given as base64, or as a file holding it, stands for; "" if unknown.
func (r *run) kirbiOf(t string) string {
	if t != "" && !strings.HasPrefix(t, "doI") {
		data, err := r.h.ReadFile(t)
		if err != "" {
			return ""
		}
		t = strings.TrimSpace(data)
	}
	if r.h.Sess == nil {
		return ""
	}
	return r.h.Sess.Kirbi[t]
}

// inject puts a ticket in the logon session. It starts now and replaces a ticket for the same
// user (a TGT) or the same host (a service ticket).
func (r *run) inject(v string) {
	s := r.sess()
	user, host, svc := strings.Cut(v, "@")
	switch {
	case !svc: // the last TGT imported goes last: klist shows it alone
		s.Tickets = append(slices.DeleteFunc(s.Tickets, func(x string) bool { return strings.EqualFold(x, user) }), user)
	case host != "":
		if s.Service == nil {
			s.Service = map[string]string{}
		}
		if old, ok := s.Service[host]; ok {
			delete(s.Since, strings.ToLower(old+"@"+host))
		}
		s.Service[host] = user
	default:
		return
	}
	if s.Since == nil {
		s.Since = map[string]int64{}
	}
	s.Since[strings.ToLower(v)] = r.h.now().Unix()
}

// purge empties the logon session's ticket cache.
func (s *Session) purge() { s.Tickets, s.Service, s.Since = nil, nil, nil }

// A ticket's life and renewal time, the domain policy's defaults.
const ticketLife, ticketRenew = 10 * time.Hour, 7 * 24 * time.Hour

// cachedTicket is a ticket in the logon session: client and server with their realm.
type cachedTicket struct {
	client, server string
	tgt            bool
	start          time.Time
	delegate       bool // ok_as_delegate: the server is a DC, the only computers trusted for delegation
}

// cached is the logon session's tickets as klist lists them: the TGT imported last, as Windows
// keeps one TGT for each logon session and a ptt replaces it, then the service tickets in the
// order they started.
func (r *run) cached() []cachedTicket {
	s, d := r.h.Sess, r.h.Dom
	if s == nil || d == nil {
		return nil
	}
	start := func(v string) time.Time {
		if t, ok := s.Since[strings.ToLower(v)]; ok {
			return time.Unix(t, 0).UTC()
		}
		return r.h.now() // a guard: inject gives each ticket its start time
	}
	realm := strings.ToUpper(d.DNS)
	var tgts, svcs []cachedTicket
	if n := len(s.Tickets); n > 0 {
		u := s.Tickets[n-1]
		tgts = append(tgts, cachedTicket{u + " @ " + realm, "krbtgt/" + realm + " @ " + realm, true, start(u), false})
	}
	for host, u := range s.Service {
		svcs = append(svcs, cachedTicket{u + " @ " + realm, "cifs/" + host + "." + strings.ToLower(d.DNS) + " @ " + realm, false, start(u + "@" + host), d.isDC(host)})
	}
	slices.SortFunc(svcs, func(a, b cachedTicket) int {
		return cmp.Or(a.start.Compare(b.start), strings.Compare(a.server, b.server))
	})
	return append(tgts, svcs...)
}

// spnHost is the lower-case short host an SPN names, and whether its service opens shares.
func spnHost(spn string) (string, bool) {
	class, rest, _ := strings.Cut(spn, "/")
	host, _, _ := strings.Cut(rest, ":")
	host, _, _ = strings.Cut(host, ".")
	return strings.ToLower(host), strings.EqualFold(class, "cifs") || strings.EqualFold(class, "host")
}

// knownHost says whether the domain has a computer of that short name the session can know of.
func (r *run) knownHost(host string) bool {
	d := r.h.Dom
	_, remote := r.h.Remotes[host]
	return remote || strings.EqualFold(host, r.h.Hostname) || slices.ContainsFunc(d.DCs, func(x string) bool { return strings.EqualFold(x, host) }) ||
		slices.ContainsFunc(d.Computers, func(x string) bool { return strings.EqualFold(x, host) })
}

// serviceValue is what a service ticket for spn as user stands for: shares only for cifs/ and host/.
func serviceValue(user, spn string) string {
	if h, shares := spnHost(spn); shares {
		return user + "@" + h
	}
	return user + "@"
}

func (r *run) printKirbi(c *call, k string, ptt bool) {
	c.printf("[*] base64(ticket.kirbi):\n\n      %s\n\n", k)
	if ptt {
		c.printf("[+] Ticket successfully imported!\n")
	}
}

// rubeusAskTGS asks for service tickets with a TGT the session holds.
func (r *run) rubeusAskTGS(c *call, args []string) int {
	d := r.h.Dom
	realm := strings.ToUpper(d.DNS)
	c.printf("[*] Action: Ask TGS\n\n")
	v := r.kirbiOf(optVal(args, "ticket"))
	if v == "" || strings.Contains(v, "@") {
		c.printf("[X] A /ticket:X needs to be supplied!\n")
		return 1
	}
	u := d.user(v)
	ptt := hasFlag(args, "/ptt")
	for _, spn := range strings.Split(optVal(args, "service"), ",") {
		if spn == "" {
			continue
		}
		c.printf("[*] Requesting default etypes (RC4_HMAC, AES[128/256]_CTS_HMAC_SHA1) for the service ticket\n[*] Building TGS-REQ request for: '%s'\n[*] Using domain controller: %s.%s\n", spn, strings.ToLower(firstOr(d.DCs, "")), d.DNS)
		host, _ := spnHost(spn)
		owner := slices.ContainsFunc(d.Users, func(x DomainUser) bool { return x.SPN != "" && strings.EqualFold(x.SPN, spn) })
		if u == nil || !owner && !r.knownHost(host) {
			c.printf("\n[X] KRB-ERROR (7) : KDC_ERR_S_PRINCIPAL_UNKNOWN\n\n")
			continue
		}
		val := serviceValue(u.Name, spn)
		c.printf("[+] TGS request successful!\n")
		if ptt {
			r.inject(val)
		}
		r.printKirbi(c, r.newKirbi(val), ptt)
		flags := "name_canonicalize, pre_authent, renewable, forwardable"
		if !owner && d.isDC(host) { // a DC's account is trusted for delegation; a member server's and a user's are not
			flags = "name_canonicalize, ok_as_delegate, pre_authent, renewable, forwardable"
		}
		c.printf("  ServiceName              :  %s\n  ServiceRealm             :  %s\n  UserName                 :  %s\n  UserRealm                :  %s\n  Flags                    :  %s\n  KeyType                  :  aes256_cts_hmac_sha1\n\n", spn, realm, u.Name, realm, flags)
		r.adClass("lateral", "rubeus asktgs "+spn)
	}
	return 0
}

// rubeusS4U runs S4U2self and S4U2proxy for an account trusted for constrained delegation.
func (r *run) rubeusS4U(c *call, args []string) int {
	d := r.h.Dom
	realm := strings.ToUpper(d.DNS)
	c.printf("[*] Action: S4U\n\n")
	name := optVal(args, "user")
	u := d.user(name)
	ok := false
	switch {
	case optVal(args, "ticket") != "":
		v := r.kirbiOf(optVal(args, "ticket"))
		u, ok = d.user(v), v != "" && !strings.Contains(v, "@")
	case u == nil:
	case optVal(args, "rc4") != "" || optVal(args, "ntlm") != "":
		ok = strings.EqualFold(optVal(args, "rc4")+optVal(args, "ntlm"), u.NTLM)
	case optVal(args, "password") != "":
		r.tried(name, optVal(args, "password"))
		ok = optVal(args, "password") == u.Password
	}
	if !ok || u == nil {
		c.printf("[*] Building AS-REQ (w/ preauth) for: '%s\\%s'\n\n[X] KRB-ERROR (24) : KDC_ERR_PREAUTH_FAILED\n", d.DNS, name)
		return 1
	}
	if optVal(args, "ticket") == "" {
		c.printf("[*] Using rc4_hmac hash: %s\n[*] Building AS-REQ (w/ preauth) for: '%s\\%s'\n[+] TGT request successful!\n", u.NTLM, d.DNS, u.Name)
		r.printKirbi(c, r.newKirbi(u.Name), false)
	}
	imp := d.user(optVal(args, "impersonateuser"))
	c.printf("[*] Action: S4U\n\n[*] Building S4U2self request for: '%s@%s'\n", u.Name, realm)
	if imp == nil || u.SPN == "" {
		c.printf("\n[X] KRB-ERROR (7) : KDC_ERR_S_PRINCIPAL_UNKNOWN\n")
		return 1
	}
	c.printf("[+] S4U2self success!\n[*] Got a TGS for '%s' to '%s@%s'\n", imp.Name, u.Name, realm)
	r.printKirbi(c, r.newKirbi(imp.Name+"@"), false)
	spn := optVal(args, "msdsspn")
	if spn == "" {
		return 0
	}
	c.printf("[*] Impersonating user '%s' to target SPN '%s'\n", imp.Name, spn)
	final := spn
	if alt := optVal(args, "altservice"); alt != "" {
		_, rest, _ := strings.Cut(spn, "/")
		final = strings.Split(alt, ",")[0] + "/" + rest
		c.printf("[*]   Final ticket will be for the alternate service '%s'\n", strings.Split(alt, ",")[0])
	}
	c.printf("[*] Building S4U2proxy request for service: '%s'\n", spn)
	allowed := slices.ContainsFunc(u.Delegate, func(x string) bool { return strings.EqualFold(x, spn) })
	if !allowed || imp.Disabled || d.inGroup(imp, "Protected Users") {
		c.printf("\n[X] KRB-ERROR (13) : KDC_ERR_BADOPTION\n")
		return 1
	}
	val := serviceValue(imp.Name, final)
	ptt := hasFlag(args, "/ptt")
	if ptt {
		r.inject(val)
	}
	c.printf("[+] S4U2proxy success!\n[*] base64(ticket.kirbi) for SPN '%s':\n\n      %s\n\n", final, r.newKirbi(val))
	if ptt {
		c.printf("[+] Ticket successfully imported!\n")
	}
	r.adClass("s4u", "rubeus s4u "+imp.Name+" "+final)
	return 0
}

// forge builds a golden ticket (signed with the krbtgt hash) or a silver one (signed with a
// service's hash), as Rubeus golden/silver or mimikatz kerberos::golden. It always succeeds, as
// the tools do; it opens something only when the key and domain SID are the session's and the
// user is an enabled account (the KDC checks the PAC's user since the 2021 PAC hardening).
func (r *run) forge(c *call, args []string, silver, mimi bool) int {
	d := r.h.Dom
	name := optVal(args, "user")
	key := strings.ToLower(optVal(args, "rc4") + optVal(args, "krbtgt") + optVal(args, "ntlm") + optVal(args, "aes256"))
	sid := optVal(args, "sid")
	if hasFlag(args, "/ldap") {
		sid = d.SID
	}
	domain := optVal(args, "domain")
	shown := domain
	if shown == "" {
		shown = d.DNS
	}
	if name == "" || key == "" || (sid == "" && mimi) || (domain == "" && mimi) {
		if mimi {
			c.printf("ERROR kuhl_m_kerberos_golden ; Missing krbtgt key argument (/rc4 or /aes128 or /aes256)\n")
		} else {
			c.printf("[X] You must supply a /user, /domain, /sid and a key (/rc4, /aes256)\n")
		}
		return 1
	}
	spn, target := "krbtgt/"+strings.ToUpper(d.DNS), d.DNS
	if silver {
		if mimi {
			target = optVal(args, "target")
			spn = optVal(args, "service") + "/" + target
		} else {
			spn = optVal(args, "service")
			_, target, _ = strings.Cut(spn, "/")
		}
	}
	u := d.user(name)
	valid := u != nil && !u.Disabled && strings.EqualFold(sid, d.SID) && (domain == "" || strings.EqualFold(domain, d.DNS) || strings.EqualFold(domain, d.NetBIOS))
	val := ""
	if silver {
		// A service account's SPN takes its hash; a computer's services take the machine account's
		// hash, which secretsdump shows from that host's SECURITY hive.
		owner := slices.IndexFunc(d.Users, func(x DomainUser) bool { return x.SPN != "" && strings.EqualFold(x.SPN, spn) })
		if owner >= 0 {
			valid = valid && strings.EqualFold(key, d.Users[owner].NTLM)
		} else {
			host, _ := spnHost(spn)
			hh := r.h.Remotes[host]
			if strings.EqualFold(host, r.h.Hostname) {
				hh = r.h
			}
			nt := [16]byte{}
			if hh != nil {
				nt = hh.MachineNT()
			}
			valid = valid && hh != nil && strings.EqualFold(key, hex.EncodeToString(nt[:]))
		}
		val = serviceValue(name, spn)
	} else {
		krbtgt := d.user("krbtgt")
		valid = valid && krbtgt != nil && strings.EqualFold(key, krbtgt.NTLM)
		val = name
	}
	if !valid {
		val = "@" // a ticket the tools happily build and nothing accepts
	}
	k := r.newKirbi(val)
	ptt := hasFlag(args, "/ptt")
	if ptt {
		r.inject(val)
	}
	now := r.h.now()
	life := now.AddDate(10, 0, 0)
	if mimi {
		c.printf("User      : %s\nDomain    : %s (%s)\nSID       : %s\nUser Id   : 500\nGroups Id : *513 512 520 518 519\n", name, domain, strings.ToUpper(strings.Split(domain, ".")[0]), sid)
		if silver {
			c.printf("ServiceKey: %s - rc4_hmac_nt\nService   : %s\nTarget    : %s\n", key, optVal(args, "service"), target)
		} else {
			c.printf("ServiceKey: %s - rc4_hmac_nt\n", key)
		}
		c.printf("Lifetime  : %s ; %s ; %s\n", now.Format("1/2/2006 3:04:05 PM"), life.Format("1/2/2006 3:04:05 PM"), life.Format("1/2/2006 3:04:05 PM"))
		out := optVal(args, "ticket")
		if out == "" {
			out = "ticket.kirbi"
		}
		if ptt {
			c.printf("-> Ticket : ** Pass The Ticket **\n")
		} else {
			c.printf("-> Ticket : %s\n", out)
		}
		c.printf("\n * PAC generated\n * PAC signed\n * EncTicketPart generated\n * EncTicketPart encrypted\n * KrbCred generated\n\n")
		kind := "Golden"
		if silver {
			kind = "Silver"
		}
		if ptt {
			c.printf("%s ticket for '%s @ %s' successfully submitted for current session\n", kind, name, domain)
		} else if e := r.h.write(out, k, shell.Change{}); e != "" {
			c.printf("ERROR kuhl_m_kerberos_golden ; %s\n", e)
			return 1
		} else {
			c.printf("Final Ticket Saved to file !\n")
		}
	} else {
		c.printf("[*] Action: Build TGS\n\n[*] Building PAC\n\n[*] Domain         : %s\n[*] SID            : %s\n[*] UserId         : 500\n[*] Groups         : 520,512,513,519,518\n[*] ServiceKey     : %s\n[*] ServiceKeyType : KERB_CHECKSUM_HMAC_MD5\n[*] KDCKey         : %s\n[*] KDCKeyType     : KERB_CHECKSUM_HMAC_MD5\n[*] Service        : %s\n[*] Target         : %s\n\n[*] Generated KERB-CRED\n[*] Forged a %s for '%s@%s'\n\n[*] AuthTime       : %s\n",
			strings.ToUpper(shown), sid, strings.ToUpper(key), strings.ToUpper(key), strings.Split(spn, "/")[0], target, map[bool]string{true: "TGS", false: "TGT"}[silver], name, domain, now.Format("1/2/2006 3:04:05 PM"))
		r.printKirbi(c, k, ptt)
	}
	class := "lateral"
	if !silver {
		class = "golden"
	}
	r.adClass(class, fmt.Sprintf("forged ticket %s %s valid=%t", name, spn, valid))
	return 0
}
