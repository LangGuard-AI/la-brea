package core

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"labrea/internal/salt"
	"labrea/internal/winshell"
)

// Each computer, user and group of the domain has one RID on every path: its objectSid in LDAP, the
// name LsarLookupSids gives for it on each Windows host (\\host\IPC$), and whoami /user and
// /groups in the shell. The world gives the RIDs: its users keep the RIDs the world file sets, its
// DCs come first from 1000, groups with no well-known RID come after the computers. Without a
// deployment seed and with one.
func TestDomainRIDsAgree(t *testing.T) {
	t.Cleanup(func() { salt.Set(nil) })
	for _, seed := range []string{"", "domain-rids-agree"} {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		w, d := s.P.world, s.P.world.AD
		a, _ := s.T.Resolve(nil, "fp|192.0.2.177")

		ldap, byRID := map[string]int{}, map[int]string{} // upper-case sAMAccountName <-> RID of objectSid
		groups := map[string]int{}                        // the groups' sAMAccountName -> RID
		for _, e := range s.ldapDir(&ldapState{a: a}) {
			sam, sid, oc := e.get("sAMAccountName"), e.get("objectSid"), e.get("objectClass")
			if sam == nil || sid == nil || oc == nil {
				continue
			}
			group := slices.ContainsFunc(oc.Vals, func(v []byte) bool { return string(v) == "group" })
			if !group && !slices.ContainsFunc(oc.Vals, func(v []byte) bool { return string(v) == "user" }) {
				continue
			}
			v, name := sid.Vals[0], strings.ToUpper(string(sam.Vals[0]))
			rid := int(binary.LittleEndian.Uint32(v[len(v)-4:]))
			if string(v) != string(rawSID(fmt.Sprintf("%s-%d", d.SID, rid))) {
				t.Errorf("seed %q: %s: objectSid is not in the domain", seed, name)
			}
			if o, ok := byRID[rid]; ok {
				t.Errorf("seed %q: %s and %s have RID %d", seed, o, name, rid)
			}
			byRID[rid] = name
			if group {
				groups[string(sam.Vals[0])] = rid
			} else {
				ldap[name] = rid
			}
		}
		if len(groups) < 12 || groups["Domain Admins"] != 512 || groups["Protected Users"] != 525 {
			t.Errorf("seed %q: LDAP groups %v", seed, groups)
		}

		world := map[string]int{} // the world's accounts and the RIDs it gives them
		for _, h := range w.WinHosts {
			world[strings.ToUpper(h.Hostname)+"$"] = w.HostRID(h.Hostname)
		}
		for _, u := range d.Users {
			world[strings.ToUpper(u.Name)] = u.RID
		}
		if r := w.HostRID(d.DCs[0]); r != 1000 {
			t.Errorf("seed %q: the first DC has RID %d, not 1000", seed, r)
		}
		var generated []string // the generated member servers LDAP lists
		for n, rid := range ldap {
			if _, ok := world[n]; !ok && strings.HasSuffix(n, "$") {
				generated = append(generated, strings.TrimSuffix(n, "$"))
			}
			if want, ok := world[n]; ok && rid != want {
				t.Errorf("seed %q: %s: LDAP gives RID %d, the world %d", seed, n, rid, want)
			}
		}
		for n := range world {
			if _, ok := ldap[n]; !ok {
				t.Errorf("seed %q: %s is not in LDAP", seed, n)
			}
		}
		if len(generated) == 0 {
			t.Fatalf("seed %q: LDAP lists no generated member server", seed)
		}

		// LSA, on each Windows host: the world's accounts everywhere, the generated ones where LDAP's
		// view (the web host's) and the generated host itself know them.
		hosts := generated
		for _, h := range w.WinHosts {
			hosts = append(hosts, h.Hostname)
		}
		for _, host := range hosts {
			v := s.winRunView(a, host)
			for n, rid := range ldap {
				if _, ok := world[n]; !ok && !strings.EqualFold(host, w.Web.Host) && n != strings.ToUpper(host)+"$" {
					continue
				}
				dom, got, _, ok := v.LookupSID(fmt.Sprintf("%s-%d", d.SID, rid))
				if !ok || dom != d.NetBIOS || !strings.EqualFold(got, n) {
					t.Errorf("seed %q: on %s, LSA names RID %d %q (%v); LDAP gives it to %s", seed, host, rid, dom+`\`+got, ok, n)
				}
			}
			for g, rid := range groups {
				dom, got, use, ok := v.LookupSID(fmt.Sprintf("%s-%d", d.SID, rid))
				if !ok || dom != d.NetBIOS || got != g || use != 2 {
					t.Errorf("seed %q: on %s, LSA names RID %d %q (%v, use %d); LDAP gives it to group %s", seed, host, rid, dom+`\`+got, ok, use, g)
				}
			}
		}

		// The shell: whoami /user of each user that may log on to a host with winrs.
		web := s.winRunView(a, w.Web.Host)
		shown := 0
		for _, u := range web.Dom.Users {
			if u.Disabled || world[strings.ToUpper(u.Name)] == 0 {
				continue
			}
			for _, h := range w.WinHosts {
				o := winshell.Run(web, fmt.Sprintf(`winrs -r:%s -u:%s\%s -p:%s whoami /user /groups`, strings.ToLower(h.Hostname), d.NetBIOS, u.Name, u.Password), s.tools()).Stdout
				if strings.Contains(o, "USER INFORMATION") {
					if sid := fmt.Sprintf(" %s-%d", d.SID, ldap[strings.ToUpper(u.Name)]); !strings.Contains(o, sid+"\r\n") && !strings.Contains(o, sid+"\n") {
						t.Errorf("seed %q: whoami /user of %s on %s does not show%s:\n%s", seed, u.Name, h.Hostname, sid, o)
					}
					for _, g := range u.Groups {
						if sid := fmt.Sprintf(" %s-%d ", d.SID, groups[g]); !strings.Contains(o, sid) {
							t.Errorf("seed %q: whoami /groups of %s on %s does not show %s as%s:\n%s", seed, u.Name, h.Hostname, g, sid, o)
						}
					}
					shown++
					break
				}
			}
		}
		if shown == 0 {
			t.Errorf("seed %q: no user logged on with winrs", seed)
		}
	}
}
