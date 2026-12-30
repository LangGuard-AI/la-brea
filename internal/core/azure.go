package core

import (
	"encoding/hex"
	"labrea/internal/proto"
	"maps"
	"slices"
	"strings"

	"labrea/internal/azure"
	"labrea/internal/shell"
)

// tenantView is the world's tenant as this adversary sees it: secrets and passwords issued to
// it, its changes (apps, roles, keys read), its tokens, and managed-identity tokens for host.
func (s *Server) tenantView(a *Adversary, host string) *azure.Tenant {
	w := s.P.world.Tenant
	if w == nil {
		return nil
	}
	t := *w
	t.Users = slices.Clone(w.Users)
	for i := range t.Users {
		t.Users[i].Roles = slices.Clone(t.Users[i].Roles)
		t.Users[i].Password = s.issueIn(a, t.Users[i].Password)
	}
	t.Apps = slices.Clone(w.Apps)
	for i := range t.Apps {
		t.Apps[i].Secrets = slices.Clone(t.Apps[i].Secrets)
		for j, sec := range t.Apps[i].Secrets {
			t.Apps[i].Secrets[j] = s.issueIn(a, sec)
		}
	}
	t.Vaults = slices.Clone(w.Vaults)
	for i := range t.Vaults {
		t.Vaults[i].Secrets = maps.Clone(t.Vaults[i].Secrets)
		for k, v := range t.Vaults[i].Secrets {
			t.Vaults[i].Secrets[k] = s.issueIn(a, v)
		}
	}
	t.Storage = slices.Clone(w.Storage)
	for i := range t.Storage {
		t.Storage[i].Keys = slices.Clone(t.Storage[i].Keys)
		for j, k := range t.Storage[i].Keys {
			t.Storage[i].Keys[j] = s.issueIn(a, k)
		}
	}
	t.Apply(s.ov(a).Azure())
	// The host's managed identity has a token per audience, like IMDS's cache.
	for _, id := range t.Identities {
		if id.Host != host {
			continue
		}
		have := s.T.IssuedIn(a, "azure")
		for _, aud := range azure.Audiences {
			user := id.Name + "|" + aud
			if !slices.Contains(slices.Collect(maps.Values(have)), user) {
				s.T.Pending(a, "azure", user, t.Token(id.Name, aud))
			}
		}
	}
	t.Tokens = s.T.IssuedIn(a, "azure")
	return &t
}

// vmHosts are the world hosts Run Command can reach, as this adversary sees them.
func (s *Server) vmHosts(a *Adversary) map[string]*shell.Host {
	out := map[string]*shell.Host{}
	for _, v := range s.P.world.Tenant.VMs {
		if v.OS == "linux" && v.Host != "" && s.P.world.Host(v.Host) != nil {
			out[v.Host] = s.baseView(a, v.Host)
		}
	}
	return out
}

// cloudResults keeps what a shell run did to the emulated cloud: tenant changes and minted
// secrets in the session, one telemetry event per call, and the plug-ins' stages for the calls.
// extra adds fields (ua, fp, delay_ms) to each cloud event; it does not replace the event's own.
func (s *Server) cloudResults(a *Adversary, calls []shell.Cloud, changes []*azure.Changes, extra ...map[string]any) {
	s.cloudRun(a, calls, changes, func(ev map[string]any) {
		for _, x := range extra {
			for k, v := range x {
				if _, ok := ev[k]; !ok {
					ev[k] = v
				}
			}
		}
		s.Tel.Log("cloud", ev)
	})
}

// cloudRun is cloudResults with each cloud event given to emit instead of logged.
func (s *Server) cloudRun(a *Adversary, calls []shell.Cloud, changes []*azure.Changes, emit func(map[string]any)) {
	a = s.T.Root(a)
	for _, c := range changes {
		for _, is := range c.Issued {
			s.T.Adopt(a, is.Realm, is.User, is.Secret)
		}
		kept := *c
		kept.Issued = nil
		s.ov(a).PutAzure(&kept)
	}
	plugin := map[string]string{"k8s": "kubernetes", "azure": "azure", "ad": "active-directory"}
	for _, c := range calls {
		s.ov(a).PutPods(c.Pods)  // kubectl delete or a pod created with curl, from inside a shell
		if c.Service == "sudo" { // a password the attacker typed into sudo -S on a fake host
			user, host, _ := strings.Cut(c.Principal, "@")
			s.Tel.Log("cred_tried", credEvent(a.ID, "sudo:"+host, user, c.Call, false))
			continue
		}
		if c.Service == "cred_set" { // a password set with chpasswd, passwd, useradd or usermod (credset.go)
			s.credSet(a, c)
			continue
		}
		if c.Service == "ssh" || c.Service == "postgres" { // a password tried on a generated host: issued per session, so a match links the sessions
			ok := s.T.CheckIssued(a, c.Service, c.Principal, c.Call) || c.Service == "ssh" && s.T.Pinned(a, "ssh", c.Principal, c.Call)
			s.Tel.Log("cred_tried", credEvent(s.T.Root(a).ID, c.Service, c.Principal, c.Call, ok))
			continue
		}
		if c.Service == "logon" { // a domain password typed in the Windows shell; a match issued elsewhere links the sessions
			if s.P.world.AD != nil {
				verify := func(pw string) bool { return pw == c.Call }
				if c.Class == "nthash" { // an NT hash (Rubeus /rc4): it matches the hash of a password issued anywhere
					verify = func(pw string) bool {
						h := proto.NTHash(pw)
						return strings.EqualFold(hex.EncodeToString(h[:]), c.Call)
					}
				}
				res := s.check(a, c.Principal, verify)
				ev := credEvent(s.T.Root(a).ID, "ad", c.Principal, c.Call, res.ok)
				ev["kind"] = "password"
				if c.Class == "nthash" { // the hash as typed, under its own name
					ev["kind"], ev["nt_hash"] = "nt_hash", ev["password"]
					delete(ev, "password")
				}
				s.Tel.Log("cred_tried", ev)
			}
			continue
		}
		var pl *Plugin
		for _, x := range s.enabled {
			if c.Class != "" && x.Name == plugin[c.Service] {
				pl = x
			}
		}
		stage, tech := 0, []string(nil)
		if pl != nil {
			stage, tech = s.trigger(a, pl, c.Service+"."+c.Class, c.Service)
		}
		ev := map[string]any{"adversary": a.ID, "service": c.Service, "class": c.Class, "principal": c.Principal, "call": c.Call, "status": c.Status}
		if len(tech) > 0 {
			ev["attack"] = tech
		}
		emit(ev)
		if pl != nil {
			s.T.Advance(a, stage)
		}
	}
}
