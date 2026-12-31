package world

import (
	"fmt"
	"strings"

	"labrea/internal/winshell"
)

// Generated domain controllers: the maze's top tier. Each runs a child domain of the persona's
// forest, named from the role's labels (payments.corp...), with its own SID, krbtgt and staff, and
// is administered by its maze account, a member of the child's Domain Admins. The domain's SID and
// staff follow from its label, so two DCs of one child domain agree; each lists itself as the DC.

// MazeDomain is the child domain a generated DC runs, nil for any other host. Passwords are issued per session.
func (w *World) MazeDomain(host string) *winshell.Domain {
	k, n, ok := w.mazeParse(host)
	if !ok || !k.dc {
		return nil
	}
	name := w.mazeNamed(k.prefix, n)
	labels := k.domains
	if len(labels) == 0 {
		labels = []string{"child"}
	}
	label := labels[w.mazeHash(name, "label")%uint64(len(labels))]
	f := w.newFake(label, "domain")
	nb := strings.ToUpper(label)
	if len(nb) > 15 {
		nb = nb[:15]
	}
	key := strings.ToLower(nb) + `\`
	d := &winshell.Domain{NetBIOS: nb, DNS: label + "." + strings.ToLower(w.AD.DNS), DCs: []string{name},
		SID: fmt.Sprintf("S-1-5-21-%d-%d-%d", 1000000000+f.r.Intn(1e9), 1000000000+f.r.Intn(1e9), 100000000+f.r.Intn(9e8))}
	add := func(u winshell.DomainUser) {
		if u.Password == "" {
			u.Password = "${issued:ad:" + key + strings.ToLower(u.Name) + "}"
		}
		d.Users = append(d.Users, u)
	}
	add(winshell.DomainUser{Name: "Administrator", RID: 500, Groups: []string{"Domain Admins", "Domain Users"}})
	add(winshell.DomainUser{Name: "Guest", RID: 501, Groups: []string{"Domain Guests"}, Disabled: true})
	add(winshell.DomainUser{Name: "krbtgt", RID: 502, Groups: []string{"Domain Users"}, Disabled: true})
	admin := *w.MazeAdmin(name) // the same account (and password) the crumbs that lead here name
	admin.RID, admin.Groups = 1103, []string{"Domain Admins", "Domain Users"}
	add(admin)
	rid, pools := 1104, w.mazeNamePools()
	login := strings.NewReplacer("'", "", "ś", "s", " ", "") // as an account name has it
	for i := 0; i < 2; i++ {
		fn, ln := f.pick(pools.first), f.pick(pools.last)
		add(winshell.DomainUser{Name: "adm." + login.Replace(strings.ToLower(fn[:1]+"."+ln)), RID: rid, Full: fn + " " + ln + " (admin)", Groups: []string{"Domain Admins", "Domain Users"}})
		rid++
	}
	for _, s := range []string{"sql", "backup", "reporting"} {
		u := winshell.DomainUser{Name: "svc_" + s + "_" + strings.ToLower(label), RID: rid, Full: strings.ToUpper(s[:1]) + s[1:] + " service", Groups: []string{"Domain Users"}}
		if s == "sql" {
			u.SPN = fmt.Sprintf("MSSQLSvc/%s-sql01.%s:1433", strings.ToLower(label), d.DNS) // Kerberoastable, as service accounts are
		}
		add(u)
		rid++
	}
	for i := 0; i < 8+f.r.Intn(8); i++ {
		fn, ln := f.pick(pools.first), f.pick(pools.last)
		add(winshell.DomainUser{Name: login.Replace(strings.ToLower(fn + "." + ln)), RID: rid, Full: fn + " " + ln, Groups: []string{"Domain Users"}})
		rid++
	}
	assignRIDs(d, nil)
	return d
}

// mazeAccount is how the crumbs that lead to host name its admin account: in the DC's child domain for a DC.
func (w *World) mazeAccount(host string, u *winshell.DomainUser) string {
	if d := w.MazeDomain(host); d != nil {
		return d.NetBIOS + `\` + u.Name
	}
	return w.AD.NetBIOS + `\` + u.Name
}

// mazeDNS is the DNS domain a generated host is in: its child domain for a DC, else the forest root's.
func (w *World) mazeDNS(host string) string {
	if d := w.MazeDomain(host); d != nil {
		return d.DNS
	}
	return strings.ToLower(w.AD.DNS)
}
