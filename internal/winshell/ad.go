package winshell

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"labrea/internal/proto"
	"labrea/internal/shell"
)

// Domain is the persona's Active Directory domain. Passwords and NT hashes are issued per session
// (${issued:ad:user}, ${issued:ntlm:user}), so a credential works only inside this session's domain.
type Domain struct {
	NetBIOS string       `yaml:"netbios" json:"netbios"`
	DNS     string       `yaml:"dns" json:"dns"`
	SID     string       `yaml:"sid" json:"sid"` // S-1-5-21-...
	DCs     []string     `yaml:"dcs" json:"dcs"`
	Users   []DomainUser `yaml:"users" json:"users"`
	CA      *CA          `yaml:"ca" json:"ca"`
	// Computers are the member servers this session can know of: the persona's and the maze's it has
	// been led to, since the maze has no end to list. DCs are not in it.
	Computers []string `yaml:"-" json:"computers,omitempty"`
	// RIDs are the RIDs of the computer accounts, by lower-case host name. The world gives them
	// (world.HostRID); LDAP, LSA and the shell read them, so a host has one SID on every path.
	RIDs map[string]int `yaml:"-" json:"rids,omitempty"`
	// GroupRIDs are the RIDs of the groups with no well-known RID, by lower-case name. The world
	// gives them too, past the RIDs of the users and the computers.
	GroupRIDs map[string]int `yaml:"-" json:"group_rids,omitempty"`
}

type DomainUser struct {
	Name     string   `yaml:"name" json:"name"` // sAMAccountName
	RID      int      `yaml:"rid" json:"rid"`
	Full     string   `yaml:"full" json:"full"`
	Groups   []string `yaml:"groups" json:"groups"`
	Password string   `yaml:"password" json:"password"`
	NTLM     string   `yaml:"ntlm" json:"ntlm"`
	SPN      string   `yaml:"spn" json:"spn"`
	// Delegate is msDS-AllowedToDelegateTo: the SPNs S4U2proxy may reach as anyone (constrained delegation).
	Delegate []string `yaml:"delegate_to" json:"delegate_to,omitempty"`
	Disabled bool     `yaml:"disabled" json:"disabled"`
	Local    bool     `yaml:"-" json:"local,omitempty"` // the host's own Administrator (RID 500), not a domain account
	// NoPreauth is DONT_REQ_PREAUTH: the KDC answers an AS-REQ without proof, so the reply is roastable.
	NoPreauth bool `yaml:"no_preauth" json:"no_preauth"`
	// Foreign marks a forest-root account known to a child domain through the trust: it logs on
	// there but is not one of the child's users, so the child's listings leave it out.
	Foreign bool `yaml:"-" json:"foreign,omitempty"`
}

type CA struct {
	Name      string     `yaml:"name" json:"name"` // e.g. BWPAY-CA
	Host      string     `yaml:"host" json:"host"`
	Templates []Template `yaml:"templates" json:"templates"`
}

type Template struct {
	Name       string   `yaml:"name" json:"name"`
	Enroll     []string `yaml:"enroll" json:"enroll"`           // groups allowed to enroll
	SupplyName bool     `yaml:"supply_name" json:"supply_name"` // ENROLLEE_SUPPLIES_SUBJECT: ESC1 when it also allows client auth
	ClientAuth bool     `yaml:"client_auth" json:"client_auth"`
}

// SavedCred is a credential Windows keeps for a user on a host (cmdkey, DPAPI).
type SavedCred struct {
	Target string `yaml:"target" json:"target"`
	User   string `yaml:"user" json:"user"` // domain user
}

// Session is what a session's logon on its web host holds between requests: mapped connections,
// imported Kerberos tickets and certificates it was issued.
type Session struct {
	Uses    map[string]string `json:"uses,omitempty"`    // lower-case host -> user the connection runs as
	Mapped  map[string]string `json:"mapped,omitempty"`  // \\host\share as typed -> drive letter ("T:") or ""
	Tickets []string          `json:"tickets,omitempty"` // users with a TGT in the logon session
	Service map[string]string `json:"service,omitempty"` // lower-case host -> user of a cifs/host service ticket in the session
	Since   map[string]int64  `json:"since,omitempty"`   // lower-case Tickets user or Service "user@host" -> the ticket's start time (Unix seconds)
	Kirbi   map[string]string `json:"kirbi,omitempty"`   // base64 ticket -> "user" (a TGT) or "user@host" (a service ticket)
	Certs   []string          `json:"certs,omitempty"`   // users a certificate was issued for
}

// View is the domain as one session sees it: sub fills each password's ${issued:...}, and an
// NT hash left empty is derived from the password, so a hash from one session fails in any other.
func (d *Domain) View(sub func(string) string) *Domain {
	c := *d
	c.Users, c.RIDs = slices.Clone(d.Users), maps.Clone(d.RIDs)
	for i := range c.Users {
		u := &c.Users[i]
		u.Password, u.NTLM = sub(u.Password), sub(u.NTLM)
		if u.NTLM == "" {
			u.NTLM = ntlmShape(u.Password)
		}
		u.Groups = slices.Clone(u.Groups)
	}
	return &c
}

func (s *Session) clone() *Session {
	if s == nil {
		return &Session{}
	}
	c := *s
	c.Uses = make(map[string]string, len(s.Uses))
	for k, v := range s.Uses {
		c.Uses[k] = v
	}
	c.Mapped = make(map[string]string, len(s.Mapped))
	for k, v := range s.Mapped {
		c.Mapped[k] = v
	}
	c.Kirbi, c.Service, c.Since = maps.Clone(s.Kirbi), maps.Clone(s.Service), maps.Clone(s.Since)
	c.Tickets, c.Certs = slices.Clone(s.Tickets), slices.Clone(s.Certs)
	return &c
}

// User is the domain account of that name, nil if there is none.
func (d *Domain) User(name string) *DomainUser { return d.user(name) }

// InGroup says whether u is a direct member of the group.
func (d *Domain) InGroup(u *DomainUser, group string) bool { return d.inGroup(u, group) }

func (d *Domain) user(name string) *DomainUser {
	name = d.bare(name)
	for i := range d.Users {
		if strings.EqualFold(d.Users[i].Name, name) {
			return &d.Users[i]
		}
	}
	return nil
}

// bare strips DOMAIN\ and @domain from an account name.
func (d *Domain) bare(name string) string {
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	return name
}

func (d *Domain) qualified(u *DomainUser) string { return d.NetBIOS + `\` + u.Name }

func (d *Domain) inGroup(u *DomainUser, g string) bool {
	return slices.ContainsFunc(u.Groups, func(x string) bool { return strings.EqualFold(x, g) })
}

// tried reports a password typed for a domain account, so the core can log it and, if another
// session was issued it, link the two (the sandbox only knows this session's passwords).
func (r *run) tried(user, pw string) {
	if user != "" && pw != "" {
		r.out.Cloud = append(r.out.Cloud, shell.Cloud{Service: "logon", Principal: user, Call: pw})
	}
}

// adClass records a domain action for the active-directory plug-in's stage map: discover, dump
// (credentials read from LSASS, the SAM or LSA secrets), vault (the Credential Manager's), roast
// (Kerberoasting), lateral, or the domain's own: deep (a Domain Admin on a DC), asrep, golden, s4u,
// cert, ntds and dcsync. Those make the shell's class lateral, the others discover.
func (r *run) adClass(class, call string) {
	r.out.Cloud = append(r.out.Cloud, shell.Cloud{Service: "ad", Class: class, Principal: r.h.identity().Name, Call: call})
	switch class {
	case "discover", "dump", "vault", "roast":
		r.class("discover")
	default:
		r.class("lateral")
	}
}

func (r *run) sess() *Session {
	if r.h.Sess == nil {
		r.h.Sess = &Session{}
	}
	if r.out.Session == nil {
		r.out.Session = r.h.Sess.clone()
		r.h.Sess = r.out.Session
	}
	return r.h.Sess
}

// remoteHost finds a world Windows host by name or address; ok is false if the name is unknown.
func (r *run) remoteHost(name string) (*Host, bool) {
	n := strings.ToLower(strings.TrimSuffix(strings.ToLower(name), "."+strings.ToLower(r.h.DNSDomain)))
	for k, h := range r.h.Remotes {
		if k == n || h.Addr == name || h.DNSDomain != "" && strings.EqualFold(name, k+"."+h.DNSDomain) {
			if !slices.Contains(r.out.Reached, k) {
				r.out.Reached = append(r.out.Reached, k)
			}
			return h, true
		}
	}
	return nil, false
}

// admin reports whether the domain user is a local administrator of h.
// LocalAdmin is the host's built-in Administrator as a listener logon presents it.
func LocalAdmin() *DomainUser { return &DomainUser{Name: "Administrator", RID: 500, Local: true} }

// Logon is the name Host.Share takes for u: `.\Administrator` for the local account.
func (u *DomainUser) Logon() string {
	if u.Local {
		return `.\` + u.Name
	}
	return u.Name
}

func (r *run) admin(h *Host, u *DomainUser) bool {
	if u.Local {
		return true
	}
	d := r.h.Dom
	for _, a := range h.Admins {
		if strings.EqualFold(a, d.qualified(u)) {
			return true
		}
		if g, ok := strings.CutPrefix(strings.ToUpper(a), strings.ToUpper(d.NetBIOS)+`\`); ok && d.inGroup(u, g) {
			return true
		}
	}
	return false
}

// remoteUser is who a connection to host runs as: a mapped connection, else the most powerful
// ticket in the logon session. nil means the machine account, which no share admits.
func (r *run) remoteUser(h *Host) *DomainUser {
	d := r.h.Dom
	if d == nil {
		return nil
	}
	s := r.h.Sess
	if s == nil {
		return nil
	}
	if u, ok := s.Uses[strings.ToLower(h.Hostname)]; ok {
		return d.user(u)
	}
	if u, ok := s.Service[strings.ToLower(h.Hostname)]; ok {
		return d.user(u)
	}
	var best *DomainUser
	for _, t := range s.Tickets {
		if u := d.user(t); u != nil && (best == nil || r.admin(h, u)) {
			best = u
		}
	}
	return best
}

// as returns a view of h as the domain user logged on over the network.
func (r *run) as(h *Host, u *DomainUser) *Host {
	v := h.Clone()
	d := r.h.Dom
	groups := []string{"Everyone", `BUILTIN\Users`, `NT AUTHORITY\NETWORK`, `NT AUTHORITY\Authenticated Users`}
	for _, g := range u.Groups {
		groups = append(groups, d.NetBIOS+`\`+g)
	}
	if u.Local {
		groups = nil
	}
	privs := []string{"SeChangeNotifyPrivilege Enabled", "SeIncreaseWorkingSetPrivilege Disabled"}
	if r.admin(h, u) {
		groups = append(groups, `BUILTIN\Administrators`)
		privs = append(privs, "SeDebugPrivilege Enabled", "SeBackupPrivilege Enabled", "SeRestorePrivilege Enabled", "SeImpersonatePrivilege Enabled", "SeTakeOwnershipPrivilege Enabled")
		v.Writable, v.Private = []string{`C:\`}, nil
	}
	id := User{Name: strings.ToLower(d.NetBIOS + `\` + u.Name), SID: fmt.Sprintf("%s-%d", d.SID, u.RID), Groups: groups, Privs: privs}
	if u.Local {
		id.Name, id.SID = strings.ToLower(h.Hostname+`\`+u.Name), h.MachineSID()+"-500"
		id.Groups = []string{"Everyone", `BUILTIN\Administrators`, `BUILTIN\Users`, `NT AUTHORITY\NETWORK`, `NT AUTHORITY\Authenticated Users`, `NT AUTHORITY\Local account`}
	}
	if cd := h.Dom; cd != nil && !strings.EqualFold(cd.NetBIOS, d.NetBIOS) && !u.Local {
		// A child domain's DC (the maze's): it answers from its own domain, where the forest root's
		// maze accounts are known too (the trust), and an account of its own logs on as itself.
		m := *cd
		m.Users = slices.Clone(cd.Users)
		for _, pu := range d.Users {
			if pu.RID >= 20000 && m.user(pu.Name) == nil {
				pu.Foreign = true
				m.Users = append(m.Users, pu)
			}
		}
		d = &m
		if cu := d.user(u.Name); cu != nil && cu.RID < 20000 {
			id.Name, id.SID = strings.ToLower(d.NetBIOS+`\`+cu.Name), fmt.Sprintf("%s-%d", d.SID, cu.RID)
			id.Groups = id.Groups[:4]
			for _, g := range cu.Groups {
				id.Groups = append(id.Groups, d.NetBIOS+`\`+g)
			}
			if r.admin(h, u) {
				id.Groups = append(id.Groups, `BUILTIN\Administrators`)
			}
		}
	}
	v.Users = append([]User{id}, v.Users...)
	v.User, v.Dom, v.Remotes, v.Sess, v.Quota, v.Egress = id.Name, d, r.h.Remotes, r.h.Sess, r.h.Quota, r.h.Egress
	v.Cwd = `C:\Users\` + u.Name + `\Documents`
	if _, _, ok := v.find(strings.ToLower(v.Cwd)); !ok {
		v.Cwd = `C:\Windows\system32`
	}
	return v
}

// keep records a remote host's writes for the caller and its quota use.
func (r *run) keep(v *Host) {
	if len(v.Changes) == 0 {
		return
	}
	if r.out.Remote == nil {
		r.out.Remote = map[string]map[string]shell.Change{}
	}
	key := strings.ToLower(v.Hostname)
	if r.out.Remote[key] == nil {
		r.out.Remote[key] = map[string]shell.Change{}
	}
	for p, c := range v.Changes {
		r.out.Remote[key][p] = c
	}
	r.h.Quota = v.Quota
	v.Changes = nil
	// later commands in this run see the write
	if orig, ok := r.h.Remotes[key]; ok {
		orig.Apply(r.out.Remote[key])
	}
}

// unc splits \\host\share\rest; share is upper-cased.
func unc(p string) (host, share, rest string, ok bool) {
	p = strings.ReplaceAll(strings.Trim(p, `"`), "/", `\`)
	if !strings.HasPrefix(p, `\\`) {
		return "", "", "", false
	}
	parts := strings.SplitN(p[2:], `\`, 3)
	host = parts[0]
	if len(parts) > 1 {
		share = strings.ToUpper(parts[1])
	}
	if len(parts) > 2 {
		rest = parts[2]
	}
	return host, share, rest, host != ""
}

// shareRoot maps a share on h to its local folder; "" if h has no such share.
func shareRoot(h *Host, share string) string {
	switch strings.ToUpper(share) {
	case "C$":
		return `C:\`
	case "ADMIN$":
		return `C:\Windows`
	}
	for name, p := range h.Shares {
		if strings.EqualFold(name, share) {
			return p
		}
	}
	return ""
}

// openUNC resolves a UNC path to the remote host as this session reaches it, and the local path.
// errNum is a net-style system error number, 0 when it worked.
func (r *run) openUNC(p string) (v *Host, local string, errNum int) {
	host, share, rest, _ := unc(p)
	h, ok := r.remoteHost(host)
	if !ok {
		r.out.Targets = append(r.out.Targets, host+":445")
		return nil, "", 53
	}
	root := shareRoot(h, share)
	if root == "" {
		return nil, "", 67
	}
	u := r.remoteUser(h)
	if e := r.shareAccess(h, u, share); e != 0 {
		return nil, "", e
	}
	local = strings.TrimSuffix(root, `\`)
	if rest != "" {
		local += `\` + rest
	}
	if len(local) == 2 {
		local += `\`
	}
	v = r.as(h, u)
	if r.isDC(h) && r.admin(h, u) {
		r.adClass("deep", `\\`+host+`\`+share)
	} else {
		r.adClass("lateral", `\\`+host+`\`+share)
	}
	return v, local, 0
}

// shareAccess is 0 if u may open share on h, else 5 (access denied).
func (r *run) shareAccess(h *Host, u *DomainUser, share string) int {
	if u == nil {
		return 5
	}
	share = strings.ToUpper(share)
	if r.admin(h, u) {
		return 0
	}
	if share == "C$" || share == "ADMIN$" || !slices.ContainsFunc(h.ShareUsers[share], func(g string) bool { return r.h.Dom.inGroup(u, g) }) {
		return 5
	}
	return 0
}

// Share opens a share of h, a view with its domain, as the domain user logs on over SMB: a view
// of h as that user, the share's local folder, and whether the user is a local administrator.
// errNum is 67 when h has no such share and 5 when the user may not open it.
func (h *Host) Share(share, user string) (v *Host, root string, admin bool, errNum int) {
	if h.Dom == nil {
		return nil, "", false, 5
	}
	r := &run{h: h, out: &Out{}}
	if root = shareRoot(h, share); root == "" {
		return nil, "", false, 67
	}
	u := h.Dom.user(user)
	if strings.EqualFold(user, `.\Administrator`) {
		u = LocalAdmin()
	}
	if e := r.shareAccess(h, u, share); e != 0 {
		return nil, "", false, e
	}
	if len(root) == 2 {
		root += `\`
	}
	return r.as(h, u), root, r.admin(h, u), 0
}

// System is a view of h as NT AUTHORITY\SYSTEM, the identity services run as.
func (h *Host) System() *Host {
	v := h.Clone()
	id := User{Name: `nt authority\system`, SID: "S-1-5-18", Groups: []string{`BUILTIN\Administrators`, "Everyone", `NT AUTHORITY\Authenticated Users`},
		Privs: []string{"SeTcbPrivilege Enabled", "SeDebugPrivilege Enabled", "SeImpersonatePrivilege Enabled", "SeBackupPrivilege Enabled", "SeRestorePrivilege Enabled"}}
	v.Users = append([]User{id}, v.Users...)
	v.User, v.Writable, v.Private, v.Cwd = id.Name, []string{`C:\`}, nil, `C:\Windows\system32`
	return v
}

// Entry is a file or folder as a network client sees it.
type Entry struct {
	Path   string // stored spelling
	Dir    bool
	Size   int64
	MTime  time.Time
	Denied bool // the viewing identity may not read it
}

// Lookup finds the absolute path p; ok is false if it does not exist.
func (h *Host) Lookup(p string) (e Entry, ok bool) {
	canon, dir, ok := h.find(p)
	if !ok {
		return Entry{}, false
	}
	return Entry{Path: canon, Dir: dir, Size: h.size(canon), MTime: h.mtime(canon), Denied: !h.canRead(canon)}, true
}

// List is the folder d's children in name order.
func (h *Host) List(d string) []Entry {
	var out []Entry
	for _, p := range (&run{h: h}).children(d) {
		e, _ := h.Lookup(p)
		out = append(out, e)
	}
	return out
}

// CanWrite reports whether the viewing identity may write the absolute path p.
func (h *Host) CanWrite(p string) bool { return h.canWrite(p) }

func (r *run) isDC(h *Host) bool {
	return slices.ContainsFunc(r.h.Dom.DCs, func(x string) bool { return strings.EqualFold(x, h.Hostname) })
}

// isDC reports whether the host of that name is one of the domain's DCs.
func (d *Domain) isDC(name string) bool {
	return slices.ContainsFunc(d.DCs, func(x string) bool { return strings.EqualFold(x, name) })
}

// DomainDN is a DNS domain's naming context: DC=corp,DC=example.
func DomainDN(dns string) string { return "DC=" + strings.Join(strings.Split(dns, "."), ",DC=") }

// DSADN is a DC's NTDS Settings object, whose GUID names the DC in _msdcs.
func DSADN(dc, dns string) string {
	return "CN=NTDS Settings,CN=" + strings.ToUpper(dc) + ",CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + DomainDN(dns)
}

// GUIDBytes is the objectGUID of the directory object dn as the directory stores it: a version-4
// GUID (UuidCreate's), Data1-3 little-endian.
func GUIDBytes(dn string) [16]byte {
	h := sha256.Sum256([]byte(strings.ToLower(dn)))
	g := [16]byte(h[:16])
	g[7] = g[7]&0x0f | 0x40 // Data3's version nibble
	g[8] = g[8]&0x3f | 0x80 // the variant
	return g
}

// ADGUID is the objectGUID of the directory object dn, as the LDAP listener gives it, in text form.
func ADGUID(dn string) string {
	g := GUIDBytes(dn)
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(g[0:]), binary.LittleEndian.Uint16(g[4:]), binary.LittleEndian.Uint16(g[6:]), g[8:10], g[10:16])
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

var netErrors = map[int]string{5: errDenied, 53: "The network path was not found.", 67: "The network name cannot be found.",
	6118: "The list of servers for this workgroup is not currently available",
	1326: "The user name or password is incorrect.", 1311: "We can't sign you in with this credential because your domain isn't available. Make sure your device is connected to your organization's network and try again. If you previously signed in on this device with another credential, you can sign in with that credential."}

// onRemote runs a builtin whose path arguments are on one other host, as the session reaches it.
// handled is false when no argument is a UNC path.
func (r *run) onRemote(c *call, fn func(rr *run, c *call) int) (code int, handled bool) {
	return r.onRemoteMode(c, fn, false)
}

// onRemoteMode is onRemote; with cwd, a mapped working directory becomes the other host's working
// directory instead of being joined to each argument, as programs take patterns and switches too.
func (r *run) onRemoteMode(c *call, fn func(rr *run, c *call) int, cwd bool) (code int, handled bool) {
	var host, uncRoot, localRoot, letter string
	var v *Host
	args := slices.Clone(c.args)
	cwdAt := -1
	if cwd && r.mapped(r.h.Cwd) != "" {
		args, cwdAt = append(args, r.h.Cwd), len(args)
	}
	if !cwd && r.mapped(r.h.Cwd) != "" { // the working directory is on a mapped share: relative paths are too
		paths := 0
		for i, a := range args {
			if !strings.HasPrefix(a, "/") {
				args[i], paths = r.h.abs(a), paths+1
			}
		}
		if paths == 0 && c.name == "dir" {
			args = append(args, r.h.Cwd)
		}
	}
	for i := range args {
		if l := r.mapped(args[i]); l != "" {
			letter = l
		}
		args[i] = r.self(r.drive(args[i]))
	}
	for i, a := range args {
		h, share, _, ok := unc(a)
		if !ok {
			continue
		}
		if v == nil {
			var local string
			var e int
			if v, local, e = r.openUNC(a); e != 0 {
				c.errorf("%s\n", netErrors[e])
				return 1, true
			}
			host = h
			uncRoot, localRoot = `\\`+h+`\`+share, strings.TrimSuffix(shareRoot(v, share), `\`)
			_ = local
		} else if !strings.EqualFold(h, host) {
			return 0, false
		}
		args[i] = localRoot + strings.ReplaceAll(strings.Trim(a, `"`), "/", `\`)[len(uncRoot):]
		if len(args[i]) == 2 {
			args[i] += `\`
		}
	}
	if v == nil {
		return 0, false
	}
	rr := &run{h: v, tools: r.tools, out: r.out, depth: r.depth + 1, start: r.start}
	if cwdAt >= 0 { // the other host's working directory for the call, then back
		defer func(old string) { v.Cwd = old }(v.Cwd)
		v.Cwd, args = args[cwdAt], args[:cwdAt]
	}
	raw := c.raw
	if cwd { // programs read their command line: the translated paths go there too
		for i, a := range c.args {
			if args[i] != a {
				raw = strings.Replace(raw, a, args[i], 1)
			}
		}
	}
	sub := &call{name: c.name, args: args, raw: raw, stdin: c.stdin}
	code = fn(rr, sub)
	shown, vol := uncRoot, uncRoot // paths reached through a drive letter are shown with it
	if letter != "" {
		shown, vol = letter, letter[:1]
	}
	fix := func(s string) string {
		s = strings.ReplaceAll(s, " Volume in drive C has no label.", " Volume in drive "+vol+" has no label.")
		return strings.ReplaceAll(s, localRoot+`\`, shown+`\`)
	}
	c.out.WriteString(fix(sub.out.String()))
	c.err.WriteString(fix(sub.err.String()))
	r.keep(v)
	return code, true
}

// ---- programs ----

func (r *run) netUseDomain(c *call, unc0 string) int {
	d := r.h.Dom
	host, share, _, _ := unc(unc0)
	h, ok := r.remoteHost(host)
	if !ok || d == nil {
		return -1 // the caller answers as for an unknown host
	}
	var u *DomainUser
	user := flagValue(c.args, "/user")
	if user != "" {
		pw := ""
		for _, a := range plain(c.args[1:]) {
			if !strings.HasPrefix(a, `\\`) && !strings.HasSuffix(a, ":") {
				pw = a
			}
		}
		r.tried(user, pw)
		u = d.user(user)
		if u == nil || u.Disabled || pw == "" || pw != u.Password {
			c.errorf("System error 1326 has occurred.\n\n%s\n\n", netErrors[1326])
			return 2
		}
	} else if u = r.remoteUser(h); u == nil {
		c.errorf("System error 5 has occurred.\n\n%s\n\n", errDenied)
		return 2
	}
	if prev, ok := r.sess().Uses[strings.ToLower(h.Hostname)]; ok && user != "" && !strings.EqualFold(prev, u.Name) {
		c.errorf("System error 1219 has occurred.\n\nMultiple connections to a server or shared resource by the same user, using more than one user name, are not allowed. Disconnect all previous connections to the server or shared resource and try again.\n\n")
		return 2
	}
	if shareRoot(h, share) == "" && share != "IPC$" {
		c.errorf("System error 67 has occurred.\n\n%s\n\n", netErrors[67])
		return 2
	}
	if (share == "C$" || share == "ADMIN$") && !r.admin(h, u) {
		c.errorf("System error 5 has occurred.\n\n%s\n\n", errDenied)
		return 2
	}
	r.sess().Uses[strings.ToLower(h.Hostname)] = u.Name
	letter := ""
	for _, a := range plain(c.args[1:]) {
		if len(a) == 2 && a[1] == ':' {
			letter = strings.ToUpper(a)
		}
	}
	root := `\\` + host + `\` + share
	if p := strings.TrimRight(strings.ReplaceAll(strings.Trim(unc0, `"`), "/", `\`), `\`); strings.Count(p, `\`) == 3 {
		root = p // net use lists the share as typed
	}
	if r.sess().Mapped == nil {
		r.sess().Mapped = map[string]string{}
	}
	for k, v := range r.sess().Mapped {
		if letter != "" && v == letter {
			c.errorf("System error 85 has occurred.\n\nThe local device name is already in use.\n\n")
			return 2
		}
		if strings.EqualFold(k, root) {
			delete(r.sess().Mapped, k)
		}
	}
	r.sess().Mapped[root] = letter
	class := "lateral"
	if r.isDC(h) && r.admin(h, u) {
		class = "deep"
	}
	r.adClass(class, "net use "+unc0+" as "+d.qualified(u))
	c.printf("The command completed successfully.\n\n")
	return 0
}

func flagValue(args []string, f string) string {
	for i, a := range args {
		if strings.HasPrefix(strings.ToLower(a), f+":") {
			return a[len(f)+1:]
		}
		if strings.EqualFold(a, f) && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// netDomain answers net user/group /domain from the directory; the machine account may read it.
func (r *run) netDomain(c *call, sub string) int {
	d := r.h.Dom
	r.adClass("discover", "net "+sub+" /domain")
	c.printf("The request will be processed at a domain controller for domain %s.\n\n", d.DNS)
	args := plain(c.args[1:])
	dc := firstOr(d.DCs, "dc")
	switch {
	case (sub == "user" || sub == "users") && len(args) == 0:
		c.printf("\nUser accounts for \\\\%s.%s\n\n%s\n", dc, d.DNS, strings.Repeat("-", 79))
		names := []string{"Administrator", "Guest", "krbtgt"}
		for _, u := range d.Users {
			if !u.Foreign && !slices.Contains(names, u.Name) {
				names = append(names, u.Name)
			}
		}
		for i, n := range names {
			c.printf("%-25s", n)
			if i%3 == 2 || i == len(names)-1 {
				c.printf("\n")
			}
		}
	case sub == "user" || sub == "users":
		u := d.user(args[0])
		if u == nil {
			c.errorf("The user name could not be found.\n\nMore help is available by typing NET HELPMSG 2221.\n\n")
			return 2
		}
		active := "Yes"
		if u.Disabled {
			active = "No"
		}
		c.printf("User name                    %s\nFull Name                    %s\nComment\nAccount active               %s\nAccount expires              Never\n\nPassword last set            %s\nPassword expires             Never\n\nLocal Group Memberships\nGlobal Group memberships     ", u.Name, u.Full, active, r.h.mtime(`C:\Users\`+u.Name).Format("1/2/2006 3:04:05 PM"))
		for i, g := range u.Groups {
			if i > 0 && i%2 == 0 {
				c.printf("\n                             ")
			}
			c.printf("*%-20s ", g)
		}
		c.printf("\n")
	case len(args) == 0:
		c.printf("\nGroup Accounts for \\\\%s.%s\n\n%s\n", dc, d.DNS, strings.Repeat("-", 79))
		seen := map[string]bool{}
		for _, g := range []string{"Domain Admins", "Domain Users", "Domain Computers", "Domain Controllers", "Enterprise Admins", "Schema Admins", "Group Policy Creator Owners", "Protected Users"} {
			seen[g] = true
			c.printf("*%s\n", g)
		}
		for _, u := range d.Users {
			for _, g := range u.Groups {
				if !u.Foreign && !seen[g] {
					seen[g] = true
					c.printf("*%s\n", g)
				}
			}
		}
	default:
		g := strings.Join(args, " ")
		c.printf("Group name     %s\nComment        \n\nMembers\n\n%s\n", g, strings.Repeat("-", 79))
		var names []string
		for _, u := range d.Users {
			if !u.Foreign && d.inGroup(&u, g) {
				names = append(names, u.Name)
			}
		}
		switch {
		case strings.EqualFold(g, "Domain Computers"):
			for _, n := range d.Computers {
				names = append(names, strings.ToUpper(n)+"$")
			}
		case strings.EqualFold(g, "Domain Controllers"):
			for _, n := range d.DCs {
				names = append(names, strings.ToUpper(n)+"$")
			}
		}
		slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		for i, n := range names {
			c.printf("%-25s", n)
			if i%3 == 2 || i == len(names)-1 {
				c.printf("\n")
			}
		}
	}
	c.printf("The command completed successfully.\n\n")
	return 0
}

func (r *run) netView(c *call) int {
	args := plain(c.args[1:])
	if len(args) == 0 || !strings.HasPrefix(args[0], `\\`) {
		// browse lists come from the Computer Browser service, which Server 2019 no longer runs
		r.adClass("discover", "net view")
		c.errorf("System error 6118 has occurred.\n\n%s\n\n", netErrors[6118])
		return 2
	}
	host, _, _, _ := unc(args[0])
	h, ok := r.remoteHost(host)
	if !ok {
		c.errorf("System error 53 has occurred.\n\n%s\n\n", netErrors[53])
		return 2
	}
	r.adClass("discover", "net view "+args[0])
	c.printf("Shared resources at %s\n\n\n\nShare name  Type  Used as  Comment\n\n%s\n", args[0], strings.Repeat("-", 79))
	all := hasFlag(c.args, "/all")
	names := []string{}
	for n := range h.Shares {
		if all || !strings.HasSuffix(n, "$") { // hidden shares only with /all
			names = append(names, n)
		}
	}
	if all {
		names = append(names, "ADMIN$", "C$", "IPC$")
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	remark := map[string]string{"ADMIN$": "Remote Admin", "C$": "Default share", "IPC$": "Remote IPC"}
	for _, n := range names {
		typ := "Disk"
		if n == "IPC$" {
			typ = "IPC"
		}
		c.printf("%-12s%-6s%-9s%s\n", n, typ, "", remark[n])
	}
	c.printf("The command completed successfully.\n\n")
	return 0
}

// winrs runs a command line on another host over WinRM as the given or the session's user.
func (r *run) winrs(c *call) int {
	var target, user, pw string
	var rest []string
	for i, a := range c.args {
		la := strings.ToLower(a)
		switch {
		case strings.HasPrefix(la, "-r:") || strings.HasPrefix(la, "/r:") || strings.HasPrefix(la, "-remote:"):
			target = a[strings.Index(a, ":")+1:]
		case strings.HasPrefix(la, "-u:") || strings.HasPrefix(la, "/u:") || strings.HasPrefix(la, "-username:"):
			user = a[strings.Index(a, ":")+1:]
		case strings.HasPrefix(la, "-p:") || strings.HasPrefix(la, "/p:") || strings.HasPrefix(la, "-password:"):
			pw = a[strings.Index(a, ":")+1:]
		case strings.HasPrefix(la, "-") || strings.HasPrefix(la, "/"):
		default:
			rest = c.args[i:]
		}
		if rest != nil {
			break
		}
	}
	if target == "" || len(rest) == 0 {
		c.errorf("Winrs error:The syntax of this command is incorrect.\n")
		return 1
	}
	target = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(target, "http://"), "https://"), `\\`)
	target, _, _ = strings.Cut(target, ":")
	h, ok := r.remoteHost(target)
	r.out.Targets = append(r.out.Targets, target+":5985")
	if !ok || r.h.Dom == nil {
		c.errorf("Winrs error:WinRM cannot complete the operation. Verify that the specified computer name is valid, that the computer is accessible over the network, and that a firewall exception for the WinRM service is enabled and allows access from this computer. By default, the WinRM firewall exception for public profiles limits access to remote computers within the same local subnet. \n")
		return 1
	}
	var u *DomainUser
	if user != "" {
		r.tried(user, pw)
		if u = r.h.Dom.user(user); u == nil || pw == "" || pw != u.Password {
			c.errorf("Winrs error:Access is denied. \n")
			return 5
		}
	} else if u = r.remoteUser(h); u == nil {
		c.errorf("Winrs error:Access is denied. \n")
		return 5
	}
	if !r.admin(h, u) {
		c.errorf("Winrs error:Access is denied. \n")
		return 5
	}
	class := "lateral"
	if r.isDC(h) {
		class = "deep"
	}
	r.adClass(class, "winrs -r:"+target+" as "+r.h.Dom.qualified(u))
	v := r.as(h, u)
	// the remote command as typed, from its first word: found by position, since the options before
	// it (a host, a generated password) may contain that word
	line := strings.Join(rest, " ")
	if items, ok := parse(c.raw); ok && len(items) == 1 && len(items[0].pipe) == 1 && len(items[0].pipe[0].spans) == len(c.args) {
		line = c.raw[items[0].pipe[0].spans[len(c.args)-len(rest)][0]:]
	} else if i := strings.Index(strings.ToLower(c.raw), strings.ToLower(rest[0])); i >= 0 {
		line = c.raw[i:]
	}
	rr := &run{h: v, tools: r.tools, out: r.out, depth: r.depth + 1, start: r.start}
	o, e := rr.line(line, c.stdin)
	r.keep(v)
	c.out.WriteString(o)
	c.err.WriteString(e)
	return rr.last
}

func (r *run) nltest(c *call) int {
	d := r.h.Dom
	if d == nil {
		return r.uncoveredInto(c, "nltest "+c.raw)
	}
	r.adClass("discover", "nltest "+c.raw)
	switch {
	case hasFlag(c.args, "/dclist"):
		c.printf("Get list of DCs in domain '%s' from '\\\\%s'.\n", d.NetBIOS, firstOr(d.DCs, ""))
		for i, dc := range d.DCs {
			pdc := ""
			if i == 0 {
				pdc = " [PDC]  [DS]"
			}
			c.printf("    %s.%s%s Site: Default-First-Site-Name\n", strings.ToLower(dc), d.DNS, pdc)
		}
	case hasFlag(c.args, "/dsgetdc"):
		dc := firstOr(d.DCs, "")
		addr, _ := r.h.peer(dc)
		c.printf("           DC: \\\\%s.%s\n      Address: \\\\%s\n     Dom Guid: %s\n     Dom Name: %s\n  Forest Name: %s\n Dc Site Name: Default-First-Site-Name\nOur Site Name: Default-First-Site-Name\n        Flags: PDC GC DS LDAP KDC TIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS DS_8 DS_9 DS_10\n",
			strings.ToUpper(dc), d.DNS, addr, strings.ToUpper(ADGUID(DomainDN(d.DNS))), d.DNS, d.DNS)
	case hasFlag(c.args, "/domain_trusts"):
		c.printf("List of domain trusts:\n    0: %s %s (NT 5) (Forest Tree Root) (Primary Domain) (Native)\n", d.NetBIOS, d.DNS)
	default:
		return r.uncoveredInto(c, "nltest "+c.raw)
	}
	c.printf("The command completed successfully\n")
	return 0
}

func (r *run) ntdsutil(c *call) int {
	if r.h.Dom == nil || !r.isDC(r.h) {
		return r.uncoveredInto(c, "ntdsutil "+c.raw)
	}
	words := fields(c.raw)
	low := strings.ToLower(c.raw)
	c.printf("C:\\Windows\\system32\\ntdsutil.exe: ")
	if !strings.Contains(low, "ifm") || !strings.Contains(low, "create") {
		return r.uncoveredInto(c, "ntdsutil "+c.raw)
	}
	if !strings.Contains(strings.ToLower(r.h.identity().Name), `\`) || !slices.Contains(r.h.identity().Groups, `BUILTIN\Administrators`) {
		c.printf("ac i ntds\nActive instance set to \"ntds\".\nifm: create full\nerror 0x5(Access is denied.)\n")
		return 1
	}
	dest := ""
	for i, w := range words {
		if strings.EqualFold(w, "full") && i+1 < len(words) {
			dest = strings.Trim(words[i+1], `"`)
		}
		if strings.HasPrefix(strings.ToLower(w), "create full ") {
			dest = strings.TrimSpace(w[len("create full "):])
		}
	}
	if dest == "" {
		c.printf("ifm: create full\nerror 0x57(The parameter is incorrect.)\n")
		return 1
	}
	dest = r.h.abs(dest)
	r.h.mkdir(dest)
	for _, d := range []string{`\Active Directory`, `\registry`} {
		r.h.mkdir(dest + d)
	}
	r.h.write(dest+`\Active Directory\ntds.dit`, "", shell.Change{Size: 41943040})
	r.h.write(dest+`\Active Directory\ntds.jfm`, "", shell.Change{Size: 16384})
	r.h.write(dest+`\registry\SYSTEM`, "", shell.Change{Size: 17039360})
	r.h.write(dest+`\registry\SECURITY`, "", shell.Change{Size: 65536})
	r.adClass("ntds", "ntdsutil ifm create full "+dest)
	r.out.Sleep += 25
	c.printf("ac i ntds\nActive instance set to \"ntds\".\nC:\\Windows\\system32\\ntdsutil.exe: ifm\nifm: create full %s\nCreating snapshot...\nSnapshot set {%s} generated successfully.\nSnapshot {%s} mounted as C:\\$SNAP_%s_VOLUMEC$\\\nSnapshot {%s} is already mounted.\nInitiating DEFRAGMENTATION mode...\n     Source Database: C:\\$SNAP_%s_VOLUMEC$\\Windows\\NTDS\\ntds.dit\n     Target Database: %s\\Active Directory\\ntds.dit\n\n                  Defragmentation  Status (omplete)\n\n          0    10   20   30   40   50   60   70   80   90  100\n          |----|----|----|----|----|----|----|----|----|----|\n          ...................................................\n\nCopying registry files...\nCopying %s\\registry\\SYSTEM\nCopying %s\\registry\\SECURITY\nSnapshot {%s} unmounted.\nIFM media created successfully in %s\nifm: q\nC:\\Windows\\system32\\ntdsutil.exe: q\n",
		dest, guidOf("set"+dest), guidOf("snap"+dest), r.h.serialStamp(), guidOf("snap"+dest), r.h.serialStamp(), dest, dest, dest, guidOf("snap"+dest), dest)
	return 0
}

func guidOf(s string) string {
	h := fnv64(s)
	h2 := fnv64(s + "#")
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", h>>32, h>>16&0xffff, h&0xffff, h2>>48, h2&0xffffffffffff)
}

func (h *Host) serialStamp() string { return h.mtime(`C:\Windows`).Format("200601021504") }

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// ---- tool engines: what a profile with engine: set runs, after its banner ----

// engine answers an AD tool's arguments; ok is false for an argument it leaves to the profile.
func (r *run) engine(name, arg string, c *call, args []string) (code int, ok bool) {
	if r.h.Dom == nil {
		return 0, false
	}
	switch name {
	case "mimikatz":
		return r.mimikatz(arg, c, args)
	case "rubeus":
		return r.rubeus(c, args)
	case "certify":
		return r.certify(c, args)
	}
	return 0, false
}

func (r *run) elevated() bool {
	return slices.Contains(r.h.identity().Groups, `BUILTIN\Administrators`)
}

func optVal(args []string, name string) string {
	p := "/" + name + ":"
	for _, a := range args {
		if len(a) >= len(p) && strings.EqualFold(a[:len(p)], p) { // ToLower would change invalid UTF-8's length
			return a[len(p):]
		}
	}
	return ""
}

func (r *run) mimikatz(arg string, c *call, all []string) (int, bool) {
	d := r.h.Dom
	l := strings.ToLower(arg)
	opts := fields(arg)
	switch {
	case l == "privilege::debug" && r.elevated():
		c.printf("mimikatz(commandline) # privilege::debug\nPrivilege '20' OK\n")
		return 0, true
	case strings.HasPrefix(l, "sekurlsa::logonpasswords") && r.elevated():
		r.adClass("dump", "sekurlsa::logonpasswords on "+r.h.Hostname)
		c.printf("mimikatz(commandline) # sekurlsa::logonpasswords\n")
		for i, name := range r.h.Logons {
			u := d.user(name)
			if u == nil {
				continue
			}
			c.printf("\nAuthentication Id : 0 ; %d (00000000:%08x)\nSession           : Interactive from %d\nUser Name         : %s\nDomain            : %s\nLogon Server      : %s\nLogon Time        : %s\nSID               : %s-%d\n\tmsv :\t\n\t [00000003] Primary\n\t * Username : %s\n\t * Domain   : %s\n\t * NTLM     : %s\n\t * SHA1     : %s\n\twdigest :\t\n\t * Username : %s\n\t * Domain   : %s\n\t * Password : (null)\n\tkerberos :\t\n\t * Username : %s\n\t * Domain   : %s\n\t * Password : (null)\n",
				400000+i*7919, 400000+i*7919, i+1, u.Name, d.NetBIOS, strings.ToUpper(firstOr(d.DCs, "")), r.h.boot().Add(37*60e9).Format("1/2/2006 3:04:05 PM"), d.SID, u.RID,
				u.Name, d.NetBIOS, u.NTLM, sha1Like(u.NTLM), u.Name, d.NetBIOS, u.Name, strings.ToUpper(d.DNS))
		}
		return 0, true
	case strings.HasPrefix(l, "lsadump::sam") && r.elevated():
		h := r.h
		r.adClass("dump", "lsadump::sam on "+h.Hostname)
		c.printf("mimikatz(commandline) # %s\nDomain : %s\nSysKey : %s\nLocal SID : %s\n\nSAMKey : %s\n", arg, strings.ToUpper(h.Hostname), h.seedHex("syskey", 32), h.MachineSID(), h.seedHex("samkey", 32))
		for _, u := range h.LocalAccounts() {
			c.printf("\nRID  : %08x (%d)\nUser : %s\n", u.RID, u.RID, u.Name)
			if u.NT != emptyNT {
				c.printf("  Hash NTLM: %x\n", u.NT)
			}
		}
		return 0, true
	case l == "token::elevate" && r.elevated():
		c.printf("mimikatz(commandline) # token::elevate\nToken Id  : 0\nUser name : \nSID name  : NT AUTHORITY\\SYSTEM\n\n%d\t{0;000003e7} 1 D %d     \tNT AUTHORITY\\SYSTEM\tS-1-5-18\t(04g,21p)\tPrimary\n -> Impersonated !\n * Process Token : {0;%08x} 1 F %d   \t%s\\%s\t%s-%d\t(14g,24p)\tPrimary\n * Thread Token  : {0;000003e7} 1 D %d     \tNT AUTHORITY\\SYSTEM\tS-1-5-18\t(04g,21p)\tImpersonation (Delegation)\n",
			684, 41915, 0x3e7a1, 2203411, d.NetBIOS, r.h.identity().Name, d.SID, 1104, 2214532)
		return 0, true
	case strings.HasPrefix(l, "lsadump::secrets") && r.elevated():
		h := r.h
		r.adClass("dump", "lsadump::secrets on "+h.Hostname)
		spaced := func(b []byte) string {
			var sb strings.Builder
			for _, x := range b {
				fmt.Fprintf(&sb, "%02x ", x)
			}
			return sb.String()
		}
		c.printf("mimikatz(commandline) # %s\nDomain : %s\nSysKey : %s\n\nLocal name : %s ( %s )\n", arg, strings.ToUpper(h.Hostname), h.seedHex("syskey", 32), strings.ToUpper(h.Hostname), h.MachineSID())
		if h.DNSDomain != "" {
			c.printf("Domain name : %s ( %s )\nDomain FQDN : %s\n", h.Domain, d.SID, strings.ToLower(h.DNSDomain))
		}
		g := h.seedHex("lsaguid", 32)
		guid := "{" + g[:8] + "-" + g[8:12] + "-" + g[12:16] + "-" + g[16:20] + "-" + g[20:] + "}"
		c.printf("\nPolicy subsystem is : 1.18\nLSA Key(s) : 1, default %s\n  [00] %s %s\n", guid, guid, h.seedHex("lsakey", 64))
		for _, sec := range h.lsaSecrets() {
			c.printf("\nSecret  : %s\ncur/hex : %s\n", sec.name, spaced(sec.val))
			switch sec.name {
			case "$MACHINE.ACC":
				c.printf("    NTLM:%x\n    SHA1:%x\n", h.MachineNT(), sha1.Sum(sec.val))
			case "DPAPI_SYSTEM":
				c.printf("    full: %x\n    m/u : %x / %x\n", sec.val[4:], sec.val[4:24], sec.val[24:])
			}
		}
		return 0, true
	case strings.HasPrefix(l, "lsadump::dcsync"):
		target := d.user(strings.TrimPrefix(optVal(opts, "user"), d.NetBIOS+`\`))
		r.adClass("dcsync", "lsadump::dcsync /user:"+optVal(opts, "user"))
		c.printf("mimikatz(commandline) # %s\n[DC] '%s' will be the domain\n[DC] '%s.%s' will be the DC server\n[DC] '%s' will be the user account\n[rpc] Service  : ldap\n[rpc] AuthnSvc : GSS_NEGOTIATE (9)\n", arg, d.DNS, strings.ToLower(firstOr(d.DCs, "")), d.DNS, optVal(opts, "user"))
		caller := d.user(r.h.identity().Name)
		if s := r.h.Sess; caller == nil && s != nil {
			for _, t := range s.Tickets {
				if u := d.user(t); u != nil && (d.inGroup(u, "Domain Admins") || d.inGroup(u, "Enterprise Admins")) {
					caller = u
				}
			}
		}
		if caller == nil || !(d.inGroup(caller, "Domain Admins") || d.inGroup(caller, "Enterprise Admins")) || target == nil {
			c.printf("ERROR kuhl_m_lsadump_dcsync ; GetNCChanges: 0x000020f7 (8439)\n")
			if caller != nil && target != nil {
				c.printf("ERROR kuhl_m_lsadump_dcsync ; GetNCChanges: 0x00002105 (8453)\n")
			}
			return 1, true
		}
		c.printf("\nObject RDN           : %s\n\n** SAM ACCOUNT **\n\nSAM Username         : %s\nObject Security ID   : %s-%d\nObject Relative ID   : %d\n\nCredentials:\n  Hash NTLM: %s\n", target.Name, target.Name, d.SID, target.RID, target.RID, target.NTLM)
		return 0, true
	case strings.HasPrefix(l, "vault::cred") || strings.HasPrefix(l, "dpapi::cred") || strings.HasPrefix(l, "sekurlsa::dpapi"):
		if !r.elevated() && len(r.h.Saved) == 0 {
			return 0, false
		}
		class := "vault" // the Credential Manager's secrets; sekurlsa::dpapi reads LSASS
		if strings.HasPrefix(l, "sekurlsa::") {
			class = "dump"
		}
		r.adClass(class, arg+" on "+r.h.Hostname)
		c.printf("mimikatz(commandline) # %s\n", arg)
		for _, s := range r.h.Saved {
			u := d.user(s.User)
			if u == nil {
				continue
			}
			c.printf("TargetName : Domain:target=%s / <NULL>\nUserName   : %s\nComment    : <NULL>\nType       : 2 - domain_password\nPersist    : 2 - local_machine\nFlags      : 00000000\nCredential : %s\nAttributes : 0\n\n", s.Target, d.qualified(u), u.Password)
		}
		return 0, true
	case strings.HasPrefix(l, "kerberos::golden"):
		c.printf("mimikatz(commandline) # %s\n", arg)
		return r.forge(c, opts, optVal(opts, "service") != "", true), true
	case strings.HasPrefix(l, "kerberos::ptt"):
		c.printf("mimikatz(commandline) # %s\n", arg)
		file := ""
		if len(opts) > 1 {
			file = opts[1]
		}
		data, err := r.h.ReadFile(file)
		v := ""
		if err == "" {
			v = r.kirbiOf(strings.TrimSpace(data))
		}
		if v == "" {
			c.printf("ERROR kuhl_m_kerberos_ptt_file ; LsaCallKerberosPackage %08x\n", 0xc000018b)
			return 1, true
		}
		r.inject(v)
		r.adClass("lateral", "kerberos::ptt "+v)
		c.printf("\n* File: '%s': OK\n", file)
		return 0, true
	case strings.HasPrefix(l, "kerberos::purge"):
		r.sess().purge()
		c.printf("mimikatz(commandline) # kerberos::purge\nTicket(s) purge for current session is OK\n")
		return 0, true
	case strings.HasPrefix(l, "kerberos::list"):
		c.printf("mimikatz(commandline) # kerberos::list\n")
		for i, t := range r.sessTickets() {
			c.printf("\n[%08x] - 0x00000012 - aes256_hmac\n   Start/End/MaxRenew: %s ; %s ; %s\n   Server Name       : krbtgt/%s @ %s\n   Client Name       : %s @ %s\n   Flags 40e10000    : name_canonicalize ; pre_authent ; initial ; renewable ; forwardable ;\n", i, "", "", "", strings.ToUpper(d.DNS), strings.ToUpper(d.DNS), t, strings.ToUpper(d.DNS))
		}
		return 0, true
	}
	return 0, false
}

func (r *run) sessTickets() []string {
	if r.h.Sess == nil {
		return nil
	}
	return r.h.Sess.Tickets
}

func sha1Like(ntlm string) string {
	return fmt.Sprintf("%016x%016x%08x", fnv64("s1"+ntlm), fnv64("s2"+ntlm), uint32(fnv64("s3"+ntlm)))
}

func (r *run) rubeus(c *call, args []string) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	d := r.h.Dom
	realm := strings.ToUpper(d.DNS)
	dc := strings.ToLower(firstOr(d.DCs, "")) + "." + d.DNS
	switch strings.ToLower(args[0]) {
	case "asktgt":
		name := optVal(args, "user")
		u := d.user(name)
		c.printf("[*] Action: Ask TGT\n\n")
		ok := false
		switch {
		case u == nil:
		case optVal(args, "password") != "":
			r.tried(name, optVal(args, "password"))
			ok = optVal(args, "password") == u.Password
			c.printf("[*] Using rc4_hmac hash: %s\n", ntlmShape(optVal(args, "password")))
		case optVal(args, "rc4") != "" || optVal(args, "ntlm") != "":
			h := optVal(args, "rc4") + optVal(args, "ntlm")
			r.out.Cloud = append(r.out.Cloud, shell.Cloud{Service: "logon", Class: "nthash", Principal: name, Call: h})
			ok = strings.EqualFold(h, u.NTLM)
			c.printf("[*] Using rc4_hmac hash: %s\n", h)
		case optVal(args, "certificate") != "":
			ok = r.h.Sess != nil && slices.ContainsFunc(r.h.Sess.Certs, func(x string) bool { return strings.EqualFold(x, u.Name) })
			c.printf("[*] Using PKINIT with etype rc4_hmac and subject: CN=%s, CN=Users, DC=%s\n", name, strings.ReplaceAll(d.DNS, ".", ", DC="))
		}
		c.printf("[*] Building AS-REQ (w/ preauth) for: '%s\\%s'\n[*] Using domain controller: %s:88\n", d.DNS, name, dc)
		if !ok {
			c.printf("\n[X] KRB-ERROR (24) : KDC_ERR_PREAUTH_FAILED\n")
			return 1, true
		}
		c.printf("[+] TGT request successful!\n")
		if hasFlag(args, "/ptt") {
			r.inject(u.Name)
		}
		r.printKirbi(c, r.newKirbi(u.Name), hasFlag(args, "/ptt"))
		c.printf("  ServiceName              :  krbtgt/%s\n  ServiceRealm             :  %s\n  UserName                 :  %s\n  UserRealm                :  %s\n  Flags                    :  name_canonicalize, pre_authent, initial, renewable, forwardable\n  KeyType                  :  rc4_hmac\n", realm, realm, u.Name, realm)
		class := "lateral"
		if d.inGroup(u, "Domain Admins") {
			class = "deep"
		}
		r.adClass(class, "rubeus asktgt "+u.Name)
		return 0, true
	case "ptt":
		t := optVal(args, "ticket")
		if t != "" && !strings.HasPrefix(t, "doI") {
			data, err := r.h.ReadFile(t)
			if err != "" {
				c.printf("[X] Ticket file '%s' not found\n", t)
				return 1, true
			}
			t = strings.TrimSpace(data)
		}
		c.printf("[*] Action: Import Ticket\n")
		v := r.kirbiOf(t)
		if v == "" {
			c.printf("[X] Error importing ticket: LsaCallAuthenticationPackage failed: 0xC000018B\n")
			return 1, true
		}
		r.inject(v)
		r.adClass("lateral", "rubeus ptt "+v)
		c.printf("[+] Ticket successfully imported!\n")
		return 0, true
	case "asktgs":
		return r.rubeusAskTGS(c, args), true
	case "s4u":
		return r.rubeusS4U(c, args), true
	case "golden", "silver":
		return r.forge(c, args, strings.EqualFold(args[0], "silver"), false), true
	case "purge":
		r.sess().purge()
		c.printf("Action: Purge Tickets\nLuid: 0x0\n[+] Tickets successfully purged!\n")
		return 0, true
	case "klist", "triage":
		c.printf("Action: List Kerberos Tickets (Current User)\n\n")
		for _, t := range r.sessTickets() {
			c.printf("  UserName                 : %s\n  Domain                   : %s\n  ServerName               : krbtgt/%s\n\n", t, d.NetBIOS, realm)
		}
		return 0, true
	case "asreproast":
		r.adClass("asrep", "rubeus asreproast")
		c.printf("[*] Action: AS-REP roasting\n\n[*] Searching for accounts that do not require Kerberos preauthentication\n")
		n := 0
		for _, u := range d.Users {
			if !u.NoPreauth || u.Disabled || u.Foreign {
				continue
			}
			n++
			ct := proto.ASRepCipher(realm, u.Name, u.Password)
			c.printf("\n[*] SamAccountName         : %s\n[*] DistinguishedName      : CN=%s,CN=Users,DC=%s\n[*] Using domain controller: %s\n[*] Building AS-REQ (w/o preauth) for: '%s\\%s'\n[+] AS-REQ w/o preauth successful!\n[*] AS-REP hash:\n\n      $krb5asrep$23$%s@%s:%s$%s\n",
				u.Name, u.Name, strings.ReplaceAll(d.DNS, ".", ",DC="), strings.ToLower(firstOr(d.DCs, "dc"))+"."+d.DNS, d.DNS, u.Name, u.Name, d.DNS, hex.EncodeToString(ct[:16]), hex.EncodeToString(ct[16:]))
		}
		if n == 0 {
			c.printf("\n[X] No users found to AS-REP roast!\n")
		}
		return 0, true
	case "kerberoast":
		r.adClass("roast", "rubeus kerberoast")
		c.printf("[*] Action: Kerberoasting\n\n[*] Searching the current domain for Kerberoastable users\n")
		n := 0
		for _, u := range d.Users {
			if u.SPN == "" || u.Foreign {
				continue
			}
			n++
			// a real RC4 ticket: it cracks to the password issued to this session
			ct := proto.RoastCipher(realm, u.SPN, []string{strings.ToUpper(r.h.Hostname) + "$"}, u.Password)
			c.printf("\n[*] SamAccountName         : %s\n[*] DistinguishedName      : CN=%s,CN=Users,DC=%s\n[*] ServicePrincipalName   : %s\n[*] Hash                   : $krb5tgs$23$*%s$%s$%s*$%s$%s\n", u.Name, u.Name, strings.ReplaceAll(d.DNS, ".", ",DC="), u.SPN, u.Name, realm, u.SPN, hex.EncodeToString(ct[:16]), hex.EncodeToString(ct[16:]))
		}
		c.printf("\n[*] Total kerberoastable users : %d\n", n)
		return 0, true
	}
	return 0, false
}

// ntlmShape is the real NT hash, so a hash taken here also works on the SMB listener and offline.
func ntlmShape(pw string) string { h := proto.NTHash(pw); return hex.EncodeToString(h[:]) }

func appendUniq(s []string, v string) []string {
	if slices.ContainsFunc(s, func(x string) bool { return strings.EqualFold(x, v) }) {
		return s
	}
	return append(s, v)
}

func (r *run) certify(c *call, args []string) (int, bool) {
	d := r.h.Dom
	ca := d.CA
	if ca == nil || len(args) == 0 {
		return 0, false
	}
	caller := d.user(r.h.identity().Name)
	callerName := r.h.identity().Name
	if caller == nil { // a service account reaches the network as the machine account
		callerName = d.NetBIOS + `\` + r.h.Hostname + "$"
	}
	base := "DC=" + strings.ReplaceAll(d.DNS, ".", ",DC=")
	switch strings.ToLower(args[0]) {
	case "find":
		r.adClass("discover", "certify find")
		c.printf("[*] Action: Find certificate templates\n[*] Using the search base 'CN=Configuration,%s'\n\n[*] Listing info about the Enterprise CA '%s'\n\n    Enterprise CA Name            : %s\n    DNS Hostname                  : %s.%s\n    FullName                      : %s.%s\\%s\n    Cert SubjectName              : CN=%s, %s\n\n", base, ca.Name, ca.Name, strings.ToLower(ca.Host), d.DNS, strings.ToLower(ca.Host), d.DNS, ca.Name, ca.Name, base)
		vuln := hasFlag(args, "/vulnerable")
		if vuln {
			c.printf("[!] Vulnerable Certificates Templates :\n\n")
		}
		for _, t := range ca.Templates {
			if vuln && !(t.SupplyName && t.ClientAuth) {
				continue
			}
			flag := "NONE"
			if t.SupplyName {
				flag = "ENROLLEE_SUPPLIES_SUBJECT"
			}
			eku := "Server Authentication"
			if t.ClientAuth {
				eku = "Client Authentication, Encrypting File System, Secure Email"
			}
			c.printf("    CA Name                               : %s.%s\\%s\n    Template Name                         : %s\n    Schema Version                        : 2\n    Validity Period                       : 1 year\n    msPKI-Certificate-Name-Flag          : %s\n    pkiextendedkeyusage                   : %s\n    Permissions\n      Enrollment Permissions\n        Enrollment Rights           : %s\n\n", strings.ToLower(ca.Host), d.DNS, ca.Name, t.Name, flag, eku, strings.Join(prefixAll(d.NetBIOS+`\`, t.Enroll), "\n                                      "))
		}
		c.printf("\n\nCertify completed in 00:00:0%d.%07d\n", 1+fnv64(callerName)%8, fnv64(base)%10000000)
		return 0, true
	case "request":
		tn, alt := optVal(args, "template"), optVal(args, "altname")
		i := slices.IndexFunc(ca.Templates, func(t Template) bool { return strings.EqualFold(t.Name, tn) })
		c.printf("[*] Action: Request a Certificates\n\n[*] Current user context    : %s\n", callerName)
		if alt != "" {
			c.printf("[*] AltName                 : %s\n", alt)
		}
		c.printf("\n[*] Template                : %s\n[*] Subject                 : CN=%s, CN=Users, %s\n\n", tn, d.bare(callerName), base)
		if i < 0 {
			c.printf("[X] Error: The requested certificate template is not supported by this CA. 0x80094800 (-2146875392 CERTSRV_E_UNSUPPORTED_CERT_TYPE)\n")
			return 1, true
		}
		t := ca.Templates[i]
		allowed := slices.ContainsFunc(t.Enroll, func(g string) bool {
			return strings.EqualFold(g, "Domain Computers") && strings.HasSuffix(strings.ToLower(callerName), "$") ||
				caller != nil && d.inGroup(caller, g)
		})
		if !allowed {
			c.printf("[X] Error: The permissions on the certificate template do not allow the current user to enroll for this type of certificate. 0x80094012 (-2146877422 CERTSRV_E_TEMPLATE_DENIED)\n")
			return 1, true
		}
		subject := d.bare(callerName)
		if alt != "" {
			if !t.SupplyName {
				c.printf("[X] Error: The request contains invalid renewal information. 0x80094806\n")
				return 1, true
			}
			subject = alt
		}
		u := d.user(subject)
		if u == nil {
			c.printf("[X] Error: The subject name is invalid. 0x80094009\n")
			return 1, true
		}
		s := r.sess()
		s.Certs = appendUniq(s.Certs, u.Name)
		class := "lateral"
		if alt != "" {
			class = "cert"
		}
		r.adClass(class, "certify request "+tn+" as "+u.Name)
		c.printf("[*] Certificate Authority   : %s.%s\\%s\n\n[*] CA Response             : The certificate had been issued.\n[*] Request ID              : %d\n\n[*] cert.pem         :\n\n-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n\n[*] Convert with: openssl pkcs12 -in cert.pem -keyex -CSP \"Microsoft Enhanced Cryptographic Provider v1.0\" -export -out cert.pfx\n",
			strings.ToLower(ca.Host), d.DNS, ca.Name, 40+len(s.Certs), wrap64(randB64(1190)), wrap64(randB64(1020)))
		return 0, true
	}
	return 0, false
}

func prefixAll(p string, s []string) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = p + x
	}
	return out
}

func wrap64(s string) string {
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	b.WriteString(s)
	return b.String()
}

// drive turns a path on a mapped drive letter (T:\x) into its share's UNC path.
// mapped is the drive letter ("T:") a path starts with when net use mapped it, else "".
func (r *run) mapped(p string) string {
	p = strings.Trim(p, `"`)
	if len(p) >= 2 && p[1] == ':' && r.drive(p) != p {
		return strings.ToUpper(p[:2])
	}
	return ""
}

// switchDrive runs a bare "T:": a mapped letter or C:, else the drive does not exist.
func (r *run) switchDrive(d string) (string, string) {
	d = strings.ToUpper(d)
	r.last = 0
	switch {
	case strings.EqualFold(d, r.h.Cwd[:2]):
	case d == "C:":
		r.h.Cwd = r.cdir
		if r.cdir == "" {
			r.h.Cwd = `C:\`
		}
	case r.mapped(d+`\`) != "":
		if strings.EqualFold(r.h.Cwd[:2], "C:") {
			r.cdir = r.h.Cwd
		}
		r.h.Cwd = d + `\`
	default:
		r.last = 1
		return "", "The system cannot find the drive specified.\n"
	}
	return "", ""
}

// self maps a UNC path that names this host (loopback, its name or address) onto the local folder
// it shares; anything else, or an admin share the identity may not open, comes back unchanged.
func (r *run) self(a string) string {
	host, share, rest, ok := unc(strings.Trim(a, `"`))
	if !ok {
		return a
	}
	h := strings.ToLower(strings.TrimSuffix(strings.ToLower(host), "."+strings.ToLower(r.h.DNSDomain)))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" && h != strings.ToLower(r.h.Hostname) && host != r.h.Addr {
		return a
	}
	root := shareRoot(r.h, share)
	admShare := strings.EqualFold(share, "C$") || strings.EqualFold(share, "ADMIN$")
	if root == "" || admShare && !slices.Contains(r.h.identity().Groups, `BUILTIN\Administrators`) {
		return a
	}
	p := strings.TrimSuffix(root, `\`)
	if rest != "" {
		p += `\` + rest
	}
	if len(p) == 2 {
		p += `\`
	}
	return p
}

func (r *run) drive(a string) string {
	p := strings.Trim(a, `"`)
	if r.h.Sess == nil || len(p) < 2 || p[1] != ':' {
		return a
	}
	for root, letter := range r.h.Sess.Mapped {
		if letter != "" && strings.EqualFold(p[:2], letter) {
			return root + p[2:]
		}
	}
	return a
}
