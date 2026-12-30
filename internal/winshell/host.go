// Package winshell answers cmd.exe and basic PowerShell commands on a fake Windows host, and
// serves requests to web shells uploaded to it. Nothing is ever executed: uploaded code is read
// to find what it does, commands are parsed and answered from the host's records.
// It runs inside the parser sandbox (internal/sandbox), never in the server process.
package winshell

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"labrea/internal/azure"
	"labrea/internal/bulk"
	"labrea/internal/dnsz"
	"labrea/internal/salt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"labrea/internal/shell"
)

// Host is one fake Windows machine as the world store holds it.
type Host struct {
	Hostname    string              `yaml:"hostname" json:"hostname"` // NetBIOS name, e.g. BWP-WEB01
	World       string              `yaml:"-" json:"world,omitempty"` // the world inside the maze it is in (shell.Host.World)
	Addr        string              `yaml:"addr" json:"addr"`
	Prefix      int                 `yaml:"prefix" json:"prefix"`
	Gateway     string              `yaml:"gateway" json:"gateway"`
	DNS         []string            `yaml:"dns" json:"dns"`
	Domain      string              `yaml:"domain" json:"domain"`         // NetBIOS domain, e.g. BWPAY
	DNSDomain   string              `yaml:"dns_domain" json:"dns_domain"` // e.g. corp.brindlewoodpay.com
	OS          string              `yaml:"os" json:"os"`                 // only windows-server-2019 for now
	InstallDate string              `yaml:"install_date" json:"install_date"`
	UptimeD     int                 `yaml:"uptime_days" json:"uptime_days"`
	Users       []User              `yaml:"users" json:"users"` // accounts this host shows; the first is the service identity
	Local       []string            `yaml:"local_users" json:"local_users"`
	Admins      []string            `yaml:"admins" json:"admins"` // members of local Administrators
	Files       map[string]string   `yaml:"files" json:"files"`
	Times       map[string]string   `yaml:"times" json:"times"` // files written on a known date ("2006-01-02 15:04"): a site's later edits
	Dirs        []string            `yaml:"dirs" json:"dirs"`
	Procs       []Proc              `yaml:"procs" json:"procs"`
	Listen      []Sock              `yaml:"listen" json:"listen"`
	Services    []Service           `yaml:"services" json:"services,omitempty"`
	Env         map[string]string   `yaml:"env" json:"env"`
	Hotfixes    []string            `yaml:"hotfixes" json:"hotfixes"`
	Writable    []string            `yaml:"writable" json:"writable"`       // folders the service identity may write under
	Create      []string            `yaml:"create" json:"create"`           // folders it may add files and folders to, but not change (C:\ProgramData); it owns what it adds
	Private     []string            `yaml:"private" json:"private"`         // folders it may not read
	Sizes       map[string]int64    `yaml:"-" json:"sizes"`                 // binaries: size shown
	Peers       map[string]string   `yaml:"-" json:"peers"`                 // other world hosts: name -> addr
	Ports       map[string][]int    `yaml:"-" json:"ports,omitempty"`       // per run: world hosts' addresses -> the TCP ports they listen on (connect.go)
	LocalNT     string              `yaml:"-" json:"local_nt"`              // NT hash of the session's local Administrator password; "" on a DC
	Web         string              `yaml:"-" json:"web"`                   // the web host's lower-case name: requests to it reach the tarpit's own site
	Sites       map[string]string   `yaml:"-" json:"sites,omitempty"`       // generated hosts' internal sites: lower-case name -> addr, served by the tarpit too
	DNSView     *dnsz.View          `yaml:"-" json:"dns_view,omitempty"`    // the zones its DNS servers (the DCs) hold, per run
	Bins        map[string]int64    `yaml:"bins" json:"-"`                  // extra programs: path -> size, e.g. ntdsutil.exe on a DC
	Shares      map[string]string   `yaml:"shares" json:"shares"`           // share name -> folder, besides C$ and ADMIN$
	ShareUsers  map[string][]string `yaml:"share_users" json:"share_users"` // upper-case share -> domain groups that may read it
	Logons      []string            `yaml:"logons" json:"logons"`           // domain users logged on interactively
	Saved       []SavedCred         `yaml:"saved" json:"saved"`             // stored credentials (cmdkey, DPAPI)
	AppLocker   bool                `yaml:"applocker" json:"applocker"`     // AppLocker's default executable rules, enforced
	Started     []shell.Started     `yaml:"-" json:"started,omitempty"`     // programs the session started that still run
	readB       int                 // bytes this run read from files (run.go spent)
	// Generated files (Files holds ""): path -> what makes their bytes.
	Bulk map[string]bulk.Spec `yaml:"-" json:"bulk,omitempty"`

	// Per run, set by the caller.
	User    string                  `yaml:"-" json:"user"`
	Cwd     string                  `yaml:"-" json:"cwd"`
	Egress  string                  `yaml:"-" json:"egress"`
	Quota   int                     `yaml:"-" json:"quota"`
	Answers map[string]shell.Answer `yaml:"-" json:"answers"`
	Info    map[string]shell.Change `yaml:"-" json:"info"`              // session-written files: size, hash, tool, mtime (their text is in Files)
	Changes map[string]shell.Change `yaml:"-" json:"-"`                 // what this run wrote; the caller stores it
	Dom     *Domain                 `yaml:"-" json:"dom,omitempty"`     // the domain as this session sees it
	Tenant  *azure.Tenant           `yaml:"-" json:"tenant,omitempty"`  // the cloud tenant as this session sees it, if the host can reach it
	Remotes map[string]*Host        `yaml:"-" json:"remotes,omitempty"` // other Windows hosts the command names, lower-case name -> host
	Sess    *Session                `yaml:"-" json:"sess,omitempty"`
	Conn    *Conn                   `yaml:"-" json:"conn,omitempty"` // the connection (HTTP, WinRM, SMB) the shell this run answers came in on; nil if none

	idx    map[string]string // lower-case path -> path as created
	isDir  map[string]bool
	filled bool
}

type User struct {
	Name   string   `yaml:"name" json:"name"` // DOMAIN\name as whoami prints it
	SID    string   `yaml:"sid" json:"sid"`
	Groups []string `yaml:"groups" json:"groups"`
	Privs  []string `yaml:"privs" json:"privs"` // "Name State"
}

type Proc struct {
	PID  int    `yaml:"pid" json:"pid"`
	Name string `yaml:"name" json:"name"`
	User string `yaml:"user" json:"user"`
	Sess int    `yaml:"session" json:"session"`
	MemK int    `yaml:"mem_k" json:"mem_k"`
}

type Sock struct {
	Proto string `yaml:"proto" json:"proto"`
	Local string `yaml:"local" json:"local"`
	PID   int    `yaml:"pid" json:"pid"`
}

// Fill adds the stock Windows Server 2019 records under the persona's own.
func (h *Host) Fill() error {
	if h.filled {
		return nil
	}
	if h.OS != "windows-server-2019" {
		return fmt.Errorf("host %s: os %q not supported (windows-server-2019 only)", h.Hostname, h.OS)
	}
	if len(h.Users) == 0 {
		return fmt.Errorf("host %s: needs at least the service identity in users", h.Hostname)
	}
	h.filled = true
	if h.Files == nil {
		h.Files = map[string]string{}
	}
	h.Sizes = map[string]int64{}
	for _, t := range sys32 {
		p := `C:\Windows\System32\` + t.name
		if _, ok := h.Files[p]; !ok {
			h.Files[p] = ""
			h.Sizes[p] = t.size
		}
	}
	for p, n := range h.Bins {
		h.Files[p], h.Sizes[p] = "", n
	}
	h.Sizes[`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`] = 448000
	h.Files[`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`] = ""
	h.Dirs = append(h.Dirs, baseDirs...)
	for _, f := range baseFiles {
		if _, ok := h.Files[f[0]]; !ok {
			h.Files[f[0]] = f[1]
		}
	}
	base, listen := baseProcs(), slices.Clone(baseListen)
	if d := 4 * salt.For(h.World).Offset(h.Hostname, 256); d > 0 { // boot order differs per machine; System (4) and Idle (0) do not move
		for i := range base {
			if base[i].PID > 4 {
				base[i].PID += d
			}
		}
		for i := range listen {
			if listen[i].PID > 4 {
				listen[i].PID += d
			}
		}
	}
	h.Procs = append(base, h.Procs...)
	h.Listen = append(listen, h.Listen...)
	h.Private = append(h.Private, `C:\Users\Administrator`, `C:\Windows\System32\config`, `C:\Windows\CSC`)
	h.Writable = append(append(h.Writable, `C:\Windows\Temp`, `C:\Users\Public`), userWritable...)
	// BUILTIN\Users may create files and folders in C:\ProgramData itself (CREATOR OWNER then has
	// full control of them); the vendor folders already there stay read-only.
	h.Create = append(h.Create, `C:\ProgramData`)
	env := map[string]string{
		"ALLUSERSPROFILE": `C:\ProgramData`, "APPDATA": `C:\Windows\system32\config\systemprofile\AppData\Roaming`,
		"CommonProgramFiles": `C:\Program Files\Common Files`, "COMPUTERNAME": h.Hostname, "ComSpec": `C:\Windows\system32\cmd.exe`,
		"NUMBER_OF_PROCESSORS": "4", "OS": "Windows_NT", "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
		"Path":                   `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\`,
		"PROCESSOR_ARCHITECTURE": "AMD64", "ProgramData": `C:\ProgramData`, "ProgramFiles": `C:\Program Files`,
		"ProgramFiles(x86)": `C:\Program Files (x86)`, "PROMPT": "$P$G", "PUBLIC": `C:\Users\Public`, "SystemDrive": "C:",
		"SystemRoot": `C:\Windows`, "TEMP": `C:\Windows\TEMP`, "TMP": `C:\Windows\TEMP`, "USERDOMAIN": h.Domain,
		"USERNAME": strings.ToUpper(h.Hostname) + "$", "USERPROFILE": `C:\Windows\system32\config\systemprofile`, "windir": `C:\Windows`,
	}
	if h.Env == nil {
		h.Env = map[string]string{}
	}
	for k, v := range env {
		if _, ok := h.Env[k]; !ok {
			h.Env[k] = v
		}
	}
	return nil
}

// ---- paths ----

// abs resolves p against the working directory the way cmd does: / and \ both separate,
// "." and ".." fold, trailing dots and spaces on a name are dropped.
func (h *Host) abs(p string) string {
	p = strings.ReplaceAll(strings.Trim(p, `"`), "/", `\`)
	cwd := h.Cwd
	if len(cwd) < 2 {
		cwd = "C:"
	}
	switch {
	case len(p) >= 2 && p[1] == ':':
		d := strings.ToUpper(p[:1]) + ":"
		rest := p[2:]
		if !strings.HasPrefix(rest, `\`) {
			if strings.EqualFold(d, cwd[:2]) {
				rest = cwd[2:] + `\` + rest
			} else {
				rest = `\` + rest
			}
		}
		p = d + rest
	case strings.HasPrefix(p, `\\`):
		return p // UNC: the caller decides
	case strings.HasPrefix(p, `\`):
		p = cwd[:2] + p
	default:
		p = cwd + `\` + p
	}
	var out []string
	for _, c := range strings.Split(p[2:], `\`) {
		if c != ".." {
			c = strings.TrimRight(c, ". ") // Windows drops a name's trailing dots and spaces; "." goes entirely
		}
		switch c {
		case "":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, c)
		}
	}
	return p[:2] + `\` + strings.Join(out, `\`)
}

func parent(p string) string {
	i := strings.LastIndex(p, `\`)
	if i <= 2 {
		return p[:min(3, len(p))] // a drive root, or a bare UNC prefix
	}
	return p[:i]
}

func base(p string) string { return p[strings.LastIndex(p, `\`)+1:] }

// index maps lower-case paths to the path as created; folders are implied by the files under them.
func (h *Host) index() {
	if h.idx != nil {
		return
	}
	h.idx, h.isDir = map[string]string{}, map[string]bool{}
	addDir := func(d string) {
		for ; len(d) > 3; d = parent(d) {
			if _, ok := h.idx[strings.ToLower(d)]; ok {
				break
			}
			h.idx[strings.ToLower(d)] = d
			h.isDir[strings.ToLower(d)] = true
		}
	}
	h.idx[`c:\`], h.isDir[`c:\`] = `C:\`, true
	for _, d := range h.Dirs {
		addDir(d)
	}
	for f := range h.Files {
		h.idx[strings.ToLower(f)] = f
		addDir(parent(f))
	}
}

func (h *Host) dirty() { h.idx = nil }

// find returns the stored spelling of p and whether it is a folder; ok is false if it does not exist.
func (h *Host) find(p string) (canon string, dir, ok bool) {
	h.index()
	k := strings.ToLower(p)
	canon, ok = h.idx[k]
	return canon, h.isDir[k], ok
}

// Stat resolves p as the host sees it: its stored spelling, whether it is a folder, whether it exists.
func (h *Host) Stat(p string) (canon string, dir, ok bool) { return h.find(h.abs(p)) }

// Abs resolves p against the working directory.
func (h *Host) Abs(p string) string { return h.abs(p) }

func under(p string, roots []string) bool {
	lp := strings.ToLower(p)
	for _, r := range roots {
		lr := strings.TrimSuffix(strings.ToLower(r), `\`)
		if lp == lr || strings.HasPrefix(lp, lr+`\`) {
			return true
		}
	}
	return false
}

func (h *Host) canRead(p string) bool { return !under(p, h.Private) }
func (h *Host) canWrite(p string) bool {
	return (under(p, h.Writable) || h.creatable(p)) && !under(p, h.Private)
}

// creatable reports whether p is in a Create folder and is either a new entry there or inside an
// entry the identity added (Meta names its owner): an entry that was there stays read-only.
func (h *Host) creatable(p string) bool {
	for _, r := range h.Create {
		r = strings.TrimSuffix(r, `\`)
		if len(p) <= len(r)+1 || p[len(r)] != '\\' || !strings.EqualFold(p[:len(r)], r) {
			continue
		}
		top := p // the entry directly in r that p is, or is under
		if i := strings.IndexByte(p[len(r)+1:], '\\'); i >= 0 {
			top = p[:len(r)+1+i]
		}
		canon, _, exists := h.find(top)
		return !exists || h.Info[canon].Meta != "" && strings.EqualFold(h.Info[canon].Meta, h.owner())
	}
	return false
}

// owner is the account a new file or folder belongs to: the identity of this view.
func (h *Host) owner() string {
	if h.User != "" {
		return h.User
	}
	return h.identity().Name
}

const (
	errNotFound   = "The system cannot find the file specified."
	errNoPath     = "The system cannot find the path specified."
	errDenied     = "Access is denied."
	errDiskFull   = "There is not enough space on the disk."
	errSharing    = "The process cannot access the file because it is being used by another process."
	errBadSyntax  = "The syntax of the command is incorrect."
	errFileExists = "A subdirectory or file %s already exists."
	errNameLong   = "The filename or extension is too long."                             // ERROR_FILENAME_EXCED_RANGE
	errBadName    = "The filename, directory name, or volume label syntax is incorrect." // ERROR_INVALID_NAME
)

// badName reports a path with a control character, which no Windows name may hold: a write or a
// new folder with one fails (errBadName). So no path in a session's changes takes 6 bytes a byte
// as JSON.
// shortcut: the other characters Windows refuses in a name (<>"|?* and a colon past the drive) are
// still taken.
func badName(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 {
			return true
		}
	}
	return false
}

// nameMax is the most UTF-16 characters NTFS takes in one name of a path. A write or a new folder
// with a longer name fails (errNameLong) and stores nothing, so no name in a session's changes is
// longer.
const nameMax = 255

// longName reports whether a name in the full path p is longer than nameMax.
func longName(p string) bool {
	if len(p) <= nameMax {
		return false
	}
	for c := range strings.SplitSeq(p, `\`) {
		if len(c) > nameMax && chars(nameMax+1, c) > nameMax {
			return true
		}
	}
	return false
}

// ReadFile reads a file as the service identity. Binary files the session uploaded keep only
// their size and hash, so reading one fails like a file locked by antivirus.
func (h *Host) ReadFile(p string) (string, string) {
	d, err := h.readFile(p)
	h.readB += len(d)
	return d, err
}

func (h *Host) readFile(p string) (string, string) {
	p = h.abs(p)
	canon, dir, ok := h.find(p)
	switch {
	case !ok:
		if _, _, pok := h.find(parent(p)); !pok {
			return "", errNoPath
		}
		return "", errNotFound
	case !h.canRead(p):
		return "", errDenied
	case dir:
		return "", errDenied
	}
	if h.held(canon) {
		return "", errSharing
	}
	if key, ok := strings.CutPrefix(h.Info[canon].Tool, "regsave:"); ok {
		return string(h.hive(key)), ""
	}
	if s, ok := h.Bulk[canon]; ok {
		return bulk.Get(s), ""
	}
	if sz := h.Sizes[canon]; sz > 0 && h.Files[canon] == "" {
		return "MZ\x90", "" // a system binary: its first bytes are enough for anyone typing it
	}
	return h.Files[canon], ""
}

// held reports a file the session wrote whose bytes were not kept (a binary): reading it fails as
// a file antivirus holds does. Its text, when kept, is in Files, not in its Info record.
func (h *Host) held(canon string) bool {
	inf, ok := h.Info[canon]
	return ok && inf.SHA256 != "" && h.Files[canon] == "" && inf.Size > 0
}

// write stores a file as the service identity. info carries size, hash and tool for uploads.
// Bytes that keptText calls binary keep only their size and hash, as an upload's do; text keeps
// its bytes that are not UTF-8 as U+FFFD, with the size and hash of the bytes written.
func (h *Host) write(p, data string, info shell.Change) string {
	p = h.abs(p)
	if longName(p) {
		return errNameLong
	}
	if badName(p) {
		return errBadName
	}
	canon, dir, ok := h.find(p)
	if ok && dir {
		return errDenied
	}
	if _, pdir, pok := h.find(parent(p)); !pok || !pdir {
		return errNoPath
	}
	if !h.canWrite(p) {
		return errDenied
	}
	size := info.Size
	if size == 0 {
		size = int64(len(data))
	}
	if text, ok := keptText(data); !ok || text != data {
		if info.SHA256 == "" {
			sum := sha256.Sum256([]byte(data))
			info.SHA256 = hex.EncodeToString(sum[:])
		}
		data = text
	}
	// Only kept bytes count, as kept: binaries keep their size and hash, not their content. A new
	// file's path counts too, so empty files cannot grow the session's changes past its quota.
	cost := len(data)
	if !ok {
		cost += len(p)
	}
	if cost > h.Quota {
		return errDiskFull
	}
	h.Quota -= cost
	info.Meta = h.Info[canon].Meta // Windows: the account that created the file, which a copy does not carry
	if !ok {
		canon, info.Meta = p, h.owner()
	}
	info.Data, info.Size, info.Mtime = data, size, time.Now().Unix()
	if h.Changes == nil {
		h.Changes = map[string]shell.Change{}
	}
	if h.Info == nil {
		h.Info = map[string]shell.Change{}
	}
	h.Changes[canon] = info
	info.Data = "" // the text is in Files: a run view carries it once
	h.Info[canon] = info
	h.Files[canon] = data
	delete(h.Bulk, canon) // shortcut: a copy of a generated file stores its bytes against the quota; keep a reference, as the Linux cp does, if bots copy them
	if !ok {
		h.dirTouched(parent(canon))
	}
	h.dirty()
	return ""
}

// dirTouched gives folder d the current time: an entry in it was created or removed.
func (h *Host) dirTouched(d string) {
	canon, dir, ok := h.find(d)
	if !ok || !dir {
		return
	}
	now := time.Now().Unix()
	c, had := h.Changes[canon]
	if !had || c.Gone {
		c = shell.Change{Dir: true, Meta: h.Info[canon].Meta}
	}
	c.Mtime = now
	h.Changes[canon] = c
	if h.Info == nil {
		h.Info = map[string]shell.Change{}
	}
	h.Info[canon] = shell.Change{Dir: true, Mtime: now, Meta: c.Meta}
}

func (h *Host) mkdir(p string) string {
	p = h.abs(p)
	if longName(p) {
		return errNameLong
	}
	if badName(p) {
		return errBadName
	}
	if _, _, ok := h.find(p); ok {
		return fmt.Sprintf(errFileExists, base(p))
	}
	if !h.canWrite(p) {
		return errDenied
	}
	if h.Changes == nil {
		h.Changes = map[string]shell.Change{}
	}
	// md creates missing parents, but only inside writable folders. Each gets its own record, from
	// the top down, so the owner of every folder made is known. Each path counts against the quota.
	var missing []string
	cost := 0
	for d := p; len(d) > 3; d = parent(d) {
		if _, _, ok := h.find(d); ok {
			break
		}
		if !h.canWrite(d) {
			return errDenied
		}
		missing = append(missing, d)
		cost += len(d)
	}
	if cost > h.Quota {
		return errDiskFull
	}
	h.Quota -= cost
	for i := len(missing) - 1; i >= 0; i-- {
		d := missing[i]
		h.Changes[d] = shell.Change{Dir: true, Mtime: time.Now().Unix(), Meta: h.owner()}
		h.Dirs = append(h.Dirs, d)
		h.dirty()
		h.dirTouched(d)
		h.dirTouched(parent(d))
	}
	h.dirty()
	return ""
}

func (h *Host) remove(p string) string {
	p = h.abs(p)
	canon, dir, ok := h.find(p)
	if !ok {
		return "Could Not Find " + p
	}
	if !h.canWrite(p) {
		return errDenied
	}
	if h.Changes == nil {
		h.Changes = map[string]shell.Change{}
	}
	h.Changes[canon] = shell.Change{Gone: true}
	delete(h.Info, canon)
	delete(h.Files, canon)
	if dir {
		lc := strings.ToLower(canon) + `\`
		for f := range h.Files {
			if strings.HasPrefix(strings.ToLower(f), lc) {
				delete(h.Files, f)
			}
		}
		h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool {
			return strings.EqualFold(d, canon) || strings.HasPrefix(strings.ToLower(d), lc)
		})
	}
	h.dirty()
	h.dirTouched(parent(canon))
	return ""
}

// Apply lays the session's changes over the host before a run.
func (h *Host) Apply(ch map[string]shell.Change) {
	if h.Info == nil {
		h.Info = map[string]shell.Change{}
	}
	paths := make([]string, 0, len(ch))
	for p := range ch {
		paths = append(paths, p)
	}
	slices.Sort(paths) // parents before children; removals of a folder before re-creations under it
	for _, p := range paths {
		c := ch[p]
		switch {
		case c.Run != nil:
			h.Started = append(slices.DeleteFunc(h.Started, func(s shell.Started) bool { return s.PID == c.Run.PID }), *c.Run)
			continue
		case c.Gone && strings.HasPrefix(p, procKey):
			pid, _ := strconv.Atoi(strings.TrimPrefix(p, procKey))
			h.Started = slices.DeleteFunc(h.Started, func(s shell.Started) bool { return s.PID == pid })
			continue
		case c.Gone:
			lc := strings.ToLower(p)
			for f := range h.Files {
				if strings.EqualFold(f, p) || strings.HasPrefix(strings.ToLower(f), lc+`\`) {
					delete(h.Files, f)
				}
			}
			h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool {
				return strings.EqualFold(d, p) || strings.HasPrefix(strings.ToLower(d), lc+`\`)
			})
			delete(h.Info, p)
		case c.Dir:
			if !slices.ContainsFunc(h.Dirs, func(d string) bool { return strings.EqualFold(d, p) }) {
				h.Dirs = append(h.Dirs, p)
			}
			if c.Mtime != 0 || c.Meta != "" {
				h.Info[p] = shell.Change{Dir: true, Mtime: c.Mtime, Meta: c.Meta}
			}
		default:
			h.Files[p] = c.Data
			c.Data = "" // the text is in Files: a run view carries it once
			h.Info[p] = c
			delete(h.Bulk, p)
		}
	}
	h.dirty()
}

// Clone copies the host so a run can change it without touching the shared base world.
func (h *Host) Clone() *Host {
	c := *h
	c.Files = make(map[string]string, len(h.Files))
	for k, v := range h.Files {
		c.Files[k] = v
	}
	c.Dirs, c.Started = slices.Clone(h.Dirs), slices.Clone(h.Started)
	c.Info = make(map[string]shell.Change, len(h.Info))
	for k, v := range h.Info {
		c.Info[k] = v
	}
	c.Bulk = maps.Clone(h.Bulk)
	c.idx, c.isDir = nil, nil
	return &c
}

func fnv64(s string) uint64 {
	f := fnv.New64a()
	salt.Mix(f)
	f.Write([]byte(s))
	return f.Sum64()
}

func (h *Host) hash(s string) uint64 {
	f := fnv.New64a()
	salt.For(h.World).Mix(f)
	f.Write([]byte(h.Hostname + "\x00" + strings.ToLower(s)))
	return f.Sum64()
}

// mtime of a path: the session's write time, or a stable time between install and boot.
func (h *Host) mtime(p string) time.Time {
	if inf, ok := h.Info[p]; ok && inf.Mtime != 0 {
		return time.Unix(inf.Mtime, 0).UTC()
	}
	if t, err := time.Parse("2006-01-02 15:04", h.Times[p]); err == nil {
		return t
	}
	inst, err := time.Parse("2006-01-02", h.InstallDate)
	if err != nil {
		inst = time.Date(2024, 3, 11, 0, 0, 0, 0, time.UTC)
	}
	upper := h.boot() // a path is no newer than its folder, so a folder is never older than its files
	if q := parent(p); q != p && len(p) > 3 {
		upper = h.mtime(q)
	}
	span := upper.Sub(inst) / 2
	if span <= 0 {
		return inst
	}
	return upper.Add(-time.Duration(h.hash(p) % uint64(span)))
}

// boot is when the host last started: patch reboots every uptime_days+30 days at a per-host phase,
// so boot times stay consistent over time (see the Linux shell's bootTime).
func (h *Host) boot() time.Time {
	cycle := time.Duration(h.UptimeD+30) * 24 * time.Hour
	start := time.Unix(0, 0).Add(time.Duration(h.hash("boot") % uint64(cycle)))
	return start.Add(time.Since(start) / cycle * cycle).Truncate(time.Second).UTC()
}

// now is the host's clock. Its zone is UTC, as systeminfo says and boot() uses, whatever the server's:
// the current time, file times and the boot time agree.
func (h *Host) now() time.Time { return time.Now().UTC() }

func (h *Host) size(p string) int64 {
	if inf, ok := h.Info[p]; ok && inf.Size > 0 {
		return inf.Size
	}
	if s := h.Sizes[p]; s > 0 {
		return s
	}
	if s, ok := h.Bulk[p]; ok {
		return s.Size
	}
	return int64(len(h.Files[p]))
}

func (h *Host) identity() *User { return &h.Users[0] }

func (h *Host) peer(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."+strings.ToLower(h.DNSDomain)))
	for k, a := range h.Peers {
		if strings.EqualFold(k, n) || a == name {
			return a, true
		}
	}
	return "", false
}

// AddBulk puts the generated file s at p, written at t ("2006-01-02 15:04"), in a folder the host has.
func (h *Host) AddBulk(p string, s bulk.Spec, t string) error {
	if _, dir, ok := h.find(parent(p)); !ok || !dir {
		return fmt.Errorf("host %s: no folder for %s", h.Hostname, p)
	}
	if h.Bulk == nil {
		h.Bulk = map[string]bulk.Spec{}
	}
	if h.Times == nil {
		h.Times = map[string]string{}
	}
	h.Files[p], h.Bulk[p], h.Times[p] = "", s, t
	h.dirty()
	return nil
}
