// Package shell answers commands on a fake host from the host's records. Nothing is ever executed.
package shell

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"labrea/internal/azure"
	"labrea/internal/bulk"
	"labrea/internal/dnsz"
	"labrea/internal/k8s"
	"labrea/internal/salt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Host is one fake machine as the world store holds it: files, users, processes, sockets.
// The world loads the base records from a persona; the core adds the session's changes and
// identity (User, Cwd, Answers) before each run.
type Host struct {
	Hostname string `yaml:"hostname" json:"hostname"`
	// World is the label of the world inside the maze the host is in, "" for the persona's own company:
	// every value the host derives comes from that world's seed, wherever the host is run.
	World    string            `yaml:"-" json:"world,omitempty"`
	Addr     string            `yaml:"addr" json:"addr"`
	Prefix   int               `yaml:"prefix" json:"prefix"` // network prefix length of Addr
	Iface    string            `yaml:"iface" json:"iface"`
	OS       string            `yaml:"os" json:"os"` // only ubuntu-22.04 for now
	Kernel   string            `yaml:"kernel" json:"kernel"`
	RAM      int64             `yaml:"ram_gib" json:"ram_gib,omitempty"` // the VM's memory; unset, the seed picks one its platform offers
	UptimeD  int               `yaml:"uptime_days" json:"uptime_days"`
	Users    []User            `yaml:"users" json:"users"`
	Groups   []Group           `yaml:"groups" json:"groups"`
	Files    map[string]string `yaml:"files" json:"files"`
	Dirs     []string          `yaml:"dirs" json:"dirs"`
	Meta     map[string]string `yaml:"meta" json:"meta"` // path -> "mode owner group", e.g. "0700 postgres postgres"
	Sizes    map[string]int64  `yaml:"-" json:"sizes"`   // binaries: size shown, content synthetic
	Links    map[string]string `yaml:"-" json:"links"`
	Mtimes   map[string]int64  `yaml:"-" json:"mtimes"` // paths the session wrote: unix time
	Procs    []Proc            `yaml:"procs" json:"procs"`
	Started  []Started         `yaml:"-" json:"started,omitempty"` // programs the session started
	Copies   map[string]string `yaml:"-" json:"copies,omitempty"`  // copies the session made of system programs: path -> the program
	Listen   []Sock            `yaml:"listen" json:"listen"`
	Env      map[string]string `yaml:"env" json:"env"`
	Umask    string            `yaml:"umask" json:"umask"`                   // of the service the shell runs under, e.g. "0077" for postgres
	Peers    map[string]string `yaml:"-" json:"peers"`                       // other world hosts: name -> addr, for /etc/hosts
	SSHPeers []string          `yaml:"-" json:"ssh_peers"`                   // peers running sshd (the Linux hosts and nodes)
	Ports    map[string][]int  `yaml:"-" json:"ports,omitempty"`             // per run: world hosts' addresses -> the TCP ports they listen on (connect.go)
	SSHHosts map[string]*Host  `yaml:"-" json:"ssh_hosts,omitempty"`         // hosts ssh logs on to here: lower-case name -> host
	SSHLogin map[string]string `yaml:"ssh_login" json:"ssh_login,omitempty"` // this host's ssh accounts: user -> password, also in its private key
	Pinned   map[string]string `yaml:"-" json:"pinned,omitempty"`            // per run: the passwords the session logged on to this host's accounts with
	PG       *PGServer         `yaml:"-" json:"pg,omitempty"`                // the PostgreSQL server psql reaches here, if any
	sshDepth int               // ssh hops this run is inside
	Domains  []string          `yaml:"-" json:"domains"`         // internal DNS domains: every name in them is a world host
	Web      string            `yaml:"-" json:"web"`             // the web host's name in Peers: curl to it reaches the tarpit's own site
	Sites    map[string]string `yaml:"-" json:"sites,omitempty"` // generated hosts' internal sites: lower-case name -> addr, served by the tarpit too
	// Resolvers are the DNS servers the host's link uses (the DCs); DNS is the zones they hold, set
	// per run (internal/world/dns.go).
	Resolvers []string         `yaml:"-" json:"resolvers,omitempty"`
	DNS       *dnsz.View       `yaml:"-" json:"dns,omitempty"`
	slept     float64          // time this run's lookups took, not yet counted
	readB     int              // bytes this run's commands read from files (run.go spent)
	credit    int              // steps this run's read loops earned (run.go spent)
	credSets  int              // cred_set calls this run reported (passwd.go credSet)
	Bins      map[string]int64 `yaml:"bins" json:"-"` // extra installed programs: path -> size, e.g. /usr/local/bin/kubectl

	// DNSAt are DNS servers of another network this host reaches (a subsidiary's DCs over its VPN):
	// address -> the zones they hold, for dig @server and its kin.
	DNSAt  map[string]*dnsz.View `yaml:"-" json:"dns_at,omitempty"`
	Routes []Route               `yaml:"-" json:"routes,omitempty"` // static routes beside the default one
	// The persona's hardening (CIS 1.1.2-1.1.8): /tmp, /var/tmp and /dev/shm mounted nodev,nosuid,noexec.
	NoexecTmp bool `yaml:"noexec_tmp" json:"noexec_tmp,omitempty"`
	// Generated files (Files holds ""): path -> what makes their bytes.
	Bulk map[string]bulk.Spec `yaml:"-" json:"bulk,omitempty"`
	// Past are the session's own terminal logins on the host, for last, auth.log and sshd's "Last login".
	Past []Login `yaml:"-" json:"past,omitempty"`

	// Per run, set by the caller when the host can reach the world's cluster.
	Cluster *k8s.Cluster     `yaml:"-" json:"cluster,omitempty"`
	Pods    map[string]*Host `yaml:"-" json:"pods,omitempty"`   // container hosts by world host name
	Tenant  *azure.Tenant    `yaml:"-" json:"tenant,omitempty"` // set when the host is an Azure VM or can reach Azure
	VMs     map[string]*Host `yaml:"-" json:"vms,omitempty"`    // Run Command targets by world host name

	// Per run, set by the caller.
	User    string            `yaml:"-" json:"user"`
	Cwd     string            `yaml:"-" json:"cwd"`
	Egress  string            `yaml:"-" json:"egress"`
	Tools   []Tool            `yaml:"-" json:"tools,omitempty"` // Linux tool profiles from plug-ins
	Quota   int               `yaml:"-" json:"quota"`           // bytes the session may still write
	Answers map[string]Answer `yaml:"-" json:"answers"`         // model-rendered output for uncovered commands
	Changes map[string]Change `yaml:"-" json:"-"`               // what this run wrote; the caller stores it

	filled bool
	live   *Session  // an ssh login on a terminal, as utmp and the logs have it
	cron   *cronMemo // cron's jobs and runs per day, for the pid clock
	memc   *memInfo  // mem's answer: it walks the process table
	// Tries are the failed ssh logins this host's listener received (its auth.log's internet noise);
	// one with no User is a connection that closed before trying any.
	Tries []AuthTry `yaml:"-" json:"tries,omitempty"`
	// Authored are the paths the world gave the host before Fill (the admins' and services' files, not the image's).
	Authored map[string]bool `yaml:"-" json:"authored,omitempty"`

	// Per run (procfs.go): Self is the process that reads /proc outside a shell command (Vite's
	// node), and Environ the environments of processes that have their own, by pid.
	Self      int                       `yaml:"-" json:"self,omitempty"`
	Environ   map[int]map[string]string `yaml:"-" json:"environ,omitempty"`
	pv        *procView                 // the process table /proc shows
	rd        func() procReader         // the command reading /proc now (sh.call); nil outside one
	rdGen     int                       // bumped at each change of rd
	rdMemo    *procReader               // rd's answer for rdMemoGen
	rdMemoGen int
	missing   []string // reads under /proc, /sys and /etc this run that found nothing (Out.Missing)
}

// Route is a static route: a network reached via a router on the host's own subnet.
type Route struct {
	Dst string `json:"dst"` // e.g. 172.18.0.0/16
	Via string `json:"via"`
}

type User struct {
	Name   string   `yaml:"name" json:"name"`
	UID    int      `yaml:"uid" json:"uid"`
	GID    int      `yaml:"gid" json:"gid"`
	Gecos  string   `yaml:"gecos" json:"gecos"`
	Home   string   `yaml:"home" json:"home"`
	Shell  string   `yaml:"shell" json:"shell"`
	Groups []string `yaml:"groups" json:"groups"` // supplementary
}

type Group struct {
	Name string `yaml:"name" json:"name"`
	GID  int    `yaml:"gid" json:"gid"`
}

type Proc struct {
	PID  int    `yaml:"pid" json:"pid"`
	PPID int    `yaml:"ppid" json:"ppid"`
	User string `yaml:"user" json:"user"`
	Cmd  string `yaml:"cmd" json:"cmd"`
}

// Started is a program the session started, which "runs" on: when it started and gives up (unix
// seconds), the addresses it keeps dialling, its terminal and whether it is multi-threaded.
// Nothing runs: ps, top and ss show it from this record until it would have given up.
type Started struct {
	Proc
	Start  int64    `json:"start"`
	End    int64    `json:"end"`
	Dial   []string `json:"dial,omitempty"`
	TTY    string   `json:"tty,omitempty"`
	Thread bool     `json:"thread,omitempty"`
	Path   string   `json:"path,omitempty"`   // the program file
	Listen string   `json:"listen,omitempty"` // addr:port a server mode listens on
	Code   int      `json:"code,omitempty"`   // its exit status when it gives up
	Job    int      `json:"job,omitempty"`    // bash's job number in the login that started it
	Login  int64    `json:"login,omitempty"`  // that login's start (Session.Since); another login has no terminal for it
}

// ttyOf is the terminal a started program has now: none once the login that started it is over.
func (h *Host) ttyOf(p Started) string {
	if p.TTY != "?" && (h.live == nil || p.Login != h.live.Since) {
		return "?"
	}
	return p.TTY
}

// alive reports whether the program is still running at t.
func (p Started) alive(t time.Time) bool { return t.Unix() < p.End }

// Sock is a listening socket.
type Sock struct {
	Proto string `yaml:"proto" json:"proto"` // tcp, udp, tcp6, udp6
	Local string `yaml:"local" json:"local"` // addr:port
	PID   int    `yaml:"pid" json:"pid"`
	Prog  string `yaml:"prog" json:"prog"`
}

// Answer is a model-rendered output, cached per session so the same command always prints the same thing.
type Answer struct {
	Stdout  string            `json:"stdout"`
	Exit    int               `json:"exit"`
	Created []string          `json:"created,omitempty"` // files the model says the command made
	Files   map[string]Change `json:"-"`                 // what of them the store takes; the caller keeps it
	// Text files a Windows answer says its unit wrote, path -> content: the run writes them each
	// time it uses the answer (winshell ParseAnswer: at most 4 of 4 KiB).
	Writes map[string]string `json:"writes,omitempty"`
	// Windows: the request's connection its prompt listed, "local remote" (address:port each); a
	// run that uses the answer puts its own connection there.
	Conn string `json:"conn,omitempty"`
}

// Change is one filesystem change a run made: a file's new content, a new directory, or a removal.
type Change struct {
	Data  string `json:"data,omitempty"`
	Meta  string `json:"meta,omitempty"` // "mode owner group" of a path the session created
	Mtime int64  `json:"mtime,omitempty"`
	Dir   bool   `json:"dir,omitempty"`
	Gone  bool   `json:"gone,omitempty"`
	// Uploads: binary bytes are not kept, only what telemetry and tool profiles need.
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Exe    *Exe   `json:"exe,omitempty"` // a program or script: what its bytes say, read when it was dropped
	// A program the session started, kept at /proc/<pid> (Gone there: it was killed).
	Run *Started `json:"run,omitempty"`
}

// Apply lays changes over the host's files: the session's overlay before a run.
func (h *Host) Apply(ch map[string]Change) {
	named := map[string]bulk.Spec{} // what a session's copy of a generated file refers to
	for _, s := range h.Bulk {
		named[s.Name] = s
	}
	for p, c := range ch {
		if c.Run != nil {
			h.Started = append(slices.DeleteFunc(h.Started, func(pr Started) bool { return pr.PID == c.Run.PID }), *c.Run)
			continue
		}
		delete(h.Files, p)
		delete(h.Bulk, p)
		h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool { return d == p })
		switch {
		case c.Gone:
			if pid, err := strconv.Atoi(strings.TrimPrefix(p, "/proc/")); err == nil {
				h.Procs = slices.DeleteFunc(h.Procs, func(pr Proc) bool { return pr.PID == pid }) // a killed process
				h.Started = slices.DeleteFunc(h.Started, func(pr Started) bool { return pr.PID == pid })
			}
			// Removing a directory removes what is under it.
			for f := range h.Files {
				if strings.HasPrefix(f, p+"/") {
					delete(h.Files, f)
				}
			}
			h.Dirs = slices.DeleteFunc(h.Dirs, func(d string) bool { return strings.HasPrefix(d, p+"/") })
		case c.Dir:
			if !slices.Contains(h.Dirs, p) {
				h.Dirs = append(h.Dirs, p)
			}
		default:
			h.Files[p] = c.Data
		}
		if c.Meta != "" {
			h.Meta[p] = c.Meta
		}
		if prog, ok := strings.CutPrefix(c.Tool, "sys:"); ok { // a copy of a system program is that program
			h.copyOf(p, prog, c.Size)
		}
		if name, ok := strings.CutPrefix(c.Tool, "bulk:"); ok && !c.Gone && c.Data == "" {
			if s, ok := named[name]; ok {
				h.Bulk[p] = s
			}
		}
		if c.Mtime != 0 {
			if h.Mtimes == nil {
				h.Mtimes = map[string]int64{}
			}
			h.Mtimes[p] = c.Mtime
		}
	}
	_, pw := ch["/etc/passwd"]
	if _, gr := ch["/etc/group"]; pw || gr { // accounts a run added (useradd.go)
		h.addAccounts()
	}
}

// copyOf records p as a copy of the system program prog, of its size.
func (h *Host) copyOf(p, prog string, size int64) {
	h.Copies = maps.Clone(h.Copies) // shared with the base world until a run changes it
	if h.Copies == nil {
		h.Copies = map[string]string{}
	}
	h.Copies[p], h.Sizes[p] = prog, size
}

// AddBulk puts the generated file s at p, with its "mode owner group" and time, in a directory the
// host has.
func (h *Host) AddBulk(p string, s bulk.Spec, meta string, t time.Time) error {
	if _, k := h.stat(path.Dir(p)); k != dir || len(strings.Fields(meta)) != 3 {
		return fmt.Errorf("host %s: %s needs a directory and a meta of mode, owner and group", h.Hostname, p)
	}
	if h.Bulk == nil {
		h.Bulk = map[string]bulk.Spec{}
	}
	if h.Mtimes == nil {
		h.Mtimes = map[string]int64{}
	}
	h.Files[p], h.Bulk[p], h.Meta[p], h.Mtimes[p] = "", s, meta, t.Unix()
	return nil
}

// progName is the program a binary file is: its own name, or the one it is a copy of.
func (h *Host) progName(p string) string {
	if o, ok := h.Copies[p]; ok {
		return path.Base(o)
	}
	return path.Base(p)
}

// umask is the session's file creation mask.
func (h *Host) umask() uint32 {
	um, err := strconv.ParseUint(h.Umask, 8, 32)
	if err != nil {
		um = 0o022
	}
	return uint32(um)
}

// Clone copies the host so a run can change it without touching the shared base world.
func (h *Host) Clone() *Host {
	c := *h
	c.Files = make(map[string]string, len(h.Files))
	for k, v := range h.Files {
		c.Files[k] = v
	}
	c.Dirs = slices.Clone(h.Dirs)
	c.Procs, c.Started = slices.Clone(h.Procs), slices.Clone(h.Started) // kill deletes in place
	c.Sizes = make(map[string]int64, len(h.Sizes))
	for k, v := range h.Sizes {
		c.Sizes[k] = v
	}
	c.Mtimes = make(map[string]int64, len(h.Mtimes))
	for k, v := range h.Mtimes {
		c.Mtimes[k] = v
	}
	c.Meta = make(map[string]string, len(h.Meta))
	for k, v := range h.Meta {
		c.Meta[k] = v
	}
	c.Links = maps.Clone(h.Links)
	c.Bulk = maps.Clone(h.Bulk)
	c.pv, c.rd, c.rdMemo, c.missing = nil, nil, nil, nil
	return &c
}

// ---- filesystem ----

type kind int

const (
	none kind = iota
	file
	dir
	link
)

func (h *Host) seed() uint64 {
	f := fnv.New64a()
	h.salt().Mix(f)
	f.Write([]byte(h.Hostname))
	return f.Sum64()
}

// salt is the seed of the host's world.
func (h *Host) salt() salt.S { return salt.For(h.World) }

func (h *Host) hash(s string) uint64 {
	f := fnv.New64a()
	h.salt().Mix(f)
	f.Write([]byte(h.Hostname + "\x00" + s))
	return f.Sum64()
}

// abs makes p absolute against the cwd and cleans it.
func (h *Host) abs(cwd, p string) string {
	if !strings.HasPrefix(p, "/") {
		p = cwd + "/" + p
	}
	return path.Clean(p)
}

// resolve follows symlinks in p's directories (and in p itself when follow is set), through chains.
func (h *Host) resolve(p string, follow bool) string {
	for i := 0; i < 8; i++ {
		r := h.resolveOnce(p, follow)
		if r == p {
			break
		}
		p = r
	}
	return p
}

func (h *Host) resolveOnce(p string, follow bool) string {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := ""
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur += "/" + part
		if cur == "/var/tmp" && h.NoexecTmp { // bound onto /tmp: the same directory
			cur = "/tmp"
		}
		if t, ok := h.linkOf(cur); ok && (follow || i < len(parts)-1) {
			if !strings.HasPrefix(t, "/") {
				t = path.Dir(cur) + "/" + t
			}
			cur = path.Clean(t)
		}
	}
	if cur == "" {
		return "/"
	}
	return cur
}

func (h *Host) kindOf(p string) kind {
	if strings.HasPrefix(p, "/proc/") {
		if k, ok := h.procKind(p); ok {
			return k
		}
	}
	if _, ok := h.Links[p]; ok {
		return link
	}
	if _, ok := h.Files[p]; ok {
		return file
	}
	if _, ok := h.Sizes[p]; ok {
		return file
	}
	if p == "/" || slices.Contains(h.Dirs, p) {
		return dir
	}
	for f := range h.Files {
		if strings.HasPrefix(f, p+"/") {
			return dir
		}
	}
	for f := range h.Sizes {
		if strings.HasPrefix(f, p+"/") {
			return dir
		}
	}
	if slices.ContainsFunc(h.Dirs, func(d string) bool { return strings.HasPrefix(d, p+"/") }) {
		return dir
	}
	return none
}

// stat follows links: what p is once resolved.
func (h *Host) stat(p string) (string, kind) {
	r := h.resolve(p, true)
	return r, h.kindOf(r)
}

// children lists the names directly under directory d.
func (h *Host) children(d string) []string {
	pre := strings.TrimSuffix(d, "/") + "/"
	seen := map[string]bool{}
	add := func(p string) {
		if strings.HasPrefix(p, pre) && len(p) > len(pre) {
			seen[strings.SplitN(p[len(pre):], "/", 2)[0]] = true
		}
	}
	for f := range h.Files {
		add(f)
	}
	for f := range h.Sizes {
		add(f)
	}
	for _, f := range h.Dirs {
		add(f)
	}
	for f := range h.Links {
		add(f)
	}
	if isProcPath(d) {
		for _, n := range h.procChildren(d) {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (h *Host) content(p string) string {
	if strings.HasPrefix(p, "/proc/") {
		if c, ok := h.procContent(p); ok {
			return c
		}
	}
	if _, ok := h.Links[p]; ok { // a link reads as what it points to (the resolver reads resolv.conf so)
		if r := h.resolve(p, true); r != p && h.kindOf(r) == file {
			return h.content(r)
		}
		return ""
	}
	if c, ok := h.made(p); ok {
		return c
	}
	if c, ok := h.Files[p]; ok {
		if s, ok := h.Bulk[p]; ok {
			return bulk.Get(s)
		}
		if logFiles[p] && c == "" && h.Mtimes[p] == 0 { // as rsyslog has it now, unless the session wrote it
			c, _ = h.sysLog(p, time.Now())
		} else if p == "/proc/loadavg" {
			c = h.procLoadavg(h.now())
		} else if p == "/proc/mounts" || p == "/proc/self/mounts" {
			c = h.procMounts()
		}
		return c
	}
	if n, ok := h.Sizes[p]; ok {
		// A binary: its format's header and padding, as much as anyone will read of it; a program's is ELF.
		b := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00\x01\x00\x00\x00")
		for ext, magic := range binMagic {
			if strings.HasSuffix(p, ext) {
				b = []byte(magic)
			}
		}
		return string(append(b, make([]byte, max(0, min(n, 4096)-int64(len(b))))...))
	}
	return ""
}

// made is the content of an image file the host keeps no bytes for (empty in Files, or only a size),
// made when read: the ssh host keys sshd presents, moduli, utmp, and the heads of the kernel and
// initrd images. ok is false for any other file, and for one the world wrote or the session changed.
func (h *Host) made(p string) (string, bool) {
	if h.Authored[p] || h.Mtimes[p] != 0 {
		return "", false
	}
	c, kept := h.Files[p]
	switch {
	case kept && c != "":
		return "", false
	case kept && strings.HasPrefix(p, "/etc/ssh/ssh_host_"):
		return hostKeyFile(h.World, h.Hostname, p)
	case kept && p == "/etc/ssh/moduli":
		return sshModuli(), true
	case kept && p == "/run/utmp":
		return h.utmp(), true
	case kept:
		return "", false
	}
	if _, ok := h.Sizes[p]; !ok {
		return "", false
	}
	if rel, ok := strings.CutPrefix(p, "/boot/vmlinuz-"); ok {
		return h.bzImage(rel), true
	}
	if strings.HasPrefix(p, "/boot/initrd.img-") {
		return h.initrdHead(p), true
	}
	if n, ok := h.Sizes[p]; ok && strings.HasPrefix(p, "/boot/efi/") { // shim, grub and the fallback: PE images
		return "MZ" + strings.Repeat("\x00", int(min(n, 4096))-2), true
	}
	return "", false
}

// utmp is /run/utmp as glibc lays it out (384-byte records): the boot and run level records
// systemd-update-utmp writes, a LOGIN record for each getty, and the live ssh login on pts/0.
func (h *Host) utmp() string {
	type rec struct {
		typ            uint16
		pid            int
		line, id, user string
		host           string
		at             time.Time
		session        int
		addr           string
	}
	boot := h.bootTime()
	recs := []rec{{typ: 2, line: "~", id: "~~", user: "reboot", host: h.Release(), at: boot}, // BOOT_TIME
		{typ: 1, pid: '5' | 'N'<<8, line: "~", id: "~~", user: "runlevel", host: h.Release(), // RUN_LVL: 5, from N
			at: boot.Add(time.Duration(9+h.mixed("utmp-runlevel")%12) * time.Second)}}
	for _, p := range h.Procs {
		if !strings.Contains(p.Cmd, "agetty") {
			continue
		}
		for _, f := range strings.Fields(p.Cmd) {
			if !strings.HasPrefix(f, "tty") {
				continue
			}
			id := strings.TrimPrefix(f, "tty")          // a virtual console's number
			if id == "" || id[0] < '0' || id[0] > '9' { // a serial line's last four letters
				id = f[max(0, len(f)-4):]
			}
			recs = append(recs, rec{typ: 6, pid: p.PID, line: f, id: id, user: "LOGIN", session: p.PID, // LOGIN_PROCESS
				at: boot.Add(time.Duration(6+h.mixed("utmp-"+f)%4) * time.Second)})
			break
		}
	}
	if h.live != nil {
		_, _, bash := h.login()
		recs = append(recs, rec{typ: 7, pid: bash, line: "pts/0", id: "ts/0", user: h.loginUser(), host: h.live.From, // USER_PROCESS
			at: time.Unix(h.live.Since, 0), session: bash, addr: h.live.From})
	}
	var out []byte
	for _, r := range recs {
		b := make([]byte, 384)
		binary.LittleEndian.PutUint16(b[0:], r.typ)
		binary.LittleEndian.PutUint32(b[4:], uint32(r.pid))
		copy(b[8:40], r.line)
		copy(b[40:44], r.id)
		copy(b[44:76], r.user)
		copy(b[76:332], r.host)
		binary.LittleEndian.PutUint32(b[336:], uint32(r.session))
		binary.LittleEndian.PutUint32(b[340:], uint32(r.at.Unix()))
		binary.LittleEndian.PutUint32(b[344:], uint32(h.mixed(fmt.Sprint("utmp-usec", r.typ, r.pid))%1000000))
		if a, err := netip.ParseAddr(r.addr); err == nil && a.Is4() {
			copy(b[348:352], a.AsSlice())
		}
		out = append(out, b...)
	}
	return string(out)
}

// prevRelease is the kernel the boot before last ran, which apt keeps installed beside the running one:
// "" when the running kernel is the image's own.
func (h *Host) prevRelease() string {
	_, _, steps := h.kernelSteps()
	if steps == 0 {
		return ""
	}
	var abi int
	var rest string
	for _, v := range []string{"6.8.0", "5.15.0"} {
		if k, err := fmt.Sscanf(h.Kernel, v+"-%d-%s", &abi, &rest); err == nil && k == 2 {
			return fmt.Sprintf("%s-%d-%s", v, abi+steps-1, rest)
		}
	}
	return ""
}

// kernelBuilt is when Ubuntu built the running kernel, or with prev the one before it.
func (h *Host) kernelBuilt(prev bool) time.Time {
	_, built, steps := h.kernelSteps()
	switch {
	case !prev && steps > 0:
		return h.kernelInstalled()
	case prev && steps > 1:
		return h.kernelInstalled().Add(-time.Duration(26*24*3600+h.hash("kbuild-prev")%(7*24*3600)) * time.Second)
	}
	return built
}

// kernelVersion is the version string built into kernel rel's image, as file shows it: uname -r, the
// builder and uname -v.
func (h *Host) kernelVersion(rel string) string {
	n, _, steps := h.kernelSteps()
	prev := rel != h.Release()
	if prev {
		steps--
	}
	builder := "lcy02-amd64-080" // /proc/version's
	if prev {
		builder = fmt.Sprintf("lcy02-amd64-%03d", 1+h.hash("buildd-prev")%120)
	}
	return fmt.Sprintf("%s (buildd@%s) #%d%s SMP %s", rel, builder, n+steps, h.kernelSuffix(), h.kernelBuilt(prev).Format("Mon Jan _2 15:04:05 UTC 2006"))
}

// bzImage is the head of /boot/vmlinuz-rel, as far as file and a reader of the header look: the EFI
// stub's MZ and PE signatures, the boot sector's 55 AA, the setup header and the version string.
func (h *Host) bzImage(rel string) string {
	b := make([]byte, 4096)
	copy(b, "MZ")
	pe := 0x40
	if strings.HasPrefix(rel, "5.") { // 6.1 dropped the message to anyone who boots it from DOS
		pe = 0x82
		copy(b[0x40:], "Use a boot loader.\r\n\nRemove disk and press any key to reboot...\r\n\x00")
	}
	binary.LittleEndian.PutUint32(b[0x3c:], uint32(pe))
	copy(b[pe:], "PE\x00\x00\x64\x86") // x86-64
	b[0x1f1] = 0x1b                    // setup sectors
	b[0x1f2] = 1                       // root read-only
	if n, ok := h.Sizes["/boot/vmlinuz-"+rel]; ok {
		binary.LittleEndian.PutUint32(b[0x1f4:], uint32(n/16))
	}
	binary.LittleEndian.PutUint16(b[0x1fa:], 0xffff) // normal VGA
	b[0x1fe], b[0x1ff], b[0x200], b[0x201] = 0x55, 0xaa, 0xeb, 0x6a
	copy(b[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(b[0x206:], 0x020f) // boot protocol 2.15
	binary.LittleEndian.PutUint16(b[0x20e:], 0x0d00) // the version string, from 0x200
	b[0x211] = 1                                     // loaded high
	copy(b[0xf00:], h.kernelVersion(rel)+"\x00")
	return string(b)
}

// initrdHead is the head of an initrd image: the uncompressed cpio of early CPU microcode that
// update-initramfs puts first, as file and cpio -t read it.
func (h *Host) initrdHead(p string) string {
	var b strings.Builder
	t := h.mtime(p).Unix()
	for i, name := range []string{".", "kernel", "kernel/x86", "kernel/x86/microcode"} {
		hdr := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", i+1, 0o40755, 0, 0, 2, t, 0, 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(hdr + name + "\x00")
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	return b.String() + strings.Repeat("\x00", 4096-b.Len())
}

// binMagic are the first bytes of data files the host has only a size for, by name ending.
// gzip from a pipe: no name, no time, made on Unix; a custom-format pg_dump 16 archive: 1.15, gzip-compressed.
// shortcut: every .gz has the pipe's header, though gzip -9 run on a file (a maze backup host's rotation cron,
// savelog's dpkg.status.N.gz) writes FLG 08, the file's mtime, XFL 02 and its name; vary it once a host records how each .gz was made.
var binMagic = map[string]string{".gz": "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", ".tgz": "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", ".zst": "\x28\xb5\x2f\xfd", ".xz": "\xfd7zXZ\x00",
	".dump": "PGDMP\x01\x0f\x00\x04\x08\x01\x01", ".pack": "PACK\x00\x00\x00\x02", ".idx": "\xfftOc\x00\x00\x00\x02", ".db": "SQLite format 3\x00",
	".sqlite": "SQLite format 3\x00", ".bak": "TAPE\x00\x00\x00\x00", ".tar": "", ".gpg": "\x99\x01\x8d\x04"}

func (h *Host) size(p string, k kind) int64 {
	switch {
	case isProcPath(p): // procfs reports 0 for all it has
		return 0
	case k == dir && h.tmpfs(p): // 40 bytes and 20 per entry
		return int64(40 + 20*len(h.children(p)))
	case k == dir:
		return 4096
	case k == link:
		t, _ := h.linkOf(p)
		return int64(len(t))
	}
	if n, ok := h.hostKeySize(p); ok { // the RSA key's files: ls, stat and find make no key
		return n
	}
	if s, ok := h.Bulk[p]; ok {
		return s.Size
	}
	if n, ok := h.Sizes[p]; ok {
		return n
	}
	return int64(len(h.content(p)))
}

// meta gives p's mode, owner and group. A path without its own entry takes owner and group
// from its nearest listed ancestor, and is private (0600/0700) under a private ancestor.
func (h *Host) meta(p string, k kind) (mode uint32, owner, group string) {
	if isProcPath(p) {
		return h.procMeta(p, k)
	}
	if k == link {
		return 0777, "root", "root"
	}
	if m, ok := h.Meta[p]; ok {
		f := strings.Fields(m)
		v, _ := strconv.ParseUint(f[0], 8, 32)
		return uint32(v), f[1], f[2]
	}
	mode, owner, group = 0644, "root", "root"
	if _, binary := h.Sizes[p]; k == dir || binary {
		mode = 0755
	}
	for a := path.Dir(p); ; a = path.Dir(a) {
		if m, ok := h.Meta[a]; ok {
			f := strings.Fields(m)
			v, _ := strconv.ParseUint(f[0], 8, 32)
			owner, group = f[1], f[2]
			if v&0o007 == 0 && v&0o1000 == 0 {
				mode &^= 0o077
			}
			break
		}
		if a == "/" {
			break
		}
	}
	return
}

// Account is the named user account, or nil.
func (h *Host) Account(name string) *User { return h.user(name) }

func (h *Host) user(name string) *User {
	for i := range h.Users {
		if h.Users[i].Name == name {
			return &h.Users[i]
		}
	}
	return nil
}

func (h *Host) gid(name string) int {
	for _, g := range h.Groups {
		if g.Name == name {
			return g.GID
		}
	}
	return -1
}

func (h *Host) groupName(gid int) string {
	for _, g := range h.Groups {
		if g.GID == gid {
			return g.Name
		}
	}
	return strconv.Itoa(gid)
}

// inGroup reports whether the run's user belongs to group g.
func (h *Host) inGroup(g string) bool {
	u := h.user(h.User)
	if u == nil {
		return false
	}
	return h.groupName(u.GID) == g || slices.Contains(u.Groups, g)
}

// can reports whether the run's user has permission bits want (4 read, 2 write, 1 exec) on p.
func (h *Host) can(p string, k kind, want uint32) bool {
	if h.User == "root" {
		return true
	}
	mode, owner, group := h.meta(p, k)
	switch {
	case owner == h.User:
		return (mode>>6)&want == want
	case h.inGroup(group):
		return (mode>>3)&want == want
	}
	return mode&want == want
}

// reachable reports whether every directory above p can be searched.
func (h *Host) reachable(p string) bool {
	if len(p) >= pathMax {
		return false
	}
	for a := path.Dir(p); ; a = path.Dir(a) {
		if !h.can(a, dir, 1) {
			return false
		}
		if a == "/" {
			return true
		}
	}
}

// errNo is a filesystem error with the strerror text a real command prints.
type errNo string

const (
	enoent    errNo = "No such file or directory"
	eacces    errNo = "Permission denied"
	eisdir    errNo = "Is a directory"
	enotdir   errNo = "Not a directory"
	enospc    errNo = "No space left on device"
	eexist    errNo = "File exists"
	enamelong errNo = "File name too long"
)

// pathMax is Linux's PATH_MAX: longer names fail before any lookup (and before any per-component walk).
const pathMax = 4096

func (e errNo) Error() string { return string(e) }

func (h *Host) read(p string) (string, error) {
	if len(p) >= pathMax {
		return "", enamelong
	}
	if d, ok := devRead(p); ok {
		return d, nil
	}
	r, k := h.stat(p)
	switch {
	case k == none:
		if !h.reachable(r) {
			return "", eacces
		}
		h.miss(p)
		return "", enoent
	case !h.reachable(r):
		return "", eacces
	case k == dir:
		return "", eisdir
	case !h.can(r, k, 4):
		return "", eacces
	}
	c := h.content(r)
	h.readB += len(c)
	return c, nil
}

// write stores data at p (appending when app is set), as the run's user, inside the quota.
func (h *Host) write(p, data string, app bool) error {
	if len(p) >= pathMax {
		return enamelong
	}
	r, k := h.stat(p)
	d := path.Dir(r)
	if _, dk := h.stat(d); dk != dir {
		if dk == none {
			return enoent
		}
		return enotdir
	}
	switch {
	case k == dir:
		return eisdir
	case !h.reachable(r):
		return eacces
	case k == none && !h.can(d, dir, 2|1):
		return eacces
	case k != none && !h.can(r, k, 2):
		return eacces
	case strings.HasPrefix(r, "/proc/") || strings.HasPrefix(r, "/sys/"):
		return eacces
	}
	if r == "/dev/null" {
		return nil
	}
	if s, ok := h.Bulk[r]; ok && app && data == "" { // touch: a new time, the same generated bytes
		h.change(r, Change{Tool: "bulk:" + s.Name, Size: s.Size, Meta: h.Changes[r].Meta})
		return nil
	}
	if app {
		data = h.content(r) + data
	}
	delete(h.Bulk, r) // written over: real bytes now, charged to the quota
	if len(data)-len(h.Files[r]) > h.Quota {
		return enospc
	}
	same := k != none && h.content(r) == data || h.holds(data) // the same bytes again, or a copy of a file here, are no new drop
	h.Quota -= len(data) - len(h.Files[r])
	h.Files[r] = data
	delete(h.Sizes, r)
	c := Change{Data: data}
	if !same && (strings.HasPrefix(data, "\x7fELF") || strings.HasPrefix(data, "MZ") || strings.HasPrefix(data, "#!")) {
		c.Exe = Inspect([]byte(data)) // a program: read what it is and names now, for telemetry and exec
	}
	if k == none {
		c.Meta = h.newMeta(0o666)
		h.Meta[r] = c.Meta
		h.dirTouched(d)
	} else if m, ok := h.Changes[r]; ok {
		c.Meta = m.Meta
	}
	h.change(r, c)
	return nil
}

// holds reports whether a file here has exactly these bytes. shortcut: an edited copy of the host's
// own script is a drop; diff against the host's files if one shows up in the feed.
func (h *Host) holds(data string) bool {
	if !strings.HasPrefix(data, "\x7fELF") && !strings.HasPrefix(data, "MZ") && !strings.HasPrefix(data, "#!") {
		return false // only a program can be a drop: spare the scan
	}
	for _, c := range h.Files {
		if c == data {
			return true
		}
	}
	return false
}

// dirTouched gives directory d the current time: an entry in it was created or removed.
func (h *Host) dirTouched(d string) {
	c, ok := h.Changes[d]
	if !ok || c.Gone {
		c = Change{Dir: true, Meta: h.Meta[d]}
	}
	c.Mtime = 0
	h.change(d, c)
}

// newMeta is the mode line for a path the run's user creates, after the umask.
func (h *Host) newMeta(base uint32) string {
	um, err := strconv.ParseUint(h.Umask, 8, 32)
	if err != nil {
		um = 0o022
	}
	g := h.User
	if u := h.user(h.User); u != nil {
		g = h.groupName(u.GID)
	}
	return fmt.Sprintf("%04o %s %s", base&^uint32(um), h.User, g)
}

// kill ends a process for this session: it leaves the list and stays gone in later requests.
func (h *Host) kill(pid int) {
	h.Procs = slices.DeleteFunc(h.Procs, func(p Proc) bool { return p.PID == pid })
	h.Started = slices.DeleteFunc(h.Started, func(p Started) bool { return p.PID == pid })
	h.change(fmt.Sprintf("/proc/%d", pid), Change{Gone: true})
}

// change records what a run did to p. Writes and new directories get the run's clock (after its
// sleeps) unless c says otherwise.
func (h *Host) change(p string, c Change) {
	if h.Changes == nil {
		h.Changes = map[string]Change{}
	}
	if h.Mtimes == nil {
		h.Mtimes = map[string]int64{}
	}
	if !c.Gone && c.Mtime == 0 {
		c.Mtime = h.now().Unix()
	}
	if c.Mtime != 0 {
		h.Mtimes[p] = c.Mtime
	}
	h.Changes[p] = c
}

func (h *Host) mkdir(p string) error {
	if len(p) >= pathMax {
		return enamelong
	}
	r, k := h.stat(p)
	switch {
	case k != none:
		return eexist
	case !h.reachable(r):
		return eacces
	}
	if _, dk := h.stat(path.Dir(r)); dk != dir {
		return enoent
	}
	if !h.can(path.Dir(r), dir, 2|1) {
		return eacces
	}
	h.Dirs = append(h.Dirs, r)
	h.Quota -= 64
	h.Meta[r] = h.newMeta(0o777)
	h.change(r, Change{Dir: true, Meta: h.Meta[r]})
	h.dirTouched(path.Dir(r))
	return nil
}

func (h *Host) remove(p string, recursive bool) error {
	if len(p) >= pathMax {
		return enamelong
	}
	r := h.resolve(p, false)
	k := h.kindOf(r)
	switch {
	case k == none:
		return enoent
	case k == dir && !recursive:
		return eisdir
	case !h.reachable(r) || !h.can(path.Dir(r), dir, 2|1):
		return eacces
	}
	if k == dir {
		for f := range h.Files {
			if strings.HasPrefix(f, r+"/") {
				_, owner, _ := h.meta(f, file)
				if owner != h.User && h.User != "root" {
					return eacces
				}
			}
		}
	}
	h.Apply(map[string]Change{r: {Gone: true}})
	delete(h.Sizes, r)
	h.change(r, Change{Gone: true})
	h.dirTouched(path.Dir(r))
	return nil
}

func fmtErr(cmd, p string, err error) string { return fmt.Sprintf("%s: %s: %v\n", cmd, p, err) }

// ReadFile reads p (relative to Cwd) as h.User: for the SQL engine's pg_read_file and COPY FROM a file.
func (h *Host) ReadFile(p string) (string, error) { return h.read(h.abs(h.Cwd, p)) }

// ReadDir lists directory p (relative to Cwd) as h.User, sorted: for the SQL engine's pg_ls_dir.
func (h *Host) ReadDir(p string) ([]string, error) {
	r, k := h.stat(h.abs(h.Cwd, p))
	switch {
	case k == none:
		return nil, enoent
	case k != dir:
		return nil, enotdir
	case !h.reachable(r) || !h.can(r, k, 4|1):
		return nil, eacces
	}
	names := h.children(r)
	sort.Strings(names)
	return names, nil
}

// WriteFile replaces p (relative to Cwd) as h.User: for COPY TO a file.
func (h *Host) WriteFile(p, data string) error {
	if h.Meta == nil {
		h.Meta = map[string]string{}
	}
	return h.write(h.abs(h.Cwd, p), data, false)
}

// IsNotExist reports whether err is a missing file.
func IsNotExist(err error) bool { return err == enoent }

// azure reports whether the host is an Azure VM, as its kernel flavour says.
func (h *Host) azure() bool { return strings.HasSuffix(h.Kernel, "-azure") }

// chrony: the company's Azure fleet syncs time with chronyd from the Hyper-V PTP clock in place of timesyncd.
func (h *Host) chrony() bool { return h.azure() && h.salt().Key("chrony")[0]%2 == 0 }

// kernelBuild is uname -v for the host's kernel.
func (h *Host) kernelBuild() string {
	n, built, steps := h.kernelSteps()
	if steps > 0 {
		built = h.kernelInstalled()
	}
	return fmt.Sprintf("#%d%s SMP %s", n+steps, h.kernelSuffix(), built.Format("Mon Jan _2 15:04:05 UTC 2006"))
}

// kernelInstalled is when the build the last updates before the boot installed was made: a few weeks
// before it went in.
func (h *Host) kernelInstalled() time.Time {
	return h.bootTime().Add(-time.Duration(9*24*3600+h.hash("kbuild")%(25*24*3600)) * time.Second)
}

func (h *Host) kernelSuffix() string {
	if strings.HasPrefix(h.Kernel, "6.8.0-") && h.azure() {
		return "~22.04.1-Ubuntu"
	}
	return "-Ubuntu"
}

// kernelSteps is the build number and date of Ubuntu's build of the persona's kernel (whose kernel line
// names the ABI below), and how many ABIs Ubuntu has shipped since, up to the build the updates before
// the last boot installed: about one a month, each build number the same few above its ABI.
func (h *Host) kernelSteps() (n int, built time.Time, steps int) {
	switch {
	case strings.HasPrefix(h.Kernel, "6.8.0-") && h.azure(): // linux-azure-6.8, 22.04's HWE kernel: 6.8.0-1021.25~22.04.1
		n, built = 25, time.Date(2025, 1, 16, 21, 37, 9, 0, time.UTC)
	case h.azure(): // 5.15.0-1075.84
		n, built = 84, time.Date(2024, 10, 11, 13, 42, 56, 0, time.UTC)
	default: // 5.15.0-126.136
		n, built = 136, time.Date(2024, 11, 6, 10, 38, 22, 0, time.UTC)
	}
	if t := h.kernelInstalled(); t.After(built) {
		steps = int(t.Sub(built) / (730 * time.Hour))
	}
	return
}

// Release is the running kernel (uname -r): the persona's, as far on as the updates installed
// before the last boot took it.
func (h *Host) Release() string {
	var abi int
	var rest string
	for _, v := range []string{"6.8.0", "5.15.0"} {
		if k, err := fmt.Sscanf(h.Kernel, v+"-%d-%s", &abi, &rest); err == nil && k == 2 {
			_, _, steps := h.kernelSteps()
			return fmt.Sprintf("%s-%d-%s", v, abi+steps, rest)
		}
	}
	return h.Kernel
}

// AuthTry is one failed ssh login: when (unix time), from where, and the user name given.
type AuthTry struct {
	At   int64  `json:"t"`
	IP   string `json:"ip"`
	Port int    `json:"p"`
	User string `json:"u"`
}

// Stat is what fs.stat tells h.User about p (links followed): ok false when it does not exist.
func (h *Host) Stat(p string) (isDir bool, size int64, mtime time.Time, readable, ok bool) {
	r, k := h.stat(path.Clean(p))
	if k == none {
		return false, 0, time.Time{}, false, false
	}
	readable = h.reachable(r) && h.can(r, k, 4)
	if k == file {
		size = h.size(r, k)
	}
	return k == dir, size, h.mtime(r), readable, true
}

// Realpath is p with its symbolic links resolved.
func (h *Host) Realpath(p string) string { return h.resolve(path.Clean(p), true) }

// Reachable reports whether h.User can search every directory above p (links followed), as
// stat and test -e need.
func (h *Host) Reachable(p string) bool { return h.reachable(h.resolve(path.Clean(p), true)) }
