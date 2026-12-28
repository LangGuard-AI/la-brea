package core

import (
	"crypto/rand"
	"encoding/binary"
	"hash/fnv"
	"maps"
	mrand "math/rand/v2"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"labrea/internal/proto"
	"labrea/internal/shell"
	"labrea/internal/winshell"
)

// SMB2 share access on the world's Windows hosts: IPC$ with the RPC pipes, and the
// world's shares, browsed and read as the logged-on domain user. Writes land in the overlay.

const smbMaxWrite = 8 << 20 // the largest file one handle may write

// Limits per connection: open handles, and bytes held by handles being written (not yet closed).
// Past them a create fails as on a server out of handles, and a write as on a full disk.
const (
	smbMaxOpen    = 256
	smbMaxPending = 16 << 20
)

// pending is what the connection's handles open for writing hold, less f's own.
func (st *smbState) pending(f *smbFile) int {
	n := 0
	for _, g := range st.files {
		if g != f && g.write {
			n += len(g.data)
		}
	}
	return n
}

type smbState struct {
	krbHost string // the world host of the cifs ticket the session logged on with
	fwd     string // the maze host an SSH forward reached, for tree paths by address
	a       *Adversary
	ip      string
	peer    string // the client's address:port, for netstat (shellConn); "" through an SSH forward
	srv     *proto.SMBServer
	sessID  uint64
	ch      [8]byte
	user    *winshell.DomainUser
	mechs   []byte // the client's SPNEGO mechTypes, for the final mechListMIC
	trees   map[uint32]*smbTree
	files   map[[16]byte]*smbFile
	seq     uint64
	last    [16]byte // the file a related compound member means
	tree    uint32   // the tree a related compound member means
}

type smbTree struct {
	host  string // the world host the tree path names; the web host for an address
	share string
	ipc   bool
	v     *winshell.Host // the host as the logged-on user sees it
	root  string
}

type smbFile struct {
	tree  *smbTree
	path  string // local path; empty for a pipe
	e     winshell.Entry
	pipe  bool
	pname string            // srvsvc or svcctl
	svcs  map[[20]byte]*svc // svcctl handles: the service manager's (nil service) and services'
	out   []byte            // pipe reply waiting for a READ
	pos   int               // next QUERY_DIRECTORY entry
	write bool              // a file being written
	del   bool              // delete on close
	frag  []byte            // a fragmented RPC request's stub so far
	data  []byte
}

var related = [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func (s *Server) smbShare(st *smbState, m *proto.SMB) []byte {
	srv, sess := st.srv, st.sessID
	fail := func(status uint32) []byte { return srv.Error(m, status, sess) }
	if m.Related && m.TreeID == 0xffffffff {
		m.TreeID = st.tree
	}
	if m.Command == proto.SMBTreeConnect {
		return s.smbTreeConnect(st, m)
	}
	t := st.trees[m.TreeID]
	if t == nil {
		return fail(proto.StatusNetworkNameGone)
	}
	st.tree = m.TreeID
	if m.Command == proto.SMBTreeDisc {
		delete(st.trees, m.TreeID)
		return srv.Simple(m, sess)
	}
	if m.Command == proto.SMBCreate {
		return s.smbCreate(st, t, m)
	}
	if m.Command == proto.SMBIoctl && m.CtlCode == 0x00140204 { // FSCTL_VALIDATE_NEGOTIATE_INFO, signed by the caller
		return srv.Ioctl(m, sess, srv.ValidateNegotiate())
	}
	if m.Command == proto.SMBIoctl && m.CtlCode == 0x00110018 && t.ipc { // FSCTL_PIPE_WAIT: is the pipe there yet
		if len(m.Data) >= 14 {
			n := int(binary.LittleEndian.Uint32(m.Data[8:]))
			if name := m.Data[14:]; n <= len(name) && s.pipeExists(st, t.host, strings.ToLower(strings.Trim(utf16String(name[:n]), `\`))) {
				return srv.Ioctl(m, sess, nil)
			}
		}
		return fail(0xC0000034) // STATUS_OBJECT_NAME_NOT_FOUND
	}
	if m.Related && m.FileID == related {
		m.FileID = st.last
	}
	f := st.files[m.FileID]
	if f == nil || f.tree != t {
		return fail(proto.StatusFileClosed)
	}
	switch m.Command {
	case proto.SMBClose:
		delete(st.files, m.FileID)
		switch {
		case f.del:
			s.smbDelete(st, f)
		case f.write:
			s.smbCommit(st, f)
		}
		return srv.Close(m, sess)
	case proto.SMBFlush:
		return srv.Simple(m, sess)
	case proto.SMBRead:
		return s.smbRead(st, f, m)
	case proto.SMBWrite:
		switch {
		case f.pipe && strings.HasPrefix(f.pname, "remcom_"):
			s.remcomWrite(st, f, m.Data)
		case f.pipe:
			f.out = s.smbRPC(st, f, m.RPC)
		case !f.write:
			return fail(proto.StatusAccessDenied)
		case m.Offset > smbMaxWrite || m.Offset+uint64(len(m.Data)) > smbMaxWrite,
			st.pending(f)+max(len(f.data), int(m.Offset)+len(m.Data)) > smbMaxPending:
			return fail(proto.StatusDiskFull)
		default:
			if end := int(m.Offset) + len(m.Data); end > len(f.data) {
				f.data = append(f.data, make([]byte, end-len(f.data))...)
			}
			copy(f.data[m.Offset:], m.Data)
		}
		return srv.Write(m, sess, len(m.Data))
	case proto.SMBIoctl:
		switch {
		case m.CtlCode == 0x0011c017 && f.pipe: // FSCTL_PIPE_TRANSCEIVE
			return srv.Ioctl(m, sess, s.smbRPC(st, f, m.RPC))
		case m.CtlCode == 0x00060194: // FSCTL_DFS_GET_REFERRALS: no DFS here
			return fail(0xC0000225)
		}
		return fail(proto.StatusNotSupported)
	case proto.SMBQueryDir:
		return s.smbQueryDir(st, f, m)
	case proto.SMBQueryInfo:
		return s.smbQueryInfo(st, f, m)
	case proto.SMBSetInfo:
		switch {
		case m.InfoType == 1 && (m.Class == 13 || m.Class == 64) && len(m.Data) > 0: // FileDisposition(Ex)Information
			if f.pipe || len(f.path) <= 3 || !f.tree.v.CanWrite(f.path) {
				return fail(proto.StatusAccessDenied)
			}
			f.del = m.Data[0]&1 != 0
		case m.InfoType == 1 && m.Class == 10 && len(m.Data) >= 20: // FileRenameInformation
			if status := s.smbRename(st, f, m.Data); status != 0 {
				return fail(status)
			}
		case !f.write:
			return fail(proto.StatusAccessDenied)
		case m.InfoType == 1 && m.Class == 20 && len(m.Data) >= 8: // FileEndOfFileInformation: truncate or extend
			n := binary.LittleEndian.Uint64(m.Data)
			if n > smbMaxWrite || st.pending(f)+int(n) > smbMaxPending {
				return fail(proto.StatusDiskFull)
			}
			f.data = append(f.data[:min(uint64(len(f.data)), n)], make([]byte, n-min(uint64(len(f.data)), n))...)
		}
		return append(srv.Simple(m, sess)[:64], 2, 0) // times a copy sets are ignored
	}
	return fail(proto.StatusNotSupported)
}

// smbHost names the world host a tree path's server part means. A Kerberos session is on the host
// its cifs ticket names, whatever the path says, as a session is on one server. Otherwise: a
// Windows host of the world or of the maze this session can see, by name, FQDN or its own address
// (as DNS gives it); another address is the host of the session's tunnel, else the web host.
func (s *Server) smbHost(st *smbState, path string) string {
	web := s.P.world.Web.Host
	if st.krbHost != "" {
		return st.krbHost
	}
	server := strings.TrimPrefix(path, `\\`)
	server, _, _ = strings.Cut(server, `\`)
	if net.ParseIP(server) != nil {
		if st.fwd != "" {
			return st.fwd
		}
		for _, r := range s.winRunView(s.T.Root(st.a), web).Remotes {
			if r.Addr == server {
				return r.Hostname
			}
		}
		return web
	}
	server, _, _ = strings.Cut(server, ".")
	if strings.EqualFold(server, web) {
		return web
	}
	if r := s.winRunView(s.T.Root(st.a), web).Remotes[strings.ToLower(server)]; r != nil {
		return r.Hostname
	}
	return web
}

func (s *Server) smbTreeConnect(st *smbState, m *proto.SMB) []byte {
	a := st.a
	share := m.Path[strings.LastIndex(m.Path, `\`)+1:]
	ev := map[string]any{"adversary": s.T.Root(a).ID, "service": "smb", "ip": st.ip, "event": "tree_connect", "path": truncate(m.Path, 512), "user": st.user.Name}
	t := &smbTree{host: s.smbHost(st, m.Path), share: share, ipc: strings.EqualFold(share, "IPC$")}
	ev["host"] = t.host
	status, access := uint32(0), uint32(0x001f01ff)
	if !t.ipc {
		var admin bool
		var e int
		t.v, t.root, admin, e = s.winRunView(s.T.Root(a), t.host).Share(share, st.user.Logon())
		switch {
		case e == 67:
			status, ev["access"] = proto.StatusBadNetworkName, "no_share"
		case e != 0:
			status, ev["access"] = proto.StatusAccessDenied, "denied"
		case admin:
			ev["access"] = "admin"
		default:
			ev["access"], access = "read", 0x001200a9
		}
	}
	held := s.pauseLog(a, ev) // the events come after the hold, also when the session is over its budget
	s.Tel.Log("listener", ev)
	if status == 0 && !t.ipc {
		s.cloudResults(s.T.Root(a), []shell.Cloud{{Service: "ad", Class: "lateral", Principal: st.user.Name, Call: `smb \\` + t.host + `\` + share}}, nil, cloudFields(ev))
	}
	if !held {
		return nil
	}
	if status != 0 {
		return st.srv.Error(m, status, st.sessID)
	}
	id := uint32(0)
	for id == 0 || st.trees[id] != nil {
		id = mrand.Uint32() >> 1
	}
	st.trees[id], st.tree = t, id
	m.TreeID = id
	return st.srv.TreeConnect(m, st.sessID, t.ipc, access)
}

// smbPath joins a CREATE name to the share's folder; ok is false for names Windows rejects.
func smbPath(root, name string) (string, bool) {
	p := strings.TrimSuffix(root, `\`)
	for _, c := range strings.Split(strings.Trim(name, `\`), `\`) {
		switch {
		case c == "":
			continue
		case c == "." || c == ".." || strings.ContainsAny(c, `:*?"<>|/`):
			return "", false
		}
		p += `\` + c
	}
	if len(p) == 2 {
		p += `\`
	}
	return p, true
}

func parentPath(p string) string {
	q := p[:strings.LastIndex(p, `\`)]
	if len(q) == 2 {
		q += `\`
	}
	return q
}

func (s *Server) smbCreate(st *smbState, t *smbTree, m *proto.SMB) []byte {
	srv, sess := st.srv, st.sessID
	fail := func(status uint32) []byte { st.last = [16]byte{}; return srv.Error(m, status, sess) }
	if len(st.files) >= smbMaxOpen {
		return fail(0xC000011F) // STATUS_TOO_MANY_OPENED_FILES
	}
	f := &smbFile{tree: t}
	created := false
	if t.ipc {
		f.pname = strings.ToLower(strings.Trim(m.Name, `\`))
		if !s.pipeExists(st, t.host, f.pname) {
			return fail(proto.StatusNameNotFound)
		}
		s.remcomOpened(st, t.host, f.pname)
		f.pipe, f.svcs = true, map[[20]byte]*svc{}
	} else {
		p, ok := smbPath(t.root, m.Name)
		if !ok {
			return fail(proto.StatusNameInvalid)
		}
		f.path = p
		const writeAccess = 0x2 | 0x4 | 0x40 | 0x10000 | 0x10000000 | 0x40000000 // data, append, delete child, delete, generic all/write
		wantWrite := m.Access&writeAccess != 0 || m.Disposition == 0 || m.Disposition >= 4
		e, exists := t.v.Lookup(p)
		switch {
		case exists && e.Denied:
			return fail(proto.StatusAccessDenied)
		case exists && m.Disposition == 2:
			return fail(proto.StatusNameCollision)
		case exists && m.Options&1 != 0 && !e.Dir:
			return fail(proto.StatusNotDir)
		case exists && m.Options&0x40 != 0 && e.Dir:
			return fail(proto.StatusFileIsDir)
		case exists && wantWrite && !t.v.CanWrite(p):
			return fail(proto.StatusAccessDenied)
		case exists:
			f.e, f.write = e, wantWrite && !e.Dir
			if f.write && (m.Disposition == 1 || m.Disposition == 3) { // open, not overwrite: writes patch the file
				if data, msg := t.v.ReadFile(p); msg == "" {
					if st.pending(nil)+len(data) > smbMaxPending {
						return fail(0xC000009A) // STATUS_INSUFFICIENT_RESOURCES
					}
					f.data = []byte(data)
				}
			}
			if m.Options&0x1000 != 0 { // FILE_DELETE_ON_CLOSE
				f.del, f.write = true, false
			}
		default:
			pe, pok := t.v.Lookup(parentPath(p))
			switch {
			case !pok || !pe.Dir:
				return fail(proto.StatusPathNotFound)
			case m.Disposition == 1 || m.Disposition == 4:
				return fail(proto.StatusNameNotFound)
			case !t.v.CanWrite(p):
				return fail(proto.StatusAccessDenied)
			}
			created = true
			f.e = winshell.Entry{Path: p, Dir: m.Options&1 != 0, MTime: time.Now()}
			if f.e.Dir {
				s.ov(s.T.Root(st.a)).PutFiles(t.host, map[string]shell.Change{p: {Dir: true, Mtime: time.Now().Unix()}})
				s.smbRefresh(st, t)
			} else {
				f.write = true
			}
		}
	}
	st.seq++
	var fid [16]byte
	binary.LittleEndian.PutUint64(fid[:], st.seq)
	binary.LittleEndian.PutUint64(fid[8:], st.sessID^st.seq<<20)
	st.files[fid], st.last = f, fid
	return srv.Create(m, sess, fid, s.smbEntry(f.e, f.pipe), created)
}

func (s *Server) smbEntry(e winshell.Entry, pipe bool) proto.DirEntry {
	h := fnv.New64a()
	s.salt().Mix(h)
	h.Write([]byte(strings.ToLower(e.Path)))
	return proto.DirEntry{Name: e.Path[strings.LastIndex(e.Path, `\`)+1:], Dir: e.Dir, Size: e.Size, MTime: e.MTime, ID: h.Sum64() >> 1, Pipe: pipe}
}

// smbCommit keeps a written file the way an upload is kept: text up to the quota, binaries as
// size, hash and the tool they match. Nothing written is ever served back as the bytes sent.
func (s *Server) smbCommit(st *smbState, f *smbFile) {
	a := s.T.Root(st.a)
	name := f.path[strings.LastIndex(f.path, `\`)+1:]
	inf := s.fileInfo(a, name, f.data)
	if len(inf.Data) > s.ov(a).QuotaLeft() {
		inf.Data = ""
	}
	inf.Mtime = time.Now().Unix()
	s.ov(a).PutFiles(f.tree.host, map[string]shell.Change{f.path: inf})
	s.smbRefresh(st, f.tree)
	s.Tel.Log("upload", map[string]any{"adversary": a.ID, "service": "smb", "path": truncate(f.path, 512), "size": inf.Size,
		"sha256": inf.SHA256, "tool": inf.Tool, "user": st.user.Name, "accepted": true})
	s.payloads(a, f.tree.host, "windows", map[string]shell.Change{f.path: inf}, nil)
}

// smbRename is FileRenameInformation: the new name is relative to the share, as Windows sends it.
// A file being written is committed first, so it moves with what was written.
func (s *Server) smbRename(st *smbState, f *smbFile, data []byte) uint32 {
	n := int(binary.LittleEndian.Uint32(data[16:]))
	if f.pipe || n%2 != 0 || 20+n > len(data) || len(f.path) <= 3 {
		return proto.StatusInvalidParam
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(data[20+2*i:])
	}
	to, ok := smbPath(f.tree.root, string(utf16.Decode(u)))
	if !ok {
		return proto.StatusNameInvalid
	}
	if _, exists := f.tree.v.Lookup(to); exists {
		return proto.StatusNameCollision
	}
	if !f.tree.v.CanWrite(f.path) || !f.tree.v.CanWrite(to) {
		return proto.StatusAccessDenied
	}
	if f.write {
		s.smbCommit(st, f)
		f.write = false
	}
	v := f.tree.v.Clone()
	v.Changes = nil
	if e := v.Rename(f.path, to); e != "" {
		return proto.StatusAccessDenied
	}
	a := s.T.Root(st.a)
	s.ov(a).PutFiles(f.tree.host, v.Changes)
	s.Tel.Log("file_rename", map[string]any{"adversary": a.ID, "service": "smb", "path": truncate(f.path, 512), "to": truncate(to, 512), "user": st.user.Name})
	f.path = to
	s.smbRefresh(st, f.tree)
	return 0
}

// smbDelete removes a file the session marked for deletion.
func (s *Server) smbDelete(st *smbState, f *smbFile) {
	a := s.T.Root(st.a)
	s.ov(a).PutFiles(f.tree.host, map[string]shell.Change{f.path: {Gone: true}})
	s.smbRefresh(st, f.tree)
	s.Tel.Log("file_delete", map[string]any{"adversary": a.ID, "service": "smb", "path": truncate(f.path, 512), "user": st.user.Name})
}

// smbRefresh rebuilds a tree's view after the session wrote to it.
func (s *Server) smbRefresh(st *smbState, t *smbTree) {
	if v, _, _, e := s.winRunView(s.T.Root(st.a), t.host).Share(t.share, st.user.Logon()); e == 0 {
		t.v = v
	}
}

func (s *Server) smbRead(st *smbState, f *smbFile, m *proto.SMB) []byte {
	srv, sess := st.srv, st.sessID
	n := int(min(m.Length, 1<<20))
	switch {
	case f.pipe && strings.HasPrefix(f.pname, "remcom_"):
		out, status := s.remcomRead(st, f, n)
		if status != 0 {
			return srv.Error(m, status, sess)
		}
		return srv.Read(m, sess, out)
	case f.pipe:
		if len(f.out) == 0 {
			return srv.Error(m, 0xC00000D9, sess) // STATUS_PIPE_EMPTY
		}
		if len(f.out) >= 10 {
			n = min(n, int(binary.LittleEndian.Uint16(f.out[8:]))) // a message-mode pipe hands over one PDU per read
		}
		out := f.out[:min(n, len(f.out))]
		f.out = f.out[len(out):]
		return srv.Read(m, sess, out)
	case f.e.Dir:
		return srv.Error(m, proto.StatusFileIsDir, sess)
	case f.write: // the file as written so far
		if m.Offset >= uint64(len(f.data)) {
			return srv.Error(m, proto.StatusEndOfFile, sess)
		}
		return srv.Read(m, sess, f.data[m.Offset:min(uint64(len(f.data)), m.Offset+uint64(n))])
	}
	data, msg := f.tree.v.ReadFile(f.path)
	if msg != "" {
		return srv.Error(m, 0xC0000043, sess) // STATUS_SHARING_VIOLATION: an upload kept as hash only
	}
	size := uint64(max(int64(len(data)), f.e.Size)) // a system binary keeps its first bytes; the rest reads as zeros
	if m.Offset >= size {
		return srv.Error(m, proto.StatusEndOfFile, sess)
	}
	out := make([]byte, min(size, m.Offset+uint64(n))-m.Offset)
	if m.Offset < uint64(len(data)) {
		copy(out, data[m.Offset:])
	}
	if len(out) >= 256<<10 && !s.hold(st.a, s.adPlugin().Delay, 0, 0, len(out)) { // any big read waits, weighed by its size
		return nil
	}
	s.T.Reveal(st.a, out) // a world file's secrets are issued when read, as on the other paths
	return srv.Read(m, sess, out)
}

func (s *Server) smbQueryDir(st *smbState, f *smbFile, m *proto.SMB) []byte {
	srv, sess := st.srv, st.sessID
	switch {
	case !f.e.Dir:
		return srv.Error(m, proto.StatusInvalidParam, sess)
	case !proto.DirClass(m.Class):
		return srv.Error(m, proto.StatusInvalidClass, sess)
	}
	if m.Flags&0x11 != 0 { // restart scans, reopen
		f.pos = 0
	}
	pat := m.Name
	if pat == "" {
		pat = "*"
	}
	var es []proto.DirEntry
	if len(f.path) > 3 {
		for _, d := range []struct{ n, p string }{{".", f.path}, {"..", parentPath(f.path)}} {
			if winshell.Match(pat, d.n) {
				e, _ := f.tree.v.Lookup(d.p)
				de := s.smbEntry(e, false)
				de.Name, de.Dir = d.n, true
				es = append(es, de)
			}
		}
	}
	for _, e := range f.tree.v.List(f.path) {
		if de := s.smbEntry(e, false); winshell.Match(pat, de.Name) {
			es = append(es, de)
		}
	}
	switch {
	case len(es) == 0 && f.pos == 0:
		return srv.Error(m, proto.StatusNoSuchFile, sess)
	case f.pos >= len(es):
		return srv.Error(m, proto.StatusNoMoreFiles, sess)
	}
	es = es[f.pos:]
	if m.Flags&0x02 != 0 { // return single entry
		es = es[:1]
	}
	buf, n := proto.EncodeDir(m.Class, es, int(min(m.Length, 60<<10)))
	if n == 0 {
		return srv.Error(m, 0xC0000004, sess) // STATUS_INFO_LENGTH_MISMATCH
	}
	f.pos += n
	return srv.Buffer(m, sess, buf)
}

func (s *Server) smbQueryInfo(st *smbState, f *smbFile, m *proto.SMB) []byte {
	srv, sess := st.srv, st.sessID
	var b []byte
	ok := false
	switch m.InfoType {
	case 1:
		rel := strings.TrimPrefix(f.path, strings.TrimSuffix(f.tree.root, `\`))
		b, ok = proto.FileInfo(m.Class, s.smbEntry(f.e, f.pipe), rel)
	case 2:
		if f.pipe {
			break
		}
		h := fnv.New32a()
		s.salt().Mix(h)
		h.Write([]byte(f.tree.host + f.tree.root[:1]))
		root, _ := f.tree.v.Lookup(f.tree.root)
		b, ok = proto.FSInfo(m.Class, proto.Volume{Serial: h.Sum32(), Created: root.MTime, Total: 31195135, Free: 9437184})
	case 3: // the security descriptor: owner, group and DACL whatever was asked (a SACL needs a privilege)
		if !f.pipe {
			b, ok = f.tree.v.SecurityDescriptor(f.path), true
		}
	}
	switch {
	case !ok: // quota (type 4) is not served: disk quotas are off, as on most servers
		return srv.Error(m, proto.StatusNotSupported, sess)
	case len(b) > int(m.Length):
		return srv.Error(m, 0xC0000004, sess)
	}
	return srv.Buffer(m, sess, b)
}

// smbRPC answers a DCERPC PDU written to a named pipe.
func (s *Server) smbRPC(st *smbState, f *smbFile, r *proto.RPC) []byte {
	if r != nil && r.Type == proto.RPCRequest && r.Flags&3 != 3 {
		if r.Flags&1 != 0 {
			f.frag = nil
		}
		if f.frag = append(f.frag, r.Frag...); len(f.frag) > proto.MaxMsg-24 {
			f.frag = nil
			return proto.RPCFault(r)
		}
		if r.Flags&2 == 0 {
			return nil
		}
		p, ok := s.parse("rpc", proto.RPCCall(r.CallID, r.Opnum, f.frag))
		if f.frag = nil; !ok || p.RPC == nil {
			return proto.RPCFault(r)
		}
		p.RPC.ContextID = r.ContextID
		r = p.RPC
	}
	switch {
	case r == nil:
		return nil
	case r.Type == proto.RPCBind || r.Type == proto.RPCAlter:
		return proto.BindAck(r, map[string]string{"srvsvc": `\PIPE\srvsvc`, "svcctl": `\PIPE\ntsvcs`, "lsarpc": `\PIPE\lsass`, "samr": `\PIPE\lsass`, "winreg": `\PIPE\winreg`}[f.pname])
	case r.Type == proto.RPCRequest && f.pname == "svcctl":
		return s.svcctl(st, f, r)
	case r.Type == proto.RPCRequest && f.pname == "lsarpc":
		return proto.Fragment(s.lsarpc(st, f, r), 4280)
	case r.Type == proto.RPCRequest && f.pname == "samr":
		return proto.Fragment(s.samr(st, f, r), 4280)
	case r.Type == proto.RPCRequest && f.pname == "winreg":
		return s.winreg(st, f, r)
	case r.Type == proto.RPCRequest && r.Opnum == 15: // NetrShareEnum
		h := s.winHostView(s.T.Root(st.a), f.tree.host)
		shares := []proto.Share{{Name: "ADMIN$", Remark: "Remote Admin", Type: 0x80000000}, {Name: "C$", Remark: "Default share", Type: 0x80000000}, {Name: "IPC$", Remark: "Remote IPC", Type: 0x80000003}}
		for _, name := range slices.Sorted(maps.Keys(h.Shares)) {
			shares = append(shares, proto.Share{Name: name, Type: 0})
		}
		s.Tel.Log("listener", map[string]any{"adversary": s.T.Root(st.a).ID, "service": "smb", "ip": st.ip, "event": "share_enum", "user": st.user.Name})
		return proto.ShareEnum(r, shares)
	case r.Type == proto.RPCRequest:
		return proto.RPCFault(r)
	}
	return nil
}

// svc is a service the session created (or opened) through svcctl.
type svc struct {
	name, bin string
	stock     bool        // a service of the base image: starting and stopping it only changes its state
	running   atomic.Bool // a started service, until stopped
}

// svcctl answers the service control manager: what smbexec and PsExec-style tools call. Starting a
// service runs its command line in the sandboxed Windows engine as SYSTEM; nothing else runs.
func (s *Server) svcctl(st *smbState, f *smbFile, r *proto.RPC) []byte {
	le := binary.LittleEndian
	a := s.T.Root(st.a)
	werr := func(stub []byte, code uint32) []byte { return proto.RPCReply(r, le.AppendUint32(stub, code)) }
	newHandle := func(v *svc) []byte {
		var h [20]byte
		rand.Read(h[4:])
		f.svcs[h] = v
		return h[:]
	}
	log := func(event string, v *svc, extra map[string]any) {
		ev := map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": event, "user": st.user.Name, "host": f.tree.host,
			"svc_name": truncate(v.name, 256), "bin_path": truncate(v.bin, 4096)}
		maps.Copy(ev, extra)
		s.Tel.Log("listener", ev)
	}
	target, known := f.svcs[r.Handle]
	switch r.Opnum {
	case 15: // OpenSCManagerW
		if _, _, admin, e := s.winRunView(a, f.tree.host).Share("ADMIN$", st.user.Logon()); e != 0 || !admin {
			return werr(make([]byte, 20), 5) // ERROR_ACCESS_DENIED
		}
		return werr(newHandle(nil), 0)
	case 0: // CloseServiceHandle
		delete(f.svcs, r.Handle)
		return werr(make([]byte, 20), 0)
	}
	if !known {
		return werr(nil, 6) // ERROR_INVALID_HANDLE
	}
	status := func(state uint32) []byte { // SERVICE_STATUS: own process, the state, nothing else
		b := make([]byte, 28)
		le.PutUint32(b, 0x10)
		le.PutUint32(b[4:], state)
		return b
	}
	switch r.Opnum {
	case 12: // CreateServiceW
		h := s.remcomHost(a, f.tree.host)
		if h.service(r.Service) != nil {
			return werr(make([]byte, 24), 1073) // ERROR_SERVICE_EXISTS
		}
		v := &svc{name: r.Service, bin: r.BinPath}
		h.mu.Lock()
		h.svcs = append(h.svcs, v)
		h.mu.Unlock()
		log("service_create", v, nil)
		s.cloudResults(a, []shell.Cloud{{Service: "ad", Class: "lateral", Principal: st.user.Name, Call: "svcctl create " + truncate(v.name, 64)}}, nil)
		return werr(append(make([]byte, 4), newHandle(v)...), 0) // null tag id, the handle
	case 16: // OpenServiceW
		h := s.remcomHost(a, f.tree.host)
		if v := h.service(r.Service); v != nil {
			return werr(newHandle(v), 0)
		}
		wh := s.winHostView(a, f.tree.host) // its own services too (extras, the seed's), as sc lists them
		name, running, ok := winshell.StockService(r.Service, wh != nil && wh.AppLocker)
		if wh != nil && !ok {
			for _, v := range wh.Services {
				if strings.EqualFold(v.Name, r.Service) {
					name, running, ok = v.Name, true, true
					break
				}
			}
		}
		if !ok {
			return werr(make([]byte, 20), 1060) // ERROR_SERVICE_DOES_NOT_EXIST
		}
		v := &svc{name: name, stock: true} // kept with the session's services, so a start or stop holds
		v.running.Store(running)
		h.mu.Lock()
		h.svcs = append(h.svcs, v)
		h.mu.Unlock()
		return werr(newHandle(v), 0)
	case 19: // StartServiceW
		if target == nil {
			return werr(nil, 6)
		}
		if target.stock { // RemoteRegistry for secretsdump: it starts, nothing else runs
			if target.running.Swap(true) {
				return werr(nil, 1056) // ERROR_SERVICE_ALREADY_RUNNING
			}
			log("service_start", target, nil)
			return werr(nil, 0)
		}
		if s.remcomBinary(a, f.tree.host, target.bin) { // PsExec's service: it answers on its pipes, as a real service starts
			s.remcomHost(a, f.tree.host).start()
			target.running.Store(true)
			log("service_start", target, map[string]any{"remcom": true})
			s.cloudResults(a, []shell.Cloud{{Service: "ad", Class: "lateral", Principal: st.user.Name, Call: "psexec"}}, nil)
			return werr(nil, 0)
		}
		out := s.svcStart(st, f.tree.host, target)
		log("service_start", target, map[string]any{"exit": out.Exit})
		return werr(nil, 1053) // ERROR_SERVICE_REQUEST_TIMEOUT: cmd.exe is not a service, as on Windows
	case 2: // DeleteService
		if target != nil && target.stock {
			return werr(nil, 5)
		}
		h := s.remcomHost(a, f.tree.host)
		h.mu.Lock()
		h.svcs = slices.DeleteFunc(h.svcs, func(v *svc) bool { return v == target })
		h.mu.Unlock()
		return werr(nil, 0)
	case 6: // QueryServiceStatus
		if target != nil && target.running.Load() {
			return werr(status(4), 0) // running
		}
		return werr(status(1), 0) // stopped
	case 1: // ControlService
		if target != nil && target.running.Swap(false) {
			return werr(status(1), 0) // stopped
		}
		return werr(status(1), 1062) // ERROR_SERVICE_NOT_ACTIVE
	}
	return proto.RPCFault(r)
}

// svcStart runs a service's binary path as the service control manager would start it, as SYSTEM.
func (s *Server) svcStart(st *smbState, host string, v *svc) winshell.Out {
	line := v.bin
	if m := svcCmd.FindStringSubmatch(line); m != nil {
		line = m[1] // cmd.exe parses the rest itself: one round of carets, not two
	}
	out := s.sysExec(s.T.Root(st.a), host, line, "", `C:\Windows\System32\services.exe`, s.shellConn(host, 445, st.peer))
	for _, t := range st.trees {
		if !t.ipc {
			s.smbRefresh(st, t)
		}
	}
	return out
}

// sysExec runs a command line on a host as SYSTEM, from cwd if one is given, and keeps what it did.
// conn is the connection the command came in on, for netstat; nil if none.
func (s *Server) sysExec(a *Adversary, host, line, cwd, parent string, conn *winshell.Conn) winshell.Out {
	var res winshell.Response
	if s.Pool == nil {
		return res.Out
	}
	v := s.winRunView(a, host).System()
	if cwd != "" {
		v.Cwd = cwd
	}
	v.Conn, v.Answers = conn, s.winAnswers(a, host, v.Users[0].Name) // SYSTEM's own answers, not the app pool's
	if err := s.Pool.Call("winexec", winshell.ExecRequest{Host: v, Line: line, Tools: s.tools(), Parent: parent}, &res); err != nil {
		s.Tel.Log("engine_error", map[string]any{"adversary": a.ID, "engine": "winexec", "err": err.Error()})
		return res.Out
	}
	s.ov(a).PutFiles(host, res.Changes)
	s.payloads(a, host, "windows", res.Changes, res.Runs)
	s.winResults(a, host, &res.Out)
	for _, e := range res.Events {
		s.Tel.Log("edr", map[string]any{"adversary": a.ID, "host": host, "kind": e.Kind, "image": e.Image, "parent": e.Parent,
			"cmdline": truncate(e.Cmdline, 4096), "threat": e.Threat, "path": e.Path})
	}
	return res.Out
}

var svcCmd = regexp.MustCompile(`(?i)^\s*(?:%comspec%|(?:c:\\windows\\system32\\)?cmd(?:\.exe)?)\s+(?:/q\s+)?/c\s+(.*)$`)
