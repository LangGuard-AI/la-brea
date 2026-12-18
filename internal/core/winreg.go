package core

import (
	"crypto/rand"
	"encoding/binary"
	"strings"

	"labrea/internal/proto"
	"labrea/internal/shell"
)

// winreg answers remote registry calls: open HKLM keys (SAM and SECURITY only at their top), read
// class names (the boot key) and values, save a hive to a file the caller then reads over ADMIN$, close.
func (s *Server) winreg(st *smbState, f *smbFile, r *proto.RPC) []byte {
	a := s.T.Root(st.a)
	host := f.tree.host
	h := s.winRunView(a, host)
	le := binary.LittleEndian
	werr := func(stub []byte, code uint32) []byte { return proto.RPCReply(r, le.AppendUint32(stub, code)) }
	open := func(path string) []byte {
		var hd [20]byte
		rand.Read(hd[4:])
		f.svcs[hd] = &svc{name: path}
		return hd[:]
	}
	switch r.Opnum {
	case 2: // OpenLocalMachine
		if _, _, admin, e := h.Share("ADMIN$", st.user.Logon()); e != 0 || !admin { // winreg's pipe ACL: administrators
			return werr(make([]byte, 20), 5) // ERROR_ACCESS_DENIED
		}
		return werr(open("hklm"), 0)
	case 5: // BaseRegCloseKey
		delete(f.svcs, r.Handle)
		return werr(make([]byte, 20), 0)
	}
	k, ok := f.svcs[r.Handle]
	if !ok || k == nil {
		return werr(nil, 6) // ERROR_INVALID_HANDLE
	}
	sub := strings.ToLower(strings.Trim(k.name+`\`+r.Service, `\`))
	switch r.Opnum {
	case 15, 6: // BaseRegOpenKey, BaseRegCreateKey (of a key that exists)
		if key, denied := h.RegKey(sub); key == nil {
			if r.Opnum == 6 || denied { // a new key needs write access the hives' ACLs do not give remote callers
				if r.Opnum == 6 {
					return werr(make([]byte, 24), 5)
				}
				return werr(make([]byte, 20), 5)
			}
			return werr(make([]byte, 20), 2) // ERROR_FILE_NOT_FOUND
		}
		if r.Opnum == 6 {
			return werr(append(open(sub), 0, 0, 2, 0, 2, 0, 0, 0), 0) // [unique] disposition: REG_OPENED_EXISTING_KEY
		}
		return werr(open(sub), 0)
	case 16: // BaseRegQueryInfoKey
		class := ""
		if key, _ := h.RegKey(k.name); key != nil {
			class = key.Class()
		}
		return werr(proto.RegInfo(class), 0)
	case 17: // BaseRegQueryValue
		key, _ := h.RegKey(k.name)
		if key == nil {
			return werr(make([]byte, 16), 2)
		}
		typ, data, ok := key.Value(r.Service)
		if !ok {
			return werr(make([]byte, 16), 2) // ERROR_FILE_NOT_FOUND
		}
		return werr(proto.RegValue(typ, data), 0)
	case 20: // BaseRegSaveKey
		p, ch, code := h.SaveKey(strings.TrimPrefix(k.name, `hklm\`), r.Service)
		if code != 0 {
			return werr(nil, uint32(code))
		}
		a.Overlay.PutFiles(host, map[string]shell.Change{p: ch})
		for _, t := range st.trees {
			if !t.ipc {
				s.smbRefresh(st, t)
			}
		}
		s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": "hive_save", "user": st.user.Name,
			"key": k.name, "path": truncate(p, 512)})
		s.cloudResults(a, []shell.Cloud{{Service: "ad", Class: "deep", Principal: st.user.Name, Call: "winreg save " + k.name}}, nil)
		return werr(nil, 0)
	}
	return proto.RPCFault(r)
}
