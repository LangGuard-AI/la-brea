package core

import (
	"crypto/rand"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
	"time"

	"labrea/internal/proto"
)

// samr handle kinds, kept in byte 4 of the handle's GUID; the handle must also be in f.svcs.
const (
	samServer = 1 + iota
	samDomain
	samBuiltin
	samUser
)

var samLocal = map[uint32]string{500: "Administrator", 501: "Guest", 503: "DefaultAccount", 504: "WDAGUtilityAccount"}

// samr answers the SAMR calls user listing makes against the tree host's local accounts:
// connect, list and look up domains, open one, list its users, open and query each, close.
func (s *Server) samr(st *smbState, f *smbFile, r *proto.RPC) []byte {
	a := s.T.Root(st.a)
	h := s.winRunView(a, f.tree.host)
	reply := func(stub []byte, status uint32) []byte {
		return proto.RPCReply(r, binary.LittleEndian.AppendUint32(stub, status))
	}
	open := func(kind byte, rid uint32) []byte {
		var hd [20]byte
		rand.Read(hd[4:])
		hd[4] = kind
		binary.LittleEndian.PutUint32(hd[8:], rid)
		f.svcs[hd] = nil
		if r.Opnum == 64 { // Connect5: OutVersion 1, revision info (tag 1, revision 3, no features) first
			return reply(append([]byte{1, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0}, hd[:]...), 0)
		}
		return reply(hd[:], 0)
	}
	switch r.Opnum {
	case 0, 57, 62, 64: // SamrConnect, Connect2, Connect4, Connect5
		if _, _, admin, e := h.Share("ADMIN$", st.user.Logon()); e != 0 || !admin { // RestrictRemoteSAM: administrators only
			return reply(make([]byte, 20), 0xC0000022) // STATUS_ACCESS_DENIED
		}
		return open(samServer, 0)
	case 1: // SamrCloseHandle
		delete(f.svcs, r.Handle)
		return reply(make([]byte, 20), 0)
	}
	if _, ok := f.svcs[r.Handle]; !ok {
		return reply(nil, 0xC0000008) // STATUS_INVALID_HANDLE
	}
	kind, rid := r.Handle[4], binary.LittleEndian.Uint32(r.Handle[8:])
	switch {
	case r.Opnum == 6 && kind == samServer:
		return proto.SamEnum(r, []proto.SamRID{{Name: h.Hostname}, {Name: "Builtin"}})
	case r.Opnum == 5 && kind == samServer:
		switch {
		case strings.EqualFold(r.Service, h.Hostname):
			return proto.SamSID(r, h.MachineSID())
		case strings.EqualFold(r.Service, "Builtin"):
			return proto.SamSID(r, "S-1-5-32")
		}
		return reply(make([]byte, 4), 0xC00000DF) // STATUS_NO_SUCH_DOMAIN
	case r.Opnum == 7 && kind == samServer && len(r.SIDs) == 1:
		switch r.SIDs[0] {
		case h.MachineSID():
			return open(samDomain, 0)
		case "S-1-5-32":
			return open(samBuiltin, 0)
		}
		return reply(make([]byte, 20), 0xC00000DF)
	case r.Opnum == 13 && kind == samBuiltin:
		return proto.SamEnum(r, nil)
	case r.Opnum == 13 && kind == samDomain:
		var list []proto.SamRID
		for _, id := range slices.Sorted(maps.Keys(samLocal)) {
			list = append(list, proto.SamRID{RID: id, Name: samLocal[id]})
		}
		s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": "user_enum", "user": st.user.Name})
		return proto.SamEnum(r, list)
	case r.Opnum == 34 && kind == samDomain:
		if samLocal[r.RID] == "" {
			return reply(make([]byte, 20), 0xC0000064) // STATUS_NO_SUCH_USER
		}
		return open(samUser, r.RID)
	case (r.Opnum == 36 || r.Opnum == 47) && kind == samUser && r.Info == 21:
		set, _ := time.Parse("2006-01-02", h.InstallDate)
		ft := uint64(set.UnixNano()/100) + 116444736000000000
		u := proto.SamUser{RID: rid, Name: samLocal[rid], UAC: 0x211, PasswordSet: ft} // disabled, normal, password never expires
		switch rid {
		case 500:
			u.UAC, u.LastLogon, u.LogonCount = 0x210, ft, 14
			u.Comment = "Built-in account for administering the computer/domain"
		case 501:
			u.Comment = "Built-in account for guest access to the computer/domain"
		case 503:
			u.Comment = "A user account managed by the system."
		case 504:
			u.Comment = "A user account managed and used by the system for Windows Defender Application Guard scenarios."
		}
		return proto.SamUserAll(r, u)
	case r.Opnum == 36 || r.Opnum == 47:
		return reply(make([]byte, 4), 0xC0000003) // STATUS_INVALID_INFO_CLASS
	}
	return proto.RPCFault(r)
}
