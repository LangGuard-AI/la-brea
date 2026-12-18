package core

import (
	"crypto/rand"
	"encoding/binary"

	"labrea/internal/proto"
)

// lsarpc answers the LSA calls SID brute-forcing makes (impacket lookupsid, netexec --rid-brute):
// open the policy, ask the account or primary domain, translate SIDs to names, close.
func (s *Server) lsarpc(st *smbState, f *smbFile, r *proto.RPC) []byte {
	a := s.T.Root(st.a)
	h := s.winRunView(a, f.tree.host)
	reply := func(stub []byte, status uint32) []byte {
		return proto.RPCReply(r, binary.LittleEndian.AppendUint32(stub, status))
	}
	switch r.Opnum {
	case 6, 44: // LsarOpenPolicy, LsarOpenPolicy2
		var hd [20]byte
		rand.Read(hd[4:])
		f.svcs[hd] = nil
		return reply(hd[:], 0)
	case 0: // LsarClose
		delete(f.svcs, r.Handle)
		return reply(make([]byte, 20), 0)
	}
	if _, ok := f.svcs[r.Handle]; !ok {
		return reply(nil, 0xC0000008) // STATUS_INVALID_HANDLE
	}
	switch {
	case (r.Opnum == 7 || r.Opnum == 46) && r.Info == 5: // account domain: the host's own accounts
		return proto.PolicyDomain(r, h.Hostname, h.MachineSID())
	case (r.Opnum == 7 || r.Opnum == 46) && r.Info == 3 && h.Dom != nil: // primary domain
		return proto.PolicyDomain(r, h.Dom.NetBIOS, h.Dom.SID)
	case r.Opnum == 7 || r.Opnum == 46:
		return reply(make([]byte, 4), 0xC000000D) // STATUS_INVALID_PARAMETER
	case r.Opnum == 15: // LsarLookupSids
		var domains [][2]string
		names := make([]proto.LSAName, len(r.SIDs))
		for i, sid := range r.SIDs {
			dom, name, use, ok := h.LookupSID(sid)
			if !ok {
				names[i] = proto.LSAName{Use: 8, Domain: -1}
				continue
			}
			ds := h.MachineSID()
			if h.Dom != nil && dom == h.Dom.NetBIOS {
				ds = h.Dom.SID
			}
			j := len(domains)
			for k, d := range domains {
				if d[1] == ds {
					j = k
				}
			}
			if j == len(domains) {
				domains = append(domains, [2]string{dom, ds})
			}
			if use == 3 {
				name = dom
			}
			names[i] = proto.LSAName{Use: use, Name: name, Domain: j}
		}
		s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": "sid_lookup", "user": st.user.Name, "sids": len(r.SIDs)})
		return proto.LookupSids(r, domains, names)
	}
	return proto.RPCFault(r)
}
