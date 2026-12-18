package proto

import "encoding/binary"

// SAMR over the samr pipe: enough for user listing (impacket samrdump, netexec --users, enum4linux).

// SamRID is one SAMPR_RID_ENUMERATION entry: a domain (RID 0) or an account.
type SamRID struct {
	RID  uint32
	Name string
}

// SamEnum answers SamrEnumerateDomainsInSamServer (6) and SamrEnumerateUsersInDomain (13).
func SamEnum(r *RPC, list []SamRID) []byte {
	w := &ndrw{}
	w.u32(0) // EnumerationContext: everything fits in one call
	w.ptr()
	w.u32(uint32(len(list)))
	w.ptr()
	w.u32(uint32(len(list)))
	for _, e := range list {
		w.u32(e.RID)
		w.ustr(e.Name)
	}
	for _, e := range list {
		w.ustrBody(e.Name)
	}
	w.u32(uint32(len(list)))
	w.u32(0)
	return RPCReply(r, w.b)
}

// SamSID answers SamrLookupDomainInSamServer (5): a [unique] RPC_SID.
func SamSID(r *RPC, sid string) []byte {
	w := &ndrw{}
	w.ptr()
	w.b = append(w.b, SIDBytes(sid)...)
	w.u32(0)
	return RPCReply(r, w.b)
}

// SamUser is what SamUserAll reports about an account.
type SamUser struct {
	RID, UAC    uint32
	Name, Full  string
	Comment     string
	LastLogon   uint64 // FILETIME, 0 for never
	PasswordSet uint64
	LogonCount  uint16
}

// SamUserAll answers SamrQueryInformationUser(2) (36, 47) at level 21, UserAllInformation.
func SamUserAll(r *RPC, u SamUser) []byte {
	w := &ndrw{}
	w.ptr()
	w.b = binary.LittleEndian.AppendUint16(w.b, 21)
	w.b = append(w.b, 0, 0)
	ft := func(v uint64) { w.u32(uint32(v)); w.u32(uint32(v >> 32)) }
	never := uint64(0x7FFFFFFFFFFFFFFF)
	ft(u.LastLogon)
	ft(0) // LastLogoff
	ft(u.PasswordSet)
	ft(never) // AccountExpires
	ft(u.PasswordSet)
	ft(never) // PasswordMustChange: DONT_EXPIRE_PASSWORD
	strs := []string{u.Name, u.Full, "", "", "", "", u.Comment, "", "", ""}
	for _, s := range strs {
		w.ustr(s)
	}
	w.u32(0) // LmOwfPassword: empty blob
	w.u32(0)
	w.u32(0) // NtOwfPassword: never sent to a remote caller
	w.u32(0)
	w.u32(0) // PrivateData
	w.u32(0)
	w.u32(0) // SecurityDescriptor: Length, NULL buffer
	w.u32(0)
	w.u32(u.RID)
	w.u32(513) // PrimaryGroupId
	w.u32(u.UAC)
	w.u32(0x00FFFFFF)                                // WhichFields
	w.b = binary.LittleEndian.AppendUint16(w.b, 168) // LogonHours: UnitsPerWeek, NULL buffer
	w.b = append(w.b, 0, 0)
	w.u32(0)
	w.b = binary.LittleEndian.AppendUint16(w.b, 0) // BadPasswordCount
	w.b = binary.LittleEndian.AppendUint16(w.b, u.LogonCount)
	w.b = binary.LittleEndian.AppendUint16(w.b, 0)
	w.b = binary.LittleEndian.AppendUint16(w.b, 0)
	w.b = append(w.b, 0, 0, 0, 0)
	for _, s := range strs {
		w.ustrBody(s)
	}
	w.u32(0)
	return RPCReply(r, w.b)
}

// RegInfo answers winreg BaseRegQueryInfoKey: the class name (with its terminating NUL, as RRP counts it), no subkeys or values.
func RegInfo(class string) []byte {
	w := &ndrw{}
	if class != "" {
		class += "\x00"
	}
	w.ustr(class)
	w.ustrBody(class)
	for range 7 { // subkeys, longest subkey, longest class, values, longest value name, longest value, security descriptor size
		w.u32(0)
	}
	w.u32(0) // last write time
	w.u32(0)
	return w.b
}

// RegValue answers winreg BaseRegQueryValue: the type, then the data with its size and length.
func RegValue(typ uint32, data []byte) []byte {
	w := &ndrw{}
	w.ptr()
	w.u32(typ)
	w.ptr()
	w.u32(uint32(len(data)))
	w.u32(0)
	w.u32(uint32(len(data)))
	w.b = append(w.b, data...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
	w.ptr()
	w.u32(uint32(len(data)))
	w.ptr()
	w.u32(uint32(len(data)))
	return w.b
}
