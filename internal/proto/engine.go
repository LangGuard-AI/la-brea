package proto

// Request is one message for the sandboxed parser.
type Request struct {
	Proto string `json:"proto"` // smb | krb | x224 | credssp | ntlm | rpc | wsman | ldap | dns
	Msg   []byte `json:"msg"`
}

// Parsed holds what Parse found; nil fields mean the message was not understood.
type Parsed struct {
	SMB  *SMB       `json:"smb,omitempty"`
	KDC  *KDCReq    `json:"kdc,omitempty"`
	X224 *X224      `json:"x224,omitempty"`
	TS   *TSRequest `json:"ts,omitempty"`
	NTLM *NTLM      `json:"ntlm,omitempty"`
	// MechTypes is an ntlm token's SPNEGO MechTypeList, signed by the final mechListMIC.
	MechTypes []byte    `json:"mech_types,omitempty"`
	WSMan     *WSMan    `json:"wsman,omitempty"`
	RPC       *RPC      `json:"rpc,omitempty"` // a DCERPC call reassembled from fragments
	LDAP      *LDAPMsg  `json:"ldap,omitempty"`
	DNS       *DNSQuery `json:"dns,omitempty"`
	TSCreds   *TSCreds  `json:"ts_creds,omitempty"`
	MCS       *MCS      `json:"mcs,omitempty"`
}

// MaxMsg bounds one message; the core reads no more than this per frame.
const MaxMsg = 64 << 10

// Parse is the sandbox engine: it reads attacker bytes into plain fields and nothing else.
func Parse(r Request) Parsed {
	var p Parsed
	if len(r.Msg) > MaxMsg {
		return p
	}
	switch r.Proto {
	case "smb":
		p.SMB, _ = parseSMB(r.Msg)
	case "krb":
		p.KDC, _ = parseKDCReq(r.Msg)
	case "x224":
		p.X224, _ = parseX224(r.Msg)
	case "credssp":
		p.TS, _ = parseTSRequest(r.Msg)
	case "ntlm":
		if t := findNTLM(r.Msg); t != nil {
			p.NTLM, _ = parseNTLM(t)
		}
		p.MechTypes = mechTypes(r.Msg)
		if ap, mech := gssKrbToken(r.Msg); ap != nil && p.NTLM == nil {
			p.KDC = &KDCReq{APMech: mech}
			p.KDC.apReq(ap)
		}
	case "tscreds":
		p.TSCreds, _ = parseTSCreds(r.Msg)
	case "mcs":
		p.MCS, _ = parseMCS(r.Msg)
	case "rpc":
		p.RPC = parseRPC(r.Msg)
	case "dns":
		p.DNS, _ = parseDNS(r.Msg)
	case "ldap":
		p.LDAP, _ = parseLDAP(r.Msg)
	case "wsman":
		p.WSMan = parseWSMan(r.Msg)
	}
	return p
}
