package proto

import "bytes"

var (
	oidSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLM   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	oidMSKrb5 = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02}
	oidKrb5   = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
)

// NegHints is the NegTokenInit2 a Windows server offers in its SMB2 NEGOTIATE response.
func NegHints() []byte {
	return app(0, oidSPNEGO, ctx(0, seq(
		ctx(0, seq(oidMSKrb5, oidKrb5, oidNTLM)),
		ctx(3, seq(ctx(0, genStr("not_defined_in_RFC4178@please_ignore")))))))
}

// NegResp wraps a server token in a NegTokenResp. state: 0 accept-completed, 1 accept-incomplete, 2 reject.
func NegResp(state byte, token []byte) []byte {
	parts := [][]byte{ctx(0, enumerated(state))}
	if state == 1 {
		parts = append(parts, ctx(1, oidNTLM))
	}
	if token != nil {
		parts = append(parts, ctx(2, octets(token)))
	}
	return der(0xa1, seq(parts...))
}

// NegDone is the accept-completed NegTokenResp that ends an NTLM logon, with the server's
// mechListMIC when the client sent its mechTypes (Windows always sends one; Samba checks it).
func NegDone(mic []byte) []byte {
	parts := [][]byte{ctx(0, enumerated(0))}
	if mic != nil {
		parts = append(parts, ctx(3, octets(mic)))
	}
	return der(0xa1, seq(parts...))
}

// mechTypes is the DER MechTypeList of a NegTokenInit; nil if b is not one.
func mechTypes(b []byte) []byte {
	if mt, ok := field(negInit(b), 0); ok && mt.Tag == 0x30 {
		return seq(mt.Body)
	}
	return nil
}

// negInit is a NegTokenInit's fields.
func negInit(b []byte) []tlv {
	t, _, err := readTLV(b)
	if err != nil || t.Tag != 0x60 {
		return nil
	}
	kids, err := children(t.Body)
	if err != nil || len(kids) < 2 || kids[1].Tag != 0xa0 {
		return nil
	}
	init, _, err := readTLV(kids[1].Body)
	if err != nil {
		return nil
	}
	fields, _ := children(init.Body)
	return fields
}

// krbMechToken is a NegTokenInit's Kerberos AP-REQ, with or without the GSS-API krb5 header
// (impacket sends it bare), and the mech OID the client listed first.
func krbMechToken(b []byte) (apReq, mech []byte) {
	fields := negInit(b)
	mt, ok := field(fields, 2)
	if !ok || mt.Tag != 0x04 || len(mt.Body) == 0 {
		return nil, nil
	}
	tok := mt.Body
	if tok[0] == 0x60 {
		g, _, err := readTLV(tok)
		if err != nil {
			return nil, nil
		}
		if _, rest, err := readTLV(g.Body); err == nil && len(rest) > 2 && rest[0] == 1 && rest[1] == 0 { // TOK_ID KRB_AP_REQ
			tok = rest[2:]
		}
	}
	if tok[0] != 0x6e {
		return nil, nil
	}
	mech = oidKrb5
	if types, ok := field(fields, 0); ok {
		if first, _, err := readTLV(types.Body); err == nil && bytes.Equal(der(first.Tag, first.Body), oidMSKrb5) {
			mech = oidMSKrb5
		}
	}
	return tok, mech
}

// gssKrbToken takes the AP-REQ out of a bare GSS krb5 token (HTTP "Kerberos", or "Negotiate" from a
// client set to Kerberos only), or out of SPNEGO; mech is the OID a reply names, nil for the bare form.
func gssKrbToken(b []byte) (apReq, mech []byte) {
	if ap, m := krbMechToken(b); ap != nil {
		return ap, m
	}
	g, _, err := readTLV(b)
	if err != nil || g.Tag != 0x60 {
		return nil, nil
	}
	oid, rest, err := readTLV(g.Body)
	if err != nil || !bytes.Equal(der(oid.Tag, oid.Body), oidKrb5) && !bytes.Equal(der(oid.Tag, oid.Body), oidMSKrb5) ||
		len(rest) < 3 || rest[0] != 1 || rest[1] != 0 || rest[2] != 0x6e {
		return nil, nil
	}
	return rest[2:], nil
}

// GSSAPRep is a bare GSS krb5 token around an AP-REP, the reply to a bare AP-REQ.
func GSSAPRep(apRep []byte) []byte { return app(0, oidKrb5, []byte{2, 0}, apRep) }

// NegKrbDone ends a Kerberos logon: accept-completed, the mech, and the GSS-wrapped AP-REP when mutual
// authentication was asked for.
func NegKrbDone(mech, apRep []byte) []byte {
	parts := [][]byte{ctx(0, enumerated(0)), ctx(1, mech)}
	if apRep != nil {
		parts = append(parts, ctx(2, octets(app(0, oidKrb5, []byte{2, 0}, apRep))))
	}
	return der(0xa1, seq(parts...))
}

// isSPNEGO reports whether a client token is SPNEGO-wrapped rather than a raw NTLM message.
func isSPNEGO(b []byte) bool { return len(b) > 0 && (b[0] == 0x60 || b[0] == 0xa1) }
