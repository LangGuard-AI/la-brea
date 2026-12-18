package proto

import (
	"strings"
	"time"
)

// The TGS exchange (RFC 4120 3.3): tickets the KDC can open again, authenticators, TGS-REPs,
// and the client side used by tests and replay.

// apReq reads a PA-TGS-REQ's AP-REQ into r: the ticket's encrypted part and the authenticator.
func (r *KDCReq) apReq(b []byte) {
	outer, _, err := readTLV(b)
	if err != nil || outer.Tag != 0x6e { // [APPLICATION 14]
		return
	}
	s, _, err := readTLV(outer.Body)
	if err != nil {
		return
	}
	kids, err := children(s.Body)
	if err != nil {
		return
	}
	if tk, ok := field(kids, 3); ok && tk.Tag == 0x61 {
		if ts, _, err := readTLV(tk.Body); err == nil {
			tkids, _ := children(ts.Body)
			if sn, ok := field(tkids, 2); ok {
				r.TicketSName = principal(sn)
			}
			if ed, ok := field(tkids, 3); ok {
				r.TicketEType, r.TicketCipher = encData(ed)
			}
		}
	}
	if ed, ok := field(kids, 4); ok {
		r.AuthEType, r.AuthCipher = encData(ed)
	}
	if o, ok := field(kids, 2); ok && o.Tag == 0x03 && len(o.Body) > 1 {
		r.APMutual = o.Body[1]&0x20 != 0
	}
	r.HasAPReq = r.TicketCipher != nil && r.AuthCipher != nil
}

// encData reads EncryptedData: its etype and cipher.
func encData(t tlv) (int, []byte) {
	kids, err := children(t.Body)
	if err != nil {
		return 0, nil
	}
	et, _ := field(kids, 0)
	c, _ := field(kids, 2)
	e, _ := derInt(et)
	return int(e), append([]byte(nil), c.Body...)
}

// Ticket is what the KDC needs back from a ticket it issued.
type Ticket struct {
	SessEType int
	SessKey   []byte
	CRealm    string
	CName     []string
	End       time.Time
}

// encTicket builds a Ticket whose enc-part opens with key (usage 2). pac pads the authorization
// data to the size Windows' PAC gives a ticket; nobody but the KDC reads it.
func encTicket(realm string, sname []string, etype int, key []byte, t Ticket, auth, renew time.Time, pac int) []byte {
	encPart := app(3, seq(
		ctx(0, bitString(ticketFlags)),
		ctx(1, seq(ctx(0, intDER(int64(t.SessEType))), ctx(1, octets(t.SessKey)))),
		ctx(2, genStr(t.CRealm)), ctx(3, principalName(1, t.CName...)),
		ctx(4, seq(ctx(0, intDER(1)), ctx(1, octets(nil)))),
		ctx(5, genTime(auth)), ctx(6, genTime(auth)), ctx(7, genTime(t.End)), ctx(8, genTime(renew)),
		ctx(10, seq(seq(ctx(0, intDER(1)), ctx(1, octets(seq(seq(ctx(0, intDER(128)), ctx(1, octets(randBytes(pac)))))))))),
	))
	return app(1, seq(ctx(0, intDER(5)), ctx(1, genStr(realm)), ctx(2, principalName(2, sname...)),
		ctx(3, seq(ctx(0, intDER(int64(etype))), ctx(1, intDER(2)), ctx(2, octets(Encrypt(etype, key, 2, encPart)))))))
}

// OpenTicket opens a ticket's enc-part with the service key; ok is false for anything the KDC did not issue.
func OpenTicket(etype int, key, cipher []byte) (Ticket, bool) {
	var t Ticket
	p, ok := Decrypt(etype, key, 2, cipher)
	if !ok {
		return t, false
	}
	kids, ok := appSeq(p, 0x63)
	if !ok {
		return t, false
	}
	if k, ok := field(kids, 1); ok {
		t.SessEType, t.SessKey = encKey(k)
	}
	if c, ok := field(kids, 2); ok {
		t.CRealm = string(c.Body)
	}
	if c, ok := field(kids, 3); ok {
		t.CName = principal(c)
	}
	if e, ok := field(kids, 7); ok {
		t.End, _ = time.Parse("20060102150405Z", string(e.Body))
	}
	return t, len(t.SessKey) > 0 && len(t.CName) > 0
}

func appSeq(b []byte, tag byte) ([]tlv, bool) {
	outer, _, err := readTLV(b)
	if err != nil || outer.Tag != tag {
		return nil, false
	}
	s, _, err := readTLV(outer.Body)
	if err != nil || s.Tag != 0x30 {
		return nil, false
	}
	kids, err := children(s.Body)
	return kids, err == nil
}

func encKey(t tlv) (int, []byte) {
	kids, err := children(t.Body)
	if err != nil {
		return 0, nil
	}
	et, _ := field(kids, 0)
	v, _ := field(kids, 1)
	e, _ := derInt(et)
	return int(e), append([]byte(nil), v.Body...)
}

// Authenticator is what an AP-REQ's authenticator proves.
type Authenticator struct {
	CName    []string
	CTime    time.Time
	CUSec    int64
	SubEType int
	SubKey   []byte
	SeqNum   uint32 // the initiator's first per-message sequence number
}

// OpenAuthenticator opens an authenticator with the ticket's session key: usage 7 in a PA-TGS-REQ, 11 in an application AP-REQ.
func OpenAuthenticator(etype int, key []byte, usage uint32, cipher []byte) (Authenticator, bool) {
	var a Authenticator
	p, ok := Decrypt(etype, key, usage, cipher)
	if !ok {
		return a, false
	}
	kids, ok := appSeq(p, 0x62)
	if !ok {
		return a, false
	}
	if c, ok := field(kids, 2); ok {
		a.CName = principal(c)
	}
	if c, ok := field(kids, 4); ok {
		a.CUSec, _ = derInt(c)
	}
	if c, ok := field(kids, 5); ok {
		a.CTime, _ = time.Parse("20060102150405Z", string(c.Body))
	}
	if k, ok := field(kids, 6); ok {
		a.SubEType, a.SubKey = encKey(k)
	}
	if c, ok := field(kids, 7); ok {
		n, _ := derInt(c)
		a.SeqNum = uint32(n)
	}
	return a, !a.CTime.IsZero()
}

// KDCReply builds an AS-REP (11) or TGS-REP (13): a ticket for sname under the service key, and
// an enc-part under replyKey with the new session key. Times are the domain's 10 hours and 7 days.
func KDCReply(msgType int, replyEType int, replyKey []byte, usage uint32, realm string, cname, sname []string, r *KDCReq,
	salt string, now time.Time, svcEType int, svcKey []byte, sessEType int) (rep []byte, sessKey []byte) {
	realm = strings.ToUpper(realm)
	sessKey = randBytes(16)
	if sessEType == ETypeAES256 {
		sessKey = randBytes(32)
	}
	end, renew := now.Add(10*time.Hour), now.Add(7*24*time.Hour)
	for _, s := range []string{r.Till, r.RTime} {
		if t, err := time.Parse("20060102150405Z", s); err == nil && t.After(now) {
			if s == r.Till && t.Before(end) {
				end = t
			}
			if t.Before(renew) {
				renew = t
			}
		}
	}
	tag := byte(0x79) // [APPLICATION 25] EncASRepPart, as Windows sends
	if msgType == 13 {
		tag = 0x7a // [APPLICATION 26] EncTGSRepPart
	}
	encPart := der(tag, seq(
		ctx(0, seq(ctx(0, intDER(int64(sessEType))), ctx(1, octets(sessKey)))),
		ctx(1, seq(seq(ctx(0, intDER(0)), ctx(1, genTime(now))))),
		ctx(2, intDER(int64(r.Nonce))),
		ctx(3, genTime(now.Add(37*24*time.Hour))),
		ctx(4, bitString(ticketFlags)),
		ctx(5, genTime(now)), ctx(6, genTime(now)), ctx(7, genTime(end)), ctx(8, genTime(renew)),
		ctx(9, genStr(realm)), ctx(10, principalName(2, sname...))))
	ticket := encTicket(realm, sname, svcEType, svcKey, Ticket{SessEType: sessEType, SessKey: sessKey, CRealm: realm, CName: cname, End: end},
		now, renew, 700+int(r.Nonce%400))
	parts := [][]byte{ctx(0, intDER(5)), ctx(1, intDER(int64(msgType)))}
	if msgType == 11 && replyEType != ETypeRC4 {
		info := seq(seq(ctx(0, intDER(int64(replyEType))), ctx(1, genStr(salt))))
		parts = append(parts, ctx(2, seq(seq(ctx(1, intDER(19)), ctx(2, octets(info))))))
	}
	parts = append(parts, ctx(3, genStr(realm)), ctx(4, principalName(1, cname...)), ctx(5, ticket),
		ctx(6, seq(ctx(0, intDER(int64(replyEType))), ctx(1, intDER(2)), ctx(2, octets(Encrypt(replyEType, replyKey, usage, encPart))))))
	return der(0x60|byte(msgType), seq(parts...)), sessKey
}

// APRep answers an AP-REQ for mutual authentication: the authenticator's time under the session key (usage 12).
func APRep(etype int, key []byte, a Authenticator, seqNum uint32) []byte {
	enc := app(27, seq(ctx(0, genTime(a.CTime)), ctx(1, intDER(a.CUSec)), ctx(3, intDER(int64(seqNum)))))
	return app(15, seq(ctx(0, intDER(5)), ctx(1, intDER(15)),
		ctx(2, seq(ctx(0, intDER(int64(etype))), ctx(2, octets(Encrypt(etype, key, 12, enc)))))))
}

// ---- client side (tests, replay) ----

// OpenReply opens an AS-REP or TGS-REP: the session key and the ticket to present next.
func OpenReply(rep []byte, key []byte, usage uint32) (sessEType int, sessKey, ticket []byte, ok bool) {
	if len(rep) == 0 || (rep[0] != 0x6b && rep[0] != 0x6d) {
		return 0, nil, nil, false
	}
	kids, ok := appSeq(rep, rep[0])
	if !ok {
		return 0, nil, nil, false
	}
	for _, k := range kids {
		if k.Tag == 0xa5 {
			ticket = k.Body
		}
	}
	ed, ok := field(kids, 6)
	if !ok {
		return 0, nil, nil, false
	}
	et, c := encData(ed)
	p, ok := Decrypt(et, key, usage, c)
	if !ok || len(p) == 0 {
		return 0, nil, nil, false
	}
	inner, ok := appSeq(p, p[0])
	if !ok {
		return 0, nil, nil, false
	}
	k, ok := field(inner, 0)
	if !ok {
		return 0, nil, nil, false
	}
	sessEType, sessKey = encKey(k)
	return sessEType, sessKey, ticket, len(ticket) > 0
}

// TicketCipher returns a ticket's enc-part etype and cipher (what Kerberoasting cracks).
func TicketCipher(ticket []byte) (int, []byte) {
	kids, ok := appSeq(ticket, 0x61)
	if !ok {
		return 0, nil
	}
	ed, _ := field(kids, 3)
	return encData(ed)
}

// RepCipher is the enc-part ciphertext of an AS-REP or TGS-REP (what AS-REP roasting cracks).
func RepCipher(rep []byte) []byte {
	if len(rep) == 0 {
		return nil
	}
	kids, ok := appSeq(rep, rep[0])
	if !ok {
		return nil
	}
	ed, _ := field(kids, 6)
	_, c := encData(ed)
	return c
}

// ASRepCipher is the RC4 enc-part of an AS-REP for user, under the key of password: an AS-REP roast hash.
func ASRepCipher(realm, user, password string) []byte {
	realm = strings.ToUpper(realm)
	rep, _ := KDCReply(11, ETypeRC4, Key(ETypeRC4, password, ""), 3, realm, []string{user}, []string{"krbtgt", realm},
		&KDCReq{Nonce: uint32(time.Now().UnixNano())}, "", time.Now(), ETypeAES256, randBytes(32), ETypeRC4)
	return RepCipher(rep)
}

// TGSReq builds a TGS-REQ for sname, presenting ticket with an authenticator under the session key.
func TGSReq(ticket []byte, sessEType int, sessKey []byte, user, realm string, sname []string, etypes []int, nonce uint32) []byte {
	realm = strings.ToUpper(realm)
	now := time.Now()
	auth := app(2, seq(ctx(0, intDER(5)), ctx(1, genStr(realm)), ctx(2, principalName(1, user)),
		ctx(4, intDER(int64(now.Nanosecond()/1000))), ctx(5, genTime(now))))
	apReq := app(14, seq(ctx(0, intDER(5)), ctx(1, intDER(14)), ctx(2, bitString(0)), ctx(3, ticket),
		ctx(4, seq(ctx(0, intDER(int64(sessEType))), ctx(2, octets(Encrypt(sessEType, sessKey, 7, auth)))))))
	var ets [][]byte
	for _, e := range etypes {
		ets = append(ets, intDER(int64(e)))
	}
	body := seq(ctx(0, bitString(0x40810000)), ctx(2, genStr(realm)), ctx(3, principalName(2, sname...)),
		ctx(5, genTime(now.Add(10*time.Hour))), ctx(7, intDER(int64(nonce))), ctx(8, seq(ets...)))
	return app(12, seq(ctx(1, intDER(5)), ctx(2, intDER(12)), ctx(3, seq(seq(ctx(1, intDER(1)), ctx(2, octets(apReq))))), ctx(4, body)))
}

// RoastCipher is the RC4 enc-part of a service ticket for spn issued to cname, under the key of
// the account's password: what Rubeus kerberoast prints and hashcat cracks.
func RoastCipher(realm, spn string, cname []string, password string) []byte {
	now := time.Now()
	t := encTicket(strings.ToUpper(realm), strings.Split(spn, "/"), ETypeRC4, Key(ETypeRC4, password, ""),
		Ticket{SessEType: ETypeRC4, SessKey: randBytes(16), CRealm: strings.ToUpper(realm), CName: cname, End: now.Add(10 * time.Hour)},
		now, now.Add(7*24*time.Hour), 700)
	_, c := TicketCipher(t)
	return c
}
