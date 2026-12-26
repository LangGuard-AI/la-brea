package core

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
)

// certsZip is the landing page's /certs/download.zip: the VMCA root for browsers and systems to
// trust, as a VCSA hands it out: one PEM copy for each platform, named by OpenSSL's subject hash.
// shortcut: the layout follows VMware's documentation, not a recording; the VMCA's CRLs (.r0) are
// not in it, as the emulation keeps no CRL (IMPROVEMENTS).
func (v *VMDirSpec) certsZip() ([]byte, error) {
	v.zipOnce.Do(func() {
		ca, _, err := v.vmca()
		if err != nil {
			v.zipErr = err
			return
		}
		h, err := opensslHash(ca.RawSubject)
		if err != nil {
			v.zipErr = err
			return
		}
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, name := range []string{"certs/lin/%08x.0", "certs/mac/%08x.0", "certs/win/%08x.0.crt"} {
			w, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf(name, h), Method: zip.Deflate, Modified: ca.NotBefore})
			if err == nil {
				_, err = w.Write(data)
			}
			if err != nil {
				v.zipErr = err
				return
			}
		}
		if v.zipErr = zw.Close(); v.zipErr == nil {
			v.zip = b.Bytes()
		}
	})
	return v.zip, v.zipErr
}

// opensslHash is OpenSSL's hash of a DER-encoded name (X509_NAME_hash, the name c_rehash and
// openssl x509 -hash give a CA file): SHA-1 over the name's canonical form, its first four bytes
// read little-endian. The canonical form re-encodes each string value as a UTF8String, lower case,
// with no leading or trailing white space and each run of it one space, and joins the RDN sets
// with no outer SEQUENCE.
func opensslHash(raw []byte) (uint32, error) {
	var rdns []asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &rdns); err != nil || len(rest) > 0 {
		return 0, errors.New("bad name")
	}
	var canon []byte
	for _, set := range rdns {
		if set.Class != asn1.ClassUniversal || set.Tag != asn1.TagSet {
			return 0, errors.New("bad name: RDN is not a SET")
		}
		var avas [][]byte
		for b := set.Bytes; len(b) > 0; {
			var ava struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			rest, err := asn1.Unmarshal(b, &ava)
			if err != nil {
				return 0, err
			}
			b = rest
			val := ava.Value.FullBytes
			if s, ok := nameText(ava.Value); ok {
				if val, err = asn1.MarshalWithParams(canonText(s), "utf8"); err != nil {
					return 0, err
				}
			}
			oid, _ := asn1.Marshal(ava.Type)
			seq, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: append(oid, val...)})
			avas = append(avas, seq)
		}
		slices.SortFunc(avas, bytes.Compare) // DER's SET OF order
		enc, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(avas, nil)})
		canon = append(canon, enc...)
	}
	sum := sha1.Sum(canon)
	return binary.LittleEndian.Uint32(sum[:4]), nil
}

// nameText is a name value as UTF-8 when it is one of the string types OpenSSL makes canonical.
func nameText(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal {
		return "", false
	}
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, 26: // 26: VisibleString
		return string(v.Bytes), true
	case asn1.TagT61String: // as OpenSSL reads it: one Latin-1 character a byte
		r := make([]rune, len(v.Bytes))
		for i, c := range v.Bytes {
			r[i] = rune(c)
		}
		return string(r), true
	case asn1.TagBMPString:
		u := make([]uint16, len(v.Bytes)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(v.Bytes[2*i:])
		}
		return string(utf16.Decode(u)), true
	case 28: // UniversalString
		r := make([]rune, len(v.Bytes)/4)
		for i := range r {
			r[i] = rune(binary.BigEndian.Uint32(v.Bytes[4*i:]))
		}
		return string(r), true
	}
	return "", false
}

// canonText is asn1_string_canon's form of s: ASCII lower case, white space trimmed and each run
// of it one space; bytes outside ASCII are kept as they are.
func canonText(s string) string {
	space := func(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }
	b := []byte(s)
	for len(b) > 0 && space(b[0]) {
		b = b[1:]
	}
	for len(b) > 0 && space(b[len(b)-1]) {
		b = b[:len(b)-1]
	}
	var out strings.Builder
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c >= 0x80:
			out.WriteByte(c)
		case space(c):
			out.WriteByte(' ')
			for i+1 < len(b) && space(b[i+1]) {
				i++
			}
		case c >= 'A' && c <= 'Z':
			out.WriteByte(c + 'a' - 'A')
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}
