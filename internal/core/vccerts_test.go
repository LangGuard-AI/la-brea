package core

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"net/http/httptest"
	"slices"
	"testing"
	"unicode/utf16"
)

// OpenSSL's subject hash, as `openssl x509 -subject_hash` (OpenSSL 3.5.5) gives it for the same
// names: a VMCA-style subject as subject() encodes it, and a name whose values need every step of
// the canonical form (case, white space, IA5, T61, BMP and UTF-8 strings, a multi-valued RDN).
func TestOpenSSLHash(t *testing.T) {
	n, err := subject("CN=CA,DC=vsphere,DC=local,C=US,ST=California,O=vc01.corp.example.com,OU=VMware Engineering")
	if err != nil {
		t.Fatal(err)
	}
	vmca, _ := asn1.Marshal(n.ToRDNSequence())
	type av struct {
		oid asn1.ObjectIdentifier
		tag int
		val []byte
	}
	raw := func(sets ...[]av) []byte {
		var out []byte
		for _, set := range sets {
			var inner []byte
			for _, a := range set {
				oid, _ := asn1.Marshal(a.oid)
				v, _ := asn1.Marshal(asn1.RawValue{Tag: a.tag, Bytes: a.val})
				seq, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: append(oid, v...)})
				inner = append(inner, seq...)
			}
			s, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: inner})
			out = append(out, s...)
		}
		full, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: out})
		return full
	}
	var bmp []byte
	for _, u := range utf16.Encode([]rune("Héllo WORLD")) {
		bmp = append(bmp, byte(u>>8), byte(u))
	}
	cn, c, o, ou, dc := asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.ObjectIdentifier{2, 5, 4, 6}, asn1.ObjectIdentifier{2, 5, 4, 10}, asn1.ObjectIdentifier{2, 5, 4, 11}, asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	mixed := raw(
		[]av{{c, asn1.TagPrintableString, []byte("GB")}},
		[]av{{o, asn1.TagUTF8String, []byte("  Example   Holdings\tLtd  ")}},
		[]av{{dc, asn1.TagIA5String, []byte("EXAMPLE")}},
		[]av{{ou, asn1.TagT61String, []byte("Caf\xe9 Ops")}},
		[]av{{cn, asn1.TagBMPString, bmp}, {ou, asn1.TagPrintableString, []byte("Multi Valued")}},
		[]av{{cn, asn1.TagUTF8String, []byte("ÄBC Straße")}},
	)
	for _, c := range []struct {
		raw  []byte
		want uint32
	}{{vmca, 0x82a72bcc}, {mixed, 0xb8224747}} {
		if h, err := opensslHash(c.raw); err != nil || h != c.want {
			t.Errorf("hash %08x (%v), want %08x", h, err, c.want)
		}
	}
	if _, err := opensslHash([]byte{0x30, 0x03, 0x02, 0x01, 0x00}); err == nil {
		t.Error("a name whose RDN is an INTEGER hashed")
	}
}

// The landing page's /certs/download.zip holds the VMCA root as PEM for each platform, named by its
// subject hash (the shipped subject's is d66a4588, as openssl gives it), and is the same every time.
func TestVCenterCertsZip(t *testing.T) {
	p, err := LoadPersona(personaWith(t, "vcenter-vmdir"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(p, nil)
	s.Pool, s.NoDelay = pool, true
	get := func(method string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.Listener("vcenter").ServeHTTP(rec, httptest.NewRequest(method, "/certs/download.zip", nil))
		return rec
	}
	rec := get("GET")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("download.zip: %d %v", rec.Code, rec.Header())
	}
	body := rec.Body.Bytes()
	if again := get("GET").Body.Bytes(); !bytes.Equal(again, body) {
		t.Error("download.zip differs between two requests")
	}
	if rec := get("POST"); rec.Code != 404 || rec.Body.Len() != 0 {
		t.Errorf("POST download.zip: %d", rec.Code)
	}
	ca, _, err := s.service("vcenter").plugin.vmdir().Respond.VMDir.vmca()
	if err != nil {
		t.Fatal(err)
	}
	h, _ := opensslHash(ca.RawSubject)
	if h != 0xd66a4588 {
		t.Errorf("the shipped VMCA subject hashes to %08x", h)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		blk, rest := pem.Decode(b)
		if blk == nil || blk.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatalf("%s is not one PEM certificate", f.Name)
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err != nil || !c.Equal(ca) {
			t.Fatalf("%s is not the VMCA root", f.Name)
		}
		if !f.Modified.Equal(ca.NotBefore) {
			t.Errorf("%s dated %v, want the CA's %v", f.Name, f.Modified, ca.NotBefore)
		}
	}
	want := []string{"certs/lin/d66a4588.0", "certs/mac/d66a4588.0", "certs/win/d66a4588.0.crt"}
	if !slices.Equal(names, want) {
		t.Errorf("download.zip holds %v, want %v", names, want)
	}
	if rec := get("HEAD"); rec.Code != 200 {
		t.Errorf("HEAD download.zip: %d", rec.Code)
	}
}
