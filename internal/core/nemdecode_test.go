package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// A program posted as base64 text, the whole body or a form field, becomes a file IOC of the
// decoded bytes' SHA-256 (hostile, noted with its type) and the event records it; the text of a
// whole-body program is not logged.
func TestNemesIISBase64PE(t *testing.T) {
	n := newNemTest(t)
	// 537 bytes, then three that encode as "++++": a form that sends + bare reads them as blanks
	pe := nemPE(0x8664, false, "\x00http://198.51.100.8/c2\x00\x00\xfb\xef\xbe")
	h := sha256.Sum256(pe)
	sum := hex.EncodeToString(h[:])
	b64 := base64.StdEncoding.EncodeToString(pe)
	if !strings.Contains(b64, "++++") {
		t.Fatal("the test program has no + in base64")
	}
	var mime strings.Builder // lines of 76, as MIME writes base64
	for i := 0; i < len(b64); i += 76 {
		mime.WriteString(b64[i:min(i+76, len(b64))] + "\r\n")
	}
	code := []string{`Response.Write("ok")`}
	mark := "[program sha256:" + sum + "]"
	part := "--XyZ\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n7\r\n--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\n"
	for _, c := range []struct{ ua, body, ct, source, shown string }{
		{"pe-body", mime.String(), "text/plain", "body", ""},
		{"pe-urlsafe", base64.RawURLEncoding.EncodeToString(pe), "application/octet-stream", "body", ""},
		{"pe-form", "id=7&f=" + url.QueryEscape(b64) + "&x=1", "application/x-www-form-urlencoded", "form:f", "id=7&f=" + mark + "&x=1"},
		{"pe-form-plus", "data=" + b64, "application/x-www-form-urlencoded", "form:data", "data=" + mark},
		{"pe-multipart", part + mime.String() + "\r\n--XyZ--\r\n", "multipart/form-data; boundary=XyZ", "form:up", part + mark + "\r\n--XyZ--\r\n"},
		{"pe-multipart-open", part + b64, "multipart/form-data", "form:up", part + mark}, // a part with no closing boundary runs to the end
	} {
		if rec := n.send("POST", c.ua, []byte(c.body), false, code, "Content-Type", c.ct); rec.Code != 200 || rec.Body.String() != "ok" {
			t.Fatalf("%s: %d %q", c.ua, rec.Code, rec.Body.String())
		}
		ev := n.last("nemesiis", c.ua)
		d, _ := ev["decoded"].([]any)
		if len(d) != 1 {
			t.Fatalf("%s: decoded %v", c.ua, ev["decoded"])
		}
		if m, _ := d[0].(map[string]any); m["source"] != c.source || m["sha256"] != sum || m["size"] != float64(len(pe)) || m["kind"] != "pe" ||
			m["arch"] != "x86-64" || m["dotnet"] != false {
			t.Errorf("%s: decoded %v", c.ua, m)
		}
		_, logged := ev["body"]
		_, flag := ev["logged_truncated"]
		if c.shown == "" && (logged || flag) || c.shown != "" && (ev["body"] != clean(c.shown, nemesiisLog) || ev["logged_truncated"] != false) {
			t.Errorf("%s: body %v, logged_truncated %v", c.ua, ev["body"], ev["logged_truncated"])
		}
		if strings.Contains(n.log.String(), b64[:64]) {
			t.Errorf("%s: the program's base64 was logged", c.ua)
		}
	}
	o := n.s.T.IOC.obs["file\x00"+sum]
	if o == nil || !o.Hostile || o.Note != "pe x86-64" || !n.ioc("url", "http://198.51.100.8/") {
		t.Errorf("file IOC %+v; IOC events %v", o, n.events("ioc"))
	}
	// a probe's body (no breakout) gives the program too
	other := nemPE(0x14c, false, "probe")
	oh := sha256.Sum256(other)
	probe := httptest.NewRequest("POST", "/(S(ab12cd34ef56gh78))"+strings.Repeat("/...", 8)+
		"/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2/default.aspx", strings.NewReader(base64.StdEncoding.EncodeToString(other)))
	probe.Header.Set("User-Agent", "pe-probe")
	rec := httptest.NewRecorder()
	if n.s.handle(rec, probe); rec.Code != 404 {
		t.Fatalf("probe: %d", rec.Code)
	}
	if o := n.s.T.IOC.obs["file\x00"+hex.EncodeToString(oh[:])]; o == nil || !o.Hostile || o.Note != "pe i386" {
		t.Errorf("probe file IOC %+v", o)
	}
	// base64 that is no program, and text that only starts with TV, give none
	for ua, body := range map[string]string{"not-pe": base64.StdEncoding.EncodeToString([]byte("just some text here")), "tv-text": "TV listings for tonight",
		"tv-form": "a=TVqQ%%&b=TV", "tv-part": "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nTV listings\r\n--XyZ--\r\n"} {
		n.send("POST", ua, []byte(body), false, code, "Content-Type", "application/x-www-form-urlencoded")
		if ev := n.last("nemesiis", ua); ev["decoded"] != nil || ev["body"] != clean(body, nemesiisLog) {
			t.Errorf("%s: %v", ua, ev)
		}
	}
	// at most nemesiisPEMax programs a body
	var form []string
	for i := range nemesiisPEMax + 2 {
		form = append(form, "f"+strconv.Itoa(i)+"="+url.QueryEscape(base64.StdEncoding.EncodeToString(nemPE(0x8664, false, strconv.Itoa(i)))))
	}
	n.send("POST", "pe-many", []byte(strings.Join(form, "&")), false, code, "Content-Type", "application/x-www-form-urlencoded")
	if d, _ := n.last("nemesiis", "pe-many")["decoded"].([]any); len(d) != nemesiisPEMax {
		t.Errorf("many: %d decoded", len(d))
	}
	// the same program in two fields: both show as its hash
	n.send("POST", "pe-twice", []byte("a="+url.QueryEscape(b64)+"&b="+b64), false, code, "Content-Type", "application/x-www-form-urlencoded")
	if ev := n.last("nemesiis", "pe-twice"); ev["body"] != "a="+mark+"&b="+mark {
		t.Errorf("twice: %v", ev["body"])
	} else if d, _ := ev["decoded"].([]any); len(d) != 2 {
		t.Errorf("twice: decoded %v", d)
	}
}

// A program in a body cut short (Content-Length not reached), whose bytes run to the end of what
// was read, is a part of a program: decoded marks it truncated, and neither its hash nor the hash
// of a raw program cut so is a file IOC.
func TestNemesIISCutPE(t *testing.T) {
	n := newNemTest(t)
	pe := nemPE(0x8664, false, "\x00http://198.51.100.9/cut\x00"+strings.Repeat("\x00", 600))
	b64 := base64.StdEncoding.EncodeToString(pe)
	code := []string{`Response.Write("ok")`}
	send := func(ua string, body []byte) map[string]any {
		t.Helper()
		req := httptest.NewRequest("POST", nemPath(code...), bytes.NewReader(body))
		req.ContentLength = int64(len(body)) + 4096 // the client stopped before its Content-Length
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Content-Type", "application/octet-stream")
		n.s.handle(httptest.NewRecorder(), req)
		return n.last("nemesiis", ua)
	}
	part := []byte(b64[:len(b64)/2&^3])
	ev := send("cut-b64", part)
	var m map[string]any
	if d, _ := ev["decoded"].([]any); len(d) == 1 {
		m, _ = d[0].(map[string]any)
	}
	if ev["body_truncated"] != true || m == nil || m["truncated"] != true {
		t.Fatalf("cut base64: body_truncated %v, decoded %v", ev["body_truncated"], ev["decoded"])
	}
	if o := n.s.T.IOC.obs["file\x00"+m["sha256"].(string)]; o != nil {
		t.Errorf("a part of a program is a file IOC: %+v", o)
	}
	ev = send("cut-raw", pe[:len(pe)/2])
	if sum, _ := ev["body_sha256"].(string); ev["body_truncated"] != true || ev["body_kind"] == nil || n.s.T.IOC.obs["file\x00"+sum] != nil {
		t.Errorf("cut raw program: truncated %v, kind %v, file IOC %v", ev["body_truncated"], ev["body_kind"], n.s.T.IOC.obs["file\x00"+sum] != nil)
	}
	// the whole program, sent in full, is one
	req := httptest.NewRequest("POST", nemPath(code...), strings.NewReader(b64))
	req.Header.Set("User-Agent", "whole")
	n.s.handle(httptest.NewRecorder(), req)
	h := sha256.Sum256(pe)
	if o := n.s.T.IOC.obs["file\x00"+hex.EncodeToString(h[:])]; o == nil {
		t.Error("the whole program is not a file IOC")
	}
}

// Task and form text is logged up to nemesiisLog bytes; logged_truncated says exactly when the
// logged text is cut, also when the body's text itself stopped at nemesiisText bytes.
func TestNemesIISLoggedText(t *testing.T) {
	n := newNemTest(t)
	code := []string{`Response.Write("ok")`}
	task := "SCAN|" + strings.Repeat("198.51.100.0/24,", 200) // past the 2 KiB the event held before
	exact := strings.Repeat("a", nemesiisLog)
	form := "c=" + strings.Repeat("d", 3000) + "&e=1"
	for _, c := range []struct {
		ua, body, want string
		cut            bool
	}{
		{"task", task, task, false},
		{"form", form, form, false},
		{"exact", exact, exact, false},
		{"long", exact + "b", exact, true},
		{"controls", strings.Repeat("\n", nemesiisLog/3+1), strings.Repeat("\uFFFD", nemesiisLog/3), true}, // clean makes each 3 bytes
		{"huge", strings.Repeat("c", nemesiisText+10), strings.Repeat("c", nemesiisLog), true},
	} {
		if rec := n.send("POST", c.ua, []byte(c.body), false, code, "Content-Type", "application/x-www-form-urlencoded"); rec.Code != 200 {
			t.Fatalf("%s: %d", c.ua, rec.Code)
		}
		if ev := n.last("nemesiis", c.ua); ev["body"] != c.want || ev["logged_truncated"] != c.cut || ev["body_truncated"] != false {
			b, _ := ev["body"].(string)
			t.Errorf("%s: body %d bytes (want %d), logged_truncated %v, body_truncated %v", c.ua, len(b), len(c.want), ev["logged_truncated"], ev["body_truncated"])
		}
	}
}
