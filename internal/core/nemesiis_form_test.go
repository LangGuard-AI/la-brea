package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// nemBig is a made-up .NET program of about 700 KB and its sha256, and the urlencoded form that
// carries its base64 in d.
func nemBig() (pe []byte, sha string, form []byte) {
	pe = nemPE(0x8664, true, strings.Repeat("\x00\x01made-up section bytes\xfe", 700<<10/24))
	sum := sha256.Sum256(pe)
	return pe, hex.EncodeToString(sum[:]), []byte("d=" + url.QueryEscape(base64.StdEncoding.EncodeToString(pe)))
}

// The stage an actor posts as a base64 form value is decoded into the cache, and a later request
// loads it from there: the load has the program's size and hash. Nothing runs.
func TestNemesIISFormStageLoad(t *testing.T) {
	n := newNemTest(t)
	pe, sha, form := nemBig()
	store := []string{`HttpRuntime.Cache("k")=Convert.FromBase64String(HttpContext.Current.Request.Form("d"))`}
	if r := n.send("POST", "stage-load", form, false, store, "Content-Type", "application/x-www-form-urlencoded"); r.Code != 200 {
		t.Fatalf("store: %d %.200q", r.Code, r.Body.String())
	}
	if ev := n.last("nemesiis", "stage-load"); ev["form_skipped"] != nil {
		t.Fatalf("store: %.300v", ev)
	}
	load := []string{"Dim r=HttpContext.Current.Response",
		`r.Write(CallByName(CallByName(Reflection.Assembly.Load(HttpRuntime.Cache("k")),"CreateInstance",1,"A"),"Start",1))`}
	if r := n.send("GET", "stage-load", nil, false, load); r.Code != 200 {
		t.Fatalf("load: %d %.200q", r.Code, r.Body.String())
	}
	ev := n.last("nemesiis", "stage-load")
	if l := nemOneLoad(ev); l["ok"] != true || l["size"] != float64(len(pe)) || l["sha256"] != sha || l["cache"] != "k" {
		t.Errorf("loads: %v", ev["loads"])
	}
}

// The stage written to disk from a base64 form value has the program's size and hash.
func TestNemesIISFormStageWrite(t *testing.T) {
	n := newNemTest(t)
	pe, sha, form := nemBig()
	write := []string{`Dim b=Convert.FromBase64String(Request.Form("d"))`, `IO.File.WriteAllBytes("C:\Users\Public\x.exe",b)`, `Response.Write("WB" & b.Length)`}
	if r := n.send("POST", "stage-write", form, false, write, "Content-Type", "application/x-www-form-urlencoded"); r.Code != 200 || r.Body.String() != "WB"+strconv.Itoa(len(pe)) {
		t.Fatalf("write: %d %.200q", r.Code, r.Body.String())
	}
	check := nemPath(`Response.Write(CreateObject("WScript.Shell").Exec(Request.QueryString("c")).StdOut.ReadAll())`) +
		"?c=" + url.QueryEscape(`cmd /c dir C:\Users\Public\x.exe & certutil -hashfile C:\Users\Public\x.exe SHA256`)
	req := httptest.NewRequest("GET", check, nil)
	req.Header.Set("User-Agent", "stage-write")
	r := httptest.NewRecorder()
	n.s.handle(r, req)
	size := strconv.Itoa(len(pe))
	size = size[:len(size)-3] + "," + size[len(size)-3:] // dir groups thousands
	if out := r.Body.String(); !strings.Contains(out, size+" x.exe") || !strings.Contains(out, sha) {
		t.Errorf("size %s, sha256 %s: %d %.600q", size, sha, r.Code, out)
	}
}

// The NemesIIS handler keeps the body's room in MaxBodyBytes while it holds the form and runs the
// engine: the server gives it back after the route returns (ServeHTTP), not the handler.
func TestNemesIISHoldsBodyRoom(t *testing.T) {
	n := newNemTest(t)
	a, _ := n.s.T.Resolve(nil, "fp|192.0.2.10")
	gave := false
	r := httptest.NewRequest("POST", nemPath(`Response.Write(Request.Form("d"))`), strings.NewReader("d=held"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), bodyDoneKey{}, func() { gave = true }))
	if resp := n.s.route(a, r); resp.Status != 200 || string(resp.Body) != "held" || gave {
		t.Errorf("%d %q, room given back by the handler: %v", resp.Status, resp.Body, gave)
	}
}

// An urlencoded body takes three times its size in MaxBodyBytes (its text and its form are held
// beside it), so a second body waits where it would fit beside the body alone.
func TestBodyBudgetForm(t *testing.T) {
	defer func(n int64) { MaxBodyBytes = n }(MaxBodyBytes)
	MaxBodyBytes = 4 * smallBody
	release := make(chan struct{})
	started := make(chan string, 4)
	h := BodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		started <- r.URL.Path
		if r.URL.Path == "/form" {
			<-release
		}
	}))
	post := func(path, ct string, size int) {
		r := httptest.NewRequest("POST", path, bytes.NewReader(make([]byte, size)))
		r.Header.Set("Content-Type", ct)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	go post("/form", "application/x-www-form-urlencoded; charset=utf-8", smallBody+smallBody/4) // takes 3.75 of 4
	if p := <-started; p != "/form" {
		t.Fatal(p)
	}
	go post("/raw", "application/octet-stream", smallBody+1) // 1.25 + 1 would fit; 3.75 + 1 does not
	select {
	case p := <-started:
		t.Fatalf("%s ran beside the form with no room for it", p)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-started:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the second body still waits after the form's responder was done")
	}
}
