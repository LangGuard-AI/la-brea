package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"labrea/internal/sandbox"
	"labrea/internal/shell"
	"labrea/internal/winshell"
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

// The largest form a persona allows (10240 KB) runs with the shipped persona's host view, and its
// worst case, bytes that each escape to 6 in JSON (63.5 MiB), still fits the child's input line.
func TestNemesIISLargestFormLine(t *testing.T) {
	n := newNemTest(t)
	nemMaxRequest(t, n, "10240")
	code := []string{`Dim d=Request.Form("d")`, `Response.Write(d.Length)`}
	val := strings.Repeat("A", 10<<20-2)
	rec := n.send("POST", "form-max", []byte("d="+val), false, code, "Content-Type", "application/x-www-form-urlencoded")
	if rec.Code != 200 || rec.Body.String() != strconv.Itoa(len(val)) {
		t.Fatalf("%d %.200q %v", rec.Code, rec.Body.String(), n.events("engine_error"))
	}
	// the worst case's line, as the handler builds the request (the run is TestLineLimit's)
	val = strings.Repeat("\x01", len(val))
	a, _ := n.s.T.Resolve(nil, "fp|192.0.2.11")
	req := winshell.InjectRequest{Path: nemPath(code...), Tools: n.s.tools(), Form: map[string]string{"d": val},
		Body: &winshell.InjectBody{Length: int64(len(val) + 2), Read: len(val) + 2, Text: val[:nemesiisText]}, Host: n.s.winRunView(a, n.s.P.world.Web.Host)}
	if line, err := sandbox.Line("vbinject", req); err != nil || len(line) > sandbox.MaxLine-2<<20 { // room for the headers (64 KiB, a few copies, escaped)
		t.Errorf("line %d bytes of %d: %v", len(line), sandbox.MaxLine, err)
	}
}

// A loop of 20000 uncovered command lines logs at most the engine's 64 units, and the count it left
// out, not one line per round.
func TestNemesIISUncoveredCapped(t *testing.T) {
	n := newNemTest(t)
	loop := `for /L %a in (1,1,1000) do @for /L %b in (1,1,1000) do @wevtutil qe Application /q:%a-%b ` + strings.Repeat("j", 700)
	rec := n.send("POST", "uncovered-loop", []byte("w="+url.QueryEscape(loop)), false, []string{`Shell(Request.Form("w"))`},
		"Content-Type", "application/x-www-form-urlencoded")
	ev := n.last("nemesiis", "uncovered-loop")
	units, _ := ev["uncovered"].([]any)
	if rec.Code != 200 || len(units) == 0 || len(units) > 64 || ev["dropped"] == nil || len(n.events("engine_error")) > 0 {
		t.Errorf("%d: %d units, dropped %v, engine errors %.200v", rec.Code, len(units), ev["dropped"], n.events("engine_error"))
	}
	if b, _ := json.Marshal(ev); len(b) > 256<<10 {
		t.Errorf("event of %d bytes", len(b))
	}
}

// A response header's value keeps 4 KiB in the engine and 1 KiB is sent, as IMPROVEMENTS says.
func TestNemesIISHeaderSent(t *testing.T) {
	n := newNemTest(t)
	val := strings.Repeat("a", 3000)
	code := []string{`Response.AddHeader("X-A", Request.Form("d"))`, `Response.Write("ok")`}
	rec := n.send("POST", "header-long", []byte("d="+val), false, code, "Content-Type", "application/x-www-form-urlencoded")
	if h := rec.Header().Get("X-A"); rec.Code != 200 || h != val[:1024] {
		t.Errorf("%d, header of %d bytes", rec.Code, len(h))
	}
}

// A file of control characters a request writes (8 MiB, the session's whole overlay) keeps its size
// and hash, not its bytes, and a run view carries a file's text once: four run views built at once
// stay small, and the parent's live heap grows by at most 256 MiB while they are built.
func TestRunViewLineBounded(t *testing.T) {
	n := newNemTest(t)
	nemMaxRequest(t, n, "10240")
	val := strings.Repeat("\x01", 8<<20-64<<10)
	code := []string{`Dim f=IO.Path.GetTempPath & "c.txt"`, `Dim d=Request.Form("d")`, `IO.File.WriteAllText(f, d)`, `Response.Write(f & "|" & d.Length)`}
	rec := n.send("POST", "overlay-control", []byte("d="+val), false, code, "Content-Type", "application/x-www-form-urlencoded")
	name, size, _ := strings.Cut(rec.Body.String(), "|")
	if rec.Code != 200 || size != strconv.Itoa(len(val)) {
		t.Fatalf("%d %.200q %v", rec.Code, rec.Body.String(), n.events("engine_error"))
	}
	a, _ := n.s.T.Resolve(nil, "ua:overlay-control|192.0.2.1") // httptest's client
	web := n.s.P.world.Web.Host
	var c shell.Change
	for p, ch := range n.s.ov(a).Files(web) {
		if strings.EqualFold(p, name) {
			c = ch
		}
	}
	if c.Size != int64(len(val)) || c.Data != "" || c.SHA256 == "" {
		t.Fatalf("%s: kept %d of %d bytes, sha256 %q", name, len(c.Data), c.Size, c.SHA256)
	}
	n.s.ov(a).PutFiles(web, map[string]shell.Change{`C:\Windows\Temp\t.txt`: winshell.FileInfo(nil, "t.txt", []byte("marker text for one copy"))})

	// The heap is measured from after a collection: the request above left garbage (its line), and
	// in a whole package run the tests before this one hold memory of their own.
	runtime.GC()
	var m0 runtime.MemStats
	runtime.ReadMemStats(&m0)
	stop := make(chan struct{})
	peak := make(chan uint64)
	go func() {
		var m runtime.MemStats
		var top uint64
		for {
			runtime.ReadMemStats(&m)
			top = max(top, m.HeapAlloc)
			select {
			case <-stop:
				peak <- top
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	var wg sync.WaitGroup
	errs := make([]error, 4)
	sizes := make([]int, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := winshell.InjectRequest{Path: nemPath(`Response.Write(1)`), Tools: n.s.tools(), Host: n.s.winRunView(a, web)}
			line, err := sandbox.Line("vbinject", req)
			errs[i], sizes[i] = err, len(line)
			if i == 0 && strings.Count(string(line), "marker text for one copy") != 1 {
				t.Errorf("text %d times in the line", strings.Count(string(line), "marker text for one copy"))
			}
		}()
	}
	wg.Wait()
	close(stop)
	top := <-peak
	for i := range 4 {
		if errs[i] != nil || sizes[i] > 8<<20 {
			t.Errorf("line %d: %d bytes, %v", i, sizes[i], errs[i])
		}
	}
	if top > m0.HeapAlloc+256<<20 {
		t.Errorf("live heap peaked at %d MiB, %d MiB before the lines", top>>20, m0.HeapAlloc>>20)
	}
}

// An exception that names a path from the form keeps 4 KiB in the reply and the nemesiis event: a
// path of 32767 characters or more raises PathTooLongException before it is copied, and a shorter
// one's message is cut. So a multi-MiB value gives ASP.NET's 500, not an engine error.
func TestNemesIISLongPathError(t *testing.T) {
	n := newNemTest(t)
	nemMaxRequest(t, n, "10240")
	code := []string{`Response.WriteFile(Request.Form("d"))`}
	for _, c := range []struct {
		ua     string
		size   int
		prefix string
	}{
		{"path-long", 3 << 20, "The specified path, file name, or both are too long."},
		{"path-cut", 32000, "Could not find "},
	} {
		body := []byte("d=" + strings.Repeat("%01", c.size)) // each byte escapes to 6 in JSON
		rec := n.send("POST", c.ua, body, false, code, "Content-Type", "application/x-www-form-urlencoded")
		e, _ := n.last("nemesiis", c.ua)["error"].(string)
		if rec.Code != 500 || len(e) > 4096 || !strings.HasPrefix(e, c.prefix) || len(n.events("engine_error")) > 0 {
			t.Errorf("%s: %d, error of %d bytes %.100q, engine errors %.300v", c.ua, rec.Code, len(e), e, n.events("engine_error"))
		}
	}
}

// A body over the limit is logged when the engine fails too: after the engine error, the nemesiis
// event has the body's hash, form_skipped and ASP.NET's error, and no signs or code.
func TestNemesIISOverLimitEngineFails(t *testing.T) {
	n := newNemTest(t)
	closed, err := sandbox.Start(1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close() // a call waits its time-out for a child, then fails busy
	n.s.Pool = closed
	body := []byte("d=" + strings.Repeat("A", 4<<20))
	rec := n.send("POST", "over-fail", body, false, []string{`Response.Write("x")`}, "Content-Type", "application/x-www-form-urlencoded")
	if rec.Code != 500 {
		t.Errorf("%d", rec.Code)
	}
	head := sha256.Sum256(body[:4<<20])
	ev := n.last("nemesiis", "over-fail")
	if ev["form_skipped"] != "over_limit" || ev["error"] != "Maximum request length exceeded." || ev["body_sha256"] != hex.EncodeToString(head[:]) ||
		ev["signs"] != nil || ev["code"] != nil {
		t.Errorf("%v", ev)
	}
	if errs := n.events("engine_error"); len(errs) == 0 || errs[len(errs)-1]["engine"] != "vbinject" {
		t.Errorf("engine errors: %v", errs)
	}
}

// maxRequestLength comes from the site's web.config as ASP.NET reads it: 4096 KB when the file sets
// none (or is not there) or sets a value ASP.NET refuses (over 2097151 KB), and never from an
// element inside a comment.
func TestNemesIISMaxRequest(t *testing.T) {
	n := newNemTest(t)
	h := n.s.P.world.WinHost(n.s.P.world.Web.Host)
	root := n.s.P.Identity.WebRoot
	name := root + `\web.config`
	cfg := func(rt string) string {
		return "<?xml version=\"1.0\"?>\r\n<configuration>\r\n  <system.web>\r\n    " + rt + "\r\n  </system.web>\r\n</configuration>\r\n"
	}
	for _, c := range []struct {
		cfg  string
		want int64
	}{
		{cfg(`<httpRuntime targetFramework="4.7.2" />`), 4096 << 10},
		{cfg(`<httpRuntime targetFramework="4.7.2" maxRequestLength="8192" />`), 8192 << 10},
		{cfg(`<httpRuntime maxRequestLength="2097151" />`), 2097151 << 10},
		{cfg(`<httpRuntime maxRequestLength="2097152" />`), 4096 << 10},
		{cfg(`<httpRuntime maxRequestLength="99999999" />`), 4096 << 10},
		{cfg(`<!-- <httpRuntime maxRequestLength="10240" /> -->` + "\r\n    " + `<httpRuntime targetFramework="4.7.2" />`), 4096 << 10},
		{cfg("<!--\r\n    old: <httpRuntime maxRequestLength=\"10240\" />\r\n    -->\r\n    " + `<httpRuntime maxRequestLength="8192" />`), 8192 << 10},
	} {
		h.Files[name] = c.cfg
		if got := n.s.maxRequest(root); got != c.want {
			t.Errorf("%d, want %d: %q", got, c.want, c.cfg)
		}
	}
	delete(h.Files, name)
	if got := n.s.maxRequest(root); got != 4096<<10 {
		t.Errorf("no web.config: %d", got)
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
	// a Content-Length so large that three times it overflows still takes the whole budget
	var used int64
	huge := BodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies.Lock()
		used = bodies.used
		bodies.Unlock()
	}))
	r := httptest.NewRequest("POST", "/huge", strings.NewReader("d=1"))
	r.ContentLength = 1 << 62
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	huge.ServeHTTP(httptest.NewRecorder(), r)
	if used < MaxBodyBytes {
		t.Errorf("reserved %d of %d", used, MaxBodyBytes)
	}
}
