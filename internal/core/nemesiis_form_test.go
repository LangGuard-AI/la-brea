package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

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
