package model

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// Only the configured host is reachable, even after the process-wide resolver and transport are blocked.
func TestOnlyTheModelHost(t *testing.T) {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}]}`))
	}))
	port := l.Addr().(*net.TCPAddr).Port
	c, err := New("http://localhost:"+strconv.Itoa(port)+"/v1", "m", "")
	if err != nil {
		t.Fatal(err)
	}
	reply, tokens, err := c.Complete(context.Background(), "s", "u", 10)
	if err != nil || reply != "hi" || tokens == 0 {
		t.Fatalf("%q %d %v", reply, tokens, err)
	}
	refusesOtherHost(t, c)
}

// refusesOtherHost points c at a live server on 127.0.0.2, which would answer a client that dialed
// it, and checks that c's own dialer refuses it and the server gets no request.
func refusesOtherHost(t *testing.T, c *Client) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	other := &httptest.Server{Listener: l, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}],"type":"message","content":[{"type":"text","text":"hi"}]}`))
	})}}
	other.Start()
	defer other.Close()
	c.URL = other.URL + "/v1"
	if _, _, err := c.Complete(context.Background(), "s", "u", 10); err == nil || !strings.Contains(err.Error(), "outbound: ") || hits.Load() != 0 {
		t.Fatalf("dialed a host other than the model host: %v, %d requests", err, hits.Load())
	}
}

func TestKeyHeader(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"content":"` + r.Header.Get("api-key") + `|` + r.Header.Get("Authorization") + `"}}]}`))
	}))
	c, err := New("http://127.0.0.1:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port)+"/v1", "m", "k1")
	if err != nil {
		t.Fatal(err)
	}
	if reply, _, _ := c.Complete(context.Background(), "s", "u", 10); reply != "|Bearer k1" {
		t.Fatal(reply)
	}
	c.KeyHeader = "api-key"
	if reply, _, _ := c.Complete(context.Background(), "s", "u", 10); reply != "k1|" {
		t.Fatal(reply)
	}
	if e := endpoint("https://x.openai.azure.com/openai/deployments/d/?api-version=2024-10-21", Chat); e != "https://x.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-10-21" {
		t.Fatal(e)
	}
}

// A base URL that already ends with the API's path, as a provider's docs give the full endpoint,
// does not get it again: the call goes to one /chat/completions (or /messages), the query kept,
// and the client, from the flags (Setup) or the page (Settings), shows the base URL.
func TestFullEndpoint(t *testing.T) {
	const h = "https://models.example.net"
	for _, tc := range []struct{ in, api, base, end string }{
		{h + "/v1/chat/completions", Chat, h + "/v1", h + "/v1/chat/completions"},
		{h + "/v1/chat/completions/", Chat, h + "/v1", h + "/v1/chat/completions"},
		{h + "/v1", Chat, h + "/v1", h + "/v1/chat/completions"},
		{h + "/v1/", Chat, h + "/v1", h + "/v1/chat/completions"},
		{h + "/openai/deployments/d/chat/completions?api-version=2024-10-21", Chat, h + "/openai/deployments/d?api-version=2024-10-21",
			h + "/openai/deployments/d/chat/completions?api-version=2024-10-21"},
		{h + "/openai/deployments/d/chat/completions/?api-version=2024-10-21", Chat, h + "/openai/deployments/d?api-version=2024-10-21",
			h + "/openai/deployments/d/chat/completions?api-version=2024-10-21"},
		{h + "/anthropic/v1/messages", Messages, h + "/anthropic/v1", h + "/anthropic/v1/messages"},
		{h + "/anthropic/v1/messages/?x=1", Messages, h + "/anthropic/v1?x=1", h + "/anthropic/v1/messages?x=1"},
		{h + "/anthropic/v1", Messages, h + "/anthropic/v1", h + "/anthropic/v1/messages"},
		// only the API's own path is removed
		{h + "/v1/messages", Chat, h + "/v1/messages", h + "/v1/messages/chat/completions"},
		{h + "/v1/chat/completions", Messages, h + "/v1/chat/completions", h + "/v1/chat/completions/messages"},
		// a host named chat with the path /completions keeps its host
		{"https://chat/completions", Chat, "https://chat/completions", "https://chat/completions/chat/completions"},
	} {
		if b, e := Base(tc.in, tc.api), endpoint(tc.in, tc.api); b != tc.base || e != tc.end {
			t.Errorf("%s (%s): base %s, endpoint %s", tc.in, tc.api, b, e)
		}
	}

	srv, got := messagesServer(t, 200, `{"choices":[{"message":{"content":"hi"}}],"usage":{"total_tokens":7}}`)
	c, err := Settings{URL: srv.URL + "/v1/chat/completions/", Model: "m"}.Client()
	if err != nil || c.URL != srv.URL+"/v1" || c.Settings().URL != srv.URL+"/v1" {
		t.Fatal(c, err)
	}
	if _, _, err := c.Complete(context.Background(), "s", "u", 10); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r.path != "POST /v1/chat/completions" {
		t.Fatal(r.path)
	}
	// a client made by New alone, with no Base, still calls one path
	if c, err = New(srv.URL+"/v1/chat/completions?k=1", "m", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Complete(context.Background(), "s", "u", 10); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r.path != "POST /v1/chat/completions" || r.query != "k=1" {
		t.Fatal(r.path, r.query)
	}
	// the flags: the start log shows the base URL
	c, err = Setup(Config{URL: srv.URL + "/anthropic/v1/messages?x=1", Model: "m", API: Messages}, func(string) string { return "" })
	if err != nil || c.URL != srv.URL+"/anthropic/v1?x=1" || c.Started() != "m at "+srv.URL+"/anthropic/v1?x=1 (messages API, no key)" {
		t.Fatal(c, err)
	}
}

// The body sends max_completion_tokens and no temperature; Extra adds, overrides and removes fields.
func TestBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		out, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(b)}}}})
		w.Write(out)
	}))
	defer srv.Close()
	c, err := New(srv.URL+"/v1", "m", "")
	if err != nil {
		t.Fatal(err)
	}
	sent := func() map[string]any {
		reply, _, err := c.Complete(context.Background(), "s", "u", 600)
		var m map[string]any
		if err != nil || json.Unmarshal([]byte(reply), &m) != nil {
			t.Fatal(reply, err)
		}
		return m
	}
	if m := sent(); len(m) != 3 || m["model"] != "m" || m["max_completion_tokens"] != 600.0 {
		t.Fatal(m)
	}
	c.Extra = map[string]any{"reasoning_effort": "low", "temperature": 0.0, "max_completion_tokens": nil, "max_tokens": 600.0}
	m := sent()
	if _, ok := m["max_completion_tokens"]; ok || len(m) != 5 || m["reasoning_effort"] != "low" || m["temperature"] != 0.0 || m["max_tokens"] != 600.0 {
		t.Fatal(m)
	}
}

// A token limit in Extra, as README's example body gives it, renames the field or raises the limit,
// but never cuts a call below its own limit: a Windows script unit asks for 2000 tokens and gets
// them, a command asks for 600 and gets the larger value Extra names.
func TestExtraTokenLimit(t *testing.T) {
	srv, got := messagesServer(t, 200, `{"choices":[{"message":{"content":"hi"}}],"usage":{"total_tokens":7}}`)
	c, err := New(srv.URL+"/v1", "m", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		extra string
		call  int
		want  map[string]any // the token fields sent
	}{
		{`{"max_completion_tokens":null,"max_tokens":600}`, 2000, map[string]any{"max_tokens": 2000.0}},
		{`{"max_completion_tokens":null,"max_tokens":600}`, 600, map[string]any{"max_tokens": 600.0}},
		{`{"max_completion_tokens":null,"max_tokens":300}`, 600, map[string]any{"max_tokens": 600.0}},
		{`{"max_completion_tokens":4000}`, 600, map[string]any{"max_completion_tokens": 4000.0}},
		{`{"max_completion_tokens":4000}`, 2000, map[string]any{"max_completion_tokens": 4000.0}},
		{`{"max_tokens":"x"}`, 600, map[string]any{"max_completion_tokens": 600.0, "max_tokens": "x"}}, // not a number: sent as is
	} {
		c.Extra = nil
		if err := json.Unmarshal([]byte(tc.extra), &c.Extra); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Complete(context.Background(), "s", "u", tc.call); err != nil {
			t.Fatal(err)
		}
		b := (<-got).body
		sent := map[string]any{}
		for _, k := range []string{"max_tokens", "max_completion_tokens"} {
			if v, ok := b[k]; ok {
				sent[k] = v
			}
		}
		if fmt.Sprint(sent) != fmt.Sprint(tc.want) {
			t.Errorf("%s, call %d: sent %v, want %v", tc.extra, tc.call, sent, tc.want)
		}
	}
}

// Chat mode: a reply cut at the token limit or filtered gives an error and counts its tokens; a
// finished reply gives its text.
func TestChatStopped(t *testing.T) {
	call := func(reply string) (string, int, error) {
		srv, _ := messagesServer(t, 200, reply)
		c, err := New(srv.URL+"/v1", "m", "k")
		if err != nil {
			t.Fatal(err)
		}
		return c.Complete(context.Background(), "sys", "usr", 600)
	}
	for _, r := range []string{"length", "content_filter"} {
		reply, tokens, err := call(`{"choices":[{"message":{"content":"{\"stdout\":\"par"},"finish_reason":"` + r + `"}],"usage":{"total_tokens":700}}`)
		if reply != "" || tokens != 700 || err == nil || !strings.Contains(err.Error(), `"`+r+`"`) {
			t.Errorf("%s: %q %d %v", r, reply, tokens, err)
		}
	}
	if reply, tokens, err := call(`{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"total_tokens":7}}`); reply != "hi" || tokens != 7 || err != nil {
		t.Fatal(reply, tokens, err)
	}
}

// Chat mode removes the reasoning blocks at the start of the content (<reasoning> from Bedrock's
// bedrock-runtime, <think> from other servers), whose braces would reach the answer's JSON search. A
// reply with no text after them, or no text at all, gives an error and counts its tokens, as with
// the Messages API.
func TestChatReasoning(t *testing.T) {
	call := func(content any) (string, int, error) {
		reply, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": content}, "finish_reason": "stop"}},
			"usage": map[string]any{"total_tokens": 50}})
		srv, _ := messagesServer(t, 200, string(reply))
		c, err := New(srv.URL+"/v1", "m", "k")
		if err != nil {
			t.Fatal(err)
		}
		return c.Complete(context.Background(), "sys", "usr", 600)
	}
	const answer = `{"stdout": "uid=33(www-data)\n", "exit": 0}`
	for _, content := range []string{
		`<reasoning>The command is id; reply {"stdout": ...}</reasoning>` + answer,
		"\n<think>\n{draft}\n</think>\n\n" + answer,
		"<reasoning>a</reasoning> <think>b {</think>" + answer,
		"<think>a</think><reasoning>b {</reasoning>" + answer, // a later tag, then an earlier one
		"<reasoning>a {</reasoning>\n<reasoning>b }</reasoning>" + answer,
	} {
		if reply, tokens, err := call(content); reply != answer || tokens != 50 || err != nil {
			t.Errorf("%q: %q %d %v", content, reply, tokens, err)
		}
	}
	for _, content := range []any{"<reasoning>cut short {", "<think>x</think>  ", "", " \n", nil} {
		if reply, tokens, err := call(content); reply != "" || tokens != 50 || err == nil || !strings.Contains(err.Error(), "no text") {
			t.Errorf("%q: %q %d %v", content, reply, tokens, err)
		}
	}
	// a tag that is not at the start belongs to the answer
	for _, content := range []string{`{"stdout": "<think>", "exit": 0}`, " " + answer + "\n"} {
		if reply, _, err := call(content); reply != content || err != nil {
			t.Errorf("%q: %q %v", content, reply, err)
		}
	}
}

// Settings make the same client as the flags, refuse what Setup refuses, and give the client's
// settings back.
func TestSettingsClient(t *testing.T) {
	st := Settings{URL: "https://bedrock-mantle.us-east-1.api.aws/v1/", Model: "nvidia.nemotron-nano-3-30b", API: "chat",
		KeyHeader: "bearer", Body: `{"reasoning_effort":"none"}`, Key: "k1"}
	c, err := st.Client()
	if err != nil {
		t.Fatal(err)
	}
	if c.URL != "https://bedrock-mantle.us-east-1.api.aws/v1" || c.Model != st.Model || c.Key != "k1" || c.KeyHeader != Bearer ||
		c.Kind() != Chat || c.Extra["reasoning_effort"] != "none" {
		t.Fatalf("%+v", c)
	}
	back := c.Settings()
	if back.URL != c.URL || back.Model != st.Model || back.API != Chat || back.KeyHeader != Bearer || back.Body != st.Body || back.Key != "k1" {
		t.Fatalf("%+v", back)
	}
	if empty, _ := (Settings{URL: "http://127.0.0.1:11434/v1", Model: "m"}).Client(); empty == nil || empty.Kind() != Chat || empty.Extra != nil || empty.KeyIn() != "no key" {
		t.Fatalf("%+v", empty)
	}
	for _, bad := range []Settings{
		{URL: "ftp://models.example.net/v1", Model: "m"},
		{URL: "https://models.example.net/v1"},
		{URL: "https://models.example.net/v1", Model: "m", KeyHeader: "x key"},
		{URL: "https://models.example.net/v1", Model: "m", API: "soap"},
		{URL: "https://models.example.net/v1", Model: "m", Body: "[1]"},
		{URL: "https://models.example.net/v1", Model: "m", Body: "{"},
		{URL: "https://models.example.net/v1", Model: "m", Key: "k\r\nX-Other: 1"},
	} {
		if c, err := bad.Client(); err == nil {
			t.Errorf("%+v: no error, %+v", bad, c)
		}
	}
}

// seen is one request a fake Messages server got.
type seen struct {
	path, query string
	hdr         http.Header
	body        map[string]any
}

// messagesServer answers every request with status and reply, and sends what it got on the channel.
func messagesServer(t *testing.T, status int, reply string) (*httptest.Server, chan seen) {
	got := make(chan seen, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &m)
		got <- seen{r.Method + " " + r.URL.Path, r.URL.RawQuery, r.Header.Clone(), m}
		w.WriteHeader(status)
		w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// The Messages API: the path under the base URL, the version and key headers, the body shape, the
// text blocks of the reply (thinking skipped) and every usage count.
func TestMessages(t *testing.T) {
	srv, got := messagesServer(t, 200, `{"type":"message","role":"assistant","stop_reason":"end_turn",`+
		`"content":[{"type":"thinking","thinking":"hidden"},{"type":"text","text":"he"},{"type":"text","text":"llo"}],`+
		`"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":3,"cache_read_input_tokens":2}}`)
	c, err := New(srv.URL+"/anthropic/v1?x=1", "anthropic.claude-test", "k1")
	if err != nil {
		t.Fatal(err)
	}
	c.API = Messages
	reply, tokens, err := c.Complete(context.Background(), "sys", "usr", 600)
	if err != nil || reply != "hello" || tokens != 20 {
		t.Fatalf("%q %d %v", reply, tokens, err)
	}
	r := <-got
	if r.path != "POST /anthropic/v1/messages" || r.query != "x=1" {
		t.Fatal(r.path, r.query)
	}
	if r.hdr.Get("anthropic-version") != "2023-06-01" || r.hdr.Get("Content-Type") != "application/json" ||
		r.hdr.Get("x-api-key") != "k1" || r.hdr.Get("Authorization") != "" {
		t.Fatal(r.hdr)
	}
	b := r.body
	msgs, _ := json.Marshal(b["messages"])
	if len(b) != 4 || b["model"] != "anthropic.claude-test" || b["system"] != "sys" || b["max_tokens"] != 600.0 ||
		string(msgs) != `[{"content":"usr","role":"user"}]` { // keys sorted: decoded, then encoded again
		t.Fatal(b)
	}
	if c.KeyIn() != "key in x-api-key" {
		t.Fatal(c.KeyIn())
	}

	// a Bedrock API key goes as a Bearer token; another header name carries it as is
	c.KeyHeader = "Bearer"
	c.Complete(context.Background(), "sys", "usr", 600)
	if r := <-got; r.hdr.Get("Authorization") != "Bearer k1" || r.hdr.Get("x-api-key") != "" {
		t.Fatal(r.hdr)
	}
	if c.KeyIn() != "key in Authorization: Bearer" {
		t.Fatal(c.KeyIn())
	}
	c.KeyHeader = "api-key"
	c.Complete(context.Background(), "sys", "usr", 600)
	if r := <-got; r.hdr.Get("api-key") != "k1" || r.hdr.Get("Authorization") != "" || r.hdr.Get("x-api-key") != "" {
		t.Fatal(r.hdr)
	}
	c.Key = ""
	c.Complete(context.Background(), "sys", "usr", 600)
	if r := <-got; r.hdr.Get("api-key") != "" || r.hdr.Get("Authorization") != "" || c.KeyIn() != "no key" {
		t.Fatal(r.hdr, c.KeyIn())
	}

	// Extra adds, overrides and removes fields as in chat mode; a token limit there only raises the call's
	c.Extra = map[string]any{"max_tokens": 300.0, "system": nil, "thinking": map[string]any{"type": "disabled"}}
	c.Complete(context.Background(), "sys", "usr", 600)
	b = (<-got).body
	if _, ok := b["system"]; ok || len(b) != 4 || b["max_tokens"] != 600.0 || fmt.Sprint(b["thinking"]) != "map[type:disabled]" {
		t.Fatal(b)
	}
	c.Extra = map[string]any{"max_tokens": 4000.0}
	c.Complete(context.Background(), "sys", "usr", 2000)
	if b := (<-got).body; b["max_tokens"] != 4000.0 {
		t.Fatal(b)
	}
	// no system text, no system field
	c.Extra = nil
	c.Complete(context.Background(), "", "usr", 600)
	if b := (<-got).body; len(b) != 3 || b["system"] != nil {
		t.Fatal(b)
	}
}

// An error status gives an error and costs nothing; a reply without text, refused or cut short gives
// an error but counts its tokens; a reply without usage is estimated; a reply that is not a Messages
// reply is an error.
func TestMessagesErrors(t *testing.T) {
	call := func(status int, reply string) (string, int, error) {
		srv, _ := messagesServer(t, status, reply)
		c, err := New(srv.URL+"/v1", "m", "k")
		if err != nil {
			t.Fatal(err)
		}
		c.API = Messages
		return c.Complete(context.Background(), "sys", "usr", 600)
	}
	if _, tokens, err := call(400, `{"type":"error","error":{"type":"invalid_request_error","message":"bad model"}}`); err == nil ||
		!strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "bad model") || tokens != 0 {
		t.Fatal(tokens, err)
	}
	if _, tokens, err := call(200, `{"type":"message","stop_reason":"max_tokens","content":[{"type":"thinking","thinking":""}],`+
		`"usage":{"input_tokens":900,"output_tokens":600}}`); err == nil || !strings.Contains(err.Error(), `"max_tokens"`) || tokens != 1500 {
		t.Fatal(tokens, err)
	}
	if reply, tokens, err := call(200, `{"type":"message","content":[{"type":"text","text":"0123456789abcdef"}]}`); err != nil ||
		reply != "0123456789abcdef" || tokens != (3+3+16)/4 {
		t.Fatal(reply, tokens, err)
	}
	// a refusal partway, or a reply cut short, gives no answer even with text, and counts its tokens
	for _, stop := range []string{"refusal", "max_tokens", "model_context_window_exceeded"} {
		reply, tokens, err := call(200, `{"type":"message","stop_reason":"`+stop+`","content":[{"type":"text","text":"{\"stdout\":\"par"}],`+
			`"usage":{"input_tokens":100,"output_tokens":5}}`)
		if reply != "" || tokens != 105 || err == nil || !strings.Contains(err.Error(), `"`+stop+`"`) {
			t.Errorf("%s: %q %d %v", stop, reply, tokens, err)
		}
	}
	if reply, tokens, err := call(200, `{"type":"message","stop_reason":"end_turn","content":[{"type":"text","text":"{\"stdout\":\"ok\"}"}],`+
		`"usage":{"input_tokens":100,"output_tokens":5}}`); reply != `{"stdout":"ok"}` || tokens != 105 || err != nil {
		t.Fatal(reply, tokens, err)
	}
	if _, tokens, err := call(200, `{"choices":[{"message":{"content":"hi"}}]}`); err == nil || tokens != 0 {
		t.Fatal(tokens, err)
	}
}

// Chat mode, named or by default, keeps its path, body and Bearer key, and sends no Messages header;
// bearer as the key header works there too. An unknown API sends nothing.
func TestChatUnchanged(t *testing.T) {
	srv, got := messagesServer(t, 200, `{"choices":[{"message":{"content":"hi"}}],"usage":{"total_tokens":7}}`)
	c, err := New(srv.URL+"/v1", "m", "k1")
	if err != nil {
		t.Fatal(err)
	}
	for _, api := range []string{"", Chat} {
		c.API = api
		reply, tokens, err := c.Complete(context.Background(), "sys", "usr", 600)
		r := <-got
		msgs, _ := json.Marshal(r.body["messages"])
		if err != nil || reply != "hi" || tokens != 7 || r.path != "POST /v1/chat/completions" || r.hdr.Get("anthropic-version") != "" ||
			r.hdr.Get("Authorization") != "Bearer k1" || r.hdr.Get("x-api-key") != "" || len(r.body) != 3 ||
			string(msgs) != `[{"content":"sys","role":"system"},{"content":"usr","role":"user"}]` || c.Kind() != Chat || c.KeyIn() != "key in Authorization: Bearer" {
			t.Fatalf("%q: %q %d %v %+v", api, reply, tokens, err, r)
		}
	}
	c.KeyHeader = Bearer
	c.Complete(context.Background(), "sys", "usr", 600)
	if r := <-got; r.hdr.Get("Authorization") != "Bearer k1" || r.hdr.Get(Bearer) != "" {
		t.Fatal(r.hdr)
	}
	c.API = "responses"
	if _, _, err := c.Complete(context.Background(), "sys", "usr", 600); err == nil || len(got) != 0 {
		t.Fatal("an unknown API made a request", err)
	}
}

func TestCheckAPI(t *testing.T) {
	for in, want := range map[string]string{"": Chat, "chat": Chat, "messages": Messages} {
		if got, err := CheckAPI(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"Messages", "openai", "responses", " chat"} {
		if _, err := CheckAPI(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// The -model-api flag wins; $LABREA_MODEL_API is read only when the flag is empty.
func TestAPIFrom(t *testing.T) {
	for _, c := range []struct{ flag, env, want string }{
		{"", "", Chat}, {"", "messages", Messages}, {"", "chat", Chat},
		{"chat", "messages", Chat}, {"messages", "", Messages}, {"messages", "bogus", Messages},
	} {
		if got, err := APIFrom(c.flag, c.env); err != nil || got != c.want {
			t.Errorf("%+v: %q %v", c, got, err)
		}
	}
	for _, c := range []struct{ flag, env string }{{"", "bogus"}, {"bogus", "messages"}, {"bogus", ""}} {
		if got, err := APIFrom(c.flag, c.env); err == nil {
			t.Errorf("%+v accepted as %q", c, got)
		}
	}
}

// Setup, as main calls it: the key from the environment, the API, key header and Extra from the flags
// or, where a flag is empty, the environment, and the start log text. compose.yaml passes on every
// variable Setup reads.
func TestSetup(t *testing.T) {
	env := map[string]string{}
	read := map[string]bool{}
	getenv := func(k string) string { read[k] = true; return env[k] }
	const base = "http://127.0.0.1:1/v1"
	c, err := Setup(Config{URL: base + "/", Model: "m"}, getenv)
	if err != nil || c.URL != base || c.Key != "" || c.Kind() != Chat || c.Extra != nil || c.Started() != "m at "+base+" (chat API, no key)" {
		t.Fatal(c, err)
	}

	env = map[string]string{"LABREA_MODEL_KEY": "k1", "LABREA_MODEL_API": "messages", "LABREA_MODEL_BODY": `{"max_tokens":300,"system":null}`}
	c, err = Setup(Config{URL: base, Model: "m", KeyHeader: "bearer"}, getenv)
	if err != nil || c.Key != "k1" || c.API != Messages || c.KeyHeader != "bearer" || len(c.Extra) != 2 || c.Extra["max_tokens"] != 300.0 ||
		c.Started() != "m at "+base+" (messages API, key in Authorization: Bearer)" {
		t.Fatal(c, err)
	}
	if v, ok := c.Extra["system"]; !ok || v != nil {
		t.Fatal(c.Extra)
	}
	// the flags win over the environment
	c, err = Setup(Config{URL: base, Model: "m", API: "chat", Body: `{"temperature":0}`}, getenv)
	if err != nil || c.API != Chat || len(c.Extra) != 1 || c.Extra["temperature"] != 0.0 || c.Started() != "m at "+base+" (chat API, key in Authorization: Bearer)" {
		t.Fatal(c, err)
	}
	// header names, and bearer in any case, pass
	for h, keyIn := range map[string]string{"api-key": "key in api-key", "X-Api_Key.1~": "key in X-Api_Key.1~", "bearer": "key in Authorization: Bearer",
		"BEARER": "key in Authorization: Bearer", "": "key in Authorization: Bearer"} {
		c, err = Setup(Config{URL: base, Model: "m", API: "chat", KeyHeader: h}, getenv)
		if err != nil || c.KeyHeader != h || c.Started() != "m at "+base+" (chat API, "+keyIn+")" {
			t.Errorf("%q: %v %v", h, c, err)
		}
	}

	for _, bad := range []struct {
		cfg  Config
		env  string // $LABREA_MODEL_API
		want string
	}{
		{Config{URL: base, Model: "m", API: "responses"}, "", "-model-api"},
		{Config{URL: base, Model: "m"}, "bogus", "-model-api"},
		{Config{URL: base, Model: "m", Body: `[1]`}, "", "-model-body"},
		{Config{URL: base, Model: "m", Body: `{`}, "", "-model-body"},
		{Config{URL: base}, "", "model name"},
		{Config{URL: "ftp://127.0.0.1/v1", Model: "m"}, "", "model: "},
		// net/http would refuse these at each call, after a start log that looks right
		{Config{URL: base, Model: "m", KeyHeader: "Authorization: Bearer"}, "", "-model-key-header"},
		{Config{URL: base, Model: "m", KeyHeader: "x api key"}, "", "-model-key-header"},
		{Config{URL: base, Model: "m", KeyHeader: "api-key\r\nx: y"}, "", "-model-key-header"},
		{Config{URL: base, Model: "m", KeyHeader: "Authorization:"}, "", "-model-key-header"},
	} {
		env["LABREA_MODEL_API"] = bad.env
		if c, err := Setup(bad.cfg, getenv); err == nil || c != nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%+v: %v %v, want an error naming %q", bad, c, err, bad.want)
		}
	}

	b, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 3 {
		t.Errorf("Setup read %v", read)
	}
	for k := range read {
		if !strings.Contains(string(b), "\n      "+k+": ${"+k+":-}") {
			t.Errorf("compose.yaml does not pass on %s", k)
		}
	}
}

// Messages mode is pinned to the base URL's host as chat mode is.
func TestMessagesOnlyTheModelHost(t *testing.T) {
	srv, got := messagesServer(t, 200, `{"type":"message","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":1,"output_tokens":1}}`)
	c, err := New(srv.URL+"/v1", "m", "k")
	if err != nil {
		t.Fatal(err)
	}
	c.API = Messages
	if reply, _, err := c.Complete(context.Background(), "s", "u", 10); err != nil || reply != "hi" {
		t.Fatal(reply, err)
	}
	<-got
	refusesOtherHost(t, c)
}
