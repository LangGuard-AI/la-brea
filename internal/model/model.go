// Package model calls a language model for shell commands the emulator does not cover.
//
// It speaks two APIs. Chat is the OpenAI-compatible chat completions API, which OpenAI, Azure
// OpenAI, Amazon Bedrock, Mistral, Groq, Together, OpenRouter, Google Gemini, Ollama, vLLM and
// LiteLLM all accept. Messages is Anthropic's Messages API, which Anthropic serves, and Amazon
// Bedrock for Claude. On Bedrock the key is a Bedrock API key. Any of them works by setting the base
// URL, the API and the model name, and Extra where a server wants other fields.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"labrea/internal/outbound"
)

// The APIs a Client speaks.
const (
	Chat     = "chat"     // OpenAI-compatible: POST {base}/chat/completions
	Messages = "messages" // Anthropic Messages API: POST {base}/messages
)

// Bearer as KeyHeader sends Key as Authorization: Bearer whatever the API (Bedrock API keys).
const Bearer = "bearer"

// anthropicVersion is the Messages API version sent: every Claude model accepts it, on Bedrock too.
const anthropicVersion = "2023-06-01"

// tokenFields are the request fields that carry the reply's token limit, in either API.
var tokenFields = map[string]bool{"max_tokens": true, "max_completion_tokens": true}

type Client struct {
	URL   string // base URL, e.g. https://api.openai.com/v1 or http://127.0.0.1:11434/v1; a query (?api-version=...) is kept; a full endpoint works too (Base)
	Model string
	Key   string // empty for local servers that need none
	// API is Chat (also when empty) or Messages.
	API string
	// KeyHeader, if set, carries Key as is (Azure OpenAI's api-key); Bearer sends it as
	// Authorization: Bearer. Empty: Authorization: Bearer for Chat, x-api-key for Messages.
	KeyHeader string
	// Extra holds request fields to add or override, e.g. reasoning_effort or temperature. A nil value
	// removes one: {"max_completion_tokens": null, "max_tokens": 600} for a server that knows only
	// max_tokens and rejects unknown fields. A number for max_tokens or max_completion_tokens is the
	// least a call sends: a call whose own limit is larger sends its own (tokenFields).
	Extra map[string]any
	http  *http.Client
}

// New makes a client that can connect to the base URL's host and nowhere else: the rest of the
// process has no egress, and nothing an attacker types can point this client elsewhere.
func New(base, model, key string) (*Client, error) {
	if model == "" {
		return nil, errors.New("model name is required")
	}
	hc, err := outbound.Client(base, 45*time.Second)
	if err != nil {
		return nil, fmt.Errorf("model: %w", err)
	}
	return &Client{URL: strings.TrimSuffix(base, "/"), Model: model, Key: key, http: hc}, nil
}

// CheckAPI returns the API that s names: empty is Chat.
func CheckAPI(s string) (string, error) {
	switch s {
	case "", Chat:
		return Chat, nil
	case Messages:
		return Messages, nil
	}
	return "", fmt.Errorf("API %q: want %s or %s", s, Chat, Messages)
}

// APIFrom returns the API the -model-api flag names, or env ($LABREA_MODEL_API) if the flag is empty.
func APIFrom(flag, env string) (string, error) {
	if flag == "" {
		flag = env
	}
	return CheckAPI(flag)
}

// Config holds the model flags as given: -model-url, -model, -model-api, -model-key-header, -model-body.
type Config struct {
	URL, Model, API, KeyHeader, Body string
}

// Setup makes the client the model flags describe. The key comes from $LABREA_MODEL_KEY; an empty
// API or Body is read from $LABREA_MODEL_API or $LABREA_MODEL_BODY. getenv is os.Getenv outside tests.
func Setup(cfg Config, getenv func(string) string) (*Client, error) {
	c, err := New(cfg.URL, cfg.Model, getenv("LABREA_MODEL_KEY"))
	if err != nil {
		return nil, err
	}
	// net/http refuses a bad header name only when a call sends it: check it here, so a typo stops
	// the start instead of failing every call behind a start log that looks right.
	if !headerName(cfg.KeyHeader) {
		return nil, fmt.Errorf("-model-key-header: %q is not a header name", cfg.KeyHeader)
	}
	c.KeyHeader = cfg.KeyHeader
	if c.API, err = APIFrom(cfg.API, getenv("LABREA_MODEL_API")); err != nil {
		return nil, fmt.Errorf("-model-api: %w", err)
	}
	c.URL = Base(c.URL, c.API) // the start log shows the base URL, also for a full endpoint
	body := cfg.Body
	if body == "" { // systemd splits $LABREA_FLAGS honouring, then removing, quotes (systemd.service, Command lines): JSON's own are lost
		body = getenv("LABREA_MODEL_BODY")
	}
	if body != "" {
		if err := json.Unmarshal([]byte(body), &c.Extra); err != nil {
			return nil, fmt.Errorf("-model-body: %w", err)
		}
	}
	return c, nil
}

// Settings are the model settings as one record, as the admin page sends and saves them: the base
// URL, the model, the API, the header that carries the key, the request fields to add or override
// as a JSON object (Extra), and the key.
type Settings struct {
	URL       string `json:"url"`
	Model     string `json:"model"`
	API       string `json:"api,omitempty"`
	KeyHeader string `json:"key_header,omitempty"`
	Body      string `json:"body,omitempty"`
	Key       string `json:"key,omitempty"`
}

// Client makes the client st describes, with the checks Setup makes. It reads no environment.
func (st Settings) Client() (*Client, error) {
	// a header value with a control character fails every call: refuse it here, as a bad header name
	if strings.ContainsFunc(st.Key, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("the key has a control character")
	}
	c, err := New(st.URL, st.Model, st.Key)
	if err != nil {
		return nil, err
	}
	if !headerName(st.KeyHeader) {
		return nil, fmt.Errorf("key header %q is not a header name", st.KeyHeader)
	}
	c.KeyHeader = st.KeyHeader
	if c.API, err = CheckAPI(st.API); err != nil {
		return nil, err
	}
	c.URL = Base(c.URL, c.API)
	if strings.TrimSpace(st.Body) != "" {
		if err := json.Unmarshal([]byte(st.Body), &c.Extra); err != nil {
			return nil, fmt.Errorf("request fields: %w", err)
		}
	}
	return c, nil
}

// Settings returns the client's settings, its key included: the caller decides what to show.
func (c *Client) Settings() Settings {
	st := Settings{URL: c.URL, Model: c.Model, API: c.Kind(), KeyHeader: c.KeyHeader, Key: c.Key}
	if len(c.Extra) > 0 {
		b, _ := json.Marshal(c.Extra)
		st.Body = string(b)
	}
	return st
}

// headerName reports whether h is empty or an HTTP field name: one or more token characters
// (RFC 9110, section 5.6.2).
func headerName(h string) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// Started describes the client for the start log: model, base URL, API and where the key goes, never the key.
func (c *Client) Started() string {
	return fmt.Sprintf("%s at %s (%s API, %s)", c.Model, c.URL, c.Kind(), c.KeyIn())
}

// Kind is the API the client speaks.
func (c *Client) Kind() string {
	if c.API == "" {
		return Chat
	}
	return c.API
}

// keyHeader is the header that carries Key and the prefix its value takes.
func (c *Client) keyHeader() (string, string) {
	switch {
	case strings.EqualFold(c.KeyHeader, Bearer):
		return "Authorization", "Bearer "
	case c.KeyHeader != "":
		return c.KeyHeader, ""
	case c.Kind() == Messages:
		return "x-api-key", ""
	}
	return "Authorization", "Bearer "
}

// KeyIn says where the key goes, for the start log ("key in x-api-key", "no key"): never the key itself.
func (c *Client) KeyIn() string {
	if c.Key == "" {
		return "no key"
	}
	h, p := c.keyHeader()
	if p == "" {
		return "key in " + h
	}
	return "key in " + h + ": " + strings.TrimSpace(p)
}

// apiPath is the path that api's calls go to, under the base URL.
func apiPath(api string) string {
	if api == Messages {
		return "/messages"
	}
	return "/chat/completions"
}

// Base is base without api's call path at its end (/chat/completions, or /messages for Messages)
// and without a trailing slash; a query is kept. So a full endpoint, as a provider's docs give it,
// works as the base URL, and a call never goes to .../chat/completions/chat/completions.
func Base(base, api string) string {
	p, query, ok := strings.Cut(base, "?")
	if ok {
		query = "?" + query
	}
	p = strings.TrimSuffix(p, "/")
	if rest, ok := strings.CutSuffix(p, apiPath(api)); ok {
		if _, host, ok := strings.Cut(rest, "://"); ok && host != "" { // the path's end, not the host's name
			p = rest
		}
	}
	return p + query
}

// endpoint is where api's calls go: its path after the base URL's path (Base), ahead of any query.
func endpoint(base, api string) string {
	return join(Base(base, api), apiPath(api))
}

// join puts path after the base URL's path, ahead of any query it carries.
func join(base, path string) string {
	p, query, ok := strings.Cut(base, "?")
	if ok {
		query = "?" + query
	}
	return strings.TrimSuffix(p, "/") + path + query
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Complete sends one system and one user message and returns the reply and the tokens it cost.
// A reply that cost tokens but holds no text, or that was refused or cut short, gives an error and
// those tokens, so the budget counts them.
func (c *Client) Complete(ctx context.Context, system, user string, maxTokens int) (string, int, error) {
	var fields map[string]any
	var url string
	switch c.Kind() {
	case Chat:
		// max_completion_tokens, which counts hidden reasoning too: reasoning models reject max_tokens. No
		// temperature: current models reject any but their default.
		fields = map[string]any{"model": c.Model, "messages": []message{{"system", system}, {"user", user}}, "max_completion_tokens": maxTokens}
		url = endpoint(c.URL, Chat)
	case Messages:
		// the system text is a top-level field; max_tokens counts thinking too. No temperature, as above.
		fields = map[string]any{"model": c.Model, "messages": []message{{"user", user}}, "max_tokens": maxTokens}
		if system != "" {
			fields["system"] = system
		}
		url = endpoint(c.URL, Messages)
	default:
		return "", 0, fmt.Errorf("model: API %q: want %s or %s", c.API, Chat, Messages)
	}
	for k, v := range c.Extra {
		if v == nil {
			delete(fields, k)
			continue
		}
		// A token limit in Extra renames the field or raises the limit; it never cuts a unit below
		// what the caller asks for (a Windows script reply needs 2000 tokens, not 600).
		if n, ok := v.(float64); ok && tokenFields[k] && n < float64(maxTokens) {
			v = maxTokens
		}
		fields[k] = v
	}
	body, _ := json.Marshal(fields)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Kind() == Messages {
		req.Header.Set("anthropic-version", anthropicVersion)
	}
	if c.Key != "" {
		h, prefix := c.keyHeader()
		req.Header.Set(h, prefix+c.Key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != 200 {
		return "", 0, fmt.Errorf("model: HTTP %d: %.200s", resp.StatusCode, raw)
	}
	if c.Kind() == Messages {
		return messagesReply(raw, system, user)
	}
	return chatReply(raw, system, user)
}

// estimate guesses the tokens of a call whose server reports no usage, so the budget still binds.
func estimate(system, user, reply string) int {
	return (len(system) + len(user) + len(reply)) / 4
}

func chatReply(raw []byte, system, user string) (string, int, error) {
	var out struct {
		Choices []struct {
			Message      message `json:"message"`
			FinishReason string  `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Total  int `json:"total_tokens"`
			Prompt int `json:"prompt_tokens"`
			Done   int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", 0, fmt.Errorf("model: unexpected reply: %.200s", raw)
	}
	tokens := out.Usage.Total
	if tokens == 0 {
		tokens = out.Usage.Prompt + out.Usage.Done
	}
	if tokens == 0 {
		tokens = estimate(system, user, out.Choices[0].Message.Content)
	}
	// A reply cut at the token limit cannot parse, and a filtered one is not the model's answer.
	// Their tokens still count.
	switch r := out.Choices[0].FinishReason; r {
	case "length", "content_filter":
		return "", tokens, fmt.Errorf("model: reply stopped (finish_reason %.40q)", r)
	}
	text := answerText(out.Choices[0].Message.Content)
	if strings.TrimSpace(text) == "" { // no text, or reasoning only
		return "", tokens, fmt.Errorf("model: no text in the reply (finish_reason %.40q)", out.Choices[0].FinishReason)
	}
	return text, tokens, nil
}

// reasoningTags open and close the reasoning that some servers put at the start of a chat reply's
// content: Amazon Bedrock's bedrock-runtime endpoint gives the reasoning of gpt-oss and Qwen3 as
// <reasoning>...</reasoning>, and servers of other open models give <think>...</think>.
var reasoningTags = [][2]string{{"<reasoning>", "</reasoning>"}, {"<think>", "</think>"}}

// answerText is content without the reasoning blocks at its start: their braces would reach the
// JSON search of the answer checks. A block that does not end leaves no text. Content that does not
// start with a block is returned as it is.
func answerText(content string) string {
	s, cut := strings.TrimSpace(content), false
	for i := 0; i < len(reasoningTags); i++ {
		rest, ok := strings.CutPrefix(s, reasoningTags[i][0])
		if !ok {
			continue
		}
		_, after, closed := strings.Cut(rest, reasoningTags[i][1])
		if !closed {
			return ""
		}
		s, cut, i = strings.TrimSpace(after), true, -1 // look for a block again, from the first tag
	}
	if !cut {
		return content
	}
	return s
}

// messagesReply reads the text blocks of a Messages API reply; thinking and other blocks are skipped.
func messagesReply(raw []byte, system, user string) (string, int, error) {
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			In     int `json:"input_tokens"`
			Out    int `json:"output_tokens"`
			CacheW int `json:"cache_creation_input_tokens"`
			CacheR int `json:"cache_read_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Content == nil {
		return "", 0, fmt.Errorf("model: unexpected reply: %.200s", raw)
	}
	var text strings.Builder
	for _, b := range out.Content {
		if b.Type == "text" {
			text.WriteString(b.Text)
		}
	}
	// input_tokens leaves out cached input, which is billed too
	tokens := out.Usage.In + out.Usage.Out + out.Usage.CacheW + out.Usage.CacheR
	if tokens == 0 {
		tokens = estimate(system, user, text.String())
	}
	// A refusal's text, even partway, is incomplete and must be dropped (Claude docs, Stop reasons);
	// a reply cut at max_tokens or at the context window cannot parse. Their tokens still count.
	switch out.StopReason {
	case "refusal", "max_tokens", "model_context_window_exceeded":
		return "", tokens, fmt.Errorf("model: reply stopped (stop_reason %.40q)", out.StopReason)
	}
	if text.Len() == 0 { // no text, with no stop reason that says why
		return "", tokens, fmt.Errorf("model: no text in the reply (stop_reason %.40q)", out.StopReason)
	}
	return text.String(), tokens, nil
}
