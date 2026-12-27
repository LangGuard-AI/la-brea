// Package model calls a language model for shell commands the emulator does not cover.
//
// It speaks two APIs. Chat is the OpenAI-compatible chat completions API, which OpenAI, Azure
// OpenAI, Mistral, Groq, Together, OpenRouter, Google Gemini, Ollama, vLLM and LiteLLM all accept.
// Messages is Anthropic's Messages API, which Anthropic serves and Amazon Bedrock serves for Claude
// on its bedrock-mantle endpoint (with a Bedrock API key as the key). Any of them works by setting
// the base URL, the API and the model name, and Extra where a server wants other fields.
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

type Client struct {
	URL   string // base URL, e.g. https://api.openai.com/v1 or http://127.0.0.1:11434/v1; a query (?api-version=...) is kept
	Model string
	Key   string // empty for local servers that need none
	// API is Chat (also when empty) or Messages.
	API string
	// KeyHeader, if set, carries Key as is (Azure OpenAI's api-key); Bearer sends it as
	// Authorization: Bearer. Empty: Authorization: Bearer for Chat, x-api-key for Messages.
	KeyHeader string
	// Extra holds request fields to add or override, e.g. reasoning_effort or temperature. A nil value
	// removes one: {"max_completion_tokens": null, "max_tokens": 600} for a server that knows only
	// max_tokens and rejects unknown fields.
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
	c.KeyHeader = cfg.KeyHeader
	if c.API, err = APIFrom(cfg.API, getenv("LABREA_MODEL_API")); err != nil {
		return nil, fmt.Errorf("-model-api: %w", err)
	}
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

// endpoint puts /chat/completions after the base URL's path, ahead of any query it carries.
func endpoint(base string) string {
	return join(base, "/chat/completions")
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
// A reply that cost tokens but holds no text gives an error and those tokens, so the budget counts them.
func (c *Client) Complete(ctx context.Context, system, user string, maxTokens int) (string, int, error) {
	var fields map[string]any
	var url string
	switch c.Kind() {
	case Chat:
		// max_completion_tokens, which counts hidden reasoning too: reasoning models reject max_tokens. No
		// temperature: current models reject any but their default.
		fields = map[string]any{"model": c.Model, "messages": []message{{"system", system}, {"user", user}}, "max_completion_tokens": maxTokens}
		url = endpoint(c.URL)
	case Messages:
		// the system text is a top-level field; max_tokens counts thinking too. No temperature, as above.
		fields = map[string]any{"model": c.Model, "messages": []message{{"user", user}}, "max_tokens": maxTokens}
		if system != "" {
			fields["system"] = system
		}
		url = join(c.URL, "/messages")
	default:
		return "", 0, fmt.Errorf("model: API %q: want %s or %s", c.API, Chat, Messages)
	}
	for k, v := range c.Extra {
		if v == nil {
			delete(fields, k)
		} else {
			fields[k] = v
		}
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
			Message message `json:"message"`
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
	return out.Choices[0].Message.Content, tokens, nil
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
	if text.Len() == 0 { // thinking used up max_tokens, or a refusal with no text
		return "", tokens, fmt.Errorf("model: no text in the reply (stop_reason %.40q)", out.StopReason)
	}
	return text.String(), tokens, nil
}
