// Package model calls a language model for shell commands the emulator does not cover.
//
// It speaks the OpenAI-compatible chat completions API, which OpenAI, Azure OpenAI, Mistral, Groq,
// Together, OpenRouter, Google Gemini, Anthropic, Ollama, vLLM and LiteLLM all accept, so any of
// them works by setting the base URL and model name, and Extra where a server wants other fields.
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

type Client struct {
	URL   string // base URL, e.g. https://api.openai.com/v1 or http://127.0.0.1:11434/v1; a query (?api-version=...) is kept
	Model string
	Key   string // sent as a Bearer token; empty for local servers that need none
	// KeyHeader, if set, carries Key as is instead of Authorization: Bearer (Azure OpenAI's api-key).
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

// endpoint puts /chat/completions after the base URL's path, ahead of any query it carries.
func endpoint(base string) string {
	path, query, ok := strings.Cut(base, "?")
	if ok {
		query = "?" + query
	}
	return strings.TrimSuffix(path, "/") + "/chat/completions" + query
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Complete sends one system and one user message and returns the reply and the tokens it cost.
func (c *Client) Complete(ctx context.Context, system, user string, maxTokens int) (string, int, error) {
	// max_completion_tokens, which counts hidden reasoning too: reasoning models reject max_tokens. No
	// temperature: current models reject any but their default.
	fields := map[string]any{"model": c.Model, "messages": []message{{"system", system}, {"user", user}}, "max_completion_tokens": maxTokens}
	for k, v := range c.Extra {
		if v == nil {
			delete(fields, k)
		} else {
			fields[k] = v
		}
	}
	body, _ := json.Marshal(fields)
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint(c.URL), bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case c.Key != "" && c.KeyHeader != "":
		req.Header.Set(c.KeyHeader, c.Key)
	case c.Key != "":
		req.Header.Set("Authorization", "Bearer "+c.Key)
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
	if tokens == 0 { // a server that reports no usage: estimate, so the budget still binds
		tokens = (len(system) + len(user) + len(out.Choices[0].Message.Content)) / 4
	}
	return out.Choices[0].Message.Content, tokens, nil
}
