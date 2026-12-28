//go:build linux

package deploy

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/winshell"
)

// readDoc returns file f, or fails the test.
func readDoc(t *testing.T, f string) string {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// between returns the part of doc from start up to end, or fails the test.
func between(t *testing.T, doc, start, end string) string {
	t.Helper()
	i := strings.Index(doc, start)
	if i < 0 {
		t.Fatalf("no %q", start)
	}
	j := strings.Index(doc[i:], end)
	if j < 0 {
		t.Fatalf("no %q after %q", end, start)
	}
	return doc[i : i+j]
}

// The token limits the docs give are the ones the code sends: 600 for a command and more for a
// Windows script, program or assembly unit (winshell.ReplyTokens). README's model section, ec2.md
// step 1 and the -model-body flag help name both, and none says every answer gets 600.
func TestModelTokenLimitsDocumented(t *testing.T) {
	cmd, win := winshell.ReplyTokens("whoami"), winshell.ReplyTokens("powershell: Get-Process")
	if cmd == win {
		t.Fatalf("a command and a PowerShell script both get %d tokens: update this test and the docs", cmd)
	}
	main := readDoc(t, "../cmd/labrea/main.go")
	parts := map[string]string{
		"README, The model fallback": between(t, readDoc(t, "../README.md"), "### The model fallback", "### The sandbox"),
		"ec2.md step 1":              between(t, readDoc(t, "ec2.md"), "### 1. Choose the model", "### 2. "),
		"-model-body help":           between(t, main, `flag.String("model-body"`, "\n"),
	}
	for name, text := range parts {
		for _, n := range []int{cmd, win} {
			if !regexp.MustCompile(`\b` + strconv.Itoa(n) + `\b`).MatchString(text) {
				t.Errorf("%s does not name the %d-token limit", name, n)
			}
		}
		if regexp.MustCompile(`(?i)all ` + strconv.Itoa(cmd) + ` tokens|each answer gets ` + strconv.Itoa(cmd) + ` tokens, thinking included\.`).MatchString(text) {
			t.Errorf("%s says every answer gets %d tokens", name, cmd)
		}
	}
}

// ec2.md's Upgrade section points to README's upgrade note for this version, and the note names the
// flag, event, cap and cost changes an upgrading operator sees.
func TestUpgradeNote(t *testing.T) {
	const name = "Upgrading to the Messages API and NemesIIS fixes"
	if up := between(t, readDoc(t, "ec2.md"), "## Upgrade\n", "\n## "); !strings.Contains(strings.ReplaceAll(up, "\n", " "), name) {
		t.Errorf("ec2.md, Upgrade does not point to README's %q", name)
	}
	note := between(t, readDoc(t, "../README.md"), "- **"+name+".**", "\n\n")
	for _, s := range []string{"`-model-api`", "`-model-key-header bearer`", "`form_skipped`", "`recycled`", "`maxRequestLength`",
		"`Start-Process`", "`-crash-dir`", strconv.Itoa(winshell.ReplyTokens("powershell: x")) + " output tokens", "`files`"} {
		if !strings.Contains(strings.ReplaceAll(note, "\n    ", " "), s) {
			t.Errorf("README's upgrade note does not name %s", s)
		}
	}
}

// ec2.md step 1 does not say the client cannot speak bedrock-runtime (it serves the same Messages
// API), and marks the model's Region availability on bedrock-mantle as a Verify step: the AWS model
// cards and the Claude docs disagree on it.
func TestBedrockEndpointClaims(t *testing.T) {
	step := between(t, readDoc(t, "ec2.md"), "### 1. Choose the model", "### 2. ")
	if strings.Contains(step, "does not speak") || !strings.Contains(step, "/anthropic/v1/messages") {
		t.Error("step 1 says the client does not speak bedrock-runtime, or does not say that it serves the Messages API")
	}
	verified := false
	for _, p := range strings.Split(step, "\n\n") {
		if strings.Contains(p, "**Verify**") && strings.Contains(p, "Region") && strings.Contains(p, "bedrock-mantle") {
			verified = true
		}
	}
	if !verified {
		t.Error("step 1 has no Verify paragraph for the model's Region on bedrock-mantle")
	}
}

// Each model ID that ec2.md step 1 names has a table row with the LABREA_MODEL_BODY the Claude docs
// give for it (checked 2026-12-27): Claude Haiku 5.5 turns thinking off with "disabled", Claude Sonnet
// 5.5 refuses "disabled" (HTTP 400) and takes "between_tools", Claude Opus 5.5 always thinks and takes
// low effort. README's -model-body bullet names the same bodies.
func TestBedrockModelBodies(t *testing.T) {
	want := map[string]string{
		"anthropic.claude-haiku-5-5":  `{"thinking":{"type":"disabled"}}`,
		"anthropic.claude-sonnet-5-5": `{"thinking":{"type":"between_tools"}}`,
		"anthropic.claude-opus-5-5":   `{"output_config":{"effort":"low"}}`,
	}
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	doc := read("ec2.md")
	i := strings.Index(doc, "### 1. Choose the model")
	j := strings.Index(doc, "### 2. ")
	if i < 0 || j < i {
		t.Fatal("ec2.md has no step 1")
	}
	step := doc[i:j]

	named := regexp.MustCompile(`anthropic\.claude-[a-z0-9-]+`).FindAllString(step, -1)
	slices.Sort(named)
	named = slices.Compact(named)
	rows := map[string]string{}
	row := regexp.MustCompile("(?m)^\\| [^|]+ \\| `(anthropic\\.claude-[a-z0-9-]+)` \\| `LABREA_MODEL_BODY='([^']*)'` \\|$")
	for _, m := range row.FindAllStringSubmatch(step, -1) {
		rows[m[1]] = m[2]
	}
	for _, id := range named {
		body, ok := rows[id]
		switch {
		case !ok:
			t.Errorf("step 1 names %s but gives it no LABREA_MODEL_BODY row", id)
		case want[id] == "":
			t.Errorf("step 1 names %s, which this test does not know: check its thinking in the Claude docs", id)
		case !json.Valid([]byte(body)) || body != want[id]:
			t.Errorf("%s: LABREA_MODEL_BODY %s, want %s", id, body, want[id])
		}
	}
	readme := read("../README.md")
	for id, body := range want {
		if !slices.Contains(named, id) {
			t.Errorf("step 1 does not name %s", id)
		}
		if !strings.Contains(readme, "`"+body+"`") {
			t.Errorf("README does not name %s's body %s", id, body)
		}
	}
}
