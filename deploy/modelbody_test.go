//go:build linux

package deploy

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/model"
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
		"`Start-Process`", "`-crash-dir`", strconv.Itoa(winshell.ReplyTokens("powershell: x")) + " output tokens", "`files`",
		"`model_settings`", "`model.json`", "`POST /api/model`"} {
		if !strings.Contains(strings.ReplaceAll(note, "\n    ", " "), s) {
			t.Errorf("README's upgrade note does not name %s", s)
		}
	}
}

// bedrockModels are the models ec2.md step 1 lists, with the LABREA_MODEL_BODY their AWS model cards
// support (checked 2026-12-28). Each serves Chat Completions In-Region in us-east-1 on bedrock-mantle,
// under /v1, and is Active. The Nemotron models turn reasoning off with "none"; gpt-oss always
// reasons, "low" at the least.
var bedrockModels = map[string]string{
	"nvidia.nemotron-nano-3-30b":   `{"reasoning_effort":"none"}`,
	"openai.gpt-oss-20b":           `{"reasoning_effort":"low"}`,
	"nvidia.nemotron-super-3-120b": `{"reasoning_effort":"none"}`,
	"openai.gpt-oss-120b":          `{"reasoning_effort":"low"}`,
}

// recommended is the model that ec2.md's setup uses: the cheapest of bedrockModels.
const recommended = "nvidia.nemotron-nano-3-30b"

// claudeBodies are the LABREA_MODEL_BODY values the Claude docs give (checked 2026-12-27): Claude
// Haiku 5.5 turns thinking off with "disabled", Claude Sonnet 5.5 refuses "disabled" (HTTP 400) and
// takes "between_tools", Claude Opus 5.5 always thinks and takes low effort.
var claudeBodies = map[string]string{
	"anthropic.claude-haiku-5-5":  `{"thinking":{"type":"disabled"}}`,
	"anthropic.claude-sonnet-5-5": `{"thinking":{"type":"between_tools"}}`,
	"anthropic.claude-opus-5-5":   `{"output_config":{"effort":"low"}}`,
}

// Each model row of ec2.md step 1 is one of bedrockModels with its body, the recommended model is the
// first row, and README's model section names the bodies of these models and of the Claude models.
// A Claude model is not a row: step 1 gives Claude Haiku 5.5 as an option, with its flags and body.
func TestBedrockModelBodies(t *testing.T) {
	step := between(t, readDoc(t, "ec2.md"), "### 1. Choose the model", "### 2. ")
	row := regexp.MustCompile("(?m)^\\| [^|]+ \\| `([a-z0-9.-]+)` \\| [^|]+ \\| `LABREA_MODEL_BODY='([^']*)'` \\|$")
	rows := row.FindAllStringSubmatch(step, -1)
	if len(rows) == 0 || rows[0][1] != recommended || !strings.Contains(rows[0][0], "(recommended)") {
		t.Fatalf("step 1's first model row is not %s, marked recommended: %q", recommended, rows)
	}
	listed := map[string]bool{}
	for _, m := range rows {
		id, body := m[1], m[2]
		listed[id] = true
		switch want, ok := bedrockModels[id]; {
		case !ok:
			t.Errorf("step 1 lists %s, which this test does not know: check its AWS model card (Chat Completions on bedrock-mantle, lifecycle, reasoning effort values)", id)
		case !json.Valid([]byte(body)) || body != want:
			t.Errorf("%s: LABREA_MODEL_BODY %s, want %s", id, body, want)
		}
	}
	readme := between(t, readDoc(t, "../README.md"), "### The model fallback", "### The sandbox")
	for id, body := range bedrockModels {
		if !listed[id] {
			t.Errorf("step 1 has no row for %s", id)
		}
		if !strings.Contains(readme, "`"+body+"`") {
			t.Errorf("README, The model fallback does not name %s's body %s", id, body)
		}
	}
	for id, body := range claudeBodies {
		if !strings.Contains(readme, "`"+body+"`") {
			t.Errorf("README, The model fallback does not name %s's body %s", id, body)
		}
	}
	claude := strings.Join(strings.Fields(step), " ")
	for _, s := range []string{
		"`-model-url=https://bedrock-mantle.us-east-1.api.aws/anthropic/v1 -model-api=messages -model=anthropic.claude-haiku-5-5 -model-key-header=bearer`",
		"`LABREA_MODEL_BODY='" + claudeBodies["anthropic.claude-haiku-5-5"] + "'`",
	} {
		if !strings.Contains(claude, s) {
			t.Errorf("step 1's Claude option does not have %s", s)
		}
	}
}

// ec2.md's Bedrock section is one setup: the key's policy (step 3), the flags and the body (step 4)
// name the recommended model, the start log it shows is the one the client writes, and the check
// calls Chat Completions on bedrock-mantle. Step 1 has Verify paragraphs for the model's Region and
// for the request fields, which no call has checked for each model; the Claude option's own Verify
// does not count.
func TestBedrockSetup(t *testing.T) {
	doc := readDoc(t, "ec2.md")
	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	const base = "https://bedrock-mantle.us-east-1.api.aws/v1"
	c, err := model.New(base, recommended, "k")
	if err != nil {
		t.Fatal(err)
	}
	c.API, c.KeyHeader = model.Chat, model.Bearer
	var body struct {
		Effort string `json:"reasoning_effort"`
	}
	if err := json.Unmarshal([]byte(bedrockModels[recommended]), &body); err != nil || body.Effort == "" {
		t.Fatal(bedrockModels[recommended], err)
	}
	steps := map[string][]string{
		"### 2. The VPC interface endpoint": {`--service-name "com.amazonaws.$AWS_REGION.bedrock-mantle"`},
		"### 3. The Bedrock API key": {
			"model=" + recommended + " # the model of step 1",
			"effort=" + body.Effort + " #",
			`url="https://bedrock-mantle.$AWS_REGION.api.aws/v1/chat/completions"`,
		},
		"### 4. The host": {
			"-model-url=" + base + " -model-api=chat -model=" + recommended + " -model-key-header=bearer",
			"LABREA_MODEL_BODY='" + bedrockModels[recommended] + "'",
			"shell model fallback on: " + c.Started(),
		},
	}
	for start, want := range steps {
		text := norm(between(t, doc, start, "\n### "))
		for _, s := range want {
			if !strings.Contains(text, s) {
				t.Errorf("ec2.md, %s does not have %q", start[4:], s)
			}
		}
	}
	var region, fields bool
	for _, p := range strings.Split(between(t, doc, "### 1. Choose the model", "### 2. "), "\n\n") {
		if !strings.Contains(p, "**Verify**") || strings.Contains(p, "Claude") {
			continue
		}
		region = region || strings.Contains(p, "Region") && strings.Contains(p, "bedrock-mantle")
		fields = fields || strings.Contains(p, "`max_completion_tokens`") && strings.Contains(p, "`reasoning_effort`")
	}
	if !region || !fields {
		t.Errorf("step 1 lacks a Verify paragraph: Region on bedrock-mantle %v, request fields %v", region, fields)
	}
}
