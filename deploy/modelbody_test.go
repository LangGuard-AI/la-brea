//go:build linux

package deploy

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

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
