package content

import (
	"strings"
	"testing"
)

// fake repeats alpha to n characters: a value in a token's format that is plainly not a token.
func fake(alpha string, n int) string { return strings.Repeat(alpha, n/len(alpha)+1)[:n] }

const (
	fakeAlnum = "Fake0Token"
	fakeHex   = "0fa4e"
	fakeDigit = "1234567890"
)

// Each provider rule takes its token, bare in text, to its kind's placeholder, once; a value one
// character off (or of the wrong alphabet) stays as it was.
func TestProviderRules(t *testing.T) {
	marker := "T3Blb" + "kFJ"
	for _, c := range []struct{ rule, tok, near, ph string }{
		{"github_token", "ghp_" + fake(fakeAlnum, 36), "ghp_" + fake(fakeAlnum, 35), "${issued:github:ghp."},
		{"github_token", "ghs_" + fake(fakeAlnum, 36), "ghx_" + fake(fakeAlnum, 36), "${issued:github:ghs."},
		{"github_fine_grained_token", "github_pat_" + fake(fakeAlnum, 22) + "_" + fake(fakeAlnum, 59), "github_pat_" + fake(fakeAlnum, 81), "${issued:secret:"},
		{"gitlab_token", "glpat-" + fake("Fake-Token_", 20), "glpat-" + fake("Fake-Token_", 21), "${issued:gitlab:"},
		{"slack_token", "xoxb-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 13) + "-" + fake(fakeAlnum, 24),
			"xoxb-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 13) + "-" + fake(fakeAlnum, 23), "${issued:slack:xoxb."},
		{"slack_token", "xoxp-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 13) + "-" + fake(fakeHex, 32),
			"xoxp-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 12) + "-" + fake(fakeDigit, 13) + "-" + fake("0FA4E", 32), "${issued:slack:xoxp."},
		{"slack_webhook", "https://hooks.slack.com/services/T00000000/B00000000/" + fake("X", 24),
			"https://hooks.slack.com/services/T00000000/B00000000/" + fake("X", 23), "${issued:slack:webhook."},
		{"stripe_key", "sk_live_" + fake(fakeAlnum, 24), "sk_live_" + fake(fakeAlnum, 25), "${issued:stripe:sk_live."},
		{"stripe_key", "rk_test_" + fake(fakeAlnum, 99), "pk_live_" + fake(fakeAlnum, 24), "${issued:stripe:rk_test."},
		{"google_api_key", "AIza" + fake("Fake-Key_0", 35), "AIza" + fake("Fake-Key_0", 34), "${issued:google:api."},
		{"google_oauth_secret", "GOCSPX-" + fake("Fake-Secret_0", 28), "GOCSPX-" + fake("Fake-Secret_0", 29), "${issued:google:oauth."},
		{"npm_token", "npm_" + fake(fakeAlnum, 36), "npm_" + fake(fakeAlnum, 37), "${issued:secret:"},
		{"pypi_token", "pypi-AgEIcHlwaS5vcmc" + fake("Fake-Macaroon_", 120), "pypi-AgEIcHlwaS5vcmc" + fake("Fake-Macaroon_", 20), "${issued:secret:"},
		{"huggingface_token", "hf_" + fake("FakeToken", 34), "hf_" + fake(fakeAlnum, 34), "${issued:huggingface:"},
		{"digitalocean_token", "dop_v1_" + fake(fakeHex, 64), "dop_v1_" + fake(fakeHex, 63), "${issued:digitalocean:dop."},
		{"sendgrid_key", "SG." + fake("Fake-Key_", 22) + "." + fake("Fake-Secret_", 43), "SG." + fake("Fake-Key_", 22) + "." + fake("Fake-Secret_", 42), "${issued:sendgrid:"},
		{"openai_key", "sk-proj-" + fake("Fake-Key_", 74) + marker + fake("Fake-Key_", 74), "sk-proj-" + fake("Fake-Key_", 156), "${issued:openai:"},
		{"openai_key", "sk-" + fake(fakeAlnum, 20) + marker + fake(fakeAlnum, 20), "sk-" + fake(fakeAlnum, 21) + marker + fake(fakeAlnum, 20), "${issued:openai:"},
		{"anthropic_key", "sk-ant-api03-" + fake("Fake-Key_", 93) + "AA", "sk-ant-api03-" + fake("Fake-Key_", 93) + "AB", "${issued:anthropic:"},
		{"openrouter_key", "sk-or-v1-" + fake(fakeHex, 64), "sk-or-v1-" + fake(fakeHex, 65), "${issued:openrouter:"},
		{"xai_key", "xai-" + fake(fakeAlnum, 80), "xai-" + fake(fakeAlnum, 79), "${issued:xai:"},
	} {
		var found []Finding
		got := scrub("curl -H 'Authorization: Bearer "+c.tok+"' https://api.example.com/", "f", Map{}, &found)
		if strings.Contains(got, c.tok) || !strings.Contains(got, "Bearer "+c.ph) || !strings.HasSuffix(got, "}' https://api.example.com/") ||
			len(found) != 1 || found[0].Rule != c.rule || found[0].Hash != shortHash(c.tok) {
			t.Errorf("%s: %q -> %q %+v", c.rule, c.tok, got, found)
		}
		found = nil
		near := "x " + c.near + " y"
		if got := scrub(near, "f", Map{}, &found); got != near || len(found) != 0 {
			t.Errorf("%s: near miss %q -> %q %+v", c.rule, c.near, got, found)
		}
	}
}

// A token is a whole run of token characters: one that a longer word holds is not taken.
// Tokens next to each other each get their own placeholder, and the same token the same one.
func TestProviderRuleBoundaries(t *testing.T) {
	gh, npm := "ghp_"+fake(fakeAlnum, 36), "npm_"+fake("Fake1Npm", 36)
	for _, s := range []string{"x" + gh, "_" + gh, "-" + gh, gh + "_", gh + "-x", gh + "a"} {
		var found []Finding
		if got := scrub(s, "f", Map{}, &found); got != s || len(found) != 0 {
			t.Errorf("%q -> %q %+v", s, got, found)
		}
	}
	var found []Finding
	got := scrub("git clone https://"+gh+"@git.example.com/x/y\n"+gh+"\n"+npm+","+gh, "f", Map{}, &found)
	ph := "${issued:github:ghp." + shortHash(gh) + "}"
	if want := "git clone https://" + ph + "@git.example.com/x/y\n" + ph + "\n${issued:secret:" + shortHash(npm) + "}," + ph; got != want || len(found) != 4 {
		t.Errorf("got %q, want %q %+v", got, want, found)
	}
	// right after a placeholder: the rule's leading character is the held text's own end
	found = nil
	in := "${issued:ssh:root@db}" + gh + " AKIAIOSFODNN7EXAMPLE" + npm
	if got, want := scrub(in, "f", Map{}, &found), "${issued:ssh:root@db}"+ph+" ${issued:awskey:"+shortHash("AKIAIOSFODNN7EXAMPLE")+"}${issued:secret:"+shortHash(npm)+"}"; got != want || len(found) != 3 {
		t.Errorf("got %q, want %q %+v", got, want, found)
	}
}

// The keyword rules run first: a token under a secret's name keeps their placeholder, and no
// provider rule replaces it again.
func TestProviderRulesAfterKeywordRules(t *testing.T) {
	gh := "ghp_" + fake(fakeAlnum, 36)
	in := "notes: \"GITHUB_TOKEN=" + gh + "\"\napi_token: " + gh + "\nhistory: \"export X=1; echo " + gh + "\"\n"
	out, found, err := Sanitize([]byte(in), Map{})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"GITHUB_TOKEN=${issued:secret:github_token}", "api_token: ${issued:secret:api_token}", "echo ${issued:github:ghp." + shortHash(gh) + "}"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	rules := map[string]int{}
	for _, f := range found {
		rules[f.Rule]++
	}
	if strings.Contains(s, gh) || rules["assigned_secret"] != 1 || rules["secret_field"] != 1 || rules["github_token"] != 1 || len(found) != 3 {
		t.Errorf("%s %+v", s, found)
	}
}
