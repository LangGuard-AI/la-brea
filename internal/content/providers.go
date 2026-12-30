package content

import "regexp"

// providerRules find bare provider tokens by their fixed prefix, alphabet and length. They run
// after the keyword rules, so a token under a secret's name (TOKEN=...) keeps that rule's
// placeholder. Each maps to the issued kind that mints the same format (secretFor in
// internal/core): the same prefix, alphabet and length. Where the format has a check part, the kind
// mints a part of the same shape that a checker may refuse (README, Sanitizer).
var providerRules = []rule{
	tokenRule("github_token", `gh[oprsu]_[\w-]+`, `gh[oprsu]_[A-Za-z0-9]{36}`, typed("github", 3)),
	tokenRule("github_fine_grained_token", `github_pat_[\w-]+`, `github_pat_[A-Za-z0-9_]{82}`,
		func(tok string) string { return "${issued:github:pat." + shortHash(tok) + "}" }),
	tokenRule("gitlab_token", `glpat-[\w-]+`, `glpat-[\w-]{20}`, kind("gitlab")),
	tokenRule("slack_token", `xox[bp]-[\w-]+`,
		`xoxb-[0-9]{8,14}-[0-9]{8,14}-[A-Za-z0-9]{24}|xoxp-[0-9]{8,14}-[0-9]{8,14}-[0-9]{8,14}-[0-9a-f]{32}`, typed("slack", 4)),
	tokenRule("slack_webhook", `https://hooks\.slack\.com/services/T\w+/B\w+/[\w-]+`,
		`https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}`,
		func(tok string) string { return "${issued:slack:webhook." + shortHash(tok) + "}" }),
	tokenRule("stripe_key", `[rs]k_(?:live|test)_[\w-]+`, `[rs]k_(?:live|test)_(?:[A-Za-z0-9]{24}|[A-Za-z0-9]{99})`, typed("stripe", 7)),
	tokenRule("google_api_key", `AIza[\w-]+`, `AIza[\w-]{35}`, func(tok string) string { return "${issued:google:api." + shortHash(tok) + "}" }),
	tokenRule("google_oauth_secret", `GOCSPX-[\w-]+`, `GOCSPX-[\w-]{28}`,
		func(tok string) string { return "${issued:google:oauth." + shortHash(tok) + "}" }),
	tokenRule("npm_token", `npm_[\w-]+`, `npm_[A-Za-z0-9]{36}`, kind("npm")),
	tokenRule("pypi_token", `pypi-AgEIcHlwaS5vcmc[\w-]+`, `pypi-AgEIcHlwaS5vcmc[\w-]{50,}`, kind("pypi")),
	tokenRule("huggingface_token", `hf_[\w-]+`, `hf_[A-Za-z]{34}`, kind("huggingface")),
	tokenRule("digitalocean_token", `do[opr]_v1_[\w-]+`, `do[opr]_v1_[0-9a-f]{64}`, typed("digitalocean", 3)),
	tokenRule("sendgrid_key", `SG\.[\w-]{22}\.[\w-]+`, `SG\.[\w-]{22}\.[\w-]{43}`, kind("sendgrid")),
	tokenRule("openai_key", `sk-[\w-]+`, `sk-proj-[\w-]{74}T3BlbkFJ[\w-]{74}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`, kind("openai")),
	tokenRule("anthropic_key", `sk-ant-[\w-]+`, `sk-ant-api03-[\w-]{93}AA`, kind("anthropic")),
	tokenRule("openrouter_key", `sk-or-[\w-]+`, `sk-or-v1-[0-9a-f]{64}`, kind("openrouter")),
	tokenRule("xai_key", `xai-[\w-]+`, `xai-[A-Za-z0-9]{80}`, kind("xai")),
}

// tokenRule matches body after a character that cannot be in a token. body ends in a greedy run of
// token characters, so a match ends where the token does and shape, the exact format, decides.
func tokenRule(name, body, shape string, ph func(tok string) string) rule {
	exact := regexp.MustCompile(`^(?:` + shape + `)$`)
	return rule{name: name, re: regexp.MustCompile(`(^|[^\w-])(` + body + `)`), keep: 2, want: exact.MatchString,
		fix: func(m []string, _ string) string { return m[1] + ph(m[2]) }}
}

// kind is the placeholder of a single-format kind.
func kind(realm string) func(string) string {
	return func(tok string) string { return "${issued:" + realm + ":" + shortHash(tok) + "}" }
}

// typed is the placeholder of a kind with several token types: the user part starts with the
// token's first n characters (ghp, xoxb, sk_live), which the kind mints again.
func typed(realm string, n int) func(string) string {
	return func(tok string) string { return "${issued:" + realm + ":" + tok[:n] + "." + shortHash(tok) + "}" }
}
