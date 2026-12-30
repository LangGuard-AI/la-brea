package core

import (
	"crypto/rand"
	"encoding/base64"
	"hash/crc32"
	"strings"
)

// providerSecret mints a provider token in its public format, for the kinds that -build-world
// maps captured tokens to (internal/content, providers.go); ok is false for any other realm. Where
// a provider has several token types, the user part's first word (before ".") picks one, and
// the first type is the default. The tokens exist nowhere, and La Brea never calls a provider.
func providerSecret(realm, user string) (string, bool) {
	switch realm {
	case "github":
		typ := tokenType(user, "ghp", "gho", "ghu", "ghs", "ghr", "pat")
		if typ == "pat" { // a fine-grained token: 22 and 59 base62 characters joined by "_" (its check part is not minted)
			return "github_pat_" + randFrom(alnum, 22) + "_" + randFrom(alnum, 59), true
		}
		r := randFrom(alnum, 30) // a classic token: 30 base62 characters, then their CRC32 in 6 base62 digits
		return typ + "_" + r + base62(crc32.ChecksumIEEE([]byte(r)), 6), true
	case "npm": // 36 base62 characters: 30 random, then a CRC32 in 6 base62 digits as in GitHub's classic tokens
		r := randFrom(alnum, 30)
		return "npm_" + r + base62(crc32.ChecksumIEEE([]byte(r)), 6), true
	case "pypi": // a macaroon for pypi.org in base64url: its fixed start, then random base64url (no valid signature)
		return "pypi-AgEIcHlwaS5vcmc" + randFrom(b64url, 160), true
	case "gitlab": // a personal access token: 20 characters of the generator's alphabet, base64url without l, I, O and 0
		return "glpat-" + randFrom("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789-_", 20), true
	case "slack":
		switch tokenType(user, "xoxb", "xoxp", "webhook") {
		case "xoxp": // a user token: team, user and token ids, then 32 hex
			return "xoxp-" + numID(12) + "-" + numID(12) + "-" + numID(13) + "-" + randFrom("0123456789abcdef", 32), true
		case "webhook": // an incoming webhook: team and bot ids, then 24 characters
			const id = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
			return "https://hooks.slack.com/services/T" + randFrom(id, 8) + "/B" + randFrom(id, 8) + "/" + randFrom(alnum, 24), true
		}
		return "xoxb-" + numID(12) + "-" + numID(13) + "-" + randFrom(alnum, 24), true // a bot token
	case "stripe": // a secret or restricted key, of the 24-character form
		return tokenType(user, "sk_live", "rk_live", "sk_test", "rk_test") + "_" + randFrom(alnum, 24), true
	case "google":
		if tokenType(user, "api", "oauth") == "oauth" { // an OAuth client secret
			return "GOCSPX-" + randFrom(b64url, 28), true
		}
		return "AIzaSy" + randFrom(b64url, 33), true // an API key
	case "huggingface":
		return "hf_" + randFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 34), true
	case "digitalocean": // a personal, OAuth or refresh token
		return tokenType(user, "dop", "doo", "dor") + "_v1_" + randFrom("0123456789abcdef", 64), true
	case "sendgrid": // a key id and its secret, base64url of 16 and 32 random bytes
		return "SG." + randB64url(16) + "." + randB64url(32), true
	}
	return "", false
}

// tokenType is user's first word if it is one of types, else the first of types.
func tokenType(user string, types ...string) string {
	w, _, _ := strings.Cut(user, ".")
	for _, t := range types {
		if w == t {
			return t
		}
	}
	return types[0]
}

// base62 is n in width base62 digits (0-9, A-Z, a-z), zeros first.
func base62(n uint32, width int) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		b[i] = digits[n%62]
		n /= 62
	}
	return string(b)
}

// numID is a numeric id of n digits that does not start with 0.
func numID(n int) string { return randFrom("123456789", 1) + randFrom("0123456789", n-1) }

func randB64url(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
