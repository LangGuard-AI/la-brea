package core

import (
	"hash/crc32"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"labrea/internal/content"
	"labrea/internal/salt"
)

// The provider kinds mint each token type in its format, every one different, and -build-world
// takes each minted token back to its own kind: the minted format is the one the rule finds.
func TestSecretForProviderKinds(t *testing.T) {
	for _, c := range []struct {
		realm, user, shape, rule, ph string
	}{
		{"github", "ghp.1a2b3c", `ghp_[A-Za-z0-9]{36}`, "github_token", "${issued:github:ghp."},
		{"github", "ghs.1a2b3c", `ghs_[A-Za-z0-9]{36}`, "github_token", "${issued:github:ghs."},
		{"github", "ci-bot", `ghp_[A-Za-z0-9]{36}`, "github_token", "${issued:github:ghp."},
		{"github", "pat.1a2b3c", `github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`, "github_fine_grained_token", "${issued:github:pat."},
		{"npm", "1a2b3c", `npm_[A-Za-z0-9]{36}`, "npm_token", "${issued:npm:"},
		{"pypi", "1a2b3c", `pypi-AgEIcHlwaS5vcmc[\w-]{160}`, "pypi_token", "${issued:pypi:"},
		{"gitlab", "1a2b3c", `glpat-[A-HJ-NP-Za-km-z1-9_-]{20}`, "gitlab_token", "${issued:gitlab:"},
		{"slack", "xoxb.1a2b3c", `xoxb-[1-9][0-9]{11}-[1-9][0-9]{12}-[A-Za-z0-9]{24}`, "slack_token", "${issued:slack:xoxb."},
		{"slack", "xoxp.1a2b3c", `xoxp-[1-9][0-9]{11}-[1-9][0-9]{11}-[1-9][0-9]{12}-[0-9a-f]{32}`, "slack_token", "${issued:slack:xoxp."},
		{"slack", "webhook.1a2b3c", `https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[A-Za-z0-9]{24}`, "slack_webhook", "${issued:slack:webhook."},
		{"stripe", "rk_live.1a2b3c", `rk_live_[A-Za-z0-9]{24}`, "stripe_key", "${issued:stripe:rk_live."},
		{"stripe", "payments", `sk_live_[A-Za-z0-9]{24}`, "stripe_key", "${issued:stripe:sk_live."},
		{"google", "api.1a2b3c", `AIzaSy[\w-]{33}`, "google_api_key", "${issued:google:api."},
		{"google", "oauth.1a2b3c", `GOCSPX-[\w-]{28}`, "google_oauth_secret", "${issued:google:oauth."},
		{"huggingface", "1a2b3c", `hf_[A-Za-z]{34}`, "huggingface_token", "${issued:huggingface:"},
		{"digitalocean", "dor.1a2b3c", `dor_v1_[0-9a-f]{64}`, "digitalocean_token", "${issued:digitalocean:dor."},
		{"sendgrid", "1a2b3c", `SG\.[\w-]{21}[AQgw]\.[\w-]{42}[AEIMQUYcgkosw048]`, "sendgrid_key", "${issued:sendgrid:"},
	} {
		shape := regexp.MustCompile(`^` + c.shape + `$`)
		seen := map[string]bool{}
		for range 100 {
			k := secretFor(nil, salt.For(""), c.realm, c.user)
			if !shape.MatchString(k) || seen[k] {
				t.Fatalf("%s:%s: %q: wrong shape or minted twice", c.realm, c.user, k)
			}
			seen[k] = true
			out, found, err := content.Sanitize([]byte("notes: \"echo "+k+" >x\"\n"), content.Map{})
			if err != nil || strings.Contains(string(out), k) || !strings.Contains(string(out), c.ph) || len(found) != 1 || found[0].Rule != c.rule {
				t.Fatalf("%s:%s: -build-world on %q: %s %+v %v", c.realm, c.user, k, out, found, err)
			}
		}
	}
}

// A minted classic token ends in the base62 CRC32 of its 30 random characters.
func TestGitHubTokenChecksum(t *testing.T) {
	for range 200 {
		k := secretFor(nil, salt.For(""), "github", "gho.x")
		body, sum := k[4:34], k[34:]
		// big.Int's base62 digits are 0-9, a-z, A-Z: swap the case for 0-9, A-Z, a-z
		want := strings.Map(func(r rune) rune {
			if unicode.IsUpper(r) {
				return unicode.ToLower(r)
			}
			return unicode.ToUpper(r)
		}, new(big.Int).SetUint64(uint64(crc32.ChecksumIEEE([]byte(body)))).Text(62))
		want = strings.Repeat("0", 6-len(want)) + want
		if !strings.HasPrefix(k, "gho_") || sum != want {
			t.Fatalf("%q: checksum %q, want %q", k, sum, want)
		}
		if n := secretFor(nil, salt.For(""), "npm", "x"); !strings.HasPrefix(n, "npm_") || n[34:] != base62(crc32.ChecksumIEEE([]byte(n[4:34])), 6) {
			t.Fatalf("%q: no CRC32 check part", n)
		}
	}
	if base62(0, 6) != "000000" || base62(61, 6) != "00000z" || base62(62, 6) != "000010" || base62(^uint32(0), 6) != "4gfFC3" {
		t.Fatal(base62(0, 6), base62(61, 6), base62(62, 6), base62(^uint32(0), 6))
	}
}
