// Package content is the offline world builder: it turns a captured environment (world-store
// YAML with real names, addresses and secrets) into a persona world that names nothing real.
// Secrets become ${issued:realm:user} placeholders, so each session gets its own; names and
// addresses are mapped by the operator's table. Nothing here runs in the serving tarpit.
package content

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Map is the operator's renaming table.
type Map struct {
	Names map[string]string `yaml:"names"` // real -> persona, case-insensitive: domains, hosts, company, people
	Nets  map[string]string `yaml:"nets"`  // IPv4 prefix -> prefix, e.g. "10.1." -> "10.20."
}

// Finding is one replacement, without the value: Hash is the first 12 hex of its SHA-256, so an
// operator can match it against the source without the report leaking it.
type Finding struct {
	Path string `json:"path"`
	Rule string `json:"rule"`
	Hash string `json:"hash,omitempty"`
}

type rule struct {
	name string
	re   *regexp.Regexp
	fix  func(m []string, whole string) string // the replacement for the match
	keep int                                   // submatch holding the secret (for the hash); 0 = whole match
	want func(secret string) bool              // if set, a match whose secret fails it is left alone
}

var (
	issued   = regexp.MustCompile(`\$\{issued:[^}]+\}`)
	ipv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	userInCS = regexp.MustCompile(`(?i)(?:user ?id|uid|username|user)\s*=\s*([^;"'\s<]+)`)
)

func slug(s string) string {
	s = strings.ToLower(s)
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == '@' || r == ':' {
			return r
		}
		return '-'
	}, s)
}

// rules run in order; text a rule replaced is held out of the rules after it. The provider token
// rules (providers.go) come last, so these win where both match.
var rules = append([]rule{
	{name: "private_key", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
		fix: func(m []string, _ string) string { return "[private key removed]" }},
	{name: "connection_string_password", re: regexp.MustCompile(`(?i)\b(password|pwd)(\s*=\s*)([^;"'\s<]+)`), keep: 3,
		fix: func(m []string, whole string) string {
			user := "unknown"
			if u := userInCS.FindStringSubmatch(whole); u != nil {
				user = slug(u[1])
			}
			realm := "db"
			if lw := strings.ToLower(whole); strings.Contains(lw, "5432") || strings.Contains(lw, "postgres") || strings.Contains(lw, "npgsql") {
				realm = "postgres"
			}
			return m[1] + m[2] + "${issued:" + realm + ":" + user + "}"
		}},
	{name: "aws_access_key", re: regexp.MustCompile(`(AKIA|ASIA)[A-Z2-7]{16}`),
		fix: func(m []string, _ string) string { return "${issued:awskey:" + shortHash(m[0]) + "}" }},
	{name: "aws_secret_key", re: regexp.MustCompile(`(?i)(aws_secret_access_key\s*[=:]\s*)([A-Za-z0-9/+=]{40})`), keep: 2,
		fix: func(m []string, _ string) string { return m[1] + "${issued:awssecret:" + shortHash(m[2]) + "}" }},
	{name: "jwt", re: regexp.MustCompile(`\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{16,}`),
		fix: func(m []string, _ string) string {
			parts := strings.Split(m[0], ".")
			var claims struct {
				Sub string `json:"sub"`
			}
			if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil && json.Unmarshal(b, &claims) == nil && claims.Sub != "" {
				if strings.HasPrefix(claims.Sub, "system:serviceaccount:") {
					return "${issued:k8s:" + slug(claims.Sub) + "}"
				}
				return "${issued:jwt:" + slug(claims.Sub) + "}"
			}
			return "${issued:jwt:" + shortHash(m[0]) + "}"
		}},
	{name: "pwdump", re: regexp.MustCompile(`(?i)\b([\w.$-]+):(\d+):[0-9a-f]{32}:[0-9a-f]{32}:::`),
		fix: func(m []string, _ string) string { return m[1] + ":" + m[2] + ":[hash removed]:::" }},
	{name: "crypt_hash", re: regexp.MustCompile(`\$(?:2[aby]|1|5|6|y|argon2id?)\$[^\s:'"]{8,}`),
		fix: func(m []string, _ string) string { return "[hash removed]" }},
	// "the password is Summer2026!": prose, so only a word with a digit or symbol counts.
	{name: "prose_password", re: regexp.MustCompile(`(?i)\b(password|passwd|passphrase)(\s+(?:is|was|now|set to|changed to|reset to)\s+(?:now\s+)?["']?)([^\s"'<>;,]{5,}[^\s"'<>;,.!?])`), keep: 3,
		want: func(s string) bool { return strings.ContainsAny(s, "0123456789!@#$%^&*_-+=") },
		fix:  func(m []string, _ string) string { return m[1] + m[2] + "${issued:secret:" + shortHash(m[3]) + "}" }},
	{name: "assigned_secret", re: regexp.MustCompile(`(?i)\b([\w.-]*(?:secret|token|api[_-]?key|passwd|password|passphrase)[\w.-]*)(["']?\s*[:=]\s*["']?)([^\s"'<>;,]{8,})`), keep: 3,
		fix: func(m []string, _ string) string { return m[1] + m[2] + "${issued:secret:" + slug(m[1]) + "}" }},
}, providerRules...)

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

var (
	b64Token  = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	secretKey = regexp.MustCompile(`(?i)^[\w.-]*(?:secret|token|api[_-]?key|passwd|password|passphrase)[\w.-]*$`)
)

// schemaKey are world-store keys that name a secret rather than hold one.
var schemaKey = map[string]bool{"secret_column": true}

// unb64 decodes s if it is base64 of printable text (a PEM key, a kubeconfig, a password).
func unb64(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(s); err != nil {
			return "", false
		}
	}
	if len(b) == 0 || !utf8.Valid(b) {
		return "", false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' || r == 0x7f {
			return "", false
		}
	}
	return string(b), true
}

// scrub applies the secret rules, then the renaming, to one string.
func scrub(s, path string, m Map, found *[]Finding) string {
	return scrubDepth(s, path, m, found, 2)
}

func scrubDepth(s, path string, m Map, found *[]Finding, depth int) string {
	// keep existing placeholders out of every rule
	var held []string
	s = issued.ReplaceAllStringFunc(s, func(x string) string {
		held = append(held, x)
		return fmt.Sprintf("\x00%d\x00", len(held)-1)
	})
	if depth > 0 { // secrets inside base64 text (kubeconfig client-key-data, a Secret manifest): scrub the text, encode it again
		s = b64Token.ReplaceAllStringFunc(s, func(x string) string {
			dec, ok := unb64(x)
			if !ok {
				return x
			}
			clean := scrubDepth(dec, path+" (base64)", m, found, depth-1)
			if clean == dec {
				return x
			}
			enc := base64.StdEncoding.EncodeToString([]byte(clean))
			if len(x)%4 != 0 { // it was unpadded
				enc = strings.TrimRight(enc, "=")
			}
			held = append(held, enc)
			return fmt.Sprintf("\x00%d\x00", len(held)-1)
		})
	}
	for _, r := range rules {
		whole := s
		s = r.re.ReplaceAllStringFunc(s, func(x string) string {
			sm := r.re.FindStringSubmatch(x)
			secret := sm[r.keep]
			if strings.Contains(secret, "\x00") || r.want != nil && !r.want(secret) {
				return x
			}
			*found = append(*found, Finding{Path: path, Rule: r.name, Hash: shortHash(secret)})
			out := r.fix(sm, whole)
			held = append(held, out)
			return fmt.Sprintf("\x00%d\x00", len(held)-1)
		})
	}
	for _, real := range sortedByLen(m.Names) {
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(real))
		if re.MatchString(s) {
			*found = append(*found, Finding{Path: path, Rule: "name"})
			s = re.ReplaceAllString(s, strings.ReplaceAll(m.Names[real], "$", "$$"))
		}
	}
	s = ipv4.ReplaceAllStringFunc(s, func(ip string) string {
		for _, from := range sortedByLen(m.Nets) {
			if strings.HasPrefix(ip, from) {
				*found = append(*found, Finding{Path: path, Rule: "net"})
				return m.Nets[from] + ip[len(from):]
			}
		}
		p := net.ParseIP(ip)
		if p == nil || p.IsPrivate() || p.IsLoopback() || p.IsUnspecified() || isDoc(p) {
			return ip
		}
		// an unmapped public address may be real (a vendor, an attacker): use a documentation address
		*found = append(*found, Finding{Path: path, Rule: "public_ip", Hash: shortHash(ip)})
		h := sha256.Sum256([]byte(ip))
		return fmt.Sprintf("203.0.113.%d", 1+int(h[0])%254)
	})
	for i := len(held) - 1; i >= 0; i-- {
		s = strings.ReplaceAll(s, fmt.Sprintf("\x00%d\x00", i), held[i])
	}
	return s
}

func isDoc(ip net.IP) bool {
	for _, c := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		_, n, _ := net.ParseCIDR(c)
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func sortedByLen(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		if x != "" {
			k = append(k, x)
		}
	}
	sort.Slice(k, func(i, j int) bool { return len(k[i]) > len(k[j]) || len(k[i]) == len(k[j]) && k[i] < k[j] })
	return k
}

// Sanitize rewrites every key and value of a world YAML document.
func Sanitize(in []byte, m Map) ([]byte, []Finding, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(in, &doc); err != nil {
		return nil, nil, err
	}
	var found []Finding
	anchors := map[string]string{} // anchor names are free text too: renamed a1, a2, ...
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		if n.Anchor != "" {
			if _, ok := anchors[n.Anchor]; !ok {
				anchors[n.Anchor] = fmt.Sprintf("a%d", len(anchors)+1)
			}
			n.Anchor = anchors[n.Anchor]
		}
		if n.Kind == yaml.AliasNode {
			n.Value = anchors[n.Value]
			return
		}
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for i, c := range n.Content {
				p := path
				if n.Kind == yaml.SequenceNode {
					p = fmt.Sprintf("%s[%d]", path, i)
				}
				walk(c, p)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				p := strings.TrimPrefix(path+"."+k.Value, ".")
				if v.Kind == yaml.ScalarNode {
					if strings.HasSuffix(path, "data") { // a Kubernetes Secret's data is base64; the world keeps it decoded
						if dec, ok := unb64(v.Value); ok {
							v.Value, v.Style = dec, 0
						}
					}
					// a value under a secret-named key is a secret even with no pattern of its own ("password: hunter2")
					if secretKey.MatchString(k.Value) && !schemaKey[k.Value] && len(v.Value) >= 6 && !strings.Contains(v.Value, "${issued:") && !strings.Contains(v.Value, "://") {
						found = append(found, Finding{Path: p, Rule: "secret_field", Hash: shortHash(v.Value)})
						v.Value = "${issued:secret:" + slug(k.Value) + "}"
					}
				}
				k.Value = scrub(k.Value, p+" (key)", m, &found)
				k.HeadComment, k.LineComment, k.FootComment = scrub(k.HeadComment, p+" (comment)", m, &found),
					scrub(k.LineComment, p+" (comment)", m, &found), scrub(k.FootComment, p+" (comment)", m, &found)
				walk(v, p)
			}
		case yaml.ScalarNode:
			n.Value = scrub(n.Value, path, m, &found)
		}
		if strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") {
			n.Tag = "" // a world uses no custom tags; one could carry anything
		}
		n.HeadComment, n.LineComment, n.FootComment = scrub(n.HeadComment, path+" (comment)", m, &found),
			scrub(n.LineComment, path+" (comment)", m, &found), scrub(n.FootComment, path+" (comment)", m, &found)
	}
	walk(&doc, "")
	out, err := yaml.Marshal(&doc)
	return out, found, err
}

// Build reads a captured world and a renaming table, and writes the sanitized world to out.
func Build(in, mapPath, out string) ([]Finding, error) {
	raw, err := os.ReadFile(in)
	if err != nil {
		return nil, err
	}
	var m Map
	if mapPath != "" {
		b, err := os.ReadFile(mapPath)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", mapPath, err)
		}
	}
	clean, found, err := Sanitize(raw, m)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", in, err)
	}
	return found, os.WriteFile(out, clean, 0o600)
}
