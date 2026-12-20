package core

import (
	"fmt"
	"labrea/internal/salt"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// Passwords read as many people's and tools' over years: varied shapes, none dominant, each unique,
// and none with characters that would break the config file, script or YAML it is planted in.
func TestRandPassword(t *testing.T) {
	shapes, seen := map[string]int{}, map[string]bool{}
	const n = 400
	for i := range n {
		pw := randPassword(salt.For(""), "ssh", fmt.Sprintf("u%d@host%d", i, i%7))
		if seen[pw] || len(pw) < 8 || len(pw) > 64 || strings.ContainsAny(pw, " '\"`\\$&;<>") || strings.ContainsAny(pw[:1], "!#%*@^-_=?.") {
			t.Fatalf("password %q: repeated, wrong length or unsafe characters", pw)
		}
		seen[pw] = true
		var shape []byte // character classes, runs collapsed: "Aa9!" for Fennel3686!
		for _, r := range pw {
			c := byte('!')
			switch {
			case unicode.IsUpper(r):
				c = 'A'
			case unicode.IsLower(r):
				c = 'a'
			case unicode.IsDigit(r):
				c = '9'
			}
			if len(shape) == 0 || shape[len(shape)-1] != c {
				shape = append(shape, c)
			}
		}
		shapes[string(shape)]++
	}
	most := 0
	for _, c := range shapes {
		most = max(most, c)
	}
	if len(shapes) < 60 || most > n/8 {
		t.Fatalf("%d shapes, the commonest %d times: %v", len(shapes), most, shapes)
	}
	if randPassword(salt.For(""), "ssh", "a@b") == randPassword(salt.For(""), "ssh", "a@b") {
		t.Fatal("the same account's passwords repeat across sessions")
	}
	// uuidgen is a service's secret, never a password someone types to log in
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	services := 0
	for i := range n {
		for _, acct := range [][2]string{{"ssh", "admin%d@db%d"}, {"ad", "u%d.x%d"}, {"entra", "u%d@x%d.example"}, {"maze", "admin_users.u%d@db%d"}} {
			if pw := randPassword(salt.For(""), acct[0], fmt.Sprintf(acct[1], i, i%7)); uuid.MatchString(pw) {
				t.Fatalf("%s login %s has uuidgen's password %s", acct[0], fmt.Sprintf(acct[1], i, i%7), pw)
			}
		}
		if uuid.MatchString(randPassword(salt.For(""), "maze", fmt.Sprintf("repo%d@git%d", i, i%7))) {
			services++
		}
	}
	if services == 0 {
		t.Fatal("no service secret is ever a uuid")
	}
}
