package salt

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKeepsTheSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seed")
	a, err := Load(path)
	if err != nil || len(a) != 32 {
		t.Fatal(a, err)
	}
	if b, err := Load(path); err != nil || !bytes.Equal(a, b) {
		t.Fatal("a second start made another seed")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	os.WriteFile(path, []byte("short"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("a truncated seed was accepted")
	}
	if Offset("h", 10) != 0 {
		t.Fatal("offset without a seed")
	}
}

// The root world's seed is the package's: every value derived before worlds had seeds of their own
// stays as it was. A child world's differ, seeded or not.
func TestForRootIsThePackage(t *testing.T) {
	defer Set(nil)
	for _, s := range [][]byte{nil, []byte("0123456789abcdef")} {
		Set(s)
		r, c := For(""), For("a1b2c3")
		if r.Key("x") != Key("x") || r.Offset("h", 400) != Offset("h", 400) || r.Active() != Active() {
			t.Fatal("For(\"\") is not the package's seed")
		}
		h1, h2 := sha256.New(), sha256.New()
		r.Mix(h1)
		Mix(h2)
		if !bytes.Equal(h1.Sum(nil), h2.Sum(nil)) {
			t.Fatal("For(\"\").Mix differs")
		}
		h3 := sha256.New()
		c.Mix(h3)
		if c.Key("x") == r.Key("x") || bytes.Equal(h3.Sum(nil), h1.Sum(nil)) || !c.Active() || c.Key("x") == For("other").Key("x") {
			t.Fatal("a child world derives as its parent")
		}
	}
}
