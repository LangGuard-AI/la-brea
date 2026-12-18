package salt

import (
	"bytes"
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
