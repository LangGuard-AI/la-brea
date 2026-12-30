package shell

import (
	"crypto/sha256"
	"testing"
)

// TestUseHostKeySeed: HostKeySeed is the seed the keys come from, and a sandbox worker's
// UseHostKeySeed changes it also after a key is made.
func TestUseHostKeySeed(t *testing.T) {
	k0 := HostKey("w1", "db01")
	old := hostKeys.seed
	defer func() { hostKeys.seed = old }()
	if HostKeySeed() != old {
		t.Fatal("HostKeySeed is not the seed the keys come from")
	}
	a, b := sha256.Sum256([]byte("worker seed a")), sha256.Sum256([]byte("worker seed b"))
	UseHostKeySeed(a)
	ka := HostKey("w1", "db01")
	UseHostKeySeed(b)
	kb := HostKey("w1", "db01")
	if HostKeySeed() != b || ka.Equal(k0) || kb.Equal(ka) {
		t.Fatal("UseHostKeySeed does not change the host keys")
	}
	UseHostKeySeed(a)
	if !HostKey("w1", "db01").Equal(ka) {
		t.Fatal("the same seed gives other keys")
	}
}
