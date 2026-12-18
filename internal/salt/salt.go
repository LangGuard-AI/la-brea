// Package salt holds the deployment seed: random bytes kept per deployment, mixed into every value
// La Brea derives by hashing (file times, IDs, MACs, generated names), so two deployments of the same
// persona never answer alike. Set it once at startup, before anything is loaded or served. Unset (as in
// tests), derivations are as without it.
package salt

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"os"
	"strings"
)

var seed []byte

// Set installs the deployment seed.
func Set(b []byte) { seed = b }

// Active reports whether a seed is set.
func Active() bool { return len(seed) > 0 }

// Seed is the deployment seed, for a sandboxed engine to derive the same values.
func Seed() []byte { return seed }

// Mix writes the seed into h; call it right after making the hash.
func Mix(h hash.Hash) {
	if len(seed) > 0 {
		h.Write(seed)
		h.Write([]byte{0})
	}
}

// Key derives 32 bytes for one purpose from the seed.
func Key(purpose string) [32]byte {
	h := sha256.New()
	h.Write(seed)
	h.Write([]byte("\x00" + purpose))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Load reads the seed from path, creating it with 32 random bytes if missing; an empty path makes
// a fresh seed that lasts until the process exits.
func Load(path string) ([]byte, error) {
	if path == "" {
		b := make([]byte, 32)
		_, err := rand.Read(b)
		return b, err
	}
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) < 16 {
			return nil, fmt.Errorf("%s: deployment seed too short", path)
		}
		return b, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, os.WriteFile(path, b, 0o600)
}

// Offset is a stable number in [0, n) for host: how far its process IDs sit from the persona's and
// the base image's own. 0 with no seed.
func Offset(host string, n int) int {
	if !Active() {
		return 0
	}
	k := Key("pid\x00" + strings.ToLower(host))
	return int(binary.BigEndian.Uint32(k[:]) % uint32(n))
}
