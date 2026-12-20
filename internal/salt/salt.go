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

// S is one world's seed: the deployment's own for the root world (label ""), and for a world inside
// the maze one derived from it and the world's label, so two worlds in one process never derive alike.
type S struct{ label string }

// For is the seed of the world labelled label; For("") gives the package functions' values exactly.
func For(label string) S { return S{label} }

// Active reports whether a seed is set.
func Active() bool { return For("").Active() }

// Active reports whether derivations vary: always in a child world, which must differ from its parent.
func (s S) Active() bool { return len(seed) > 0 || s.label != "" }

// Seed is the deployment seed, for a sandboxed engine to derive the same values.
func Seed() []byte { return seed }

// Mix writes the seed into h; call it right after making the hash.
func Mix(h hash.Hash) { For("").Mix(h) }

func (s S) Mix(h hash.Hash) {
	if len(seed) > 0 || s.label != "" {
		h.Write(seed)
		h.Write([]byte{0})
	}
	if s.label != "" {
		h.Write([]byte("world\x00" + s.label + "\x00"))
	}
}

// Key derives 32 bytes for one purpose from the seed.
func Key(purpose string) [32]byte { return For("").Key(purpose) }

func (s S) Key(purpose string) [32]byte {
	h := sha256.New()
	h.Write(seed)
	if s.label != "" {
		h.Write([]byte("\x00world\x00" + s.label))
	}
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
func Offset(host string, n int) int { return For("").Offset(host, n) }

func (s S) Offset(host string, n int) int {
	if !s.Active() {
		return 0
	}
	k := s.Key("pid\x00" + strings.ToLower(host))
	return int(binary.BigEndian.Uint32(k[:]) % uint32(n))
}
