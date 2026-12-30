package sandbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"labrea/internal/shell"
)

func init() {
	testEngines["hostkey"] = func(json.RawMessage) any { // a host key as the worker makes it
		return []byte(shell.HostKey("w1", "db01").Public().(ed25519.PublicKey))
	}
}

// TestHostKeySeedEveryEngine: a worker's host keys are its parent's from its first request, whatever
// the engine, and follow a seed the parent chooses after the worker started (main reads -ssh-key
// after it starts the pool).
func TestHostKeySeedEveryEngine(t *testing.T) {
	key := func(p *Pool) string {
		t.Helper()
		var b []byte
		if err := p.Call("hostkey", nil, &b); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	early, err := Start(1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer early.Close()
	key(early) // a key made before the parent chose its seed
	shell.SetHostKeySeed(sha256.Sum256([]byte("sandbox host key seed")))
	want := string(shell.HostKey("w1", "db01").Public().(ed25519.PublicKey))
	if key(early) != want {
		t.Error("a worker that made a key before its parent chose the seed keeps its own keys")
	}
	late, err := Start(1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	if key(late) != want {
		t.Error("a worker's first key is not its parent's")
	}
}
