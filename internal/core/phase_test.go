package core

import (
	"testing"
)

// A caller's own "event" field (RDP's connect, tls and logon steps) survives as "phase": the event
// name still wins, and a phase the caller set is kept. Through a world's telemetry (With) too.
func TestTelemetryPhase(t *testing.T) {
	log := &lockedBuf{}
	tel := NewTelemetry(log)
	tel.Log("listener", map[string]any{"service": "rdp", "event": "connect"})
	tel.Log("listener", map[string]any{"service": "rdp"})
	tel.Log("listener", map[string]any{"service": "rdp", "event": "listener"})
	tel.Log("listener", map[string]any{"service": "rdp", "event": "logon", "phase": "kept"})
	tel.With("world", "w1").Log("listener", map[string]any{"service": "rdp", "event": "tls"})
	evs := netEvents(log, "listener", "")
	if len(evs) != 5 {
		t.Fatalf("%d events", len(evs))
	}
	want := []any{"connect", nil, nil, "kept", "tls"}
	for i, e := range evs {
		if e["phase"] != want[i] {
			t.Errorf("event %d: phase %v, want %v (%v)", i, e["phase"], want[i], e)
		}
	}
	if evs[4]["world"] != "w1" {
		t.Errorf("world tag lost: %v", evs[4])
	}
}
