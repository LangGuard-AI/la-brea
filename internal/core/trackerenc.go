package core

import (
	"encoding/base64"
	"slices"
	"strings"
	"unicode/utf8"
)

// tracker.jsonl holds attacker bytes: User-Agents in keys, typed user names, guessed passwords.
// encoding/json writes invalid UTF-8 as U+FFFD, so such a string would come back changed after a
// restart: a new adversary for the same client, a pinned password that no longer matches. A string
// that is not valid UTF-8, or that starts with the marker, is saved as the marker and its base64.
const trackerB64 = "\x00b64:"

// trackerKeyBytes is the room one adversary's f: keys get in the file, newest first. Its k: keys
// (tokens La Brea issued, short, at most advTokMax) are all saved.
const trackerKeyBytes = 16 << 10

func encStr(s string) string {
	if utf8.ValidString(s) && !strings.HasPrefix(s, trackerB64) {
		return s
	}
	return trackerB64 + base64.StdEncoding.EncodeToString([]byte(s))
}

func decStr(s string) string {
	if b, ok := strings.CutPrefix(s, trackerB64); ok {
		if d, err := base64.StdEncoding.DecodeString(b); err == nil {
			return string(d)
		}
	}
	return s
}

func encStrs(l []string) []string {
	for i, s := range l {
		l[i] = encStr(s)
	}
	return l
}

func decStrs(l []string) []string {
	for i, s := range l {
		l[i] = decStr(s)
	}
	return l
}

// mapStrs is m with f applied to each key and value; m itself when f changes none.
func mapStrs(m map[string]string, f func(string) string) map[string]string {
	same := true
	for k, v := range m {
		if f(k) != k || f(v) != v {
			same = false
			break
		}
	}
	if same {
		return m
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[f(k)] = f(v)
	}
	return out
}

// encode makes r's attacker strings safe for JSON (encStr); decode undoes it.
func (r *advRec) encode() {
	r.First = encStr(r.First)
	r.Keys, r.Creds, r.Crack, r.CanaryUses = encStrs(r.Keys), encStrs(r.Creds), encStrs(r.Crack), encStrs(r.CanaryUses)
	r.Auth, r.Issued, r.Pending = mapStrs(r.Auth, encStr), mapStrs(r.Issued, encStr), mapStrs(r.Pending, encStr)
	r.Lures, r.Pins = mapStrs(r.Lures, encStr), mapStrs(r.Pins, encStr)
}

func (r *advRec) decode() {
	r.First = decStr(r.First)
	r.Keys, r.Creds, r.Crack, r.CanaryUses = decStrs(r.Keys), decStrs(r.Creds), decStrs(r.Crack), decStrs(r.CanaryUses)
	r.Auth, r.Issued, r.Pending = mapStrs(r.Auth, decStr), mapStrs(r.Issued, decStr), mapStrs(r.Pending, decStr)
	r.Lures, r.Pins = mapStrs(r.Lures, decStr), mapStrs(r.Pins, decStr)
}

// savedKeys are the keys a save writes for an adversary, oldest first as they were bound: every
// k: key, and the newest f: keys up to trackerKeyBytes (the newest one always, when it is at most
// trackerKeyMax). A longer key is not saved: that client gets a new ID after a restart.
func savedKeys(keys []string) []string {
	keep := make([]bool, len(keys))
	room := trackerKeyBytes
	for i := len(keys) - 1; i >= 0; i-- {
		k := keys[i]
		switch {
		case strings.HasPrefix(k, "k:"):
			keep[i] = len(k) <= trackerKeyMax
		case len(k) <= trackerKeyMax && (len(k) <= room || room == trackerKeyBytes):
			keep[i], room = true, max(room-len(k), 0)
		}
	}
	var out []string
	for i, k := range keys {
		if keep[i] {
			out = append(out, k)
		}
	}
	return slices.Clip(out)
}
