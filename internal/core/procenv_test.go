package core

import (
	"regexp"
	"strings"
	"testing"
)

// TestViteProcEnviron: on the shipped persona, /proc/self/environ and /proc/<pid>/environ of the
// dev user's processes, allowed by an import and read through /@fs (as the bots do), show the
// session's own Anthropic key, and cred_issued names it.
func TestViteProcEnviron(t *testing.T) {
	s, log := canaryServer(t)
	const ip = "198.51.100.31"
	keyRe := regexp.MustCompile(`ANTHROPIC_API_KEY=(sk-ant-api03-[A-Za-z0-9_-]{93}AA)`)
	var a *Adversary
	keys := map[string]bool{}
	rewritten := regexp.MustCompile(`/@fs(/proc/[0-9a-z]+/environ)`)
	for _, p := range []string{"self", "1187", "1188", "1342", "1355", "1356", "1368"} {
		f := "/proc/" + p + "/environ"
		reply, _ := viteRaw(t, s, ip, "/@id/__vite-browser-external:x$%7Bimport(%22"+f+"%22)%7D")
		m := rewritten.FindStringSubmatch(reply)
		if !strings.Contains(reply, " 200 ") || m == nil {
			t.Fatalf("%s: the import is not allowed: %.600q", f, reply)
		}
		// the bot follows the import as Vite rewrote it: the real path, /proc/self resolved
		reply, adv := viteRaw(t, s, ip, "/@fs"+m[1])
		a = adv
		m = keyRe.FindStringSubmatch(reply)
		if m == nil || strings.Contains(reply, "${issued") {
			t.Errorf("%s: no issued Anthropic key: %.600q", f, reply)
			continue
		}
		keys[m[1]] = true
		if (p == "self" || p >= "1355") != strings.Contains(reply, "npm_lifecycle_event=dev") {
			t.Errorf("%s: npm's script environment wrong: %.600q", f, reply)
		}
		if strings.Contains(reply, "INVOCATION_ID=") {
			t.Errorf("%s: a systemd service's environment: %.600q", f, reply)
		}
	}
	if len(keys) != 1 {
		t.Fatalf("want one key for the session, got %v", keys)
	}
	issued := false
	for _, ev := range eventsNamed(log, "cred_issued") {
		if sec, _ := ev["secret"].(string); ev["adversary"] == a.ID && ev["canary"] == "llm-anthropic" && keys[sec] {
			issued = true
		}
	}
	if !issued {
		t.Fatalf("no cred_issued for the key the replies show (%v):\n%s", keys, log.String())
	}
}
