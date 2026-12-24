package core

import (
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"labrea/internal/salt"
)

// LLM provider keys are minted in each provider's public format, every one different, and the
// key harvesters' own regex (the bot of 2026-12-22, harvest2.sh) keeps them.
func TestSecretForProviders(t *testing.T) {
	b, err := os.ReadFile("../vite/testdata/payloads-20261222/harvest2.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`grep -rIhE "([^"]+)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no regex in harvest2.sh")
	}
	harvest := regexp.MustCompile(`^(?:` + string(m[1]) + `)$`)
	for realm, shape := range map[string]*regexp.Regexp{
		"openai":     regexp.MustCompile(`^sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}$`),
		"anthropic":  regexp.MustCompile(`^sk-ant-api03-[A-Za-z0-9_-]{93}AA$`),
		"openrouter": regexp.MustCompile(`^sk-or-v1-[0-9a-f]{64}$`),
		"gemini":     regexp.MustCompile(`^AIzaSy[A-Za-z0-9_-]{33}$`),
		"xai":        regexp.MustCompile(`^xai-[A-Za-z0-9]{80}$`),
	} {
		seen := map[string]bool{}
		for range 200 {
			k := secretFor(nil, salt.For(""), realm, "svc")
			if !shape.MatchString(k) || !harvest.MatchString(k) || seen[k] {
				t.Fatalf("%s: key %q: wrong shape, missed by the harvester's regex, or minted twice", realm, k)
			}
			seen[k] = true
		}
	}
}

// viteRaw sends one raw request to the dev server as the adversary at ip and returns the reply.
func viteRaw(t *testing.T, s *Server, ip, uri string) (string, *Adversary) {
	t.Helper()
	sv := s.service("vite")
	a, _ := s.T.Resolve(nil, sv.plugin.Name+"|"+ip)
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		s.serviceConn(srv, a, ip, sv, false)
	}()
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(60 * time.Second))
	go cli.Write([]byte("GET " + uri + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\nConnection: close\r\n\r\n"))
	b, _ := io.ReadAll(cli)
	return string(b), a
}

// The bot of 2026-12-22's key harvesters, run by two sessions: each reads its own OpenAI and
// Anthropic keys, cred_issued names the canary, and no key reaches the feed.
func TestViteLLMCanaries(t *testing.T) {
	s, log := canaryServer(t)
	s.T.IOC, _ = LoadIOCs("", s.P)
	run := func(ip, file string) (string, *Adversary) {
		uri, err := os.ReadFile(filepath.Join("testdata", "vite-payloads-20261222", file))
		if err != nil {
			t.Fatal(err)
		}
		return viteRaw(t, s, ip, strings.TrimSpace(string(uri)))
	}
	envReply, a := run("198.51.100.21", "3.uri") // env and the parents' .env files
	grepReply, b := run("203.0.113.22", "4.uri") // grep for key shapes under /home and more
	keys := map[string]string{}                  // adversary|canary -> key
	for _, ev := range eventsNamed(log, "cred_issued") {
		if c, ok := ev["canary"].(string); ok {
			keys[ev["adversary"].(string)+"|"+c], _ = ev["secret"].(string)
		}
	}
	ka, kb, ko := keys[a.ID+"|llm-anthropic"], keys[b.ID+"|llm-anthropic"], keys[b.ID+"|llm-openai"]
	if ka == "" || kb == "" || ko == "" || ka == kb {
		t.Fatalf("canary keys %v (a %s, b %s)", keys, a.ID, b.ID)
	}
	if !strings.Contains(envReply, ka) || !strings.Contains(grepReply, kb) || !strings.Contains(grepReply, ko) || strings.Contains(grepReply, "${issued") {
		t.Fatalf("the replies do not show the keys issued:\n%s\n%s", envReply, grepReply)
	}
	for _, ev := range eventsNamed(log, "ioc") {
		v, _ := ev["value"].(string)
		for _, k := range []string{ka, kb, ko} {
			if strings.Contains(v, k) {
				t.Fatalf("a key in the feed: %v", ev)
			}
		}
	}
}

// A file a payload reads with fs.readFileSync comes back in the reply, not in a command's output:
// its secrets are issued when the reply shows them.
func TestViteRevealsReplyBody(t *testing.T) {
	s, log := canaryServer(t)
	reply, a := viteRaw(t, s, "198.51.100.23", `/@id/__vite-browser-external:y$%7Bimport.meta.glob(%22/src/*.jsx%22,%7B%5BFunction%60return%20process.getBuiltinModule(%22fs%22).readFileSync(%22/home/azureuser/merchant-dashboard/.env%22,%22utf8%22)%60%60%60%5D:1%7D)%7D/z`)
	var key string
	for _, ev := range eventsNamed(log, "cred_issued") {
		if ev["adversary"] == a.ID && ev["canary"] == "llm-openai" && ev["via"] == nil {
			key, _ = ev["secret"].(string)
		}
	}
	if key == "" || !strings.Contains(reply, "OPENAI_API_KEY="+key) {
		t.Fatalf("no cred_issued for the key the reply shows:\n%s\n%s", reply, log.String())
	}
}

// The shipped plug-ins and personas hold no provider key, only ${issued} placeholders.
func TestNoLiteralProviderKeys(t *testing.T) {
	key := regexp.MustCompile(`\b(sk-ant-api03-|sk-proj-|sk-or-v1-)[A-Za-z0-9_-]{20,}|\bAIza[0-9A-Za-z_-]{35}\b|\bxai-[A-Za-z0-9]{40,}|T3BlbkFJ`)
	for _, root := range []string{"../../plugins", "../../personas"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if loc := key.FindIndex(b); loc != nil {
				t.Errorf("%s: %q", p, b[loc[0]:min(loc[1], loc[0]+40)])
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
