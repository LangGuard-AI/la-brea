package core

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"labrea/internal/sandbox"
)

// TestSandboxHostKeyFirstEngine: with -ssh-key's seed, an sql or vite request that reads a host key
// file first on a new sandbox worker reads the key sshd presents, and so does an ssh command on that
// worker after it.
func TestSandboxHostKeyFirstEngine(t *testing.T) {
	if err := SSHKeyFile(filepath.Join(t.TempDir(), "ssh_host_seed")); err != nil {
		t.Fatal(err)
	}
	const pub = "/etc/ssh/ssh_host_ed25519_key.pub"
	s := load(t)
	presented := func(t *testing.T, host string) string { // the key's base64, as sshd presents it
		t.Helper()
		sg, err := s.sshSigner(host)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(ssh.MarshalAuthorizedKey(sg.PublicKey())))[1]
	}
	worker := func(t *testing.T) {
		t.Helper()
		p, err := sandbox.Start(1, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		s.Pool = p
	}
	sshCat := func(t *testing.T, host string) {
		t.Helper()
		a, _ := s.T.Resolve(nil, "ssh|10.77.0.9")
		res, ok := s.sshRun(a, host, "root", nil, "cat "+pub)
		if want := presented(t, host); !ok || !strings.Contains(res.Stdout, want) {
			t.Errorf("ssh cat on %s: %q (%v), want %s", host, res.Stdout, ok, want)
		}
	}
	t.Run("sql", func(t *testing.T) {
		worker(t)
		a, _ := s.T.Resolve(nil, "sqli|10.77.0.8")
		db := s.P.world.DB.Host
		res := s.pgRun(s.snapshot(a), "CREATE TABLE k(t text); COPY k FROM PROGRAM 'cat "+pub+"'; SELECT t FROM k")
		var got strings.Builder
		for _, row := range res.Rows {
			for _, c := range row {
				if c != nil {
					got.WriteString(*c)
				}
			}
		}
		if want := presented(t, db); !strings.Contains(got.String(), want) {
			t.Errorf("COPY FROM PROGRAM on %s: %q %s, want %s", db, got.String(), res.Error, want)
		}
		sshCat(t, db)
	})
	t.Run("vite", func(t *testing.T) {
		worker(t)
		sv := s.service("vite")
		get := func(path string) string {
			t.Helper()
			req, _ := http.NewRequest("GET", path, nil)
			req.RemoteAddr = "10.77.0.7:40000"
			res, _, err := s.serviceStep(sv, req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			return res.Status + "\n" + string(b)
		}
		// an import allows the file, then ?raw reads it; /y keeps the import's .pub off the URL's end,
		// where it would make the request a file's and get the index page
		get("/@id/__vite-browser-external:x$%7Bimport(%22" + pub + "%22)%7D/y")
		host := sv.module("vite").Respond.Vite.Host
		if body, want := get("/@fs"+pub+"?raw"), presented(t, host); !strings.Contains(body, want) {
			t.Errorf("vite read on %s: %q, want %s", host, body, want)
		}
		sshCat(t, host)
	})
}
