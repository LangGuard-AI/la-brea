package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	seepjs "labrea/clients/node/seep"
	"labrea/internal/world"
)

// The contract between the seep listener and labrea-seep (clients/node/seep): the package's contract
// suite (clients/node/seep/test/contract/) runs a real Express app with the package against this
// listener, served in-process on 127.0.0.1. Node.js runs the suite, and Deno also when it is
// installed. A control server on 127.0.0.1 lets the suite read La Brea's events, make a reload
// (SIGHUP) that changes a site's state or address, and fetch a bait file straight from the listener.

// seepContract is the listener and its control server.
type seepContract struct {
	s    *Server
	buf  *evBuf
	dir  string // the kits
	file string // -seep-sites
	ep   string // the listener, IP:PORT
	mu   sync.Mutex
}

// seepContractSites is -seep-sites with site (bait or quiet) on 127.0.0.1 in state, and the other
// site on 127.0.0.2, which no client uses. The apps connect from 127.0.0.1, so a reload chooses the
// site the listener serves.
func seepContractSites(site, state string) string {
	line := func(name, ip, st string) string {
		l := name + "@1 " + name + " " + ip + " " + name + ".example.com"
		if st != "on" {
			l += " " + st
		}
		return l + "\n"
	}
	if site == "bait" {
		return line("bait", "127.0.0.1", state) + line("quiet", "127.0.0.2", "on")
	}
	return line("bait", "127.0.0.2", "on") + line("quiet", "127.0.0.1", state)
}

// use reloads the sites as SIGHUP does.
func (h *seepContract) use(site, state string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := os.WriteFile(h.file, []byte(seepContractSites(site, state)), 0o600); err != nil {
		return err
	}
	old := world.PublicTLD
	world.PublicTLD = "test" // a bait site needs -domain-tld
	g, err := LoadSeep(h.file, h.dir, seepTestRoot, nil)
	world.PublicTLD = old
	if err != nil {
		return err
	}
	h.s.SetSeepSites(g)
	return nil
}

// siteFile is SEEP_SITE for site: its site file, base64.
func (h *seepContract) siteFile(site string) string {
	_, _, f := seepFiles(h.dir, site+"@1")
	return base64.StdEncoding.EncodeToString(must(os.ReadFile(f)))
}

func newSeepContract(t *testing.T) *seepContract {
	t.Helper()
	s, buf := seepBaitServer(t, "")
	s.NoDelay = false
	if err := s.Lim.SetFloor(200 * time.Millisecond); err != nil { // the suite checks "no hold" as quicker than the floor
		t.Fatal(err)
	}
	ln := netListen(t)
	h := &seepContract{s: s, buf: buf, dir: t.TempDir(), ep: ln.Addr().String()}
	h.file = filepath.Join(h.dir, "seep-sites")
	for _, id := range []string{"bait@1", "quiet@1"} {
		must(SeepKit(seepTestRoot, id, h.ep, h.dir))
	}
	if err := h.use("bait", "on"); err != nil {
		t.Fatal(err)
	}
	go s.ServeSeep(ln)
	return h
}

// control serves the suite's calls: GET /events?name=, POST /use {"site","state"} and GET /direct.
func (h *seepContract) control() http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		evs := h.buf.events(r.URL.Query().Get("name"))
		if evs == nil {
			evs = []map[string]any{}
		}
		reply(w, evs)
	})
	mux.HandleFunc("POST /use", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Site, State string }
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Site != "bait" && req.Site != "quiet" || !slices.Contains([]string{"on", "hold-only", "off"}, req.State) {
			http.Error(w, `give {"site": "bait" or "quiet", "state": "on", "hold-only" or "off"}`, http.StatusBadRequest)
			return
		}
		if err := h.use(req.Site, req.State); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// GET /direct?site=&method=&path=&ip=&ua=: the listener's own reply to a request signed with that
	// site's key, from 127.0.0.1, for the client ip: what the package must relay as it is.
	mux.HandleFunc("GET /direct", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		req := seepReqFor(q.Get("site"), "1", q.Get("method"), q.Get("path"), q.Get("ip"), "", "")
		req.Header.Set("User-Agent", q.Get("ua"))
		rec := seepServeFrom(h.s, "127.0.0.1", req)
		hdr := map[string]string{}
		for _, k := range []string{"Content-Type", "Content-Length", "Last-Modified", "Seep-Result"} {
			hdr[strings.ToLower(k)] = rec.Header().Get(k)
		}
		reply(w, map[string]any{"status": rec.Code, "headers": hdr, "body": base64.StdEncoding.EncodeToString(rec.Body.Bytes())})
	})
	return mux
}

func TestSeepContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the seep contract suite (clients/node/seep/test/contract/) needs it")
	}
	pkg := must(filepath.Abs("../../clients/node/seep"))
	if _, err := os.Stat(filepath.Join(pkg, "node_modules", "express5")); err != nil {
		t.Skip("clients/node/seep has no node_modules: run npm ci there for the seep contract suite")
	}
	h := newSeepContract(t)
	ctl := httptest.NewServer(h.control())
	t.Cleanup(ctl.Close)

	runs := [][]string{{"node", node, "--test", "--test-reporter=tap", "test/contract/*.test.js"}}
	if deno, err := exec.LookPath("deno"); err == nil {
		runs = append(runs, []string{"deno", deno, "test", "-A", "--no-check", "test/contract/"})
	} else {
		t.Log("deno is not installed: the suite runs on Node.js only")
	}
	for _, run := range runs {
		t.Run(run[0], func(t *testing.T) {
			rejects := len(h.buf.events("seep_reject"))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, run[1], run[2:]...)
			cmd.Dir = pkg
			cmd.Env = append(os.Environ(), "SEEP_CONTRACT_CONTROL="+ctl.URL, "SEEP_CONTRACT_RUNTIME="+run[0],
				"SEEP_CONTRACT_BAIT="+h.siteFile("bait"), "SEEP_CONTRACT_QUIET="+h.siteFile("quiet"), "NO_COLOR=1")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s contract suite: %v\n%s", run[0], err, out)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			t.Logf("%s contract suite:\n%s", run[0], strings.Join(lines[max(0, len(lines)-12):], "\n"))
			if run[0] == "node" && (!bytes.Contains(out, []byte("\n# fail 0")) || !bytes.Contains(out, []byte("\n# skipped 0")) && !bytes.Contains(out, []byte("\n# skip 0"))) {
				t.Errorf("node: a check failed or was skipped:\n%s", out)
			}
			// The suite ran its checks: La Brea logged the password it posted on each site, in clear.
			for _, site := range []string{"bait", "quiet"} {
				pw := fmt.Sprintf("contract-%s-%s", site, run[0])
				if !slices.ContainsFunc(h.buf.events("cred_tried"), func(ev map[string]any) bool { return ev["password"] == pw && ev["realm"] == "seep" }) {
					t.Errorf("no cred_tried with password %s: the suite did not post on the %s site", pw, site)
				}
			}
			// No request reached the listener with a bad Seep-Auth, the wrong site file's included: it
			// sent no request byte.
			if evs := h.buf.events("seep_reject"); len(evs) != rejects {
				t.Errorf("seep_reject during the suite: %v", evs[rejects:])
			}
			if _, ua := h.s.SeepHealth("bait"); ua != "labrea-seep/"+seepjs.Version() {
				t.Errorf("the package's health check came with User-Agent %q, want labrea-seep/%s", ua, seepjs.Version())
			}
		})
		if err := h.use("bait", "on"); err != nil { // as the next run starts
			t.Fatal(err)
		}
	}
}
