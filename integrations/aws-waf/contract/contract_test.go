// Package contract tests La Brea's real feed push against the AWS WAF receiver. The push of
// internal/core sends the feed to local/shim.py, which runs the receiver's handler (src/app.py)
// with in-memory fakes of DynamoDB, WAF and Secrets Manager and writes the fake IP sets to a file.
// The test reads that file to see what the WAF would block.
package contract

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	_ "unsafe" // go:linkname

	"labrea/internal/core"
)

const (
	token      = "contract-token-0123456789abcdefghijklmnopqrstuv"
	collection = "/taxii2/labrea/collections/4b0e6c2a-9d3f-4e7a-8c1b-5f2d7a9e3c60/" // fixed in src/app.py
	lureKey    = "contract-lure-key-0123456789"
)

// specialNets is the feed's list of special-use networks (internal/core/stix.go): the feed never
// reports an address in them, and the documentation ranges are in it. The test takes those out for
// its run, as core's own feed tests do (docReportable), so that it uses documentation addresses only.
//
//go:linkname specialNets labrea/internal/core.specialNets
var specialNets []netip.Prefix

func docReportable(t *testing.T) {
	t.Helper()
	var doc []netip.Prefix
	for _, s := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		doc = append(doc, netip.MustParsePrefix(s))
	}
	old := specialNets
	kept := slices.DeleteFunc(slices.Clone(old), func(p netip.Prefix) bool { return slices.Contains(doc, p) })
	if len(old)-len(kept) != len(doc) {
		t.Fatalf("core's specialNets (%d networks) do not hold the documentation ranges: update this test", len(old))
	}
	specialNets = kept
	t.Cleanup(func() { specialNets = old })
}

// logBuf keeps the shim's stderr, shown when the test fails.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// shim is a running local/shim.py.
type shim struct {
	url   string // the collection's URL, as the shim prints it: La Brea's -feed-push-url
	state string // the file it writes the fake IP sets to
	stop  func()
}

// startShim starts local/shim.py on a free loopback port (the shim binds 127.0.0.1 and picks the
// port), with the token and a new state file, and waits for its "ready <collection URL>" line.
func startShim(t *testing.T, block string) *shim {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	state := filepath.Join(t.TempDir(), "ipsets.json")
	cmd := exec.Command(py, filepath.Join("..", "local", "shim.py"), "--port", "0", "--token", token, "--state", state, "--block", block)
	logs := &logBuf{}
	cmd.Stderr = logs
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cmd.Process.Kill()
			cmd.Wait()
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Logf("shim --block %s, its log:\n%s", block, logs)
		}
	})
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		sc.Scan()
		ready <- sc.Text()
		io.Copy(io.Discard, out)
	}()
	select {
	case line := <-ready:
		u, ok := strings.CutPrefix(line, "ready ")
		if !ok || !strings.HasPrefix(u, "http://127.0.0.1:") || !strings.HasSuffix(u, collection) {
			t.Fatalf("shim --block %s printed %q, want ready http://127.0.0.1:<port>%s", block, line, collection)
		}
		return &shim{url: u, state: state, stop: stop}
	case <-time.After(30 * time.Second):
		t.Fatalf("shim --block %s: not ready after 30 s", block)
	}
	return nil
}

// check fails the test unless the shim's IP sets hold exactly v4 and v6 (sorted CIDRs).
func (s *shim) check(t *testing.T, when string, v4, v6 []string) {
	t.Helper()
	b, err := os.ReadFile(s.state)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		IPv4 []string `json:"ipv4"`
		IPv6 []string `json:"ipv6"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: state file %s: %v", s.state, b, err)
	}
	slices.Sort(got.IPv4)
	slices.Sort(got.IPv6)
	if !slices.Equal(got.IPv4, v4) || !slices.Equal(got.IPv6, v6) {
		t.Fatalf("%s: the IP sets hold IPv4 %q and IPv6 %q, want %q and %q", when, got.IPv4, got.IPv6, v4, v6)
	}
	t.Logf("%s: IPv4 %q, IPv6 %q", when, got.IPv4, got.IPv6)
}

// push starts La Brea's real push to url (FeedPush.Run: one push at once, then one a minute) and
// waits until that first push ends. It fails the test unless the receiver took every object. Run
// has no stop: its goroutine outlives the call. The next call's push sends only what changed since,
// as the watermark in the store says, as a restarted La Brea does.
func push(t *testing.T, c *core.IOCs, url, user, pass, tok string) {
	t.Helper()
	p, err := c.NewFeedPush(url, user, pass, tok)
	if err != nil {
		t.Fatal(err)
	}
	go p.Run()
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		st := p.Stats()
		if at, _ := st["last_ok"].(time.Time); !at.IsZero() {
			if st["error"] != "" || st["pending"] != 0 {
				t.Fatalf("push to %s: not every object was taken: %v", url, st)
			}
			return
		}
		if e, _ := st["error"].(string); e != "" {
			t.Fatalf("push to %s failed: %s", url, e)
		}
	}
	t.Fatalf("push to %s: no end after 3 minutes: %v", url, p.Stats())
}

// refused checks that a push with a wrong token gets 401 and changes nothing.
func refused(t *testing.T, c *core.IOCs, url string) {
	t.Helper()
	p, err := c.NewFeedPush(url, "", "", "not-the-token")
	if err != nil {
		t.Fatal(err)
	}
	go p.Run()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		st := p.Stats()
		if at, _ := st["last_ok"].(time.Time); !at.IsZero() {
			t.Fatalf("a push with a wrong token passed: %v", st)
		}
		if e, _ := st["error"].(string); e != "" {
			if !strings.Contains(e, "HTTP 401") {
				t.Fatalf("a push with a wrong token: %s, want HTTP 401", e)
			}
			return
		}
	}
	t.Fatalf("a push with a wrong token: no end after a minute: %v", p.Stats())
}

// addressIndicators is the feed's live address indicators by address.
func addressIndicators(t *testing.T, c *core.IOCs) map[string]map[string]any {
	t.Helper()
	b, err := c.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct{ Objects []map[string]any }
	if err := json.Unmarshal(b, &bundle); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, o := range bundle.Objects {
		p, _ := o["pattern"].(string)
		for _, pre := range []string{"[ipv4-addr:value = '", "[ipv6-addr:value = '"} {
			if a, ok := strings.CutPrefix(p, pre); ok && o["type"] == "indicator" && o["revoked"] != true {
				out[strings.TrimSuffix(a, "']")] = o
			}
		}
	}
	return out
}

// The receiver blocks what La Brea's feed says it should: by default only the addresses of
// adversaries that came in through a lure (a lure kit's credential, or the 404 seep), never an
// ordinary scanner's nor the operator's. A whitelist entry on La Brea's status page removes the
// address from the IP set at the next push. With BlockWhich=all every adversary's address is
// blocked, the operator's still not.
func TestPushToReceiver(t *testing.T) {
	docReportable(t)
	c, err := core.LoadIOCs("", nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := core.NewTracker(core.DefaultBudget, nil)
	tr.IOC = c
	tr.LureKey, tr.Lures = []byte(lureKey), []string{"shop"}
	tr.SetOperatorNets([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	pw := core.LurePassword([]byte(lureKey), "shop", "web:admin", "svc")
	seen := func(fpIP, ip, ua string) *core.Adversary {
		a, _ := tr.Resolve(nil, fpIP)
		tr.See("ip", ip, "http", a.ID, ip, "", "")
		tr.See("ua", ua, "http", a.ID, ip, "", "")
		return a
	}
	// Used a lure kit's credential: hostile by that use alone (Why "lure").
	cred := seen("ua:EvilCred/1.0|198.51.100.10", "198.51.100.10", "EvilCred/1.0")
	if !tr.CheckIssued(cred, "web:admin", "svc", pw) {
		t.Fatal("the lure credential was refused")
	}
	// A 404 seep client: the seep listener resolves the client a site attests under the site's key
	// (seepFP: seep|<site>/<IPv4 address or IPv6 /64>) and records what it saw from that address.
	tr.Advance(seen("seep|acme-www/2001:db8::", "2001:db8::20", "EvilSeep/1.0"), 1)
	// An ordinary scanner past recon.
	tr.Advance(seen("ua:EvilPlain/1.0|203.0.113.30", "203.0.113.30", "EvilPlain/1.0"), 1)
	// The operator tries the lure: never in the feed.
	if !tr.CheckIssued(seen("ua:check|192.0.2.10", "192.0.2.10", "check"), "web:admin", "svc", pw) {
		t.Fatal("the operator's lure use was refused")
	}

	// The feed first, so that a failure below is the receiver's.
	inds := addressIndicators(t, c)
	for addr, lure := range map[string]string{"198.51.100.10": `["credential"]`, "2001:db8::20": `["seep"]`, "203.0.113.30": `null`} {
		o := inds[addr]
		conf, _ := o["confidence"].(float64)
		if l, _ := json.Marshal(o["x_labrea_lure"]); o == nil || string(l) != lure || conf < 60 {
			t.Fatalf("the feed's indicator of %s: %v; want x_labrea_lure %s and confidence 60 or more", addr, o, lure)
		}
	}
	if inds["192.0.2.10"] != nil {
		t.Fatal("the feed reports the operator's address")
	}

	lured := startShim(t, "lured")
	lured.check(t, "before any push", nil, nil)
	refused(t, c, lured.url)
	lured.check(t, "after a push with a wrong token", nil, nil)
	push(t, c, lured.url, "", "", token) // Bearer
	lured.check(t, "lured mode", []string{"198.51.100.10/32"}, []string{"2001:db8::20/128"})

	// The status page's whitelist: the feed sends the indicator again, revoked.
	if err := c.SetWhitelisted("198.51.100.10", true); err != nil {
		t.Fatal(err)
	}
	push(t, c, lured.url, "labrea", token, "") // HTTP Basic, the token as the password
	lured.check(t, "after the whitelist", nil, []string{"2001:db8::20/128"})

	// A new receiver in all mode, the whitelist entry taken off again, the whole feed sent.
	lured.stop()
	if err := c.SetWhitelisted("198.51.100.10", false); err != nil {
		t.Fatal(err)
	}
	all := startShim(t, "all")
	// NewFeedPush drops the watermark of another collection: the next push sends the whole feed,
	// even if the new shim got the old one's port.
	if _, err := c.NewFeedPush("http://127.0.0.1:9/taxii2/labrea/collections/other/", "", "", token); err != nil {
		t.Fatal(err)
	}
	push(t, c, all.url, "", "", token)
	all.check(t, "all mode", []string{"198.51.100.10/32", "203.0.113.30/32"}, []string{"2001:db8::20/128"})
}
