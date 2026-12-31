package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"labrea/internal/outbound"
)

// FeedPush sends the feed to a remote TAXII 2.1 collection the operator can write to: every object
// whose current version it has not sent there yet, in envelopes under the server's
// max_content_length. What it sent is kept in the store (iocs.json), so a restart sends only what
// changed. It runs on a goroutine of its own and never holds the store's lock while it talks to the
// server, so the listeners never wait on it. When it has sent nothing for pushAlive, it reads the
// collection (a GET, no objects), so the server can tell a quiet feed from a push that stopped.
type FeedPush struct {
	c                 *IOCs
	coll, root        string // the collection's URL and its API root's, each ending in /
	user, pass, token string
	client            *http.Client
	waits             []time.Duration   // before each try of a request, as the export sink's
	poll              time.Duration     // before the first status poll; doubles to 8 times this
	refused           map[string]string // ID -> version the server refused this run
	ready             bool              // discovery passed since the last failure
	limit             int               // bytes per request
	notBefore         time.Time         // a Retry-After longer than the push had left
	talked            time.Time         // the last request the server answered with 2xx

	mu      sync.Mutex // the health below, read by the status page
	lastOK  time.Time
	lastErr string
	pending int
}

// FeedPushEvery is how often the push looks for new and changed objects.
const FeedPushEvery = time.Minute

// shortcut: the push looks for new versions every pushEvery rather than when the store changes;
// wake it from IOCs.dirty if a minute is too slow for the platform.
const (
	pushEvery      = FeedPushEvery    // also the floor: never more than one push a minute
	pushMax        = 2 * time.Minute  // one push's time; what is left goes at the next
	pushBackoffMax = 30 * time.Minute // between failed pushes
	pushLimit      = 4 << 20          // bytes per request, whatever the server allows
	pushPolls      = 8                // status polls per request
	pushAlive      = 15 * time.Minute // with no request for this long, read the collection
)

// NewFeedPush checks the push's settings: collURL is https://host/<api-root>/collections/<id>/
// (plain http only to a loopback address: the credentials would cross the network in clear), and
// either token (Bearer) or user and pass (HTTP Basic), never in the URL. A watermark of another
// collection is dropped: that one has nothing yet. Start it with Run.
func (c *IOCs) NewFeedPush(collURL, user, pass, token string) (*FeedPush, error) {
	u, err := url.Parse(collURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("-feed-push-url %q: want https://host/<api-root>/collections/<id>/, credentials in the environment", collURL)
	}
	if h := u.Hostname(); u.Scheme != "https" && !(u.Scheme == "http" && (h == "localhost" || addrOf(h).Unmap().IsLoopback())) {
		return nil, fmt.Errorf("-feed-push-url %q: use https (plain http only to a loopback address, through a TLS proxy for instance)", collURL)
	}
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	i := strings.LastIndex(p, "/collections/")
	if i < 0 || p[i+len("/collections/"):] == "" || strings.Contains(p[i+len("/collections/"):], "/") {
		return nil, fmt.Errorf("-feed-push-url %q: want the collection's URL, https://host/<api-root>/collections/<id>/", collURL)
	}
	if token != "" && user+pass != "" || (user == "") != (pass == "") {
		return nil, errors.New("-feed-push-url: set $LABREA_FEED_PUSH_TOKEN, or $LABREA_FEED_PUSH_USER and $LABREA_FEED_PUSH_PASSWORD, not both")
	}
	base := u.Scheme + "://" + u.Host
	fp := &FeedPush{c: c, coll: base + p + "/", root: base + p[:i+1], user: user, pass: pass, token: token,
		waits: []time.Duration{0, time.Second, 4 * time.Second}, poll: time.Second, refused: map[string]string{}}
	if fp.client, err = outbound.Client(fp.coll, time.Minute); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pushTo != fp.coll {
		c.pushed, c.pushTo = map[string]string{}, fp.coll
		c.saveSoon()
	}
	return fp, nil
}

func addrOf(h string) netip.Addr {
	a, _ := netip.ParseAddr(h)
	return a
}

// Run pushes now, then every pushEvery, and after a failure with a backoff that doubles up to
// pushBackoffMax (longer if the server asked for it with Retry-After).
func (p *FeedPush) Run() {
	wait := time.Duration(0)
	for {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), pushMax)
		err := p.push(ctx)
		cancel()
		if err == nil {
			wait = pushEvery
			continue
		}
		wait = min(max(2*wait, pushEvery), pushBackoffMax)
		wait = max(wait, time.Until(p.notBefore))
		log.Printf("feed push: %v; trying again in %v", err, wait.Round(time.Second))
	}
}

// Stats is the push's health for the status page.
func (p *FeedPush) Stats() map[string]any {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return map[string]any{"host": outbound.Host(p.coll), "pending": p.pending, "last_ok": p.lastOK, "error": p.lastErr}
}

// pushVer is what the watermark keeps of an object: its version, or for an SCO, which STIX never
// versions (servers keep the first copy), a hash of what it says.
func (f feedObj) pushVer() string {
	if f.ver != "" {
		return f.ver
	}
	h := sha256.Sum256(f.raw)
	return hex.EncodeToString(h[:8])
}

// push discovers the collection if it must, then sends what is pending.
func (p *FeedPush) push(ctx context.Context) error {
	err := p.send(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.ready, p.lastErr = false, err.Error()
	}
	return err
}

func (p *FeedPush) send(ctx context.Context) error {
	if !p.ready {
		if err := p.discover(ctx); err != nil {
			return err
		}
	}
	todo := p.todo()
	sent, refused := 0, 0
	for len(todo) > 0 {
		n, body := envelope(todo, p.limit)
		if n == 0 { // one object larger than the server takes
			refused += p.record(todo[:1], map[string]bool{todo[0].oid: true})
			log.Printf("feed push: %s is larger than the server's max_content_length (%d bytes); not sent", todo[0].oid, p.limit)
			todo = todo[1:]
			continue
		}
		b, err := p.do(ctx, "POST", p.coll+"objects/", body)
		var he *httpErr
		if errors.As(err, &he) && he.code == http.StatusRequestEntityTooLarge {
			p.limit = len(body) / 2 // max_content_length said more than the server, or a proxy in front, takes
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p.coll, err)
		}
		st := p.status(ctx, b)
		bad := map[string]bool{}
		for _, f := range st.Failures {
			bad[f.ID] = true
			if refused == 0 {
				log.Printf("feed push: the server refused %s: %s", clean(f.ID, 80), clean(f.Message, 200))
			}
		}
		if st.FailureCount > len(st.Failures) { // OpenCTI counts failures without naming them
			log.Printf("feed push: the server failed %d of %d objects without saying which", st.FailureCount, n)
		}
		refused += p.record(todo[:n], bad)
		sent += n
		todo = todo[n:]
	}
	// A quiet feed sends nothing, which a server cannot tell from a push that stopped: read the
	// collection, a standard request without objects that a receiver can count to raise an alarm.
	if time.Since(p.talked) >= pushAlive {
		if err := p.collection(ctx); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastOK, p.lastErr = time.Now().UTC(), ""
	if refused > 0 {
		p.lastErr = fmt.Sprintf("the server refused %d objects; they are tried again when they change, or at restart", refused)
	}
	if sent > 0 {
		log.Printf("feed push: sent %d objects to %s", sent-refused, p.coll)
	}
	return nil
}

// discover reads the API root (TAXII 2.1, max_content_length) and the collection (can_write).
func (p *FeedPush) discover(ctx context.Context) error {
	var root struct {
		Versions []string `json:"versions"`
		Max      int      `json:"max_content_length"`
	}
	if err := p.get(ctx, p.root, &root); err != nil {
		return fmt.Errorf("API root %s: %w", p.root, err)
	}
	v21 := false
	for _, v := range root.Versions {
		v21 = v21 || strings.ReplaceAll(strings.ToLower(v), " ", "") == taxiiType
	}
	if !v21 {
		return fmt.Errorf("API root %s: it does not offer TAXII 2.1", p.root)
	}
	if err := p.collection(ctx); err != nil {
		return err
	}
	p.limit = pushLimit
	if root.Max > 0 {
		p.limit = min(root.Max, pushLimit)
	}
	p.ready = true
	log.Printf("feed push: collection %s is writable; requests up to %d bytes", p.coll, p.limit)
	return nil
}

// collection reads the collection and checks that it says can_write.
func (p *FeedPush) collection(ctx context.Context) error {
	var coll struct {
		CanWrite bool `json:"can_write"`
	}
	if err := p.get(ctx, p.coll, &coll); err != nil {
		return fmt.Errorf("collection %s: %w", p.coll, err)
	}
	if !coll.CanWrite {
		return fmt.Errorf("collection %s: can_write is false: these credentials may not add objects to it", p.coll)
	}
	return nil
}

func (p *FeedPush) get(ctx context.Context, u string, v any) error {
	b, err := p.do(ctx, "GET", u, nil)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	return err
}

// todo is the feed's objects not yet sent at their current version (nor refused at it this run).
// The watermark keeps only what the feed still holds.
func (p *FeedPush) todo() (out []feedObj) {
	feed := p.c.Feed()
	c := p.c
	c.mu.Lock()
	defer c.mu.Unlock()
	in := make(map[string]bool, len(feed))
	waiting := 0
	for _, f := range feed {
		in[f.oid] = true
		if v := f.pushVer(); c.pushed[f.oid] != v {
			waiting++
			if p.refused[f.oid] != v {
				out = append(out, f)
			}
		}
	}
	for id := range c.pushed {
		if !in[id] {
			delete(c.pushed, id)
			c.saveSoon()
		}
	}
	p.mu.Lock()
	p.pending = waiting
	p.mu.Unlock()
	return out
}

// record notes the outcome of objects sent: in the watermark, or refused when bad says so. It
// returns how many were refused.
func (p *FeedPush) record(sent []feedObj, bad map[string]bool) (refused int) {
	c := p.c
	c.mu.Lock()
	for _, f := range sent {
		if bad[f.oid] {
			p.refused[f.oid] = f.pushVer()
			refused++
		} else {
			c.pushed[f.oid] = f.pushVer()
		}
	}
	c.saveSoon()
	c.mu.Unlock()
	p.mu.Lock()
	p.pending -= len(sent) - refused
	p.mu.Unlock()
	return refused
}

// envelope is TAXII's envelope of the first objects of todo that fit in limit bytes, and how many
// it holds: the feed's objects as they are, nothing added.
func envelope(todo []feedObj, limit int) (int, []byte) {
	b := []byte(`{"objects":[`)
	n := 0
	for _, f := range todo {
		if len(b)+len(f.raw)+3 > limit {
			break
		}
		if n > 0 {
			b = append(b, ',')
		}
		b, n = append(b, f.raw...), n+1
	}
	return n, append(b, "]}"...)
}

// taxiiStatus is TAXII's status resource (4.3.1), what it says of failures.
type taxiiStatus struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	FailureCount int    `json:"failure_count"`
	Failures     []struct {
		ID      string `json:"id"`
		Message string `json:"message"`
	} `json:"failures"`
}

// status reads the status resource a POST returned, polling it while it is pending, up to
// pushPolls times. shortcut: what is still pending then counts as sent (the server accepted it),
// so its later failures go unseen; poll for longer if a platform shows them.
func (p *FeedPush) status(ctx context.Context, b []byte) taxiiStatus {
	var st taxiiStatus
	json.Unmarshal(b, &st)
	wait := p.poll
	for i := 0; i < pushPolls && st.Status == "pending" && st.ID != "" && pause(ctx, wait); i++ {
		b, err := p.do(ctx, "GET", p.root+"status/"+url.PathEscape(st.ID)+"/", nil)
		if err != nil || json.Unmarshal(b, &st) != nil {
			break
		}
		wait = min(2*wait, 8*p.poll)
	}
	return st
}

// pause sleeps d unless that would outlast ctx.
func pause(ctx context.Context, d time.Duration) bool {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
		return false
	}
	time.Sleep(d)
	return true
}

type httpErr struct {
	code  int
	title string
}

func (e *httpErr) Error() string {
	s := "HTTP " + strconv.Itoa(e.code)
	switch e.code {
	case http.StatusUnauthorized, http.StatusForbidden:
		s += ": the server refused the credentials"
	case http.StatusNotFound:
		s += ": not found (or not visible to these credentials; an OpenCTI TAXII Push collection must be started)"
	}
	if e.title != "" {
		s += " (" + e.title + ")"
	}
	return s
}

// do makes one request. It tries 429 and 5xx answers and network errors again as the export sink
// does, after Retry-After when the server gives one, as long as the push has time left.
func (p *FeedPush) do(ctx context.Context, method, u string, body []byte) ([]byte, error) {
	var last error
	after := time.Duration(0)
	for _, wait := range p.waits {
		if !pause(ctx, max(wait, after)) {
			p.notBefore = time.Now().Add(after)
			break
		}
		req, _ := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
		req.Header.Set("Accept", taxiiType)
		if body != nil {
			req.Header.Set("Content-Type", taxiiType)
		}
		req.Header.Set("User-Agent", "labrea-feed-push")
		if p.token != "" {
			req.Header.Set("Authorization", "Bearer "+p.token)
		} else if p.user != "" {
			req.SetBasicAuth(p.user, p.pass)
		}
		resp, err := p.client.Do(req)
		if err != nil {
			if last = err; ctx.Err() != nil {
				break
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 300 {
			p.talked = time.Now()
			return b, err
		}
		var msg struct{ Title string }
		json.Unmarshal(b, &msg)
		last = &httpErr{resp.StatusCode, clean(msg.Title, 200)}
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			break
		}
		after = retryAfter(resp.Header.Get("Retry-After"))
	}
	return nil, last
}

// retryAfter reads Retry-After: seconds, or an HTTP date. Past pushBackoffMax it is ignored.
func retryAfter(s string) time.Duration {
	d := time.Duration(0)
	if n, err := strconv.Atoi(s); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(s); err == nil {
		d = time.Until(t)
	}
	if d < 0 || d > pushBackoffMax {
		return 0
	}
	return d
}
