package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A cluster is a group label on top of adversaries that look related: the same address within a
// day, the same exploit payload, the same TLS client (with or without its User-Agent) from one
// network, the same SSH or RDP client from one network, the same HTTP header order and User-Agent
// from one network, a logon with an SSH key another adversary planted (also a merge while the
// planter is live), or one secret (a merge). It never merges their state, budgets, secrets or
// overlays. Its ID is the ID of its first adversary, so a singleton's cluster_id is its own ID.
//
// Lock order:
//   - Tracker.mu -> Tracker.ann.mu (a leaf lock).
//   - Tracker.mu -> IOCs.mu (t.IOC.stage, t.IOC.merge and t.IOC.joinCluster run under t.mu).
//   - Tracker.mu -> Telemetry.mu (the tracker calls t.tel.Log under t.mu).
//   - Telemetry.Log calls the annotate hook before it takes Telemetry.mu. The hook takes only
//     ann.mu. It never takes Tracker.mu.
//   - Never call Log while you hold ann.mu.

const (
	clusterMembersMax = 64
	sigLinkMax        = 64 // clients one signal value links, its first included
	ipSharedJA4       = 6  // TLS clients one address may show before it reads as shared (CGNAT, a VPN exit, a proxy)
	ipWindow          = 24 * time.Hour
	fpWindow          = time.Hour
	ja4Window         = time.Hour
	tplWindow         = 24 * time.Hour
	payloadWindow     = 24 * time.Hour
	sshWindow         = time.Hour
	rdpSigWindow      = 24 * time.Hour
	hdrWindow         = time.Hour
	tplMin            = 64 // normalized bytes; shorter templates (GET /.env) are too common
	tplURIMax         = 8 << 10
	tplBodyMax        = 2 << 10
	annJoinMax        = 1 << 16
	clusterHops       = 64

	payloadRunMin     = 512      // characters in one encoded run: shorter runs are tokens and IDs, which unrelated clients share
	payloadEntropyMin = 3.5      // bits a character over the run: random hex has 4, base64 about 6, one repeated character 0
	payloadScanMax    = 64 << 10 // bytes of the target, and of the body, scanned for a run: a bound on the work per request
	execGlobalMin     = 1 << 10  // bytes of an SSH exec command from which its template links in any network: a script, not a one-liner
	rdpCookieMax      = 256      // bytes of an RDP cookie used, as the connect event logs it
)

// sigMax bounds the signals kept, about 10 MB at most. A variable for the tests.
var sigMax = 50000

// sigWindows is how long each rule's signal links after its last sighting. A rule another lane
// adds without an entry gets an hour.
var sigWindows = map[string]time.Duration{"ip": ipWindow, "fp": fpWindow, "ja4": ja4Window, "tpl": tplWindow, "payload": payloadWindow,
	"ssh": sshWindow, "rdp": rdpSigWindow, "hdr": hdrWindow, "sshkey": pinTTL}

func sigWindow(rule string) time.Duration {
	if w, ok := sigWindows[rule]; ok {
		return w
	}
	return time.Hour
}

type advCluster struct {
	ID      string         // the founding adversary's ID: a singleton's cluster_id is its own ID
	First   time.Time      // earliest member's created
	Last    time.Time      // latest join or member activity
	N       int            // members ever
	Members []string       // the first clusterMembersMax member IDs
	Rules   map[string]int // rule -> joins it made
	joined  *advCluster    // set when this cluster joined another
}

func newCluster(id string, at time.Time) *advCluster {
	return &advCluster{ID: id, First: at, Last: at, N: 1, Members: []string{id}}
}

// clusterRoot follows joined to the cluster c is part of now, and points the path straight at it.
// Caller holds t.mu.
func clusterRoot(c *advCluster) *advCluster {
	if c == nil {
		return nil
	}
	r := c
	for r.joined != nil {
		r = r.joined
	}
	for c.joined != nil && c.joined != r {
		c.joined, c = r, c.joined
	}
	return r
}

type signal struct {
	rule, key string
	cl        *advCluster
	last      time.Time
	links     int // clients it linked, the one that started it included
	shared    bool
	ja4       []string // ip rule only, at most ipSharedJA4+1
}

type annState struct {
	mu   sync.Mutex
	join map[string]string // adversary or cluster ID -> the cluster it joined; at most annJoinMax
	ops  map[string]bool   // operator adversary IDs
	seep map[string]string // seep adversary IDs -> their site
}

// clusterOf follows join from id, at most clusterHops, and points id's entry at the end. Caller
// holds s.mu.
func (s *annState) clusterOf(id string) string {
	c := id
	for i := 0; i < clusterHops; i++ {
		n, ok := s.join[c]
		if !ok || n == c {
			break
		}
		c = n
	}
	if c != id && s.join[id] != c {
		s.join[id] = c // id has an entry already: the map does not grow
	}
	return c
}

// Signal records that a showed key under rule, from ip: a new adversary that shows a live signal
// joins the cluster that last showed it. ip must be one of a's client addresses (a request through
// a tunnel or a shell's own tools comes from the world's hosts, which many sessions share); ""
// skips that check. Other lanes may call it.
func (t *Tracker) Signal(a *Adversary, rule, key, ip string) {
	if a == nil || key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if ip != "" && !clientAddr(root(a), ip) {
		return
	}
	t.signalLocked(a, rule, key, "")
}

// clientAddr reports whether ip is one of a's client addresses: its first contact's or one of its
// fingerprint keys'. Caller holds t.mu.
func clientAddr(a *Adversary, ip string) bool {
	if a.ip == ip {
		return true
	}
	return slices.ContainsFunc(a.keys, func(k string) bool {
		return strings.HasPrefix(k, "f:") && k[strings.LastIndexByte(k, '|')+1:] == ip
	})
}

// signalLocked is Signal with t.mu held. ja4 is the client's JA4, for the ip rule's shared-address
// guard; "" for none.
func (t *Tracker) signalLocked(a *Adversary, rule, key, ja4 string) {
	if a = root(a); a.operator || key == "" || a.cl == nil {
		return
	}
	now := t.now()
	sk := rule + "\x00" + key
	s := t.sigs[sk]
	if s == nil || now.Sub(s.last) > sigWindow(rule) {
		if s == nil && len(t.sigs) >= sigMax {
			t.trimSigs()
		}
		s = &signal{rule: rule, key: key, cl: clusterRoot(a.cl), last: now, links: 1}
		if rule == "ip" && ja4 != "" {
			s.ja4 = []string{ja4}
		}
		t.sigs[sk] = s
		t.gen++
		return
	}
	s.last = now
	t.gen++
	if rule == "ip" && ja4 != "" && !s.shared && !slices.Contains(s.ja4, ja4) {
		if s.ja4 = append(s.ja4, ja4); len(s.ja4) > ipSharedJA4 {
			t.shareSignal(a, s)
		}
	}
	if s.shared {
		return
	}
	x, y := clusterRoot(a.cl), clusterRoot(s.cl)
	if x == y {
		return
	}
	if s.links >= sigLinkMax {
		t.shareSignal(a, s)
		return
	}
	s.links++
	s.cl = t.joinClusters(x, y, rule, a)
}

// shareSignal marks s shared: a value so many clients show is no evidence, so it links no more.
// Caller holds t.mu.
func (t *Tracker) shareSignal(a *Adversary, s *signal) {
	s.shared = true
	ev := map[string]any{"adversary": a.ID, "rule": s.rule, "key": s.key, "links": s.links}
	if s.rule == "ip" {
		ev["ja4s"] = slices.Clone(s.ja4)
	}
	t.tel.Log("cluster_shared", ev)
}

// trimSigs drops the oldest tenth of the signals by last sighting. The sshkey signals of live key
// pins stay: a logon with the key links to its planter through one as long as the pin holds (at
// most keyPinMax of them, so the signals stay bounded). Caller holds t.mu.
func (t *Tracker) trimSigs() {
	keep := t.keyPinSigsLocked(t.now())
	keys := slices.DeleteFunc(slices.Collect(maps.Keys(t.sigs)), func(k string) bool {
		s := t.sigs[k]
		return s.rule == "sshkey" && keep[s.key]
	})
	if len(keys) == 0 {
		return
	}
	slices.SortFunc(keys, func(a, b string) int { return t.sigs[a].last.Compare(t.sigs[b].last) })
	for _, k := range keys[:max(len(keys)/10, 1)] {
		delete(t.sigs, k)
	}
}

// joinClusters joins two root clusters: the one with the older First wins, a tie goes to the
// smaller ID. by is the adversary whose signal or merge caused it. It returns the winner. Caller
// holds t.mu.
func (t *Tracker) joinClusters(x, y *advCluster, rule string, by *Adversary) *advCluster {
	w, l := x, y
	if y.First.Before(x.First) || y.First.Equal(x.First) && y.ID < x.ID {
		w, l = y, x
	}
	l.joined = w
	w.N += l.N
	for _, m := range l.Members {
		if len(w.Members) >= clusterMembersMax {
			break
		}
		if !slices.Contains(w.Members, m) {
			w.Members = append(w.Members, m)
		}
	}
	if w.Rules == nil {
		w.Rules = map[string]int{}
	}
	for r, n := range l.Rules {
		w.Rules[r] += n
	}
	w.Rules[rule]++
	w.First, w.Last = minTime(w.First, l.First), maxTime(maxTime(w.Last, l.Last), t.now())
	t.gen++
	t.ann.mu.Lock()
	if _, ok := t.ann.join[l.ID]; ok || len(t.ann.join) < annJoinMax {
		t.ann.join[l.ID] = w.ID
	}
	t.ann.mu.Unlock()
	t.IOC.joinCluster(l.ID, w.ID)
	t.tel.Log("cluster_link", map[string]any{"adversary": by.ID, "cluster_id": w.ID, "merged_cluster": l.ID, "rule": rule, "size": w.N})
	return w
}

// annotate adds cluster_id and operator to an event (Telemetry.SetAnnotate). It takes only ann.mu.
// An event of an adversary gets its cluster's ID, its own when it is in no cluster, operator when
// the adversary is the operator's, and seep (its site) and attested when it is a seep site's
// client. An event of no adversary gets operator when its ip is one of the operator's addresses.
func (t *Tracker) annotate(f map[string]any) {
	id, _ := f["adversary"].(string)
	if id == "" {
		if ip, _ := f["ip"].(string); t.isOpAddr(ip) {
			f["operator"] = true
		}
		return
	}
	t.ann.mu.Lock()
	defer t.ann.mu.Unlock()
	if _, set := f["cluster_id"]; !set {
		f["cluster_id"] = t.ann.clusterOf(id)
	}
	if t.ann.ops[id] {
		f["operator"] = true
	}
	if site := t.ann.seep[id]; site != "" {
		f["seep"], f["attested"] = site, true
	}
}

// clusterID is the cluster adversary id is in, as the events show it. It takes only ann.mu.
func (t *Tracker) clusterID(id string) string {
	t.ann.mu.Lock()
	defer t.ann.mu.Unlock()
	return t.ann.clusterOf(id)
}

// seepSite is the site of seep adversary id, "" for any other. It takes only ann.mu.
func (t *Tracker) seepSite(id string) string {
	t.ann.mu.Lock()
	defer t.ann.mu.Unlock()
	return t.ann.seep[id]
}

// annOpsMax caps ann.ops. Past the live operator adversaries it keeps the IDs of swept and
// forgotten ones: a connection still open on one logs under its ID, and its events must keep
// operator: true. IDs are random, so a kept ID never matches an attacker's.
const annOpsMax = 4096

// rebuildAnnLocked makes ann.join, ann.ops and ann.seep again from the live adversaries, flattened:
// each adversary, and each member its cluster lists, points straight at its cluster. ann.ops also
// keeps the operator IDs it had, up to annOpsMax. Caller holds t.mu.
func (t *Tracker) rebuildAnnLocked() {
	join, ops, seep := map[string]string{}, map[string]bool{}, map[string]string{}
	seen, seenCl := map[*Adversary]bool{}, map[*advCluster]bool{}
	put := func(id, cid string) {
		if id != cid && len(join) < annJoinMax {
			join[id] = cid
		}
	}
	for _, a := range t.keys {
		if a = root(a); seen[a] {
			continue
		}
		seen[a] = true
		if a.operator {
			ops[a.ID] = true
		}
		if site := seepKeySite(a.first); site != "" {
			seep[a.ID] = site
		}
		r := clusterRoot(a.cl)
		if r == nil {
			continue
		}
		put(a.ID, r.ID)
		if !seenCl[r] {
			seenCl[r] = true
			for _, m := range r.Members {
				put(m, r.ID)
			}
		}
	}
	t.ann.mu.Lock()
	for id := range t.ann.ops {
		if len(ops) >= annOpsMax {
			break
		}
		ops[id] = true
	}
	t.ann.join, t.ann.ops, t.ann.seep = join, ops, seep
	t.ann.mu.Unlock()
}

// clientNet is the network an address stands for in the fp and ssh rules: its IPv4 /24 or IPv6 /48.
func clientNet(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	p, _ := a.Prefix(map[bool]int{true: 24, false: 48}[a.Is4()])
	return p.String()
}

// scope is the network the tpl rule links within: the address's AS when the feed has an AS table
// that holds it, else its IPv4 /16 or IPv6 /32.
func (t *Tracker) scope(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if t.IOC != nil {
		if as, _, _, ok := t.IOC.ASN.Lookup(a); ok {
			return "as" + strconv.FormatUint(uint64(as), 10)
		}
	}
	p, _ := a.Prefix(map[bool]int{true: 16, false: 32}[a.Is4()])
	return p.String()
}

// fpKey is the fp rule's key for a TLS client's fingerprint (tls:<ja4>|ua:<ua>|<ip>): its JA4 and
// exact User-Agent, hashed, and its /24. ja4 is the JA4; both are "" for a client without TLS.
func fpKey(fpIP, ip string) (key, ja4 string) {
	rest, ok := strings.CutPrefix(fpIP, "tls:")
	if !ok {
		return "", ""
	}
	ja4, rest, ok = strings.Cut(rest, "|")
	if !ok || ja4 == "" {
		return "", ""
	}
	ua, _ := strings.CutPrefix(rest[:max(strings.LastIndexByte(rest, '|'), 0)], "ua:")
	return Hash(ja4 + "\x00" + ua)[:32] + "|" + clientNet(ip), ja4
}

// ja4Key is the ja4 rule's key: a TLS client's JA4 without what the server name changes, hashed,
// and its /24. The SNI flag (the fourth character, d for a server name, i for none) and the
// extension count (characters 7 and 8, which count the server name extension) are left out; the
// third part still hashes every other extension but ALPN, which the ALPN characters show. One tool
// that sends the server name on some connections only, or rotates its User-Agent, keeps one key.
func ja4Key(ja4, ip string) string {
	if len(ja4) > 10 && ja4[10] == '_' && (ja4[3] == 'd' || ja4[3] == 'i') {
		ja4 = ja4[:3] + ja4[4:6] + ja4[8:]
	}
	return Hash("j\x00" + ja4)[:32] + "|" + clientNet(ip)
}

// ja4SignalLocked records the ja4 rule's signal: the same TLS client from one /24 within an hour,
// whatever its User-Agent. An address the ip rule found shared (more than ipSharedJA4 TLS clients,
// or more than sigLinkMax clients) shows none: its clients are many people's. addr is the client's
// address, as the ip rule keys it. Caller holds t.mu.
func (t *Tracker) ja4SignalLocked(a *Adversary, ja4, addr string) {
	if ja4 == "" || addr == "" {
		return
	}
	if s := t.sigs["ip\x00"+addr]; s != nil && s.shared {
		return
	}
	t.signalLocked(a, "ja4", ja4Key(ja4, addr), "")
}

var (
	tplIPv4 = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	tplTok  = regexp.MustCompile(`[a-z0-9+/=_-]{20,}`)
	tplNum  = regexp.MustCompile(`[0-9]+`)
)

// payloadTemplate is the normalized shape of a request: method, target and the start of its body,
// with addresses, long tokens and numbers replaced. "" when too short to mean anything.
func payloadTemplate(method, target string, body []byte) string {
	s := strings.ToLower(method + " " + target[:min(len(target), tplURIMax)])
	if len(body) > 0 {
		s += "\n" + strings.ToLower(string(body[:min(len(body), tplBodyMax)]))
	}
	s = tplIPv4.ReplaceAllString(s, "<ip>")
	s = tplTok.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(m, "0123456789") {
			return "<b>"
		}
		return m
	})
	s = tplNum.ReplaceAllString(s, "0")
	if len(s) < tplMin {
		return ""
	}
	return Hash(s)[:32]
}

// tplSignal makes the payload template of a request and records it as a tpl signal within the
// address's AS or /16. A request counts when its trigger has a stage, or when it carries a body no
// module read (unmatched). It returns the template, "" for none. Any request that carries an
// encoded payload also records a payload signal (payloadSignal).
func (s *Server) tplSignal(a *Adversary, ip, method, target string, body []byte, stage int) string {
	s.payloadSignal(a, ip, target, body)
	if stage < 1 && len(body) == 0 {
		return ""
	}
	key := payloadTemplate(method, target, body)
	if key != "" {
		s.T.Signal(a, "tpl", key+"|"+s.T.scope(ip), ip)
	}
	return key
}

// payloadSum is the payload rule's value for a request: the SHA-256 of its target, a newline and
// its body, as 64 hex characters. "" when neither the target nor the body holds an encoded run
// (payloadRun).
func payloadSum(target string, body []byte) string {
	if len(target)+len(body) < payloadRunMin {
		return ""
	}
	if !payloadRun(target[:min(len(target), payloadScanMax)]) && !payloadRun(string(body[:min(len(body), payloadScanMax)])) {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte{'\n'})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// payloadRun reports whether s holds a run of payloadRunMin or more base64, base64url, hex or
// percent-encoded characters whose entropy is payloadEntropyMin bits a character or more.
func payloadRun(s string) bool {
	start := -1
	for i := 0; i <= len(s); i++ {
		if i < len(s) && payloadChar(s[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= payloadRunMin && payloadEntropy(s[start:i]) >= payloadEntropyMin {
			return true
		}
		start = -1
	}
	return false
}

func payloadChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' || c == '%'
}

// payloadEntropy is the Shannon entropy of s's bytes, in bits a byte.
func payloadEntropy(s string) float64 {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	h := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// payloadSignal records a request that carries an encoded payload as a payload signal anywhere,
// for 24 hours: its exact bytes (payloadSum), which one campaign's tool sends unchanged from every
// address, so no network scope applies. The sum is an observable too (payload_sha256).
func (s *Server) payloadSignal(a *Adversary, ip, target string, body []byte) {
	sum := payloadSum(target, body)
	if sum == "" {
		return
	}
	s.T.Signal(a, "payload", sum, ip)
	s.T.See("payload_sha256", sum, "http", s.T.Root(a).ID, ip, "", fmt.Sprintf("request target and body, %d bytes", len(target)+len(body)))
}

// execSignal records an SSH exec request's command as a tpl signal: its template (payloadTemplate)
// within the client's AS or /16, or in any network for a command of execGlobalMin bytes or more,
// which is one tool's script run as written. peer is the client's host:port.
func (s *Server) execSignal(a *Adversary, peer, cmd string) {
	ip, _, err := net.SplitHostPort(peer)
	if err != nil {
		return
	}
	key := payloadTemplate("exec", "", []byte(cmd[:min(len(cmd), tplBodyMax)]))
	if key == "" {
		return
	}
	scope := s.T.scope(ip)
	if len(cmd) >= execGlobalMin {
		scope = "*"
	}
	s.T.Signal(a, "tpl", key+"|"+scope, ip)
}

// sshSignal records an SSH client as an ssh signal within its /24: its HASSH (sshpeek.go) when
// known, else its version string, which many tools share.
func (s *Server) sshSignal(a *Adversary, ip, version, hassh string) {
	v := "v\x00" + version
	if hassh != "" {
		v = "h\x00" + hassh
	} else if version == "" {
		return
	}
	s.T.Signal(a, "ssh", Hash(v)[:32]+"|"+clientNet(ip), ip)
}

// hdrSignal records an HTTP/1.x client as an hdr signal within its /24: its header fingerprint
// (hdr_fp, hdrfp.go) and exact User-Agent, hashed, as the fp rule keys a TLS client. Libraries share
// header orders, so the order never links without the User-Agent: a request with no User-Agent, or
// with no fingerprint (HTTP/2, no header lines), records nothing. It is never part of the Resolve
// key. A rare fingerprint (hdrReq.rare) is an observable too (hdr_fp). ip is where the request came
// from (the client, or the host a tunnel leaves from, which Signal skips), from the client's
// address for the feed ("" through a tunnel).
func (s *Server) hdrSignal(a *Adversary, ip, from, service string, h hdrReq) {
	fp := h.fp()
	if fp == "" || h.ua == "" {
		return
	}
	s.T.Signal(a, "hdr", hdrKey(fp, h.ua, ip), ip)
	if h.rare() {
		s.T.See("hdr_fp", fp, service, s.T.Root(a).ID, from, "", "")
	}
}

// hdrKey is the hdr rule's key: a header fingerprint and User-Agent, hashed, and the /24 of ip.
func hdrKey(fp, ua, ip string) string {
	return Hash("hdr\x00" + fp + "\x00" + ua)[:32] + "|" + clientNet(ip)
}

// rdpCommon are RDP cookies (mstshash=, the user name a client logs on as; mstsc cuts it at 9
// characters) that brute-force tools and people send alike: they show no one tool. Lower case.
// shortcut: written from general knowledge, not measured; widen it from the cookies the sensors see.
var rdpCommon = map[string]bool{"": true, "administrator": true, "administr": true, "admin": true, "user": true, "test": true,
	"guest": true, "root": true}

// rdpSignal records an RDP client at its TLS step, whether the handshake worked or failed, as an rdp
// signal for 24 hours: its cookie, requested protocols and JA4. A rare cookie links within the
// client's AS or /16, a common one (rdpCommon) only within its /24. A cookie that names the world (an
// account or host name the world shows, as the feed checks it: namesWorld) counts as common: many
// unrelated attackers learn those names. A rare cookie and the JA4 of its client are observables too
// (rdp_cookie, ja4). With no JA4 (no client hello came) it records nothing. cookie is the X.224
// cookie without its mstshash= prefix.
func (s *Server) rdpSignal(a *Adversary, ip, cookie string, protocols uint32, ja4 string) {
	if ja4 == "" {
		return
	}
	cookie = truncate(cookie, rdpCookieMax)
	common := rdpCommon[strings.ToLower(cookie)] || s.T.IOC.NamesWorld(cookie)
	scope := clientNet(ip)
	if !common {
		scope = s.T.scope(ip)
	}
	client := cookie + "\x00" + strconv.FormatUint(uint64(protocols), 10) + "\x00" + ja4
	s.T.Signal(a, "rdp", Hash(client)[:32]+"|"+scope, ip)
	if !common {
		id := s.T.Root(a).ID
		s.T.See("rdp_cookie", cookie, "rdp", id, ip, "", "")
		s.T.See("ja4", ja4, "rdp", id, ip, "", "")
	}
}

// clusterRules is the rules that joined c, sorted.
func clusterRules(c *advCluster) []string {
	if c == nil || len(c.Rules) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(c.Rules))
}
