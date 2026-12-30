package core

import (
	"bufio"
	"cmp"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"weak"

	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/world"
)

// The shared answer cache keeps the model answers of every session, so the same unit run on the
// same emulated host prints the same output to every visitor and after a restart, as a real host
// does. Before it, each session asked the model itself, and many bots running one command on one
// host each got their own invented output. A session's overlay still holds the answers its shell
// reads: fallback puts a shared answer there as it puts a fresh one.
//
// The key is a hash of what the model is given: the seed fingerprint (another seed or persona is
// another company), the unit, the system prompt and the prompt's records, with only the text that
// changes from call to call taken out (hostModel.stable: the Linux clock line, the client end of the
// request's connection on Windows). Two sessions share an answer only when the model saw the same
// records byte for byte, so an answer holds nothing that is the asker's alone: the receiver's own
// prompt holds the same text. The host, the account, the folder, the files the unit names, the users,
// processes and peers are all in the records. Only an answer the checks accepted goes in, and the
// receiver's own checks run on it again before it is used (fit): one they refuse, such as an uptime
// that is too old now, is removed and asked again. shareView is a second guard: what it finds of the
// asker's own (its address, a secret, a maze peer, a file it wrote) stays in its session. A session
// that asks a unit another session is asking waits for that call.
//
// With -seed-file the answers live in answers.jsonl beside it, saved every answerSaveEvery when one
// was added and at shutdown, and read at start. A record holds the key's hash, not the prompt.
// Without -seed-file they last until the process exits.

const (
	// answerVersion is in the fingerprint: bump it when the prompts or checks change what an answer
	// may say, and the old answers are not used.
	answerVersion   = 2
	answerEntryMax  = 64 << 10        // one answer's text: a larger one stays in its session
	answerSaveEvery = 2 * time.Minute // as tracker.jsonl: a crash loses at most this much
	answerLineMax   = 1 << 20         // a longer line ends the read: no answer La Brea writes is that long
)

// Variables for the tests.
var (
	answerMax      = 20000            // answers kept; past it the least recently used goes
	answerBytesMax = 32 << 20         // their text
	callWait       = 20 * time.Second // one model call at most; a request waits fallbackCalls of them
)

// answerRec is one shared answer, as answers.jsonl holds it.
type answerRec struct {
	FP     string                  `json:"fp"`
	Key    string                  `json:"key"` // answerKeyOf, in hex
	Stdout string                  `json:"stdout"`
	Exit   int                     `json:"exit"`
	Writes map[string]string       `json:"writes,omitempty"` // a Windows answer's files, written at each use
	Files  map[string]shell.Change `json:"files,omitempty"`  // a Linux answer's files, made when a session gets it
}

// answerKeyOf is the key of the answer for unit when the model is given system and records (the
// prompt's user message without what changes from call to call): each field with its length, so none
// runs into the next.
func answerKeyOf(fp, unit, system, records string) string {
	h := sha256.New()
	for _, f := range []string{fp, unit, system, records} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// size is what the answer counts against answerBytesMax.
func (r *answerRec) size() int {
	n := len(r.Key) + len(r.Stdout)
	for p, d := range r.Writes {
		n += len(p) + len(d)
	}
	for p, c := range r.Files {
		n += len(p) + len(c.Data) + len(c.Meta)
	}
	return n
}

// answer is the record as a session's overlay takes it. The maps are shared: no one changes them.
func (r *answerRec) answer() shell.Answer {
	return shell.Answer{Stdout: r.Stdout, Exit: r.Exit, Writes: r.Writes, Files: r.Files}
}

// AnswerCache is a deployment's shared model answers. It is safe for concurrent use.
type AnswerCache struct {
	fp string // the seed fingerprint its answers are for

	mu     sync.Mutex
	byKey  map[string]*list.Element // key -> its entry in lru
	lru    *list.List               // of *answerEntry, most recently used first
	bytes  int
	gen    uint64 // bumped by each answer added or removed
	saved  uint64 // gen at the last save
	flight map[string]*answerFlight
	path   string // answers.jsonl; "" keeps the answers in memory only

	saveMu sync.Mutex // one save at a time
}

type answerEntry struct {
	key  string
	size int
	rec  *answerRec
}

// answerFlight is one model call for a new key: done is closed when it is over, answered or not.
type answerFlight struct {
	done    chan struct{}
	waiters atomic.Int32 // sessions waiting for it
}

func newAnswerCache(fp string) *AnswerCache {
	return &AnswerCache{fp: fp, byKey: map[string]*list.Element{}, lru: list.New(), flight: map[string]*answerFlight{}}
}

// answerFP is the seed fingerprint of a company: another seed, persona or answerVersion never sees
// these answers.
func answerFP(persona string) string {
	k := salt.Key(fmt.Sprintf("answer cache\x00%d\x00%s", answerVersion, persona))
	return hex.EncodeToString(k[:12])
}

// answerCaches holds each root server's cache. The key is weak, so a server that is gone (a test's)
// takes its cache with it.
var answerCaches sync.Map // weak.Pointer[Server] -> *AnswerCache

// SharedAnswers is the deployment's shared model answers, made at first use. Every world inside the
// maze uses its root's: the world's own records are in the key.
func (s *Server) SharedAnswers() *AnswerCache {
	r := s.root()
	k := weak.Make(r)
	if c, ok := answerCaches.Load(k); ok {
		return c.(*AnswerCache)
	}
	persona := ""
	if r.P != nil {
		persona = r.P.Name
	}
	c, loaded := answerCaches.LoadOrStore(k, newAnswerCache(answerFP(persona)))
	if !loaded {
		runtime.AddCleanup(r, func(k weak.Pointer[Server]) { answerCaches.Delete(k) }, k)
	}
	return c.(*AnswerCache)
}

// Len is the number of answers kept.
func (c *AnswerCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byKey)
}

// keyOf is the key of unit's answer in this cache (answerKeyOf).
func (c *AnswerCache) keyOf(unit, system, records string) string {
	return answerKeyOf(c.fp, unit, system, records)
}

// get is the answer for key k, if one is kept.
func (c *AnswerCache) get(k string) (*answerRec, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byKey[k]
	if !ok {
		return nil, false
	}
	c.lru.MoveToFront(e)
	return e.Value.(*answerEntry).rec, true
}

// add keeps r unless an answer for its key is there, and gives the one kept: two sessions that
// asked at once still print the same. An answer over answerEntryMax is not kept.
func (c *AnswerCache) add(r *answerRec) *answerRec {
	n := r.size()
	if n > answerEntryMax {
		return r
	}
	k := r.Key
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[k]; ok {
		c.lru.MoveToFront(e)
		return e.Value.(*answerEntry).rec
	}
	c.byKey[k] = c.lru.PushFront(&answerEntry{key: k, size: n, rec: r})
	c.bytes += n
	c.gen++
	for len(c.byKey) > answerMax || c.bytes > answerBytesMax {
		c.removeLocked(c.lru.Back())
	}
	return r
}

// drop removes r, unless another answer has its key by now.
func (c *AnswerCache) drop(r *answerRec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[r.Key]; ok && e.Value.(*answerEntry).rec == r {
		c.removeLocked(e)
		c.gen++ // the next save leaves it out
	}
}

func (c *AnswerCache) removeLocked(e *list.Element) {
	old := c.lru.Remove(e).(*answerEntry)
	delete(c.byKey, old.key)
	c.bytes -= old.size
}

// fit reports whether the asker's own checks accept r, a shared answer for unit (hostModel.accepts).
// One they refuse is removed, so a new answer can take its place.
func (c *AnswerCache) fit(m hostModel, unit string, r *answerRec) bool {
	if m.accepts(unit, r) {
		return true
	}
	c.drop(r)
	return false
}

// put adds r, the asker's accepted answer for unit, and gives the answer the asker prints: the one
// kept for the key when the asker's checks accept it, else r, which takes the refused one's place.
func (c *AnswerCache) put(m hostModel, unit string, r *answerRec) *answerRec {
	for range 2 {
		if kept := c.add(r); kept == r || c.fit(m, unit, kept) {
			return kept
		}
	}
	return r
}

// join looks for k's answer and joins the flight that asks for it in one step, so an answer added
// just before is never asked again: the answer when there is one, else the flight to wait for, else
// a new flight the caller leads (lead true).
func (c *AnswerCache) join(k string) (r *answerRec, f *answerFlight, lead bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[k]; ok {
		c.lru.MoveToFront(e)
		return e.Value.(*answerEntry).rec, nil, false
	}
	if f = c.flight[k]; f != nil {
		return nil, f, false
	}
	f = &answerFlight{done: make(chan struct{})}
	c.flight[k] = f
	return nil, f, true
}

// await is the single flight: while another session asks the model about k, it waits for that
// answer, at most until dl. It gives the answer, or the flight the caller now leads to ask itself
// (nil after two flights in a row gave no answer: it asks without one), or late when dl came first.
func (c *AnswerCache) await(k string, dl time.Time) (r *answerRec, f *answerFlight, late bool) {
	for try := 0; ; try++ {
		got, fl, lead := c.join(k)
		if got != nil || lead {
			return got, fl, false
		}
		if try == 2 {
			return nil, nil, false
		}
		fl.waiters.Add(1)
		t := time.NewTimer(time.Until(dl))
		select {
		case <-fl.done:
		case <-t.C:
			late = true
		}
		t.Stop()
		fl.waiters.Add(-1)
		if late {
			return nil, nil, true
		}
	}
}

// land ends the flight f the caller leads for k, after any answer it got was added; nil is none.
func (c *AnswerCache) land(k string, f *answerFlight) {
	if f == nil {
		return
	}
	c.mu.Lock()
	if c.flight[k] == f {
		delete(c.flight, k)
	}
	c.mu.Unlock()
	close(f.done)
}

// Load reads the answers of this fingerprint from path, most recently used first, up to the bounds,
// and keeps path for Save. It never fails the start: a missing file is no answers, a broken line or
// one of another fingerprint is skipped, and a line over answerLineMax ends the read. It first
// removes the temporary files of a save that was killed. A loaded answer is checked as any shared
// one is, by the session that uses it (fit).
func (c *AnswerCache) Load(path string) (n, skipped int) {
	c.mu.Lock()
	c.path = path
	c.mu.Unlock()
	removeAnswerTemps(path)
	f, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("model answers: %v", err) // the OS's text, never an attacker's
		}
		return 0, 0
	}
	defer f.Close()
	var recs []*answerRec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), answerLineMax)
	for sc.Scan() {
		r := &answerRec{}
		if json.Unmarshal(sc.Bytes(), r) != nil || r.FP != c.fp || r.Key == "" {
			skipped++
			continue
		}
		recs = append(recs, r)
	}
	if err := sc.Err(); err != nil {
		log.Printf("model answers: %s: %v", path, err)
	}
	c.mu.Lock()
	for _, r := range recs {
		k, size := r.Key, r.size()
		if _, dup := c.byKey[k]; dup || size > answerEntryMax {
			skipped++
			continue
		}
		if len(c.byKey) >= answerMax || c.bytes+size > answerBytesMax {
			break // the rest were used less recently
		}
		c.byKey[k] = c.lru.PushBack(&answerEntry{key: k, size: size, rec: r})
		c.bytes += size
		n++
	}
	c.mu.Unlock()
	log.Printf("model answers: loaded %d from %s (%d skipped)", n, path, skipped)
	return n, skipped
}

// Save writes the answers to the file Load named, most recently used first, as a new file renamed
// over the old one (mode 0600), unless none was added or removed since the last save. On an error
// the old file stays.
func (c *AnswerCache) Save() error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	if c.path == "" || c.gen == c.saved {
		c.mu.Unlock()
		return nil
	}
	gen, p := c.gen, c.path
	recs := make([]*answerRec, 0, c.lru.Len())
	for e := c.lru.Front(); e != nil; e = e.Next() {
		recs = append(recs, e.Value.(*answerEntry).rec)
	}
	c.mu.Unlock()
	if err := writeAnswers(p, recs); err != nil {
		log.Printf("model answers: save: %v", err) // the OS's text, never an attacker's
		return err
	}
	c.mu.Lock()
	c.saved = gen
	c.mu.Unlock()
	return nil
}

// Run saves every answerSaveEvery until stop is closed (nil: never).
func (c *AnswerCache) Run(stop <-chan struct{}) {
	tk := time.NewTicker(answerSaveEvery)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			c.Save()
		case <-stop:
			return
		}
	}
}

func writeAnswers(p string, recs []*answerRec) (err error) {
	f, err := os.CreateTemp(filepath.Dir(p), ".answers-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	for _, r := range recs {
		b, _ := json.Marshal(r) // plain data: it cannot fail
		bw.Write(b)
		bw.WriteByte('\n')
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// removeAnswerTemps removes the .answers-*.tmp files beside path that a killed save left.
func removeAnswerTemps(p string) {
	dir := filepath.Dir(p)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if n := e.Name(); e.Type().IsRegular() && strings.HasPrefix(n, ".answers-") && strings.HasSuffix(n, ".tmp") {
			if err := os.Remove(filepath.Join(dir, n)); err != nil {
				log.Printf("model answers: %v", err)
			}
		}
	}
}

// shareView is what fallback checks a unit and its answer against before it shares them, a second
// guard after the key: what only the asking session has stays in that session.
type shareView struct {
	cwd     string // as the prompt names it
	windows bool
	ips     []string // the asker's addresses, and the client's of the connection the prompt lists
	own     []string // its maze peers seen from the host: names and addresses, in lower case
	// the files it wrote or removed on the host (not folders), and the names of those it made there
	// (Linux: created; Windows: any it wrote), 3 bytes or more. On Windows in lower case, with \.
	paths   []string
	pathSet map[string]bool
	made    []string
}

// shareView is the view of the session a on host, as m names it.
func (s *Server) shareView(a *Adversary, host string, m hostModel) *shareView {
	name := cmp.Or(m.host, host)
	v := &shareView{cwd: m.cwd, windows: m.account != "", pathSet: map[string]bool{}}
	root := s.T.Root(a)
	if s.P != nil && s.P.world != nil {
		for n, addr := range s.P.world.MazePeers(root.ID, name) {
			for _, x := range []string{n, addr} {
				if x != "" {
					v.own = append(v.own, strings.ToLower(x))
				}
			}
		}
	}
	v.ips = s.T.addrsOf(root)
	if m.peer != "" && !slices.Contains(v.ips, m.peer) {
		v.ips = append(v.ips, m.peer)
	}
	ov := s.ov(a)
	seen := map[string]bool{}
	for _, k := range []string{host, name, strings.ToLower(name), strings.ToUpper(name)} { // the keys its writes are kept under
		if seen[k] {
			continue
		}
		seen[k] = true
		v.addFiles(ov, k)
	}
	return v
}

func (v *shareView) addFiles(ov *world.Overlay, host string) {
	for p, c := range ov.Files(host) {
		if c.Dir || strings.HasPrefix(p, "/proc/") { // a folder whose time changed, a process
			continue
		}
		p = v.norm(p)
		if !v.pathSet[p] {
			v.pathSet[p] = true
			v.paths = append(v.paths, p)
		}
		b := p[strings.LastIndexAny(p, `/\`)+1:]
		if !c.Gone && len(b) >= 3 && (v.windows || c.Meta != "") {
			v.made = append(v.made, b)
		}
	}
}

// norm is s as paths compare on the host: as is on Linux, in lower case with \ on Windows.
func (v *shareView) norm(s string) string {
	if v.windows {
		return strings.ReplaceAll(strings.ToLower(s), "/", `\`)
	}
	return s
}

// private reports whether s holds one of the asker's addresses or maze peers, or a secret issued or
// shown to any session (Holds).
func (v *shareView) private(t *Tracker, a *Adversary, s string) bool {
	low := strings.ToLower(s)
	for _, x := range v.ips {
		if strings.Contains(low, strings.ToLower(x)) {
			return true
		}
	}
	for _, x := range v.own {
		if strings.Contains(low, x) {
			return true
		}
	}
	return t.Holds(a, s)
}

// unitOK reports whether unit's answer may be shared: the unit holds nothing only this session has
// and names no file it wrote on the host, whose content or absence the answer may show. A program or
// assembly unit is keyed by the binary's hash, so its path does not matter. A page a shell's fetch
// got is never shared: fetch keeps it in the session, with the session's issued secrets in it.
func (v *shareView) unitOK(t *Tracker, a *Adversary, unit string) bool {
	if strings.HasPrefix(unit, "fetch ") || !utf8.ValidString(unit) || v.private(t, a, unit) {
		return false
	}
	return unitKind(unit) != "" || !v.namesPath(unit)
}

// namesPath reports whether unit names one of the session's files: whole, or as a word relative to
// the working directory.
func (v *shareView) namesPath(unit string) bool {
	if len(v.paths) == 0 {
		return false
	}
	u := v.norm(unit)
	for _, p := range v.paths {
		if strings.Contains(u, p) {
			return true
		}
	}
	for _, w := range strings.FieldsFunc(u, func(r rune) bool { return strings.ContainsRune(" \t\n;|&<>'\"()`$=,", r) }) {
		if v.pathSet[v.abs(w)] {
			return true
		}
	}
	return false
}

// abs is word w as a path from the working directory.
func (v *shareView) abs(w string) string {
	if v.windows {
		if len(w) >= 3 && w[1] == ':' && w[2] == '\\' {
			return w
		}
		return strings.TrimSuffix(v.norm(v.cwd), `\`) + `\` + strings.TrimPrefix(w, `.\`)
	}
	if strings.HasPrefix(w, "/") {
		return path.Clean(w)
	}
	return path.Join("/", v.cwd, w)
}

// answerOK reports whether an accepted answer for unit may be shared: it is text that holds nothing
// only this session has and, but for a program or assembly unit, names none of the session's files
// on the host (the prompt lists the folders it works in, so the model may name them).
func (v *shareView) answerOK(t *Tracker, a *Adversary, unit string, ans shell.Answer) bool {
	var b strings.Builder
	b.WriteString(ans.Stdout)
	for p, d := range ans.Writes {
		b.WriteString("\n" + p + "\n" + d)
	}
	for p, c := range ans.Files {
		b.WriteString("\n" + p + "\n" + c.Data)
	}
	text := b.String()
	if !utf8.ValidString(text) || v.private(t, a, text) {
		return false
	}
	if unitKind(unit) != "" {
		return true
	}
	text = v.norm(text)
	return !slices.ContainsFunc(v.paths, func(p string) bool { return strings.Contains(text, p) }) &&
		!slices.ContainsFunc(v.made, func(n string) bool { return strings.Contains(text, n) })
}

// useShared puts a shared answer in the session's overlay as a fresh accepted one goes there: a
// Linux answer's files land now, a Windows answer's are written at each use. It costs no model call
// and no budget. It reports false when the session already has an answer for the unit.
func (s *Server) useShared(a *Adversary, ov *world.Overlay, okey, akey, unit string, r *answerRec) bool {
	if _, ok := ov.Answers(akey)[unit]; ok {
		return false
	}
	ans := r.answer()
	if len(ans.Files) > 0 && len(ans.Writes) == 0 {
		ov.PutFiles(okey, ans.Files)
	}
	ans.Files = nil
	ov.PutAnswer(akey, unit, ans)
	ev := map[string]any{"adversary": a.ID, "unit": logUnit(unit)}
	if k := unitKind(unit); k != "" {
		ev["kind"] = k
	}
	s.Tel.Log("model_shared", ev)
	return true
}

// requestDeadline is when a request's fallback stops waiting for the model: fallbackCalls calls'
// time from now, or the caller's deadline or that of the fetch whose page it serves, if sooner.
// Every wait for another session's call and every call of its own ends by it.
func requestDeadline(ctx context.Context) time.Time {
	dl := time.Now().Add(fallbackCalls * callWait)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	if d, ok := ctx.Value(deadlineKey{}).(time.Time); ok && d.Before(dl) {
		dl = d
	}
	return dl
}

// callDeadline is when a model call made now ends: callWait from now, or the request's deadline dl
// if sooner.
func callDeadline(dl time.Time) time.Time {
	if d := time.Now().Add(callWait); d.Before(dl) {
		return d
	}
	return dl
}

// addrsOf is a's addresses: its first contact's and each client key's.
func (t *Tracker) addrsOf(a *Adversary) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	a = root(a)
	var out []string
	add := func(ip string) {
		if ip != "" && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	add(a.ip)
	for _, k := range a.keys { // f:fingerprint|ip, one per client it used
		if strings.HasPrefix(k, "f:") {
			add(k[strings.LastIndexByte(k, '|')+1:])
		}
	}
	return out
}
