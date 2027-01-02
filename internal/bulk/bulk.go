// Package bulk makes big generated files: exports of tens of thousands of rows that cost an
// attacker's agent tokens to page through and the tarpit almost nothing. A file is never stored: a
// host keeps its Spec (a few hundred bytes), and the bytes come from the spec and the deployment
// seed, made at most once per process and kept in a byte-bounded cache that every reader slices.
// Every value is invented and inert: names from embedded lists, phones from Ofcom's drama ranges,
// hashes and tokens random bytes in the right shape. No issued secret is ever in them, so a file
// is the same for every session.
package bulk

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"labrea/internal/salt"
)

// Spec is one generated file: what its rows hold, never its bytes.
type Spec struct {
	Name    string `yaml:"name" json:"name"` // mixed into the seed: the same name and fields give the same bytes
	Rows    int    `yaml:"rows" json:"rows"`
	Locale  string `yaml:"locale" json:"locale,omitempty"`   // the name lists (data/<locale>) first, last and email draw on
	Comment string `yaml:"comment" json:"comment,omitempty"` // a line before the header, as whoever made the export wrote it
	CRLF    bool   `yaml:"crlf" json:"crlf,omitempty"`       // Windows line ends
	Columns []Col  `yaml:"columns" json:"columns"`
	Seed    int64  `yaml:"-" json:"seed,omitempty"`  // the persona's seed: what varies the bytes when no deployment seed is set
	World   string `yaml:"-" json:"world,omitempty"` // the world's label (world.Opts.ID): another company's export is its own
	Raw     []byte `yaml:"-" json:"raw,omitempty"`   // the bytes themselves, for a small file made elsewhere: nothing is generated
	Size    int64  `yaml:"-" json:"size,omitempty"`  // len(Get), set at world load: listings never generate
}

// Limits a spec must keep. The sandboxed child checks them too, though the parent is trusted.
const (
	MaxRows = 60000
	MaxCols = 32
	MaxSize = 4 << 20 // one cat of the file fits the shell's output cap
)

// Get is the file's bytes: from the cache, or made, kept and returned. An invalid spec gives "".
func Get(s Spec) string {
	if s.Raw != nil {
		return string(s.Raw)
	}
	k := s.key()
	cache.Lock()
	if e, ok := cache.m[k]; ok {
		cache.l.MoveToFront(e)
		d := e.Value.(*entry).data
		cache.Unlock()
		return d
	}
	cache.Unlock()
	g, err := newGen(s, k)
	if err != nil {
		return ""
	}
	d := g.file()
	cache.Lock()
	defer cache.Unlock()
	if e, ok := cache.m[k]; ok { // another reader made it meanwhile
		return e.Value.(*entry).data
	}
	if cache.m == nil {
		cache.m = map[[32]byte]*list.Element{}
	}
	cache.m[k] = cache.l.PushFront(&entry{k, d})
	cache.n += len(d)
	for cache.n > cacheMax && cache.l.Len() > 1 {
		old := cache.l.Back().Value.(*entry)
		cache.l.Remove(cache.l.Back())
		delete(cache.m, old.key)
		cache.n -= len(old.data)
	}
	return d
}

// Head is the file's first lines, at most n bytes of them.
func Head(s Spec, n int) string {
	d := Get(s)
	if len(d) <= n {
		return d
	}
	return d[:strings.LastIndexByte(d[:n], '\n')+1]
}

// Brief is what the model is shown of a bulk file at path: its first 2000 bytes of lines and its
// size, so a count it renders agrees with wc. The rest never reaches the model.
func Brief(path string, s Spec) string {
	d := Get(s)
	return fmt.Sprintf("%s[...]\n%s: %d lines, %d bytes", Head(s, 2000), path, strings.Count(d, "\n"), len(d))
}

// Load checks s and sets its Size, making the file once (which also warms this process's cache).
func Load(s *Spec) error {
	if _, err := newGen(*s, s.key()); err != nil {
		return fmt.Errorf("bulk %s: %w", s.Name, err)
	}
	s.Size = int64(len(Get(*s)))
	if s.Size > MaxSize {
		return fmt.Errorf("bulk %s: %d bytes, over %d: fewer rows", s.Name, s.Size, MaxSize)
	}
	return nil
}

// key is the file's seed: the deployment seed, the name and every field but Size.
func (s Spec) key() [32]byte {
	s.Size = 0
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return salt.For(s.World).Key("bulk\x00" + s.Name + "\x00" + hex.EncodeToString(h[:]))
}

const cacheMax = 16 << 20

type entry struct {
	key  [32]byte
	data string
}

// cache holds the files made in this process, the least recently read dropped past cacheMax bytes.
var cache struct {
	sync.Mutex
	m map[[32]byte]*list.Element
	l list.List
	n int
}
