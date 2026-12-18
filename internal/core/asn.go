package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ASNTable maps addresses to their autonomous system and its holder (the hosting provider), from an
// IP-to-ASN table the operator downloads: iptoasn.com's ip2asn-v4.tsv or ip2asn-combined.tsv, plain
// or gzipped. It is read once from disk; La Brea never looks an address up on the internet.
type ASNTable struct {
	r     []asRange // sorted by lo
	names []string
	sum   string // SHA-256 of what was read: the feed's objects change with it
}

type asRange struct {
	lo, hi [16]byte // As16: IPv4 as ::ffff:a.b.c.d
	as     uint32
	name   uint32 // index in names
	cc     [2]byte
}

// Bounds on the table read: the real files hold under a million rows of short lines.
const (
	asnRowsMax = 4 << 20
	asnLineMax = 1024
	asnBytes   = 1 << 30
	asnNameMax = 128
)

// LoadASN reads an ip2asn table from path (gzipped if it ends in .gz).
func LoadASN(path string) (*ASNTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReader(f)
	if strings.HasSuffix(path, ".gz") {
		if r, err = gzip.NewReader(r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	t, err := parseASN(io.LimitReader(r, asnBytes))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// parseASN reads rows of range start, range end, AS number, country and AS description, tab
// separated. Rows of AS 0 (not routed) are skipped.
func parseASN(r io.Reader) (*ASNTable, error) {
	t := &ASNTable{}
	idx := map[string]uint32{}
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(r, h))
	sc.Buffer(make([]byte, 0, asnLineMax), asnLineMax) // a larger buffer would raise the bound to its size
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		f := strings.SplitN(line, "\t", 5)
		if len(f) < 5 {
			return nil, fmt.Errorf("line %d: want 5 tab-separated fields", n)
		}
		lo, e1 := netip.ParseAddr(f[0])
		hi, e2 := netip.ParseAddr(f[1])
		as, e3 := strconv.ParseUint(f[2], 10, 32)
		if e1 != nil || e2 != nil || e3 != nil || lo.Is4() != hi.Is4() || hi.Less(lo) || lo.Zone() != "" || hi.Zone() != "" {
			return nil, fmt.Errorf("line %d: want a start and end address of one family and an AS number", n)
		}
		if as == 0 {
			continue
		}
		if len(t.r) == asnRowsMax {
			return nil, fmt.Errorf("more than %d rows", asnRowsMax)
		}
		name := clean(f[4], asnNameMax)
		i, ok := idx[name]
		if !ok {
			i = uint32(len(t.names))
			idx[name] = i
			t.names = append(t.names, name)
		}
		x := asRange{lo: lo.As16(), hi: hi.As16(), as: uint32(as), name: i}
		if len(f[3]) == 2 {
			copy(x.cc[:], f[3])
		}
		t.r = append(t.r, x)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(t.r, func(i, j int) bool { return bytes.Compare(t.r[i].lo[:], t.r[j].lo[:]) < 0 })
	t.sum = hex.EncodeToString(h.Sum(nil))
	return t, nil
}

// Sum identifies the table's contents; "" for none.
func (t *ASNTable) Sum() string {
	if t == nil {
		return ""
	}
	return t.sum
}

// Lookup finds the AS holding a; ok is false when no row covers it. Nil has no data.
func (t *ASNTable) Lookup(a netip.Addr) (as uint32, name, country string, ok bool) {
	if t == nil {
		return 0, "", "", false
	}
	k := a.Unmap().As16()
	i := sort.Search(len(t.r), func(i int) bool { return bytes.Compare(t.r[i].lo[:], k[:]) > 0 }) - 1
	if i < 0 || bytes.Compare(k[:], t.r[i].hi[:]) > 0 {
		return 0, "", "", false
	}
	x := t.r[i]
	if x.cc != [2]byte{} {
		country = string(x.cc[:])
	}
	return x.as, t.names[x.name], country, true
}

// Rows is how many ranges the table holds.
func (t *ASNTable) Rows() int { return len(t.r) }
