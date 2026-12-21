package bulk

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var domains = []string{"gmail.com", "outlook.com", "hotmail.co.uk", "yahoo.co.uk", "btinternet.com", "icloud.com"}

// spec has one column of every kind.
func spec(rows int) Spec {
	return Spec{Name: "test", Rows: rows, Locale: "gb", Comment: "-- test export", Seed: 7, Columns: []Col{
		{Name: "id", Kind: "seq", Min: 1001, Max: 3},
		{Name: "email", Kind: "email", Values: domains, Weights: []int{40, 20, 12, 10, 8, 10}},
		{Name: "first_name", Kind: "first"},
		{Name: "last_name", Kind: "last"},
		{Name: "phone", Kind: "phone", Values: []string{"+44 7700 900", "+44 20 7946 0"}, Blank: 0.95},
		{Name: "role", Kind: "enum", Values: []string{"customer", "admin"}, Weights: []int{9, 1}},
		{Name: "ref", Kind: "int", Prefix: "CUS-", Min: 1, Max: 99999, Width: 6},
		{Name: "token", Kind: "token", Prefix: "tok_", Width: 24},
		{Name: "created_at", Kind: "date", From: "2019-03-01", To: "2026-11-30", Layout: "2006-01-02 15:04:05", Rising: true},
		{Name: "last_login", Kind: "date", After: "created_at", To: "2026-12-01", Layout: time.RFC3339, Blank: 0.2},
		{Name: "aspnet", Kind: "hash:aspnet-v2"},
		{Name: "bcrypt", Kind: "hash:bcrypt"},
		{Name: "notes", Kind: "enum", Values: []string{`said "call back", twice`, "VIP"}, Blank: 0.5},
	}}
}

func TestDeterministic(t *testing.T) {
	s := spec(300)
	a := Get(s)
	g, err := newGen(s, s.key()) // past the cache
	if err != nil || g.file() != a || Get(s) != a {
		t.Fatal("same spec, different bytes", err)
	}
	s.Name = "other"
	if Get(s) == a {
		t.Fatal("another name, the same bytes")
	}
	s = spec(300)
	s.Seed = 8
	if Get(s) == a {
		t.Fatal("another persona seed, the same bytes")
	}
	s = spec(300)
	s.World = "a1b2c3d4e5f6"
	if Get(s) == a {
		t.Fatal("another world, the same bytes")
	}
	// The bytes are part of the world: a change here changes every deployment's files.
	if h := fmt.Sprintf("%x", sha256.Sum256([]byte(Get(spec(50))))); h != golden {
		t.Errorf("sha256 %s, want %s", h, golden)
	}
}

const golden = "efa9d86f4560b6349bac9e3f155523f595323370303d95391f51a6a00e361438"

func TestShapes(t *testing.T) {
	s := spec(5000)
	if err := Load(&s); err != nil {
		t.Fatal(err)
	}
	d := Get(s)
	if s.Size != int64(len(d)) {
		t.Fatalf("size %d, len %d", s.Size, len(d))
	}
	first, rest, _ := strings.Cut(d, "\n")
	if first != s.Comment {
		t.Fatalf("comment line %q", first)
	}
	r := csv.NewReader(strings.NewReader(rest))
	rows, err := r.ReadAll()
	if err != nil || len(rows) != 5001 {
		t.Fatal(len(rows), err)
	}
	email := regexp.MustCompile(`^[a-z]+([._]?[a-z]+)?[0-9]{2,4}@(` + strings.ReplaceAll(strings.Join(domains, "|"), ".", `\.`) + `)$`)
	phone := regexp.MustCompile(`^(\+44 7700 900|\+44 20 7946 0)[0-9]{3}$`)
	seen := map[string]bool{}
	saltEnd, hashEnd := tails(t)
	for i, row := range rows[1:] {
		if !email.MatchString(row[1]) || seen[row[1]] {
			t.Fatalf("email %q: bad or given twice", row[1])
		}
		seen[row[1]] = true
		if row[4] != "" && (!phone.MatchString(row[4]) || seen[row[4]]) {
			t.Fatalf("phone %q: bad or given twice", row[4])
		}
		seen[row[4]] = row[4] != ""
		if !strings.HasPrefix(row[6], "CUS-") || len(row[6]) != 10 || !strings.HasPrefix(row[7], "tok_") || len(row[7]) != 28 {
			t.Fatalf("ref %q token %q", row[6], row[7])
		}
		c, err1 := time.Parse(time.DateTime, row[8])
		l, err2 := time.Parse(time.RFC3339, row[9])
		if err1 != nil || row[9] != "" && (err2 != nil || l.Before(c)) {
			t.Fatalf("created %q, last login %q", row[8], row[9])
		}
		if a, err := base64.StdEncoding.DecodeString(row[10]); err != nil || len(row[10]) != 68 || len(a) != 49 || a[0] != 0 {
			t.Fatalf("aspnet-v2 %q", row[10])
		}
		h := row[11]
		if cost, err := bcrypt.Cost([]byte(h)); err != nil || cost != 10 || len(h) != 60 || !strings.HasPrefix(h, "$2b$10$") {
			t.Fatalf("bcrypt %q: cost %d %v", h, cost, err)
		}
		if !strings.Contains(saltEnd, h[28:29]) || !strings.Contains(hashEnd, h[59:]) {
			t.Fatalf("bcrypt %q: salt or hash ends in a character bcrypt never writes there", h)
		}
		if i < 3 && bcrypt.CompareHashAndPassword([]byte(h), []byte("Password1")) != bcrypt.ErrMismatchedHashAndPassword { // cost 10: slow
			t.Fatalf("bcrypt %q: not a hash x/crypto checks", h)
		}
	}
	if !strings.Contains(d, `"said ""call back"", twice"`) {
		t.Fatal("a value with a comma is not quoted")
	}
	if g := spec(10); true {
		g.CRLF = true
		if d := Get(g); strings.Count(d, "\r\n") != 12 || strings.Count(d, "\n") != 12 {
			t.Fatal("CRLF lines")
		}
	}
}

// tails is the characters real bcrypt hashes end their salt and their hash in: 22 and 31 base64
// characters carry 4 and 2 bits past the 16 and 23 bytes, always zero.
func tails(t *testing.T) (salt, hash string) {
	set := func(s *string, c byte) {
		if !strings.ContainsRune(*s, rune(c)) {
			*s += string(c)
		}
	}
	for range 300 {
		h, err := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		set(&salt, h[28])
		set(&hash, h[59])
	}
	if len(salt) > 4 || len(hash) > 16 {
		t.Fatalf("real bcrypt tails %q %q", salt, hash)
	}
	return ".Oeu", ".CGKOSWaeimquy26"
}

func TestHead(t *testing.T) {
	s := spec(100)
	h := Head(s, 2000)
	if len(h) > 2000 || !strings.HasSuffix(h, "\n") || !strings.HasPrefix(Get(s), h) {
		t.Fatalf("head %d bytes", len(h))
	}
	b := Brief("/x.csv", s)
	if want := fmt.Sprintf("/x.csv: 102 lines, %d bytes", len(Get(s))); !strings.HasSuffix(b, want) {
		t.Fatalf("brief ends %q", b[len(b)-60:])
	}
}

func TestInvalid(t *testing.T) {
	for _, f := range []func(*Spec){
		func(s *Spec) { s.Rows = MaxRows + 1 },
		func(s *Spec) { s.Locale = "" },
		func(s *Spec) { s.Locale = "../gb" },
		func(s *Spec) { s.Comment = "a\nb" },
		func(s *Spec) { s.Columns[0].Kind = "nope" },
		func(s *Spec) { s.Columns[1].Name = "e,mail" },
		func(s *Spec) { s.Columns[4].Blank = 0; s.Rows = 2001 },
		func(s *Spec) { s.Columns[5].Weights = []int{1} },
		func(s *Spec) { s.Columns[5].Weights = []int{0, 0} },
		func(s *Spec) { s.Columns[9].After = "last_login" },
		func(s *Spec) { s.Columns[8].From = "2027-01-01" },
		func(s *Spec) { s.Columns[11].Min = 3 },
	} {
		s := spec(10)
		f(&s)
		if err := Load(&s); err == nil {
			t.Errorf("%+v: loaded", s)
		}
		if Get(s) != "" {
			t.Error("an invalid spec made bytes")
		}
	}
	s := spec(30000)
	if err := Load(&s); err == nil || !strings.Contains(err.Error(), "fewer rows") {
		t.Errorf("over MaxSize: %v", err)
	}
}

// TestBudget keeps a file cheap: tens of thousands of rows in well under a second and a few times
// their size in garbage. Loose: it guards against an accidental quadratic, not a slow machine.
func TestBudget(t *testing.T) {
	s := spec(25000)
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	start := time.Now()
	g, err := newGen(s, s.key())
	if err != nil {
		t.Fatal(err)
	}
	d := g.file()
	took := time.Since(start)
	runtime.ReadMemStats(&b)
	if took > 2*time.Second || b.TotalAlloc-a.TotalAlloc > 64<<20 {
		t.Errorf("%d bytes in %v, %d MB allocated", len(d), took, (b.TotalAlloc-a.TotalAlloc)>>20)
	}
}

func TestCache(t *testing.T) {
	for i := range 8 {
		s := spec(15000)
		s.Name = fmt.Sprint("cache", i)
		Get(s)
	}
	cache.Lock()
	defer cache.Unlock()
	if cache.n > cacheMax || cache.n != func() (n int) {
		for e := cache.l.Front(); e != nil; e = e.Next() {
			n += len(e.Value.(*entry).data)
		}
		return
	}() {
		t.Fatalf("cache holds %d bytes", cache.n)
	}
}

// FuzzSpec feeds the generator odd columns: it refuses or writes rows, never panics.
func FuzzSpec(f *testing.F) {
	f.Add(10, "int", int64(1), int64(9), 3, 0.5, "x")
	f.Add(10, "seq", int64(-5), int64(1), 0, 0.0, "")
	f.Add(10, "date", int64(0), int64(0), 0, 0.1, "2006-01-02")
	f.Add(10, "phone", int64(0), int64(0), 0, 0.0, "+44 7700 900")
	f.Add(10, "int", int64(-1<<63), int64(1<<63-1), 0, 0.0, "")
	f.Fuzz(func(t *testing.T, rows int, kind string, lo, hi int64, width int, blank float64, v string) {
		s := Spec{Name: "fuzz", Rows: rows % 500, Locale: "gb", Columns: []Col{
			{Name: "first", Kind: "first"},
			{Name: "c", Kind: kind, Min: lo, Max: hi, Width: width, Blank: blank, Values: []string{v}, From: "2020-01-01", To: "2021-01-01", Layout: v},
			{Name: "d", Kind: kind, After: "c", To: "2022-01-01", Layout: "2006", Values: []string{v, v}, Weights: []int{1, width}},
		}}
		g, err := newGen(s, s.key())
		if err != nil {
			return
		}
		if d := g.file(); strings.Count(d, "\n") != s.Rows+1 && !strings.ContainsAny(v, "\n") {
			t.Fatalf("%d lines for %d rows", strings.Count(d, "\n"), s.Rows)
		}
	})
}
