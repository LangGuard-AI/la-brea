package core

import (
	"encoding/binary"
	"net/http/httptest"
	"strings"
	"testing"

	"labrea/internal/salt"
)

// The IIS site serves a favicon.ico of 16 and 32 pixel images, as IIS's static file handler serves a
// file, and each deployment draws its own: its brand's initial on its palette's colour.
func TestSiteFavicon(t *testing.T) {
	defer salt.Set(nil)
	icons := map[string]bool{}
	for _, seed := range []string{"", "favicon-seed-one-0123456789", "favicon-seed-two-0123456789", "favicon-seed-three-012345678"} {
		salt.Set([]byte(seed))
		p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
		if err != nil {
			t.Fatal(err)
		}
		s := NewServer(p, nil)
		s.Pool, s.NoDelay = pool, true
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", "/FavIcon.ico", nil))
		h := rec.Header()
		if rec.Code != 200 || h.Get("Content-Type") != "image/x-icon" || h.Get("Last-Modified") == "" || h.Get("Server") != "Microsoft-IIS/10.0" || h.Get("Set-Cookie") != "" {
			t.Fatalf("seed %q: %d %v", seed, rec.Code, h)
		}
		b := rec.Body.Bytes()
		u16 := func(o int) int { return int(binary.LittleEndian.Uint16(b[o:])) }
		u32 := func(o int) int { return int(binary.LittleEndian.Uint32(b[o:])) }
		if len(b) < 38 || u16(0) != 0 || u16(2) != 1 || u16(4) != 2 {
			t.Fatalf("seed %q: icon header % x", seed, b[:min(len(b), 6)])
		}
		pal, _ := p.ch.Expand("palette", []byte(`{%c "palette"%}`))
		bg, ok := hexColour(strings.Fields(string(pal))[1])
		if !ok {
			t.Fatalf("palette %q", pal)
		}
		for i, n := range []int{16, 32} {
			e := 6 + 16*i
			size, off := u32(e+8), u32(e+12)
			if int(b[e]) != n || int(b[e+1]) != n || u16(e+6) != 32 || off+size > len(b) || size != 40+n*n*4+n*4 {
				t.Fatalf("seed %q: image %d entry % x", seed, i, b[e:e+16])
			}
			img := b[off : off+size]
			if binary.LittleEndian.Uint32(img) != 40 || int(int32(binary.LittleEndian.Uint32(img[4:]))) != n || int(int32(binary.LittleEndian.Uint32(img[8:]))) != 2*n {
				t.Fatalf("seed %q: %d px bitmap header % x", seed, n, img[:12])
			}
			white, brand, clear := 0, 0, 0
			for px := 40; px < 40+n*n*4; px += 4 {
				switch c := img[px : px+4]; {
				case c[3] == 0:
					clear++
				case c[0] == 0xff && c[1] == 0xff && c[2] == 0xff:
					white++
				case c[0] == bg[2] && c[1] == bg[1] && c[2] == bg[0]:
					brand++
				}
			}
			if white < n || brand < n*n/3 || white+brand+clear != n*n {
				t.Fatalf("seed %q: %d px image has %d white, %d brand and %d clear pixels", seed, n, white, brand, clear)
			}
		}
		icons[string(b)] = true
	}
	if len(icons) < 3 {
		t.Errorf("4 deployments gave %d icons", len(icons))
	}
}
