package core

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"strconv"
	"strings"
)

// The IIS site's favicon.ico: the company's initial in white on its brand colour, 16 and 32 pixels.
// The brand comes from this deployment's identity and the colour and shape from its choices
// (palette, logo_mark), so each deployment has its own icon. It is the company's own app, so a
// made icon is right here (a product's favicon would need its recorded file).

// siteIcon makes the site's favicon.ico; nil if the persona has no brand to draw.
func (p *Persona) siteIcon() []byte {
	brand := ""
	if p.gen != nil {
		brand = p.gen.Brand
	} else if p.Identity != nil {
		brand = p.Identity.Brand
	}
	letter := byte(0)
	for _, c := range []byte(strings.ToUpper(brand)) {
		if c >= 'A' && c <= 'Z' {
			letter = c
			break
		}
	}
	if letter == 0 {
		return nil
	}
	bg := [3]byte{0x5b, 0x8c, 0x3a} // the persona's first palette's accent, when it has no palette
	if b, err := p.ch.Expand("favicon", []byte(`{%c "palette"%}`)); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			if c, ok := hexColour(f[1]); ok {
				bg = c
			}
		}
	}
	round := false
	if b, err := p.ch.Expand("favicon", []byte(`{%c "logo_mark"%}`)); err == nil {
		round = string(b) == "circle"
	}
	return icoFile(letter, bg, round, 16, 32)
}

// hexColour reads a CSS colour written #rrggbb.
func hexColour(s string) ([3]byte, bool) {
	var c [3]byte
	if len(s) != 7 || s[0] != '#' {
		return c, false
	}
	for i := range c {
		v, err := strconv.ParseUint(s[1+2*i:3+2*i], 16, 8)
		if err != nil {
			return c, false
		}
		c[i] = byte(v)
	}
	return c, true
}

// glyph5x7 is a 5 by 7 capital letter, one row a byte, the leftmost pixel in bit 4.
var glyph5x7 = [26][7]byte{
	{0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001}, // A
	{0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110}, // B
	{0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110}, // C
	{0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100}, // D
	{0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111}, // E
	{0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000}, // F
	{0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111}, // G
	{0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001}, // H
	{0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110}, // I
	{0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100}, // J
	{0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001}, // K
	{0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111}, // L
	{0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001}, // M
	{0b10001, 0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001}, // N
	{0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110}, // O
	{0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000}, // P
	{0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101}, // Q
	{0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001}, // R
	{0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110}, // S
	{0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100}, // T
	{0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110}, // U
	{0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100}, // V
	{0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b10101, 0b01010}, // W
	{0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001}, // X
	{0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100}, // Y
	{0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111}, // Z
}

// icoFile is a Windows icon file of 32-bit images, one for each size: letter on a square with round
// corners (or a circle) of colour bg, the rest transparent.
func icoFile(letter byte, bg [3]byte, round bool, sizes ...int) []byte {
	var imgs [][]byte
	for _, n := range sizes {
		imgs = append(imgs, icoImage(letter, bg, round, n))
	}
	var b bytes.Buffer
	le := func(v ...any) {
		for _, x := range v {
			binary.Write(&b, binary.LittleEndian, x)
		}
	}
	le(uint16(0), uint16(1), uint16(len(sizes)))
	off := 6 + 16*len(sizes)
	for i, n := range sizes {
		le(uint8(n), uint8(n), uint8(0), uint8(0), uint16(1), uint16(32), uint32(len(imgs[i])), uint32(off))
		off += len(imgs[i])
	}
	for _, img := range imgs {
		b.Write(img)
	}
	return b.Bytes()
}

// icoImage is one n by n image of an icon file: its bitmap header, its pixels from the bottom row up
// (blue, green, red, alpha), then its transparency mask (1 for a transparent pixel).
func icoImage(letter byte, bg [3]byte, round bool, n int) []byte {
	gh := n * 11 / 16 // the letter's box, scaled from 5 by 7 to about two thirds of the icon
	gw := (gh*5 + 3) / 7
	gx, gy := (n-gw)/2, (n-gh)/2
	r := n / 8 // corner radius
	inside := func(x, y int) bool {
		if round {
			dx, dy := 2*x+1-n, 2*y+1-n
			return dx*dx+dy*dy <= n*n
		}
		cx, cy := min(max(x, r), n-1-r), min(max(y, r), n-1-r)
		dx, dy := x-cx, y-cy
		return dx*dx+dy*dy <= r*r
	}
	ink := func(x, y int) bool {
		x, y = x-gx, y-gy
		if x < 0 || y < 0 || x >= gw || y >= gh {
			return false
		}
		return glyph5x7[letter-'A'][y*7/gh]>>(4-x*5/gw)&1 == 1
	}
	stride := (n + 31) / 32 * 4
	var px, mask bytes.Buffer
	for y := n - 1; y >= 0; y-- {
		row := make([]byte, stride)
		for x := 0; x < n; x++ {
			switch {
			case !inside(x, y):
				px.Write([]byte{0, 0, 0, 0})
				row[x/8] |= 0x80 >> (x % 8)
			case ink(x, y):
				px.Write([]byte{0xff, 0xff, 0xff, 0xff})
			default:
				px.Write([]byte{bg[2], bg[1], bg[0], 0xff})
			}
		}
		mask.Write(row)
	}
	var b bytes.Buffer
	for _, v := range []any{uint32(40), int32(n), int32(2 * n), uint16(1), uint16(32), uint32(0), uint32(px.Len() + mask.Len()),
		int32(0), int32(0), uint32(0), uint32(0)} {
		binary.Write(&b, binary.LittleEndian, v)
	}
	b.Write(px.Bytes())
	b.Write(mask.Bytes())
	return b.Bytes()
}

// favicon is IIS's static file handler serving the site's icon; nil for any other path, or when
// the persona has none.
func (s *Server) favicon(r *http.Request, path string) *Response {
	if path != "/favicon.ico" || s.P.icon == nil {
		return nil
	}
	if resp := s.verbReply(r, false); resp != nil {
		return resp
	}
	return &Response{Status: 200, Header: s.staticHeader("image/x-icon", s.P.siteTime()), Body: s.P.icon, own: true}
}
