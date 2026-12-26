package vite

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Every parser of attacker input: bounded, no panic, whatever arrives.

func FuzzDecodeURI(f *testing.F) {
	for _, s := range []string{"%7Bimport(%22/etc/passwd%22)%7D", "%E2%80%A8", "%", "%zz", "%C3", "a%2Fb%23c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if out, ok := decodeURI(s); ok && !utf8.ValidString(out) && utf8.ValidString(s) {
			t.Fatalf("%q decoded to invalid UTF-8 %q", s, out)
		}
		decodeURIComponent(s)
		urlPath(s)
	})
}

func FuzzLex(f *testing.F) {
	for _, s := range []string{"import.meta.glob('/src/*.jsx', {query: Function`return 1```})",
		"import a from 'x'; import('y'); `${`", "/re/g.test(a) // c\n/* d", "'\\u{110000}'", "x = `a${b`c`}d`"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<14 {
			return
		}
		c := u16(s)
		tokens(c)
		dynImports(c)
		staticImports(c)
		stripped(c)
	})
}

func FuzzEvalOptions(f *testing.F) {
	for _, s := range []string{"{query: Function`return process.getBuiltinModule(\"child_process\").execSync(\"id\").toString()```}",
		"{eager: true, import: 'default'}", "{query: {a: 1 + '2', ...{b: [1, 2]}}}", "{query: Buffer.from('aWQ=', 'base64').toString()}",
		"{query: (0, eval)('1')}", "{query: process['env']}", "{query: Object.fromEntries([['a', JSON.stringify({x: 1})]])}",
		"{[Function`return 'k'```]: 1, [2]: [3], 1: {}}"} {
		f.Add(s)
	}
	h := newLab(f)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<12 {
			return
		}
		ev := &evaluator{h: h, sink: "glob"}
		ev.evalOptions(s)
		if len(ev.calls) > maxCalls+maxFuncs {
			t.Fatalf("%d calls", len(ev.calls))
		}
	})
}

func FuzzReadRequest(f *testing.F) {
	for _, s := range []string{"GET / HTTP/1.1\r\nHost: a\r\n\r\n", "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"GET / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n", "GET /\r\n\r\n", "\x00\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ReadRequest(bufio.NewReader(strings.NewReader(s)))
	})
}

func FuzzParseRecorded(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nEtag: W/\"1-x\"\r\nContent-Length: 1\r\n\r\nx\n//# sourceMappingURL=data:application/json;base64,e30="))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := ParseRecorded(b); err == nil {
			r.Refit("x")
		}
	})
}

// FuzzServe sends arbitrary requests through the front and the emulation on the lab host.
func FuzzServe(f *testing.F) {
	for _, s := range []string{"/@id/__vite-browser-external:x$%7Bimport(%22/etc/passwd%22)%7D", "/@fs/etc/passwd?raw",
		"/@id/__vite-optional-peer-dep:a:b$%7Bimport.meta.glob(%22/src/*%22,%7Bquery:Function%60return%20process.version%60%60%60%7D)%7D",
		"/@id/__vite-browser-external:$%7Bnew%20Worker(new%20URL(%22a%22,import.meta.url),%7Btype:%60x%60%7D)%7D", "/src/App.jsx?import&raw", "/..%2f..%2fetc/passwd"} {
		f.Add(s)
	}
	h := newLab(f)
	fr := &Front{Token: "Z4qttZabxw0G", Config: Config{Root: h.root}}
	fr.Serve = func(r Request) Response { return Serve(h, r) }
	f.Fuzz(func(t *testing.T, target string) {
		if len(target) > 1<<12 || strings.ContainsAny(target, " \r\n") {
			return
		}
		var st State
		for i := 0; i < 2; i++ { // twice: the second sees what the first allowed and cached
			r, err := ReadRequest(bufio.NewReader(bytes.NewReader([]byte("GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1:5173\r\n\r\n"))))
			if err != nil {
				return
			}
			fr.Handle(r, &st, time.Unix(0, 0))
		}
	})
}

// Numbers print as JavaScript prints them, not as Go's %g does.
func TestEvalNumbers(t *testing.T) {
	h := newLab(t)
	for src, want := range map[string]string{"1e-7 + ''": "1e-7", "0.000001 + ''": "0.000001", "0.1 + 0.2 + ''": "0.30000000000000004",
		"1e21 + ''": "1e+21", "123456789012345680000 + ''": "123456789012345680000", "-0 + ''": "0", "2.5e-10 + ''": "2.5e-10"} {
		ev := &evaluator{h: h, sink: "glob"}
		v, err := ev.evalOptions("{query: " + src + "}")
		if err != nil || v.k != vObj || v.o.m["query"].s != want {
			t.Errorf("%s: %+v %v, want %s", src, v, err, want)
		}
	}
}
