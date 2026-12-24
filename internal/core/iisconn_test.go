package core

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServeIISDecodesPercentU(t *testing.T) {
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, r.Proto+" "+r.URL.Path+" "+string(b))
	})
	start := func(cfg *tls.Config) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go new(Server).ServeIIS(ln, &http.Server{Handler: echo}, cfg)
		return ln.Addr().String()
	}
	exchange := func(c net.Conn, reqs ...string) []string {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		var out []string
		for _, req := range reqs {
			io.WriteString(c, req)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			out = append(out, resp.Status+" "+string(b))
		}
		return out
	}
	c, err := net.Dial("tcp", start(nil))
	if err != nil {
		t.Fatal(err)
	}
	got := exchange(c,
		"POST /a%u0041.aspx HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n%u0042\r\n",
		"\r\nGET /%u002e%u002e/%u00e9 HTTP/1.1\r\nHost: x\r\n\r\n")
	if got[0] != "200 OK HTTP/1.1 /aA.aspx %u0042\r\n" || got[1] != "200 OK HTTP/1.1 /../é " {
		t.Fatalf("%q", got)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"x"}}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	addr := start(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	tc, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(tc, "GET /%u0041 HTTP/1.1\r\nHost: x\r\n\r\n"); got[0] != "200 OK HTTP/1.1 /A " {
		t.Fatalf("tls: %q", got)
	}
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	resp, err := cl.Get("https://" + addr + "/h2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "HTTP/2.0 /h2") {
		t.Fatalf("h2: %s", b)
	}
}

// byteConn is a net.Conn that reads from a fixed buffer.
type byteConn struct {
	net.Conn
	r *strings.Reader
}

func (b byteConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func FuzzIISConn(f *testing.F) {
	f.Add("GET /%u0041 HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\n\r\n")
	f.Add("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n%u0041\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		out, _ := io.ReadAll(&iisConn{Conn: byteConn{r: strings.NewReader(in)}})
		if len(out) > 9*len(in)/6+16 { // each 6-byte %uXXXX becomes at most 4 escapes (12 bytes)
			t.Fatalf("%d bytes from %d", len(out), len(in))
		}
		if !strings.Contains(in, "%u") && !strings.Contains(in, "%U") && string(out) != in {
			t.Fatalf("changed without %%u: %q -> %q", in, out)
		}
	})
}

// Responses leave in IIS's header order, and a HEAD answer's missing body does not swallow the next.
func TestServeIISHeaderOrder(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go new(Server).ServeIIS(ln, &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["X-AspNet-Version"] = []string{"4.0.30319"}
		h.Set("X-Powered-By", "ASP.NET")
		h.Set("Server", "Microsoft-IIS/10.0")
		h.Set("Cache-Control", "private")
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Set-Cookie", "ASP.NET_SessionId=x; path=/; HttpOnly")
		h.Set("Content-Length", "2")
		io.WriteString(w, "ok")
	})}, nil)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(c)
	var keys []string
	for _, l := range strings.Split(string(raw), "\r\n") {
		if k, _, ok := strings.Cut(l, ": "); ok {
			keys = append(keys, k)
		}
	}
	want := "Cache-Control Content-Type Server X-AspNet-Version Set-Cookie X-Powered-By Date Content-Length"
	if got := strings.Join(keys, " "); got != want+" "+want+" Connection" || !strings.HasSuffix(string(raw), "\r\n\r\nok") {
		t.Fatalf("%s\n%q", got, raw)
	}
}
