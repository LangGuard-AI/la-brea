package core

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestKubeletExecWebSocket(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	srv := httptest.NewServer(s.Listener("kubelet"))
	defer srv.Close()
	p := s.P.world.Cluster.Pods[0]
	exec := func(query string, in ...[]byte) (string, map[byte]string) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "GET /exec/"+p.Namespace+"/"+p.Name+"/"+p.Containers[0].Name+"?"+query+" HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n")
		for _, b := range in { // masked client frames
			f := []byte{0x82, 0x80 | byte(len(b)), 1, 2, 3, 4}
			for i, x := range b {
				f = append(f, x^byte(i%4+1))
			}
			c.Write(f)
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 101 {
			b, _ := io.ReadAll(resp.Body)
			return resp.Status + " " + string(b), nil
		}
		if resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || resp.Header.Get("Sec-WebSocket-Protocol") != "v5.channel.k8s.io" {
			t.Fatalf("handshake: %v", resp.Header)
		}
		out := map[byte]string{}
		for {
			var h [2]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				t.Fatal(err)
			}
			n := int(h[1] & 0x7f)
			if n == 126 {
				var l [2]byte
				io.ReadFull(br, l[:])
				n = int(binary.BigEndian.Uint16(l[:]))
			}
			b := make([]byte, n)
			io.ReadFull(br, b)
			if h[0]&0x0f == 8 {
				return resp.Status, out
			}
			out[b[0]] += string(b[1:])
		}
	}
	if st, out := exec("command=id&stdout=1&stderr=1"); !strings.Contains(out[1], "uid=") || !strings.Contains(out[3], "Success") {
		t.Fatalf("%s %q", st, out)
	}
	if _, out := exec("command=sh&command=-c&command=" + url.QueryEscape("echo a b; exit 3") + "&stdout=1"); out[1] != "a b\n" || !strings.Contains(out[3], "exit code 3") {
		t.Fatalf("%q", out)
	}
	if _, out := exec("command=cat&stdin=1&stdout=1", append([]byte{0}, "piped\n"...), []byte{255, 0}); out[1] != "piped\n" {
		t.Fatalf("stdin: %q", out)
	}
	if _, out := exec("command=sh&stdin=1&tty=1&stdout=1", append([]byte{0}, "echo hi\rcd /tmp; X=5\rpwd; echo $X; nope\rexit 2\r"...)); !strings.Contains(out[1], "echo hi\r\nhi\r\n") || !strings.Contains(out[1], "/tmp\r\n5\r\nsh: 1: nope: not found") || !strings.Contains(out[3], "exit code 2") {
		t.Fatalf("tty: %q", out)
	}
	if st, _ := exec("stdout=1"); !strings.Contains(st, "400") {
		t.Fatalf("no command: %s", st)
	}
	if !bytes.Equal([]byte(wsAccept("dGhlIHNhbXBsZSBub25jZQ==")), []byte("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")) {
		t.Fatal("accept")
	}
}

func FuzzWSRead(f *testing.F) {
	f.Add([]byte{0x82, 0x83, 1, 2, 3, 4, 1, 2, 3})
	f.Add([]byte{0x82, 0xfe, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		op, p, err := wsRead(bytes.NewReader(b), 64<<10)
		if err == nil && (op > 15 || len(p) > 64<<10) {
			t.Fatal(op, len(p))
		}
	})
}

func TestKubeletExecSPDY(t *testing.T) {
	s := load(t)
	s.NoDelay = true
	log := &lockedBuf{}
	s.Tel = NewTelemetry(log)
	srv := httptest.NewServer(s.Listener("kubelet"))
	defer srv.Close()
	p := s.P.world.Cluster.Pods[0]
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST /exec/"+p.Namespace+"/"+p.Name+"/"+p.Containers[0].Name+"?command=cat&stdin=1&stdout=1&stderr=1 HTTP/1.1\r\nHost: x\r\n"+
		"Upgrade: SPDY/3.1\r\nConnection: Upgrade\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nContent-Length: 0\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 || resp.Header.Get("X-Stream-Protocol-Version") != "v4.channel.k8s.io" {
		t.Fatalf("%v %v", err, resp)
	}
	var zb bytes.Buffer
	zw, _ := zlib.NewWriterLevelDict(&zb, zlib.DefaultCompression, spdyDict)
	cl := &spdyExec{c: c}
	for i, st := range []string{"error", "stdin", "stdout", "stderr"} {
		blk := binary.BigEndian.AppendUint32(nil, 1) // one pair: streamtype = st
		blk = append(binary.BigEndian.AppendUint32(blk, 10), "streamtype"...)
		blk = append(binary.BigEndian.AppendUint32(blk, uint32(len(st))), st...)
		zw.Write(blk)
		zw.Flush()
		pl := binary.BigEndian.AppendUint32(nil, uint32(2*i+1))
		pl = append(binary.BigEndian.AppendUint32(pl, 0), 0, 0)
		pl = append(pl, zb.Bytes()...)
		zb.Reset()
		cl.control(1, 0, pl)
	}
	cl.data(3, 1, []byte("over spdy\n")) // stdin, then FIN
	got := map[uint32]string{}
	for len(got) < 2 || !strings.Contains(got[1], "Success") {
		control, _, id, _, pl, err := spdyFrame(br)
		if err != nil {
			t.Fatalf("%v %q", err, got)
		}
		if !control {
			got[id] += string(pl)
		}
	}
	if got[5] != "over spdy\n" {
		t.Fatalf("%q", got)
	}
	if a := lastAct(t, s, log.String(), "k8s"); a.Event != "k8s" || a.Reply != "over spdy" { // the command's output is its reply
		t.Fatalf("action %+v", a)
	}
}

func FuzzSPDYHeaders(f *testing.F) {
	f.Add([]byte{0x78, 0xbb, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &spdyExec{}
		s.headers(b)
		spdyFrame(bytes.NewReader(b))
	})
}
