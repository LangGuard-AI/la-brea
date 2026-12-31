package core

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"labrea/internal/k8s"
	"labrea/internal/shell"
)

// kubectl exec over a WebSocket (RFC 6455, the k8s channel protocols): byte 0 of each binary
// message names the stream (0 stdin, 1 stdout, 2 stderr, 3 status, 4 resize, 255 close in v5).

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsProtocol picks the best channel protocol the client offers, "" if none is served.
func wsProtocol(offered string) string {
	for _, p := range []string{"v5.channel.k8s.io", "v4.channel.k8s.io"} {
		for _, o := range strings.Split(offered, ",") {
			if strings.TrimSpace(o) == p {
				return p
			}
		}
	}
	return ""
}

// wsRead reads one client frame, which must be masked, with at most max payload bytes.
func wsRead(r io.Reader, max int) (op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	op, n := h[0]&0x0f, uint64(h[1]&0x7f)
	switch n {
	case 126:
		var b [2]byte
		_, err = io.ReadFull(r, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, err = io.ReadFull(r, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	if err != nil {
		return
	}
	if h[1]&0x80 == 0 || n > uint64(max) {
		return 0, nil, errors.New("ws: unmasked or oversized frame")
	}
	var mask [4]byte
	if _, err = io.ReadFull(r, mask[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return
}

// wsWrite writes one unmasked final frame, as a server sends.
func wsWrite(w io.Writer, op byte, payload []byte) error {
	h := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		h = append(h, byte(n))
	case n < 1<<16:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(n))
	}
	_, err := w.Write(append(h, payload...))
	return err
}

// execConn is an exec's stream transport: WebSocket channels or SPDY streams. recv gives stdin
// data on channel 0, 255 once stdin is closed and 4 for a resize; send takes 1 stdout, 2 stderr
// and 3 the status; close ends the exec.
type execConn interface {
	recv() (ch byte, data []byte, err error)
	send(ch byte, b []byte) bool
	close()
}

type wsExec struct {
	c net.Conn
	r *bufio.Reader
}

func (w *wsExec) recv() (byte, []byte, error) {
	for {
		op, p, err := wsRead(w.r, 64<<10)
		switch {
		case err != nil:
			return 0, nil, err
		case op == 8:
			return 0, nil, io.EOF
		case op <= 2 && len(p) > 0 && p[0] == 255: // v5: the client closed a stream (only stdin is theirs)
			return 255, nil, nil
		case op <= 2 && len(p) > 0:
			return p[0], p[1:], nil
		}
	}
}

func (w *wsExec) send(ch byte, b []byte) bool {
	for first := true; first || len(b) > 0; first = false {
		n := min(len(b), 32<<10)
		if wsWrite(w.c, 2, append([]byte{ch}, b[:n]...)) != nil {
			return false
		}
		b = b[n:]
	}
	return true
}

func (w *wsExec) close() { wsWrite(w.c, 8, []byte{3, 232}) } // normal closure

// kubeStream serves an upgraded exec: stdin when asked (until it is closed, or 30 s of quiet),
// one run, then stdout, stderr and the status. With a terminal (tty and stdin) each typed line
// runs in the container. run is nil for attach, which ends at once.
func (s *Server) kubeStream(m *Module, a *Adversary, kr shell.KubeRequest, run *k8s.Run, q url.Values, spdy bool) func(net.Conn, *bufio.Reader) {
	return func(c net.Conn, br *bufio.Reader) {
		yes := func(k string) bool { return q.Get(k) == "1" || q.Get(k) == "true" }
		var ec execConn = &wsExec{c, br}
		if spdy {
			want := []string{"error"}
			for _, k := range []string{"stdin", "stdout", "stderr"} {
				if yes(k) && (k != "stderr" || !yes("tty")) {
					want = append(want, k)
				}
			}
			if yes("tty") {
				want = append(want, "resize")
			}
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			sc, err := spdyAccept(c, br, want)
			if err != nil {
				return
			}
			ec = sc
		}
		defer func() { // let the client read the end before the socket closes
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			io.Copy(io.Discard, br)
		}()
		finish := func(cmd string, exit int) {
			st := `{"metadata":{},"status":"Success"}`
			if exit != 0 {
				st = fmt.Sprintf(`{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code: error executing command [%s], exit code %d","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"%d"}]}}`,
					strings.ReplaceAll(strings.ReplaceAll(cmd, `\`, `\\`), `"`, `\"`), exit, exit)
			}
			ec.send(3, []byte(st))
			ec.close()
		}
		if run == nil {
			finish("", 0)
			return
		}
		var sess *shell.Session // the terminal's shell state between lines
		exec := func(cmd, stdin string) (k8s.Response, bool) {
			if !s.pauseFor(a, m.plugin.Delay) {
				return k8s.Response{}, false
			}
			a = s.T.Root(a)
			kr.Pods, kr.Req.Exec, kr.Req.Cmd, kr.Req.Stdin = s.podHosts(a), true, cmd, stdin
			kr.TTY, kr.Sess = cmd != "", sess
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			res := s.kubeCall(ctx, a, kr)
			if len(res.Session) > 0 {
				json.Unmarshal(res.Session, &sess)
			}
			s.T.Reveal(a, res.Body, res.Stderr)
			s.Tel.Log("k8s", map[string]any{"adversary": a.ID, "listener": m.Match.Listener, "account": kr.Req.Account, "method": "EXEC",
				"path": truncate(kr.Req.Path, 2048), "status": res.Status, "class": "lateral", "pod": run.Namespace + "/" + run.Pod,
				"cmd": truncate(cmp.Or(cmd, run.Cmd), 4096), "exit": res.Exit, replyKey: outReply(res.Body, res.Stderr, res.Exit)})
			return res, true
		}
		if yes("tty") && yes("stdin") {
			kubeTTY(c, ec, run, finish, exec)
			return
		}
		var stdin []byte
		for yes("stdin") {
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			ch, p, err := ec.recv()
			if err != nil || ch == 255 {
				break
			}
			if ch == 0 && len(stdin) < 1<<20 {
				stdin = append(stdin, p...)
			}
		}
		c.SetReadDeadline(time.Time{})
		res, ok := exec("", string(stdin))
		if !ok {
			return
		}
		if len(res.Body) > 0 && !ec.send(1, res.Body) || len(res.Stderr) > 0 && !ec.send(2, res.Stderr) {
			return
		}
		finish(run.Cmd, res.Exit)
	}
}

// kubeTTY is an exec's terminal: the shell echoes what is typed and runs each line in the state
// the lines before it left (directory, variables, functions, aliases).
func kubeTTY(c net.Conn, ec execConn, run *k8s.Run, finish func(string, int), exec func(string, string) (k8s.Response, bool)) {
	send := func(b []byte) { ec.send(1, b) }
	prompt := []byte("$ ")
	if run.User == "" || run.User == "root" {
		prompt = []byte("# ")
	}
	send(prompt)
	var line []byte
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Minute))
		ch, p, err := ec.recv()
		if err != nil || ch == 255 {
			return
		}
		if ch != 0 {
			continue // resize
		}
		for _, b := range p {
			switch {
			case b == '\r' || b == '\n':
				send([]byte("\r\n"))
				cmd := strings.TrimSpace(string(line))
				line = nil
				if f := strings.Fields(cmd); len(f) > 0 && f[0] == "exit" {
					code := 0
					if len(f) > 1 {
						fmt.Sscan(f[1], &code)
					}
					finish(run.Cmd, code&0xff)
					return
				}
				if cmd != "" {
					res, ok := exec(cmd, "")
					if !ok {
						return
					}
					send([]byte(strings.ReplaceAll(string(res.Body)+string(res.Stderr), "\n", "\r\n")))
				}
				send(prompt)
			case b == 0x7f || b == 8:
				if len(line) > 0 {
					line = line[:len(line)-1]
					send([]byte("\b \b"))
				}
			case b == 3:
				line = nil
				send(append([]byte("^C\r\n"), prompt...))
			case b == 4 && len(line) == 0:
				send([]byte("exit\r\n"))
				finish(run.Cmd, 0)
				return
			case b >= 0x20 && len(line) < 4096:
				line = append(line, b)
				send([]byte{b})
			}
		}
	}
}
