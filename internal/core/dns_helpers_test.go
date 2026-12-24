package core

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Helpers of the dns lane's tests: telemetry lines, listeners and packet conns that fail on cue.

// dnsTelEvents returns the telemetry lines of one event.
func dnsTelEvents(t *testing.T, log string, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(log), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// dnsQueryOpts is dnsQuery with EDNS version 0, opts as the OPT record's RDATA.
func dnsQueryOpts(name string, t uint16, opts []byte) []byte {
	q := dnsQuery(name, t, 0)
	binary.BigEndian.PutUint16(q[len(q)-2:], uint16(len(opts)))
	return append(q, opts...)
}

var (
	errEMFILE  = &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	errInvalid = errors.New("accept4: invalid argument") // not temporary: net/http's Serve returns it
	errNoBufs  = &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ENOBUFS)}
)

// dnsErrListener is a loopback listener whose first Accepts return errs; then it accepts. Close
// makes Accept return net.ErrClosed (wrapped, as the kernel's listener does).
type dnsErrListener struct {
	net.Listener
	mu   sync.Mutex
	errs []error
}

func newDNSErrListener(t *testing.T, errs ...error) *dnsErrListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &dnsErrListener{Listener: ln, errs: errs}
}

func (l *dnsErrListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// dnsScriptPC is a packet conn whose reads come from reads: a datagram from 192.0.2.10, or an
// error. With none left it blocks until closed, then returns net.ErrClosed. Writes go to wrote.
type dnsScriptPC struct {
	reads  chan dnsRead
	wrote  chan []byte
	closed chan struct{}
	once   sync.Once
	n      atomic.Int64 // ReadFrom calls
}

type dnsRead struct {
	b   []byte
	err error
}

func newDNSScriptPC(reads ...dnsRead) *dnsScriptPC {
	p := &dnsScriptPC{reads: make(chan dnsRead, len(reads)), wrote: make(chan []byte, 16), closed: make(chan struct{})}
	for _, r := range reads {
		p.reads <- r
	}
	return p
}

func (p *dnsScriptPC) ReadFrom(b []byte) (int, net.Addr, error) {
	p.n.Add(1)
	select {
	case r := <-p.reads:
		if r.err != nil {
			return 0, nil, r.err
		}
		return copy(b, r.b), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5353}, nil
	case <-p.closed:
		return 0, nil, net.ErrClosed
	}
}

func (p *dnsScriptPC) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case p.wrote <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}

func (p *dnsScriptPC) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *dnsScriptPC) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}
}

func (p *dnsScriptPC) SetDeadline(time.Time) error      { return nil }
func (p *dnsScriptPC) SetReadDeadline(time.Time) error  { return nil }
func (p *dnsScriptPC) SetWriteDeadline(time.Time) error { return nil }
