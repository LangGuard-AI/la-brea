// Package sandbox runs the core parsing engines in separate confined processes.
// A child is this same binary, re-executed with LABREA_SANDBOX_CHILD=1 and a clean environment.
// Before reading any input it sets resource limits and a seccomp filter (no sockets, no exec,
// no file writes); the parent refuses to start if a self-check shows the filter isn't working.
package sandbox

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"labrea/internal/drupal"
	"labrea/internal/nodeapi"
	"labrea/internal/proto"
	"labrea/internal/salt"
	"labrea/internal/shell"
	"labrea/internal/sqlengine"
	"labrea/internal/vite"
	"labrea/internal/winshell"
)

const childEnv = "LABREA_SANDBOX_CHILD"

// Set only by this package's tests: engines that exist in the test binary, and extra child environment.
var (
	testEngines = map[string]func(json.RawMessage) any{}
	testEnv     []string
)

var (
	ErrTimeout  = errors.New("sandbox: engine timed out")
	ErrCrashed  = errors.New("sandbox: engine process died")
	ErrBusy     = errors.New("sandbox: no engine process free")
	ErrTooLarge = errors.New("sandbox: request too large")
)

// MaxLine bounds one request line to a child, and so the child's input buffer. Line sizes a request
// before it encodes it (jsonSize) and refuses a longer one (ErrTooLarge), so a request that is too
// long costs no copy. It holds a NemesIIS request with a 10 MiB form (the largest maxRequestLength
// a persona sets) of text or base64 (a byte a byte in JSON), a session's whole overlay (its kept
// text at most twice its 8 MiB as JSON: winshell keeps no control character JSON writes in 6
// bytes, and keeps bytes that are not UTF-8 as U+FFFD, 3 bytes in JSON and in the quota) and the
// shipped persona's host view; also a 10 MiB form whose bytes each escape to 6 with a small
// overlay (63.5 MiB measured). That form with much overlay text is refused.
// shortcut: reading the longest line takes the child about 2.5 s, near the 3 s engine time-out; a
// form of base64 or text takes a sixth of that.
const MaxLine = 64 << 20

// MaxLineBytes bounds the request lines being built, sent and answered at once, process-wide. A
// call holds three times its line's size (lineCost) from before it builds the line until it has
// the reply: encoding/json's buffer grows to up to twice the line and the line is copied out of it.
// So the lines being built take at most MaxLineBytes of the parent's memory (192 MiB), and the
// children hold at most a third of it in lines at once (each reads its line into a buffer of up to
// twice the line and decodes it). One line alone always fits; past it a call waits for room as
// long as it waits for a worker, then fails with ErrBusy, as an overloaded server is slow.
var MaxLineBytes int64 = 3 * MaxLine

func lineCost(n int) int64 { return 3 * int64(n) }

var lines = struct {
	sync.Mutex
	used int64
	wake chan struct{}
}{wake: make(chan struct{})}

// takeLine reserves n bytes of MaxLineBytes, waiting for room up to wait.
func takeLine(n int64, wait time.Duration) bool {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		lines.Lock()
		if lines.used == 0 || lines.used+n <= MaxLineBytes {
			lines.used += n
			lines.Unlock()
			return true
		}
		w := lines.wake
		lines.Unlock()
		select {
		case <-w:
		case <-t.C:
			return false
		}
	}
}

func giveLine(n int64) {
	lines.Lock()
	lines.used -= n
	close(lines.wake)
	lines.wake = make(chan struct{})
	lines.Unlock()
}

type envelope struct {
	Engine  string `json:"engine"`
	Req     any    `json:"req"`
	Seed    []byte `json:"seed,omitempty"`     // the deployment's, so engines derive what the core does
	KeySeed []byte `json:"key_seed,omitempty"` // shell.HostKeySeed, so an engine's host keys are sshd's
}

// Late is a request made only when it is sent (core's lateRequest): Call takes its value once it
// has a worker, sizes that value as any other request and builds the line only after it holds the
// line's room.
type Late interface{ Value() any }

// prepare wraps req for engine and sizes the line, newline included. A Late request is made here.
// A request that is itself a json.Marshaler (no engine's is) is encoded here, once, before it is
// sized (sizing would call it again), so its line is built before its room is held.
func prepare(engine string, req any) (envelope, int, error) {
	if l, ok := req.(Late); ok {
		req = l.Value()
	}
	if m, ok := req.(json.Marshaler); ok {
		if _, raw := req.(json.RawMessage); !raw {
			b, err := m.MarshalJSON()
			if err != nil {
				return envelope{}, 0, err
			}
			req = json.RawMessage(b)
		}
	}
	k := shell.HostKeySeed()
	e := envelope{engine, req, salt.Seed(), k[:]}
	n := jsonSize(e, MaxLine) + 1
	if n > MaxLine {
		return e, n, ErrTooLarge
	}
	return e, n, nil
}

// encode is e's line: one JSON object and its newline, with no HTML escaping.
func encode(e envelope) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	if b.Len() > MaxLine { // jsonSize is never less; this guards a value's own MarshalJSON
		return nil, ErrTooLarge
	}
	return b.Bytes(), nil
}

// Line is the line Call sends a child: one JSON object and its newline, with no HTML escaping. It
// fails with ErrTooLarge past MaxLine, before it builds anything.
func Line(engine string, req any) ([]byte, error) {
	e, _, err := prepare(engine, req)
	if err != nil {
		return nil, err
	}
	return encode(e)
}

// marshal is v as JSON with no HTML escaping, as the child writes its replies: < > & stay one byte.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

type request struct {
	Engine  string          `json:"engine"`
	Req     json.RawMessage `json:"req"`
	Seed    []byte          `json:"seed,omitempty"`     // the deployment's, so engines derive what the core does
	KeySeed []byte          `json:"key_seed,omitempty"` // the parent's host key seed, as it is now
}

type reply struct {
	OK  bool            `json:"ok"`
	Err string          `json:"err,omitempty"`
	Res json.RawMessage `json:"res,omitempty"`
}

// Blocked is the child's self-check: each field is true if the sandbox refused that action.
type Blocked struct{ Socket, Create, Exec, Read bool }

func (b Blocked) all() bool { return b.Socket && b.Create && b.Exec && b.Read }

// ---- child ----

// MaybeChild turns this process into a sandbox child if it was started as one; it never returns then.
// Call it first thing in main (and in TestMain of packages that start a Pool).
func MaybeChild() {
	if os.Getenv(childEnv) != "1" {
		return
	}
	time.Now().Zone() // loads the local zone (/etc/localtime) now: confined, the child can't open it
	if err := confine(); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox: cannot confine:", err)
		os.Exit(3)
	}
	scanner := func() *bufio.Scanner {
		s := bufio.NewScanner(os.Stdin)
		s.Buffer(make([]byte, 1<<20), MaxLine)
		return s
	}
	in := scanner()
	out := bufio.NewWriter(os.Stdout)
	out.WriteString("{\"ok\":true}\n")
	out.Flush()
	for in.Scan() {
		long := len(in.Bytes()) > 1<<20
		b, _ := marshal(handle(in.Bytes()))
		if len(b) >= maxReply { // the parent reads no longer line: an error, not a dead child
			b, _ = marshal(reply{Err: fmt.Sprintf("reply too large (%d bytes)", len(b))})
		}
		out.Write(append(b, '\n'))
		out.Flush()
		if long {
			// A scanner keeps the buffer a long line grew; a new one starts at 1 MiB again. Nothing is
			// buffered past the line: the parent sends the next line only after this reply.
			in = scanner()
		}
	}
	os.Exit(0)
}

func handle(line []byte) (rep reply) {
	defer func() {
		if r := recover(); r != nil {
			rep = reply{Err: fmt.Sprint("engine panic: ", r)}
		}
	}()
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return reply{Err: err.Error()}
	}
	salt.Set(req.Seed)
	// Before any engine runs, and on every request: a host key any engine makes is the one sshd
	// presents, also when the parent chose its seed after this worker started.
	if len(req.KeySeed) == 32 {
		shell.UseHostKeySeed([32]byte(req.KeySeed))
	}
	var res any
	switch req.Engine {
	case "sql":
		var r sqlengine.Request
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		res = sqlengine.Exec(r)
	case "win":
		var r winshell.Request
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		res = winshell.Serve(r)
	case "winexec":
		var r winshell.ExecRequest
		if err := json.Unmarshal(req.Req, &r); err != nil || r.Host == nil {
			return reply{Err: "winexec: bad request"}
		}
		res = winshell.Exec(r)
	case "fileinfo":
		var r winshell.InfoRequest
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		res = winshell.FileInfo(r.Tools, r.Name, r.Data)
	case "vbinject":
		var r winshell.InjectRequest
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		res = winshell.Inject(r)
	case "sh":
		var r shell.ExecRequest
		if err := json.Unmarshal(req.Req, &r); err != nil || r.Host == nil {
			return reply{Err: "sh: bad request"}
		}
		res = shell.Exec(r)
	case "drupal":
		var r drupal.Request
		if err := json.Unmarshal(req.Req, &r); err != nil || r.Site == nil {
			return reply{Err: "drupal: bad request"}
		}
		res = drupal.Eval(r)
	case "vite":
		var r vite.ShellRequest
		if err := json.Unmarshal(req.Req, &r); err != nil || r.Host == nil {
			return reply{Err: "vite: bad request"}
		}
		res = vite.ServeShell(r)
	case "node":
		var r nodeapi.Request
		if err := json.Unmarshal(req.Req, &r); err != nil || r.Host == nil {
			return reply{Err: "node: bad request"}
		}
		res = nodeapi.Serve(r)
	case "k8s":
		var r shell.KubeRequest
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		if r.Cluster == nil {
			return reply{Err: "k8s: no cluster"}
		}
		res = shell.KubeServe(r)
	case "proto":
		var r proto.Request
		if err := json.Unmarshal(req.Req, &r); err != nil {
			return reply{Err: err.Error()}
		}
		res = proto.Parse(r)
	case "selfcheck":
		res = selfcheck()
	default:
		f, ok := testEngines[req.Engine]
		if !ok {
			return reply{Err: "unknown engine " + req.Engine}
		}
		res = f(req.Req)
	}
	b, err := marshal(res)
	if err != nil {
		return reply{Err: err.Error()}
	}
	return reply{OK: true, Res: b}
}

func selfcheck() Blocked {
	var b Blocked
	if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err == nil {
		syscall.Close(fd)
	} else {
		b.Socket = errors.Is(err, syscall.EPERM)
	}
	probe := os.TempDir() + "/labrea-sandbox-probe"
	if f, err := os.Create(probe); err == nil {
		f.Close()
		os.Remove(probe)
	} else {
		b.Create = errors.Is(err, syscall.EPERM)
	}
	if err := exec.Command("/bin/true").Run(); err != nil {
		b.Exec = errors.Is(err, syscall.EPERM)
	}
	if f, err := os.Open("/proc/self/status"); err == nil { // any file, even read-only
		f.Close()
	} else {
		b.Read = errors.Is(err, syscall.EPERM)
	}
	return b
}

// ---- parent ----

type worker struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// Pool is a fixed set of child processes. Each call takes one; a call that times out or
// kills its child gets the child replaced.
type Pool struct {
	free    chan *worker
	timeout time.Duration
	exe     string
	// CrashDir, if set, receives each request that crashed, timed out or panicked its engine,
	// one file per distinct input named by its hash, for triage and as fuzz seeds.
	CrashDir string
	mu       sync.Mutex
	closed   bool
	crashes  int // files in CrashDir; -1 until counted
}

// MaxCrashFiles caps CrashDir: past it new inputs are not saved, so inputs an attacker can make
// crash or time out an engine can't fill the disk.
const MaxCrashFiles = 1000

const maxReply = 16 << 20

// Start launches n children and checks the sandbox is enforced in them.
func Start(n int, timeout time.Duration) (*Pool, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	p := &Pool{free: make(chan *worker, n), timeout: timeout, exe: exe, crashes: -1}
	for i := 0; i < n; i++ {
		w, err := p.spawn()
		if err != nil {
			p.Close()
			return nil, err
		}
		p.free <- w
	}
	for i := 0; i < n; i++ { // every child must pass, not just the first one picked
		var b Blocked
		if err := p.Call("selfcheck", nil, &b); err != nil {
			p.Close()
			return nil, err
		}
		if !b.all() {
			p.Close()
			return nil, fmt.Errorf("sandbox not enforced: %+v", b)
		}
	}
	return p, nil
}

func (p *Pool) spawn() (*worker, error) {
	cmd := exec.Command(p.exe)
	// Nothing from the parent's environment, such as API keys. In a cgo build glibc gives each new
	// thread its own 64 MiB malloc arena, which puts the child at its RLIMIT_AS; two are enough.
	cmd.Env = append([]string{childEnv + "=1", "MALLOC_ARENA_MAX=2"}, testEnv...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	outp, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &worker{cmd: cmd, in: in, out: bufio.NewReaderSize(outp, maxReply)}
	ready := make(chan error, 1)
	go func() {
		line, err := w.out.ReadSlice('\n')
		if err == nil && string(line) != "{\"ok\":true}\n" {
			err = fmt.Errorf("unexpected greeting %q", line)
		}
		ready <- err
	}()
	select {
	case err = <-ready:
	case <-time.After(10 * time.Second):
		err = errors.New("child did not start")
	}
	if err != nil {
		w.kill()
		return nil, fmt.Errorf("sandbox child: %w", err)
	}
	return w, nil
}

func (w *worker) kill() {
	w.cmd.Process.Kill()
	go w.cmd.Wait()
}

// replace kills w and adds a fresh child, retrying in the background if spawning fails.
func (p *Pool) replace(w *worker) {
	w.kill()
	go func() {
		for delay := 100 * time.Millisecond; ; delay = min(delay*2, 10*time.Second) {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed {
				return
			}
			if nw, err := p.spawn(); err == nil {
				p.free <- nw
				return
			} else {
				log.Print(err)
			}
			time.Sleep(delay)
		}
	}()
}

// Call sends req to engine and decodes its result into res. It sizes the line before it builds it,
// and holds the line's room in MaxLineBytes until it has the reply.
func (p *Pool) Call(engine string, req, res any) error {
	var w *worker
	select {
	case w = <-p.free:
	case <-time.After(p.timeout):
		return ErrBusy
	}
	e, n, err := prepare(engine, req)
	if err != nil {
		p.free <- w
		return err
	}
	if !takeLine(lineCost(n), p.timeout) {
		p.free <- w
		return ErrBusy
	}
	defer giveLine(lineCost(n))
	line, err := encode(e)
	if err != nil {
		p.free <- w
		return err
	}
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		if _, err := w.in.Write(line); err != nil {
			ch <- result{nil, err}
			return
		}
		b, err := w.out.ReadSlice('\n')
		ch <- result{append([]byte(nil), b...), err}
	}()
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			p.replace(w)
			p.save(line)
			return fmt.Errorf("%w: %v", ErrCrashed, r.err)
		}
		p.free <- w
		var rep reply
		if err := json.Unmarshal(r.b, &rep); err != nil {
			return err
		}
		if !rep.OK {
			if strings.HasPrefix(rep.Err, "engine panic") {
				p.save(line)
			}
			return errors.New("sandbox: " + rep.Err)
		}
		return json.Unmarshal(rep.Res, res)
	case <-timer.C:
		p.replace(w)
		p.save(line)
		return ErrTimeout
	}
}

// A saved crash input is at most crashMax bytes, so CrashDir holds at most MaxCrashFiles × crashMax
// (1000 × 256 KiB = 250 MiB). In a longer line each JSON string over crashString bytes is replaced
// by its length and sha256 (of the string as the line has it, escaped), and what is still too long
// is cut.
const (
	crashMax    = 256 << 10
	crashString = 4 << 10
)

// crashInput is line as save writes it: whole if it fits crashMax.
func crashInput(line []byte) []byte {
	if len(line) <= crashMax {
		return line
	}
	out := make([]byte, 0, crashMax+64)
	for i := 0; i < len(line) && len(out) <= crashMax; {
		q := bytes.IndexByte(line[i:], '"')
		if q < 0 {
			q = len(line) - i
		}
		out = append(out, line[i:i+min(q, crashMax+1-len(out))]...)
		if i += q; i >= len(line) {
			break
		}
		end := i + 1 // the closing quote: the first not escaped by an odd run of backslashes
		for {
			k := bytes.IndexByte(line[end:], '"')
			if k < 0 {
				end = len(line)
				break
			}
			end += k
			n := 0
			for n < end-i-1 && line[end-1-n] == '\\' {
				n++
			}
			if n%2 == 0 {
				break
			}
			end++
		}
		if s := line[i+1 : end]; len(s) > crashString {
			sum := sha256.Sum256(s)
			out = fmt.Appendf(out, `"[%d bytes, sha256 %x]"`, len(s), sum)
		} else {
			out = append(out, line[i:min(end+1, len(line))]...)
		}
		i = end + 1
	}
	if len(out) > crashMax { // the note fits in the 64 bytes left
		out = fmt.Appendf(out[:crashMax-64], "\n[cut at %d of %d bytes]\n", crashMax-64, len(line))
	}
	return out
}

// save writes line under CrashDir; the same input lands in the same file, so repeats don't fill the disk.
func (p *Pool) save(line []byte) {
	if p.CrashDir == "" {
		return
	}
	sum := sha256.Sum256(line)
	name := filepath.Join(p.CrashDir, hex.EncodeToString(sum[:12])+".json")
	if _, err := os.Stat(name); err == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.crashes < 0 {
		ents, _ := os.ReadDir(p.CrashDir)
		p.crashes = len(ents)
	}
	if p.crashes >= MaxCrashFiles {
		if p.crashes == MaxCrashFiles {
			log.Printf("sandbox: %s holds %d crash inputs; saving no more", p.CrashDir, MaxCrashFiles)
			p.crashes++
		}
		return
	}
	if err := os.WriteFile(name, crashInput(line), 0o600); err != nil { // line ends in its newline
		log.Print("sandbox: saving crash input: ", err)
		return
	}
	p.crashes++
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	for {
		select {
		case w := <-p.free:
			w.in.Close()
			w.kill()
		default:
			return
		}
	}
}
