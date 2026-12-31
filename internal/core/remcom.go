package core

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// RemCom: the service PsExec (impacket psexec.py) uploads and starts. It listens on
// \RemCom_communicaton for a command, runs it as SYSTEM and hands its output over
// \RemCom_stdout<machine><pid> (stdin and stderr likewise), each opened on its own SMB connection;
// the exit code comes back on the first pipe when the process ends. Here the uploaded exe never
// runs: once the service starts, the core answers the pipes and each command line runs in the
// Windows engine, cmd.exe's lines one by one.

const (
	remcomMsgLen  = 4628             // RemComMessage: Command[4096], WorkingDir[260], Priority, ProcessID, Machine[260], NoWait
	remcomWait    = time.Second      // how long a pipe read waits for output before reporting the pipe empty
	remcomMaxLife = 30 * time.Minute // the most a RemCom process (an interactive cmd.exe) lives
	pipeEmpty     = 0xC00000D9
	pipeBroken    = 0xC000014B
)

type remcomHost struct {
	mu      sync.Mutex
	running bool
	procs   map[string]*remcomProc // by machine name and process ID, lower case
	svcs    []*svc                 // services the adversary created, seen from every connection
}

// service finds a created service by name.
func (h *remcomHost) service(name string) *svc {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, v := range h.svcs {
		if strings.EqualFold(v.name, name) {
			return v
		}
	}
	return nil
}

type remcomProc struct {
	mu          sync.Mutex
	cmd         string
	interactive bool
	opened      int // stdout and stderr pipe opens: the real service runs nothing until both connect
	cwd         string
	in          []byte   // stdin not yet ended by a newline
	stdout      [][]byte // chunks, each one pipe read
	stderr      [][]byte
	done        bool
	exit        uint32
	changed     chan struct{} // closed and replaced whenever output or done changes
	started     time.Time
}

func (s *Server) remcomHost(a *Adversary, host string) *remcomHost {
	v, _ := s.root().remcom.LoadOrStore(s.wkey(s.T.Root(a).ID+"|"+strings.ToLower(host)), &remcomHost{procs: map[string]*remcomProc{}})
	return v.(*remcomHost)
}

func (h *remcomHost) start() {
	h.mu.Lock()
	h.running = true
	h.mu.Unlock()
}

// remcomBinary says whether a service's binary path is an upload the RemCom tool signature matched.
func (s *Server) remcomBinary(a *Adversary, host, bin string) bool {
	p := strings.Trim(strings.TrimSpace(bin), `"`)
	if i := strings.Index(strings.ToLower(p), "%systemroot%"); i == 0 {
		p = `C:\Windows` + p[len("%systemroot%"):]
	}
	v := s.winHostView(s.T.Root(a), host)
	canon, dir, ok := v.Stat(p)
	return ok && !dir && v.Info[canon].Tool == "remcom"
}

// pipeExists says whether a named pipe is open on a host: the RPC pipes, and RemCom's once its service runs.
func (s *Server) pipeExists(st *smbState, host, name string) bool {
	switch name {
	case "srvsvc", "svcctl", "lsarpc", "samr", "winreg":
		return true
	}
	h := s.remcomHost(st.a, host)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.running {
		return false
	}
	if name == "remcom_communicaton" {
		return true
	}
	for _, pre := range []string{"remcom_stdin", "remcom_stdout", "remcom_stderr"} {
		if k, ok := strings.CutPrefix(name, pre); ok {
			return h.procs[k] != nil
		}
	}
	return false
}

// remcomOpened counts an open of a process's output pipe.
func (s *Server) remcomOpened(st *smbState, host, name string) {
	h := s.remcomHost(st.a, host)
	for _, pre := range []string{"remcom_stdout", "remcom_stderr"} {
		if p := s.remcomProc(h, name, pre); p != nil {
			p.mu.Lock()
			p.opened++
			p.notify()
			p.mu.Unlock()
		}
	}
}

func (p *remcomProc) notify() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// remcomWrite takes a write to a RemCom pipe: the command message, or a line on stdin.
func (s *Server) remcomWrite(st *smbState, f *smbFile, data []byte) {
	a, host := s.T.Root(st.a), f.tree.host
	h := s.remcomHost(a, host)
	if f.pname == "remcom_communicaton" {
		if len(data) < remcomMsgLen {
			return
		}
		cstr := func(b []byte) string { return string(b[:max(0, bytes.IndexByte(append(b, 0), 0))]) }
		cmd, cwd := strings.TrimSpace(cstr(data[:4096])), cstr(data[4096:4356])
		key := strings.ToLower(cstr(data[4364:4624]) + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(data[4360:])), 10))
		if cwd == "" {
			cwd = `C:\Windows\system32`
		}
		p := &remcomProc{cmd: cmd, cwd: cwd, changed: make(chan struct{}), started: time.Now()}
		lc := strings.ToLower(cmd)
		p.interactive = lc == "cmd.exe" || lc == "cmd" || strings.HasSuffix(lc, `\cmd.exe`)
		h.mu.Lock()
		if len(h.procs) >= 16 { // one attacker's live processes, bounded
			for k := range h.procs {
				delete(h.procs, k)
			}
		}
		h.procs[key], f.data = p, []byte(key)
		h.mu.Unlock()
		s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": "psexec", "user": st.user.Name, "cmdline": truncate(cmd, 4096)})
		if p.interactive {
			p.stdout = append(p.stdout, []byte("Microsoft Windows [Version 10.0.17763.6532]\r\n(c) 2018 Microsoft Corporation. All rights reserved.\r\n\r\n"+p.cwd+">"))
			return
		}
		out := s.sysExec(a, host, cmd, cwd, `C:\Windows\`+"RemComSvc.exe", s.shellConn(host, 445, st.peer))
		p.mu.Lock()
		if out.Stdout != "" {
			p.stdout = append(p.stdout, []byte(crlf(out.Stdout)))
		}
		if out.Stderr != "" {
			p.stderr = append(p.stderr, []byte(crlf(out.Stderr)))
		}
		p.done, p.exit = true, uint32(out.Exit)
		p.notify()
		p.mu.Unlock()
		return
	}
	p := s.remcomProc(h, f.pname, "remcom_stdin")
	if p == nil {
		return
	}
	p.mu.Lock()
	p.in = append(p.in, data...)
	if len(p.in) > 64<<10 {
		p.in = p.in[len(p.in)-64<<10:]
	}
	var lines []string
	for {
		i := bytes.IndexByte(p.in, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, strings.TrimRight(string(p.in[:i]), "\r"))
		p.in = p.in[i+1:]
	}
	p.mu.Unlock()
	for _, line := range lines {
		s.remcomLine(a, host, st, p, line)
	}
}

// remcomLine runs one line typed into the interactive cmd.exe: cmd echoes it, prints its output and the prompt.
func (s *Server) remcomLine(a *Adversary, host string, st *smbState, p *remcomProc, line string) {
	p.mu.Lock()
	if p.done || !p.interactive {
		p.mu.Unlock()
		return
	}
	cwd := p.cwd
	p.stdout = append(p.stdout, []byte(line+"\r\n")) // the echo, alone, so psexec.py can drop it
	p.notify()
	p.mu.Unlock()
	if strings.EqualFold(strings.TrimSpace(line), "exit") {
		p.mu.Lock()
		p.done = true
		p.notify()
		p.mu.Unlock()
		return
	}
	text := ""
	if strings.TrimSpace(line) != "" {
		out := s.sysExec(a, host, line, cwd, `C:\Windows\System32\cmd.exe`, s.shellConn(host, 445, st.peer))
		text = crlf(out.Stdout + out.Stderr)
		if out.Cwd != "" {
			cwd = out.Cwd
		}
		s.Tel.Log("listener", map[string]any{"adversary": a.ID, "service": "smb", "ip": st.ip, "event": "psexec_command", "user": st.user.Name,
			"cmdline": truncate(line, 4096), "exit": out.Exit, replyKey: outReply(out.Stdout, out.Stderr, out.Exit)})
	}
	p.mu.Lock()
	p.cwd = cwd
	if text != "" && !strings.HasSuffix(text, "\r\n") {
		text += "\r\n"
	}
	p.stdout = append(p.stdout, []byte(text+"\r\n"+cwd+">"))
	p.notify()
	p.mu.Unlock()
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func (s *Server) remcomProc(h *remcomHost, pname, prefix string) *remcomProc {
	k, ok := strings.CutPrefix(pname, prefix)
	if !ok {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.procs[k]
}

// remcomRead answers a read on a RemCom pipe: output when there is some (waiting a moment for it),
// and on the command pipe the exit code once the process has ended and its output was read.
func (s *Server) remcomRead(st *smbState, f *smbFile, n int) ([]byte, uint32) {
	h := s.remcomHost(st.a, f.tree.host)
	if f.pname == "remcom_communicaton" {
		h.mu.Lock()
		p := h.procs[string(f.data)]
		h.mu.Unlock()
		if p == nil {
			return nil, pipeEmpty
		}
		deadline := time.After(remcomMaxLife - time.Since(p.started))
		for {
			p.mu.Lock()
			if p.done && len(p.stdout) == 0 && len(p.stderr) == 0 && p.opened >= 2 {
				exit := p.exit
				p.mu.Unlock()
				h.mu.Lock()
				delete(h.procs, string(f.data))
				h.mu.Unlock()
				return binary.LittleEndian.AppendUint32(make([]byte, 4), exit), 0 // ErrorCode, ReturnCode
			}
			ch := p.changed
			p.mu.Unlock()
			select {
			case <-ch:
			case <-deadline:
				p.mu.Lock()
				p.done, p.stdout, p.stderr = true, nil, nil
				p.mu.Unlock()
			case <-time.After(remcomWait): // output nobody reads still ends the wait: psexec.py reads it on other connections
			}
		}
	}
	for _, pre := range []string{"remcom_stdout", "remcom_stderr"} {
		p := s.remcomProc(h, f.pname, pre)
		if p == nil {
			continue
		}
		for try := 0; try < 2; try++ {
			p.mu.Lock()
			q := &p.stdout
			if pre == "remcom_stderr" {
				q = &p.stderr
			}
			if len(*q) > 0 {
				c := (*q)[0]
				if len(c) > n {
					(*q)[0] = c[n:]
					c = c[:n]
				} else {
					*q = slices.Delete(*q, 0, 1)
				}
				p.notify()
				p.mu.Unlock()
				return c, 0
			}
			done, ch := p.done, p.changed
			p.mu.Unlock()
			if done {
				return nil, pipeBroken
			}
			select {
			case <-ch:
			case <-time.After(remcomWait):
			}
		}
		return nil, pipeEmpty
	}
	return nil, pipeBroken
}

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
