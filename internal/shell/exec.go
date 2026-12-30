package shell

import (
	"cmp"
	"maps"
	"time"
)

// Session is what an interactive login shell keeps between lines: where it is, its variables,
// functions and aliases (nil Aliases: ~/.bashrc's, as at login).
// Background jobs are not kept: there are none, as `&` runs a command in place.
type Session struct {
	Cwd     string            `json:"cwd"`
	Env     map[string]string `json:"env,omitempty"`
	Last    int               `json:"last,omitempty"` // the previous line's exit status, for $?
	Funcs   map[string]string `json:"funcs,omitempty"`
	Aliases map[string]string `json:"aliases"`
	PID     int               `json:"pid,omitempty"`     // the login shell's pid, from the host's pid clock at login
	Forks   int               `json:"forks,omitempty"`   // processes the session's lines have started, which the pid clock counts
	LastBg  int               `json:"last_bg,omitempty"` // the last background job's pid, for $!
	// An ssh login on a terminal: the client's address and port and when it logged in, for w, last and auth.log.
	From  string `json:"from,omitempty"`
	Port  int    `json:"port,omitempty"`
	Since int64  `json:"since,omitempty"`
}

// bashrcAliases are what Ubuntu's stock ~/.bashrc defines.
var bashrcAliases = map[string]string{
	"alert": `notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e 's/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//')"`,
	"egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto", "grep": "grep --color=auto",
	"l": "ls -CF", "la": "ls -A", "ll": "ls -alF", "ls": "ls --color=auto",
}

// ExecRequest is one line typed into an interactive shell on Host, as Host.User.
type ExecRequest struct {
	Host *Host    `json:"host"`
	Line string   `json:"line"`
	Sess *Session `json:"session,omitempty"` // nil: the first line of a login, from the user's home
	Name string   `json:"name,omitempty"`    // the shell: bash unless set (sh, as a container's exec runs)
	// Command: ssh's command (ssh host 'cmd'), which bash runs non-interactive: it expands no aliases,
	// and Ubuntu's ~/.bashrc returns before it defines any.
	Command bool `json:"command,omitempty"`
	// Stdin is the line's input: what was typed at a terminal for the prompts of passwd.
	Stdin string `json:"stdin,omitempty"`
}

// ExecResult is the line's output, the files it wrote, and the shell's state after it.
type ExecResult struct {
	Out
	Files map[string]Change `json:"files,omitempty"`
	Sess  Session           `json:"session"`
}

// Exec runs a line as bash does at an ssh login's prompt, or for ssh's command (a fresh session).
func Exec(r ExecRequest) ExecResult {
	h := r.Host
	s := newSh(h)
	s.name, s.login = cmp.Or(r.Name, "bash"), r.Name == "" // a container exec's shell is no login
	s.aliases = map[string]string{}                        // an interactive sh's start empty: it reads no ~/.bashrc
	if s.name == "bash" && !r.Command {
		s.aliases = maps.Clone(bashrcAliases)
	}
	if r.Sess != nil {
		s.cwd, s.last, s.funcs = r.Sess.Cwd, r.Sess.Last, maps.Clone(r.Sess.Funcs)
		for k, v := range r.Sess.Env {
			s.env[k] = v
		}
		if r.Sess.Aliases != nil {
			s.aliases = maps.Clone(r.Sess.Aliases)
		}
		s.sessPID, s.lastBg = r.Sess.PID, r.Sess.LastBg
		if r.Sess.From != "" {
			h.live = r.Sess
		}
	}
	if s.sessPID == 0 {
		s.sessPID = h.pidAt(time.Now())
		if h.live != nil {
			_, _, s.sessPID = h.login()
		}
	}
	s.env["SHELL"], s.env["PWD"] = "/bin/bash", s.cwd
	s.tty = [2]bool{h.live != nil, h.live != nil}
	o, e, code := s.script(r.Line, r.Stdin)
	s.out.Stdout, s.out.Stderr, s.out.Exit, s.out.Missing = o, e, code, h.missing
	sess := Session{Cwd: s.cwd, Env: s.env, Last: code, Funcs: s.funcs, Aliases: s.aliases, PID: s.sessPID, Forks: s.forks, LastBg: s.lastBg}
	if r.Sess != nil {
		sess.Forks += r.Sess.Forks
	}
	if h.live != nil {
		sess.From, sess.Port, sess.Since = h.live.From, h.live.Port, h.live.Since
	}
	return ExecResult{Out: *s.out, Files: h.Changes, Sess: sess}
}
