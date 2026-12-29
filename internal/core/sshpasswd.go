package core

import (
	"bufio"
	"strings"

	"golang.org/x/crypto/ssh"

	"labrea/internal/shell"
)

// sshGone is the code sshPasswd gives when the session must end: the core's hold refused the
// adversary, as when sshRun fails. shellLoop then ends with 255.
const sshGone = -1

// sshPasswd answers "passwd" or "passwd USER" typed at a terminal: it asks for the passwords as
// passwd does (shell.PasswdTalk), each prompt after the core's delay, then runs the line in the
// engine with what was typed as its input, which sets the password and reports it (cred_set). ok
// is false for anything else (an option, a pipe, no terminal, passwd an alias or function), which
// the engine answers as it is. The code is sshGone when the session must end.
func (s *Server) sshPasswd(ch ssh.Channel, in *bufio.Reader, a *Adversary, host, user string, sess *shell.Session, cmd string, pty bool) (int, bool) {
	f := strings.Fields(cmd)
	if !pty || len(f) == 0 || len(f) > 2 || f[0] != "passwd" || strings.ContainsAny(cmd, "|<>;&`$(){}'\"\\*?[#~=") ||
		len(f) == 2 && strings.HasPrefix(f[1], "-") {
		return 0, false
	}
	if _, ok := sess.Funcs["passwd"]; ok {
		return 0, false
	}
	if _, ok := sess.Aliases["passwd"]; ok {
		return 0, false
	}
	v := s.hostView(a, host)
	if v == nil {
		return 0, false
	}
	v.User = user
	name := user
	if len(f) == 2 {
		name = f[1]
	}
	var lines []string
	shownOut, shownErr := "", ""
	for {
		o, e, _, _, more := shell.PasswdTalk(v, name, lines, false)
		if !more {
			break
		}
		if !s.pause(a) { // a reply: the core's delay first
			return sshGone, true
		}
		ch.Write([]byte(ttyOut(unshown(o, shownOut), pty) + ttyOut(unshown(e, shownErr), pty)))
		shownOut, shownErr = o, e
		l, code, ok := sshReadLine(ch, in, pty, false)
		if !ok {
			return 1, true
		}
		if code == 130 { // ^C ends passwd
			return 130, true
		}
		if code == 4 { // ^D: the end of its input
			break
		}
		lines = append(lines, l)
	}
	stdin := ""
	if len(lines) > 0 {
		stdin = strings.Join(lines, "\n") + "\n"
	}
	res, ok := s.sshRunIn(a, host, user, sess, cmd, stdin)
	if !ok {
		return sshGone, true
	}
	ch.Write([]byte(ttyOut(unshown(res.Stdout, shownOut), pty) + ttyOut(unshown(res.Stderr, shownErr), pty)))
	*sess = res.Sess
	return res.Exit, true
}

// unshown is out without shown, the start of it the terminal has shown already.
func unshown(out, shown string) string {
	if strings.HasPrefix(out, shown) {
		return out[len(shown):]
	}
	return out
}
