package core

import (
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// SSH command classes (sshTriggers): every command line is ssh.cmd (stage 2, a Unix shell);
// discovery of the host is ssh.discover (stage 3); a check that the host is real is ssh.sandbox
// (stage 3). The class of a line is the last of these it shows.
var (
	// sshDiscoverRE: a read under /proc or /etc. uname, id and hostname come from cmdTechniques
	// (T1082, T1033).
	sshDiscoverRE = regexp.MustCompile(`(^|[\s'"=<>(|;&])/(proc|etc)(/|\b)`)
	// sshSandboxRE: init's binary and the kernel's boot ID, which a checker compares with what a
	// real host gives.
	sshSandboxRE = regexp.MustCompile(`/proc/1/exe\b|\bboot_id\b`)
	// sshCanaryRE: a search of files for a fixed string (grep -r, rgrep, find -exec grep, xargs
	// grep). The string is the next word: canarySearch checks it.
	sshCanaryRE = regexp.MustCompile(`(^|[\s;&|(])(grep\s+(-[a-zA-Z]+\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*|rgrep\s+(-[a-zA-Z]+\s+)*|-exec\s+grep\s+(-[a-zA-Z]+\s+)*|xargs\s+(-[a-zA-Z0-9]+\s+)*grep\s+(-[a-zA-Z]+\s+)*)(-e\s+)?['"]?([^\s'"|;&]+)`)
	// sshCanaryWord is a fixed string a checker plants: 6 to 64 letters, digits, '_' and '-', no
	// pattern characters.
	sshCanaryWord = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)
	// sshRareWord is not a word of a config file: it has a digit and a letter, or an uppercase
	// letter after a lowercase one (localhost, nginx and root are not canaries).
	sshRareWord = regexp.MustCompile(`[0-9].*[A-Za-z]|[A-Za-z].*[0-9]|[a-z][A-Z]`)
)

// sshCmdClass is the class of an SSH command line and the ATT&CK techniques it shows: those of
// cmdTechniques and of each class it shows. An empty line has no class.
func sshCmdClass(line string) (string, []string) {
	if strings.TrimSpace(line) == "" {
		return "", nil
	}
	ids := cmdTechniques(line)
	cls := "ssh.cmd"
	ids = mergeIDs(sshTriggers[cls].attack, ids)
	if sshDiscoverRE.MatchString(line) || slices.Contains(ids, "T1082") || slices.Contains(ids, "T1033") {
		cls = "ssh.discover"
		ids = mergeIDs(ids, sshTriggers[cls].attack)
	}
	if sshSandboxRE.MatchString(line) || canarySearch(line) {
		cls = "ssh.sandbox"
		ids = mergeIDs(ids, sshTriggers[cls].attack)
	}
	slices.Sort(ids)
	return cls, ids
}

// canarySearch is true when line searches files for a fixed, rare string that is not a secret
// word (T1552.001 covers those): a checker looks for the strings a known honeypot plants.
// shortcut: a word's shape, not a list of honeypot strings; a search for any rare literal counts.
func canarySearch(line string) bool {
	for _, m := range sshCanaryRE.FindAllStringSubmatch(line, -1) {
		w := m[len(m)-1]
		if sshCanaryWord.MatchString(w) && sshRareWord.MatchString(w) && !slices.Contains(cmdTechniques("grep -r "+w), "T1552.001") {
			return true
		}
	}
	return false
}

// sshCmdIntel records the techniques an SSH command line shows (attack events) and answers its
// class and the stage it reaches: 2 for a command, 3 for discovery or a sandbox check.
func (s *Server) sshCmdIntel(a *Adversary, line string) (string, int) {
	cls, ids := sshCmdClass(line)
	if cls == "" {
		return "", 0
	}
	s.attackShown(a, "core", cls, "ssh", ids)
	return cls, sshTriggers[cls].stage
}

// A honeypot check: a client that logged on comes back from the same address within
// honeypotWindow and tries a logon a real host refuses, to see if this host takes anything.
const (
	honeypotWindow = 60 * time.Second
	// sshOKMax bounds the addresses kept: past it the entries older than honeypotWindow go, and if
	// none is, all go (a flood of logons only loses the flag).
	sshOKMax = 4096
)

// sshOKs are the times of the last ok SSH logon per address.
type sshOKs struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func (o *sshOKs) put(ip string, at time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]time.Time{}
	}
	if len(o.m) >= sshOKMax {
		for k, t := range o.m {
			if at.Sub(t) > honeypotWindow {
				delete(o.m, k)
			}
		}
		if len(o.m) >= sshOKMax {
			clear(o.m)
		}
	}
	o.m[ip] = at
}

// recent is true when ip logged on within honeypotWindow before at.
func (o *sshOKs) recent(ip string, at time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	t, ok := o.m[ip]
	return ok && at.Sub(t) <= honeypotWindow
}

// sshHKUser is a checker's made-up account: "hk" and 10 lowercase letters or digits.
var sshHKUser = regexp.MustCompile(`^hk[a-z0-9]{10}$`)

// randomPassword is a password a checker makes up: 10 to 64 ASCII letters and digits with an
// uppercase letter, a lowercase letter and a digit, and not a common password.
// shortcut: a shape, not an entropy test; a real user's strong password has the same shape.
func randomPassword(pw string) bool {
	if len(pw) < 10 || len(pw) > 64 || commonPassword(pw) {
		return false
	}
	var up, lo, dig bool
	for _, r := range pw {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			dig = true
		default:
			return false
		}
	}
	return up && lo && dig
}

// honeypotCheck records an ok logon from ip, or for a refused one tells whether it is a honeypot
// check: ip logged on within honeypotWindow, and the try has a made-up password or account.
func (s *Server) honeypotCheck(ip, user, pw string, ok bool) bool {
	o, now := &s.root().sshOK, time.Now()
	if ok {
		o.put(ip, now)
		return false
	}
	return o.recent(ip, now) && (sshHKUser.MatchString(user) || randomPassword(pw))
}
