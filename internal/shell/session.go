package shell

import (
	"fmt"
	"strings"
	"time"
)

// An ssh login on a terminal: what utmp, wtmp, auth.log and the process table show of it.

// Login is an ssh login the session itself made on a host's terminal before the live one. Out is 0
// while it is open.
type Login struct {
	User string `json:"user"`
	From string `json:"from"`
	Port int    `json:"port"`
	In   int64  `json:"in"`
	Out  int64  `json:"out,omitempty"`
}

// loginUser is the account the terminal logged in as; User is who the line runs as (root in sudo).
func (h *Host) loginUser() string {
	if h.live != nil && h.live.User != "" {
		return h.live.User
	}
	return h.User
}

// login is the live session's sshd pid and logind session number, and its shell's pid.
func (h *Host) login() (sshd, sess, bash int) {
	t := time.Unix(h.live.Since, 0).UTC()
	for d := h.bootTime().Truncate(24 * time.Hour); !d.After(t); d = d.Add(24 * time.Hour) {
		h.logins(d, t, func(_ time.Time, _, _ string, _, _, n int, in bool) { sess = max(sess, n) })
	}
	sshd = h.pidAt(t)
	return sshd, sess + 1, sshd + 60 + h.loginGap() // the user manager's units start in the gap
}

func (h *Host) loginGap() int { return int(h.mixed(fmt.Sprint("login", h.live.Since)) % 40) }

// sessProcs are the login's processes as ps lists them: sshd's privileged and user halves, the
// user manager, and the login shell on pts/0.
func (h *Host) sessProcs() []Proc {
	if h.live == nil {
		return nil
	}
	sshd, _, bash := h.login()
	u, listener := h.loginUser(), 1
	for _, p := range h.Procs {
		if strings.HasPrefix(p.Cmd, "sshd: /usr/sbin/sshd") {
			listener = p.PID
		}
	}
	return []Proc{{sshd, listener, "root", "sshd: " + u + " [priv]"}, {sshd + 3, 1, u, "/lib/systemd/systemd --user"},
		{sshd + 4, sshd + 3, u, "(sd-pam)"}, {bash - 1, sshd, u, "sshd: " + u + "@pts/0"}, {bash, bash - 1, u, "-bash"}}
}

// users is how many sessions utmp holds: the live login, if any.
func (h *Host) users() string {
	if h.live == nil {
		return " 0 users"
	}
	return " 1 user"
}

// utmpRow is the live login as w (procps-ng 3.3.17) prints it, running what.
func (h *Host) utmpRow(what string) string {
	if h.live == nil {
		return ""
	}
	in := time.Unix(h.live.Since, 0).UTC()
	return fmt.Sprintf("%-9.8s%-9.8s%-16.16s %s    0.00s  0.%02ds  0.00s %s\n", h.loginUser(), "pts/0", h.live.From, in.Format("15:04"),
		2+h.mixed(fmt.Sprint("jcpu", h.live.Since))%6, what)
}

// liveLog adds the live login to auth.log (sshd, PAM, logind) or syslog (the user manager), as the
// admins' logins are written.
func (h *Host) liveLog(auth bool, logind int, add func(time.Time, string, int, string)) {
	if h.live == nil {
		return
	}
	t := time.Unix(h.live.Since, 0).UTC()
	sshd, sess, _ := h.login()
	uid := 0
	if u := h.user(h.loginUser()); u != nil {
		uid = u.UID
	}
	if auth {
		add(t, "sshd", sshd, fmt.Sprintf("Accepted password for %s from %s port %d ssh2", h.loginUser(), h.live.From, h.live.Port))
		add(t, "sshd", sshd, fmt.Sprintf("pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)", h.loginUser(), uid))
		add(t, "systemd-logind", logind, fmt.Sprintf("New session %d of user %s.", sess, h.loginUser()))
		add(t, "systemd", sshd+3, fmt.Sprintf("pam_unix(systemd-user:session): session opened for user %s(uid=%d) by (uid=0)", h.loginUser(), uid))
		return
	}
	userManager(add, t, sshd+3, uid, sess, h.loginUser(), true)
}

// userManager is systemd 249's syslog for a user's first session starting (start) or last ending.
func userManager(add func(time.Time, string, int, string), t time.Time, pid, uid, sess int, user string, start bool) {
	s := fmt.Sprint
	sockets := []string{"GnuPG network certificate management daemon", "GnuPG cryptographic agent and passphrase cache (access for web browsers)",
		"GnuPG cryptographic agent and passphrase cache (restricted)", "GnuPG cryptographic agent (ssh-agent emulation)",
		"GnuPG cryptographic agent and passphrase cache", "debconf communication socket", "REST API socket for snapd user session agent"}
	if start {
		add(t, "systemd", 1, s("Created slice User Slice of UID ", uid, "."))
		add(t, "systemd", 1, s("Starting User Runtime Directory /run/user/", uid, "..."))
		add(t, "systemd", 1, s("Finished User Runtime Directory /run/user/", uid, "."))
		add(t, "systemd", 1, s("Starting User Manager for UID ", uid, "..."))
		for _, m := range []string{"Queued start job for default target Main User Target.", "Created slice User Application Slice.",
			"Reached target Paths.", "Reached target Timers.", "Starting D-Bus User Message Bus Socket..."} {
			add(t, "systemd", pid, m)
		}
		for _, k := range sockets {
			add(t, "systemd", pid, "Listening on "+k+".")
		}
		for _, m := range []string{"Listening on D-Bus User Message Bus Socket.", "Reached target Sockets.", "Reached target Basic System.",
			"Reached target Main User Target.", s("Startup finished in ", 61+uid*7%90, "ms.")} {
			add(t, "systemd", pid, m)
		}
		add(t, "systemd", 1, s("Started User Manager for UID ", uid, "."))
		add(t, "systemd", 1, s("Started Session ", sess, " of User ", user, "."))
		return
	}
	add(t, "systemd", 1, s("session-", sess, ".scope: Deactivated successfully."))
	t = t.Add(10 * time.Second) // UserStopDelaySec
	add(t, "systemd", 1, s("Stopping User Manager for UID ", uid, "..."))
	for _, m := range []string{"Activating special unit Exit the Session...", "Stopped target Main User Target.", "Stopped target Basic System.",
		"Stopped target Paths.", "Stopped target Sockets.", "Stopped target Timers.", "Closed D-Bus User Message Bus Socket."} {
		add(t, "systemd", pid, m)
	}
	for _, k := range sockets {
		add(t, "systemd", pid, "Closed "+k+".")
	}
	for _, m := range []string{"Removed slice User Application Slice.", "Reached target Shutdown.", "Finished Exit the Session.", "Reached target Exit the Session."} {
		add(t, "systemd", pid, m)
	}
	for _, m := range []string{s("user@", uid, ".service: Deactivated successfully."), s("Stopped User Manager for UID ", uid, "."),
		s("Stopping User Runtime Directory /run/user/", uid, "..."), s("run-user-", uid, ".mount: Deactivated successfully."),
		s("user-runtime-dir@", uid, ".service: Deactivated successfully."), s("Stopped User Runtime Directory /run/user/", uid, "."),
		s("Removed slice User Slice of UID ", uid, ".")} {
		add(t, "systemd", 1, m)
	}
}
