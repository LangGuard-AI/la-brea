package shell

import "time"

// Internals the external tests check.

func (h *Host) Sessions(user string, now time.Time) [][2]time.Time { return h.sessions(user, now, 120) }

func (h *Host) Mtime(p string) time.Time { return h.mtime(p) }
