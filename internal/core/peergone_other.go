//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package core

import "syscall"

// peerGone cannot peek here: a client is never seen gone before the banner.
func peerGone(syscall.Conn) bool { return false }
