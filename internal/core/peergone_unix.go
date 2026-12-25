//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package core

import "syscall"

// peerGone reports whether the client of c already hung up: an end of stream or a reset waits in the
// socket and no byte before it. It peeks, so the bytes stay for the reader. A socket it cannot read
// is not gone.
// shortcut: a client that only half-closed its side (shutdown SHUT_WR) can still read and counts as
// gone; scanners close the whole connection.
func peerGone(c syscall.Conn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	gone := false
	var b [1]byte
	rc.Read(func(fd uintptr) bool {
		n, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK) // Go's sockets do not block: EAGAIN when nothing waits
		gone = n == 0 && err == nil || err == syscall.ECONNRESET
		return true
	})
	return gone
}
