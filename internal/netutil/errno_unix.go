//go:build unix

package netutil

import (
	"errors"
	"syscall"
)

// IsErrno reports whether err is, or wraps, the socket error target, such
// as syscall.ECONNRESET.
func IsErrno(err error, target syscall.Errno) bool {
	return errors.Is(err, target)
}

// SocketErrno returns the first errno that err is or wraps.
func SocketErrno(err error) (syscall.Errno, bool) {
	var errno syscall.Errno
	ok := errors.As(err, &errno)
	return errno, ok
}

// IsPortUnreachable reports whether err is, or wraps, the error a connected
// UDP socket fails with after an ICMP port unreachable came back for a
// datagram it sent.
func IsPortUnreachable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
