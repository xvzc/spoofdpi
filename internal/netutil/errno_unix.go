//go:build unix

package netutil

import (
	"errors"
	"syscall"
)

func isErrno(err error, target syscall.Errno) bool {
	return errors.Is(err, target)
}

func socketErrno(err error) (syscall.Errno, bool) {
	var errno syscall.Errno
	ok := errors.As(err, &errno)
	return errno, ok
}

func isPortUnreachable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
