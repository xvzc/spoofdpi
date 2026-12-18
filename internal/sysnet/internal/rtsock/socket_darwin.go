package rtsock

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// socket opens a routing socket of addressFamily. darwin has no
// SOCK_CLOEXEC, so the fork lock keeps a concurrent fork from inheriting
// the descriptor before it is marked.
func socket(addressFamily int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, addressFamily)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	return fd, nil
}
