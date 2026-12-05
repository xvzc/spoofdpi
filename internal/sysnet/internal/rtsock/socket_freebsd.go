package rtsock

import "golang.org/x/sys/unix"

// Socket opens a routing socket of addressFamily, closed on exec.
func Socket(addressFamily int) (int, error) {
	return unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW|unix.SOCK_CLOEXEC, addressFamily)
}
