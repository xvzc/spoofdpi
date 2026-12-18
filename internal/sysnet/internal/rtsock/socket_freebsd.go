package rtsock

import "golang.org/x/sys/unix"

// socket opens a routing socket of addressFamily with SOCK_CLOEXEC.
func socket(addressFamily int) (int, error) {
	return unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW|unix.SOCK_CLOEXEC, addressFamily)
}
