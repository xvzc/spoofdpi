package testutil

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// IPv4TTL returns the IPv4 TTL set on the socket of conn.
func IPv4TTL(conn syscall.Conn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var ttl int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		ttl, sockErr = windows.GetsockoptInt(
			windows.Handle(fd),
			windows.IPPROTO_IP,
			windows.IP_TTL,
		)
	}); err != nil {
		return 0, err
	}
	return ttl, sockErr
}
