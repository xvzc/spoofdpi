//go:build unix

package testutil

import "syscall"

// IPv4TTL returns the IPv4 TTL set on the socket of conn.
func IPv4TTL(conn syscall.Conn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var ttl int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		ttl, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
	}); err != nil {
		return 0, err
	}
	return ttl, sockErr
}
