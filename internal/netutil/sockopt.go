package netutil

import (
	"errors"
	"fmt"
	"math"
	"net"
	"syscall"
)

// SetTTL configures the TTL or Hop Limit depending on the IP version.
// The isIPv4 parameter is determined by examining the remote address of the connection.
func SetTTL(conn net.Conn, isIPv4 bool, ttl uint8) error {
	rawConn, actualIPv4, err := ttlSocket(conn, isIPv4)
	if err != nil {
		return err
	}
	return SetRawConnTTL(rawConn, actualIPv4, int(ttl))
}

// TTL returns the TTL or Hop Limit that the socket of conn sends with,
// read from the option that SetTTL would set for the same isIPv4. It is
// -1 when the socket uses the OS default without saying which, as darwin
// and FreeBSD report the hop limit of an IPv6 socket that never set it.
// RestoreTTL sets the socket back to it.
func TTL(conn net.Conn, isIPv4 bool) (int, error) {
	rawConn, actualIPv4, err := ttlSocket(conn, isIPv4)
	if err != nil {
		return 0, err
	}
	ttl, err := RawConnTTL(rawConn, actualIPv4)
	if err != nil {
		return 0, err
	}
	if ttl != -1 && (ttl < 1 || ttl > math.MaxUint8) {
		return 0, fmt.Errorf("socket TTL %d is out of range", ttl)
	}
	return ttl, nil
}

// RestoreTTL sets the TTL or Hop Limit of the socket of conn back to ttl,
// a value that TTL returned for the same isIPv4, -1 included.
func RestoreTTL(conn net.Conn, isIPv4 bool, ttl int) error {
	rawConn, actualIPv4, err := ttlSocket(conn, isIPv4)
	if err != nil {
		return err
	}
	return SetRawConnTTL(rawConn, actualIPv4, ttl)
}

// ttlSocket returns the socket of conn and whether its TTL is the IPv4
// one, for SetTTL, TTL and RestoreTTL.
func ttlSocket(conn net.Conn, isIPv4 bool) (syscall.RawConn, bool, error) {
	sysConn, ok := conn.(syscall.Conn)
	if !ok {
		return nil, false, errors.New("failed to cast to syscall.Conn")
	}

	rawConn, err := sysConn.SyscallConn()
	if err != nil {
		return nil, false, err
	}

	// Re-check IP version using remote address to handle IPv4-mapped IPv6 addresses
	// On Linux, when using dual-stack sockets, the local address might be IPv6
	// but the actual connection could be IPv4-mapped (::ffff:x.x.x.x)
	actualIPv4 := isIPv4
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		// If the IP is IPv4 or IPv4-mapped IPv6, we should use IPv4 options
		if ip4 := tcpAddr.IP.To4(); ip4 != nil {
			actualIPv4 = true
		}
	}

	return rawConn, actualIPv4, nil
}

// SetRawConnTTL sets the IPv4 TTL, or the IPv6 hop limit when isIPv4 is
// false, of the packets the socket of c sends from now on.
func SetRawConnTTL(c syscall.RawConn, isIPv4 bool, ttl int) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = setsockoptTTL(fd, isIPv4, ttl)
	})
	if err != nil {
		return err
	}
	return sockErr
}

// RawConnTTL returns the IPv4 TTL, or the IPv6 hop limit when isIPv4 is
// false, of the packets the socket of c sends: the value SetRawConnTTL
// set, or else the OS default. For an IPv6 socket that never set it,
// darwin and FreeBSD return -1, which stands for the OS default.
func RawConnTTL(c syscall.RawConn, isIPv4 bool) (int, error) {
	var ttl int
	var sockErr error
	err := c.Control(func(fd uintptr) {
		ttl, sockErr = getsockoptTTL(fd, isIPv4)
	})
	if err != nil {
		return 0, err
	}
	return ttl, sockErr
}

// MSS returns the maximum segment size the kernel uses for conn: the
// largest TCP payload it puts in one packet.
func MSS(conn net.Conn) (int, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, errors.New("failed to cast to TCPConn")
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return 0, err
	}

	var mss int
	var sysErr error
	err = rawConn.Control(func(fd uintptr) {
		mss, sysErr = getsockoptMSS(fd)
	})
	if err != nil {
		return 0, err
	}

	return mss, sysErr
}
