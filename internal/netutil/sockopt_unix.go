//go:build unix

package netutil

import "syscall"

// setsockoptTTL sets the IPv4 TTL, or the IPv6 hop limit when isIPv4 is
// false, of the socket fd.
func setsockoptTTL(fd uintptr, isIPv4 bool, ttl int) error {
	if isIPv4 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	}
	return syscall.SetsockoptInt(
		int(fd),
		syscall.IPPROTO_IPV6,
		syscall.IPV6_UNICAST_HOPS,
		ttl,
	)
}

// getsockoptTTL returns the IPv4 TTL, or the IPv6 hop limit when isIPv4
// is false, of the socket fd.
func getsockoptTTL(fd uintptr, isIPv4 bool) (int, error) {
	if isIPv4 {
		return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
	}
	return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS)
}

// getsockoptMSS returns the maximum segment size of the TCP socket fd.
func getsockoptMSS(fd uintptr) (int, error) {
	return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG)
}

// enableUDPConnReset does nothing: unix systems report an ICMP port
// unreachable to a connected UDP socket by default.
func enableUDPConnReset(_ uintptr) error {
	return nil
}
