package netutil

import "golang.org/x/sys/windows"

// setsockoptTTL sets the IPv4 TTL, or the IPv6 hop limit when isIPv4 is
// false, of the socket fd.
func setsockoptTTL(fd uintptr, isIPv4 bool, ttl int) error {
	h := windows.Handle(fd)
	if isIPv4 {
		return windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL, ttl)
	}
	return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
}

// getsockoptTTL returns the IPv4 TTL, or the IPv6 hop limit when isIPv4
// is false, of the socket fd.
func getsockoptTTL(fd uintptr, isIPv4 bool) (int, error) {
	h := windows.Handle(fd)
	if isIPv4 {
		return windows.GetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL)
	}
	return windows.GetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS)
}

// getsockoptMSS returns the maximum segment size of the TCP socket fd.
func getsockoptMSS(fd uintptr) (int, error) {
	return windows.GetsockoptInt(
		windows.Handle(fd),
		windows.IPPROTO_TCP,
		windows.TCP_MAXSEG,
	)
}
