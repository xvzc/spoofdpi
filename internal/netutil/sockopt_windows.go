package netutil

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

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

// enableUDPConnReset makes the UDP socket fd report an ICMP port
// unreachable for a datagram it sent, as WSAECONNRESET from a later read or
// write. Go turns that off on every UDP socket it opens, when it connects
// the socket.
func enableUDPConnReset(fd uintptr) error {
	enable := uint32(1)
	var returned uint32
	err := windows.WSAIoctl(
		windows.Handle(fd),
		windows.SIO_UDP_CONNRESET,
		(*byte)(unsafe.Pointer(&enable)),
		uint32(unsafe.Sizeof(enable)),
		nil,
		0,
		&returned,
		nil,
		0,
	)
	return os.NewSyscallError("wsaioctl", err)
}
