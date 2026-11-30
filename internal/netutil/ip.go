package netutil

import (
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
)

// IPsFromAddrs returns addrs as net.IP values, in the same order.
func IPsFromAddrs(addrs []netip.Addr) []net.IP {
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.AsSlice()
	}

	return ips
}

// NeedsZone reports whether ip is an IPv6 link-local unicast address, which
// is reachable only through the interface that a zone names. See
// ipv6.NeedsZone.
func NeedsZone(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return ok && ipv6.NeedsZone(a)
}
