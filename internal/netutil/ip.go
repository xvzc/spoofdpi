package netutil

import (
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
)

// NormalizeAddr returns a in the canonical form used at entry points: an
// IPv4-mapped IPv6 address becomes IPv4, and the zone is kept only on IPv6
// link-local unicast addresses, where it is meaningful. The zero Addr stays
// zero.
func NormalizeAddr(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if !ipv6.NeedsZone(a) {
		a = a.WithZone("")
	}

	return a
}

// IsLinkScoped reports whether ip is a link-local unicast or a multicast
// address, of either family. Such an address is on the local link, or is
// reached without a router in between.
func IsLinkScoped(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsMulticast()
}
