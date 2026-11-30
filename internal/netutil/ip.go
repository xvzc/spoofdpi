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

// AddrsFromIPs returns ips as unmapped netip.Addr values, in the same order.
// Entries that are not valid IP addresses are skipped.
//
// Transitional: it exists only while callers still hold net.IP values and is
// deleted once they use netip.Addr.
func AddrsFromIPs(ips []net.IP) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, a.Unmap())
		}
	}

	return addrs
}

// ZoneOf returns the zone of the first zoned address in addrs, or "" if none
// has one.
//
// Transitional: it exists only while callers carry the zone apart from the
// addresses and is deleted once they use zoned netip.Addr values.
func ZoneOf(addrs []netip.Addr) string {
	for _, a := range addrs {
		if z := a.Zone(); z != "" {
			return z
		}
	}

	return ""
}
