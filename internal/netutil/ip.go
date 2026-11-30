package netutil

import (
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
