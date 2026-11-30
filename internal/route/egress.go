package route

import (
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
)

// ipv6EgressProbe is a global IPv6 address the kernel is asked to route
// to. Connecting a UDP socket to it sends no packet.
var ipv6EgressProbe = &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}

// IPv6Egress reports whether the host has an IPv6 route to the internet:
// whether the kernel picks a source address for a global destination that
// ipv6.IsEgressSource accepts, a unique local one included. It sends no
// packet.
func IPv6Egress() bool {
	conn, err := net.DialUDP("udp6", nil, ipv6EgressProbe)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	src, ok := netip.AddrFromSlice(conn.LocalAddr().(*net.UDPAddr).IP)
	return ok && ipv6.IsEgressSource(src)
}
