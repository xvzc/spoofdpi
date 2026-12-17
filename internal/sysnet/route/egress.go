package route

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif/ifinfo"
)

// ipv6EgressProbe is probeDstV6 as a UDP address. Connecting a UDP socket
// to it sends no packet.
var ipv6EgressProbe = &net.UDPAddr{IP: probeDstV6.AsSlice(), Port: 53}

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

// linkInfoOf reads the OS's link kinds. Tests replace it.
var linkInfoOf = ifinfo.Lookup

// egressOf returns the egress of the kernel's route p. A route through a
// loopback link is an error that wraps ErrNoIPv4 or ErrNoIPv6: it never
// leaves the host. A link that cannot be read counts as not loopback.
func egressOf(p *Path) (*Egress, error) {
	info, err := linkInfoOf(p.Iface.Index)
	if err == nil && info.Kind == ifinfo.Loopback {
		return nil, fmt.Errorf(
			"route to %s goes through loopback %s: %w",
			p.Dst, describeLink(info), noRouteError(p.Family),
		)
	}
	return p.Egress(), nil
}

// DiscoverEgress discovers the egress of fam: the kernel's route to the
// internet.
func DiscoverEgress(fam netutil.Family) (*Egress, error) {
	path, err := Lookup(probeDst(fam))
	if err != nil {
		return nil, fmt.Errorf("discover egress: %w", err)
	}
	return egressOf(path)
}

// noRouteError returns the sentinel for a missing route of fam.
func noRouteError(fam netutil.Family) error {
	if fam == netutil.FamilyV6 {
		return ErrNoIPv6
	}
	return ErrNoIPv4
}

// describeLink returns the name of info with its detail, such as
// "wg0 (kind=wireguard)".
func describeLink(info ifinfo.Interface) string {
	name := info.Name
	if name == "" {
		name = fmt.Sprintf("#%d", info.Index)
	}
	if info.Detail == "" {
		return name
	}
	return name + " (" + info.Detail + ")"
}
