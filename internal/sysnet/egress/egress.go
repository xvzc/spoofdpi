// Package egress finds where the host's traffic to the internet leaves: the
// egress of each address family, the interface of the internet, and on
// darwin and FreeBSD the physical interface of the IPv4 default route. It
// asks the route package for the kernel's routes, and ifinfo.Lookup for the
// kind of an interface's link.
//
// Its files are grouped by role:
//   - egress.go: the Egress type, the egress of each family (Discover,
//     HasIPv6), InternetInterface, and the probe destinations that stand
//     for the internet (ProbeDst).
//   - primary_bsd.go: the physical interface of the IPv4 default route on
//     darwin and FreeBSD (PrimaryInterface).
package egress

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/ipv6"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif/ifinfo"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// Probe destinations stand for "the internet" in route lookups. A lookup
// sends no packet to them. The IPv4 one is a documentation address (RFC
// 5737). The IPv6 one is a global address, Google Public DNS, because
// the documentation range 2001:db8::/32 may be blackholed.
var (
	probeDstV4 = netip.MustParseAddr("192.0.2.1")
	probeDstV6 = netip.MustParseAddr("2001:4860:4860::8888")
)

// ProbeDst returns the probe destination of fam, which stands for "the
// internet" in route lookups.
func ProbeDst(fam netutil.Family) netip.Addr {
	if fam == netutil.FamilyV6 {
		return probeDstV6
	}
	return probeDstV4
}

// Egress is the egress of one address family: the interface traffic leaves
// through and its gateway, which is nil for an interface route.
type Egress struct {
	Family netutil.Family
	Iface  net.Interface
	// LocalIP is the address of Iface on the route, or nil when it is not
	// known.
	LocalIP net.IP
	// Gateway is nil for an interface route, which has no gateway.
	Gateway net.IP
	// Zone is the zone of Gateway, Iface's name, when Gateway is an IPv6
	// link-local address, and empty otherwise.
	Zone string
}

// GatewayString returns the gateway address with its zone, if any, such
// as "192.168.1.1" or "fe80::1%en0".
func (r *Egress) GatewayString() string {
	if r.Zone == "" {
		return r.Gateway.String()
	}
	return r.Gateway.String() + "%" + r.Zone
}

// lookupRoute asks the kernel for its route to a destination, as
// route.Lookup does. Tests replace it.
var lookupRoute = route.Lookup

// addrsOf lists the addresses of iface. Tests replace it.
var addrsOf = func(iface *net.Interface) ([]net.Addr, error) {
	return iface.Addrs()
}

// linkInfoOf reads the OS's link kinds. Tests replace it.
var linkInfoOf = ifinfo.Lookup

// InternetInterface discovers the interface the kernel routes the internet
// through and its local IPv4 address. It does not require a gateway. Its
// error wraps route.ErrNoIPv4 when there is no route.
func InternetInterface() (*net.Interface, net.IP, error) {
	path, err := lookupRoute(ProbeDst(netutil.FamilyV4))
	if err != nil {
		return nil, nil, fmt.Errorf("discover interface: %w", err)
	}

	localIP, err := localIPFor(path)
	if err != nil {
		return nil, nil, err
	}

	return &path.Iface, localIP, nil
}

// localIPFor returns the IPv4 address of the output interface of path: the
// route's own source address when the kernel reported one, and otherwise
// the first IPv4 address of the interface.
func localIPFor(p *route.Path) (net.IP, error) {
	if p.Src.Is4() {
		return net.IP(p.Src.AsSlice()), nil
	}

	addrs, err := addrsOf(&p.Iface)
	if err != nil {
		return nil, fmt.Errorf("interface %s addresses: %w", p.Iface.Name, err)
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			return ipnet.IP.To4(), nil
		}
	}
	return nil, fmt.Errorf("interface %s has no IPv4 address", p.Iface.Name)
}

// ipv6EgressProbe is probeDstV6 as a UDP address. Connecting a UDP socket
// to it sends no packet.
var ipv6EgressProbe = &net.UDPAddr{IP: probeDstV6.AsSlice(), Port: 53}

// HasIPv6 reports whether the host has an IPv6 route to the internet:
// whether the kernel picks a source address for a global destination that
// ipv6.IsEgressSource accepts, a unique local one included. It sends no
// packet.
func HasIPv6() bool {
	conn, err := net.DialUDP("udp6", nil, ipv6EgressProbe)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	src, ok := netip.AddrFromSlice(conn.LocalAddr().(*net.UDPAddr).IP)
	return ok && ipv6.IsEgressSource(src)
}

// egressOf returns the egress of the kernel's route p. A route through a
// loopback link is an error that wraps route.ErrNoIPv4 or route.ErrNoIPv6:
// it never leaves the host. A link that cannot be read counts as not
// loopback.
func egressOf(p *route.Path) (*Egress, error) {
	info, err := linkInfoOf(p.Iface.Index)
	if err == nil && info.Kind == ifinfo.Loopback {
		return nil, fmt.Errorf(
			"route to %s goes through loopback %s: %w",
			p.Dst, describeLink(info), errNoRoute(p.Family),
		)
	}
	return fromPath(p), nil
}

// Discover discovers the egress of fam: the kernel's route to the
// internet. Its error wraps route.ErrNoIPv4 or route.ErrNoIPv6 when fam
// has no route, or only one through loopback.
func Discover(fam netutil.Family) (*Egress, error) {
	path, err := lookupRoute(ProbeDst(fam))
	if err != nil {
		return nil, fmt.Errorf("discover egress: %w", err)
	}
	return egressOf(path)
}

// fromPath returns p as an Egress. Its Gateway is nil for an interface
// route, and its LocalIP is nil when p.Src is unknown.
func fromPath(p *route.Path) *Egress {
	r := &Egress{Family: p.Family, Iface: p.Iface, Zone: p.Zone}
	if p.Gateway.IsValid() {
		r.Gateway = net.IP(p.Gateway.AsSlice())
	}
	if p.Src.IsValid() {
		r.LocalIP = net.IP(p.Src.AsSlice())
	}
	return r
}

// errNoRoute returns the route package's sentinel for a missing route of
// fam.
func errNoRoute(fam netutil.Family) error {
	if fam == netutil.FamilyV6 {
		return route.ErrNoIPv6
	}
	return route.ErrNoIPv4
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
