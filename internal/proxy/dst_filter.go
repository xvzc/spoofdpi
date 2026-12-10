package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/config"
)

// ErrNoAvailableAddrs is the error of a destination that has no address of
// the IP families that its connection settings allow.
var ErrNoAvailableAddrs = errors.New(
	"the destination has no address of the allowed IP families",
)

// ValidateRecursiveDestinations returns an error when addrs on port may not
// be dialed by a proxy listening on listenAddr. It refuses an unspecified
// address (0.0.0.0, ::) on any port, as Go dials it as the local host, and
// a loopback or local interface address on the listen port, which is the
// proxy itself. It also returns the error when the local interface
// addresses to compare addrs with cannot be listed.
//
// HTTP and SOCKS5 CONNECT call it first, then FilterByIPFamily, so that
// all the addresses of the host count, including those of the IP families
// that its connection settings leave out.
func ValidateRecursiveDestinations(
	addrs []netip.Addr,
	port int,
	listenAddr *net.TCPAddr,
) error {
	for _, ip := range addrs {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			return fmt.Errorf("unspecified addr detected %v", ip.String())
		}
	}

	if port != listenAddr.Port {
		return nil
	}

	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}

	for _, ip := range addrs {
		ip = ip.Unmap()
		if ip.IsLoopback() {
			return fmt.Errorf("loopback addr detected %v", ip.String())
		}

		for _, addr := range ifAddrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ifaceAddr, ok := netip.AddrFromSlice(ipnet.IP)
			if ok && ifaceAddr.Unmap() == ip.WithZone("") {
				return fmt.Errorf("interface addr detected %v", ipnet.String())
			}
		}
	}

	return nil
}

// FilterByIPFamily returns the addresses of resolved that a connection
// under its connection settings may use: those of the families in its
// ip-families, in the same order (see allowedFamilyAddrs). It returns
// ErrNoAvailableAddrs when no address is left.
//
// HTTP and SOCKS5 CONNECT call ValidateRecursiveDestinations first, then
// this, so that the addresses it drops are validated too.
func (r *HostResolver) FilterByIPFamily(
	resolved ResolvedHost,
) ([]netip.Addr, error) {
	allowed := allowedFamilyAddrs(resolved.Addrs, resolved.Conn.IPFamilies)
	if len(allowed) == 0 {
		return nil, ErrNoAvailableAddrs
	}
	return allowed, nil
}

// allowedFamilyAddrs returns the addresses of addrs whose family is in
// families, in the same order. The family of an address is that of the
// packets that carry it on the wire: an IPv4 or IPv4-mapped address is
// IPv4, and every other address is IPv6. A NAT64 address is IPv6 too: the
// host reaches it over IPv6 like any other IPv6 address (RFC 6052, RFC
// 6147), and the default policy table of RFC 6724, section 2.1, classifies
// only ::ffff:0:0/96 as IPv4.
func allowedFamilyAddrs(
	addrs []netip.Addr,
	families config.IPFamily,
) []netip.Addr {
	if families.Has(config.IPFamilyIPv4 | config.IPFamilyIPv6) {
		return addrs
	}
	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		family := config.IPFamilyIPv6
		if a.Unmap().Is4() {
			family = config.IPFamilyIPv4
		}
		if families.Has(family) {
			allowed = append(allowed, a)
		}
	}
	return allowed
}
