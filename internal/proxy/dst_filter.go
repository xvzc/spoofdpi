package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// ErrIPv4Only is the error of a destination that has no IPv4 address, while
// its connection rule sets ipv6 = false.
var ErrIPv4Only = errors.New(
	"the rule sets ipv6 = false and the destination has no IPv4 address",
)

// ValidateRecursiveDestinations returns an error when addrs on port may not
// be dialed by a proxy listening on listenAddr. It refuses an unspecified
// address (0.0.0.0, ::) on any port, as Go dials it as the local host, and
// a loopback or local interface address on the listen port, which is the
// proxy itself. It also returns the error when the local interface
// addresses to compare addrs with cannot be listed.
//
// HTTP and SOCKS5 CONNECT call it first, then FilterIPv6Destinations, so
// that all the addresses of the host count, including the IPv6 ones that
// the connection rule's ipv6 = false filter drops.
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

// FilterIPv6Destinations returns the addresses of resolved that a
// connection under its connection settings may use: only the IPv4 ones
// when its connection rule sets ipv6 = false itself, else all of them, in
// the same order. An IPv4-mapped IPv6 address counts as IPv4, and so does a
// NAT64 address of the translator (nat64.Translator.CountsAsIPv4), which is
// nil on a network with IPv4. It returns ErrIPv4Only when the rule leaves
// no address.
//
// HTTP and SOCKS5 CONNECT call ValidateRecursiveDestinations first, then
// this, so that the addresses it drops are validated too.
func (r *HostResolver) FilterIPv6Destinations(
	resolved ResolvedHost,
) ([]netip.Addr, error) {
	if !resolved.Conn.IPv4Only {
		return resolved.Addrs, nil
	}

	allowed := make([]netip.Addr, 0, len(resolved.Addrs))
	for _, a := range resolved.Addrs {
		if r.Translator.CountsAsIPv4(a) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		return nil, ErrIPv4Only
	}
	return allowed, nil
}
