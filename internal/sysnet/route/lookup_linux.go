package route

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

func routeTo(dst netip.Addr) (kernelRoute, error) {
	r, err := netlink.LookupRoute(dst)
	if netlink.IsNoRoute(err, dst) {
		return kernelRoute{}, errNoRoute(dst)
	}
	if err != nil {
		return kernelRoute{}, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	return kernelRouteFromNetlink(r, dst)
}

func routePrefixTo(dst netip.Addr) (netip.Prefix, error) {
	r, err := netlink.MatchRoute(dst)
	if netlink.IsNoRoute(err, dst) {
		return netip.Prefix{}, errNoRoute(dst)
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	return prefixFromNetlink(r, dst)
}

// kernelRouteFromNetlink reads the route to dst from r, the kernel's
// answer to netlink.LookupRoute. The kernel usually answers a lookup that
// hits an unreachable, prohibit or (IPv4) blackhole route with an errno,
// which netlink.IsNoRoute sorts out before this. A route of such a
// dropping type still counts as no route here; other types than unicast,
// such as local or broadcast, are errors.
func kernelRouteFromNetlink(
	r netlink.RouteMessage,
	dst netip.Addr,
) (kernelRoute, error) {
	if r.Family != netlink.AddressFamily(netutil.FamilyOf(dst)) {
		return kernelRoute{}, fmt.Errorf(
			"route lookup %s: reply of address family %d", dst, r.Family,
		)
	}
	switch r.Type {
	case netlink.RouteTypeUnicast:
	case netlink.RouteTypeBlackhole, netlink.RouteTypeUnreachable,
		netlink.RouteTypeProhibit, netlink.RouteTypeThrow:
		return kernelRoute{}, errNoRoute(dst)
	default:
		return kernelRoute{}, fmt.Errorf(
			"route lookup %s: route of type %d is not unicast", dst, r.Type,
		)
	}
	if r.Via {
		return kernelRoute{}, fmt.Errorf(
			"route lookup %s: next hops of another address family (RTA_VIA) "+
				"are not supported",
			dst,
		)
	}
	if r.OutputInterface <= 0 {
		return kernelRoute{}, fmt.Errorf("route lookup %s: no output interface", dst)
	}
	return kernelRoute{
		ifIndex: r.OutputInterface,
		gateway: r.Gateway,
		src:     r.PreferredSource,
		table:   int(r.Table),
	}, nil
}

// prefixFromNetlink reads the prefix of the route that matched dst from r,
// the kernel's answer to netlink.MatchRoute. A route of another type than
// unicast, such as blackhole, unreachable or local, counts as no route.
func prefixFromNetlink(r netlink.RouteMessage, dst netip.Addr) (netip.Prefix, error) {
	if r.Family != netlink.AddressFamily(netutil.FamilyOf(dst)) {
		return netip.Prefix{}, fmt.Errorf(
			"route lookup %s: reply of address family %d", dst, r.Family,
		)
	}
	if r.Type != netlink.RouteTypeUnicast {
		return netip.Prefix{}, errNoRoute(dst)
	}
	if int(r.DestinationLength) > dst.BitLen() {
		return netip.Prefix{}, fmt.Errorf(
			"route lookup %s: prefix length %d is out of range", dst, r.DestinationLength,
		)
	}
	return netip.PrefixFrom(dst, int(r.DestinationLength)).Masked(), nil
}

func lookupDefaultV4() (*Path, error) {
	return nil, errors.ErrUnsupported
}
