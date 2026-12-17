//go:build darwin || freebsd

package route

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func routeTo(dst netip.Addr) (kernelRoute, error) {
	addrs := []xroute.Addr{
		unix.RTAX_DST: rtsock.Address(dst),
		// An empty link address asks the kernel to report the output
		// interface and its address.
		unix.RTAX_IFP: &xroute.LinkAddr{},
	}
	m, err := rtsock.Get(
		rtsock.AddressFamily(netutil.FamilyOf(dst)),
		unix.RTF_UP|unix.RTF_HOST,
		addrs,
	)
	if errors.Is(err, rtsock.ErrNotFound) {
		return kernelRoute{}, errNoRoute(dst)
	}
	if err != nil {
		return kernelRoute{}, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	kr, err := kernelRouteFromReply(m, dst)
	if err != nil {
		return kernelRoute{}, err
	}
	if !kr.src.IsValid() {
		kr.src = connectSource(dst)
	}
	return kr, nil
}

// LookupDefaultV4 returns the primary IPv4 default route, as
// `route -n get default` reports it: the kernel's exact, unscoped match for
// 0.0.0.0/0, whose Dst is 0.0.0.0. It returns ErrNoIPv4, wrapped, when
// there is none. Its Src is the route's interface address, or the zero
// Addr. A gateway of the other family, as of an IPv4 route over an IPv6
// next hop, is left out rather than failing the lookup: callers want the
// interface.
func LookupDefaultV4() (*Path, error) {
	dst := netip.IPv4Unspecified()
	addrs := []xroute.Addr{
		unix.RTAX_DST:     &xroute.Inet4Addr{},
		unix.RTAX_NETMASK: &xroute.Inet4Addr{},
		unix.RTAX_IFP:     &xroute.LinkAddr{},
	}
	m, err := rtsock.Get(unix.AF_INET, unix.RTF_UP, addrs)
	if errors.Is(err, rtsock.ErrNotFound) {
		return nil, errNoRoute(dst)
	}
	if err != nil {
		return nil, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	kr, err := kernelRouteFromReply(m, dst)
	if err != nil {
		return nil, err
	}
	iface, err := interfaceByIndex(kr.ifIndex)
	if err != nil {
		return nil, fmt.Errorf(
			"route lookup %s: output interface %d: %w", dst, kr.ifIndex, err,
		)
	}
	if gw := kr.gateway.Unmap(); gw.IsValid() && !gw.Is4() {
		kr.gateway = netip.Addr{}
	}
	return newPath(dst, *iface, kr)
}

// connectSource returns the source address the kernel picks for a UDP
// socket connected to dst, or the zero Addr when it picks none or a
// link-local one. Connecting sends no packet. routeTo uses it when the
// route's interface address is no usable source: FreeBSD gives the IPv6
// default route learned from its router the link-local address of the
// interface, so RTAX_IFA says nothing about the global source. The address
// may be a ULA or a temporary one; it is only logged.
func connectSource(dst netip.Addr) netip.Addr {
	conn, err := net.DialUDP(
		"udp",
		nil,
		net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)),
	)
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = conn.Close() }()

	addr, ok := netip.AddrFromSlice(conn.LocalAddr().(*net.UDPAddr).IP)
	if !ok {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.Is4() != dst.Is4() {
		return netip.Addr{}
	}
	return addr
}

// kernelRouteFromReply reads the route to dst from m, the kernel's reply
// to RTM_GET. A reject or blackhole route counts as no route. Scoped
// routes (RTF_IFSCOPE) are kept: they are what the kernel chose. The
// gateway counts only on a route with RTF_GATEWAY and when it is an IP
// address; a link-layer gateway means an interface route. The source is
// the interface address when it is of dst's family and not link-local.
func kernelRouteFromReply(
	m *xroute.RouteMessage,
	dst netip.Addr,
) (kernelRoute, error) {
	if m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
		return kernelRoute{}, errNoRoute(dst)
	}

	kr := kernelRoute{ifIndex: m.Index}
	ifp, ok := rtsock.AddressAt(m.Addrs, unix.RTAX_IFP).(*xroute.LinkAddr)
	if ok && ifp.Index > 0 {
		kr.ifIndex = ifp.Index
	}
	if kr.ifIndex <= 0 {
		return kernelRoute{}, fmt.Errorf("route lookup %s: no output interface", dst)
	}
	if m.Flags&unix.RTF_GATEWAY != 0 {
		kr.gateway = rtsock.IP(rtsock.AddressAt(m.Addrs, unix.RTAX_GATEWAY))
	}
	// RTAX_IFA is the route's interface address, not a source chosen by
	// RFC 6724. A link-local one is not a usable source for dst.
	ifa := rtsock.IP(rtsock.AddressAt(m.Addrs, unix.RTAX_IFA))
	if ifa.IsValid() && ifa.Is4() == dst.Is4() && !ifa.IsLinkLocalUnicast() {
		kr.src = ifa
	}
	return kr, nil
}

func routePrefixTo(dst netip.Addr) (netip.Prefix, error) {
	addrs := []xroute.Addr{unix.RTAX_DST: rtsock.Address(dst)}
	m, err := rtsock.Get(
		rtsock.AddressFamily(netutil.FamilyOf(dst)),
		unix.RTF_UP|unix.RTF_HOST,
		addrs,
	)
	if errors.Is(err, rtsock.ErrNotFound) {
		return netip.Prefix{}, errNoRoute(dst)
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	return prefixFromReply(m, dst)
}

// prefixFromReply reads the prefix of the route that matched dst from m,
// the kernel's reply to RTM_GET. A reject or blackhole route counts as no
// route: a *RejectError with the route's prefix, or the plain error of
// errNoRoute when its prefix is unreadable.
func prefixFromReply(m *xroute.RouteMessage, dst netip.Addr) (netip.Prefix, error) {
	p, err := replyPrefix(m, dst)
	if m.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
		if err != nil {
			return netip.Prefix{}, errNoRoute(dst)
		}
		return netip.Prefix{}, &RejectError{Prefix: p, Err: errNoRoute(dst)}
	}
	return p, err
}

// replyPrefix returns the prefix of the route in m, which matched dst. A
// host route (RTF_HOST) has no netmask and covers dst alone; other routes
// have the length of their netmask.
func replyPrefix(m *xroute.RouteMessage, dst netip.Addr) (netip.Prefix, error) {
	bits := dst.BitLen()
	if m.Flags&unix.RTF_HOST == 0 {
		mask := rtsock.IP(rtsock.AddressAt(m.Addrs, unix.RTAX_NETMASK))
		if !mask.IsValid() {
			return netip.Prefix{}, fmt.Errorf("route lookup %s: no netmask", dst)
		}
		ones, maskBits := net.IPMask(mask.AsSlice()).Size()
		if maskBits != dst.BitLen() {
			return netip.Prefix{}, fmt.Errorf(
				"route lookup %s: netmask %s is not a prefix of the address family",
				dst,
				mask,
			)
		}
		bits = ones
	}
	return netip.PrefixFrom(dst, bits).Masked(), nil
}
