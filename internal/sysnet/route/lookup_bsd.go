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
