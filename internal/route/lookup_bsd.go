//go:build darwin || freebsd

package route

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/route/internal/rtsock"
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

// PrimaryFallback tells what PrimaryInterface did because the primary
// IPv4 default route's link is not physical.
type PrimaryFallback struct {
	// Skipped is that primary link when a physical default was chosen
	// instead; nil otherwise.
	Skipped *LinkInfo
	// DefaultsErr is why the default routes could not be read, in which
	// case the primary interface was kept; nil otherwise.
	DefaultsErr error
}

// PrimaryInterface returns the physical interface of the host's IPv4
// default route. It starts from the primary default, as
// `route -n get default` reports it: the kernel's exact, unscoped match
// for 0.0.0.0/0. When that route's link is not physical, such as the utun
// of a full-tunnel VPN, it returns the interface of the first physical
// IPv4 default instead, which may be interface-scoped, and fallback.Skipped
// is the primary link it passed over. Without a physical default, or when
// the default routes cannot be read (fallback.DefaultsErr), the primary
// interface is returned as is.
func PrimaryInterface() (iface *net.Interface, fallback PrimaryFallback, err error) {
	index, err := primaryDefaultIndex()
	if err != nil {
		return nil, PrimaryFallback{}, fmt.Errorf("primary interface: %w", err)
	}
	primary, err := linkInfo(index)
	if err != nil {
		return nil, PrimaryFallback{}, fmt.Errorf("primary interface: %w", err)
	}
	chosen, fellBack, defaultsErr := choosePrimaryLink(primary, defaultLinks)
	iface, err = interfaceByIndex(chosen.Index)
	if err != nil {
		return nil, PrimaryFallback{}, fmt.Errorf(
			"primary interface %d: %w",
			chosen.Index,
			err,
		)
	}
	fallback.DefaultsErr = defaultsErr
	if fellBack {
		fallback.Skipped = &primary
	}
	return iface, fallback, nil
}

// primaryDefaultIndex returns the interface index of the primary IPv4
// default route.
func primaryDefaultIndex() (int, error) {
	addrs := []xroute.Addr{
		unix.RTAX_DST:     &xroute.Inet4Addr{},
		unix.RTAX_NETMASK: &xroute.Inet4Addr{},
		unix.RTAX_IFP:     &xroute.LinkAddr{},
	}
	m, err := rtsock.Get(unix.AF_INET, unix.RTF_UP, addrs)
	if errors.Is(err, rtsock.ErrNotFound) {
		return 0, ErrNoIPv4
	}
	if err != nil {
		return 0, err
	}
	kr, err := kernelRouteFromReply(m, netip.IPv4Unspecified())
	if err != nil {
		return 0, err
	}
	return kr.ifIndex, nil
}

// choosePrimaryLink returns primary when it is physical, and otherwise the
// first physical link among the links of the IPv4 default routes, which
// defaults lists, with fellBack set. Without one it returns primary, and
// when defaults fails, primary and the error of defaults.
func choosePrimaryLink(
	primary LinkInfo,
	defaults func(netutil.Family) ([]LinkInfo, error),
) (_ LinkInfo, fellBack bool, defaultsErr error) {
	if primary.Kind == LinkPhysical {
		return primary, false, nil
	}
	links, err := defaults(netutil.FamilyV4)
	if err != nil {
		return primary, false, err
	}
	if phys, ok := otherPhysical(primary, links); ok {
		return phys, true, nil
	}
	return primary, false, nil
}

// otherPhysical returns the first physical link among others that is not
// link itself.
func otherPhysical(link LinkInfo, others []LinkInfo) (LinkInfo, bool) {
	for _, o := range others {
		if o.Kind == LinkPhysical && o.Index != link.Index {
			return o, true
		}
	}
	return LinkInfo{}, false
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
