//go:build darwin || freebsd

package route

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif/ifinfo"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// PrimaryFallback tells what PrimaryInterface did because the primary
// IPv4 default route's link is not physical.
type PrimaryFallback struct {
	// Skipped is that primary link when a physical default was chosen
	// instead; nil otherwise.
	Skipped *ifinfo.Interface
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
	primary, err := ifinfo.Lookup(index)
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
	primary ifinfo.Interface,
	defaults func(netutil.Family) ([]ifinfo.Interface, error),
) (_ ifinfo.Interface, fellBack bool, defaultsErr error) {
	if primary.Kind == ifinfo.Physical {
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
// info itself.
func otherPhysical(
	info ifinfo.Interface,
	others []ifinfo.Interface,
) (ifinfo.Interface, bool) {
	for _, o := range others {
		if o.Kind == ifinfo.Physical && o.Index != info.Index {
			return o, true
		}
	}
	return ifinfo.Interface{}, false
}

// defaultLinks returns the links of the default routes of fam, in table
// order and without duplicates. Scoped defaults (RTF_IFSCOPE) are
// included: a darwin VPN demotes the physical default to one. A default
// whose link cannot be read is left out.
func defaultLinks(fam netutil.Family) ([]ifinfo.Interface, error) {
	rib, err := xroute.FetchRIB(rtsock.AddressFamily(fam), xroute.RIBTypeRoute, 0)
	if err != nil {
		return nil, fmt.Errorf("%s default routes: %w", fam, err)
	}
	msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, rib)
	if err != nil {
		return nil, fmt.Errorf("%s default routes: parse: %w", fam, err)
	}

	return resolveLinks(defaultRouteIndexes(msgs, fam), ifinfo.Lookup), nil
}

// defaultRouteIndexes returns the interface indexes of the default routes
// of fam among msgs, a routing table dump, in dump order and without
// duplicates. A default route has an unspecified destination of fam, no
// netmask or a zero one, is up, has an interface, and is not a host,
// reject or blackhole route.
func defaultRouteIndexes(msgs []xroute.Message, fam netutil.Family) []int {
	var indexes []int
	for _, msg := range msgs {
		m, ok := msg.(*xroute.RouteMessage)
		if !ok || !isDefaultRouteMessage(m, fam) || slices.Contains(indexes, m.Index) {
			continue
		}
		indexes = append(indexes, m.Index)
	}
	return indexes
}

func isDefaultRouteMessage(m *xroute.RouteMessage, fam netutil.Family) bool {
	dst := rtsock.IP(rtsock.AddressAt(m.Addrs, unix.RTAX_DST))
	if !dst.IsValid() || netutil.FamilyOf(dst) != fam || !dst.IsUnspecified() {
		return false
	}
	if mask := rtsock.AddressAt(m.Addrs, unix.RTAX_NETMASK); mask != nil {
		if ip := rtsock.IP(mask); !ip.IsValid() || !ip.IsUnspecified() {
			return false
		}
	}
	return m.Flags&unix.RTF_UP != 0 &&
		m.Flags&(unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) == 0 &&
		m.Index > 0
}

// resolveLinks returns the links of the interfaces with indexes, read with
// lookup, in order. An interface whose link lookup fails is left out: it
// may have gone away since the routing table was read, as a VPN's
// interface does when it disconnects.
func resolveLinks(
	indexes []int,
	lookup func(int) (ifinfo.Interface, error),
) []ifinfo.Interface {
	links := make([]ifinfo.Interface, 0, len(indexes))
	for _, index := range indexes {
		info, err := lookup(index)
		if err != nil {
			continue
		}
		links = append(links, info)
	}
	return links
}
