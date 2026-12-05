package tables

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Route scopes (rtm_scope, <linux/rtnetlink.h>) of a RouteEntry. The
// kernel keeps and compares the scope of IPv4 routes only: it stores and
// dumps every IPv6 route as RouteScopeUniverse.
const (
	// RouteScopeUniverse is the scope of a route through a gateway.
	RouteScopeUniverse uint8 = 0
	// RouteScopeLink is the scope of an IPv4 route to the hosts on a link,
	// such as `ip route add default dev tun0`.
	RouteScopeLink uint8 = 253
)

// RouteTypeUnicast is the rtm_type of a route to a gateway or a link.
const RouteTypeUnicast uint8 = netlink.RouteTypeUnicast

// RouteEntry is a route in a Linux routing table, as RTM_NEWROUTE carries
// it.
type RouteEntry struct {
	// Table is the routing table (RTA_TABLE), which may be above 255.
	Table uint32
	// Dst is the destination prefix, with its host bits zero; 0.0.0.0/0
	// or ::/0 is the default route. Its address family is the route's.
	Dst netip.Prefix
	// Oif is the interface index of the output link (RTA_OIF), or 0 for
	// none.
	Oif int
	// Gateway is the next hop (RTA_GATEWAY), of Dst's family, or the zero
	// Addr for none.
	Gateway netip.Addr
	// Metric is the route's priority (RTA_PRIORITY), or 0 for none. The
	// kernel gives an IPv6 route without one the metric 1024.
	Metric uint32
	// Protocol is rtm_protocol, the tag of the route's origin.
	Protocol uint8
	// Scope is rtm_scope, such as RouteScopeLink; see RouteScopeUniverse
	// for IPv6.
	Scope uint8
	// Type is rtm_type. AddRoute sends RouteTypeUnicast when it is zero;
	// DeleteRoute sends it as it is.
	Type uint8
	// TOS is rtm_tos, the type of service an IPv4 route is for, or 0 for
	// any. DeleteRoute refuses a nonzero one.
	TOS uint8
	// OtherAttrs are the types of the attributes of a dumped route that
	// the fields above do not hold, such as RTA_PREFSRC, RTA_MULTIPATH,
	// RTA_VIA or RTA_METRICS, in dump order. IPv6 routes always carry
	// RTA_CACHEINFO and RTA_PREF. AddRoute and DeleteRoute do not send
	// them.
	OtherAttrs []uint16
}

func (r RouteEntry) String() string {
	return r.StringWithNames(nil)
}

// StringWithNames is String with the interface shown by the name that
// ifaceName returns for its index. It shows the index when ifaceName is nil
// or returns "".
func (r RouteEntry) StringWithNames(ifaceName func(index int) string) string {
	dst := r.Dst.String()
	if r.Dst.Bits() == 0 {
		dst = "default"
	}
	s := dst
	if r.Gateway.IsValid() {
		s += " via " + r.Gateway.String()
	}
	if r.Oif != 0 {
		dev := ""
		if ifaceName != nil {
			dev = ifaceName(r.Oif)
		}
		if dev == "" {
			dev = strconv.Itoa(r.Oif)
		}
		s += " dev " + dev
	}
	if r.Metric != 0 {
		s += fmt.Sprintf(" metric %d", r.Metric)
	}
	if len(r.OtherAttrs) > 0 {
		s += fmt.Sprintf(" attrs %v", r.OtherAttrs)
	}
	if r.TOS != 0 {
		s += fmt.Sprintf(" tos %#x", r.TOS)
	}
	return fmt.Sprintf(
		"%s table %d proto %d scope %d type %d",
		s, r.Table, r.Protocol, r.Scope, r.Type,
	)
}

// checkRoute returns an error when r cannot be sent: a destination that
// is missing or has host bits set, or a gateway of another family.
func checkRoute(r RouteEntry) error {
	if !r.Dst.IsValid() {
		return errors.New("no destination")
	}
	if r.Dst != r.Dst.Masked() {
		return fmt.Errorf("destination %s has host bits set", r.Dst)
	}
	if r.Gateway.IsValid() && r.Gateway.Is4() != r.Dst.Addr().Is4() {
		return fmt.Errorf("gateway %s is of another family than %s", r.Gateway, r.Dst)
	}
	return nil
}

// checkRouteDelete returns an error when r is not a tagged route of a
// chosen table: the kernel takes a zero table as the main table and a zero
// protocol as any, so such a delete could remove a route that someone else
// added. It also refuses a nonzero TOS: spoofdpi adds no such route, and
// RouteDeleteAmbiguous does not model the TOS that the IPv4 kernel looks
// routes up by.
func checkRouteDelete(r RouteEntry) error {
	if err := checkRoute(r); err != nil {
		return err
	}
	if r.Table == 0 {
		return errors.New("no table")
	}
	if r.Protocol == 0 {
		return errors.New("no protocol tag")
	}
	if r.TOS != 0 {
		return fmt.Errorf("TOS %#x", r.TOS)
	}
	return nil
}

// netlinkRouteMessage returns r, which checkRoute accepts, as netlink sends it.
func netlinkRouteMessage(r RouteEntry) netlink.RouteMessage {
	return netlink.RouteMessage{
		Family:            netlink.AddressFamily(netutil.FamilyOf(r.Dst.Addr())),
		DestinationLength: uint8(r.Dst.Bits()),
		TOS:               r.TOS,
		Protocol:          r.Protocol,
		Scope:             r.Scope,
		Type:              r.Type,
		Table:             r.Table,
		OutputInterface:   r.Oif,
		Destination:       r.Dst.Addr(),
		Gateway:           r.Gateway,
		Metric:            r.Metric,
	}
}

// routeEntryFromMessage returns the RouteEntry of m, a dumped route of
// fam.
func routeEntryFromMessage(
	m netlink.RouteMessage,
	fam netutil.Family,
) (RouteEntry, error) {
	dst, err := routeDst(m, fam)
	if err != nil {
		return RouteEntry{}, err
	}
	return RouteEntry{
		Table:      m.Table,
		Dst:        dst,
		Oif:        m.OutputInterface,
		Gateway:    m.Gateway,
		Metric:     m.Metric,
		Protocol:   m.Protocol,
		Scope:      m.Scope,
		Type:       m.Type,
		TOS:        m.TOS,
		OtherAttrs: m.OtherAttributes,
	}, nil
}

// routeDst returns the destination prefix of m, a route of fam. A default
// route carries no RTA_DST.
func routeDst(m netlink.RouteMessage, fam netutil.Family) (netip.Prefix, error) {
	if m.DestinationLength == 0 {
		if fam == netutil.FamilyV6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), nil
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	if !m.Destination.IsValid() || netutil.FamilyOf(m.Destination) != fam ||
		int(m.DestinationLength) > m.Destination.BitLen() {
		return netip.Prefix{}, errors.New("netlink: route without a valid destination")
	}
	return netip.PrefixFrom(m.Destination, int(m.DestinationLength)), nil
}

// RouteDeleteAmbiguous reports whether DeleteRoute(target) could delete a
// route of dump, a fresh Routes dump of target's family, other than
// target: when the kernel's delete filter matches more than one route of
// dump, or one route that is not target. The kernel deletes the first
// match. It errs on the side of ambiguity where the dump does not show
// what the kernel compares, such as the next hops of a multipath route.
// Pass a route of dump as target: a route that only resembles one, such
// as an IPv6 route without the metric and attributes that the kernel
// dumps, counts as another route.
func RouteDeleteAmbiguous(target RouteEntry, dump []RouteEntry) bool {
	var matches []RouteEntry
	for _, r := range dump {
		if routeDeleteMatches(target, r) {
			matches = append(matches, r)
		}
	}
	return len(matches) > 1 || len(matches) == 1 && !routesEqual(matches[0], target)
}

// routeDeleteMatches reports whether the kernel's delete of filter, as
// DeleteRoute sends it, could remove r. Both kernels look up the
// table and the exact prefix, and then ignore a zero protocol, metric,
// output link and gateway. IPv4 also compares a nonzero type and the
// scope; IPv6 ignores both. The TOS that the IPv4 kernel looks routes up
// by is not compared, so routes that differ only in it count as matches. A
// route whose next hops the dump hides
// (RTA_MULTIPATH or a nexthop object, RTA_NH_ID) counts as a match for any
// output link and gateway.
func routeDeleteMatches(filter, r RouteEntry) bool {
	if r.Table != filter.Table || r.Dst != filter.Dst {
		return false
	}
	if filter.Dst.Addr().Is4() {
		if filter.Type != 0 && r.Type != filter.Type {
			return false
		}
		if filter.Scope != netlink.RouteScopeNowhere && r.Scope != filter.Scope {
			return false
		}
	}
	if filter.Protocol != 0 && r.Protocol != filter.Protocol {
		return false
	}
	if filter.Metric != 0 && r.Metric != filter.Metric {
		return false
	}
	hiddenNexthops := slices.ContainsFunc(r.OtherAttrs, func(typ uint16) bool {
		return typ == netlink.RouteAttributeMultipath ||
			typ == netlink.RouteAttributeNexthopID
	})
	if hiddenNexthops {
		return true
	}
	if filter.Oif != 0 && r.Oif != filter.Oif {
		return false
	}
	return !filter.Gateway.IsValid() || r.Gateway == filter.Gateway
}

// routesEqual reports whether a and b are the same in every field.
func routesEqual(a, b RouteEntry) bool {
	return a.Table == b.Table && a.Dst == b.Dst && a.Oif == b.Oif &&
		a.Gateway == b.Gateway && a.Metric == b.Metric &&
		a.Protocol == b.Protocol && a.Scope == b.Scope && a.Type == b.Type &&
		a.TOS == b.TOS &&
		slices.Equal(a.OtherAttrs, b.OtherAttrs)
}
