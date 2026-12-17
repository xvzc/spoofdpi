// Package ipv6 classifies IPv6 addresses for the packages that share the
// classification. Logic common to IPv4 and IPv6 does not belong here, and
// the transition technologies live in the subpackages nat64 and dns64.
package ipv6

import "net/netip"

// The address ranges that the IPv6 address architecture (RFC 4291) assigns.
var (
	// GlobalUnicast is the range that the IANA allocates to the internet,
	// 2000::/3.
	GlobalUnicast = netip.MustParsePrefix("2000::/3")
	// UniqueLocal is the range of the unique local addresses (RFC 4193),
	// fc00::/7.
	UniqueLocal = netip.MustParsePrefix("fc00::/7")
	// LinkLocal is the range of the link-local unicast addresses, fe80::/10.
	LinkLocal = netip.MustParsePrefix("fe80::/10")
	// Multicast is the range of the multicast addresses, ff00::/8.
	Multicast = netip.MustParsePrefix("ff00::/8")
	// Reserved is the range that the IETF reserves, ::/8. It holds the
	// unspecified and loopback addresses.
	Reserved = netip.MustParsePrefix("::/8")
)

// IsGlobalUnicast reports whether a is within GlobalUnicast. It is false for
// IPv4, IPv4-mapped and zero addresses. The zone of a is ignored.
func IsGlobalUnicast(a netip.Addr) bool {
	return isIn(GlobalUnicast, a)
}

// IsUniqueLocal reports whether a is within UniqueLocal. It is false for
// IPv4, IPv4-mapped and zero addresses. The zone of a is ignored.
func IsUniqueLocal(a netip.Addr) bool {
	return isIn(UniqueLocal, a)
}

// NeedsZone reports whether a is a link-local unicast address, which is
// reachable only through the interface that a zone names. It is false for
// IPv4, IPv4-mapped and zero addresses. It answers for the address alone:
// whether a carries a zone does not change the result.
func NeedsZone(a netip.Addr) bool {
	return isIn(LinkLocal, a)
}

// IsEgressSource reports whether a is eligible as an egress source address:
// an IPv6 address of global scope by the rules of the Go standard library
// (neither unspecified, loopback, link-local unicast nor multicast). An
// address within UniqueLocal counts, as a host behind NAT66 reaches the
// internet from one. It is wider than IsGlobalUnicast, which it does not
// use: addresses such as 4000::1 and the site-local fec0::1 count. It is
// false for IPv4, IPv4-mapped and zero addresses. The zone of a is ignored.
func IsEgressSource(a netip.Addr) bool {
	return isIPv6(a) && a.IsGlobalUnicast()
}

// isIn reports whether a is an IPv6 address within p. It strips the zone,
// because Prefix.Contains is false for a zoned address.
func isIn(p netip.Prefix, a netip.Addr) bool {
	return isIPv6(a) && p.Contains(a.WithZone(""))
}

// isIPv6 reports whether a is a native IPv6 address: not zero, not IPv4 and
// not IPv4-mapped.
func isIPv6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6()
}
