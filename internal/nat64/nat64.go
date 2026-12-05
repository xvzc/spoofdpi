// Package nat64 handles the NAT64 prefixes of RFC 6052, which embed an IPv4
// address in an IPv6 one, and finds the prefix of the network through
// ipv4only.arpa (RFC 7050).
package nat64

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// prefixLengths are the prefix lengths that RFC 6052 defines.
var prefixLengths = [...]int{32, 40, 48, 56, 64, 96}

// uOctet is the index of the byte of bits 64 to 71, which RFC 6052 keeps
// zero and the embedded IPv4 address skips.
const uOctet = 8

// Prefix is a NAT64 prefix of one of the lengths of RFC 6052. The zero
// Prefix is invalid and contains nothing.
type Prefix struct {
	p netip.Prefix
}

// ParsePrefix parses s, such as "64:ff9b::/96", as a NAT64 prefix (see
// PrefixFrom).
func ParsePrefix(s string) (Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return Prefix{}, err
	}
	return PrefixFrom(p)
}

// PrefixFrom returns p as a NAT64 prefix. It fails unless p is an IPv6
// prefix, not an IPv4-mapped one, of a length of RFC 6052 without bits set
// past its length, and, for a /96, with bits 64 to 71 zero.
func PrefixFrom(p netip.Prefix) (Prefix, error) {
	switch {
	case !p.IsValid():
		return Prefix{}, errors.New("invalid prefix")
	case !p.Addr().Is6() || p.Addr().Is4In6():
		return Prefix{}, fmt.Errorf("NAT64 prefix %s is not IPv6", p)
	case !slices.Contains(prefixLengths[:], p.Bits()):
		return Prefix{}, fmt.Errorf(
			"NAT64 prefix %s has length %d; RFC 6052 allows %v",
			p, p.Bits(), prefixLengths,
		)
	case p.Masked() != p:
		return Prefix{}, fmt.Errorf("NAT64 prefix %s has bits set past its length", p)
	case p.Bits() == 96 && p.Addr().As16()[uOctet] != 0:
		return Prefix{}, fmt.Errorf("NAT64 prefix %s has bits 64 to 71 set", p)
	}
	return Prefix{p: p}, nil
}

// Prefix returns p as a netip.Prefix.
func (p Prefix) Prefix() netip.Prefix {
	return p.p
}

// Contains reports whether the IPv6 address a is inside p.
func (p Prefix) Contains(a netip.Addr) bool {
	return p.p.Contains(a)
}

// Extract returns the IPv4 address that the IPv6 address a embeds at the
// position of p (RFC 6052, section 2.2), and false when a is not inside p
// or, for a prefix shorter than 96 bits, has bits 64 to 71 set.
func (p Prefix) Extract(a netip.Addr) (netip.Addr, bool) {
	if !p.Contains(a) {
		return netip.Addr{}, false
	}
	b := a.As16()
	if p.p.Bits() < 96 && b[uOctet] != 0 {
		return netip.Addr{}, false
	}
	var v4 [4]byte
	i := p.p.Bits() / 8
	for n := range v4 {
		if i == uOctet {
			i++
		}
		v4[n] = b[i]
		i++
	}
	return netip.AddrFrom4(v4), true
}

// Synthesize returns the IPv6 address that embeds the IPv4 address v4 at
// the position of p, with bits 64 to 71 and the suffix zero (RFC 6052,
// section 2.2), the inverse of Extract. It returns false when v4 is not an
// IPv4 address, or an IPv4-mapped one, or p is the zero Prefix.
func (p Prefix) Synthesize(v4 netip.Addr) (netip.Addr, bool) {
	v4 = v4.Unmap()
	if !p.p.IsValid() || !v4.Is4() {
		return netip.Addr{}, false
	}
	b := p.p.Addr().As16()
	i := p.p.Bits() / 8
	for _, octet := range v4.As4() {
		if i == uOctet {
			i++
		}
		b[i] = octet
		i++
	}
	return netip.AddrFrom16(b), true
}

// wellKnownPrefix is the well-known prefix of RFC 6052, section 2.1.
var wellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// nonGlobalIPv4 are the IPv4 ranges that are not global, as the IANA
// IPv4 Special-Purpose Address Registry marks them, which RFC 6052,
// section 3.1, forbids embedding in the well-known prefix.
var nonGlobalIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// ipv4Broadcast is the limited broadcast address.
var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Translatable reports whether NAT64 may reach the IPv4 address v4 through
// p (RFC 6052, section 3.1): with the well-known prefix, only a global
// address; with a network-specific prefix, any address but the
// unspecified, loopback, link-local, multicast and broadcast ones. An
// IPv4-mapped address counts as its IPv4 address; any other IPv6 address
// is not translatable.
func (p Prefix) Translatable(v4 netip.Addr) bool {
	v4 = v4.Unmap()
	if !p.p.IsValid() || !v4.Is4() {
		return false
	}
	if p.p == wellKnownPrefix {
		for _, r := range nonGlobalIPv4 {
			if r.Contains(v4) {
				return false
			}
		}
		return true
	}
	return !v4.IsUnspecified() && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() &&
		!v4.IsMulticast() && v4 != ipv4Broadcast
}

// unusableRanges are the IPv6 ranges that a NAT64 prefix to route must not
// overlap: the reserved ::/8, which holds the unspecified and loopback
// addresses, link-local and multicast.
var unusableRanges = [...]netip.Prefix{
	netip.MustParsePrefix("::/8"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// wellKnownRanges are the ranges reserved for NAT64 inside ::/8: the
// well-known prefix of RFC 6052 and the local-use prefix of RFC 8215.
var wellKnownRanges = [...]netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// CheckUsable returns an error when p overlaps a range that is no
// destination of NAT64 and must keep its own routes, such as one that a
// broken or hostile DNS64 server put in its answers. A prefix inside
// wellKnownRanges is usable.
func CheckUsable(p Prefix) error {
	for _, r := range wellKnownRanges {
		if r.Bits() <= p.p.Bits() && r.Contains(p.p.Addr()) {
			return nil
		}
	}
	for _, r := range unusableRanges {
		if p.p.Overlaps(r) {
			return fmt.Errorf("NAT64 prefix %s overlaps %s", p.p, r)
		}
	}
	return nil
}

// DiscoveryHost is the name whose AAAA records reveal the NAT64 prefix of
// the network (RFC 7050).
const DiscoveryHost = "ipv4only.arpa"

// DiscoveryTimeout caps the time Discover waits for its lookup.
const DiscoveryTimeout = 2 * time.Second

// wellKnownIPv4 are the addresses of ipv4only.arpa's A records, which a
// DNS64 server embeds in the AAAA records it synthesizes.
var wellKnownIPv4 = [...]netip.Addr{
	netip.AddrFrom4([4]byte{192, 0, 0, 170}),
	netip.AddrFrom4([4]byte{192, 0, 0, 171}),
}

// LookupFunc returns the IPv6 addresses of host.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// SystemLookup returns the IPv6 addresses of host from the system's
// resolver, which a DNS64 server answers on a network with NAT64.
func SystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	var r net.Resolver
	return r.LookupNetIP(ctx, "ip6", host)
}

// Discover returns the NAT64 prefixes of the network, in the order of the
// AAAA records of DiscoveryHost that lookup returns, without duplicates.
// A record yields the prefix at whose RFC 6052 position it holds one of
// wellKnownIPv4; a record that holds one at more than one position is
// ambiguous and yields none. The lookup gets at most DiscoveryTimeout.
// Discover fails when the lookup does or no record yields a prefix, as on
// a network without DNS64. The prefixes are not checked with CheckUsable.
func Discover(ctx context.Context, lookup LookupFunc) ([]Prefix, error) {
	ctx, cancel := context.WithTimeout(ctx, DiscoveryTimeout)
	defer cancel()
	addrs, err := lookup(ctx, DiscoveryHost)
	if err != nil {
		return nil, fmt.Errorf("failed to look up %s: %w", DiscoveryHost, err)
	}
	var found []Prefix
	for _, a := range addrs {
		if p, ok := prefixOf(a); ok && !slices.Contains(found, p) {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("no NAT64 prefix in the AAAA records of %s", DiscoveryHost)
	}
	return found, nil
}

// prefixOf returns the prefix at whose RFC 6052 position a holds one of
// wellKnownIPv4, and false when there is no such position or more than one.
// RFC 7050, section 3, has a node that finds a well-known address at more
// than one position settle the position with the record of the other
// well-known address. Such an address is skipped instead: the other record,
// which DNS64 synthesizes with the same prefix, is unambiguous in practice
// and yields the prefix on its own, and guessing a position could route a
// wrong prefix into the TUN.
func prefixOf(a netip.Addr) (Prefix, bool) {
	var found Prefix
	n := 0
	for _, bits := range prefixLengths {
		p, err := PrefixFrom(netip.PrefixFrom(a, bits).Masked())
		if err != nil {
			continue
		}
		if v4, ok := p.Extract(a); ok && slices.Contains(wellKnownIPv4[:], v4) {
			found = p
			n++
		}
	}
	return found, n == 1
}
