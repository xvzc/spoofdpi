// Package dns64 discovers the NAT64 prefixes of a network through the AAAA
// records that its DNS64 server synthesizes for ipv4only.arpa (RFC 7050).
package dns64

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// DiscoveryHost is the name whose AAAA records reveal the NAT64 prefix of
// the network (RFC 7050), a special-use domain name (RFC 8880).
const DiscoveryHost = "ipv4only.arpa"

// discoveryTimeout caps the time Discover waits for its lookup.
const discoveryTimeout = 2 * time.Second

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
// ambiguous and yields none. The lookup gets at most discoveryTimeout.
// Discover fails when the lookup does or no record yields a prefix, as on
// a network without DNS64. The prefixes are not checked with nat64.CheckUsable.
func Discover(ctx context.Context, lookup LookupFunc) ([]nat64.Prefix, error) {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	addrs, err := lookup(ctx, DiscoveryHost)
	if err != nil {
		return nil, fmt.Errorf("failed to look up %s: %w", DiscoveryHost, err)
	}
	var found []nat64.Prefix
	for _, a := range addrs {
		if p, ok := nat64.FindPrefix(
			a,
			wellKnownIPv4[:],
		); ok &&
			!slices.Contains(found, p) {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("no NAT64 prefix in the AAAA records of %s", DiscoveryHost)
	}
	return found, nil
}
