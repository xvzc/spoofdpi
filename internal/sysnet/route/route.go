// Package route asks the kernel how it routes traffic, over netlink on
// Linux, over the routing socket on darwin and FreeBSD, and with
// iphlpapi's GetBestRoute2 on Windows. It only reads the routing tables;
// the tables package changes them.
//
// Its files are grouped by role:
//   - lookup_*: the kernel's route to a destination (Lookup), the prefix
//     of that route (PrefixTo), and the primary IPv4 default route on
//     darwin and FreeBSD (LookupDefaultV4). lookup_netlink.go holds the
//     conversion from the messages of the netlink package; it builds on
//     every OS, so that it is tested everywhere.
//   - cidr.go: the choice of a free TUN subnet (FindSafeCIDR, AddrInCIDR).
//   - route.go: the errors of a missing route (ErrNoIPv4, ErrNoIPv6).
//
// The netlink package speaks Linux rtnetlink, and the internal rtsock
// package holds the routing socket plumbing that lookups and table writes
// share on darwin and FreeBSD.
package route

import "errors"

// ErrNoIPv4 is returned, wrapped, by Lookup, PrefixTo and LookupDefaultV4
// when the kernel has no route to an IPv4 destination, for example on an
// IPv6-only network.
var ErrNoIPv4 = errors.New("no IPv4 default route")

// ErrNoIPv6 is returned, wrapped, by Lookup and PrefixTo when the kernel
// has no route to an IPv6 destination.
var ErrNoIPv6 = errors.New("no IPv6 route")
