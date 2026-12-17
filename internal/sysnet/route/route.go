// Package route reads and changes the kernel's routing tables and, on
// Linux, its policy routing rules: over netlink on Linux, over the routing
// socket on darwin and FreeBSD, and, for lookups, with iphlpapi's
// GetBestRoute2 on Windows. Changing them needs root, or CAP_NET_ADMIN on
// Linux.
//
// Its files are grouped by role:
//   - lookup_*: the kernel's route to a destination (Lookup), the prefix
//     of that route (PrefixTo), and the primary IPv4 default route on
//     darwin and FreeBSD (LookupDefaultV4).
//   - table_*: the entries of the routing tables, which AddRoute and
//     DeleteRoute write and Routes lists.
//   - rule_*: the Linux policy routing rules, which AddRule and DeleteRule
//     write and Rules lists.
//   - route.go: the errors of a missing route (ErrNoIPv4, ErrNoIPv6).
//
// The *_netlink.go files hold the Linux types and their conversion to and
// from the messages of the netlink package. They build on every OS, so
// that they are tested everywhere; the files with the _linux suffix talk
// to the kernel. The netlink package speaks Linux rtnetlink, and the
// internal rtsock package holds the routing socket plumbing that lookups
// and table writes share on darwin and FreeBSD.
package route

import "errors"

// ErrNoIPv4 is returned, wrapped, by Lookup, PrefixTo and LookupDefaultV4
// when the kernel has no route to an IPv4 destination, for example on an
// IPv6-only network.
var ErrNoIPv4 = errors.New("no IPv4 default route")

// ErrNoIPv6 is returned, wrapped, by Lookup and PrefixTo when the kernel
// has no route to an IPv6 destination.
var ErrNoIPv6 = errors.New("no IPv6 route")
