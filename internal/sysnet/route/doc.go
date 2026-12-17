// Package route asks the kernel how it routes traffic, over netlink on
// Linux, over the routing socket on darwin and FreeBSD, and with
// iphlpapi's GetBestRoute2 on Windows. It only reads the routing tables;
// the tables package changes them.
//
// Its files are grouped by role:
//   - lookup_*: the kernel's route to a destination (Lookup), and the
//     prefix of that route. lookup_netlink.go holds the conversion from the
//     messages of the netlink package; it builds on every OS, so that it is
//     tested everywhere.
//   - primary_bsd.go: the physical interface of the IPv4 default route on
//     darwin and FreeBSD (PrimaryInterface).
//   - egress.go: the egress of each family (DiscoverEgress, IPv6Egress).
//   - cidr.go: the choice of a free TUN subnet (FindSafeCIDR, AddrInCIDR).
//   - route.go: the Egress type and InternetInterface.
//
// The netlink package speaks Linux rtnetlink, and the internal rtsock
// package holds the routing socket plumbing that lookups and table writes
// share on darwin and FreeBSD. The kind of an interface's link, which
// egress discovery and PrimaryInterface go by, comes from ifinfo.Lookup.
package route
