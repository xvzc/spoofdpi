// Package route asks the kernel how it routes traffic, over netlink on
// Linux and over the routing socket on darwin and FreeBSD.
//
// Its files are grouped by role:
//   - lookup_*: the kernel's route to a destination, and the prefix of
//     that route.
//   - netlink_*: the Linux types and their conversion to and from the
//     messages of the netlink package. They build on every OS, so that
//     they are tested everywhere.
//
// The other files hold the links (link_*), the egress interface
// (egress_*) and the choice of a free TUN subnet (cidr.go). The routing
// socket plumbing that lookups and table writes share on darwin and
// FreeBSD is in the internal rtsock package.
package route
