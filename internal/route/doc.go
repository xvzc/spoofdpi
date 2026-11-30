// Package route asks the kernel how it routes traffic and changes its
// routing tables, over netlink on Linux and over the routing socket on
// darwin and FreeBSD.
//
// Its files are grouped by role:
//   - lookup_*: the kernel's route to a destination, and the prefix of
//     that route.
//   - table_*: the entries of the routing tables, which AddRoute and
//     DeleteRoute write and Routes lists.
//   - netlink_*: the Linux types and their conversion to and from the
//     messages of the netlink package. They build on every OS, so that
//     they are tested everywhere; the files with the _linux suffix talk to
//     the kernel.
//   - routesocket_*: the routing socket plumbing that lookups and table
//     writes share on darwin and FreeBSD.
//
// The other files hold the links (link_*), the egress interface
// (egress_*) and the choice of a free TUN subnet (cidr.go).
package route
