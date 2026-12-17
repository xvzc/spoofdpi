package route

import "github.com/xvzc/spoofdpi/internal/netutil"

// Add adds e to its routing table. On other systems than darwin, FreeBSD
// and Linux, it returns errors.ErrUnsupported.
//
// On darwin and FreeBSD, it adds e to the routing table of e.FIB with
// RTM_ADD, as `route add` does. It sets RTF_UP and RTF_STATIC, RTF_GATEWAY
// for an IP gateway, and RTF_HOST for a destination of full length, which
// is sent without netmask. e needs a gateway: an IP or a link. darwin has
// no FIBs and accepts FIB 0 only. An IPv6 link-local gateway needs its
// GatewayScope, and only FreeBSD takes one. A failure of the kernel wraps
// its errno, such as unix.EEXIST for a route that exists.
//
// On Linux, it adds e to its table over netlink, like `ip route add`,
// which needs CAP_NET_ADMIN. A failure the kernel reports wraps its
// syscall.Errno, so that callers can test it with errors.Is, such as
// syscall.EEXIST for an existing route.
func Add(e Entry) error {
	return addEntry(e)
}

// Delete deletes a route of e's table. On other systems than darwin,
// FreeBSD and Linux, it returns errors.ErrUnsupported.
//
// On darwin and FreeBSD, it deletes the route to e.Dst from the routing
// table of e.FIB with RTM_DELETE, as `route delete` does. Which route that
// is differs:
//   - darwin finds it by destination, netmask and scope: an RTF_IFSCOPE
//     route only with RTF_IFSCOPE and its Index in e, any other only
//     without RTF_IFSCOPE. It does not check the gateway, so Delete
//     leaves it out of the message, and the tag marks nothing either.
//   - FreeBSD finds it by destination and netmask. A gateway, IP or link,
//     narrows the delete to the route through it; without one, the route
//     goes whatever its gateway. An IPv6 link-local gateway goes as Add
//     sends it, with its GatewayScope.
//
// Neither kernel checks the flags, such as the tag RTF_PROTO2. darwin drops
// RTF_PROTO3 from RTM_ADD, so it cannot be a tag there. A caller
// that must delete only its own route matches e on an entry of a dump
// read just before, by its tag, RTF_STATIC, no RTF_WASCLONED and its exact
// shape. A failure of the kernel wraps its errno, such as unix.ESRCH for
// a route that does not exist.
//
// On Linux, it deletes over netlink, which needs CAP_NET_ADMIN, the first
// route of e's table and destination that the kernel's filter matches,
// like `ip route del`. It refuses a route without a table or a protocol
// tag. The kernel compares only some fields of e, and of IPv6 routes
// neither the scope nor the type, so a delete can remove another route
// than e; DeleteAmbiguous tells beforehand. A failure the kernel reports
// wraps its syscall.Errno, such as syscall.ESRCH, which IsNotExist lists,
// for a missing route.
func Delete(e Entry) error {
	return deleteEntry(e)
}

// List returns the routes of fam. On other systems than darwin, FreeBSD
// and Linux, it returns errors.ErrUnsupported.
//
// On darwin and FreeBSD, it returns the routes in the routing table of
// table, the FIB, with their FIB set to table, read from the routing
// sysctl (NET_RT_DUMP), in table order. darwin has no FIBs and accepts
// table 0 only. A route whose destination is not an address of fam or
// whose netmask is not a prefix of it is left out.
//
// On Linux, it ignores table and returns the routes of every routing
// table. Callers pick a table by Entry.Table.
func List(fam netutil.Family, table int) ([]Entry, error) {
	return listEntries(fam, table)
}
