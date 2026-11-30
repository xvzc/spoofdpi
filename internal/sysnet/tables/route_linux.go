package tables

import (
	"fmt"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// AddRoute and DeleteRoute change the kernel's routes over netlink, which
// needs CAP_NET_ADMIN. A failure the kernel reports wraps its
// syscall.Errno, so that callers can test it with errors.Is:
// syscall.EEXIST for an add of an existing route, and syscall.ESRCH, which
// IsNotExist lists, for a missing one.

// AddRoute adds r to its table, like `ip route add`.
func AddRoute(r RouteEntry) error {
	if err := checkRoute(r); err != nil {
		return fmt.Errorf("add route %s: %w", r, err)
	}
	if err := netlink.AddRoute(netlinkRouteMessage(r)); err != nil {
		return fmt.Errorf("add route %s: %w", r, err)
	}
	return nil
}

// DeleteRoute deletes the first route of r's table and destination that
// the kernel's filter matches, like `ip route del`. It refuses a route
// without a table or a protocol tag. The kernel compares only some fields
// of r, and of IPv6 routes neither the scope nor the type, so a delete can
// remove another route than r; RouteDeleteAmbiguous tells beforehand.
func DeleteRoute(r RouteEntry) error {
	if err := checkRouteDelete(r); err != nil {
		return fmt.Errorf("delete route %s: %w", r, err)
	}
	if err := netlink.DeleteRoute(netlinkRouteMessage(r)); err != nil {
		return fmt.Errorf("delete route %s: %w", r, err)
	}
	return nil
}

// Routes returns the routes of fam in every routing table. Callers pick
// a table by RouteEntry.Table.
func Routes(fam netutil.Family) ([]RouteEntry, error) {
	msgs, err := netlink.DumpRoutes(fam)
	if err != nil {
		return nil, fmt.Errorf("%s routes: %w", fam, err)
	}
	var routes []RouteEntry
	for _, m := range msgs {
		r, err := routeEntryFromMessage(m, fam)
		if err != nil {
			return nil, fmt.Errorf("%s routes: %w", fam, err)
		}
		routes = append(routes, r)
	}
	return routes, nil
}
