package route

import (
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

func routePrefixTo(dst netip.Addr) (netip.Prefix, error) {
	r, err := netlink.MatchRoute(dst)
	if netlink.IsNoRoute(err, dst) {
		return netip.Prefix{}, errNoRoute(dst)
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("route lookup %s: %w", dst, err)
	}
	return prefixFromNetlink(r, dst)
}
