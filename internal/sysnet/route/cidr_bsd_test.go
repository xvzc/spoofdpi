//go:build darwin || freebsd

package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/route/routetest"
)

// TestFindSafeCIDR_Live checks the subnet FindSafeCIDR picks on this host
// against `route -n get`: both host addresses take a route no more
// specific than the probe's.
func TestFindSafeCIDR_Live(t *testing.T) {
	probe, ok := routetest.GetPrefix(t, probeDstV4)
	if !ok {
		t.Skipf("route reports no route to %s", probeDstV4)
	}
	cidr, err := FindSafeCIDR()
	require.NoError(t, err)
	t.Logf("FindSafeCIDR: %s; probe route: %s", cidr, probe)

	local := netip.MustParsePrefix(cidr).Addr().Next()
	for _, h := range []netip.Addr{local, local.Next()} {
		p, ok := routetest.GetPrefix(t, h)
		require.True(t, ok, "route reports no route to %s", h)
		assert.LessOrEqual(t, p.Bits(), probe.Bits(), "route to %s is %s", h, p)
	}
}
