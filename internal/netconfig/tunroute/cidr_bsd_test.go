//go:build darwin || freebsd

package tunroute

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/route/routetest"
)

// TestFindSafeCIDR_Live checks the subnet findSafeCIDR picks on this host
// against `route -n get`: both host addresses take a route no more
// specific than the probe's, and route.PrefixTo reports the same prefix
// as the tool.
func TestFindSafeCIDR_Live(t *testing.T) {
	probeDst := egress.ProbeDst(netutil.FamilyV4)
	probe, ok := routetest.GetPrefix(t, probeDst)
	if !ok {
		t.Skipf("route reports no route to %s", probeDst)
	}
	cidr, err := findSafeCIDR()
	require.NoError(t, err)
	t.Logf("findSafeCIDR: %s; probe route: %s", cidr, probe)

	local := netip.MustParsePrefix(cidr).Addr().Next()
	for _, h := range []netip.Addr{local, local.Next()} {
		p, ok := routetest.GetPrefix(t, h)
		require.True(t, ok, "route reports no route to %s", h)
		assert.LessOrEqual(t, p.Bits(), probe.Bits(), "route to %s is %s", h, p)

		got, err := route.PrefixTo(h)
		require.NoError(t, err)
		assert.Equal(t, p, got, "route.PrefixTo(%s)", h)
	}
}
