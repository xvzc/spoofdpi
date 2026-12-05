//go:build network && darwin

package netconfig

import (
	"bytes"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

// TestCleanLeftovers_AfterCrash_RequireRoot applies the TUN mode jobs,
// closes the utun as the end of a crashed process does, and checks that
// the leftover search removes the scoped default route that is left, and
// only it.
func TestCleanLeftovers_AfterCrash_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	info, dev := testNetworkInfo(t)
	added := applyTestJobs(t, info)
	before, err := tables.Routes(netutil.FamilyV4, 0)
	require.NoError(t, err)

	require.NoError(t, dev.Close())
	require.Eventually(t, func() bool {
		_, err := net.InterfaceByName(info.TUNName)
		return err != nil
	}, 2*time.Second, 10*time.Millisecond, "%s goes away", info.TUNName)
	for _, a := range added {
		_, ok := dumpedRoute(t, a)
		assert.Equal(t, isScopedDefault4(a), ok,
			"only the scoped default route outlives the utun: %s", a)
	}

	var logs bytes.Buffer
	cleanLeftovers(zerolog.New(&logs), testRouteTable(t, info.PhysIfaceIndex))
	t.Logf("logs: %s", logs.String())
	assert.Contains(t, logs.String(), "removed leftover network configuration")
	_, ok := dumpedRoute(t, scopedDefaultRoute(info))
	assert.False(t, ok, "the scoped default route is removed")

	after, err := tables.Routes(netutil.FamilyV4, 0)
	require.NoError(t, err)
	for _, r := range before {
		if r.Flags&unix.RTF_WASCLONED != 0 || r.Index == info.TUNIndex ||
			r.GatewayLink == info.TUNIndex || isAddedRoute(r, scopedDefaultRoute(info)) {
			continue
		}
		assert.True(t, slices.ContainsFunc(after, func(o tables.Route) bool {
			return sameRoute(o, r)
		}), "%s of others stays", r)
	}
}
