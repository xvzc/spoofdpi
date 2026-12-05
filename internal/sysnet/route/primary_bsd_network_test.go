//go:build network && (darwin || freebsd)

package route

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrimaryInterface_MatchesRouteCommand(t *testing.T) {
	want, ok := routeGet(t, "default")
	got, fallback, err := PrimaryInterface()
	if !ok {
		require.ErrorIs(t, err, ErrNoIPv4)
		t.Skip("route reports no default route")
	}
	require.NoError(t, err)
	require.NoError(t, fallback.DefaultsErr)
	if skipped := fallback.Skipped; skipped != nil {
		// A VPN holds the primary default; route reports its interface.
		t.Logf(
			"route: iface=%s; PrimaryInterface: %s, skipped %s",
			want.iface, got.Name, describeLink(*skipped),
		)
		assert.Equal(t, want.iface, skipped.Name)
		assert.NotEqual(t, want.iface, got.Name)
		return
	}
	t.Logf("route: iface=%s; PrimaryInterface: %s", want.iface, got.Name)
	assert.Equal(t, want.iface, got.Name)
}
