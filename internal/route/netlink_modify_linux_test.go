package route

import (
	"fmt"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// TestRouteScopes_MatchOS checks the route scopes against the Linux
// definitions.
func TestRouteScopes_MatchOS(t *testing.T) {
	assert.Equal(t, unix.RT_SCOPE_UNIVERSE, int(RouteScopeUniverse))
	assert.Equal(t, unix.RT_SCOPE_LINK, int(RouteScopeLink))
}

// TestRulesAndRoutes_Live dumps the real rules and routes, which needs no
// privileges.
func TestRulesAndRoutes_Live(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		rules, err := Rules(fam)
		require.NoError(t, err, fam)
		for _, r := range rules {
			t.Logf("rule: %s", r)
		}
		routes, err := Routes(fam)
		require.NoError(t, err, fam)
		t.Logf("%s: %d routes", fam, len(routes))
	}

	supported, err := RuleProtocolSupported()
	require.NoError(t, err)
	t.Logf("FRA_PROTOCOL supported: %v", supported)
}

// TestIsNotExist checks the errnos of missing objects against the kernel's
// answer, a syscall.Errno that the netlink package wraps.
func TestIsNotExist(t *testing.T) {
	kernelErr := func(errno syscall.Errno) error {
		return fmt.Errorf("delete: %w", fmt.Errorf("netlink: %w", errno))
	}
	for _, errno := range []syscall.Errno{
		syscall.EADDRNOTAVAIL, syscall.ENODEV, syscall.ENOENT, syscall.ESRCH,
	} {
		assert.True(t, IsNotExist(kernelErr(errno)), errno)
	}
	assert.False(t, IsNotExist(kernelErr(syscall.EEXIST)))
	assert.False(t, IsNotExist(kernelErr(syscall.EPERM)))
	assert.False(t, IsNotExist(nil))
}
