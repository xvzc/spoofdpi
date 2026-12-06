package rule

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func mustPrefix(t *testing.T, cidr string) netip.Prefix {
	t.Helper()
	prefix, err := config.CanonicalCIDR(cidr)
	require.NoError(t, err)
	return prefix
}
