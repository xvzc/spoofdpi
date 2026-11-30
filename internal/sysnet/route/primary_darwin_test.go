package route

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// TestDefaultRouteIndexes_Scoped checks that a scoped default, which a
// darwin VPN leaves for the physical interface, still counts.
func TestDefaultRouteIndexes_Scoped(t *testing.T) {
	upGw := unix.RTF_UP | unix.RTF_GATEWAY
	msgs := rtsocktest.Parse(t,
		dumpRoute(upGw, 20, rtsocktest.Inet4("0.0.0.0"), &xroute.LinkAddr{Index: 20}, nil),
		dumpRoute(
			upGw|unix.RTF_IFSCOPE,
			4,
			rtsocktest.Inet4("0.0.0.0"),
			rtsocktest.Inet4("192.168.1.1"),
			rtsocktest.Inet4("0.0.0.0"),
		),
	)
	assert.Equal(t, []int{20, 4}, defaultRouteIndexes(msgs, netutil.FamilyV4))
}

// TestDefaultLinks_Live reads the real routing table, which needs no
// privileges. The host may have no default route at all.
func TestDefaultLinks_Live(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		links, err := defaultLinks(fam)
		require.NoError(t, err, fam)
		for _, link := range links {
			t.Logf("%s default: %s", fam, describeLink(link))
			assert.Positive(t, link.Index)
			assert.NotEmpty(t, link.Name)
		}
	}
}
