package egress

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
