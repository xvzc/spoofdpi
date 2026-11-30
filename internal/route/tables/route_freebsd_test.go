package tables

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/route/internal/rtsock/rtsocktest"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// TestRouteMessage_FreeBSDDeleteWithGateway checks that a delete keeps the
// gateway, which narrows it to the route through that gateway, and that a
// link gateway is its index alone.
func TestRouteMessage_FreeBSDDeleteWithGateway(t *testing.T) {
	m := parsedRouteMessage(t, unix.RTM_DELETE, TableRoute{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Flags:   unix.RTF_PROTO2,
	}, linkGateway)
	assert.Equal(t, rtsocktest.Inet4("192.168.1.1"), m.Addrs[unix.RTAX_GATEWAY])
	assert.NotZero(t, m.Flags&unix.RTF_GATEWAY)

	m = parsedRouteMessage(t, unix.RTM_DELETE, TableRoute{
		Dst:         netip.MustParsePrefix("192.168.1.0/24"),
		GatewayLink: 1,
		Flags:       unix.RTF_PROTO2,
	}, linkGateway)
	assert.Equal(t, &xroute.LinkAddr{Index: 1}, m.Addrs[unix.RTAX_GATEWAY])
	assert.Zero(t, m.Flags&unix.RTF_GATEWAY)
}

// TestRouteMessage_FreeBSDLinkLocalGateway checks that an add and a delete
// via an IPv6 link-local gateway carry its scope in sin6_scope_id and
// RTAX_IFP, the sockaddr_dl of that interface, and that one without scope
// is refused.
func TestRouteMessage_FreeBSDLinkLocalGateway(t *testing.T) {
	r := TableRoute{
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		GatewayScope: 3,
		Flags:        unix.RTF_PROTO2,
	}
	for _, typ := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		m := parsedRouteMessage(t, typ, r, linkGateway)
		assert.Equal(t, &xroute.Inet6Addr{
			IP:     netip.MustParseAddr("fe80::1").As16(),
			ZoneID: 3,
		}, m.Addrs[unix.RTAX_GATEWAY], "type %d", typ)
		assert.Equal(t, &xroute.LinkAddr{Index: 3}, m.Addrs[unix.RTAX_IFP], "type %d", typ)
		assert.Equal(t, unix.RTF_UP|unix.RTF_STATIC|unix.RTF_GATEWAY|unix.RTF_PROTO2,
			m.Flags, "type %d", typ)
	}

	r.GatewayScope = 0
	for _, typ := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		_, err := routeMessage(typ, r, linkGateway)
		require.Error(t, err, "type %d", typ)
		assert.Contains(t, err.Error(), "no gateway scope", "type %d", typ)
	}
}

// TestRouteMessage_FreeBSDEmbeddedScopeGateway checks that a link-local
// gateway with a scope embedded in bytes 2 and 3, the KAME form, is refused
// even with a GatewayScope.
func TestRouteMessage_FreeBSDEmbeddedScopeGateway(t *testing.T) {
	for _, gw := range []string{"fe80:3::1", "fe80:0300::1"} {
		for _, typ := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
			_, err := routeMessage(typ, TableRoute{
				Dst:          netip.MustParsePrefix("::/0"),
				Gateway:      netip.MustParseAddr(gw),
				GatewayScope: 3,
			}, linkGateway)
			require.Error(t, err, "%s type %d", gw, typ)
			assert.Contains(t, err.Error(), "embedded scope", "%s type %d", gw, typ)
		}
	}
}
