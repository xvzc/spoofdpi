package tables

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/internal/rtsock/rtsocktest"
	"github.com/xvzc/spoofdpi/internal/testutil"
	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// TestRouteMessage_FreeBSDDeleteWithGateway checks that a delete keeps the
// gateway, which narrows it to the route through that gateway, and that a
// link gateway is its index alone.
func TestRouteMessage_FreeBSDDeleteWithGateway(t *testing.T) {
	m := parsedRouteMessage(t, unix.RTM_DELETE, Route{
		Dst:     netip.MustParsePrefix("0.0.0.0/0"),
		Gateway: netip.MustParseAddr("192.168.1.1"),
		Flags:   unix.RTF_PROTO2,
	}, linkGateway)
	assert.Equal(t, rtsocktest.Inet4("192.168.1.1"), m.Addrs[unix.RTAX_GATEWAY])
	assert.NotZero(t, m.Flags&unix.RTF_GATEWAY)

	m = parsedRouteMessage(t, unix.RTM_DELETE, Route{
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
	r := Route{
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
			_, err := routeMessage(typ, Route{
				Dst:          netip.MustParsePrefix("::/0"),
				Gateway:      netip.MustParseAddr(gw),
				GatewayScope: 3,
			}, linkGateway)
			require.Error(t, err, "%s type %d", gw, typ)
			assert.Contains(t, err.Error(), "embedded scope", "%s type %d", gw, typ)
		}
	}
}

// tableTestFIB returns the FIB the routing socket tests write to: the
// last one, so that a route a test leaves behind stays out of FIB 0. It
// skips the test on a host with one FIB.
func tableTestFIB(t *testing.T) int {
	t.Helper()
	fibs, err := unix.SysctlUint32("net.fibs")
	if err != nil {
		t.Skipf("net.fibs: %v", err)
	}
	if fibs < 2 {
		t.Skip("needs a second FIB: set net.fibs in /boot/loader.conf")
	}
	return int(fibs) - 1
}

// TestAddRoute_OtherFIB_RequireRoot checks that a route added to the test
// FIB stays out of FIB 0.
func TestAddRoute_OtherFIB_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	fib := tableTestFIB(t)
	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)

	r := Route{
		FIB:         fib,
		Dst:         netip.MustParsePrefix("192.0.2.124/32"),
		GatewayLink: lo.Index,
		Flags:       unix.RTF_PROTO2,
	}
	addTestRoute(t, r)
	_, ok := findTableRoute(t, netutil.FamilyV4, fib, r.Dst)
	assert.True(t, ok, "%s is not in fib %d", r.Dst, fib)
	_, ok = findTableRoute(t, netutil.FamilyV4, 0, r.Dst)
	assert.False(t, ok, "%s is in fib 0", r.Dst)
}

// TestAddDeleteRoute_LinkLocalGateway_RequireRoot adds ::/0 via an IPv6
// link-local gateway to a FIB, finds it in the dump with its scope, and
// deletes it with the same gateway and scope. It is meant for a lab, such
// as a VNET jail, and is configured by the environment:
//   - SPOOFDPI_TEST_LL_IFACE: the interface of the gateway, which must have
//     IPv6 enabled. The test skips without it.
//   - SPOOFDPI_TEST_LL_GATEWAY: the gateway, fe80::1 by default. It needs
//     no neighbor: the route is only added, dumped and deleted.
//   - SPOOFDPI_TEST_LL_FIB: the FIB, the last one by default. The test
//     skips when that FIB already has ::/0.
func TestAddDeleteRoute_LinkLocalGateway_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	name := os.Getenv("SPOOFDPI_TEST_LL_IFACE")
	if name == "" {
		t.Skip("needs SPOOFDPI_TEST_LL_IFACE, an interface with IPv6")
	}
	iface, err := net.InterfaceByName(name)
	require.NoError(t, err)
	gw := netip.MustParseAddr("fe80::1")
	if s := os.Getenv("SPOOFDPI_TEST_LL_GATEWAY"); s != "" {
		gw, err = netip.ParseAddr(s)
		require.NoError(t, err)
		require.True(t, gw.Is6() && gw.IsLinkLocalUnicast() && gw.Zone() == "",
			"SPOOFDPI_TEST_LL_GATEWAY %s is not a zone-less IPv6 link-local address", s)
	}
	var fib int
	if s := os.Getenv("SPOOFDPI_TEST_LL_FIB"); s != "" {
		fib, err = strconv.Atoi(s)
		require.NoError(t, err, "SPOOFDPI_TEST_LL_FIB")
	} else {
		fib = tableTestFIB(t)
	}

	r := Route{
		FIB:          fib,
		Dst:          netip.MustParsePrefix("::/0"),
		Gateway:      gw,
		GatewayScope: iface.Index,
		Flags:        unix.RTF_PROTO2,
	}
	if got, ok := findTableRoute(t, netutil.FamilyV6, fib, r.Dst); ok {
		t.Skipf("fib %d already has %s", fib, got)
	}
	testAddDeleteRoute(t, netutil.FamilyV6, r)
}
