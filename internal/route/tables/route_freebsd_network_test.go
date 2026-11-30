//go:build network && freebsd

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
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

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

	r := TableRoute{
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

	r := TableRoute{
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
