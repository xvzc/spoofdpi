//go:build network && freebsd

package netconfig

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netif"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
	"github.com/xvzc/spoofdpi/internal/sysnet/tables"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// TestEgressControlLive_IPv6 opens an IPv6 socket with EgressControl and
// checks that its SO_SETFIB, read back, is the FIB: the FIB pins IPv6
// sockets as it pins IPv4 ones.
func TestEgressControlLive_IPv6(t *testing.T) {
	fibs, err := unix.SysctlUint32("net.fibs")
	require.NoError(t, err)
	if fibs < 2 {
		t.Skip("the kernel has one FIB (net.fibs)")
	}
	fib := int(fibs) - 1
	control := EgressControl(nil, fib)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo0: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	raw, err := conn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	var got int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SETFIB)
	}))
	require.NoError(t, sockErr)
	assert.Equal(t, fib, got, "SO_SETFIB of the socket")
}

// testIPv6JobsTun differs from the tun-spoofdpi of a running spoofdpi.
const testIPv6JobsTun = "tun-v6-test"

// testIPv6Capture is a documentation prefix (RFC 3849) that the test
// routes into the tun in place of 2000::/3, so the host's IPv6 keeps its
// routes.
var testIPv6Capture = netip.MustParsePrefix("2001:db8:7064::/48")

// TestIPv6Jobs_RequireRoot applies the TUN mode jobs with IPv6 on a new
// tun, with the last FIB as freebsd-fib and the system's IPv6 egress as the
// egress of its IPv6 default route, checks what they add and that the
// leftover search finds the FIB route, then resets them and checks that
// nothing is left. The IPv4 jobs use lo0 and route TEST-NET-2 and
// TEST-NET-3 (RFC 5737) into the tun, and the IPv6 capture route takes
// testIPv6Capture, so the main FIB keeps sending the host's traffic where
// it did. The IPv6 default route lives in the test FIB only.
func TestIPv6Jobs_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	fib := leftoverTestFIB(t)
	egress6, err := route.DiscoverEgress(netutil.FamilyV6)
	if err != nil {
		t.Skipf("no IPv6 egress: %v", err)
	}

	dev, err := tun.CreateTUN(testIPv6JobsTun, 1500)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	tunIface, err := net.InterfaceByName(testIPv6JobsTun)
	require.NoError(t, err)

	netConfig := &TUN{opts: TUNOptions{Egress6: egress6, FreeBSDFIB: fib}}
	fibDefault6, err := collectIPv6FIBDefault(netConfig, tunIface.Index)
	if err != nil {
		t.Skipf("IPv6 would be refused: %v", err)
	}
	t.Logf(
		"IPv6 egress %s via %s",
		egress6.Iface.Name,
		egress6.GatewayString(),
	)

	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	cidr, err := route.FindSafeCIDR()
	require.NoError(t, err)
	tunSubnet := netip.MustParsePrefix(cidr).Masked()

	info := &tunNetworkInfoFreeBSD{
		FIBID:             fib,
		Gateway:           netip.Addr{},
		PhysIfaceName:     lo.Name,
		PhysIfaceIndex:    lo.Index,
		PhysIfaceSubnet:   netip.MustParsePrefix("192.0.2.0/24"),
		PhysIfaceP2P:      false,
		FIBHasSubnetRoute: false,
		TUNName:           testIPv6JobsTun,
		TUNIndex:          tunIface.Index,
		TunAddr:           netip.PrefixFrom(tunSubnet.Addr().Next(), tunSubnet.Bits()),
		RouteTargets: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		},
		// The IPv6 jobs come from ipv6Jobs below, with testIPv6Capture.
		IPv6Enabled:    false,
		HasIPv6Egress:  true,
		IPv6FIBDefault: fibDefault6,
	}
	sw := newTestIPv6Switch()
	logger := zerolog.New(io.Discard)
	jobs := slices.Concat(
		buildJobs(info, sw, logger),
		ipv6Jobs(info, sw, logger, testIPv6Capture),
	)
	applied, err := ApplyJobs(logger, jobs)
	require.NoError(t, err)
	reset := sync.OnceFunc(func() { ResetJobs(logger, applied) })
	t.Cleanup(reset)
	require.Len(t, applied, len(jobs), "every job applies, the optional ones too")

	assert.True(t, sw.on.Load(), "the TUN netstack forwards IPv6")
	assert.Contains(t, interfaceAddrsOf(t, tunIface.Index), tunULA.Addr())
	fibDefault, ok := dumpedIPv6Route(t, fib, fibDefault6)
	if assert.True(t, ok, "%s is in FIB %d", fibDefault6, fib) {
		t.Logf("dumped: %s", fibDefault)
		assert.True(
			t,
			isFIBRouteShape6(fibDefault),
			"%s has the shape of a leftover",
			fibDefault,
		)
	}
	captureRoute := tunRoute(testIPv6Capture, info)
	_, ok = dumpedIPv6Route(t, mainFIB, captureRoute)
	assert.True(t, ok, "%s is in the main FIB", testIPv6Capture)

	env := systemLeftoverEnv()
	env.tunName = testIPv6JobsTun
	run := runInfo{FIB: fib, TUNName: testIPv6JobsTun, TUNIndex: tunIface.Index}
	var found []string
	for _, l := range env.afterReset(zerolog.Nop(), run) {
		found = append(found, l.ManualCommand)
	}
	t.Logf("before the reset: %s", strings.Join(found, "; "))
	assert.True(t, slices.ContainsFunc(found, func(c string) bool {
		return strings.Contains(c, "-inet6 default") &&
			strings.HasSuffix(c, "-fib "+strconv.Itoa(fib))
	}), "the leftover search finds the FIB IPv6 default route")

	reset()
	assert.False(t, sw.on.Load(), "the TUN netstack refuses IPv6 again")
	assert.NotContains(t, interfaceAddrsOf(t, tunIface.Index), tunULA.Addr())
	_, ok = dumpedIPv6Route(t, mainFIB, captureRoute)
	assert.False(t, ok, "the reset deletes the capture route")
	assert.Empty(
		t,
		env.afterReset(zerolog.Nop(), run),
		"no route is left after the reset",
	)
}

// dumpedIPv6Route returns the route of fib's IPv6 dump that a, a route of
// the jobs, added, and whether there is one.
func dumpedIPv6Route(
	t *testing.T,
	fib int,
	a tables.Route,
) (tables.Route, bool) {
	t.Helper()
	routes, err := tables.Routes(netutil.FamilyV6, fib)
	require.NoError(t, err)
	for _, r := range routes {
		if r.Dst == a.Dst && r.Gateway == a.Gateway && r.GatewayScope == a.GatewayScope &&
			r.GatewayLink == a.GatewayLink && isTaggedRoute(r) {
			return r, true
		}
	}
	return tables.Route{}, false
}

// interfaceAddrsOf returns the addresses of the interface index, without
// zones.
func interfaceAddrsOf(t *testing.T, index int) []netip.Addr {
	t.Helper()
	addrs, err := interfaceAddrs()
	require.NoError(t, err)
	out := make([]netip.Addr, 0, len(addrs[index]))
	for _, a := range addrs[index] {
		out = append(out, a.WithZone(""))
	}
	return out
}

// TestIPv6OnlyJobs_RequireRoot applies the jobs of an IPv6-only network on
// a new tun, with the last FIB as freebsd-fib, the system's IPv6 egress as
// the egress of its IPv6 default route, and testIPv6Capture and a
// documentation NAT64 prefix in place of 2000::/3 and the network's NAT64
// prefix. It checks that every job is required and applies, that the tun
// is up without an IPv4 address, that no IPv4 route is added to either FIB,
// and that the reset leaves nothing.
func TestIPv6OnlyJobs_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	fib := leftoverTestFIB(t)
	egress6, err := route.DiscoverEgress(netutil.FamilyV6)
	if err != nil {
		t.Skipf("no IPv6 egress: %v", err)
	}

	dev, err := tun.CreateTUN(testIPv6JobsTun, 1500)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	tunIface, err := net.InterfaceByName(testIPv6JobsTun)
	require.NoError(t, err)

	netConfig := &TUN{opts: TUNOptions{Egress6: egress6, FreeBSDFIB: fib}}
	fibDefault6, err := collectIPv6FIBDefault(netConfig, tunIface.Index)
	if err != nil {
		t.Skipf("IPv6 would be refused: %v", err)
	}
	routes4 := func(fib int) []tables.Route {
		routes, err := tables.Routes(netutil.FamilyV4, fib)
		require.NoError(t, err)
		return slices.DeleteFunc(routes, func(r tables.Route) bool {
			return !isTaggedRoute(r)
		})
	}
	before0, beforeFIB := routes4(mainFIB), routes4(fib)

	info := &tunNetworkInfoFreeBSD{
		FIBID:    fib,
		TUNName:  testIPv6JobsTun,
		TUNIndex: tunIface.Index,
		// The IPv6 jobs come from ipv6Jobs below, with testIPv6Capture.
		IPv6Enabled:    false,
		HasIPv6Egress:  true,
		IPv6FIBDefault: fibDefault6,
		NAT64Prefixes:  []netip.Prefix{netip.MustParsePrefix("2001:db8:64::/96")},
		IPv6Only:       true,
	}
	sw := newTestIPv6Switch()
	logger := zerolog.New(io.Discard)
	jobs := slices.Concat(
		buildJobs(info, sw, logger),
		ipv6Jobs(info, sw, logger, testIPv6Capture),
	)
	for _, j := range jobs {
		assert.False(t, j.Optional, "%s is required", j.Description)
	}
	applied, err := ApplyJobs(logger, jobs)
	require.NoError(t, err)
	reset := sync.OnceFunc(func() { ResetJobs(logger, applied) })
	t.Cleanup(reset)
	require.Len(t, applied, len(jobs))

	assert.True(t, sw.on.Load(), "the TUN netstack forwards IPv6")
	flags, err := netif.Flags(testIPv6JobsTun)
	require.NoError(t, err)
	assert.NotZero(t, flags&unix.IFF_UP, "%s is up", testIPv6JobsTun)
	for _, a := range interfaceAddrsOf(t, tunIface.Index) {
		assert.False(t, a.Is4(), "no IPv4 address on the tun: %s", a)
	}
	assert.Equal(t, before0, routes4(mainFIB), "no IPv4 route is added to the main FIB")
	assert.Equal(t, beforeFIB, routes4(fib), "no IPv4 route is added to FIB %d", fib)
	_, ok := dumpedIPv6Route(t, fib, fibDefault6)
	assert.True(t, ok, "%s is in FIB %d", fibDefault6, fib)
	for _, p := range []netip.Prefix{testIPv6Capture, info.NAT64Prefixes[0]} {
		_, ok = dumpedIPv6Route(t, mainFIB, tunRoute(p, info))
		assert.True(t, ok, "%s is in the main FIB", p)
	}

	reset()
	env := systemLeftoverEnv()
	env.tunName = testIPv6JobsTun
	run := runInfo{FIB: fib, TUNName: testIPv6JobsTun, TUNIndex: tunIface.Index}
	assert.Empty(
		t,
		env.afterReset(zerolog.Nop(), run),
		"no route is left after the reset",
	)
}

// TestCollectNetworkInfo_IPv4Excluded runs collectNetworkInfo on the
// host's IPv6 egress with ipv4 left out of ip-families, with lo0 standing in
// for the TUN, and changes nothing. A host without an IPv6 route stands
// in its loopback for the egress. It collects no IPv4 information, so
// that buildJobs routes no IPv4 into the TUN, or refuses the host's IPv6
// with the cause and the hint to add ipv4 back.
func TestCollectNetworkInfo_IPv4Excluded(t *testing.T) {
	egress6, err := route.DiscoverEgress(netutil.FamilyV6)
	if err != nil {
		// Without an IPv6 route, the run must fail with the cause.
		lo, err := net.InterfaceByName("lo0")
		require.NoError(t, err)
		egress6 = &route.Egress{Family: netutil.FamilyV6, Iface: *lo}
	}
	fibs, err := unix.SysctlUint32("net.fibs")
	require.NoError(t, err)
	n := &TUN{opts: TUNOptions{
		Egress6:      egress6,
		IPv4Excluded: true,
		FreeBSDFIB:   int(fibs) - 1,
	}}

	info, err := collectNetworkInfo(n, "lo0")
	if err != nil {
		assert.True(
			t,
			strings.HasPrefix(
				err.Error(),
				"TUN mode captures IPv6 only (ip-families has no ipv4): ",
			),
			err,
		)
		assert.True(
			t,
			strings.HasSuffix(
				err.Error(),
				"; add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)",
			),
			err,
		)
		return
	}
	assert.True(t, info.IPv6Only)
	assert.Empty(t, info.PhysIfaceName)
	assert.Empty(t, info.RouteTargets)
	assert.False(t, info.TunAddr.IsValid())
	for _, j := range buildJobs(info, newTestIPv6Switch(), zerolog.Nop()) {
		switch a := j.Apply.(type) {
		case routeAddAction:
			assert.True(t, a.Route.Dst.Addr().Is6(), "no IPv4 route: %s", a)
		case tunAddressAddAction:
			t.Errorf("no IPv4 address: %s", a)
		}
	}
}
